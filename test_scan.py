#!/usr/bin/env python3
"""Unit, mock, report, and opt-in integration tests for Backup File Finder v2."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import patch

import backup_finder_v2 as bff


class FakeResponse:
    """Small requests.Response-compatible object for deterministic tests."""

    def __init__(self, status: int, body: bytes, headers: Optional[Mapping[str, str]] = None) -> None:
        self.status_code = status
        self.content = body
        self.headers = dict(headers or {})
        self.closed = False

    def iter_content(self, chunk_size: int = 8192) -> Any:
        """Yield the body in a single chunk."""
        del chunk_size
        yield self.content

    def close(self) -> None:
        """Mark the fake response closed."""
        self.closed = True


class FakeSession:
    """Session double that records calls and returns a configured response."""

    def __init__(self, response: FakeResponse) -> None:
        self.response = response
        self.calls: List[Dict[str, Any]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        """Record request parameters and return the fake response."""
        self.calls.append({"method": method, "url": url, "kwargs": kwargs})
        return self.response


class SecretPatternTests(unittest.TestCase):
    """Verify the required secret patterns and masking behavior."""

    def test_cloud_and_private_key_patterns_are_masked(self) -> None:
        body = (
            b"AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF\n"
            b"aws_secret_access_key = very-secret-value\n"
            b"-----BEGIN RSA PRIVATE KEY-----\n"
            b"password='do-not-print-this'\n"
            b"mongodb://user:password@example.test/database\n"
        )
        findings = bff.analyze_content(body, "https://authorized.test/.env")
        types = {finding.finding_type for finding in findings}
        self.assertIn("AWS Access Key", types)
        self.assertIn("AWS Access Key ID", types)
        self.assertIn("AWS Secret Key", types)
        self.assertIn("RSA Private Key", types)
        self.assertIn("Password in Config", types)
        self.assertIn("MongoDB URI", types)
        for finding in findings:
            self.assertNotIn("very-secret-value", finding.masked_value)
            self.assertNotIn("do-not-print-this", finding.masked_value)
            self.assertNotIn("very-secret-value", finding.evidence)
            self.assertNotIn("do-not-print-this", finding.evidence)
            self.assertGreaterEqual(finding.line, 1)

    def test_jwt_and_email_patterns(self) -> None:
        body = b"token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature\nuser@example.test\n"
        findings = bff.analyze_content(body, "https://authorized.test/config")
        self.assertTrue(any(item.finding_type == "JWT Token" for item in findings))
        self.assertTrue(any(item.finding_type == "Email Address" for item in findings))


class RiskScoreTests(unittest.TestCase):
    """Verify risk scoring and severity ordering."""

    def result(self, severity: str = "CLEAN", status: Optional[int] = None) -> bff.ScanResult:
        """Build a compact result fixture."""
        return bff.ScanResult(
            path=".env", url="https://authorized.test/.env", method="GET", category="secrets",
            status_code=status, status_label=bff.status_label(status), severity=severity,
        )

    def test_clean_is_zero(self) -> None:
        self.assertEqual(bff.calculate_risk_score([self.result()]), 0)
        self.assertEqual(bff.risk_rating(0), "CLEAN")

    def test_critical_exposure_scores_high(self) -> None:
        finding = bff.SecretFinding("AWS Access Key", "AKIA************CDEF", 1, "CRITICAL", ".env")
        result = self.result("CRITICAL", 200)
        result.secrets.append(finding)
        score = bff.calculate_risk_score([result])
        self.assertGreaterEqual(score, 50)
        self.assertEqual(bff.risk_rating(score), "HIGH")

    def test_missing_headers_add_risk(self) -> None:
        checks = [bff.HeaderCheck("Content-Security-Policy", "missing", "", "CRITICAL")]
        self.assertEqual(bff.calculate_risk_score([], checks), 5)
        self.assertEqual(bff.risk_rating(5), "LOW")

    def test_ssl_weakness_adds_risk(self) -> None:
        report = bff.SSLReport("authorized.test", expiry_severity="INFO", chain_valid=False, key_severity="CRITICAL")
        self.assertGreaterEqual(bff.calculate_risk_score([], ssl_report=report), 25)


class HeaderTests(unittest.TestCase):
    """Verify security-header state calculations with a mocked request."""

    def config(self) -> bff.ScannerConfig:
        """Return a no-delay test configuration."""
        return bff.ScannerConfig(
            target="https://authorized.test/", mode="quick", threads=1,
            delay=bff.DelayRange(0, 0), retries=0, headers_enabled=True,
        )

    def test_csp_frame_ancestors_satisfies_frame_check(self) -> None:
        observation = bff.HttpObservation(
            status_code=200,
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            },
            body=b"", content_hash="", bytes_read=0, response_time_ms=1, retries=0,
        )
        with patch.object(bff, "request_with_retries", return_value=observation):
            checks = bff.check_headers(FakeSession(FakeResponse(200, b"")), "https://authorized.test/", self.config())
        frame = next(item for item in checks if item.header == "X-Frame-Options")
        self.assertEqual(frame.state, "present")
        ctype = next(item for item in checks if item.header == "X-Content-Type-Options")
        self.assertEqual(ctype.state, "present")

    def test_weak_values_are_detected(self) -> None:
        state, note = bff.header_state("Strict-Transport-Security", "max-age=10")
        self.assertEqual(state, "weak")
        self.assertIn("max-age", note)
        state, _ = bff.header_state("X-Content-Type-Options", "sniff")
        self.assertEqual(state, "weak")


class NetworkMockTests(unittest.TestCase):
    """Verify request metadata, retry behavior, and scan classification."""

    def config(self) -> bff.ScannerConfig:
        """Return a no-delay mock configuration."""
        return bff.ScannerConfig(
            target="http://authorized.test/", mode="quick", threads=1,
            delay=bff.DelayRange(0, 0), retries=0,
        )

    def test_scan_file_records_metadata_and_secrets(self) -> None:
        response = FakeResponse(
            200,
            b"password=masked-value\n",
            {"Content-Type": "text/plain", "Content-Length": "22", "Server": "nginx"},
        )
        session = FakeSession(response)
        result = bff.scan_file(session, "http://authorized.test/.env", self.config(), "secrets", ".env")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.content_type, "text/plain")
        self.assertEqual(result.content_length, 22)
        self.assertEqual(result.status_label, "EXPOSED")
        self.assertTrue(result.secrets)
        self.assertEqual(result.tech.server, "nginx")
        self.assertEqual(session.calls[0]["kwargs"]["stream"], True)

    def test_restricted_status_is_suspicious(self) -> None:
        session = FakeSession(FakeResponse(403, b"", {"Content-Length": "0"}))
        result = bff.scan_file(session, "http://authorized.test/.git/HEAD", self.config(), "vcs", ".git/HEAD")
        self.assertEqual(result.status_label, "SUSPICIOUS")
        self.assertEqual(result.severity, "MEDIUM")
        self.assertTrue(result.suspicious)

    def test_server_error_is_not_exposed(self) -> None:
        session = FakeSession(FakeResponse(503, b"busy", {"Content-Length": "4"}))
        result = bff.scan_file(session, "http://authorized.test/.env", self.config(), "secrets", ".env")
        self.assertFalse(result.exposed)
        self.assertEqual(result.status_label, "SERVER_ERROR")
        self.assertEqual(result.severity, "CLEAN")


class HistoryAndReportTests(unittest.TestCase):
    """Verify history diffs and all report serializers."""

    def fixture_bundle(self) -> bff.ScanBundle:
        """Create a small report fixture."""
        config = bff.ScannerConfig(
            target="https://authorized.test/", mode="quick", threads=1,
            delay=bff.DelayRange(0, 0), verbose=True,
        )
        result = bff.ScanResult(
            path=".env", url="https://authorized.test/.env", method="GET", category="secrets",
            status_code=200, status_label="EXPOSED", content_length=10, content_type="text/plain",
            response_time_ms=4.5, content_hash="abc", severity="HIGH",
        )
        return bff.ScanBundle(config=config, results=[result], started_at="2026-01-01T00:00:00+00:00")

    def test_history_new_and_resolved(self) -> None:
        old = [{"path": ".git/HEAD", "category": "vcs", "status": 200, "exposed": True}]
        new = [{"path": ".env", "category": "secrets", "status": 200, "exposed": True}]
        diff = bff.compare_history(old, new)
        self.assertEqual(diff.new[0]["path"], ".env")
        self.assertEqual(diff.resolved[0]["path"], ".git/HEAD")

    def test_report_formats_contain_expected_structure(self) -> None:
        bundle = self.fixture_bundle()
        html_report = bff.generate_html_report(bundle)
        json_report = bff.generate_json_report(bundle)
        text_report = bff.generate_text_report(bundle)
        csv_report = bff.generate_csv_report(bundle)
        sarif_report = bff.generate_sarif_report(bundle)
        self.assertIn("<!doctype html>", html_report)
        self.assertIn("Secret detection", html_report)
        self.assertEqual(json.loads(json_report)["results"][0]["path"], ".env")
        self.assertIn("RISK SCORE", text_report)
        self.assertIn("content_hash", csv_report)
        self.assertEqual(json.loads(sarif_report)["version"], "2.1.0")

    def test_path_selection_modes(self) -> None:
        for mode, limit in bff.MODE_LIMITS.items():
            config = bff.ScannerConfig(target="http://authorized.test/", mode=mode, delay=bff.DelayRange(0, 0))
            entries = bff.build_scan_entries(config)
            self.assertLessEqual(len(entries), limit + len(bff.API_ENDPOINTS))
        full = bff.ScannerConfig(target="http://authorized.test/", mode="full", delay=bff.DelayRange(0, 0))
        self.assertGreaterEqual(len(bff.select_wordlist(full)), bff.MODE_LIMITS["full"])


class ProductionHardeningTests(unittest.TestCase):
    """Exercise boundary validation, redaction, baselines, and bounded probes."""

    def test_target_and_path_boundaries(self) -> None:
        self.assertEqual(bff.normalize_target("example.test"), "http://example.test/")
        with self.assertRaises(bff.TargetValidationError):
            bff.normalize_target("https://user:password@example.test/")
        with self.assertRaises(bff.TargetValidationError):
            bff.normalize_target("https://example.test/?token=do-not-log")
        self.assertEqual(bff.join_target_path("https://example.test/", "https://evil.test/"), "")
        self.assertEqual(bff.join_target_path("https://example.test/", "../outside"), "")

    def test_report_redaction_covers_urls_and_headers(self) -> None:
        url = bff.redact_url("https://authorized.test/path?token=super-secret&ok=1#fragment")
        self.assertNotIn("super-secret", url)
        self.assertNotIn("fragment", url)
        headers = bff.sanitize_headers({"Authorization": "Bearer super-secret", "X-Info": "password=super-secret"})
        self.assertNotIn("super-secret", json.dumps(headers))
        self.assertEqual(headers["Authorization"], "[MASKED]")

    def test_soft_404_and_capture_limit_are_reported(self) -> None:
        body = b"not found page " + (b"x" * 100)
        config = bff.ScannerConfig(
            target="http://authorized.test/", mode="quick", threads=1,
            delay=bff.DelayRange(0, 0), retries=0, max_body_capture=2_000,
            baseline_status=200, baseline_length=len(body),
            baseline_hash=hashlib.sha256(body).hexdigest(), baseline_body=body.decode(),
        )
        result = bff.scan_file(
            FakeSession(FakeResponse(200, body, {"Content-Length": str(len(body))})),
            "http://authorized.test/.env", config, "secrets", ".env",
        )
        self.assertTrue(result.soft_not_found)
        self.assertEqual(result.status_label, "SOFT_404")
        self.assertFalse(result.exposed)

    def test_wordlist_and_technology_accuracy(self) -> None:
        quick = bff.select_wordlist(bff.ScannerConfig("http://authorized.test/", mode="quick"))
        self.assertIn(".env", [item.path for item in quick])
        result = bff.ScanResult(
            "/", "https://authorized.test/", "GET", "root", 200,
            headers={"X-Generator": "WordPress 6"}, body_sample="wp-content wp-includes",
        )
        tech = bff.detect_tech(result)
        self.assertIn("WordPress", tech.cms)
        self.assertTrue(bff.luhn_valid("4111111111111111"))
        self.assertFalse(bff.luhn_valid("4111111111111112"))

    def test_waf_probes_do_not_send_mutating_methods(self) -> None:
        config = bff.ScannerConfig("http://authorized.test/", delay=bff.DelayRange(0, 0), retries=0)
        session = FakeSession(FakeResponse(403, b"", {"Content-Length": "0"}))
        result = bff.ScanResult(".env", "http://authorized.test/.env", "GET", "secrets", 403)
        result.tech.waf.append("test WAF")
        with patch.object(bff, "raw_http_version_probe", return_value=None):
            findings = bff.try_waf_bypass(session, result.url, config)
        self.assertNotIn("PATCH", [call["method"] for call in session.calls])
        self.assertNotIn("POST", [call["method"] for call in session.calls])
        self.assertTrue(any(item.technique == "method-options" for item in findings))
        denied = bff.request_with_retries(session, result.url, config, method="POST")
        self.assertIsNone(denied.status_code)
        self.assertIn("not permitted", denied.error or "")

    def test_parser_accepts_zero_retries_and_safety_options(self) -> None:
        args = bff.build_parser().parse_args(["-t", "example.test", "-r", "0", "--insecure", "--no-soft-404"])
        self.assertEqual(args.retries, 0)
        self.assertFalse(args.verify_tls)
        self.assertFalse(args.soft404)


class HttpbunIntegrationTests(unittest.TestCase):
    """Opt-in live integration test; disabled for offline/local test runs."""

    @unittest.skipUnless(os.environ.get("BFF_RUN_HTTPBUN") == "1", "set BFF_RUN_HTTPBUN=1 to run the external integration test")
    def test_httpbun_status_endpoint(self) -> None:
        config = bff.ScannerConfig(
            target="https://httpbun.com/", mode="quick", threads=2,
            delay=bff.DelayRange(0, 0), retries=1,
        )
        session = bff.build_session(config)
        observation = bff.request_with_retries(session, "https://httpbun.com/status/200", config, capture_body=True)
        self.assertEqual(observation.status_code, 200)


class LocalIntegrationTests(unittest.TestCase):
    """Run a small integration scan without requiring internet access."""

    def test_local_http_server(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.env":
                    body = b"token=local-test-token"
                    self.send_response(200)
                else:
                    body = b"not found"
                    self.send_response(404)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: Any) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            config = bff.ScannerConfig(
                target=bff.normalize_target(f"http://127.0.0.1:{server.server_port}"),
                mode="quick", threads=2, delay=bff.DelayRange(0, 0), category="config",
            )
            session = bff.build_session(config)
            result = bff.scan_file(session, f"{config.target}.env", config, "config", ".env")
            self.assertEqual(result.status_code, 200)
            self.assertTrue(result.secrets)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
