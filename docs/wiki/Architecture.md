# Architecture

Backup File Finder v2 is intentionally distributed as a single primary module so it can run directly on Kali Linux or through the packaged `backup-finder` entry point.

## Execution flow

1. Parse and validate CLI arguments.
2. Normalize and deduplicate targets.
3. Build a validated `ScannerConfig` with bounded limits.
4. Select built-in or custom wordlist entries by category and mode.
5. Probe a randomized missing-path baseline when soft-404 checks are enabled.
6. Scan entries concurrently with one pooled session per worker thread.
7. Analyze bounded response metadata and content samples.
8. Run optional headers, technology, WAF, TLS, DNS, history, and comparison modules.
9. Calculate risk and render masked terminal output.
10. Write atomic reports, checkpoints, screenshots, nmap exports, and optional webhook summaries.

## Core data types

- `ScannerConfig` — validated settings and operational bounds.
- `WordlistEntry` — path plus category family.
- `HttpObservation` — bounded status, headers, body sample, hash, timing, retries, and errors.
- `ScanResult` — one checked path and its classification.
- `SecretFinding` — masked type, line, severity, and evidence.
- `ScanBundle` — complete report-shaped result for one target.

## Optional dependencies

The scanner remains usable with core dependencies only:

- `requests`, `urllib3`, `tabulate`, `tqdm`, and `colorama` are the core tier.
- `rich` improves terminal presentation but has a built-in fallback.
- `dnslib` improves DNS parsing; the system resolver is used as a fallback.
- `playwright` is needed only for optional screenshots.

## Security design

- Request redirects are disabled and cross-origin paths are rejected.
- Session state is not shared between worker threads or probes.
- Response bodies are streamed and bounded.
- Report serializers apply defense-in-depth redaction before writing.
- Nmap exports accept only validated IP addresses.
- WAF probes are restricted to read-only methods.
- Atomic writes reduce the chance of partial report or checkpoint files.

## Wordlist families

The built-in families cover backup, VCS, configuration, cloud, secrets, web, API, and subdomain checks. Quick mode interleaves high-value families so a small scan does not spend its entire budget on one category. Cloud URI entries remain advisory and are never sent to the HTTP engine.
