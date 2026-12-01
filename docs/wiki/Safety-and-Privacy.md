# Safety and Privacy

Backup File Finder is intended for controlled, authorized assessments. A successful HTTP response does not grant permission to access, copy, or use the content.

## Authorization boundary

Before scanning:

1. Confirm written authorization and the exact host, path, and time window.
2. Use a low-impact mode first and agree on rate, concurrency, and alerting limits.
3. Prefer a staging or disposable lab environment.
4. Treat every finding as sensitive and distribute reports only to authorized recipients.
5. Rotate any credential that was exposed by the target; never test it by logging in.

## Request behavior

The scanner:

- Uses ordinary bounded `GET` requests for path checks.
- Uses only bounded `HEAD`, `OPTIONS`, and `TRACE` behavior probes when WAF checks are enabled.
- Rejects state-changing methods such as `POST`, `PUT`, `PATCH`, and `DELETE` in the request engine.
- Does not upload files, submit forms, exploit endpoints, or use discovered credentials.
- Does not follow redirects across origins and reports redirect destinations in redacted form.
- Clears response cookies between probes so one endpoint cannot silently establish state for another.
- Disables ambient proxy/environment settings unless `--proxy` is explicitly supplied.

## Resource bounds

- Built-in wordlists have bounded mode limits.
- Custom wordlists are size- and line-limited and are checked for unsafe paths.
- Connect/read timeouts, retries, response-body capture, DNS enumeration, WAF probes, and stdin targets all have limits.
- A thread-safe aggregate throttle applies the configured delay across worker threads.
- Response samples are limited to the analysis prefix; reports retain metadata and hashes rather than complete bodies.

## TLS and redirects

Certificate verification is enabled by default. Use `--insecure` only for an explicitly authorized lab case where invalid certificates are part of the test. The scanner observes redirects with `allow_redirects=False`; it does not automatically follow a redirect to another origin.

## Redaction

The following are masked or sanitized before they reach terminal output, logs, history, webhooks, or reports:

- Authorization, cookie, token, secret, password, API-key, and credential headers.
- Sensitive query parameters and URL fragments.
- Secret-like content findings, evidence, notes, errors, redirect locations, and comparison data.
- SARIF messages and properties.

Masking is defense in depth, not a substitute for handling reports as confidential data. Avoid passing secrets in shell history, proxy URLs, target URLs, or custom User-Agent strings.

## Local artifact permissions

Reports, logs, history, checkpoints, and nmap command exports are local artifacts. Report/checkpoint writes are atomic and use restrictive permissions where the operating system permits it. Store output on encrypted storage and remove it according to your assessment-retention policy.

## Known limitations

- Soft-404 detection is conservative. Truncated baselines and truncated responses are excluded from reliable similarity comparison.
- WAF behavior probes are observations, not exploit attempts and not proof of bypassability.
- TLS inspection depends on the local OpenSSL and network environment.
- DNS takeover indicators are signals for manual verification, not confirmation of a takeover.
- Screenshots are optional and restricted to the target origin; browsers and binaries are not installed in the base Docker image.
