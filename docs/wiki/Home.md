# Backup File Finder v2.0

Backup File Finder is a Python security scanner for **authorized** web-server assessments. It searches for exposed backups, source-control metadata, configuration files, cloud deployment material, secrets, sensitive endpoints, missing security headers, DNS issues, and TLS weaknesses.

> **Authorization required:** scan only systems you own or have explicit permission to assess. The scanner is designed for bounded, read-only inspection. It does not use discovered credentials, upload files, exploit vulnerabilities, or send active Heartbleed payloads.

## Navigate the wiki

- [Getting Started](Getting-Started.md) — install the scanner and run a first lab scan.
- [CLI Reference](CLI-Reference.md) — options, modes, categories, and exit codes.
- [Safety and Privacy](Safety-and-Privacy.md) — request boundaries, masking, and operational controls.
- [Reports and CI](Reports-and-CI.md) — HTML, JSON, TXT, CSV, SARIF, and pipeline usage.
- [Architecture](Architecture.md) — scanner flow, modules, and data model.
- [Development](Development.md) — tests, packaging, Docker, and contribution workflow.
- [Troubleshooting](Troubleshooting.md) — common installation and scan issues.

## What it checks

- Backup files, archives, temporary files, editor swaps, database dumps, and deployment artifacts.
- `.git`, `.svn`, `.hg`, CI/CD metadata, package-manager files, and infrastructure configuration.
- Environment files, API keys, cloud credentials, private keys, tokens, database URIs, and password-shaped values.
- Administrative, debug, health, metrics, documentation, API, and common sensitive endpoints.
- Security headers, technology indicators, DNS/subdomain observations, TLS protocols, certificate metadata, and bounded WAF behavior.

## Safe defaults

- HTTPS certificate verification is enabled by default.
- Redirects are observed without following cross-origin destinations.
- Requests use bounded timeouts, body capture, retries, and aggregate throttling.
- WAF behavior checks use only bounded read-only methods.
- Response cookies are cleared between probes.
- URLs, headers, errors, notes, secrets, history, webhooks, and reports are masked or redacted.
- Reports and checkpoints are written atomically with restrictive permissions.

## Project links

- [Repository](https://github.com/mrdineshpathro/backup-hunter)
- [Issue tracker](https://github.com/mrdineshpathro/backup-hunter/issues)
- [Changelog](../../CHANGELOG.md)
- [License](../../LICENSE)
