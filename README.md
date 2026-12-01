# Backup File Finder v2.0

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Kali Linux](https://img.shields.io/badge/Kali%20Linux-compatible-557C94?logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Version 2.0](https://img.shields.io/badge/version-2.0-blue.svg)](backup_finder_v2.py)

```text
┌─────────────────────────────────────────────┐
│                                             │
│ ▄████▄ ▄▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄▄▄▄                 │
│ ▀▀  ▀  ▀▀▀▀▀▀▀ ▀▀▀▀▀ ▀▀▀▀▀▀▀                │
│                                             │
│ B A C K U P  F I L E  F I N D E R           │
│                                             │
│ ─────────────────────────────────────       │
│ 🔍 Scan ⚡ Fast 🐧 Kali 🔒 Secure            │
│                                             │
│ by Mr. Dinesh Patro                         │
│ github.com/mrdineshpathro                   │
│                                             │
└─────────────────────────────────────────────┘
```

Backup File Finder v2.0 is a single-file, production-oriented Python security
scanner for authorized web-server assessments. It looks for exposed backup
artifacts, source-control metadata, configuration files, cloud deployment
material, secrets, sensitive application endpoints, weak security headers,
DNS issues, and TLS weaknesses.

> **Authorization is required.** Run this tool only against systems you own or
> have explicit permission to assess. The tool performs ordinary HTTP requests
> and bounded, non-destructive inspection. It does not use discovered secrets,
> upload files, exploit vulnerabilities, or send active Heartbleed payloads.

## Screenshot

> **Screenshot placeholder:** add an authorized lab terminal capture at
> `docs/screenshot-placeholder.png` when publishing the repository.

## Documentation

- [GitHub Wiki](https://github.com/mrdineshpathro/backup-hunter/wiki)

The version-controlled wiki source is under [`docs/wiki/`](docs/wiki/Home.md):

- [Home and navigation](docs/wiki/Home.md)
- [Getting Started](docs/wiki/Getting-Started.md)
- [CLI Reference](docs/wiki/CLI-Reference.md)
- [Safety and Privacy](docs/wiki/Safety-and-Privacy.md)
- [Reports and CI](docs/wiki/Reports-and-CI.md)
- [Architecture](docs/wiki/Architecture.md)
- [Development](docs/wiki/Development.md)
- [Troubleshooting](docs/wiki/Troubleshooting.md)

## Features

### Scanning engine

- `requests.Session` connection pooling with one session per worker thread and
  explicit proxy/environment handling. Redirects are observed but never followed
  across origins.
- ThreadPoolExecutor scanning with mode defaults of 10, 25, 40, or 50 workers,
  plus a thread-safe aggregate throttle so concurrency does not defeat `--delay`.
- 50/200/500/1100+ deterministic built-in path limits for quick, standard,
  deep, and full modes. Quick mode samples secrets, configuration, VCS, backup,
  and cloud families instead of exhausting one family first.
- Configurable random jitter, bounded retries with `Retry-After` support, proxy
  validation, custom User-Agent validation, TLS verification, configurable
  timeout/body limits, and atomic restrictive-permission reports/checkpoints.
- `200`, `201`, `204`, `301`, `302`, `401`, `403`, and `405` are exposed statuses;
  `403` and `405` are additionally marked suspicious. Five-hundred responses are
  recorded as server errors, not findings. A randomized missing-path baseline
  detects common soft-404 pages and marks them `SOFT_404` rather than exposing them.
- Response cookies are not carried between probes. Custom paths are capped and
  rejected when cross-origin, traversal-shaped, control-character, or oversized.
  WAF probes use only bounded read-only methods;
  no PATCH, POST, DELETE, upload, exploit, or discovered-credential use occurs.
- Content-Length, Content-Type, response headers, response time, method, URL,
  and a bounded SHA-256 capture hash are recorded for every request.
- First 2,000 response bytes are analyzed without retaining complete response
  bodies in reports.

### Secret detection

The content analyzer masks AWS, GitHub, Google, Slack, Stripe, NPM, PyPI,
SendGrid, Twilio, Discord, DigitalOcean, Bearer/Basic, JWT, private-key,
database-URI, password, token, API-key, email, SSN-shaped, and Luhn-validated
credit-card patterns. Findings include type, masked value, line number, severity,
file URL, and non-content evidence. URLs, headers, redirects, errors, history,
webhooks, terminal output, and reports are redacted as defense in depth;
complete credentials are never written to the report or log.

### Optional assessment modules

- **Security headers:** CSP, HSTS, clickjacking, MIME sniffing, legacy XSS,
  Referrer-Policy, Permissions-Policy, cache controls, and information-
  disclosure headers.
- **TLS/SSL:** certificate subject/issuer/SANs, expiry, key and signature
  metadata when the system OpenSSL parser is available, TLS 1.0/1.1/1.2/1.3
  support, legacy protocol/cipher weaknesses, chain validation, HSTS, OCSP
  visibility, and a clear note that Heartbleed is not actively exploited.
- **DNS:** common subdomain resolution, A/AAAA/CNAME observations, wildcard
  signals, HTTP/HTTPS status checks, technology detection, and potential hosted
  service takeover indicators.
- **Technology detection:** Apache, Nginx, IIS, Cloudflare, Varnish, PHP,
  ASP.NET, Express, React, Angular, Vue, jQuery, WordPress, Drupal, Rails,
  Spring Boot, Docker, CDN, and WAF indicators.
- **Bounded WAF behavior probes:** URL encoding, path normalization, trailing
  slash/case/query comparisons, method behavior, and common rewrite headers.
  A fragment is reported as not sent because browsers do not transmit it.
- **History:** `.bff_history.json` stores timestamped snapshots and reports new,
  resolved, and changed exposures. `--resume` uses a target-specific partial
  checkpoint.
- **Reports:** dark self-contained HTML, JSON, text, CSV, and optional SARIF
  2.1.0 for GitHub/code-scanning workflows. Reports include
  schema/version metadata, explainable risk breakdowns, confidence/truncation,
  soft-404 and redirect state, operational errors, history, DNS, comparison,
  and masked findings. The default run writes all four; `-o` selects one format
  by extension.
- **Workflow helpers:** optional Playwright screenshots, side-by-side target
  comparison, nmap command export, masked webhooks, JSON stdin bulk targets,
  quiet pipeline output, and CI risk thresholds.
- **Graceful fallback:** Rich, tabulate, tqdm, colorama, and dnslib are optional
  at runtime. The script has dependency-free table/progress/color fallbacks;
  dnslib fallback uses the system resolver.

## Installation on Kali Linux

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-requests python3-colorama \
    python3-tabulate python3-tqdm

# Recommended isolated installation (avoids Kali's PEP 668 system Python):
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
# Or install the console entry point and optional modules:
python -m pip install -e '.[full]'

chmod +x backup_finder_v2.py
```

The core-only install is available with `python -m pip install -r
requirements-core.txt`; Rich, dnslib, and Playwright have dependency-free or
system-resolver fallbacks. For screenshots, install browser binaries after
installing the optional Playwright dependency:

```bash
python3 -m playwright install chromium
# On a disposable Kali container, this may also be needed:
python3 -m playwright install-deps chromium
```

The core scanner does not require Playwright, dnslib, or Rich to start.

## Usage

```bash
# Interactive target prompt
python3 backup_finder_v2.py

# Quick, standard, deep, and full scans
python3 backup_finder_v2.py -t https://target.example -m quick
python3 backup_finder_v2.py -t https://target.example -m standard
python3 backup_finder_v2.py -t https://target.example -m deep -n -a -s
python3 backup_finder_v2.py -t https://target.example -m full -H

# Focus on a category and save one format
python3 backup_finder_v2.py -t https://target.example -c secrets -o secrets.json
python3 backup_finder_v2.py -t https://target.example --ci --sarif artifacts/bff.sarif
python3 backup_finder_v2.py -t https://target.example -c config -o report.html
python3 backup_finder_v2.py -t https://target.example -c vcs -o report.txt
python3 backup_finder_v2.py -t https://target.example -o report.csv

# Authorized lab proxy, custom jitter, retries, wordlist, and safer TLS defaults
python3 backup_finder_v2.py -t http://192.168.56.20 -p http://127.0.0.1:8080 \
    -d 100-250 -r 3 -w extra-paths.txt --timeout 20 --max-body 1000000
python3 backup_finder_v2.py -t https://lab.example --verify-tls --no-soft-404 \
    --no-waf-bypass --report-dir reports

# Pipeline and recovery workflows
cat targets.txt | python3 backup_finder_v2.py --json-stdin -m quick -q
python3 backup_finder_v2.py -t https://target.example --resume -H
python3 backup_finder_v2.py -t https://target.example --compare https://staging.example
python3 backup_finder_v2.py -t https://target.example --ci --ci-threshold 70
```

### Important short-option note

The requested `-h` option is assigned to `--headers`. Use `--help` or `-?` for
normal parser help, and `-h2` or `--help2` for extended examples. This avoids
the otherwise unavoidable argparse conflict between `-h` for help and `-h` for
header checks.

## CLI reference

| Option | Description |
| --- | --- |
| `-t`, `--target URL` | Target URL/IP; a positional target is also accepted. Prompts interactively when omitted. |
| `-m`, `--mode MODE` | `quick`, `standard`, `deep`, or `full`; default `standard`. |
| `-T`, `--threads N` | Worker count. Mode defaults: 10/25/40/50. |
| `-d`, `--delay MS\|MIN-MAX` | Random delay in milliseconds; default `50-200`. |
| `-o`, `--output FILE` | `.html`, `.json`, `.txt`, `.csv`, or `.sarif`; no output means all standard formats. |
| `-c`, `--category NAME` | `all`, `backup`, `vcs`, `config`, `cloud`, `secrets`, `api`, `custom`, `headers`, or `dns`. |
| `-w`, `--wordlist FILE` | Append a custom path list. |
| `-p`, `--proxy URL` | HTTP/HTTPS proxy. |
| `-U`, `--user-agent STRING` | Override the default audit User-Agent. |
| `-r`, `--retries N` | Retries for timeouts, connection errors, 429, and 5xx; default `2`, and `0` disables retries. |
| `-s`, `--ssl` | Force HTTPS and run TLS analysis. |
| `-n`, `--dns` | Enable common-subdomain DNS and HTTP checks. |
| `-a`, `--api` | Enable API/management endpoint paths. |
| `-h`, `--headers` | Check security headers. Standard/deep/full enable it automatically. |
| `-H`, `--history` | Save and compare `.bff_history.json`. |
| `-v`, `--verbose` | Show clean responses as well as findings. |
| `-q`, `--quiet` | Print exposed rows only. |
| `-l`, `--log-file FILE` | Log path; default `bff_v2.log`. |
| `-V`, `--version` | Print version. |
| `-h2`, `--help2` | Extended examples and safety notes. |
| `--screenshot` | Screenshot exposed URLs when Playwright is installed. |
| `--compare TARGET` | Scan a second target and show status differences. |
| `--export-nmap` | Write `bff_v2_nmap_command.txt`. |
| `--webhook URL` | Send a masked summary payload. |
| `--sarif FILE` | Write a masked SARIF 2.1.0 report for CI/code-scanning workflows. |
| `--ci` | Fail with exit 1 above the CI threshold. |
| `--ci-threshold N` | Risk threshold from 0 to 100; default 70. |
| `--json-stdin` | Read one target per non-comment stdin line. |
| `--resume` | Checkpoint and resume interrupted path scans. |
| `--quiet-exit` | Output only exposed URLs, one per line; credits go to stderr. |
| `--timeout SECONDS` | Set connect and read timeout together; default `10/15` seconds. |
| `--max-body BYTES` | Bound captured/hash bytes from 2,000 to 2,000,000. |
| `--verify-tls`, `--insecure` | Verify HTTPS certificates by default or explicitly allow invalid certificates. |
| `--no-waf-bypass` | Disable bounded behavioral probes. |
| `--no-soft-404` | Disable randomized missing-path comparison. |
| `--no-progress` | Disable tqdm/fallback progress output. |
| `--history-file FILE` | Select the bounded history JSON path. |
| `--checkpoint-dir DIR` | Select the resume checkpoint directory. |
| `--report-dir DIR` | Select the default report/screenshot directory. |
| `--max-targets N` | Cap stdin targets (default 500); duplicates are removed. |
| `--dns-limit N` | Bound common subdomain resolution (maximum 200). |
| `--waf-probes N` | Bound restricted paths receiving WAF probes (maximum 20). |
| `--help`, `-?` | Parser help. |

## Modes

| Mode | Paths | Threads | Optional modules |
| --- | ---: | ---: | --- |
| `quick` | 50 | 10 | File paths only by default |
| `standard` | 200 | 25 | Security headers |
| `deep` | 500 | 40 | Headers, DNS, API |
| `full` | 1,100+ | 50 | Headers, DNS, API, TLS when HTTPS |

The `-T`, `-n`, `-a`, and `-h` options can explicitly override mode defaults.
Cloud URI examples such as `s3://bucket-name/backup/` are retained as advisory
entries and intentionally skipped by the HTTP engine rather than sent to the
web target as malformed URLs.

## Sample output

```text
[Backup File Finder v2.0 — Advanced Security Scanner]
TARGET: https://authorized-lab.example
MODE: deep | THREADS: 40 | DELAY: 50-200ms

🔴 CRITICAL FINDINGS (2)
╭───────────────┬──────┬───────┬──────┬──────────────────╮
│ PATH          │ CODE │ SIZE  │ TIME │ NOTES            │
├───────────────┼──────┼───────┼──────┼──────────────────┤
│ .env          │ 200  │ 1.2KB │ 45ms │ 3 masked finding │
│ .git/config   │ 200  │ 512B  │ 32ms │ VCS exposed      │
╰───────────────┴──────┴───────┴──────┴──────────────────╯

🔐 SECURITY HEADERS
❌ Content-Security-Policy  missing  CRITICAL
✅ X-Content-Type-Options  nosniff  present

RISK SCORE: 87/100 — CRITICAL
Recommendation: Rotate all exposed credentials immediately, remove public copies, and review access logs.
```

Exit codes are `0` for no findings, `1` for findings or a CI threshold failure,
and `2` for invalid input or an operational error. A restricted `403` or `405`
is intentionally a finding candidate; a `404`, connection error, or 5xx server
error is not counted as exposed. A `200` response matching the randomized
missing-path baseline is reported as `SOFT_404` and is not counted as exposed.

## Packaging, Docker, and release checks

The repository includes `pyproject.toml` for a Python 3.9+ wheel/console entry
point named `backup-finder`. Core dependencies are in
`requirements-core.txt`; `requirements-optional.txt` adds Rich, dnslib, and
Playwright. The full `requirements.txt` includes both lists.

```bash
python -m pip install build
python -m build --wheel --sdist

docker build -t backup-file-finder:2.0 .
docker run --rm backup-file-finder:2.0 --help
# Optional Playwright layer; browser binaries are installed in a derived image.
docker build --build-arg INSTALL_OPTIONAL=1 -t backup-file-finder:2.0-full .
```

The GitHub Actions workflow compiles every Python source, runs Python 3.9/3.11/
3.12 tests, checks syntax/undefined names with Pylint and Ruff, performs a
localhost report-format smoke scan, builds the package, and validates the
Docker help command. Network-dependent integrations remain opt-in through
`BFF_RUN_HTTPBUN=1`.

### Release packages

`.github/workflows/publish-package.yml` builds the wheel and source archive,
validates them with Twine, and attaches them to the GitHub Release when a
release is published. It also supports manually packaging an existing tag:

```bash
gh workflow run publish-package.yml --ref main -f tag=v2.0.0
```

GitHub Packages does not provide a PyPI-compatible Python registry for this
project, so the supported distribution artifacts are attached to the GitHub
Release. To publish to PyPI, configure a separate trusted-publishing workflow
and PyPI project credentials; never put credentials in shell history, source
files, or reports.

## Files

- `backup_finder_v2.py` — complete scanner and report generator.
- `requirements.txt`, `requirements-core.txt`, `requirements-optional.txt` — dependency tiers.
- `pyproject.toml` — Python package metadata and `backup-finder` console entry point.
- `generate_logo.py` / `logo.png` — repository icon assets from v1.
- `test_scan.py` — unit, mock, hardening, report, and opt-in httpbun integration tests.
- `Dockerfile` — non-root Kali Linux container image with a virtual environment.
- `.github/workflows/ci.yml` — matrix tests, smoke, package, and Docker validation.
- `.github/workflows/ci.yml` — lint, tests, and output-format smoke checks.

## Author credits

- 👤 Developed by: Mr. Dinesh Patro
- 🐙 GitHub: [github.com/mrdineshpathro](https://github.com/mrdineshpathro)
- 📸 Instagram: [instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
- ☕ Support: [buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)

## License

MIT License. Copyright © 2026 Mr. Dinesh Patro. See [LICENSE](LICENSE).

Made with ❤️ for Kali Linux.
