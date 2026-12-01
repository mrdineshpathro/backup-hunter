# CLI Reference

The complete parser help is available with `python3 backup_finder_v2.py --help`.

## Target and scan scope

| Option | Purpose |
| --- | --- |
| `-t`, `--target URL` | Scan one HTTP or HTTPS target. A positional target is also accepted. |
| `-m`, `--mode MODE` | Select `quick`, `standard`, `deep`, or `full`. |
| `-T`, `--threads N` | Set worker count; mode defaults are 10, 25, 40, and 50. |
| `-d`, `--delay MS\|MIN-MAX` | Set random request delay in milliseconds. |
| `-r`, `--retries N` | Set bounded retry count. |
| `-w`, `--wordlist FILE` | Add a custom path list subject to size and safety limits. |
| `-c`, `--category NAME` | Focus on `backup`, `vcs`, `config`, `cloud`, `secrets`, `api`, `custom`, `headers`, or `dns`. |
| `-A`, `--user-agent TEXT` | Set a validated custom User-Agent. |
| `-p`, `--proxy URL` | Use an explicit HTTP(S) proxy. |

## Modules and safety controls

| Option | Purpose |
| --- | --- |
| `-n`, `--dns` | Enable bounded DNS and subdomain checks. |
| `-a`, `--api` | Enable API and sensitive endpoint checks. |
| `-h`, `--headers` | Enable security-header checks. |
| `-s`, `--screenshot` | Capture same-origin exposed pages when Playwright is installed. |
| `--verify-tls` | Verify HTTPS certificates; this is the default. |
| `--insecure` | Allow invalid HTTPS certificates for an explicitly authorized test. |
| `--no-waf-bypass` | Disable bounded behavioral probes. |
| `--no-soft-404` | Disable randomized missing-path comparison. |
| `--timeout SECONDS` | Set bounded connect/read timeout. |
| `--max-body BYTES` | Cap captured response body bytes. |
| `--dns-limit N` | Cap DNS candidates; maximum 200. |
| `--waf-probes N` | Cap WAF probes; maximum 20. |
| `--force-ssl` | Normalize an HTTP target to HTTPS. |

## Reports, recovery, and workflow integration

| Option | Purpose |
| --- | --- |
| `-o`, `--output FILE` | Write one format selected by `.html`, `.json`, `.txt`, `.csv`, or `.sarif`. |
| `--sarif FILE` | Write an additional masked SARIF 2.1.0 report. |
| `--report-dir DIR` | Store default reports and screenshots in a selected directory. |
| `-H`, `--history` | Enable bounded exposure history. |
| `--history-file FILE` | Select history storage path. |
| `--checkpoint-dir DIR` | Select resume checkpoint directory. |
| `--resume` | Resume a compatible target-specific partial scan. |
| `--compare URL` | Compare the primary scan with a second authorized target. |
| `--export-nmap` | Write a validated-IP nmap service-discovery command. |
| `--webhook URL` | Send a masked summary to a user-supplied webhook. |
| `--ci` | Enable CI risk-threshold behavior. |
| `--ci-threshold N` | Fail CI when risk score exceeds this value; default 70. |
| `--json-stdin` | Read newline-delimited targets from standard input. |
| `--max-targets N` | Bound stdin target count; default 500. |

## Output controls

| Option | Purpose |
| --- | --- |
| `-v`, `--verbose` | Include more terminal detail and debug logging. |
| `-q`, `--quiet` | Print tab-separated exposed findings without the banner. |
| `--quiet-exit` | Print only exposed URLs, useful for pipelines. |
| `--no-progress` | Disable progress output. |
| `--log-file FILE` | Choose the local log path. |
| `-V`, `--version` | Print the scanner version. |
| `--help`, `-?` | Show parser help. |
| `-h2`, `--help2` | Show extended examples and operational notes. |

All supplied targets and paths are normalized and checked for credentials, traversal, control characters, cross-origin changes, and unsupported schemes before requests are sent.
