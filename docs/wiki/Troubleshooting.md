# Troubleshooting

## `requests is required`

Install the core dependency tier inside the active environment:

```bash
python -m pip install -r requirements-core.txt
```

On Kali, prefer a virtual environment if the system Python is externally managed.

## Target validation fails

Targets must use `http://` or `https://`, include a hostname or IP, and omit credentials, query strings, and fragments. The scanner rejects traversal-shaped paths, control characters, unsupported schemes, and cross-origin custom paths.

Use:

```bash
python3 backup_finder_v2.py --target https://authorized.example
```

Do not pass `user:password@host` or a secret-bearing query string.

## HTTPS certificate errors

Certificate verification is enabled by default. Fix the target certificate where possible. For an authorized lab with an intentionally invalid certificate only:

```bash
python3 backup_finder_v2.py -t https://lab.example --insecure
```

Reports should note why verification was disabled.

## Everything is marked `SOFT_404`

Some servers return a branded success page for unknown paths. The scanner compares randomized missing-path responses using status, length, hash, normalized body, and similarity. If a baseline or response is truncated, comparison is intentionally conservative.

Try a controlled test with `--no-soft-404` only when you understand the false-positive tradeoff. Confirm important paths manually in the authorized environment.

## Too many requests or slow scans

Reduce worker count and increase the shared delay:

```bash
python3 backup_finder_v2.py -t https://authorized.example \
  --mode quick --threads 4 --delay 250-500 --retries 1
```

Use `--no-waf-bypass`, skip optional DNS/API modules, or select a category to reduce scope.

## DNS checks are unavailable

`dnslib` is optional. The scanner falls back to system socket resolution, which provides fewer DNS details. Install the optional tier for richer parsing:

```bash
python -m pip install dnslib
```

## Screenshots do not run

Install Playwright and a browser in the same environment:

```bash
python -m pip install playwright
python -m playwright install chromium
```

Screenshots are optional, same-origin constrained, and can still fail when the target blocks browser navigation.

## SARIF is missing

Pass either an explicit `.sarif` output or `--sarif`:

```bash
python3 backup_finder_v2.py -t https://authorized.example \
  --sarif artifacts/backup-finder.sarif
```

The parent directory is created automatically. Do not expect the default all-formats run to create SARIF unless `--sarif` was supplied.

## Docker cannot build locally

The base image requires Docker access and network access to package mirrors. Run the CI Docker job or build in an authorized container environment. The container runs as non-root and stores artifacts under `/data`.

## Reports contain operational errors

An operational note records a module or endpoint problem without necessarily invalidating every result. Review the error, rerun with lower concurrency, and preserve the partial report. Exit code `2` indicates that the scan could not produce a trustworthy result set.
