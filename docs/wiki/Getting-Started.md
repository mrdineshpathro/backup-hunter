# Getting Started

## Requirements

- Python 3.9 or newer.
- Network authorization for every target.
- Core dependencies from `requirements-core.txt`.
- Optional Rich, dnslib, and Playwright dependencies only when their features are needed.

## Install from a checkout

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-core.txt
```

For every optional module:

```bash
python -m pip install -r requirements.txt
# Only for screenshots, install a browser separately:
python -m playwright install chromium
```

The package also exposes a console command:

```bash
python -m pip install .
backup-finder --version
```

## First authorized scan

Use a disposable lab target first:

```bash
python3 backup_finder_v2.py \
  --target https://authorized-lab.example \
  --mode quick \
  --no-waf-bypass \
  --no-progress
```

The default run writes HTML, JSON, TXT, and CSV reports. Select one output format by extension:

```bash
python3 backup_finder_v2.py \
  --target https://authorized-lab.example \
  --category secrets \
  --output reports/secrets.sarif
```

## Scan modes

| Mode | Built-in paths | Default workers | Additional modules |
| --- | ---: | ---: | --- |
| `quick` | 50 | 10 | File paths; interleaved category sampling |
| `standard` | 200 | 25 | Security headers |
| `deep` | 500 | 40 | Headers, DNS, and API checks |
| `full` | 1,100 | 50 | All supported passive modules |

Use `--threads` and `--delay` to reduce pressure on an authorized service. The delay is shared across workers rather than applied independently per thread.

## Useful examples

```bash
# Conservative authorized assessment through a lab proxy
python3 backup_finder_v2.py -t http://192.0.2.20 -p http://127.0.0.1:8080 \
  -m standard -d 100-250 -r 2 --no-waf-bypass

# Enable deeper passive checks
python3 backup_finder_v2.py -t https://authorized-lab.example -m deep -n -a

# Read targets from a pipeline; only masked findings are printed
cat targets.txt | python3 backup_finder_v2.py --json-stdin -m quick -q

# Resume a partial run and retain bounded history
python3 backup_finder_v2.py -t https://authorized-lab.example --resume -H

# Compare two authorized environments
python3 backup_finder_v2.py -t https://prod.example \
  --compare https://staging.example --report-dir reports
```

## Exit codes

- `0` — no reportable exposure or CI threshold breach.
- `1` — findings were observed, or the configured CI risk threshold was exceeded.
- `2` — invalid input, interrupted scan, report failure, or an operational error.

A `403` or `405` is a suspicious endpoint candidate, not proof that content is readable. A `404`, connection error, or 5xx response is not counted as exposed. Responses matching the randomized missing-path baseline are marked `SOFT_404`.

## Short-option note

`-h` is reserved for security-header checks. Use `--help` or `-?` for parser help, and `-h2` or `--help2` for extended examples.
