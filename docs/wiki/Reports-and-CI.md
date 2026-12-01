# Reports and CI

## Output formats

When `--output` is omitted, the scanner writes HTML, JSON, TXT, and CSV files under `--report-dir` (the current directory by default). When `--output FILE` is supplied, the extension selects one format:

| Extension | Use |
| --- | --- |
| `.html` | Self-contained dark report for human review. |
| `.json` | Structured scan bundle for automation. |
| `.txt` or `.log` | Compact text report for terminals and ticket attachments. |
| `.csv` | Row-oriented result export. |
| `.sarif` | SARIF 2.1.0 for code-scanning and security workflows. |

Use `--sarif FILE` to save SARIF alongside the normal reports. SARIF findings use masked URLs, messages, and properties.

## Risk and exit behavior

The report includes a 0–100 risk score, rating, recommendation, and an explainable breakdown covering exposures, secrets, headers, TLS, DNS, and operational signals. Exit codes are:

- `0` for a clean selected scan.
- `1` for findings or a CI threshold failure.
- `2` for invalid input, an interrupted run, or an operational failure.

A scan can have informational or missing-header observations without being a file exposure. Review the full report rather than relying only on the exit code.

## SARIF in GitHub Actions

A minimal authorized workflow step is:

```yaml
- name: Scan authorized staging target
  run: |
    set +e
    python backup_finder_v2.py \
      --target https://staging.example \
      --mode standard \
      --ci \
      --sarif artifacts/backup-finder.sarif \
      --no-progress
    status=$?
    set -e
    test "$status" -le 1

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: artifacts/backup-finder.sarif
```

Keep target authorization and any required network access inside the workflow's security boundary. Do not put credentials in command-line arguments or reports.

## History and comparison

`--history` stores bounded snapshots and identifies new, resolved, and changed exposures. `--resume` uses a target-specific checkpoint after an interrupted run. `--compare` runs a second authorized target and reports status, severity, content-hash, and exposure differences without copying full bodies.

## Webhooks and artifacts

`--webhook` sends only a masked summary containing the target, risk score, exposure count, and secret count. Report files, history, checkpoints, screenshots, and nmap exports should be treated as confidential assessment artifacts.
