# Changelog

## 2.0.0 — production hardening

- Added bounded, categorized backup/config/VCS/cloud/API wordlists with quick-mode
  family sampling and safe custom-wordlist limits.
- Added aggregate request throttling, retry/backoff and `Retry-After` handling,
  explicit timeout/body bounds, TLS verification controls, atomic local artifacts,
  checkpoint validation, and non-root container packaging.
- Added randomized soft-404 baselines, cross-origin redirect reporting, improved
  technology/WAF/TLS/DNS observations, legacy TLS scoring, and read-only WAF probes.
- Expanded masked secret detection and made URLs, headers, errors, history,
  webhooks, terminal output, and reports privacy-safe.
- Added explainable risk breakdowns, richer HTML/JSON/text/CSV reports, masked
  SARIF 2.1.0 output for code-scanning workflows, comparison changes, bounded
  history, and configurable report/checkpoint paths.
- Added Python 3.9+ packaging metadata, core/optional dependency tiers, Python
  matrix CI, local report smoke tests, package builds, and Docker validation.
