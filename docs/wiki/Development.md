# Development

## Local checks

Create the disposable development environment and run the same checks used by CI:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-core.txt
python -m pip install pylint ruff build

python -m py_compile backup_finder.py backup_finder_v2.py generate_logo.py test_scan.py
python -m unittest test_scan.py -q
pylint backup_finder_v2.py test_scan.py \
  --disable=all \
  --enable=syntax-error,undefined-variable,import-error
ruff check backup_finder.py backup_finder_v2.py generate_logo.py test_scan.py --select E9,F
git diff --check
```

The suite includes deterministic mock tests and an opt-in local HTTP integration test. Network-dependent tests must remain disabled by default.

## Package validation

```bash
python -m build --wheel --sdist
python -m pip install --no-deps --force-reinstall dist/*.whl
backup-finder --version
```

Build outputs are ignored by Git. Do not commit generated reports, logs, checkpoints, screenshots, or distribution artifacts unless a release process explicitly requires them.

## Docker

The Dockerfile builds a non-root Kali-based image with core dependencies and `/data` as the artifact volume:

```bash
docker build -t backup-file-finder:2.0 .
docker run --rm backup-file-finder:2.0 --help
```

Optional dependencies can be installed with `--build-arg INSTALL_OPTIONAL=1`; browser binaries are intentionally left to a derived image.

## Contribution guidelines

- Keep network behavior read-only, bounded, and explicit.
- Preserve masking in new serializers, logs, errors, and webhook payloads.
- Add a regression test for each security or validation change.
- Keep Python 3.9 compatibility.
- Update the README and changelog when CLI or report behavior changes.
- Run formatting, lint, unit tests, package build, and `git diff --check` before opening a pull request.

## Release checklist

1. Run the full local validation commands.
2. Build wheel and source archive.
3. Verify `backup-finder --version` in a clean environment.
4. Review report samples for secret and URL redaction.
5. Confirm CI matrix, report smoke, package, and Docker jobs pass.
6. Publish release notes with limitations and authorization guidance.
