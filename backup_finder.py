#!/usr/bin/env python3
"""Backup File Finder.

Author: Mr. Dinesh Patro
Version: 1.0
Description: A concurrent, defensive scanner for exposed backup and
             configuration filenames on an authorized web server.

This tool makes ordinary HTTP GET requests only.  Use it exclusively against
systems that you own or have explicit permission to assess.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import logging
import re
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

try:
    import requests
    from requests import Response
    from requests.exceptions import ConnectionError as RequestsConnectionError
    from requests.exceptions import RequestException, Timeout
except ImportError:  # pragma: no cover - exercised only on an unprepared host
    requests = None  # type: ignore[assignment]
    Response = object  # type: ignore[assignment,misc]
    RequestsConnectionError = ConnectionError  # type: ignore[assignment,misc]
    RequestException = Exception  # type: ignore[assignment,misc]
    Timeout = TimeoutError  # type: ignore[assignment,misc]

try:
    from colorama import Fore, Style, init as colorama_init
except ImportError:  # Keep --help and input validation usable before installation.
    class _NoColor:
        """Small fallback that keeps output readable without colorama."""

        BLACK = BLUE = CYAN = GREEN = MAGENTA = RED = WHITE = YELLOW = ""
        RESET = RESET_ALL = BRIGHT = DIM = NORMAL = ""

    Fore = _NoColor()  # type: ignore[assignment]
    Style = _NoColor()  # type: ignore[assignment]

    def colorama_init(*args: object, **kwargs: object) -> None:
        """Fallback for systems where the optional colorama package is absent."""


# Requests carries urllib3, so warning suppression does not add a dependency.
if requests is not None:
    try:
        requests.packages.urllib3.disable_warnings(  # type: ignore[attr-defined]
            requests.packages.urllib3.exceptions.InsecureRequestWarning  # type: ignore[attr-defined]
        )
    except AttributeError:  # pragma: no cover - defensive for unusual requests builds
        pass


TOOL_NAME: str = "Backup File Finder"
VERSION: str = "1.0"
AUTHOR: str = "Mr. Dinesh Patro"
REQUEST_TIMEOUT: int = 5
DEFAULT_THREADS: int = 20
USER_AGENT: str = "BackupFinder/1.0 (Kali Linux Security Tool)"
EXPOSED_STATUSES: Tuple[int, ...] = (200, 301, 302, 401, 403)

LOGGER: logging.Logger = logging.getLogger("backup_finder")

BANNER: str = r"""┌─────────────────────────────────────────────────────────┐
│                                                         │
│ ██████╗ █████╗ ████████╗ ██████╗ ██████╗ █████╗         │
│ ██╔══██╗██╔══██╗╚══██══╝██╔═══██╗██╔═══██╗██╔══██╗     │
│ ██████╔╝███████║   ██║   ██║   ██║██║   ██║███████║     │
│ ██╔══██╗██╔══██║   ██║   ██║   ██║██║   ██║██╔══██║     │
│ ██║  ██║██║  ██║   ██║   ╚██████╔╝██████╔╝██║  ██║     │
│ ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═════╝ ╚═╝  ╚═╝     │
│                                                         │
│ ██████╗ ██╗███╗   ██╗██████╗ ███████╗██████╗           │
│ ██╔══██╗██║████╗  ██║██╔══██╗██╔════╝██╔══██╗          │
│ ██████╔╝██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝          │
│ ██╔══██╗██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗          │
│ ██║  ██║██║██║ ╚████║██████╔╝███████╗██║  ██║          │
│ ╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝          │
│                                                         │
│ [Backup File Finder v1.0 — Kali Linux Security Tool]   │
│                                                         │
└─────────────────────────────────────────────────────────┘"""

CREDIT_WIDTH: int = 60
CREDIT_LINES: Tuple[str, ...] = (
    "👤 Developed by : Mr. Dinesh Patro",
    "🐙 GitHub       : https://github.com/mrdineshpathro",
    "📸 Instagram    : https://www.instagram.com/mr_dineshpatro",
    "☕ Support      : buymeacoffee.com/mrdineshpatro",
)
CREDITS: str = "\n".join(
    [f"╔{'═' * CREDIT_WIDTH}╗", f"║{' ' * CREDIT_WIDTH}║"]
    + [f"║ {line.ljust(CREDIT_WIDTH - 2)} ║" for line in CREDIT_LINES]
    + [f"║{' ' * CREDIT_WIDTH}║", f"╚{'═' * CREDIT_WIDTH}╝"]
)


# The order is intentional: it makes terminal output and saved reports easy to
# compare between runs.
FILE_CATEGORIES: Dict[str, Tuple[str, ...]] = {
    "backup": (
        ".bak", ".old", ".backup", ".save", ".orig", ".dist", ".tmp", ".temp",
        ".swp", ".swo", ".swn", "~", ".swx", ".swy", ".swz", ".swa", ".swb",
        ".swc", ".swd", ".swe", ".swf", ".swg", ".swh", ".swi", ".swj",
        ".swk", ".swl", ".swm",
    ),
    "vcs": (
        ".git/HEAD", ".git/config", ".gitignore", ".svn/entries", ".svn/wc.db",
        ".hg/requires", ".git/packed-refs", ".git/refs/heads/master",
        ".git/refs/heads/main",
    ),
    "config": (
        ".env", ".env.local", ".env.production", ".env.backup", ".config", ".ini",
        ".conf", ".cfg", ".yml", ".yaml", ".json", ".properties", ".xml",
        ".secret", ".credentials", ".key", ".pem", ".ssh/id_rsa", ".ssh/config",
        ".aws/credentials", "wp-config.php.bak", "config.php.bak", "settings.py.bak",
        "database.yml.bak", ".htaccess.bak", ".htaccess.old",
    ),
    "os": (
        ".DS_Store", "Thumbs.db", "desktop.ini", ".idea/", ".vscode/", ".viminfo",
        ".bash_history", ".bashrc.bak", ".zsh_history",
    ),
    "web": (
        "web.config.bak", "web.config.old", "index.html.bak", "index.php.bak",
        "index.html.old", "index.php.old", "robots.txt.bak", "sitemap.xml.bak",
        ".well-known/security.txt",
    ),
}


@dataclass(frozen=True)
class ScanTarget:
    """One relative path and its category."""

    filename: str
    category: str


@dataclass
class ScanResult:
    """The observable result of one HTTP request."""

    filename: str
    category: str
    status_code: Optional[int]
    content_length: int
    content_type: str
    response_time_ms: float
    exposed: bool
    error: Optional[str] = None
    url: str = ""


class TargetValidationError(ValueError):
    """Raised when a supplied target is not an HTTP or HTTPS URL."""


def build_parser() -> argparse.ArgumentParser:
    """Build and return the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="backup_finder.py",
        description=(
            "Find exposed backup and configuration filenames on an authorized "
            "web server. HTTP status codes 200, 301, 302, 401 and 403 are "
            "reported as exposed."
        ),
        epilog="Only scan systems you own or have explicit permission to test.",
    )
    parser.add_argument(
        "target_positional",
        nargs="?",
        metavar="TARGET",
        help="target URL or IP address, for example http://target.com or 192.168.1.100",
    )
    parser.add_argument(
        "-t", "--target", dest="target_option", metavar="URL",
        help="target URL or IP address (alternative to the positional TARGET)",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="save a text report, or an HTML report when FILE ends in .html/.htm",
    )
    parser.add_argument(
        "-c", "--category", choices=tuple(FILE_CATEGORIES),
        help="scan only one category: backup, vcs, config, os or web",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="show every response including 404s and write DEBUG output to backup_finder_debug.log",
    )
    parser.add_argument(
        "-T", "--threads", type=positive_integer, default=DEFAULT_THREADS,
        metavar="N", help=f"number of concurrent workers (default: {DEFAULT_THREADS})",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}",
    )
    return parser


def positive_integer(value: str) -> int:
    """Parse a positive integer for argparse."""
    try:
        parsed: int = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def normalize_target(raw_target: str) -> str:
    """Validate a target and return a normalized base URL ending in ``/``.

    Bare hostnames and IPv4 addresses are treated as HTTP targets.  The
    scanner intentionally supports private and loopback addresses because it
    is useful for authorized lab and internal assessments.
    """
    target: str = raw_target.strip()
    if not target:
        raise TargetValidationError("target cannot be empty")

    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", target):
        # A bare IPv6 literal needs brackets before urlparse can read it.
        if target.count(":") >= 2 and not target.startswith("["):
            target = f"http://[{target}]"
        else:
            target = f"http://{target}"

    try:
        parsed = urlparse(target)
        scheme: str = parsed.scheme.lower()
        hostname: Optional[str] = parsed.hostname
        # Accessing .port performs useful validation for malformed ports.
        _port: Optional[int] = parsed.port
    except ValueError as exc:
        raise TargetValidationError(f"invalid target URL: {exc}") from exc

    if scheme not in {"http", "https"}:
        raise TargetValidationError("only http:// and https:// targets are supported")
    if not parsed.netloc or hostname is None:
        raise TargetValidationError("target must include a hostname or IP address")
    if parsed.username is not None or parsed.password is not None:
        raise TargetValidationError("URLs containing username or password are not supported")
    if any(character.isspace() for character in target):
        raise TargetValidationError("target cannot contain whitespace")

    # Validate IP literals when applicable while allowing normal DNS names and
    # lab hostnames such as "web-server".
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if not re.match(r"^[A-Za-z0-9_.-]+$", hostname):
            raise TargetValidationError("hostname contains unsupported characters")

    # A target path is allowed (for example https://host/application/). Query
    # strings and fragments do not identify a directory to scan, so omit them.
    clean_path: str = parsed.path or "/"
    if not clean_path.endswith("/"):
        clean_path += "/"
    normalized: str = urlunparse((scheme, parsed.netloc, clean_path, "", "", ""))
    return normalized


def selected_targets(category: Optional[str]) -> List[ScanTarget]:
    """Return the requested file list, preserving category order."""
    categories: Iterable[str] = (category,) if category else FILE_CATEGORIES.keys()
    targets: List[ScanTarget] = []
    for selected_category in categories:
        for filename in FILE_CATEGORIES[selected_category]:
            targets.append(ScanTarget(filename=filename, category=selected_category))
    return targets


def configure_logging(verbose: bool) -> None:
    """Configure INFO console logging and optional DEBUG file logging."""
    LOGGER.setLevel(logging.DEBUG)
    LOGGER.propagate = False
    for handler in list(LOGGER.handlers):
        LOGGER.removeHandler(handler)
        handler.close()

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    LOGGER.addHandler(console_handler)

    if verbose:
        try:
            file_handler = logging.FileHandler(
                "backup_finder_debug.log", mode="w", encoding="utf-8"
            )
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(threadName)s %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            ))
            LOGGER.addHandler(file_handler)
            LOGGER.info("Debug logging enabled: backup_finder_debug.log")
        except OSError as exc:
            LOGGER.warning("Could not create debug log: %s", exc)


def print_banner() -> None:
    """Print the cyan banner and author credits."""
    print(Fore.CYAN + BANNER + Style.RESET_ALL)
    print(Fore.YELLOW + CREDITS + Style.RESET_ALL)


def request_url(base_url: str, filename: str) -> str:
    """Build a URL for a relative scan path without losing the base path."""
    return urljoin(base_url, filename)


def is_exposed_status(status_code: Optional[int]) -> bool:
    """Return whether a response code meets the tool's exposure policy."""
    return status_code in EXPOSED_STATUSES


def failed_result(
    target: ScanTarget, url: str, started: float, message: str,
) -> ScanResult:
    """Create a result for a timeout, connection, or worker failure."""
    elapsed_ms: float = (time.perf_counter() - started) * 1000
    LOGGER.debug("GET %s -> %s", url, message)
    return ScanResult(
        filename=target.filename, category=target.category, status_code=None,
        content_length=0, content_type="", response_time_ms=elapsed_ms,
        exposed=False, error=message, url=url,
    )


def scan_one(base_url: str, target: ScanTarget) -> ScanResult:
    """GET one path and convert the response or network error to a result."""
    url: str = request_url(base_url, target.filename)
    started: float = time.perf_counter()
    if requests is None:
        return failed_result(target, url, started, "requests is not installed")
    try:
        response: Response = requests.get(  # type: ignore[union-attr]
            url, headers={"User-Agent": USER_AGENT}, timeout=REQUEST_TIMEOUT,
            verify=False, allow_redirects=False,
        )
        try:
            content_length: int = len(response.content)
            content_type: str = response.headers.get("Content-Type", "")
            status_code: int = response.status_code
        finally:
            response.close()
        elapsed_ms: float = (time.perf_counter() - started) * 1000
        exposed: bool = is_exposed_status(status_code)
        LOGGER.debug(
            "GET %s -> %s, %d bytes, %.2f ms%s", url, status_code,
            content_length, elapsed_ms, " [EXPOSED]" if exposed else "",
        )
        return ScanResult(
            filename=target.filename, category=target.category,
            status_code=status_code, content_length=content_length,
            content_type=content_type, response_time_ms=elapsed_ms,
            exposed=exposed, url=url,
        )
    except Timeout as exc:
        return failed_result(target, url, started, f"timeout after {REQUEST_TIMEOUT}s: {exc}")
    except RequestsConnectionError as exc:
        return failed_result(target, url, started, f"connection error: {exc}")
    except RequestException as exc:
        return failed_result(target, url, started, f"request error: {exc}")
    except Exception as exc:  # Do not let one malformed response stop a scan.
        LOGGER.debug("Unexpected error for %s", url, exc_info=True)
        return failed_result(target, url, started, f"unexpected error: {exc}")


def render_progress(completed: int, total: int, started: float, force: bool = False) -> None:
    """Render a compact progress bar suitable for a Kali terminal."""
    if total <= 0:
        return
    width: int = 20
    ratio: float = min(1.0, completed / total)
    filled: int = int(width * ratio)
    bar: str = "█" * filled + "░" * (width - filled)
    elapsed: float = time.perf_counter() - started
    line: str = f"[{bar}] {completed}/{total} files — {elapsed:.1f}s"

    if sys.stdout.isatty():
        sys.stdout.write("\r" + Fore.CYAN + line + Style.RESET_ALL)
        sys.stdout.flush()
        if completed >= total:
            sys.stdout.write("\n")
    elif force or completed == total or completed % max(1, total // 20) == 0:
        print(line)


def error_result_for_future(target: ScanTarget, exc: BaseException, base_url: str) -> ScanResult:
    """Convert an executor-level failure into a printable result."""
    return failed_result(
        target, request_url(base_url, target.filename), time.perf_counter(),
        f"worker error: {exc}",
    )


def scan_targets(base_url: str, targets: Sequence[ScanTarget], threads: int) -> List[ScanResult]:
    """Scan all targets concurrently and return results in input order."""
    total: int = len(targets)
    started: float = time.perf_counter()
    results_by_name: Dict[str, ScanResult] = {}
    future_targets: Dict[Future[ScanResult], ScanTarget] = {}
    executor = ThreadPoolExecutor(max_workers=threads, thread_name_prefix="backup-scan")

    try:
        for target in targets:
            future: Future[ScanResult] = executor.submit(scan_one, base_url, target)
            future_targets[future] = target

        completed: int = 0
        render_progress(0, total, started, force=True)
        for future in as_completed(future_targets):
            target = future_targets[future]
            try:
                result: ScanResult = future.result()
            except Exception as exc:  # scan_one normally handles all request errors
                result = error_result_for_future(target, exc, base_url)
            results_by_name[target.filename] = result
            completed += 1
            render_progress(completed, total, started)
    except KeyboardInterrupt:
        LOGGER.warning("Scan interrupted; cancelling pending requests.")
        for future in future_targets:
            future.cancel()
        raise
    finally:
        # wait=True keeps the process from leaving background request threads
        # alive and is compatible with Python 3.8 (no cancel_futures argument).
        executor.shutdown(wait=True)

    return [results_by_name[target.filename] for target in targets]


def format_size(size: int) -> str:
    """Format a byte count for a compact terminal or text report."""
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    return f"{size / (1024 * 1024 * 1024):.1f} GB"


def result_status_text(result: ScanResult) -> str:
    """Return the uncolored status label used by the terminal table."""
    if result.error:
        return "⚠ ERROR"
    if result.exposed:
        return "🔴 EXPOSED"
    return "🟢 CLEAN"


def colored_status(result: ScanResult, padded: str) -> str:
    """Color one already-padded status cell without affecting table widths."""
    if result.error:
        return Fore.YELLOW + padded + Style.RESET_ALL
    if result.exposed:
        return Fore.RED + padded + Style.RESET_ALL
    return Fore.GREEN + padded + Style.RESET_ALL


def table_border(widths: Sequence[int], left: str, middle: str, right: str) -> str:
    """Build one Unicode table border."""
    return left + middle.join("─" * (width + 2) for width in widths) + right


def terminal_table(results: Sequence[ScanResult], verbose: bool) -> str:
    """Create the colored results table, hiding 404s unless verbose is set."""
    visible: List[ScanResult] = [
        result for result in results if verbose or result.status_code != 404
    ]
    if not visible:
        return Fore.YELLOW + "No reportable responses. Use -v to show 404 results." + Style.RESET_ALL

    headers: List[str] = ["STATUS", "FILENAME", "CODE", "SIZE", "TIME"]
    raw_rows: List[List[str]] = []
    for result in visible:
        code: str = str(result.status_code) if result.status_code is not None else "ERR"
        raw_rows.append([
            result_status_text(result),
            result.filename,
            code,
            format_size(result.content_length),
            f"{result.response_time_ms:.0f}ms",
        ])

    widths: List[int] = [len(header) for header in headers]
    for row in raw_rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    lines: List[str] = [table_border(widths, "┌", "┬", "┐")]
    header_cells: List[str] = [f" {header.ljust(widths[index])} " for index, header in enumerate(headers)]
    lines.append("│" + "│".join(header_cells) + "│")
    lines.append(table_border(widths, "├", "┼", "┤"))
    for result, row in zip(visible, raw_rows):
        cells: List[str] = []
        for index, cell in enumerate(row):
            padded: str = f" {cell.ljust(widths[index])} "
            cells.append(colored_status(result, padded) if index == 0 else padded)
        lines.append("│" + "│".join(cells) + "│")
    lines.append(table_border(widths, "└", "┴", "┘"))
    return "\n".join(lines)


def severity_for(result: ScanResult) -> str:
    """Assign a practical severity based on the path category and filename."""
    filename: str = result.filename.lower()
    if result.category == "vcs":
        if filename.startswith((".git/", ".svn/", ".hg/")):
            return "CRITICAL"
        return "HIGH"
    if result.category == "config":
        critical_markers: Tuple[str, ...] = (
            ".env", ".aws/credentials", ".ssh/id_rsa", ".credentials", ".secret",
            ".key", ".pem",
        )
        if filename.startswith(critical_markers) or filename in {".ssh/config"}:
            return "CRITICAL"
        return "HIGH"
    if result.category in {"backup", "web"}:
        if filename == ".well-known/security.txt":
            return "LOW"
        return "HIGH"
    return "LOW"


def risk_rating(results: Sequence[ScanResult]) -> str:
    """Return LOW, MEDIUM, HIGH or CRITICAL for the exposed findings."""
    scores: Dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    highest: int = 0
    for result in results:
        if result.exposed:
            highest = max(highest, scores[severity_for(result)])
    for label, score in scores.items():
        if score == highest:
            return label
    return "LOW"


def exposed_results(results: Sequence[ScanResult]) -> List[ScanResult]:
    """Return exposed results in severity-descending, scan-order order."""
    scores: Dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    return sorted(
        (result for result in results if result.exposed),
        key=lambda result: -scores[severity_for(result)],
    )


def summary_lines(results: Sequence[ScanResult]) -> List[str]:
    """Build plain-text summary lines shared by terminal and text reports."""
    total: int = len(results)
    exposed: List[ScanResult] = exposed_results(results)
    critical: int = sum(1 for result in exposed if severity_for(result) == "CRITICAL")
    errors: int = sum(1 for result in results if result.error)
    clean: int = total - len(exposed) - errors
    lines: List[str] = [
        "FINAL SUMMARY",
        "─────────────",
        f"Total files scanned : {total}",
        f"Total EXPOSED      : {len(exposed)}",
        f"Critical findings  : {critical}",
        f"Total CLEAN        : {clean}",
        f"Request errors     : {errors}",
        f"Risk rating        : {risk_rating(results)}",
        "",
        "Exposed files and severity:",
    ]
    if exposed:
        for result in exposed:
            code: str = str(result.status_code) if result.status_code is not None else "ERR"
            lines.append(
                f"  - {result.filename} [{severity_for(result)}] "
                f"HTTP {code}, {format_size(result.content_length)}"
            )
    else:
        lines.append("  None")
    return lines


def print_summary(results: Sequence[ScanResult]) -> None:
    """Print the final colored summary and author credit line."""
    lines: List[str] = summary_lines(results)
    for line in lines:
        if line.startswith("Risk rating"):
            rating: str = line.split(":", 1)[1].strip()
            color = {
                "LOW": Fore.GREEN,
                "MEDIUM": Fore.YELLOW,
                "HIGH": Fore.RED,
                "CRITICAL": Fore.RED + Style.BRIGHT,
            }.get(rating, Fore.YELLOW)
            print(color + line + Style.RESET_ALL)
        elif line.startswith("  - "):
            if "[CRITICAL]" in line:
                print(Fore.RED + Style.BRIGHT + line + Style.RESET_ALL)
            elif "[HIGH]" in line:
                print(Fore.RED + line + Style.RESET_ALL)
            elif "[MEDIUM]" in line:
                print(Fore.YELLOW + line + Style.RESET_ALL)
            else:
                print(Fore.GREEN + line + Style.RESET_ALL)
        elif line.startswith("FINAL SUMMARY"):
            print(Fore.CYAN + line + Style.RESET_ALL)
        else:
            print(line)
    print()
    print(Fore.CYAN + "© Mr. Dinesh Patro | github.com/mrdineshpathro |" + Style.RESET_ALL)
    print(Fore.CYAN + "instagram.com/mr_dineshpatro | buymeacoffee.com/mrdineshpatro" + Style.RESET_ALL)


def report_rows(results: Sequence[ScanResult]) -> List[List[str]]:
    """Return complete, uncolored rows for saved reports."""
    rows: List[List[str]] = []
    for result in results:
        code: str = str(result.status_code) if result.status_code is not None else "ERROR"
        rows.append([
            "ERROR" if result.error else ("EXPOSED" if result.exposed else "CLEAN"),
            result.category,
            result.filename,
            code,
            format_size(result.content_length),
            result.content_type or "—",
            f"{result.response_time_ms:.2f} ms",
            result.error or "",
        ])
    return rows


def report_metadata(target: str, category: Optional[str], threads: int) -> str:
    """Return common report metadata."""
    generated: str = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return (
        f"Target: {target}\n"
        f"Category: {category or 'all'}\n"
        f"Workers: {threads}\n"
        f"Generated (UTC): {generated}\n"
        f"User-Agent: {USER_AGENT}"
    )


def text_report(
    target: str,
    results: Sequence[ScanResult],
    category: Optional[str],
    threads: int,
) -> str:
    """Create a complete plain-text report, including content type."""
    lines: List[str] = [
        TOOL_NAME.upper(),
        "=" * len(TOOL_NAME),
        "",
        report_metadata(target, category, threads),
        "",
        "RESULTS",
        "-------",
        "STATUS | CATEGORY | FILENAME | CODE | SIZE | CONTENT-TYPE | TIME | ERROR",
    ]
    for row in report_rows(results):
        lines.append(" | ".join(row))
    lines.extend(["", *summary_lines(results), "", "© Mr. Dinesh Patro | github.com/mrdineshpathro |",
                  "instagram.com/mr_dineshpatro | buymeacoffee.com/mrdineshpatro"])
    return "\n".join(lines) + "\n"


def html_report(
    target: str,
    results: Sequence[ScanResult],
    category: Optional[str],
    threads: int,
) -> str:
    """Create a self-contained HTML report with escaped user-controlled data."""
    rows: List[str] = []
    for row in report_rows(results):
        status_class: str = row[0].lower()
        cells: str = "".join(f"<td>{html.escape(cell)}</td>" for cell in row)
        rows.append(f'<tr class="{status_class}">{cells}</tr>')
    summary: str = "\n".join(summary_lines(results))
    metadata: str = html.escape(report_metadata(target, category, threads)).replace("\n", "<br>")
    risk: str = html.escape(risk_rating(results))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Backup File Finder report</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin: 2rem; background: #111827; color: #e5e7eb; font-family: system-ui, sans-serif; }}
h1, h2 {{ color: #00d4ff; }}
.meta {{ background: #1f2937; border-left: 4px solid #00d4ff; padding: 1rem; line-height: 1.7; }}
.risk {{ color: #ffcc00; font-weight: 700; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; font-size: .92rem; }}
th, td {{ border: 1px solid #374151; padding: .55rem; text-align: left; vertical-align: top; }}
th {{ background: #243047; color: #00d4ff; }}
tr.exposed td:first-child {{ color: #ff4444; font-weight: 700; }}
tr.clean td:first-child {{ color: #00ff88; }}
tr.error td:first-child {{ color: #ffcc00; }}
pre {{ white-space: pre-wrap; background: #0b1220; padding: 1rem; border-radius: .35rem; }}
footer {{ margin-top: 2rem; color: #9ca3af; }}
</style>
</head>
<body>
<h1>Backup File Finder report</h1>
<div class="meta">{metadata}</div>
<h2>Risk rating: <span class="risk">{risk}</span></h2>
<table>
<thead><tr><th>Status</th><th>Category</th><th>Filename</th><th>Code</th><th>Size</th><th>Content-Type</th><th>Time</th><th>Error</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
<h2>Summary</h2>
<pre>{html.escape(summary)}</pre>
<footer>© Mr. Dinesh Patro | github.com/mrdineshpathro | instagram.com/mr_dineshpatro | buymeacoffee.com/mrdineshpathro</footer>
</body>
</html>
"""


def save_report(
    output_path: str,
    target: str,
    results: Sequence[ScanResult],
    category: Optional[str],
    threads: int,
) -> None:
    """Write a text or HTML report based on the output file extension."""
    path = Path(output_path).expanduser()
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() in {".html", ".htm"}:
        content: str = html_report(target, results, category, threads)
    else:
        content = text_report(target, results, category, threads)
    path.write_text(content, encoding="utf-8")
    LOGGER.info("Report saved to %s", path)


def resolve_target_argument(args: argparse.Namespace) -> str:
    """Resolve the positional, option, or interactive target."""
    if args.target_positional and args.target_option:
        raise TargetValidationError("provide a target once, not both positionally and with --target")
    supplied: Optional[str] = args.target_option or args.target_positional
    if supplied is None:
        try:
            supplied = input(Fore.CYAN + "Enter target URL or IP: " + Style.RESET_ALL).strip()
        except (EOFError, KeyboardInterrupt) as exc:
            raise TargetValidationError("no target supplied") from exc
    if not supplied:
        raise TargetValidationError("no target supplied")
    return supplied


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    colorama_init(autoreset=False)
    print_banner()

    try:
        raw_target: str = resolve_target_argument(args)
        target: str = normalize_target(raw_target)
    except TargetValidationError as exc:
        print(Fore.RED + f"Error: {exc}" + Style.RESET_ALL, file=sys.stderr)
        return 2

    configure_logging(args.verbose)
    if requests is None:
        print(
            Fore.RED + "Error: the 'requests' package is required. "
            "Install it with: python3 -m pip install requests" + Style.RESET_ALL,
            file=sys.stderr,
        )
        return 1

    targets: List[ScanTarget] = selected_targets(args.category)
    category_text: str = args.category or "all categories"
    print(Fore.CYAN + f"\nScanning {target} ({category_text}, {len(targets)} files) ..." + Style.RESET_ALL)
    LOGGER.info("Starting scan of %s with %d workers", target, args.threads)
    LOGGER.debug("Selected targets: %s", ", ".join(item.filename for item in targets))

    try:
        results: List[ScanResult] = scan_targets(target, targets, args.threads)
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\nScan cancelled by user." + Style.RESET_ALL, file=sys.stderr)
        return 130

    print()
    print(terminal_table(results, args.verbose))
    if not args.verbose:
        print(Fore.YELLOW + "\n404 responses are hidden; use -v to display all responses." + Style.RESET_ALL)
    print()
    print_summary(results)

    if args.output:
        try:
            save_report(args.output, target, results, args.category, args.threads)
        except OSError as exc:
            print(Fore.RED + f"Error writing report: {exc}" + Style.RESET_ALL, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\nInterrupted." + Style.RESET_ALL, file=sys.stderr)
        raise SystemExit(130)
