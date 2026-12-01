#!/usr/bin/env python3
# MIT License
# Copyright (c) 2026 Mr. Dinesh Patro
"""Backup File Finder v2.0.

Author: Mr. Dinesh Patro
GitHub: https://github.com/mrdineshpathro
License: MIT

An authorized web-server assessment utility that checks for exposed backup
files, source-control metadata, configuration files, cloud credentials,
secrets, sensitive endpoints, missing security headers, and basic TLS/DNS
security issues.  The scanner uses ordinary HTTP requests and intentionally
never attempts destructive actions or credential use.

Only scan systems you own or have explicit permission to assess.  A 401, 403,
or 405 response is reported as a suspicious/exposed path because it tells an
assessor that the endpoint exists or is being handled by the server; it does
not mean that the contents are readable.
"""

from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import html
import http.client
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

try:
    import requests
    from requests import Response, Session
    from requests.adapters import HTTPAdapter
    from requests.exceptions import ConnectionError as RequestsConnectionError
    from requests.exceptions import RequestException, SSLError, Timeout
except ImportError:  # pragma: no cover - useful error is emitted by main()
    requests = None  # type: ignore[assignment]
    Response = Any  # type: ignore[assignment,misc]
    Session = Any  # type: ignore[assignment,misc]
    HTTPAdapter = Any  # type: ignore[assignment,misc]
    RequestsConnectionError = ConnectionError  # type: ignore[assignment,misc]
    RequestException = Exception  # type: ignore[assignment,misc]
    SSLError = Exception  # type: ignore[assignment,misc]
    Timeout = TimeoutError  # type: ignore[assignment,misc]

try:
    import urllib3
except ImportError:  # pragma: no cover - requests normally installs urllib3
    urllib3 = None  # type: ignore[assignment]

try:
    from tabulate import tabulate as _tabulate
except ImportError:  # pragma: no cover - fallback is built in
    _tabulate = None

try:
    from tqdm import tqdm as _tqdm
except ImportError:  # pragma: no cover - fallback is built in
    _tqdm = None

try:
    from colorama import Fore, Style, init as colorama_init
except ImportError:  # pragma: no cover - fallback is built in
    class _NoColor:
        """No-op color constants for minimal installations."""

        BLACK = BLUE = CYAN = GREEN = MAGENTA = RED = WHITE = YELLOW = ""
        RESET = RESET_ALL = BRIGHT = DIM = NORMAL = ""

    Fore = _NoColor()  # type: ignore[assignment]
    Style = _NoColor()  # type: ignore[assignment]

    def colorama_init(*args: Any, **kwargs: Any) -> None:
        """Keep the scanner usable when colorama is not installed."""


try:
    from rich.console import Console as RichConsole
    from rich.panel import Panel as RichPanel
    from rich.table import Table as RichTable
    from rich.text import Text as RichText
    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    RichConsole = None  # type: ignore[assignment,misc]
    RichPanel = None  # type: ignore[assignment,misc]
    RichTable = None  # type: ignore[assignment,misc]
    RichText = None  # type: ignore[assignment,misc]
    RICH_AVAILABLE = False

try:
    import dnslib
    DNSLIB_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    dnslib = None  # type: ignore[assignment]
    DNSLIB_AVAILABLE = False


# ─── CONSTANTS ──────────────────────────────────────────────────────────────

TOOL_NAME: str = "Backup File Finder"
VERSION: str = "2.0"
AUTHOR: str = "Mr. Dinesh Patro"
GITHUB_URL: str = "https://github.com/mrdineshpathro"
INSTAGRAM_URL: str = "https://www.instagram.com/mr_dineshpatro"
SUPPORT_URL: str = "buymeacoffee.com/mrdineshpathro"
DEFAULT_USER_AGENT: str = "BackupFinder/2.0 (Kali Linux; Security Audit)"
DEFAULT_THREADS: int = 25
REQUEST_TIMEOUT: Tuple[float, float] = (10.0, 15.0)
MAX_BODY_CAPTURE: int = 2_000_000
CONTENT_ANALYSIS_BYTES: int = 2_000
MIN_BODY_CAPTURE: int = CONTENT_ANALYSIS_BYTES
MAX_WAF_PROBES: int = 3
MAX_WORDLIST_ENTRIES: int = 10_000
MAX_PATH_LENGTH: int = 2_048
MAX_TARGETS: int = 500
MAX_HISTORY_SNAPSHOTS: int = 50
HISTORY_FILE: str = ".bff_history.json"
CHECKPOINT_PREFIX: str = ".bff_checkpoint_"
LOG_FILE: str = "bff_v2.log"

EXPOSED_STATUSES: Tuple[int, ...] = (200, 201, 204, 301, 302, 401, 403, 405)
SUSPICIOUS_STATUSES: Tuple[int, ...] = (403, 405)
RETRY_STATUSES: Tuple[int, ...] = (429, 500, 501, 502, 503, 504, 505, 507, 508, 509, 510, 511)

MODE_LIMITS: Dict[str, int] = {
    "quick": 50,
    "standard": 200,
    "deep": 500,
    "full": 1_100,
}
MODE_THREADS: Dict[str, int] = {
    "quick": 10,
    "standard": 25,
    "deep": 40,
    "full": 50,
}

BANNER: str = r"""  ██████╗  █████╗ ████████╗ ██████╗  ██████╗  █████╗
  ██╔══██╗██╔══██╗╚══██══╝██╔═══██╗██╔═══██╗██╔══██╗
  ██████╔╝███████║   ██║   ██║   ██║██║   ██║███████║
  ██╔══██╗██╔══██║   ██║   ██║   ██║██║   ██║██╔══██║
  ██║  ██║██║  ██║   ██║   ╚██████╝██████╔╝██║  ██║
  ╚═╝  ╚═╝═╝  ╚═╝   ╚═╝    ╚═════╝  ╚═════╝ ╚═╝  ╚═╝
  ██████╗ ██╗██████╗ ██╗   ██╗██████╗ ██╗  ██╗
  ██╔══██╗██║██╔══██╗██║   ██║██╔══██╗██║  ██║
  ██████╔╝██║██████╔╝██║   ██║██████╔╝███████║
  ██╔══██╗██║██╔══██╗╚██╗ ██╔╝██══██╗██╔══██║
  ██║  ██║██║██║  ██║ ╚████╔╝ ██║  ██║██║  ██║
  ╚═╝  ╚═╝═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═╝

  [Backup File Finder v2.0 — Advanced Security Scanner]
  [Kali Linux | Mr. Dinesh Patro]"""

CREDITS: str = """  👤  Developed by : Mr. Dinesh Patro
  🐙  GitHub       : https://github.com/mrdineshpathro
  📸  Instagram    : https://www.instagram.com/mr_dineshpatro
  ☕  Support      : buymeacoffee.com/mrdineshpatro"""

EXTENDED_HELP: str = """
Backup File Finder v2.0 — examples and operational notes

Examples:
  python3 backup_finder_v2.py -t https://example.test -m quick
  python3 backup_finder_v2.py -t https://example.test -m deep -n -a -s
  python3 backup_finder_v2.py -t https://example.test -c secrets -o report.json
  cat targets.txt | python3 backup_finder_v2.py --json-stdin -m quick -q
  python3 backup_finder_v2.py -t https://example.test --resume -H
  python3 backup_finder_v2.py -t https://example.test --verify-tls --no-waf-bypass --no-soft-404
  python3 backup_finder_v2.py -t https://example.test --report-dir reports --history-file reports/history.json

Modes:
  quick     50 common paths, 10 workers, no DNS or header scan by default.
  standard  200 paths, 25 workers, security-header inspection enabled.
  deep      500 paths, 40 workers, DNS, headers, and API checks enabled.
  full      1000+ paths, 50 workers, every optional passive module enabled.

The short -h flag is reserved for --headers. Use --help or -? for parser help.
The scanner performs GET requests for files and bounded, non-destructive
inspection. WAF behavior probes use only HEAD, OPTIONS, TRACE, and harmless
header/encoding comparisons; state-changing methods are not sent. HTTPS
certificates are verified by default, and redirects are not followed across
origins. It never logs or reports complete credentials; secrets are masked.
Only assess assets for which you have authorization.
"""

LOGGER: logging.Logger = logging.getLogger("backup_finder_v2")
_THREAD_LOCAL: threading.local = threading.local()
_HISTORY_LOCK = threading.Lock()


# ─── WORDLISTS ───────────────────────────────────────────────────────────────
# These lists contain common defensive-assessment paths.  The deterministic
# expansion below brings the full mode above 1000 entries without shipping a
# giant opaque data file, while preserving the explicitly requested paths.

BACKUP_WORDS: Tuple[str, ...] = (
    ".bak", ".old", ".backup", ".save", ".orig", ".dist", ".tmp", ".temp",
    ".swp", ".swo", ".swn", ".swx", ".swy", ".swz", "~", ".swa", ".swb",
    ".swc", ".swd", ".swe", ".swf", ".swg", ".swh", ".swi", ".swj",
    ".swk", ".swl", ".swm", ".DS_Store", "Thumbs.db", "desktop.ini",
    ".nfs", ".nfs0000000000000001", ".viminfo", ".viminfo.tmp", ".emacs",
    ".emacs.d/", ".idea/workspace.xml", ".idea/misc.xml", ".idea/.name",
    ".vscode/settings.json", ".vscode/launch.json", ".project", ".classpath",
    ".settings/", ".buildpath", ".gitkeep", "*.bak", "*.old", "*.backup",
    "*.save", "*.orig", "*.dist", "*.swp", "*.swo", "*.swn", "*.swx",
    "*.swy", "*.swz", "*.tmp", "*.temp", "*.~*", "*.rej", "*.patch",
    "index.html.bak", "index.html.old", "index.html~", "index.php.bak",
    "index.php.old", "index.php~", "default.html.bak", "home.php.bak",
    "app.js.bak", "main.js.bak", "style.css.bak", "styles.css.old",
    "config.js.bak", "settings.json.bak", "package.json.bak", "composer.json.bak",
    "requirements.txt.bak", "Gemfile.lock.bak", "go.mod.bak", "Cargo.toml.bak",
    "Dockerfile.bak", "docker-compose.yml.bak", "Makefile.bak", "README.md.bak",
    "robots.txt.bak", "robots.txt.old", "sitemap.xml.bak", "sitemap.xml.old",
    "backup/", "backups/", "backup.zip", "backup.tar", "backup.tar.gz",
    "backup.tgz", "backup.rar", "backup.7z", "site.zip", "site.tar.gz",
    "www.zip", "public.zip", "release.zip", "archive.zip", "old.zip",
    "db.sql", "db.sql.gz", "db.sql.zip", "database.sql", "database.sql.gz",
    "database.sql.zip", "dump.sql", "dump.sql.gz", "dump.sql.zip", "data.sql",
    "export.sql", "production.sql", "staging.sql", "*.sql", "*.sql.gz",
    "*.sql.zip", "*.sql.bak", "*.db", "*.sqlite", "*.sqlite3", "*.db.bak",
    "*.mdb", "*.accdb", "error.log", "debug.log", "access.log", "app.log",
    "application.log", "server.log", "logs/", "log/", "tmp/", "temp/",
    "old/", "archive/", "_archive/", "copy/", "copies/", "bak/", "save/",
    "dist/", "build/", "release/", "staging/", "test/", "dev/", ".cache/",
)

VCS_WORDS: Tuple[str, ...] = (
    ".git/HEAD", ".git/config", ".git/refs/heads/master", ".git/refs/heads/main",
    ".git/refs/remotes/origin/HEAD", ".git/packed-refs", ".git/index",
    ".git/objects/", ".git/logs/HEAD", ".git/logs/refs/heads/main",
    ".gitignore", ".gitmodules", ".gitattributes", ".gitkeep", ".git/info/refs",
    ".svn/entries", ".svn/wc.db", ".svn/format", ".svn/pristine/", ".svn/text-base/",
    ".hg/requires", ".hg/dirstate", ".hg/cache/", ".hg/branch", ".hg/hgrc",
    ".bzr/branch/revision", ".bzr/repository/", ".bzr/branch/branch.conf",
    ".fossil", ".pijul/", "CVS/Entries", "RCS/", "SCCS/", ".cvs/",
)

CONFIG_WORDS: Tuple[str, ...] = (
    ".env", ".env.local", ".env.production", ".env.development", ".env.backup",
    ".env.old", ".env.staging", ".env.test", ".env.example", ".env.sample",
    ".env.defaults", ".config", ".ini", ".conf", ".cfg", ".yml", ".yaml",
    ".json", ".properties", ".xml", ".secret", ".secrets", ".credentials",
    ".key", ".pem", ".p12", ".pfx", ".crt", ".cer", ".der", ".csr",
    ".ssh/id_rsa", ".ssh/id_rsa.pub", ".ssh/id_ed25519", ".ssh/id_ecdsa",
    ".ssh/id_dsa", ".ssh/config", ".ssh/known_hosts", ".aws/credentials",
    ".aws/config", ".aws/cli/cache/", ".gcloud/application_default_credentials.json",
    ".azure/credentials", ".kube/config", ".docker/config.json", ".netrc",
    ".pgpass", ".my.cnf", ".npmrc", ".pypirc", ".terraform/terraform.tfstate",
    ".terraform/terraform.tfstate.backup", ".terraform.lock.hcl", "*.tfstate",
    "*.tfstate.backup", ".pulumi/pulumi.yaml", ".pulumi/.state/", ".sops.yaml",
    ".sops/", "vault/token", "vault/secrets/", ".ansible/vault", ".ansible/credentials",
    "wp-config.php", "wp-config.php.bak", "wp-config.php.old", "wp-config.php~",
    "config.php", "config.php.bak", "config.php.old", "config.php~", "settings.py",
    "settings.py.bak", "settings.py.old", "settings.py~", "database.yml",
    "database.yml.bak", "database.yml.old", ".htaccess", ".htaccess.bak",
    ".htaccess.old", ".htaccess~", "web.config", "web.config.bak", "web.config.old",
    "nginx.conf", "nginx.conf.bak", "apache2.conf", "apache2.conf.bak",
    "php.ini", "php.ini.bak", "php.ini.old", "my.cnf", "my.cnf.bak",
    "postgresql.conf", "postgresql.conf.bak", "application.yml", "application.yaml",
    "application.properties", "application.properties.bak", "bootstrap.yml",
    "local.properties", "gradle.properties", "manifest.json", "tsconfig.json",
    "webpack.config.js", "vite.config.js", "next.config.js", "nuxt.config.js",
    "angular.json", "composer.json", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "Gemfile", "Gemfile.lock", "requirements.txt",
    "Pipfile", "Pipfile.lock", "poetry.lock", "go.mod", "go.sum", "Cargo.toml",
    "Cargo.lock", "mix.exs", "mix.lock", "project.clj", "pom.xml", "build.gradle",
    "build.gradle.kts", "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "k8s.yaml", "kubernetes.yml", "helm/values.yaml", "ansible.cfg", "inventory",
    ".bash_history", ".bashrc.bak", ".zsh_history", ".login", ".profile.bak",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.key", "*.pem", "*.p12",
    "*.pfx", "*.crt", "*.cer", "secrets.json", "secrets.yml", "secrets.properties",
    "credentials.json", "credentials.yml", "tokens.json", "tokens.yml", "passwords.txt",
    "users.txt", "accounts.csv", "private.key", "server.key", "server.pem",
)

CLOUD_WORDS: Tuple[str, ...] = (
    # URI-shaped entries are intentionally advisory and are not sent as HTTP
    # requests.  They document cloud object names worth checking separately.
    "s3://bucket-name/", "s3://bucket-name/backup/", "s3://bucket-name/config/",
    "s3://bucket-name/secrets/", "s3://bucket-name/logs/", "s3://bucket-name/keys/",
    "s3://bucket-name/certs/", "s3://bucket-name/.env", "s3://bucket-name/credentials.json",
    "s3://bucket-name/aws-credentials", "s3://bucket-name/ssh-keys/",
    "gs://bucket-name/", "gs://bucket-name/backup/", "gs://bucket-name/config/",
    "gs://bucket-name/secrets/", "gs://bucket-name/credentials.json",
    "azureblob://container/", "azureblob://container/backup/", "azureblob://container/secrets/",
    ".aws/credentials", ".aws/config", ".gcloud/", ".azure/", ".kube/config",
    ".terraform/terraform.tfstate", ".terraform/terraform.tfstate.backup",
    ".terraform.lock.hcl", "terraform.tfstate", "terraform.tfstate.backup",
    "*.tfstate", "*.tfstate.backup", ".pulumi/pulumi.yaml", ".pulumi/.state/",
    ".sops.yaml", ".sops/", "vault/token", "vault/secrets/", ".ansible/vault",
    ".ansible/credentials", "cloudformation.yaml", "cloudformation.json",
    "template.yaml", "samconfig.toml", "serverless.yml", "serverless.yaml",
    "cdk.json", "firebase.json", ".firebase/", "app.yaml", "appengine-web.xml",
    "service-account.json", "serviceaccount.json", "gcp-service-account.json",
    "azure-pipelines.yml", ".github/workflows/", ".circleci/config.yml",
    ".gitlab-ci.yml", "bitbucket-pipelines.yml", "Jenkinsfile", "drone.yml",
    "docker-compose.yml", ".docker/config.json", "registry-credentials",
    "artifactory.config", "npmrc", "pip.conf", "pip.ini", ".m2/settings.xml",
)

SECRET_WORDS: Tuple[str, ...] = (
    ".env", ".env.local", ".env.production", "config/secrets.json",
    "config/secrets.yml", "config/secrets.properties", "secrets/.env",
    "secrets/keys.json", "api-keys.json", "api-keys.yml", "api-keys.properties",
    "tokens.json", "tokens.yml", ".jwt", ".jwt.secret", ".api-key", ".api_key",
    ".apikey", ".token", ".token.json", ".oauth", ".oauth/credentials",
    ".slack-token", ".discord-token", ".github-token", ".gitlab-token", ".npm-token",
    ".pypi-token", ".docker-token", ".registry-credentials", ".mailgun-key",
    ".sendgrid-key", ".twilio-key", ".stripe-key", ".paypal-credentials",
    "firebase.json", ".firebase/credentials", ".mapbox-token", ".google-api-key",
    ".openai-key", ".anthropic-key", ".huggingface-token", ".twilio-credentials",
    ".vonage-credentials", ".mailchimp-key", ".sendgrid-credentials", "api_keys.txt",
    "access_tokens.txt", "oauth.json", "oauth.yml", "client_secret.json",
    "client_secrets.json", "auth.json", "authentication.json", "session.json",
    "cookie.txt", "cookies.json", "license.key", "signing.key", "encryption.key",
    "master.key", "private.pem", "secret.pem", "credentials.txt", "secrets.txt",
    "password.txt", "passwords.json", "database_credentials.json", "mail.env",
    "payment.env", "stripe.env", "aws.env", "github.env", "docker.env",
)

WEB_WORDS: Tuple[str, ...] = (
    ".well-known/security.txt", ".well-known/security.txt.bak", ".well-known/robots.txt",
    ".well-known/openid-configuration", ".well-known/jwks.json",
    ".well-known/apple-app-site-association", ".well-known/assetlinks.json",
    ".well-known/changes.txt", ".well-known/change-password", "admin/", "admin.bak/",
    "admin.old/", "administrator/", "console/", "dashboard/", "manage/", "manager/",
    "backup/", "backups/", "backup.zip", "backup.tar.gz", "backup.rar", "backup.7z",
    "backup.zip.bak", "site.zip", "site.tar.gz", "site.rar", "public.zip", "source.zip",
    "source.tar.gz", "db.sql", "db.sql.gz", "db.sql.zip", "database.sql",
    "database.sql.gz", "database.sql.zip", "dump.sql", "dump.sql.gz", "dump.sql.zip",
    "*.sql", "*.sql.gz", "*.sql.zip", "*.sql.bak", "*.db", "*.sqlite", "*.sqlite3",
    "*.db.bak", "*.mdb", "*.accdb", "phpinfo.php", "info.php", "test.php",
    "server-status", "server-info", ".php", ".php.bak", ".php.old", ".asp",
    ".asp.bak", ".aspx.bak", ".jsp.bak", ".war", ".ear", ".jar", ".class",
    ".pyc", ".pyo", ".pyd", ".exe", ".dll", ".so", ".dylib", "robots.txt.bak",
    "robots.txt.old", "sitemap.xml.bak", "sitemap.xml.old", "index.html.bak",
    "index.php.bak", "index.html.old", "index.php.old", "index.html~", "index.php~",
    "crossdomain.xml", "clientaccesspolicy.xml", "humans.txt", "security.txt",
    "favicon.ico.bak", "manifest.json.bak", "feed.xml.bak", "rss.xml.bak",
    "error/", "errors/", "debug/", "test/", "dev/", "staging/", "internal/",
    "private/", "hidden/", "upload/", "uploads/", "files/", "downloads/", "media/",
    "static/", "assets/", "cgi-bin/", "cgi-bin/test-cgi", "vendor/", "node_modules/",
)

API_ENDPOINTS: Tuple[str, ...] = (
    "/api/", "/api/v1/", "/api/v2/", "/api/v3/", "/api/docs", "/api/swagger.json",
    "/api/openapi.json", "/api/graphql", "/api/graphql/console", "/api/admin/",
    "/api/debug/", "/api/health", "/api/status", "/api/version", "/api/metrics",
    "/api/prometheus", "/api/internal/", "/api/private/", "/graphql", "/graphql/console",
    "/graphiql", "/swagger-ui.html", "/swagger.json", "/swagger.yaml", "/openapi.json",
    "/openapi.yaml", "/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump",
    "/actuator/mappings", "/actuator/configprops", "/actuator/loggers", "/actuator/threaddump",
    "/actuator/metrics", "/jolokia/", "/jolokia/list", "/debug/", "/debug/vars",
    "/debug/pprof/", "/trace", "/trace.json", "/metrics", "/metrics.json", "/status",
    "/status.json", "/health", "/health.json", "/ping", "/version", "/info", "/wp-json/",
    "/wp-json/wp/v2/users", "/wp-json/oembed/1.0/", "/xmlrpc.php", "/wp-login.php",
    "/administrator/", "/admin/", "/console/", "/phpmyadmin/", "/pma/", "/adminer.php",
    "/phpinfo.php", "/info.php", "/test.php", "/cgi-bin/", "/cgi-bin/test-cgi",
    "/server-status", "/server-info", "/solr/admin/", "/solr/admin/cores",
    "/elasticsearch/", "/_cat/indices", "/kibana/", "/jenkins/", "/actuator/prometheus",
)

SUBDOMAINS: Tuple[str, ...] = (
    "www", "admin", "dev", "staging", "test", "qa", "uat", "api", "app", "web",
    "mail", "smtp", "pop", "imap", "db", "database", "mysql", "postgres", "mongo",
    "redis", "s3", "storage", "bucket", "cdn", "static", "git", "github", "gitlab",
    "bitbucket", "jenkins", "ci", "cd", "build", "deploy", "vpn", "ssh", "bastion",
    "jump", "backup", "archive", "old", "legacy", "internal", "private", "secret",
    "hidden", "debug", "trace", "monitor", "grafana", "kibana", "elasticsearch", "elastic",
    "log", "logs", "graphql", "ws", "websocket", "socket", "auth", "sso", "oauth",
    "login", "signup", "status", "health", "ping", "metrics", "docs", "wiki", "help",
    "support", "download", "files", "assets", "media", "images", "blog", "news", "press",
)


@dataclass(frozen=True)
class WordlistEntry:
    """A path and the category used to assess it."""

    path: str
    category: str


@dataclass(frozen=True)
class DelayRange:
    """Random request delay in milliseconds."""

    minimum: int = 50
    maximum: int = 200

    def __post_init__(self) -> None:
        """Reject invalid programmatic delay values as well as CLI values."""
        if self.minimum < 0 or self.maximum < self.minimum or self.maximum > 60_000:
            raise ValueError("delay must satisfy 0 <= minimum <= maximum <= 60000")

    def seconds(self) -> float:
        """Return one random delay in seconds."""
        if self.maximum <= 0:
            return 0.0
        return random.uniform(self.minimum, self.maximum) / 1000.0


class RequestThrottle:
    """Thread-safe aggregate request throttle shared by scanner workers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_request = 0.0

    def wait(self, requested_seconds: float) -> None:
        """Reserve a request slot and sleep outside the lock."""
        if requested_seconds <= 0:
            return
        now = time.monotonic()
        with self._lock:
            start = max(now, self._next_request)
            self._next_request = start + requested_seconds
        wait_for = start - now
        if wait_for > 0:
            time.sleep(wait_for)


@dataclass
class ScannerConfig:
    """Immutable-at-call-site settings shared by scanner workers."""

    target: str
    mode: str = "standard"
    threads: int = DEFAULT_THREADS
    delay: DelayRange = field(default_factory=DelayRange)
    output: Optional[str] = None
    sarif: Optional[str] = None
    category: Optional[str] = None
    wordlist: Optional[str] = None
    proxy: Optional[str] = None
    user_agent: str = DEFAULT_USER_AGENT
    retries: int = 2
    force_ssl: bool = False
    dns_enabled: bool = False
    api_enabled: bool = False
    headers_enabled: bool = True
    history_enabled: bool = False
    verbose: bool = False
    quiet: bool = False
    log_file: str = LOG_FILE
    screenshot: bool = False
    compare_target: Optional[str] = None
    export_nmap: bool = False
    webhook: Optional[str] = None
    ci: bool = False
    ci_threshold: int = 70
    json_stdin: bool = False
    resume: bool = False
    quiet_exit: bool = False
    verify_tls: bool = True
    waf_bypass: bool = True
    soft404: bool = True
    no_progress: bool = False
    timeout: Tuple[float, float] = REQUEST_TIMEOUT
    max_body_capture: int = MAX_BODY_CAPTURE
    history_file: str = HISTORY_FILE
    checkpoint_dir: str = "."
    report_dir: str = "."
    dns_limit: int = 100
    waf_probe_limit: int = MAX_WAF_PROBES
    throttle: RequestThrottle = field(default_factory=RequestThrottle, repr=False, compare=False)
    baseline_status: Optional[int] = None
    baseline_length: Optional[int] = None
    baseline_hash: str = ""
    baseline_body: str = ""
    baseline_truncated: bool = False
    baseline_path: str = ""

    def __post_init__(self) -> None:
        """Validate programmatic configurations before a worker pool starts."""
        if self.mode not in MODE_LIMITS:
            raise ValueError(f"unsupported mode: {self.mode}")
        if self.threads < 1:
            raise ValueError("threads must be positive")
        if self.retries < 0:
            raise ValueError("retries must be non-negative")
        if len(self.timeout) != 2 or not 0.1 <= self.timeout[0] <= 300 or not 0.1 <= self.timeout[1] <= 300:
            raise ValueError("timeout values must be between 0.1 and 300 seconds")
        if not MIN_BODY_CAPTURE <= self.max_body_capture <= MAX_BODY_CAPTURE:
            raise ValueError("max_body_capture is outside the safe bounds")
        if self.dns_limit < 1 or self.waf_probe_limit < 1:
            raise ValueError("module limits must be positive")

    @property
    def checkpoint_path(self) -> Path:
        """Return a target-specific checkpoint path."""
        digest = hashlib.sha1(self.target.encode("utf-8")).hexdigest()[:12]
        directory = Path(self.checkpoint_dir).expanduser()
        return directory / f"{CHECKPOINT_PREFIX}{digest}.json"


@dataclass
class SecretFinding:
    """A masked secret or sensitive-data match."""

    finding_type: str
    masked_value: str
    line: int
    severity: str
    file: str
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Return a report-safe mapping."""
        return {
            "type": self.finding_type,
            "masked_value": self.masked_value,
            "line": self.line,
            "severity": self.severity,
            "file": redact_url(self.file),
            "evidence": redact_sensitive_text(self.evidence),
        }


@dataclass
class TechDetection:
    """Technology and edge-service observations."""

    server: str = ""
    powered_by: str = ""
    frameworks: List[str] = field(default_factory=list)
    cms: List[str] = field(default_factory=list)
    cdn: List[str] = field(default_factory=list)
    waf: List[str] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Return JSON-safe tech data."""
        return {
            "server": redact_sensitive_text(self.server),
            "powered_by": redact_sensitive_text(self.powered_by),
            "frameworks": self.frameworks,
            "cms": self.cms,
            "cdn": self.cdn,
            "waf": self.waf,
            "indicators": self.indicators,
            "evidence": [redact_sensitive_text(value) for value in self.evidence],
        }


@dataclass
class ScanResult:
    """The result of one HTTP path request."""

    path: str
    url: str
    method: str
    category: str
    status_code: Optional[int] = None
    status_label: str = "CLEAN"
    content_length: int = 0
    content_type: str = ""
    response_time_ms: float = 0.0
    content_hash: str = ""
    hash_scope: str = "captured-body"
    headers: Dict[str, str] = field(default_factory=dict)
    body_sample: str = ""
    secrets: List[SecretFinding] = field(default_factory=list)
    tech: TechDetection = field(default_factory=TechDetection)
    severity: str = "CLEAN"
    notes: List[str] = field(default_factory=list)
    error: Optional[str] = None
    retries: int = 0
    skipped: bool = False
    soft_not_found: bool = False
    redirect_url: str = ""
    external_redirect: bool = False
    content_truncated: bool = False
    confidence: str = "normal"

    @property
    def exposed(self) -> bool:
        """Return whether the result has an exposed status code."""
        return self.status_code in EXPOSED_STATUSES and not self.soft_not_found

    @property
    def suspicious(self) -> bool:
        """Return whether access was restricted but the path likely exists."""
        return self.status_code in SUSPICIOUS_STATUSES

    def to_dict(self, include_headers: bool = True) -> Dict[str, Any]:
        """Return a complete report-safe mapping, excluding body contents."""
        return {
            "url": redact_url(self.url),
            "path": redact_sensitive_text(self.path),
            "method": self.method,
            "category": self.category,
            "status": self.status_code,
            "status_label": self.status_label,
            "size": self.content_length,
            "content_length": self.content_length,
            "content_type": self.content_type,
            "time_ms": round(self.response_time_ms, 2),
            "content_hash": self.content_hash,
            "hash_scope": self.hash_scope,
            "headers": sanitize_headers(self.headers) if include_headers else {},
            "severity": self.severity,
            "notes": [redact_sensitive_text(note) for note in self.notes],
            "secrets": [item.to_dict() for item in self.secrets],
            "tech": self.tech.to_dict(),
            "error": redact_sensitive_text(str(self.error)) if self.error else None,
            "retries": self.retries,
            "skipped": self.skipped,
            "soft_not_found": self.soft_not_found,
            "redirect_url": redact_url(self.redirect_url) if self.redirect_url else "",
            "external_redirect": self.external_redirect,
            "content_truncated": self.content_truncated,
            "confidence": self.confidence,
        }


@dataclass
class HeaderCheck:
    """One security-header assessment."""

    header: str
    state: str
    value: str
    severity: str
    note: str = ""

    def to_dict(self) -> Dict[str, str]:
        """Return a JSON-safe header row."""
        return {
            "header": self.header,
            "state": self.state,
            "value": redact_sensitive_text(self.value),
            "severity": self.severity,
            "note": redact_sensitive_text(self.note),
        }


@dataclass
class SSLReport:
    """Passive TLS/certificate observations."""

    host: str
    port: int = 443
    connected: bool = False
    subject: str = ""
    issuer: str = ""
    sans: List[str] = field(default_factory=list)
    expires_at: str = ""
    days_remaining: Optional[int] = None
    expiry_severity: str = "INFO"
    key_type: str = "unknown"
    key_size: Optional[int] = None
    signature_algorithm: str = "unknown"
    key_severity: str = "INFO"
    signature_severity: str = "INFO"
    protocols: Dict[str, str] = field(default_factory=dict)
    weak_protocols: List[str] = field(default_factory=list)
    cipher: str = ""
    weak_ciphers: List[str] = field(default_factory=list)
    hsts: str = "unknown"
    chain_valid: Optional[bool] = None
    ocsp_stapling: str = "not available"
    heartbleed: str = "not actively tested"
    notes: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Return JSON-safe SSL data."""
        return {
            "host": self.host,
            "port": self.port,
            "connected": self.connected,
            "subject": self.subject,
            "issuer": self.issuer,
            "sans": self.sans,
            "expires_at": self.expires_at,
            "days_remaining": self.days_remaining,
            "expiry_severity": self.expiry_severity,
            "key_type": self.key_type,
            "key_size": self.key_size,
            "key_severity": self.key_severity,
            "signature_algorithm": self.signature_algorithm,
            "signature_severity": self.signature_severity,
            "protocols": self.protocols,
            "weak_protocols": self.weak_protocols,
            "cipher": self.cipher,
            "weak_ciphers": self.weak_ciphers,
            "hsts": self.hsts,
            "chain_valid": self.chain_valid,
            "ocsp_stapling": self.ocsp_stapling,
            "heartbleed": self.heartbleed,
            "notes": [redact_sensitive_text(note) for note in self.notes],
            "error": redact_sensitive_text(str(self.error)) if self.error else None,
        }


@dataclass
class DNSFinding:
    """One subdomain-resolution observation."""

    subdomain: str
    fqdn: str
    ips: List[str] = field(default_factory=list)
    cname: List[str] = field(default_factory=list)
    http_status: Optional[int] = None
    https_status: Optional[int] = None
    tech: TechDetection = field(default_factory=TechDetection)
    wildcard: bool = False
    potential_takeover: bool = False
    notes: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Return JSON-safe DNS data."""
        return {
            "subdomain": self.subdomain,
            "fqdn": self.fqdn,
            "ips": self.ips,
            "cname": self.cname,
            "http_status": self.http_status,
            "https_status": self.https_status,
            "tech": self.tech.to_dict(),
            "wildcard": self.wildcard,
            "potential_takeover": self.potential_takeover,
            "notes": [redact_sensitive_text(note) for note in self.notes],
            "error": redact_sensitive_text(str(self.error)) if self.error else None,
        }


@dataclass
class BypassFinding:
    """A bounded WAF-behavior probe result."""

    technique: str
    method: str
    url: str
    status: Optional[int]
    worked: bool
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Return JSON-safe bypass data."""
        return {
            "technique": self.technique,
            "method": self.method,
            "url": redact_url(self.url),
            "status": self.status,
            "worked": self.worked,
            "note": redact_sensitive_text(self.note),
        }


@dataclass
class HistoryDiff:
    """Change-tracking result between two scans."""

    new: List[Dict[str, Any]] = field(default_factory=list)
    resolved: List[Dict[str, Any]] = field(default_factory=list)
    changed: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Return JSON-safe, redacted history data."""
        return redact_data({"new": self.new, "resolved": self.resolved, "changed": self.changed})


@dataclass
class ScanBundle:
    """All artifacts produced for one target."""

    config: ScannerConfig
    results: List[ScanResult] = field(default_factory=list)
    headers: List[HeaderCheck] = field(default_factory=list)
    ssl_report: Optional[SSLReport] = None
    dns: List[DNSFinding] = field(default_factory=list)
    bypasses: List[BypassFinding] = field(default_factory=list)
    root_tech: TechDetection = field(default_factory=TechDetection)
    history: HistoryDiff = field(default_factory=HistoryDiff)
    started_at: str = ""
    duration_seconds: float = 0.0
    interrupted: bool = False
    errors: List[str] = field(default_factory=list)
    comparison: Optional[Dict[str, Any]] = None


class TargetValidationError(ValueError):
    """Raised for invalid or unsupported target input."""


class ScanCancelled(KeyboardInterrupt):
    """Internal cancellation exception carrying partial scan data."""

    def __init__(self, results: Sequence[ScanResult]) -> None:
        super().__init__("scan cancelled")
        self.results: List[ScanResult] = list(results)


# ─── WORDLIST BUILDING ──────────────────────────────────────────────────────


def dedupe_entries(entries: Iterable[WordlistEntry], limit: Optional[int] = None) -> List[WordlistEntry]:
    """Deduplicate safe paths while keeping category and original order."""
    seen: Set[str] = set()
    result: List[WordlistEntry] = []
    for entry in entries:
        path = entry.path.strip()
        if (
            not path
            or path.startswith("#")
            or path in seen
            or len(path) > MAX_PATH_LENGTH
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            continue
        seen.add(path)
        result.append(WordlistEntry(path=path, category=entry.category))
        if limit is not None and len(result) >= limit:
            break
    return result


def build_builtin_wordlist() -> List[WordlistEntry]:
    """Build deterministic categorized wordlists and full-mode expansions."""
    raw: List[WordlistEntry] = []
    groups: Tuple[Tuple[str, Sequence[str]], ...] = (
        ("backup", BACKUP_WORDS),
        ("vcs", VCS_WORDS),
        ("config", CONFIG_WORDS),
        ("cloud", CLOUD_WORDS),
        ("secrets", SECRET_WORDS),
        ("backup", WEB_WORDS),
    )
    for category, paths in groups:
        raw.extend(WordlistEntry(path, category) for path in paths)

    # Common filename/suffix combinations make full mode useful without
    # requiring an external wordlist.  These are intentionally conservative.
    stems: Tuple[str, ...] = (
        "app", "application", "archive", "auth", "backup", "build", "config",
        "configuration", "credentials", "database", "data", "debug", "default",
        "deploy", "development", "docker", "dump", "example", "export", "local",
        "log", "main", "nginx", "old", "password", "private", "production",
        "project", "release", "secret", "secrets", "server", "settings", "site",
        "source", "staging", "test", "token", "user", "users", "web", "website",
        "wordpress", "www", "yaml", "yml", "json", "xml", "env", "mail", "payment",
        "oauth", "session", "cache", "manifest", "routes", "schema", "storage",
        "terraform", "ansible", "kubernetes", "compose", "service", "worker",
        "worker-config", "prod", "qa", "uat", "devops", "ci", "cd", "jenkins",
        "pipeline", "vault", "keys", "cert", "certificate", "private-key", "ssh",
        "redis", "mysql", "postgres", "mongo", "rabbitmq", "elastic", "solr",
    )
    suffixes: Tuple[str, ...] = (
        ".bak", ".old", ".backup", ".save", ".orig", ".tmp", ".temp", "~",
        ".dist", ".copy", ".zip", ".tar.gz", ".gz", ".sql", ".sql.gz", ".json",
        ".yml", ".yaml", ".xml", ".conf", ".ini", ".cfg", ".log", ".txt",
    )
    for stem in stems:
        category = "secrets" if any(word in stem for word in ("secret", "token", "key", "password", "credential")) else "config"
        for suffix in suffixes:
            raw.append(WordlistEntry(f"{stem}{suffix}", category))
            raw.append(WordlistEntry(f"config/{stem}{suffix}", category))
            raw.append(WordlistEntry(f"backup/{stem}{suffix}", "backup"))

    directories: Tuple[str, ...] = (
        "admin", "api", "app", "archive", "backup", "backups", "config", "data",
        "debug", "dev", "development", "dist", "downloads", "files", "hidden",
        "internal", "logs", "old", "private", "release", "reports", "secret",
        "secrets", "staging", "static", "storage", "temp", "test", "tmp", "uploads",
        "var", "vendor", "www",
    )
    files: Tuple[str, ...] = (
        "index.html", "index.php", "config.php", "settings.py", "database.yml",
        "application.yml", "application.properties", "docker-compose.yml", "package.json",
        "composer.json", "requirements.txt", "robots.txt", "sitemap.xml", "secrets.json",
        "credentials.json", "api-keys.json", "tokens.json", "database.sql", "dump.sql",
        "backup.zip", "site.zip", "error.log", "debug.log", "access.log",
    )
    for directory in directories:
        for filename in files:
            if len(raw) >= 3_000:
                break
            raw.append(WordlistEntry(f"{directory}/{filename}", "secrets" if "secret" in filename or "token" in filename or "credential" in filename else "backup"))

    return dedupe_entries(raw)


BUILTIN_WORDLIST: List[WordlistEntry] = build_builtin_wordlist()


def load_custom_wordlist(path: str) -> List[WordlistEntry]:
    """Read a custom wordlist, returning entries in the custom category."""
    wordlist_path = Path(path).expanduser()
    if not wordlist_path.is_file():
        raise FileNotFoundError(f"wordlist not found: {wordlist_path}")
    entries: List[WordlistEntry] = []
    with wordlist_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            value = line.strip()
            if value and not value.startswith("#"):
                if len(value) > MAX_PATH_LENGTH:
                    raise ValueError(f"wordlist path exceeds {MAX_PATH_LENGTH} characters")
                if len(entries) >= MAX_WORDLIST_ENTRIES:
                    raise ValueError(f"custom wordlist exceeds the {MAX_WORDLIST_ENTRIES} entry safety limit")
                entries.append(WordlistEntry(value, "custom"))
    if len(entries) > MAX_WORDLIST_ENTRIES:
        raise ValueError(f"custom wordlist exceeds the {MAX_WORDLIST_ENTRIES} entry safety limit")
    return dedupe_entries(entries, MAX_WORDLIST_ENTRIES)


def select_wordlist(config: ScannerConfig) -> List[WordlistEntry]:
    """Apply category and mode limits, then append custom entries."""
    category = config.category
    path_entries = [
        item for item in BUILTIN_WORDLIST
        if category is None or category in {"all", item.category}
    ]
    if category and category not in {"all", "headers", "dns", "api", "custom"}:
        family_sources: Dict[str, Sequence[str]] = {
            "backup": (*BACKUP_WORDS, *WEB_WORDS),
            "vcs": VCS_WORDS,
            "config": CONFIG_WORDS,
            "cloud": CLOUD_WORDS,
            "secrets": SECRET_WORDS,
        }
        source_entries = [WordlistEntry(path, category) for path in family_sources.get(category, ())]
        path_entries = dedupe_entries([*source_entries, *path_entries])
    if category in {None, "all"}:
        # Quick/standard modes should sample every high-value family rather
        # than spending their entire budget on the first tuple in the file.
        buckets: Dict[str, List[WordlistEntry]] = {}
        for item in path_entries:
            buckets.setdefault(item.category, []).append(item)
        priority = ("secrets", "config", "vcs", "backup", "cloud", "custom")
        ranked: List[WordlistEntry] = []
        while len(ranked) < len(path_entries):
            added = False
            for family in priority:
                values = buckets.get(family, [])
                if values:
                    ranked.append(values.pop(0))
                    added = True
            if not added:
                for values in buckets.values():
                    if values:
                        ranked.append(values.pop(0))
                        added = True
                        break
            if not added:
                break
        path_entries = ranked
    selected = path_entries[:MODE_LIMITS[config.mode]]
    if config.wordlist:
        custom = load_custom_wordlist(config.wordlist)
        selected = dedupe_entries([*selected, *custom])
    return selected


def select_api_entries(config: ScannerConfig) -> List[WordlistEntry]:
    """Return API endpoint entries when API scanning is active."""
    if (not config.api_enabled and config.category != "api") or (config.category and config.category not in {"all", "api"}):
        return []
    limit = 20 if config.mode == "quick" else len(API_ENDPOINTS)
    return [WordlistEntry(path, "api") for path in API_ENDPOINTS[:limit]]


def build_scan_entries(config: ScannerConfig) -> List[WordlistEntry]:
    """Build the complete HTTP path list for one run."""
    if config.category in {"headers", "dns"}:
        return []
    return dedupe_entries([*select_wordlist(config), *select_api_entries(config)])


# ─── ARGUMENTS, VALIDATION, AND LOGGING ──────────────────────────────────────


def parse_delay(value: str) -> DelayRange:
    """Parse ``N`` or ``MIN-MAX`` milliseconds for request jitter."""
    text = value.strip().replace(" ", "")
    try:
        if "-" in text:
            first, second = text.split("-", 1)
            minimum, maximum = int(first), int(second)
        else:
            minimum = maximum = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("delay must be milliseconds, e.g. 100 or 50-200") from exc
    if minimum < 0 or maximum < minimum or maximum > 60_000:
        raise argparse.ArgumentTypeError("delay must satisfy 0 <= MIN <= MAX <= 60000 milliseconds")
    return DelayRange(minimum, maximum)


def positive_int(value: str) -> int:
    """Parse a positive argparse integer."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def nonnegative_int(value: str) -> int:
    """Parse an integer that may be zero."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a non-negative integer") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return number


def positive_float(value: str) -> float:
    """Parse a bounded positive timeout value."""
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive number") from exc
    if not 0.1 <= number <= 300:
        raise argparse.ArgumentTypeError("must be between 0.1 and 300 seconds")
    return number


def body_capture_size(value: str) -> int:
    """Parse a bounded response-capture size."""
    number = nonnegative_int(value)
    if number < MIN_BODY_CAPTURE or number > MAX_BODY_CAPTURE:
        raise argparse.ArgumentTypeError(
            f"body capture must be between {MIN_BODY_CAPTURE} and {MAX_BODY_CAPTURE} bytes"
        )
    return number


def safe_user_agent(value: str) -> str:
    """Validate a user-agent without allowing control characters."""
    if not value or len(value) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise argparse.ArgumentTypeError("user-agent must be 1-512 printable characters")
    return value


def proxy_url(value: str) -> str:
    """Validate an HTTP(S) proxy URL without logging credentials."""
    parsed = urlparse(value)
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("proxy URL is invalid") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise argparse.ArgumentTypeError("proxy must be an http:// or https:// URL")
    if port is not None and not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("proxy port must be between 1 and 65535")
    return value


def http_url(value: str) -> str:
    """Validate a user-supplied HTTP(S) callback URL."""
    parsed = urlparse(value)
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("URL is invalid") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise argparse.ArgumentTypeError("URL must use http:// or https:// and include a hostname")
    if port is not None and not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("URL port must be between 1 and 65535")
    return value


def score_threshold(value: str) -> int:
    """Parse a 0-100 CI threshold."""
    number = nonnegative_int(value)
    if number > 100:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 100")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI parser.

    ``-h`` is intentionally assigned to ``--headers`` as requested.  Help is
    available through ``--help`` and ``-?``; this avoids an argparse conflict.
    """
    parser = argparse.ArgumentParser(
        prog="backup_finder_v2.py",
        add_help=False,
        description=(
            "Backup File Finder v2.0 — authorized web-server security audit "
            "for exposed backups, secrets, headers, DNS, and endpoints."
        ),
        epilog="Only scan systems you own or have explicit permission to assess.",
    )
    parser.add_argument("-t", "--target", dest="target", help="target URL or IP address")
    parser.add_argument("target_positional", nargs="?", help=argparse.SUPPRESS)
    parser.add_argument("-m", "--mode", choices=tuple(MODE_LIMITS), default="standard")
    parser.add_argument("-T", "--threads", type=positive_int, default=None, metavar="N")
    parser.add_argument("-d", "--delay", type=parse_delay, default=DelayRange(), metavar="MS|MIN-MAX")
    parser.add_argument("-o", "--output", metavar="FILE", help="HTML, JSON, TXT, CSV, or SARIF output path")
    parser.add_argument("-c", "--category", choices=("all", "backup", "vcs", "config", "cloud", "secrets", "api", "custom", "headers", "dns"))
    parser.add_argument("-w", "--wordlist", metavar="FILE")
    parser.add_argument("-p", "--proxy", type=proxy_url, metavar="URL", help="HTTP proxy URL")
    parser.add_argument("-U", "--user-agent", type=safe_user_agent, default=DEFAULT_USER_AGENT, metavar="STRING")
    parser.add_argument("-r", "--retries", type=nonnegative_int, default=2, metavar="N")
    parser.add_argument("-s", "--ssl", dest="force_ssl", action="store_true", help="force HTTPS and inspect TLS")
    parser.add_argument("-n", "--dns", dest="dns_enabled", action="store_true", help="enumerate common subdomains")
    parser.add_argument("-a", "--api", dest="api_enabled", action="store_true", help="scan API and management endpoints")
    parser.add_argument("-h", "--headers", dest="headers_enabled", action="store_true", help="check security headers")
    parser.add_argument("-H", "--history", dest="history_enabled", action="store_true", help="save and compare JSON history")
    parser.add_argument("-v", "--verbose", action="store_true", help="show clean responses too")
    parser.add_argument("-q", "--quiet", action="store_true", help="minimal output; exposed findings only")
    parser.add_argument("-l", "--log-file", default=LOG_FILE, metavar="FILE")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("-h2", "--help2", action="store_true", help="extended help with examples")
    parser.add_argument("--help", "-?", action="help", help="show this help message and exit")

    # Additional operational features requested for professional workflows.
    parser.add_argument("--screenshot", action="store_true", help="capture exposed pages if Playwright is installed")
    parser.add_argument("--compare", metavar="TARGET", help="scan a second target for side-by-side comparison")
    parser.add_argument("--export-nmap", action="store_true", help="write a conservative nmap service-discovery command")
    parser.add_argument("--webhook", type=http_url, metavar="URL", help="send a masked summary to a webhook")
    parser.add_argument("--sarif", metavar="FILE", help="write a SARIF 2.1.0 report for code-scanning workflows")
    parser.add_argument("--ci", action="store_true", help="CI mode; fail when risk exceeds threshold")
    parser.add_argument("--ci-threshold", type=score_threshold, default=70, metavar="0-100")
    parser.add_argument("--json-stdin", action="store_true", help="read one target per stdin line")
    parser.add_argument("--resume", action="store_true", help="resume from a partial checkpoint")
    parser.add_argument("--quiet-exit", action="store_true", help="print only exposed URLs, one per line")
    parser.add_argument("--timeout", type=positive_float, default=None, metavar="SECONDS", help="connect/read timeout (default 10/15 seconds)")
    parser.add_argument("--max-body", type=body_capture_size, default=MAX_BODY_CAPTURE, metavar="BYTES", help="maximum response bytes to hash")
    parser.add_argument("--verify-tls", dest="verify_tls", action="store_true", default=True, help="verify HTTPS certificates (default)")
    parser.add_argument("--insecure", dest="verify_tls", action="store_false", help="allow invalid HTTPS certificates")
    parser.add_argument("--no-waf-bypass", dest="waf_bypass", action="store_false", help="disable bounded WAF behavior probes")
    parser.add_argument("--no-soft-404", dest="soft404", action="store_false", help="do not compare responses with a randomized missing-path baseline")
    parser.add_argument("--no-progress", action="store_true", help="disable progress output")
    parser.add_argument("--history-file", default=HISTORY_FILE, metavar="FILE", help="history JSON path")
    parser.add_argument("--checkpoint-dir", default=".", metavar="DIR", help="directory for resume checkpoints")
    parser.add_argument("--report-dir", default=".", metavar="DIR", help="directory for default reports")
    parser.add_argument("--max-targets", type=positive_int, default=MAX_TARGETS, metavar="N", help="maximum targets read from stdin")
    parser.add_argument("--dns-limit", type=positive_int, default=100, metavar="N", help="maximum common subdomains to resolve")
    parser.add_argument("--waf-probes", type=positive_int, default=MAX_WAF_PROBES, metavar="N", help="maximum restricted paths for WAF probes")
    return parser


def extended_help() -> str:
    """Return extended help text."""
    return EXTENDED_HELP.strip("\n")


def normalize_target(raw_target: str, force_ssl: bool = False) -> str:
    """Validate and normalize HTTP(S) target input."""
    target = raw_target.strip()
    if not target:
        raise TargetValidationError("target is empty")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", target):
        if target.count(":") >= 2 and not target.startswith("["):
            target = f"http://[{target}]"
        else:
            target = f"http://{target}"
    try:
        parsed = urlparse(target)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
    except ValueError as exc:
        raise TargetValidationError(f"invalid target URL: {exc}") from exc
    if scheme not in {"http", "https"}:
        raise TargetValidationError("only http:// and https:// targets are supported")
    if not parsed.netloc or hostname is None:
        raise TargetValidationError("target must contain a hostname or IP address")
    if parsed.username or parsed.password:
        raise TargetValidationError("credentials in target URLs are not supported")
    if parsed.query or parsed.fragment:
        raise TargetValidationError("target query strings and fragments are not supported; scan a path without credentials")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in target):
        raise TargetValidationError("target cannot contain whitespace or control characters")
    if len(target) > MAX_PATH_LENGTH:
        raise TargetValidationError(f"target is longer than {MAX_PATH_LENGTH} characters")
    try:
        port = parsed.port
    except ValueError as exc:
        raise TargetValidationError(f"invalid target port: {exc}") from exc
    if port is not None and not 1 <= port <= 65535:
        raise TargetValidationError("target port must be between 1 and 65535")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if not re.match(r"^[A-Za-z0-9_.-]+$", hostname):
            raise TargetValidationError("hostname contains unsupported characters")
    if force_ssl:
        scheme = "https"
    path = parsed.path or "/"
    if not path.endswith("/"):
        path += "/"
    return urlunparse((scheme, parsed.netloc, path, "", "", ""))


def target_host_port(target: str) -> Tuple[str, int]:
    """Extract hostname and effective port from a normalized URL."""
    parsed = urlparse(target)
    if not parsed.hostname:
        raise TargetValidationError("target has no hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.hostname, port


def configure_logging(path: str, verbose: bool, quiet: bool) -> None:
    """Configure INFO console logging and DEBUG file logging."""
    LOGGER.setLevel(logging.DEBUG)
    LOGGER.propagate = False
    for handler in list(LOGGER.handlers):
        LOGGER.removeHandler(handler)
        handler.close()
    if not quiet:
        console = logging.StreamHandler()
        console.setLevel(logging.INFO)
        console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        LOGGER.addHandler(console)
    try:
        log_path = Path(path).expanduser()
        if log_path.parent != Path("."):
            log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, mode="w", encoding="utf-8")
        file_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        file_handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(threadName)s %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        LOGGER.addHandler(file_handler)
    except OSError as exc:
        if not quiet:
            print(f"{Fore.YELLOW}Warning: cannot create log file: {exc}{Style.RESET_ALL}", file=sys.stderr)


def print_startup(config: ScannerConfig) -> None:
    """Display startup banner and credits without polluting quiet stdout."""
    if config.quiet or config.quiet_exit:
        print(CREDITS, file=sys.stderr)
        return
    print(Fore.CYAN + BANNER + Style.RESET_ALL)
    print(Fore.YELLOW + CREDITS + Style.RESET_ALL)
    print(Fore.CYAN + "\nLoading wordlists... " + Fore.GREEN + "[OK]" + Style.RESET_ALL)
    print(Fore.CYAN + "Initializing engines... " + Fore.GREEN + "[OK]" + Style.RESET_ALL)


# ─── HTTP SESSION AND REQUEST ENGINE ─────────────────────────────────────────


def suppress_tls_warnings() -> None:
    """Suppress expected warnings caused by audit-mode TLS inspection."""
    if urllib3 is not None:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    elif requests is not None:
        try:
            requests.packages.urllib3.disable_warnings(  # type: ignore[attr-defined]
                requests.packages.urllib3.exceptions.InsecureRequestWarning  # type: ignore[attr-defined]
            )
        except AttributeError:
            pass


def build_session(config: ScannerConfig) -> Session:
    """Build a pooled requests session for one worker thread."""
    if requests is None:
        raise RuntimeError("requests is required; install dependencies first")
    session: Session = requests.Session()
    adapter = HTTPAdapter(
        pool_connections=max(config.threads, 10),
        pool_maxsize=max(config.threads, 10),
        max_retries=0,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "User-Agent": config.user_agent,
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
    })
    # Do not inherit ambient proxy, credential, or CA settings unexpectedly;
    # an explicit --proxy/--verify-tls choice is deterministic and auditable.
    session.trust_env = False
    session.max_redirects = 0
    session.verify = config.verify_tls
    if config.proxy:
        session.proxies.update({"http": config.proxy, "https": config.proxy})
    return session


def get_thread_session(config: ScannerConfig) -> Session:
    """Return one pooled session per worker thread."""
    current = getattr(_THREAD_LOCAL, "session", None)
    current_config = getattr(_THREAD_LOCAL, "session_config", None)
    if current is None or current_config != (config.proxy, config.user_agent, config.verify_tls, config.threads):
        if current is not None:
            try:
                current.close()
            except Exception:
                pass
        current = build_session(config)
        _THREAD_LOCAL.session = current
        _THREAD_LOCAL.session_config = (config.proxy, config.user_agent, config.verify_tls, config.threads)
    return current


_SENSITIVE_HEADER_PARTS: Tuple[str, ...] = (
    "authorization", "proxy-authorization", "cookie", "set-cookie", "token",
    "secret", "password", "passwd", "api-key", "apikey", "access-key",
    "credential", "private-key", "session",
)
_SENSITIVE_QUERY_PARTS: Tuple[str, ...] = (
    "token", "secret", "password", "passwd", "api_key", "api-key", "apikey", "access_key", "access-key",
    "access-token", "auth", "authorization", "credential", "client_secret", "client-secret", "code",
)


def redact_sensitive_text(value: str) -> str:
    """Mask assignment-style secrets in arbitrary text without logging values."""
    if not value:
        return value
    pattern = re.compile(
        r"(?i)(\b(?:authorization|password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|credential)\b\s*[=:]\s*)([^\s,;&]+)"
    )
    return pattern.sub(lambda match: f"{match.group(1)}[MASKED]", value)


def redact_url(url: str) -> str:
    """Return a report-safe URL with query credentials and fragments removed."""
    try:
        parsed = urlparse(url)
        pairs = []
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            if any(part in key.lower() for part in _SENSITIVE_QUERY_PARTS):
                pairs.append((key, "[MASKED]"))
            else:
                pairs.append((key, value))
        query = urlencode(pairs, doseq=True)
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, ""))
    except (TypeError, ValueError):
        return redact_sensitive_text(str(url))


def redact_data(value: Any) -> Any:
    """Recursively redact strings in report-shaped mappings and lists."""
    if isinstance(value, Mapping):
        return {str(key): redact_data(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, tuple):
        return [redact_data(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


def sanitize_headers(headers: Mapping[str, Any]) -> Dict[str, str]:
    """Return response headers without cookies or authorization material."""
    clean: Dict[str, str] = {}
    for key, value in headers.items():
        name = str(key)
        lower_name = name.lower()
        if any(part in lower_name for part in _SENSITIVE_HEADER_PARTS):
            clean[name] = "[MASKED]"
        elif lower_name == "location":
            clean[name] = redact_url(str(value))[:4096]
        else:
            clean[name] = redact_sensitive_text(str(value))[:4096]
    return clean


def _capture_response(response: Response, max_bytes: int = MAX_BODY_CAPTURE) -> Tuple[bytes, str, int]:
    """Capture a bounded body sample and hash without downloading unbounded data."""
    limit = max(MIN_BODY_CAPTURE, min(max_bytes, MAX_BODY_CAPTURE))
    sample = bytearray()
    digest = hashlib.sha256()
    read_total = 0
    try:
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            remaining = limit - read_total
            if remaining <= 0:
                break
            bounded = chunk[:remaining]
            read_total += len(bounded)
            digest.update(bounded)
            if len(sample) < CONTENT_ANALYSIS_BYTES:
                sample.extend(bounded[:CONTENT_ANALYSIS_BYTES - len(sample)])
            if read_total >= limit:
                break
    except (RequestException, OSError):
        # Headers and status are still useful if the peer closes early.
        pass
    return bytes(sample), digest.hexdigest(), read_total


@dataclass
class HttpObservation:
    """Internal bounded HTTP response representation."""

    status_code: Optional[int]
    headers: Dict[str, str]
    body: bytes
    content_hash: str
    bytes_read: int
    response_time_ms: float
    retries: int
    error: Optional[str] = None
    method: str = "GET"
    redirect_location: Optional[str] = None
    content_truncated: bool = False


def retry_after_seconds(value: Optional[str]) -> Optional[float]:
    """Parse a numeric Retry-After value conservatively."""
    if not value:
        return None
    try:
        return max(0.0, min(60.0, float(value.strip())))
    except (TypeError, ValueError):
        # HTTP-date values are deliberately not interpreted against the local
        # clock; exponential backoff remains the safe fallback.
        return None


def request_with_retries(
    session: Session,
    url: str,
    config: ScannerConfig,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    data: Optional[bytes] = None,
    capture_body: bool = True,
) -> HttpObservation:
    """Perform one bounded read-only request with jitter and retry handling."""
    normalized_method = method.upper()
    if normalized_method not in {"GET", "HEAD", "OPTIONS", "TRACE"}:
        return HttpObservation(
            status_code=None, headers={}, body=b"", content_hash="", bytes_read=0,
            response_time_ms=0.0, retries=0, error=f"method {normalized_method} is not permitted",
            method=normalized_method,
        )
    attempts = max(0, config.retries) + 1
    last_error: Optional[str] = None
    for attempt in range(attempts):
        config.throttle.wait(config.delay.seconds())
        started = time.perf_counter()
        response: Optional[Response] = None
        try:
            cookie_jar = getattr(session, "cookies", None)
            if cookie_jar is not None:
                cookie_jar.clear()
            response = session.request(
                method,
                url,
                headers=dict(headers or {}),
                data=data,
                timeout=config.timeout,
                allow_redirects=False,
                stream=True,
            )
            response_headers = sanitize_headers(response.headers)
            body = b""
            content_hash = ""
            bytes_read = 0
            if capture_body and method.upper() not in {"HEAD", "OPTIONS"}:
                body, content_hash, bytes_read = _capture_response(response, config.max_body_capture)
            status = int(response.status_code)
            declared_length = _content_length(response_headers, 0)
            content_truncated = bool(
                capture_body and method.upper() not in {"HEAD", "OPTIONS"}
                and bytes_read >= config.max_body_capture
                and (not declared_length or declared_length > bytes_read)
            )
            redirect_location = response.headers.get("Location")
            elapsed = (time.perf_counter() - started) * 1000
            response.close()
            if cookie_jar is not None:
                cookie_jar.clear()
            if status in RETRY_STATUSES and attempt < attempts - 1:
                backoff = min(60.0, 2.0 ** attempt)
                retry_after = retry_after_seconds(response_headers.get("Retry-After"))
                wait_for = max(backoff, retry_after or 0.0)
                LOGGER.debug("Retryable HTTP %s for %s; backing off %.1fs", status, redact_url(url), wait_for)
                time.sleep(wait_for)
                continue
            return HttpObservation(
                status_code=status,
                headers=response_headers,
                body=body,
                content_hash=content_hash,
                bytes_read=bytes_read,
                response_time_ms=elapsed,
                retries=attempt,
                method=method.upper(),
                redirect_location=str(redirect_location) if redirect_location else None,
                content_truncated=content_truncated,
            )
        except (Timeout, RequestsConnectionError, SSLError, RequestException) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            if response is not None:
                response.close()
            if attempt < attempts - 1:
                backoff = min(8.0, 2.0 ** attempt)
                LOGGER.debug("Retryable request error for %s; backing off %.1fs", redact_url(url), backoff)
                time.sleep(backoff)
                continue
            elapsed = (time.perf_counter() - started) * 1000
            return HttpObservation(
                status_code=None, headers={}, body=b"", content_hash="", bytes_read=0,
                response_time_ms=elapsed, retries=attempt, error=last_error,
                method=method.upper(),
            )
        except Exception as exc:  # keep one malformed endpoint from killing a run
            last_error = f"{type(exc).__name__}: {exc}"
            if response is not None:
                response.close()
            elapsed = (time.perf_counter() - started) * 1000
            LOGGER.debug("Unexpected request error for %s", redact_url(url), exc_info=True)
            return HttpObservation(
                status_code=None, headers={}, body=b"", content_hash="", bytes_read=0,
                response_time_ms=elapsed, retries=attempt, error=last_error,
                method=method.upper(),
            )
    return HttpObservation(
        status_code=None, headers={}, body=b"", content_hash="", bytes_read=0,
        response_time_ms=0.0, retries=config.retries, error=last_error,
        method=method.upper(),
    )


def join_target_path(base_url: str, path: str) -> str:
    """Join a path while rejecting cross-origin or traversal input."""
    if re.match(r"^(?:s3|gs|azureblob)://", path, re.IGNORECASE):
        return path
    if (
        not path
        or len(path) > MAX_PATH_LENGTH
        or any(ord(char) < 32 or ord(char) == 127 for char in path)
        or "\\" in path
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", path)
        or path.startswith("//")
    ):
        return ""
    decoded = unquote(path)
    if re.search(r"(?:^|/)\.\.(?:/|$)", decoded):
        return ""
    joined = urljoin(base_url, path.lstrip("/") if not path.startswith("/") else path)
    try:
        base = urlparse(base_url)
        candidate = urlparse(joined)
        base_origin = (base.scheme.lower(), base.hostname.lower() if base.hostname else "", base.port or (443 if base.scheme == "https" else 80))
        candidate_origin = (candidate.scheme.lower(), candidate.hostname.lower() if candidate.hostname else "", candidate.port or (443 if candidate.scheme == "https" else 80))
        return joined if base_origin == candidate_origin else ""
    except (TypeError, ValueError):
        return ""


def status_label(status: Optional[int], error: Optional[str] = None) -> str:
    """Classify an HTTP status for reporting."""
    if error:
        return "ERROR"
    if status in SUSPICIOUS_STATUSES:
        return "SUSPICIOUS"
    if status in EXPOSED_STATUSES:
        return "EXPOSED"
    if status in RETRY_STATUSES:
        return "SERVER_ERROR" if status >= 500 else "RATE_LIMITED"
    return "CLEAN"


def initial_severity(entry: WordlistEntry, status: Optional[int], error: Optional[str]) -> str:
    """Assign a baseline severity before content analysis."""
    if error or status is None or status == 404 or status >= 500:
        return "CLEAN"
    if status in SUSPICIOUS_STATUSES:
        return "MEDIUM"
    if entry.category in {"secrets", "cloud", "vcs"}:
        return "HIGH"
    if entry.category in {"config", "backup", "custom"}:
        return "HIGH"
    if entry.category == "api":
        return "LOW" if status in {200, 204} else "MEDIUM"
    return "LOW"


def normalize_body(body: bytes) -> str:
    """Decode a small body sample for regex and technology analysis."""
    return body.decode("utf-8", errors="replace")[:CONTENT_ANALYSIS_BYTES]


def body_fingerprint(body: str) -> str:
    """Build a stable fingerprint that ignores common soft-404 timestamps."""
    normalized = body.lower()
    normalized = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "<uuid>", normalized)
    normalized = re.sub(r"\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)?z?\b", "<date>", normalized)
    normalized = re.sub(r"\b\d+\b", "<number>", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()


def soft_not_found_match(body: str, config: ScannerConfig, content_length: int) -> bool:
    """Return whether a response is sufficiently similar to the missing baseline."""
    if config.baseline_status != 200 or config.baseline_truncated or not body or not config.baseline_body:
        return False
    baseline = config.baseline_body
    if config.baseline_hash and config.baseline_hash == hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest():
        return True
    if len(baseline) < 64 or len(body) < 64:
        return False
    baseline_length = config.baseline_length or len(baseline)
    if abs(content_length - baseline_length) > max(128, int(max(content_length, baseline_length) * 0.2)):
        return False
    similarity = difflib.SequenceMatcher(None, baseline, body, autojunk=False).quick_ratio()
    return similarity >= 0.96 and body_fingerprint(baseline) == body_fingerprint(body)


# ─── SECRET ANALYSIS ─────────────────────────────────────────────────────────

SECRET_PATTERNS: Tuple[Tuple[str, str, str], ...] = (
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", "CRITICAL"),
    ("AWS Secret Key", r"aws_secret_access_key\s*[:=]\s*\S+", "CRITICAL"),
    ("AWS Access Key ID", r"aws_access_key_id\s*[:=]\s*\S+", "CRITICAL"),
    ("GitHub PAT", r"ghp_[A-Za-z0-9]{36}", "HIGH"),
    ("GitHub OAuth", r"gho_[A-Za-z0-9]{36}", "HIGH"),
    ("GitHub User Token", r"ghu_[A-Za-z0-9]{36}", "HIGH"),
    ("GitHub Server Token", r"ghs_[A-Za-z0-9]{36}", "HIGH"),
    ("GitHub Fine-grained PAT", r"github_pat_[A-Za-z0-9_]{82}", "HIGH"),
    ("Google API Key", r"AIza[0-9A-Za-z_-]{35}", "HIGH"),
    ("Google OAuth Token", r"ya29\.[0-9A-Za-z_-]+", "HIGH"),
    ("Slack Token", r"xox[baprs]-[A-Za-z0-9-]{10,72}", "HIGH"),
    ("Stripe Live Secret", r"sk_live_[0-9a-zA-Z]{24,99}", "CRITICAL"),
    ("Stripe Live Publishable", r"pk_live_[0-9a-zA-Z]{24,99}", "MEDIUM"),
    ("Stripe Test Secret", r"sk_test_[0-9a-zA-Z]{24,99}", "HIGH"),
    ("JWT Token", r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "HIGH"),
    ("RSA Private Key", r"-----BEGIN RSA PRIVATE KEY-----", "CRITICAL"),
    ("EC Private Key", r"-----BEGIN EC PRIVATE KEY-----", "CRITICAL"),
    ("DSA Private Key", r"-----BEGIN DSA PRIVATE KEY-----", "CRITICAL"),
    ("OpenSSH Private Key", r"-----BEGIN OPENSSH PRIVATE KEY-----", "CRITICAL"),
    ("PGP Private Key", r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "CRITICAL"),
    ("PKCS8 Private Key", r"-----BEGIN PRIVATE KEY-----", "CRITICAL"),
    ("Bearer Token", r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", "HIGH"),
    ("Basic Authorization", r"\bBasic\s+[A-Za-z0-9+/=]{12,}\b", "HIGH"),
    ("Azure Client Secret", r"(?:client[_-]?secret|azure[_-]?secret)\s*[:=]\s*[\"']?[^\s,\"']+", "CRITICAL"),
    ("NPM Access Token", r"npm_[A-Za-z0-9]{30,50}", "HIGH"),
    ("PyPI Token", r"pypi-[A-Za-z0-9_-]{20,}", "HIGH"),
    ("SendGrid API Key", r"SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}", "HIGH"),
    ("Twilio Auth Token", r"(?:twilio|auth)[_-]?token\s*[:=]\s*[\"']?[0-9a-f]{32}", "HIGH"),
    ("Discord Token", r"[MN][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}", "HIGH"),
    ("DigitalOcean Token", r"dop_v1_[a-f0-9]{64}", "HIGH"),
    ("Password in Config", r"password\s*[:=]\s*[\"']?\S+[\"']?", "MEDIUM"),
    ("Passwd in Config", r"passwd\s*[:=]\s*[\"']?\S+[\"']?", "MEDIUM"),
    ("Secret in Config", r"secret\s*[:=]\s*[\"']?\S+[\"']?", "MEDIUM"),
    ("Token in Config", r"token\s*[:=]\s*[\"']?\S+[\"']?", "MEDIUM"),
    ("API Key in Config", r"api[_-]?key\s*[:=]\s*[\"']?\S+[\"']?", "HIGH"),
    ("DB Connection String", r"connection[_-]?string\s*[:=]\s*[\"']?\S+", "HIGH"),
    ("MongoDB URI", r"mongodb(?:\+srv)?://\S+", "CRITICAL"),
    ("Postgres URI", r"postgresql://\S+", "CRITICAL"),
    ("MySQL URI", r"mysql://\S+", "CRITICAL"),
    ("Redis URI", r"redis://\S+", "HIGH"),
    ("RabbitMQ URI", r"amqp://\S+", "HIGH"),
    ("SMTP URI", r"smtp://\S+", "HIGH"),
    ("Email Address", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "LOW"),
    ("SSN Pattern", r"\b\d{3}[-.]?\d{2}[-.]?\d{4}\b", "HIGH"),
    ("Credit Card Pattern", r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "HIGH"),
)

_COMPILED_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE), severity)
    for name, pattern, severity in SECRET_PATTERNS
)


def mask_value(value: str) -> str:
    """Mask matched material while retaining only a useful prefix and suffix."""
    compact = value.strip()
    if len(compact) <= 8:
        return "*" * len(compact)
    return f"{compact[:4]}{'*' * max(4, len(compact) - 8)}{compact[-4:]}"


def line_number(text: str, offset: int) -> int:
    """Return a one-based line number for a character offset."""
    return text.count("\n", 0, offset) + 1


def safe_evidence(text: str, start: int, end: int) -> str:
    """Describe a match without copying any source line into a report."""
    del text, start, end
    return "matched content was masked"


def luhn_valid(value: str) -> bool:
    """Return whether a digit sequence passes the Luhn checksum."""
    digits = [int(char) for char in value if char.isdigit()]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def analyze_content(body: bytes, url: str) -> List[SecretFinding]:
    """Detect and mask known secret patterns in the first 2000 body bytes."""
    text = normalize_body(body)
    if not text:
        return []
    findings: List[SecretFinding] = []
    seen: Set[Tuple[str, int, str]] = set()
    for finding_type, pattern, severity in _COMPILED_SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0)
            if finding_type == "Credit Card Pattern" and not luhn_valid(raw):
                continue
            key = (finding_type, match.start(), raw[:12])
            if key in seen:
                continue
            seen.add(key)
            findings.append(SecretFinding(
                finding_type=finding_type,
                masked_value=mask_value(raw),
                line=line_number(text, match.start()),
                severity=severity,
                file=url,
                evidence=safe_evidence(text, match.start(), match.end()),
            ))
    return findings


# ─── TECHNOLOGY AND WAF DETECTION ────────────────────────────────────────────


def append_unique(values: List[str], value: str) -> None:
    """Append a non-empty value once."""
    if value and value not in values:
        values.append(value)


def detect_tech(result: ScanResult) -> TechDetection:
    """Detect server, frameworks, CMS, CDN, and WAF from one response."""
    headers = {key.lower(): value for key, value in result.headers.items()}
    body = result.body_sample.lower()
    tech = TechDetection(
        server=headers.get("server", ""),
        powered_by=headers.get("x-powered-by", ""),
    )
    server_value = tech.server.lower()
    powered_value = tech.powered_by.lower()

    server_signatures: Tuple[Tuple[str, str], ...] = (
        ("Apache", "apache"), ("Nginx", "nginx"), ("IIS", "microsoft-iis"),
        ("Cloudflare", "cloudflare"), ("Varnish", "varnish"),
    )
    for label, signature in server_signatures:
        if signature in server_value:
            append_unique(tech.indicators, label)
            if label in {"Cloudflare", "Varnish"}:
                append_unique(tech.cdn, label)
    if "php" in powered_value:
        append_unique(tech.frameworks, "PHP")
    if "asp.net" in powered_value:
        append_unique(tech.frameworks, "ASP.NET")
    if "express" in powered_value:
        append_unique(tech.frameworks, "Node.js / Express")

    body_signatures: Tuple[Tuple[str, str, str], ...] = (
        ("React", "react", "framework"), ("Angular", "ng-version", "framework"),
        ("Vue", "vue", "framework"), ("jQuery", "jquery", "framework"),
        ("WordPress", "wp-content", "cms"), ("WordPress", "wp-includes", "cms"),
        ("Drupal", "sites/default", "cms"), ("Drupal", "drupal.settings.js", "cms"),
        ("Rails", "/rails/active_storage", "framework"), ("Spring Boot", "actuator", "framework"),
    )
    for label, signature, group in body_signatures:
        if signature in body:
            target = tech.cms if group == "cms" else tech.frameworks
            append_unique(target, label)
            append_unique(tech.evidence, f"body:{signature}")
    if "x-rails-env" in headers:
        append_unique(tech.frameworks, "Ruby on Rails")
    if "x-application-context" in headers:
        append_unique(tech.frameworks, "Spring Boot")
    if "x-docker-container" in headers:
        append_unique(tech.indicators, "Docker")
    if "x-generator" in headers:
        append_unique(tech.evidence, f"X-Generator:{headers['x-generator'][:80]}")
        if "wordpress" in headers["x-generator"].lower():
            append_unique(tech.cms, "WordPress")
        if "drupal" in headers["x-generator"].lower():
            append_unique(tech.cms, "Drupal")
    if "x-aspnet-version" in headers:
        append_unique(tech.frameworks, "ASP.NET")
    if "x-runtime" in headers or "x-request-id" in headers and "rails" in powered_value:
        append_unique(tech.frameworks, "Ruby on Rails")
    if "x-shopify-stage" in headers:
        append_unique(tech.indicators, "Shopify")
    if "server-timing" in headers and "cloudflare" in headers:
        append_unique(tech.cdn, "Cloudflare")

    edge_signatures: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
        ("Cloudflare", ("cf-ray", "cf-cache-status", "__cf_bm")),
        ("Akamai", ("akamai", "x-akamai")),
        ("Fastly", ("x-served-by", "x-cache-hits", "fastly")),
        ("CDN77", ("cdn77", "x-cdn")),
    )
    waf_signatures: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
        ("Cloudflare WAF", ("cf-ray", "__cf_bm", "cloudflare")),
        ("AWS WAF", ("x-amzn-waf", "awselb", "awsalb")),
        ("ModSecurity", ("mod_security", "modsecurity")),
        ("Imperva", ("imperva", "incap_ses", "visid_incap")),
    )
    combined = " ".join(f"{key}:{value}" for key, value in headers.items()) + " " + server_value
    for label, signatures in edge_signatures:
        if any(signature in combined for signature in signatures):
            append_unique(tech.cdn, label)
    for label, signatures in waf_signatures:
        if any(signature in combined for signature in signatures):
            append_unique(tech.waf, label)
    if result.status_code in SUSPICIOUS_STATUSES:
        append_unique(tech.waf, "behavioral WAF or access control")
    if "x-powered-by" in headers:
        append_unique(tech.evidence, f"X-Powered-By:{headers['x-powered-by'][:80]}")
    return tech


def detect_waf_from_headers(headers: Mapping[str, str], status: Optional[int]) -> bool:
    """Return whether a response provides a likely WAF signal."""
    lower = " ".join(f"{key}:{value}" for key, value in headers.items()).lower()
    return status in SUSPICIOUS_STATUSES or any(
        token in lower for token in ("cloudflare", "cf-ray", "modsecurity", "imperva", "incap_ses", "x-amzn-waf")
    )


# ─── FILE SCAN ENGINE ────────────────────────────────────────────────────────


def redirect_details(url: str, location: Optional[str]) -> Tuple[str, bool]:
    """Resolve a redirect for reporting without following another origin."""
    if not location:
        return "", False
    try:
        resolved = urljoin(url, location)
        source = urlparse(url)
        target = urlparse(resolved)
        source_origin = (source.scheme.lower(), source.hostname.lower() if source.hostname else "", source.port or (443 if source.scheme == "https" else 80))
        target_origin = (target.scheme.lower(), target.hostname.lower() if target.hostname else "", target.port or (443 if target.scheme == "https" else 80))
        return resolved, source_origin != target_origin
    except (TypeError, ValueError):
        return "", False


def probe_baseline(session: Session, base_url: str, config: ScannerConfig) -> Tuple[str, HttpObservation]:
    """Fetch a randomized missing path to detect soft-404 responses."""
    token = hashlib.sha1(f"{base_url}:{time.time_ns()}".encode("utf-8")).hexdigest()[:16]
    baseline_path = f".bff-v2-not-found-{token}"
    baseline_url = join_target_path(base_url, baseline_path)
    return baseline_path, request_with_retries(session, baseline_url, replace(config, retries=0))


def scan_file(
    session: Session,
    url: str,
    config: ScannerConfig,
    category: str = "custom",
    path: Optional[str] = None,
) -> ScanResult:
    """Scan one URL and perform bounded content and technology analysis."""
    display_path = path or urlparse(url).path or "/"
    if re.match(r"^(?:s3|gs|azureblob)://", display_path, re.IGNORECASE):
        return ScanResult(
            path=display_path, url=url, method="GET", category=category,
            status_label="SKIPPED", severity="INFO", notes=["cloud URI is advisory; not sent as HTTP"],
            skipped=True,
        )
    observation = request_with_retries(session, url, config)
    body_text = normalize_body(observation.body)
    redirect_url, external_redirect = redirect_details(url, observation.redirect_location)
    result = ScanResult(
        path=display_path,
        url=url,
        method="GET",
        category=category,
        status_code=observation.status_code,
        status_label=status_label(observation.status_code, observation.error),
        content_length=_content_length(observation.headers, observation.bytes_read),
        content_type=observation.headers.get("Content-Type", ""),
        response_time_ms=observation.response_time_ms,
        content_hash=observation.content_hash,
        headers=observation.headers,
        body_sample=body_text,
        severity=initial_severity(WordlistEntry(display_path, category), observation.status_code, observation.error),
        error=observation.error,
        retries=observation.retries,
        redirect_url=redirect_url,
        external_redirect=external_redirect,
        content_truncated=observation.content_truncated,
        confidence="low" if observation.content_truncated else "normal",
    )
    if observation.content_truncated:
        result.notes.append("response capture reached the configured body limit")
    if external_redirect:
        result.notes.append("redirect points to another origin; it was not followed")
    if observation.status_code in RETRY_STATUSES:
        result.notes.append("server error or rate limit; not counted as an exposure")
    if result.suspicious:
        result.notes.append("restricted method/status suggests endpoint existence")
    same_baseline = (
        bool(result.content_hash)
        and result.content_hash == config.baseline_hash
        and not config.baseline_truncated
        and not result.content_truncated
        and result.content_length == (config.baseline_length if config.baseline_length is not None else result.content_length)
    )
    similar_baseline = config.soft404 and soft_not_found_match(body_text, config, result.content_length)
    if observation.status_code == 200 and config.soft404 and (same_baseline or similar_baseline):
        result.soft_not_found = True
        result.status_label = "SOFT_404"
        result.severity = "CLEAN"
        result.confidence = "low" if similar_baseline and not same_baseline else result.confidence
        result.notes.append("response matches randomized missing-path baseline")
    elif observation.status_code == 200:
        result.secrets = analyze_content(observation.body, url)
    result.tech = detect_tech(result)
    if result.secrets:
        result.severity = highest_severity([finding.severity for finding in result.secrets] + [result.severity])
        result.notes.append(f"{len(result.secrets)} masked content finding(s)")
    return result


def _content_length(headers: Mapping[str, str], bytes_read: int) -> int:
    """Prefer a trustworthy Content-Length header, then captured byte count."""
    for key, value in headers.items():
        if key.lower() == "content-length":
            try:
                return max(0, int(value))
            except ValueError:
                break
    return bytes_read


def _worker_scan(entry: WordlistEntry, config: ScannerConfig) -> ScanResult:
    """Thread worker that obtains a thread-local session."""
    session = get_thread_session(config)
    url = join_target_path(config.target, entry.path)
    if not url:
        return ScanResult(
            path=entry.path, url="", method="GET", category=entry.category,
            status_label="SKIPPED", severity="INFO", skipped=True,
            notes=["absolute HTTP(S) paths are rejected; scan paths must stay on the target"],
        )
    return scan_file(session, url, config, entry.category, entry.path)


def result_key(result: ScanResult) -> str:
    """Return a stable checkpoint/history key."""
    return f"{result.category}:{result.path}"


def save_checkpoint(path: Path, target: str, results: Sequence[ScanResult], total: int) -> None:
    """Atomically persist partial results for --resume."""
    payload = {
        "target": target,
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total": total,
        "results": [item.to_dict(include_headers=False) for item in results],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent), delete=False) as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
            temporary = Path(handle.name)
        os.chmod(temporary, 0o600)
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def load_checkpoint(path: Path, target: Optional[str] = None, total: Optional[int] = None) -> List[ScanResult]:
    """Load minimally reconstructed results from a compatible checkpoint."""
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.warning("Cannot load checkpoint %s: %s", path, exc)
        return []
    if target is not None and payload.get("target") != target:
        LOGGER.warning("Ignoring checkpoint for a different target: %s", path)
        return []
    if total is not None and payload.get("total") not in {None, total}:
        LOGGER.warning("Ignoring checkpoint with a different wordlist size: %s", path)
        return []
    results: List[ScanResult] = []
    for item in payload.get("results", []):
        try:
            results.append(result_from_dict(item))
        except (TypeError, ValueError, KeyError) as exc:
            LOGGER.debug("Skipping malformed checkpoint row: %s", exc)
    return results


def result_from_dict(item: Mapping[str, Any]) -> ScanResult:
    """Reconstruct a ScanResult from a report/checkpoint mapping."""
    secrets = [SecretFinding(
        finding_type=str(row.get("type", "Unknown")),
        masked_value=str(row.get("masked_value", "")),
        line=int(row.get("line", 0)),
        severity=str(row.get("severity", "LOW")),
        file=str(row.get("file", item.get("url", ""))),
        evidence=str(row.get("evidence", "")),
    ) for row in item.get("secrets", [])]
    tech_data = item.get("tech") or {}
    tech = TechDetection(
        server=str(tech_data.get("server", "")), powered_by=str(tech_data.get("powered_by", "")),
        frameworks=list(tech_data.get("frameworks", [])), cms=list(tech_data.get("cms", [])),
        cdn=list(tech_data.get("cdn", [])), waf=list(tech_data.get("waf", [])),
        indicators=list(tech_data.get("indicators", [])), evidence=list(tech_data.get("evidence", [])),
    )
    status = item.get("status")
    return ScanResult(
        path=str(item.get("path", urlparse(str(item.get("url", ""))).path)),
        url=str(item.get("url", "")), method=str(item.get("method", "GET")),
        category=str(item.get("category", "custom")), status_code=int(status) if status is not None else None,
        status_label=str(item.get("status_label", "CLEAN")), content_length=int(item.get("size", 0) or 0),
        content_type=str(item.get("content_type", "")), response_time_ms=float(item.get("time_ms", 0.0) or 0.0),
        content_hash=str(item.get("content_hash", "")), hash_scope=str(item.get("hash_scope", "captured-body")),
        headers=dict(item.get("headers", {})), secrets=secrets, tech=tech,
        severity=str(item.get("severity", "CLEAN")), notes=list(item.get("notes", [])),
        error=item.get("error"), retries=int(item.get("retries", 0) or 0),
        skipped=bool(item.get("skipped", False)), soft_not_found=bool(item.get("soft_not_found", False)),
        redirect_url=str(item.get("redirect_url", "")), external_redirect=bool(item.get("external_redirect", False)),
        content_truncated=bool(item.get("content_truncated", False)), confidence=str(item.get("confidence", "normal")),
    )


def scan_all(config: ScannerConfig, entries: Sequence[WordlistEntry]) -> List[ScanResult]:
    """Scan paths concurrently, preserving order and checkpointing progress."""
    loaded_prior = load_checkpoint(config.checkpoint_path, config.target, len(entries)) if config.resume else []
    entry_keys = {f"{entry.category}:{entry.path}" for entry in entries}
    prior = [item for item in loaded_prior if result_key(item) in entry_keys]
    results_by_key: Dict[str, ScanResult] = {result_key(item): item for item in prior}
    pending = [entry for entry in entries if f"{entry.category}:{entry.path}" not in results_by_key]
    total = len(entries)
    if prior:
        LOGGER.info("Resuming %d completed paths; %d remain", len(prior), len(pending))

    progress: Any = None
    if not config.quiet and not config.no_progress and _tqdm is not None:
        progress = _tqdm(total=total, initial=len(prior), desc="Scanning", unit="files", leave=True)
    elif not config.quiet and not config.no_progress:
        print(f"Scanning... {len(prior)}/{total}")

    futures: Dict[Future[ScanResult], WordlistEntry] = {}
    executor = ThreadPoolExecutor(max_workers=config.threads, thread_name_prefix="bff-v2")
    try:
        for entry in pending:
            futures[executor.submit(_worker_scan, entry, config)] = entry
        for future in as_completed(futures):
            entry = futures[future]
            try:
                result = future.result()
            except Exception as exc:
                LOGGER.debug("Worker failed for %s", entry.path, exc_info=True)
                result = ScanResult(
                    path=entry.path, url=join_target_path(config.target, entry.path), method="GET",
                    category=entry.category, status_label="CLEAN", severity="CLEAN",
                    error=f"worker error: {type(exc).__name__}: {exc}",
                )
            results_by_key[result_key(result)] = result
            if progress is not None:
                progress.update(1)
            if config.resume:
                save_checkpoint(config.checkpoint_path, config.target, list(results_by_key.values()), total)
    except KeyboardInterrupt as exc:
        partial = [results_by_key[key] for key in sorted(results_by_key)]
        if config.resume:
            save_checkpoint(config.checkpoint_path, config.target, partial, total)
        for future in futures:
            future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        if progress is not None:
            progress.close()
        raise ScanCancelled(partial) from exc
    finally:
        if progress is not None:
            progress.close()
        executor.shutdown(wait=True)

    ordered = [results_by_key[f"{entry.category}:{entry.path}"] for entry in entries if f"{entry.category}:{entry.path}" in results_by_key]
    if config.resume:
        try:
            config.checkpoint_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            LOGGER.debug("Cannot remove checkpoint: %s", exc)
    return ordered


# ─── SECURITY HEADERS ────────────────────────────────────────────────────────

SECURITY_HEADERS: Dict[str, Tuple[str, str]] = {
    "Content-Security-Policy": ("CRITICAL", "controls script and resource origins"),
    "Strict-Transport-Security": ("CRITICAL", "enforces HTTPS for browsers"),
    "X-Frame-Options": ("CRITICAL", "reduces clickjacking risk"),
    "X-Content-Type-Options": ("CRITICAL", "prevents MIME sniffing"),
    "X-XSS-Protection": ("HIGH", "legacy browser XSS control"),
    "Referrer-Policy": ("HIGH", "limits referrer data leakage"),
    "Permissions-Policy": ("HIGH", "limits browser capabilities"),
    "Cache-Control": ("MEDIUM", "controls sensitive response caching"),
    "Pragma": ("MEDIUM", "legacy cache control"),
}
INFO_HEADERS: Tuple[str, ...] = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "Via")


def header_state(header: str, value: Optional[str]) -> Tuple[str, str]:
    """Classify a header as present, missing, or weak."""
    if value is None or not value.strip():
        return "missing", "header not returned"
    normalized = value.strip().lower()
    if header == "Strict-Transport-Security":
        match = re.search(r"max-age\s*=\s*(\d+)", normalized)
        if not match or int(match.group(1)) < 15_552_000:
            return "weak", "HSTS max-age is below six months"
    if header == "X-Frame-Options" and normalized == "frame-ancestors in csp":
        return "present", "frame-ancestors directive supplies the frame policy"
    if header == "X-Frame-Options" and normalized not in {"deny", "sameorigin"}:
        return "weak", "unexpected frame policy value"
    if header == "X-Content-Type-Options" and normalized != "nosniff":
        return "weak", "value should be nosniff"
    if header == "Referrer-Policy" and normalized in {"unsafe-url", "no-referrer-when-downgrade"}:
        return "weak", "policy permits broad referrer disclosure"
    if header == "Permissions-Policy" and normalized in {"*", "geolocation=*"}:
        return "weak", "policy permits broad browser capability access"
    if header == "Cache-Control" and "public" in normalized:
        return "weak", "public caching may expose sensitive content"
    return "present", "configured"


def check_headers(session: Session, url: str, config: ScannerConfig) -> List[HeaderCheck]:
    """GET the root URL and evaluate required, weak, and informational headers."""
    observation = request_with_retries(session, url, config, capture_body=False)
    if observation.error:
        return [HeaderCheck(name, "unknown", "", "INFO", f"{note}; request failed: {redact_sensitive_text(observation.error)}") for name, (_severity, note) in SECURITY_HEADERS.items()]
    headers = {key.lower(): value for key, value in observation.headers.items()}
    checks: List[HeaderCheck] = []
    csp = headers.get("content-security-policy")
    for name, (severity, note) in SECURITY_HEADERS.items():
        value = headers.get(name.lower())
        if name == "X-Frame-Options" and not value and csp and "frame-ancestors" in csp.lower():
            value = "frame-ancestors in CSP"
        state, state_note = header_state(name, value)
        checks.append(HeaderCheck(name, state, value or "", severity, f"{note}; {state_note}"))
    for name in INFO_HEADERS:
        value = headers.get(name.lower())
        checks.append(HeaderCheck(name, "present" if value else "missing", value or "", "INFO", "information disclosure header"))
    return checks


def header_observation(session: Session, url: str, config: ScannerConfig) -> HttpObservation:
    """Fetch a root response for technology detection."""
    return request_with_retries(session, url, config, capture_body=True)


# ─── TLS / SSL ANALYSIS ──────────────────────────────────────────────────────


def flatten_cert_name(items: Any) -> str:
    """Flatten ssl.getpeercert subject/issuer tuples."""
    values: List[str] = []
    for group in items or []:
        for pair in group:
            if len(pair) >= 2:
                values.append(f"{pair[0]}={pair[1]}")
    return ", ".join(values)


def parse_certificate_expiry(cert: Mapping[str, Any]) -> Tuple[str, Optional[int], str]:
    """Return expiry string, days remaining, and severity."""
    value = cert.get("notAfter")
    if not value:
        return "", None, "INFO"
    try:
        timestamp = ssl.cert_time_to_seconds(str(value))
        expiry = datetime.fromtimestamp(timestamp, timezone.utc)
        days = (expiry - datetime.now(timezone.utc)).days
        if days < 0:
            severity = "CRITICAL"
        elif days < 30:
            severity = "HIGH"
        elif days < 90:
            severity = "MEDIUM"
        else:
            severity = "INFO"
        return expiry.isoformat(timespec="seconds"), days, severity
    except (TypeError, ValueError, OverflowError):
        return str(value), None, "INFO"


def protocol_probe(host: str, port: int, version: ssl.TLSVersion) -> Tuple[str, str]:
    """Probe one TLS version without certificate verification."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw_socket: Optional[socket.socket] = None
    wrapped: Optional[ssl.SSLSocket] = None
    try:
        context.minimum_version = version
        context.maximum_version = version
        raw_socket = socket.create_connection((host, port), timeout=5)
        wrapped = context.wrap_socket(raw_socket, server_hostname=host)
        cipher = wrapped.cipher()[0] if wrapped.cipher() else "unknown"
        return "supported", cipher
    except (OSError, ssl.SSLError, ValueError) as exc:
        return "not supported", str(exc)[:120]
    finally:
        if wrapped is not None:
            wrapped.close()
        elif raw_socket is not None:
            raw_socket.close()


def decode_certificate_dict(cert_der: bytes) -> Dict[str, Any]:
    """Decode a DER certificate with the stdlib's private test decoder when available."""
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None or not cert_der:
        return {}
    temporary: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".pem", delete=False) as handle:
            handle.write(ssl.DER_cert_to_PEM_cert(cert_der))
            temporary = Path(handle.name)
        decoded = decoder(str(temporary))
        return dict(decoded) if isinstance(decoded, dict) else {}
    except (OSError, ssl.SSLError, ValueError, TypeError):
        return {}
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass


def parse_openssl_certificate(cert_der: bytes) -> Tuple[str, Optional[int], str]:
    """Parse public-key and signature metadata when the system has OpenSSL."""
    if not cert_der or shutil.which("openssl") is None:
        return "unknown", None, "unknown"
    try:
        completed = subprocess.run(
            ["openssl", "x509", "-noout", "-text"],
            input=ssl.DER_cert_to_PEM_cert(cert_der).encode("ascii"),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        text = completed.stdout.decode("utf-8", errors="replace")
        key_match = re.search(r"Public Key Algorithm:\s*([^\n]+)", text, re.IGNORECASE)
        size_match = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text, re.IGNORECASE)
        sig_match = re.search(r"Signature Algorithm:\s*([^\n]+)", text, re.IGNORECASE)
        key_type = key_match.group(1).strip() if key_match else "unknown"
        key_size = int(size_match.group(1)) if size_match else None
        signature = sig_match.group(1).strip() if sig_match else "unknown"
        return key_type, key_size, signature
    except (OSError, subprocess.SubprocessError, ValueError):
        return "unknown", None, "unknown"


def evaluate_key_security(key_type: str, key_size: Optional[int]) -> str:
    """Evaluate certificate public-key strength against conservative baselines."""
    normalized = key_type.lower()
    if key_size is None:
        return "INFO"
    if "rsa" in normalized and key_size < 2048:
        return "CRITICAL"
    if ("ec" in normalized or "elliptic" in normalized) and key_size < 256:
        return "CRITICAL"
    if "dsa" in normalized and key_size < 2048:
        return "CRITICAL"
    return "INFO"


def evaluate_signature_security(signature: str) -> str:
    """Flag legacy SHA-1 certificate signatures."""
    return "CRITICAL" if "sha1" in signature.lower() else "INFO"


def analyze_ssl(host: str, port: int = 443) -> SSLReport:
    """Collect passive certificate, protocol, cipher, and chain observations."""
    report = SSLReport(host=host, port=port)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw_socket: Optional[socket.socket] = None
    wrapped: Optional[ssl.SSLSocket] = None
    try:
        raw_socket = socket.create_connection((host, port), timeout=10)
        wrapped = context.wrap_socket(raw_socket, server_hostname=host)
        cert = wrapped.getpeercert()
        cert_der = wrapped.getpeercert(binary_form=True)
        if not cert and cert_der:
            cert = decode_certificate_dict(cert_der)
        report.connected = True
        report.subject = flatten_cert_name(cert.get("subject"))
        report.issuer = flatten_cert_name(cert.get("issuer"))
        report.sans = [str(value) for kind, value in cert.get("subjectAltName", []) if kind == "DNS"]
        report.expires_at, report.days_remaining, report.expiry_severity = parse_certificate_expiry(cert)
        report.key_type, report.key_size, report.signature_algorithm = parse_openssl_certificate(cert_der)
        report.key_severity = evaluate_key_security(report.key_type, report.key_size)
        report.signature_severity = evaluate_signature_security(report.signature_algorithm)
        if report.key_severity == "CRITICAL":
            report.notes.append("certificate public key is below the configured strength baseline")
        if report.signature_severity == "CRITICAL":
            report.notes.append("certificate uses a SHA-1 signature")
        report.cipher = wrapped.cipher()[0] if wrapped.cipher() else ""
        if report.cipher and any(token in report.cipher.upper() for token in ("RC4", "DES", "3DES", "NULL", "EXPORT")):
            report.weak_ciphers.append(report.cipher)
        report.ocsp_stapling = "present" if getattr(wrapped, "ocsp_response", None) else "not stapled or unavailable"
        for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            name = version.name.replace("TLSv", "TLS ")
            state, detail = protocol_probe(host, port, version)
            report.protocols[name] = state
            if state == "supported" and version in {ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1}:
                report.weak_protocols.append(name)
            if state == "not supported":
                LOGGER.debug("TLS %s probe: %s", name, detail)
        if report.weak_protocols:
            report.notes.append("legacy TLS protocol support detected: " + ", ".join(report.weak_protocols))
        # Python's stdlib intentionally does not expose the public-key size or
        # signature algorithm from a peer certificate.  Report that honestly.
        report.notes.append("key size/signature algorithm require certificate parsing support beyond stdlib")
        report.heartbleed = "not actively tested; no exploit payload sent"
    except (OSError, ssl.SSLError, socket.timeout) as exc:
        report.error = f"{type(exc).__name__}: {exc}"
        report.notes.append("TLS handshake or certificate inspection failed")
    finally:
        if wrapped is not None:
            wrapped.close()
        elif raw_socket is not None:
            raw_socket.close()

    # A separate verified handshake reports chain validity without preventing
    # the audit-mode connection above from collecting an expired certificate.
    verified = ssl.create_default_context()
    verified_sock: Optional[ssl.SSLSocket] = None
    verified_raw: Optional[socket.socket] = None
    try:
        verified_raw = socket.create_connection((host, port), timeout=8)
        verified_sock = verified.wrap_socket(verified_raw, server_hostname=host)
        report.chain_valid = True
    except (OSError, ssl.SSLError, socket.timeout):
        report.chain_valid = False
    finally:
        if verified_sock is not None:
            verified_sock.close()
        elif verified_raw is not None:
            verified_raw.close()
    return report


# ─── DNS / SUBDOMAIN ENUMERATION ─────────────────────────────────────────────


def is_ip_address(host: str) -> bool:
    """Return whether a host is an IP literal."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def base_domain(host: str) -> Optional[str]:
    """Extract a practical base domain without requiring a public-suffix DB."""
    clean = host.strip(".").lower()
    if not clean or is_ip_address(clean):
        return None
    labels = clean.split(".")
    if len(labels) < 2:
        return clean
    if len(labels[-1]) == 2 and labels[-2] in {"co", "com", "net", "org", "gov", "ac"} and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def resolver_nameserver() -> str:
    """Read the first configured resolver for optional dnslib queries."""
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("nameserver"):
                return line.split()[1]
    except (OSError, IndexError):
        pass
    return "8.8.8.8"


def query_dns_records(name: str, record_type: str = "A") -> Tuple[List[str], List[str]]:
    """Resolve A/AAAA and best-effort CNAME data using dnslib or socket."""
    ips: List[str] = []
    cnames: List[str] = []
    if DNSLIB_AVAILABLE and dnslib is not None:
        try:
            request = dnslib.DNSRecord.question(name, record_type)
            reply = request.send(resolver_nameserver(), 53, timeout=2)
            parsed = dnslib.DNSRecord.parse(reply)
            for answer in parsed.rr:
                if answer.rtype == dnslib.QTYPE.CNAME:
                    cnames.append(str(answer.rdata).rstrip("."))
                elif answer.rtype in {dnslib.QTYPE.A, dnslib.QTYPE.AAAA}:
                    ips.append(str(answer.rdata))
            return sorted(set(ips)), sorted(set(cnames))
        except Exception as exc:
            LOGGER.debug("dnslib query failed for %s: %s", name, exc)
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        ips = sorted({str(info[4][0]) for info in infos})
    except socket.gaierror:
        ips = []
    return ips, cnames


def http_probe_host(host: str, scheme: str, config: ScannerConfig) -> Tuple[Optional[int], TechDetection]:
    """Make one lightweight root request for a resolved subdomain."""
    session = build_session(config)
    try:
        url = f"{scheme}://{host}/"
        observation = request_with_retries(session, url, replace(config, retries=0), capture_body=True)
        result = ScanResult(
            path="/", url=url, method="GET", category="dns", status_code=observation.status_code,
            status_label=status_label(observation.status_code, observation.error),
            headers=observation.headers, body_sample=normalize_body(observation.body),
        )
        return observation.status_code, detect_tech(result)
    finally:
        session.close()


def enumerate_dns(config: ScannerConfig) -> List[DNSFinding]:
    """Enumerate common subdomains and perform bounded HTTP/HTTPS probes."""
    host, _port = target_host_port(config.target)
    domain = base_domain(host)
    if not domain:
        LOGGER.warning("DNS enumeration skipped: target is an IP literal")
        return []
    wildcard_label = f"bff-wildcard-{hashlib.sha1(domain.encode()).hexdigest()[:8]}.{domain}"
    wildcard_ips, _wildcard_cnames = query_dns_records(wildcard_label)
    findings: List[DNSFinding] = []
    for label in SUBDOMAINS[:max(1, min(config.dns_limit, 200))]:
        fqdn = f"{label}.{domain}"
        ips, cnames = query_dns_records(fqdn)
        if not ips and not cnames:
            continue
        finding = DNSFinding(
            subdomain=label, fqdn=fqdn, ips=ips, cname=cnames,
            wildcard=bool(wildcard_ips and set(ips).intersection(wildcard_ips)),
        )
        if finding.wildcard:
            finding.notes.append("matches wildcard DNS response")
        if cnames and not ips and any(token in " ".join(cnames).lower() for token in (
            "github.io", "herokuapp.com", "s3.amazonaws.com", "cloudfront.net",
            "azurewebsites.net", "readthedocs.io", "pantheon.io",
        )):
            finding.potential_takeover = True
            finding.notes.append("CNAME points at a known hosted-service pattern but has no address")
        try:
            finding.http_status, finding.tech = http_probe_host(fqdn, "http", config)
        except Exception as exc:
            finding.notes.append(f"HTTP probe failed: {type(exc).__name__}")
        try:
            finding.https_status, https_tech = http_probe_host(fqdn, "https", config)
            for value in https_tech.frameworks + https_tech.cms + https_tech.cdn + https_tech.waf:
                append_unique(finding.tech.indicators, value)
        except Exception as exc:
            LOGGER.debug("HTTPS subdomain probe failed for %s: %s", fqdn, exc)
        findings.append(finding)
    return findings


# ─── WAF BEHAVIORAL PROBES ───────────────────────────────────────────────────


def encoded_variants(url: str) -> List[Tuple[str, str]]:
    """Return bounded URL variants used for defensive WAF behavior comparison."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    variants: List[Tuple[str, str]] = []
    replacements = (
        ("url-encoded-dot", path.replace(".", "%2E", 1)),
        ("encoded-character", path.replace(".env", ".%65nv", 1)),
        ("double-encoded-dot", path.replace(".", "%252E", 1)),
        ("dot-segment", path.replace("/.env", "/.%2e/env", 1)),
        ("encoded-slash", path.replace("/.env", "/..%2f.env", 1)),
        ("parent-segment", path.replace("/.env", "/%2e%2e/.env", 1)),
        ("trailing-slash", path.rstrip("/") + "/"),
        ("case-variant", path.upper()),
        ("query-variant", path + "?bff_probe=1"),
    )
    for name, candidate in replacements:
        if candidate != path:
            variants.append((name, urlunparse((parsed.scheme, parsed.netloc, candidate, "", "", ""))))
    # Fragments are not sent to an HTTP server; retain this fact in reports.
    variants.append(("fragment-not-sent", url + "#bff_probe"))
    return variants


def raw_http_version_probe(url: str, version: str) -> Optional[int]:
    """Probe HTTP/1.0 or HTTP/1.1 directly for behavior comparison.

    This intentionally bypasses proxy configuration and is used only for the
    small WAF probe set.  A failure is recorded as no observation rather than
    treated as a vulnerability.
    """
    parsed = urlparse(url)
    host = parsed.hostname
    if not host or parsed.scheme not in {"http", "https"}:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    connection: Any = None
    try:
        if parsed.scheme == "https":
            context = ssl._create_unverified_context()
            connection = http.client.HTTPSConnection(host, port, timeout=5, context=context)
        else:
            connection = http.client.HTTPConnection(host, port, timeout=5)
        connection._http_vsn = 10 if version == "HTTP/1.0" else 11
        connection._http_vsn_str = version
        connection.request("GET", path, headers={"User-Agent": DEFAULT_USER_AGENT, "Connection": "close"})
        response = connection.getresponse()
        status = int(response.status)
        response.close()
        return status
    except (OSError, ssl.SSLError, http.client.HTTPException):
        return None
    finally:
        if connection is not None:
            connection.close()


def try_waf_bypass(session: Session, url: str, config: ScannerConfig) -> List[BypassFinding]:
    """Run bounded, non-destructive WAF behavior probes for one restricted URL."""
    findings: List[BypassFinding] = []
    for technique, candidate in encoded_variants(url):
        if technique == "fragment-not-sent":
            findings.append(BypassFinding(technique, "GET", candidate, None, False, "fragment is client-side and was not requested"))
            continue
        observation = request_with_retries(session, candidate, replace(config, retries=0), capture_body=False)
        worked = observation.status_code in {200, 201, 204, 301, 302}
        findings.append(BypassFinding(technique, "GET", candidate, observation.status_code, worked, "variant returned an accessible status" if worked else "no bypass observed"))
    # HEAD, OPTIONS, and TRACE are read-only protocol probes.  PATCH/POST/
    # DELETE are intentionally excluded because an endpoint may mutate state.
    for method in ("HEAD", "OPTIONS", "TRACE"):
        observation = request_with_retries(session, url, replace(config, retries=0), method=method, capture_body=False)
        worked = observation.status_code in {200, 201, 204, 301, 302}
        findings.append(BypassFinding(f"method-{method.lower()}", method, url, observation.status_code, worked, "method accepted" if worked else "method not useful"))
    for header_name in ("X-Original-URL", "X-Rewrite-URL", "X-Custom-IP-Authorization"):
        observation = request_with_retries(session, url, replace(config, retries=0), headers={header_name: urlparse(url).path}, capture_body=False)
        worked = observation.status_code in {200, 201, 204, 301, 302}
        findings.append(BypassFinding(f"header-{header_name.lower()}", "GET", url, observation.status_code, worked, "override accepted" if worked else "no override observed"))
    if config.proxy:
        findings.append(BypassFinding("http-version-probe", "GET", url, None, False, "skipped because direct socket probes do not use the configured proxy"))
    else:
        for version in ("HTTP/1.0", "HTTP/1.1"):
            status = raw_http_version_probe(url, version)
            worked = status in {200, 201, 204, 301, 302}
            findings.append(BypassFinding(f"{version.lower()}-probe", "GET", url, status, worked, "version returned an accessible status" if worked else "no accessible response"))
    return findings


def choose_bypass_targets(results: Sequence[ScanResult], root_tech: TechDetection, limit: int = MAX_WAF_PROBES) -> List[ScanResult]:
    """Select a bounded set of interesting restricted paths for WAF probes."""
    if not (root_tech.waf or any(result.tech.waf for result in results)):
        return []
    candidates = [result for result in results if result.status_code in SUSPICIOUS_STATUSES and not result.skipped]
    candidates.sort(key=lambda result: (0 if result.category in {"secrets", "vcs", "config"} else 1, result.path))
    return candidates[:max(1, min(limit, 20))]


# ─── HISTORY AND CHANGE TRACKING ────────────────────────────────────────────


def history_key(target: str) -> str:
    """Normalize a target for history storage."""
    return target.rstrip("/")


def load_history(target: str, path: str = HISTORY_FILE) -> Dict[str, Any]:
    """Load the target's timestamped history mapping."""
    history_path = Path(path).expanduser()
    if not history_path.is_file():
        return {}
    try:
        data = json.loads(history_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.warning("Cannot load history: %s", exc)
        return {}
    target_data = data.get(history_key(target), {})
    return target_data if isinstance(target_data, dict) else {}


def history_latest(target_history: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Return the most recent result list from a history target mapping."""
    if not target_history:
        return []
    timestamps = sorted(str(key) for key in target_history)
    latest = target_history.get(timestamps[-1], [])
    return list(latest) if isinstance(latest, list) else []


def save_history(
    target: str,
    results: Sequence[ScanResult],
    path: str = HISTORY_FILE,
) -> None:
    """Append a bounded, masked result snapshot to local history atomically."""
    history_path = Path(path).expanduser()
    with _HISTORY_LOCK:
        data: Dict[str, Any] = {}
        if history_path.is_file():
            try:
                loaded = json.loads(history_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, json.JSONDecodeError):
                data = {}
        target_key = history_key(target)
        target_data = data.get(target_key)
        if not isinstance(target_data, dict):
            target_data = {}
            data[target_key] = target_data
        timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        while timestamp in target_data:
            timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        target_data[timestamp] = [
            {
                "path": redact_sensitive_text(result.path),
                "category": result.category,
                "status": result.status_code,
                "size": result.content_length,
                "hash": result.content_hash,
                "severity": result.severity,
                "exposed": result.exposed,
            }
            for result in results
        ]
        for old_timestamp in sorted(target_data)[:-MAX_HISTORY_SNAPSHOTS]:
            target_data.pop(old_timestamp, None)
        history_path.parent.mkdir(parents=True, exist_ok=True)
        temporary: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=str(history_path.parent), prefix=f".{history_path.name}.", delete=False
            ) as handle:
                json.dump(data, handle, indent=2, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
                temporary = Path(handle.name)
            os.chmod(temporary, 0o600)
            temporary.replace(history_path)
        finally:
            if temporary is not None and temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass


def compare_history(old: Sequence[Mapping[str, Any]], new: Sequence[Mapping[str, Any]]) -> HistoryDiff:
    """Compare path/status/size/hash snapshots for new, resolved, and changed rows."""
    old_map = {f"{row.get('category', 'custom')}:{row.get('path', '')}": row for row in old}
    new_map = {f"{row.get('category', 'custom')}:{row.get('path', '')}": row for row in new}
    diff = HistoryDiff()
    for key, row in new_map.items():
        if _is_exposure_record(row) and not _is_exposure_record(old_map.get(key, {})):
            diff.new.append(dict(row))
        elif key in old_map and (
            row.get("status") != old_map[key].get("status")
            or row.get("size") != old_map[key].get("size")
            or row.get("hash") != old_map[key].get("hash")
        ):
            diff.changed.append({"before": dict(old_map[key]), "after": dict(row)})
    for key, row in old_map.items():
        if _is_exposure_record(row) and not _is_exposure_record(new_map.get(key, {})):
            diff.resolved.append(dict(row))
    return diff


def _is_exposure_record(row: Mapping[str, Any]) -> bool:
    """Return whether a history row represents an exposure."""
    status = row.get("status")
    return bool(row.get("exposed")) or status in EXPOSED_STATUSES


def history_diff_for_bundle(config: ScannerConfig, results: Sequence[ScanResult]) -> HistoryDiff:
    """Load, compare, and save a history snapshot when enabled."""
    if not config.history_enabled:
        return HistoryDiff()
    target_history = load_history(config.target, config.history_file)
    old = history_latest(target_history)
    new = [
        {
            "path": redact_sensitive_text(result.path), "category": result.category, "status": result.status_code,
            "size": result.content_length, "hash": result.content_hash,
            "severity": result.severity, "exposed": result.exposed,
        }
        for result in results
    ]
    diff = compare_history(old, new)
    save_history(config.target, results, config.history_file)
    return diff


# ─── RISK SCORING ────────────────────────────────────────────────────────────

SEVERITY_ORDER: Tuple[str, ...] = ("CLEAN", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_POINTS: Dict[str, int] = {"CLEAN": 0, "INFO": 0, "LOW": 2, "MEDIUM": 7, "HIGH": 15, "CRITICAL": 30}


def highest_severity(values: Sequence[str]) -> str:
    """Return the most severe label in a sequence."""
    return max(values or ["CLEAN"], key=lambda value: SEVERITY_ORDER.index(value) if value in SEVERITY_ORDER else 0)


def risk_breakdown(
    results: Sequence[ScanResult],
    headers: Sequence[HeaderCheck] = (),
    ssl_report: Optional[SSLReport] = None,
    dns: Sequence[DNSFinding] = (),
) -> Dict[str, int]:
    """Return explainable, capped score contributions by control area."""
    breakdown = {"file_exposure": 0, "secrets": 0, "headers": 0, "tls": 0, "dns": 0}
    counted: Set[Tuple[str, str]] = set()
    for result in results:
        if result.exposed or result.suspicious:
            key = (result.category, result.path)
            if key not in counted:
                breakdown["file_exposure"] += SEVERITY_POINTS.get(result.severity, 0)
                counted.add(key)
            breakdown["secrets"] += sum(SEVERITY_POINTS.get(secret.severity, 0) for secret in result.secrets)
    for check in headers:
        if check.state == "missing":
            breakdown["headers"] += {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 1}.get(check.severity, 0)
        elif check.state == "weak":
            breakdown["headers"] += {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}.get(check.severity, 0)
    if ssl_report:
        if ssl_report.expiry_severity == "CRITICAL":
            breakdown["tls"] += 20
        elif ssl_report.expiry_severity == "HIGH":
            breakdown["tls"] += 8
        if ssl_report.chain_valid is False:
            breakdown["tls"] += 5
        if ssl_report.key_severity == "CRITICAL":
            breakdown["tls"] += 20
        if ssl_report.signature_severity == "CRITICAL":
            breakdown["tls"] += 20
        breakdown["tls"] += min(10, 3 * len(ssl_report.weak_ciphers))
        breakdown["tls"] += min(10, 5 * len(ssl_report.weak_protocols))
    breakdown["dns"] = min(20, 20 * sum(1 for item in dns if item.potential_takeover))
    return breakdown


def calculate_risk_score(
    results: Sequence[ScanResult],
    headers: Sequence[HeaderCheck] = (),
    ssl_report: Optional[SSLReport] = None,
    dns: Sequence[DNSFinding] = (),
) -> int:
    """Calculate a deterministic 0-100 risk score from findings."""
    return min(100, max(0, sum(risk_breakdown(results, headers, ssl_report, dns).values())))


def risk_rating(score: int) -> str:
    """Map a 0-100 score to a human-readable rating."""
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "CLEAN"


def recommendation_for(score: int, secrets: int) -> str:
    """Return a concise remediation recommendation."""
    if secrets:
        return "Rotate all exposed credentials immediately, remove public copies, and review access logs."
    if score >= 75:
        return "Immediate remediation required; restrict sensitive paths and review the complete deployment."
    if score >= 50:
        return "Prioritize exposed configuration, backup, and endpoint findings."
    if score >= 25:
        return "Harden missing controls and remove unnecessary public artifacts."
    if score > 0:
        return "Review informational findings and maintain secure response defaults."
    return "No reportable exposure was observed in the selected checks."


# ─── REPORT SERIALIZATION ────────────────────────────────────────────────────


def bundle_score(bundle: ScanBundle) -> int:
    """Calculate a bundle's current risk score."""
    return calculate_risk_score(bundle.results, bundle.headers, bundle.ssl_report, bundle.dns)


def bundle_metadata(bundle: ScanBundle) -> Dict[str, Any]:
    """Build report metadata shared by JSON, HTML, and text outputs."""
    score = bundle_score(bundle)
    secret_count = sum(len(result.secrets) for result in bundle.results)
    counts = {label: sum(1 for result in bundle.results if result.severity == label) for label in SEVERITY_ORDER}
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "author": AUTHOR,
        "target": redact_url(bundle.config.target),
        "mode": bundle.config.mode,
        "threads": bundle.config.threads,
        "delay_ms": {"min": bundle.config.delay.minimum, "max": bundle.config.delay.maximum},
        "started_at": bundle.started_at,
        "duration_seconds": round(bundle.duration_seconds, 3),
        "risk_score": score,
        "risk_rating": risk_rating(score),
        "risk_breakdown": risk_breakdown(bundle.results, bundle.headers, bundle.ssl_report, bundle.dns),
        "recommendation": recommendation_for(score, secret_count),
        "counts": counts,
        "files_scanned": len(bundle.results),
        "exposed": sum(1 for result in bundle.results if result.exposed),
        "suspicious": sum(1 for result in bundle.results if result.suspicious),
        "secrets": secret_count,
        "interrupted": bundle.interrupted,
        "errors": [redact_sensitive_text(error) for error in bundle.errors],
    }


def bundle_to_dict(bundle: ScanBundle) -> Dict[str, Any]:
    """Return the complete machine-readable report structure."""
    score = bundle_score(bundle)
    return {
        "metadata": bundle_metadata(bundle),
        "results": [result.to_dict() for result in bundle.results],
        "secrets": [finding.to_dict() for result in bundle.results for finding in result.secrets],
        "headers": [check.to_dict() for check in bundle.headers],
        "ssl": bundle.ssl_report.to_dict() if bundle.ssl_report else {},
        "dns": [item.to_dict() for item in bundle.dns],
        "tech": bundle.root_tech.to_dict(),
        "bypasses": [item.to_dict() for item in bundle.bypasses],
        "history": bundle.history.to_dict(),
        "comparison": redact_data(bundle.comparison or {}),
        "risk": {"score": score, "rating": risk_rating(score)},
    }


def table_text(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    """Render a table with tabulate or a dependency-free fallback."""
    if _tabulate is not None:
        return str(_tabulate(rows, headers=headers, tablefmt="rounded_outline"))
    widths = [len(str(header)) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(str(value)))
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"
    lines = [border, "|" + "|".join(f" {str(header).ljust(widths[i])} " for i, header in enumerate(headers)) + "|", border]
    for row in rows:
        lines.append("|" + "|".join(f" {str(value).ljust(widths[i])} " for i, value in enumerate(row)) + "|")
    lines.append(border)
    return "\n".join(lines)


def generate_text_report(bundle: ScanBundle) -> str:
    """Generate terminal-friendly plain text output."""
    metadata = bundle_metadata(bundle)
    lines = [
        f"{TOOL_NAME.upper()} v{VERSION}",
        "=" * 30,
        f"Target: {redact_url(bundle.config.target)}",
        f"Mode: {bundle.config.mode} | Threads: {bundle.config.threads}",
        f"Started: {bundle.started_at} | Duration: {bundle.duration_seconds:.2f}s",
        "",
        "RESULTS",
    ]
    rows: List[List[Any]] = []
    for result in bundle.results:
        if not bundle.config.verbose and not result.exposed and not result.suspicious and not result.error:
            continue
        notes = "; ".join(result.notes[:2])
        rows.append([result.severity, redact_sensitive_text(result.path), result.status_code or "ERR", format_size(result.content_length), f"{result.response_time_ms:.0f}ms", redact_sensitive_text(notes)])
    if rows:
        lines.append(table_text(("SEVERITY", "PATH", "CODE", "SIZE", "TIME", "NOTES"), rows))
    else:
        lines.append("No reportable file responses. Use --verbose to show clean paths.")

    lines.extend(["", "SECURITY HEADERS"])
    if bundle.headers:
        lines.append(table_text(("STATE", "HEADER", "SEVERITY", "VALUE", "NOTE"), [[header_icon(item.state), item.header, item.severity, redact_sensitive_text(item.value) or "—", redact_sensitive_text(item.note)] for item in bundle.headers]))
    else:
        lines.append("Not enabled.")

    lines.extend(["", "SECRET FINDINGS"])
    secret_rows = [[item.severity, item.finding_type, item.masked_value, item.line, item.file] for result in bundle.results for item in result.secrets]
    lines.append(table_text(("SEVERITY", "TYPE", "MASKED VALUE", "LINE", "FILE"), secret_rows) if secret_rows else "None detected.")

    if bundle.ssl_report:
        lines.extend(["", "SSL / TLS", table_text(("FIELD", "VALUE"), [["Subject", bundle.ssl_report.subject], ["Issuer", bundle.ssl_report.issuer], ["Expiry", f"{bundle.ssl_report.expires_at} ({bundle.ssl_report.days_remaining} days)"], ["Chain valid", bundle.ssl_report.chain_valid], ["Cipher", bundle.ssl_report.cipher], ["Protocols", ", ".join(f"{key}:{value}" for key, value in bundle.ssl_report.protocols.items())], ["Heartbleed", bundle.ssl_report.heartbleed]])])
    if bundle.dns:
        lines.extend(["", "DNS / SUBDOMAINS", table_text(("FQDN", "IP", "HTTP", "HTTPS", "CNAME", "NOTES"), [[item.fqdn, ", ".join(item.ips), item.http_status or "—", item.https_status or "—", ", ".join(item.cname) or "—", "; ".join(item.notes)] for item in bundle.dns])])

    score = int(metadata["risk_score"])
    lines.extend([
        "", "FINAL SUMMARY", "─────────────",
        f"Total scanned : {metadata['files_scanned']}",
        f"Exposed      : {metadata['exposed']}",
        f"Suspicious   : {metadata['suspicious']}",
        f"Secrets      : {metadata['secrets']}",
        f"RISK SCORE   : {score}/100 — {metadata['risk_rating']}",
        f"Recommendation: {metadata['recommendation']}",
        "Risk breakdown: " + ", ".join(f"{key}={value}" for key, value in metadata["risk_breakdown"].items()),
    ])
    if bundle.errors:
        lines.extend(["", "OPERATIONAL NOTES", *[f"! {redact_sensitive_text(error)}" for error in bundle.errors]])
    if bundle.history.new or bundle.history.resolved or bundle.history.changed:
        lines.extend(["", "HISTORY CHANGES"])
        lines.extend(f"+ NEW: {row.get('path')} ({row.get('status')}, {format_size(int(row.get('size', 0) or 0))})" for row in bundle.history.new)
        lines.extend(f"- FIXED: {row.get('path')} ({row.get('status')})" for row in bundle.history.resolved)
        lines.extend(f"~ CHANGED: {row.get('after', {}).get('path')}" for row in bundle.history.changed)
    lines.extend(["", credits_footer()])
    return "\n".join(lines) + "\n"


def generate_json_report(bundle: ScanBundle) -> str:
    """Generate indented JSON output."""
    return json.dumps(bundle_to_dict(bundle), indent=2, ensure_ascii=False) + "\n"


def sarif_level(severity: str) -> str:
    """Map scanner severity to SARIF result levels."""
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def generate_sarif_report(bundle: ScanBundle) -> str:
    """Generate a masked SARIF 2.1.0 report for code-scanning pipelines."""
    rules: Dict[str, Dict[str, Any]] = {}
    findings: List[Dict[str, Any]] = []

    def add_result(rule_id: str, severity: str, message: str, uri: str, properties: Optional[Mapping[str, Any]] = None) -> None:
        """Add one generic, secret-safe SARIF result."""
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": message[:160]},
            "helpUri": GITHUB_URL,
        })
        row: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": sarif_level(severity),
            "message": {"text": redact_sensitive_text(message)[:500]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": redact_url(uri)}}}],
            "properties": {"severity": severity, **dict(properties or {})},
        }
        findings.append(row)

    for result in bundle.results:
        if result.exposed or result.suspicious:
            add_result(
                f"BFF-{result.category.upper()}-EXPOSURE", result.severity,
                f"Path returned HTTP {result.status_code}; review exposure and access controls.",
                result.url, {"path": redact_sensitive_text(result.path), "status": result.status_code},
            )
        for secret in result.secrets:
            add_result(
                "BFF-MASKED-SECRET", secret.severity,
                f"Masked {secret.finding_type} pattern detected; rotate and remove the credential.",
                secret.file, {"finding_type": secret.finding_type, "line": secret.line},
            )
    for check in bundle.headers:
        if check.state in {"missing", "weak"}:
            add_result(
                f"BFF-HEADER-{check.state.upper()}", check.severity,
                f"Security header {check.header} is {check.state}.", bundle.config.target,
                {"header": check.header, "state": check.state},
            )
    if bundle.ssl_report:
        if bundle.ssl_report.weak_protocols:
            add_result("BFF-TLS-LEGACY-PROTOCOL", "HIGH", "Legacy TLS protocol support was observed.", bundle.config.target)
        if bundle.ssl_report.chain_valid is False:
            add_result("BFF-TLS-CHAIN", "HIGH", "The certificate chain could not be verified.", bundle.config.target)
    for item in bundle.dns:
        if item.potential_takeover:
            add_result("BFF-DNS-TAKEOVER-SIGNAL", "HIGH", "A hosted-service CNAME takeover signal requires review.", f"https://{item.fqdn}/")

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "version": VERSION,
                "informationUri": GITHUB_URL,
                "rules": list(rules.values()),
            }},
            "results": findings,
            "properties": {"target": redact_url(bundle.config.target), "risk_score": bundle_score(bundle)},
        }],
    }
    return json.dumps(redact_data(payload), indent=2, ensure_ascii=False) + "\n"


def generate_csv_report(bundle: ScanBundle) -> str:
    """Generate a flat CSV report for spreadsheets and pipelines."""
    output = tempfile.SpooledTemporaryFile(mode="w+", newline="", encoding="utf-8")
    writer = csv.writer(output)
    writer.writerow((
        "url", "path", "status", "status_label", "category", "size", "time_ms", "severity",
        "confidence", "soft_not_found", "content_truncated", "external_redirect", "secret_count", "notes", "content_hash",
    ))
    for result in bundle.results:
        writer.writerow((
            redact_url(result.url), redact_sensitive_text(result.path), result.status_code or "", result.status_label,
            result.category, result.content_length, f"{result.response_time_ms:.2f}", result.severity,
            result.confidence, result.soft_not_found, result.content_truncated, result.external_redirect,
            len(result.secrets), redact_sensitive_text("; ".join(result.notes)), result.content_hash,
        ))
    output.seek(0)
    content = output.read()
    output.close()
    return content


def html_status_class(severity: str) -> str:
    """Map severity to a CSS class."""
    return severity.lower().replace("_", "-")


def generate_html_report(bundle: ScanBundle) -> str:
    """Generate a self-contained dark HTML5 report."""
    metadata = bundle_metadata(bundle)
    score = int(metadata["risk_score"])
    result_rows: List[str] = []
    for result in bundle.results:
        if not bundle.config.verbose and not result.exposed and not result.suspicious and not result.error:
            continue
        secret_note = f"{len(result.secrets)} secret(s)" if result.secrets else ""
        note = "; ".join(result.notes[:3])
        result_rows.append(
            "<tr class=\"{klass}\"><td>{severity}</td><td><code>{path}</code></td><td>{status}</td><td>{size}</td><td>{time_ms} ms</td><td>{category}</td><td>{notes} {secret}</td></tr>".format(
                klass=html_status_class(result.severity), severity=html.escape(result.severity),
                path=html.escape(redact_sensitive_text(result.path)), status=html.escape(str(result.status_code or "ERR")),
                size=html.escape(format_size(result.content_length)), time_ms=f"{result.response_time_ms:.0f}",
                category=html.escape(result.category), notes=html.escape(note), secret=html.escape(secret_note),
            )
        )
    if not result_rows:
        result_rows.append("<tr><td colspan=7>No reportable file responses.</td></tr>")

    secret_rows = "".join(
        f"<tr class=\"{html_status_class(item.severity)}\"><td>{html.escape(item.severity)}</td><td>{html.escape(item.finding_type)}</td><td><code>{html.escape(item.masked_value)}</code></td><td>{item.line}</td><td>{html.escape(redact_url(item.file))}</td></tr>"
        for result in bundle.results for item in result.secrets
    ) or "<tr><td colspan=5>None detected.</td></tr>"
    header_rows = "".join(
        f"<tr><td>{html.escape(header_icon(item.state))}</td><td>{html.escape(item.header)}</td><td>{html.escape(item.severity)}</td><td>{html.escape(redact_sensitive_text(item.value) or '—')}</td><td>{html.escape(redact_sensitive_text(item.note))}</td></tr>"
        for item in bundle.headers
    ) or "<tr><td colspan=5>Not enabled.</td></tr>"
    tech_items = "".join(f"<li>{html.escape(item)}</li>" for item in (
        bundle.root_tech.indicators + bundle.root_tech.frameworks + bundle.root_tech.cms + bundle.root_tech.cdn + bundle.root_tech.waf
    )) or "<li>No technology indicators detected.</li>"
    ssl_block = ""
    if bundle.ssl_report:
        ssl_data = bundle.ssl_report.to_dict()
        ssl_rows = "".join(f"<tr><td>{html.escape(str(key))}</td><td>{html.escape(redact_sensitive_text(str(value)))}</td></tr>" for key, value in ssl_data.items() if key not in {"notes", "protocols"})
        ssl_block = f"<details open><summary>SSL / TLS analysis</summary><table><tbody>{ssl_rows}</tbody></table><p>Protocols: {html.escape(json.dumps(bundle.ssl_report.protocols))}</p></details>"
    breakdown_rows = "".join(
        f"<tr><td>{html.escape(str(key))}</td><td>{value}</td></tr>"
        for key, value in metadata["risk_breakdown"].items()
    )
    error_block = (
        "<details open><summary>Operational notes</summary><ul>" +
        "".join(f"<li>{html.escape(redact_sensitive_text(error))}</li>" for error in bundle.errors) +
        "</ul></details>"
    ) if bundle.errors else ""
    history_block = ""
    if bundle.history.new or bundle.history.resolved or bundle.history.changed:
        history_rows = []
        history_rows.extend(f"<li>NEW: {html.escape(str(row.get('path', '')))}</li>" for row in bundle.history.new)
        history_rows.extend(f"<li>FIXED: {html.escape(str(row.get('path', '')))}</li>" for row in bundle.history.resolved)
        history_rows.extend(f"<li>CHANGED: {html.escape(str(row.get('after', {}).get('path', '')))}</li>" for row in bundle.history.changed)
        history_block = "<details open><summary>History changes</summary><ul>" + "".join(history_rows) + "</ul></details>"
    dns_block = ""
    if bundle.dns:
        dns_rows = "".join(
            f"<tr><td>{html.escape(item.fqdn)}</td><td>{html.escape(', '.join(item.ips) or '—')}</td><td>{item.http_status or '—'}</td><td>{item.https_status or '—'}</td><td>{'yes' if item.potential_takeover else 'no'}</td></tr>"
            for item in bundle.dns
        )
        dns_block = f"<details><summary>DNS and subdomains</summary><table><thead><tr><th>FQDN</th><th>IP</th><th>HTTP</th><th>HTTPS</th><th>Takeover signal</th></tr></thead><tbody>{dns_rows}</tbody></table></details>"
    comparison_block = ""
    if bundle.comparison:
        comparison_block = f"<details open><summary>Target comparison</summary><p>Primary: {html.escape(redact_url(str(bundle.comparison.get('primary', ''))))} ({bundle.comparison.get('primary_score')}/100); secondary: {html.escape(redact_url(str(bundle.comparison.get('secondary', ''))))} ({bundle.comparison.get('secondary_score')}/100)</p></details>"

    return f"""<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>Backup File Finder v2.0 — {html.escape(redact_url(bundle.config.target))}</title>
<style>
:root {{ color-scheme: dark; --bg:#0d1117; --panel:#161b22; --line:#30363d; --text:#e6edf3; --muted:#8b949e; --cyan:#00d4ff; --red:#ff4444; --orange:#ff9f43; --yellow:#f2cc60; --green:#00ff88; }}
* {{ box-sizing:border-box; }} body {{ margin:0; padding:2rem; background:var(--bg); color:var(--text); font:15px/1.5 system-ui,-apple-system,sans-serif; }}
main {{ max-width:1400px; margin:auto; }} h1,h2 {{ color:var(--cyan); }} h1 {{ margin-bottom:.2rem; }} h2 {{ margin-top:2rem; }} code {{ color:#ffd166; }}
.meta,.card,details {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:1rem; margin:1rem 0; }}
.dashboard {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:1rem; }} .metric {{ background:var(--panel); border:1px solid var(--line); padding:1rem; border-radius:8px; }}
.metric strong {{ display:block; font-size:1.8rem; color:var(--cyan); }} .risk {{ color:{'#ff4444' if score >= 75 else '#ff9f43' if score >= 50 else '#f2cc60' if score > 0 else '#00ff88'}; }}
table {{ border-collapse:collapse; width:100%; overflow:hidden; margin-top:1rem; }} th,td {{ border:1px solid var(--line); padding:.55rem .65rem; text-align:left; vertical-align:top; }} th {{ color:var(--cyan); background:#1d2633; }}
tr.critical td:first-child {{ color:var(--red); font-weight:700; }} tr.high td:first-child {{ color:var(--orange); font-weight:700; }} tr.medium td:first-child {{ color:var(--yellow); }} tr.low td:first-child {{ color:var(--green); }}
.badge {{ border:1px solid var(--cyan); border-radius:999px; padding:.2rem .6rem; color:var(--cyan); }} summary {{ cursor:pointer; color:var(--cyan); font-weight:700; }} footer {{ color:var(--muted); margin-top:3rem; border-top:1px solid var(--line); padding-top:1rem; }}
@media print {{ body {{ background:white; color:black; }} .card,details,.metric {{ border:1px solid #aaa; background:white; }} }}
</style></head><body><main>
<h1>Backup File Finder <span class=\"badge\">v{VERSION}</span></h1>
<div class=\"meta\"><strong>Target:</strong> {html.escape(redact_url(bundle.config.target))}<br><strong>Mode:</strong> {html.escape(bundle.config.mode)}<br><strong>Started:</strong> {html.escape(bundle.started_at)}<br><strong>Duration:</strong> {bundle.duration_seconds:.2f}s</div>
<div class=\"dashboard\"><div class=\"metric\"><strong class=\"risk\">{score}/100</strong>Risk score</div><div class=\"metric\"><strong>{html.escape(str(metadata['risk_rating']))}</strong>Rating</div><div class=\"metric\"><strong>{metadata['exposed']}</strong>Exposed</div><div class=\"metric\"><strong>{metadata['secrets']}</strong>Secrets</div><div class=\"metric\"><strong>{metadata['files_scanned']}</strong>Scanned</div></div>
<div class=\"card\"><strong>Recommendation:</strong> {html.escape(str(metadata['recommendation']))}</div>\n<details open><summary>Risk breakdown</summary><table><thead><tr><th>Area</th><th>Points</th></tr></thead><tbody>{breakdown_rows}</tbody></table></details>\n<details open><summary>File scan results</summary><table><thead><tr><th>Severity</th><th>Path</th><th>Status</th><th>Size</th><th>Time</th><th>Category</th><th>Notes</th></tr></thead><tbody>{''.join(result_rows)}</tbody></table></details>
<details open><summary>Secret detection — values masked</summary><table><thead><tr><th>Severity</th><th>Type</th><th>Masked value</th><th>Line</th><th>File</th></tr></thead><tbody>{secret_rows}</tbody></table></details>
<details open><summary>Security headers</summary><table><thead><tr><th>State</th><th>Header</th><th>Severity</th><th>Value</th><th>Note</th></tr></thead><tbody>{header_rows}</tbody></table></details>
<details open><summary>Technology detection</summary><ul>{tech_items}</ul></details>
{ssl_block}
{dns_block}
{history_block}
{comparison_block}
{error_block}
<footer>© Mr. Dinesh Patro | <a href=\"{GITHUB_URL}\">github.com/mrdineshpathro</a> | instagram.com/mr_dineshpatro | buymeacoffee.com/mrdineshpathro</footer>
</main></body></html>
"""


def format_size(size: int) -> str:
    """Format bytes for terminal and reports."""
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    return f"{size / (1024 * 1024 * 1024):.1f} GB"


def header_icon(state: str) -> str:
    """Return a compact visual state marker."""
    return {"present": "✅", "missing": "❌", "weak": "⚠️"}.get(state, "❔")


def credits_footer() -> str:
    """Return the required end-of-run credit line."""
    return "© Mr. Dinesh Patro | github.com/mrdineshpathro | instagram.com/mr_dineshpatro | buymeacoffee.com/mrdineshpatro"


def output_path_with_parent(path: str) -> Path:
    """Create a report path's parent directory and return the path."""
    output = Path(path).expanduser()
    if output.parent != Path("."):
        output.parent.mkdir(parents=True, exist_ok=True)
    return output


def save_report_file(path: str, content: str) -> Path:
    """Atomically write a UTF-8 report with restrictive local permissions."""
    output = output_path_with_parent(path)
    temporary: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=str(output.parent), prefix=f".{output.name}.", suffix=".tmp", delete=False
        ) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            temporary = Path(handle.name)
        os.chmod(temporary, 0o600)
        temporary.replace(output)
        return output
    finally:
        if temporary is not None and temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def save_reports(bundle: ScanBundle) -> List[Path]:
    """Save requested formats, or all standard formats when no output is supplied."""
    saved: List[Path] = []
    if bundle.config.output:
        output = Path(bundle.config.output).expanduser()
        suffix = output.suffix.lower()
        if suffix == ".json":
            content = generate_json_report(bundle)
        elif suffix in {".txt", ".log"}:
            content = generate_text_report(bundle)
        elif suffix == ".csv":
            content = generate_csv_report(bundle)
        elif suffix == ".sarif":
            content = generate_sarif_report(bundle)
        else:
            content = generate_html_report(bundle)
        saved.append(save_report_file(str(output), content))
    else:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        digest = hashlib.sha1(bundle.config.target.encode("utf-8")).hexdigest()[:8]
        report_dir = Path(bundle.config.report_dir).expanduser()
        report_dir.mkdir(parents=True, exist_ok=True)
        base = report_dir / f"bff_v2_report_{stamp}_{digest}"
        saved.append(save_report_file(str(base.with_suffix(".html")), generate_html_report(bundle)))
        saved.append(save_report_file(str(base.with_suffix(".json")), generate_json_report(bundle)))
        saved.append(save_report_file(str(base.with_suffix(".txt")), generate_text_report(bundle)))
        saved.append(save_report_file(str(base.with_suffix(".csv")), generate_csv_report(bundle)))
    if bundle.config.sarif:
        saved.append(save_report_file(bundle.config.sarif, generate_sarif_report(bundle)))
    return saved


# ─── TERMINAL PRESENTATION ───────────────────────────────────────────────────


def print_section(title: str) -> None:
    """Print a fallback section heading."""
    print(Fore.CYAN + f"\n{'─' * 4} {title} {'─' * max(1, 56 - len(title))}" + Style.RESET_ALL)


def rich_table(title: str, columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> Any:
    """Build a Rich table when the optional package is present."""
    if not RICH_AVAILABLE or RichTable is None:
        return None
    table = RichTable(title=title, show_lines=False, expand=True)
    for column in columns:
        table.add_column(str(column), overflow="fold")
    for row in rows:
        table.add_row(*[str(value) for value in row])
    return table


def print_target_panel(bundle: ScanBundle) -> None:
    """Print target metadata."""
    text = (
        f"TARGET: {redact_url(bundle.config.target)}\n"
        f"DATE: {bundle.started_at}\n"
        f"MODE: {bundle.config.mode} | THREADS: {bundle.config.threads} | "
        f"DELAY: {bundle.config.delay.minimum}-{bundle.config.delay.maximum}ms"
    )
    if RICH_AVAILABLE and RichConsole is not None and RichPanel is not None:
        RichConsole().print(RichPanel(text, title="Backup File Finder v2.0", border_style="cyan"))
    else:
        print_section("TARGET")
        print(text)


def print_terminal_output(bundle: ScanBundle) -> None:
    """Display grouped findings, optional module tables, and final summary."""
    config = bundle.config
    if config.quiet_exit:
        for result in bundle.results:
            if result.exposed:
                print(redact_url(result.url))
        return
    if config.quiet:
        for result in bundle.results:
            if result.exposed:
                notes = "; ".join(result.notes)
                print(f"{result.severity}\t{result.status_code}\t{redact_url(result.url)}\t{redact_sensitive_text(notes)}")
        return

    print_target_panel(bundle)
    grouped: Dict[str, List[ScanResult]] = {label: [] for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN")}
    for result in bundle.results:
        if result.exposed or result.suspicious:
            grouped.setdefault(result.severity, []).append(result)
        elif config.verbose:
            grouped["CLEAN"].append(result)
    for severity, icon in (("CRITICAL", "🔴"), ("HIGH", "🟠"), ("MEDIUM", "🟡"), ("LOW", "🟢"), ("CLEAN", "⚪")):
        rows = grouped.get(severity, [])
        if not rows:
            continue
        print_section(f"{icon} {severity} FINDINGS ({len(rows)})")
        values = [[result.path, result.status_code or "ERR", format_size(result.content_length), f"{result.response_time_ms:.0f}ms", "; ".join(result.notes[:2])] for result in rows]
        if RICH_AVAILABLE and RichConsole is not None:
            table = rich_table(f"{severity} findings", ("PATH", "CODE", "SIZE", "TIME", "NOTES"), values)
            if table is not None:
                RichConsole().print(table)
        else:
            print(table_text(("PATH", "CODE", "SIZE", "TIME", "NOTES"), values))

    if bundle.headers:
        print_section("🔐 SECURITY HEADERS")
        rows = [[header_icon(item.state), item.header, redact_sensitive_text(item.value) or "—", item.severity, redact_sensitive_text(item.note)] for item in bundle.headers]
        print(table_text(("STATE", "HEADER", "VALUE", "SEVERITY", "NOTE"), rows))
    if bundle.root_tech.indicators or bundle.root_tech.frameworks or bundle.root_tech.cms or bundle.root_tech.cdn or bundle.root_tech.waf:
        print_section("🌐 TECH STACK")
        print(f"Server: {redact_sensitive_text(bundle.root_tech.server) or 'unknown'}")
        print(f"Powered by: {redact_sensitive_text(bundle.root_tech.powered_by) or 'unknown'}")
        print(f"Frameworks: {', '.join(bundle.root_tech.frameworks) or 'none'}")
        print(f"CMS: {', '.join(bundle.root_tech.cms) or 'none'}")
        print(f"CDN: {', '.join(bundle.root_tech.cdn) or 'none'}")
        print(f"WAF: {', '.join(bundle.root_tech.waf) or 'none'}")
    if bundle.ssl_report:
        print_section("🔒 SSL / TLS")
        report = bundle.ssl_report
        print(f"Subject: {report.subject or 'unknown'}")
        print(f"Issuer: {report.issuer or 'unknown'}")
        print(f"Expiry: {report.expires_at or 'unknown'} ({report.days_remaining if report.days_remaining is not None else '?'} days; {report.expiry_severity})")
        print(f"Chain valid: {report.chain_valid}")
        print(f"Key: {report.key_type} {report.key_size or '?'} bits ({report.key_severity})")
        print(f"Signature: {report.signature_algorithm} ({report.signature_severity})")
        print(f"Protocols: {', '.join(f'{key}={value}' for key, value in report.protocols.items()) or 'unknown'}")
        print(f"Cipher: {report.cipher or 'unknown'}")
        print(f"Heartbleed: {report.heartbleed}")
        if report.notes:
            print("Notes: " + redact_sensitive_text("; ".join(report.notes)))
    if bundle.dns:
        print_section("🌐 DNS / SUBDOMAINS")
        print(table_text(("FQDN", "IP", "HTTP", "HTTPS", "CNAME", "NOTES"), [[item.fqdn, ", ".join(item.ips), item.http_status or "—", item.https_status or "—", ", ".join(item.cname) or "—", "; ".join(item.notes)] for item in bundle.dns]))
    if bundle.history.new or bundle.history.resolved or bundle.history.changed:
        print_section("📊 HISTORY CHANGES")
        for item in bundle.history.new:
            print(f"+ NEW: {item.get('path')} ({item.get('status')}, {format_size(int(item.get('size', 0) or 0))})")
        for item in bundle.history.resolved:
            print(f"- FIXED: {item.get('path')} ({item.get('status')})")
        for item in bundle.history.changed:
            print(f"~ CHANGED: {item.get('after', {}).get('path')}")

    if bundle.errors:
        print_section("⚠ OPERATIONAL NOTES")
        for error in bundle.errors:
            print("! " + redact_sensitive_text(error))

    metadata = bundle_metadata(bundle)
    score = int(metadata["risk_score"])
    print_section("📊 FINAL SUMMARY")
    summary_rows = [
        ["Total scanned", metadata["files_scanned"]], ["Critical", metadata["counts"].get("CRITICAL", 0)],
        ["High", metadata["counts"].get("HIGH", 0)], ["Medium", metadata["counts"].get("MEDIUM", 0)],
        ["Low", metadata["counts"].get("LOW", 0)], ["Clean", metadata["counts"].get("CLEAN", 0)],
        ["Secrets", metadata["secrets"]], ["Risk score", f"{score}/100 — {metadata['risk_rating']}"],
    ]
    print(table_text(("METRIC", "VALUE"), summary_rows))
    rating_color = Fore.RED if score >= 50 else Fore.YELLOW if score > 0 else Fore.GREEN
    print(rating_color + f"Recommendation: {metadata['recommendation']}" + Style.RESET_ALL)
    if bundle.bypasses:
        worked = sum(1 for item in bundle.bypasses if item.worked)
        print(Fore.YELLOW + f"WAF probes: {len(bundle.bypasses)} attempted, {worked} accessible variants" + Style.RESET_ALL)
    print(Fore.CYAN + "\n" + credits_footer() + Style.RESET_ALL)


# ─── OPTIONAL OPERATIONS ─────────────────────────────────────────────────────


def take_screenshots(bundle: ScanBundle) -> List[str]:
    """Capture exposed pages with Playwright when available."""
    if not bundle.config.screenshot:
        return []
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        LOGGER.warning("--screenshot requested but Playwright is not installed")
        return []
    directory = Path(bundle.config.report_dir).expanduser() / "screenshots"
    directory.mkdir(parents=True, exist_ok=True)
    saved: List[str] = []
    browser: Any = None
    context: Any = None
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context(ignore_https_errors=not bundle.config.verify_tls)
            base = urlparse(bundle.config.target)
            allowed_origin = (base.scheme.lower(), base.hostname.lower() if base.hostname else "", base.port or (443 if base.scheme == "https" else 80))

            def allow_same_origin(route: Any, request: Any) -> None:
                """Prevent screenshot navigation and subresource SSRF."""
                candidate = urlparse(str(request.url))
                origin = (candidate.scheme.lower(), candidate.hostname.lower() if candidate.hostname else "", candidate.port or (443 if candidate.scheme == "https" else 80))
                if origin != allowed_origin:
                    route.abort()
                else:
                    route.continue_()

            context.route("**/*", allow_same_origin)
            page = context.new_page()
            for index, result in enumerate(item for item in bundle.results if item.exposed):
                try:
                    page.goto(result.url, wait_until="domcontentloaded", timeout=int(bundle.config.timeout[1] * 1000))
                    filename = directory / f"{index:03d}_{hashlib.sha1(result.url.encode()).hexdigest()[:10]}.png"
                    page.screenshot(path=str(filename), full_page=True)
                    saved.append(str(filename))
                except Exception as exc:
                    LOGGER.debug("Screenshot failed for %s: %s", redact_url(result.url), type(exc).__name__)
    except Exception as exc:
        LOGGER.warning("Screenshot engine failed: %s", type(exc).__name__)
    finally:
        if context is not None:
            try:
                context.close()
            except Exception:
                pass
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
    return saved


def export_nmap_command(bundle: ScanBundle) -> Optional[Path]:
    """Write a safe nmap service-discovery command for discovered hosts."""
    if not bundle.config.export_nmap:
        return None
    hosts: Set[str] = set()
    try:
        hosts.add(target_host_port(bundle.config.target)[0])
    except TargetValidationError:
        pass
    for item in bundle.dns:
        for ip in item.ips:
            try:
                ipaddress.ip_address(ip)
                hosts.add(ip)
            except ValueError:
                LOGGER.debug("Skipping non-IP DNS result in nmap export")
    if not hosts:
        return None
    command = "nmap -sV -Pn -p 80,443 " + " ".join(sorted(hosts)) + "\n"
    directory = Path(bundle.config.report_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "bff_v2_nmap_command.txt"
    save_report_file(str(path), command)
    return path


def send_webhook(bundle: ScanBundle) -> bool:
    """Send a masked summary to a user-supplied webhook URL."""
    if not bundle.config.webhook or requests is None:
        return False
    metadata = bundle_metadata(bundle)
    message = (
        f"Backup File Finder v{VERSION}\n"
        f"Target: {redact_url(bundle.config.target)}\n"
        f"Risk: {metadata['risk_score']}/100 ({metadata['risk_rating']})\n"
        f"Exposed: {metadata['exposed']} | Secrets: {metadata['secrets']}"
    )
    session: Optional[Session] = None
    try:
        session = build_session(bundle.config)
        response = session.request(
            "POST", bundle.config.webhook, json={"content": message, "text": message},
            timeout=bundle.config.timeout, allow_redirects=False, stream=True,
        )
        status = int(response.status_code)
        response.close()
        return 200 <= status < 300
    except (RequestException, OSError) as exc:
        LOGGER.warning("Webhook delivery failed: %s", type(exc).__name__)
        return False
    finally:
        if session is not None:
            session.close()


def compare_bundles(primary: ScanBundle, secondary: ScanBundle) -> Dict[str, Any]:
    """Create a side-by-side comparison of two scan bundles."""
    first = {(result.category, result.path): result for result in primary.results}
    second = {(result.category, result.path): result for result in secondary.results}
    keys = sorted(set(first) | set(second))
    rows: List[Dict[str, Any]] = []
    for category, path in keys:
        left = first.get((category, path))
        right = second.get((category, path))
        changed = (
            (left.status_code if left else None) != (right.status_code if right else None)
            or (left.severity if left else "MISSING") != (right.severity if right else "MISSING")
            or (left.content_hash if left else "") != (right.content_hash if right else "")
            or (left.exposed if left else False) != (right.exposed if right else False)
        )
        rows.append({
            "category": category,
            "path": path,
            "primary_status": left.status_code if left else None,
            "secondary_status": right.status_code if right else None,
            "primary_severity": left.severity if left else "MISSING",
            "secondary_severity": right.severity if right else "MISSING",
            "changed": changed,
        })
    return {
        "primary": redact_url(primary.config.target),
        "secondary": redact_url(secondary.config.target),
        "primary_score": bundle_score(primary),
        "secondary_score": bundle_score(secondary),
        "paths": rows,
    }


def print_comparison(comparison: Mapping[str, Any]) -> None:
    """Print a compact side-by-side comparison."""
    print_section("⚖ TARGET COMPARISON")
    print(f"Primary: {comparison.get('primary')} — {comparison.get('primary_score')}/100")
    print(f"Second : {comparison.get('secondary')} — {comparison.get('secondary_score')}/100")
    changed = [row for row in comparison.get("paths", []) if row.get("changed")]
    print(table_text(("CATEGORY", "PATH", "PRIMARY", "SECONDARY", "PRIMARY SEV", "SECONDARY SEV"), [[row.get("category", ""), row["path"], row["primary_status"] or "—", row["secondary_status"] or "—", row["primary_severity"], row["secondary_severity"]] for row in changed]) if changed else "No status or content differences.")


# ─── ORCHESTRATION ───────────────────────────────────────────────────────────


def default_threads(mode: str, explicit: Optional[int]) -> int:
    """Resolve the mode default or explicit thread count."""
    return explicit if explicit is not None else MODE_THREADS[mode]


def make_config(args: argparse.Namespace, target: str) -> ScannerConfig:
    """Convert parsed arguments into validated scanner configuration."""
    mode = str(args.mode)
    headers_enabled = bool(args.headers_enabled or mode in {"standard", "deep", "full"} or args.category == "headers")
    dns_enabled = bool(args.dns_enabled or mode in {"deep", "full"} or args.category == "dns")
    api_enabled = bool(args.api_enabled or mode in {"deep", "full"} or args.category == "api")
    request_timeout = (args.timeout, args.timeout) if args.timeout is not None else REQUEST_TIMEOUT
    return ScannerConfig(
        target=normalize_target(target, bool(args.force_ssl)), mode=mode,
        threads=default_threads(mode, args.threads), delay=args.delay, output=args.output, sarif=args.sarif,
        category=args.category, wordlist=args.wordlist, proxy=args.proxy,
        user_agent=args.user_agent, retries=args.retries, force_ssl=args.force_ssl,
        dns_enabled=dns_enabled, api_enabled=api_enabled, headers_enabled=headers_enabled,
        history_enabled=args.history_enabled, verbose=args.verbose, quiet=bool(args.quiet or args.quiet_exit),
        log_file=args.log_file, screenshot=args.screenshot, compare_target=args.compare,
        export_nmap=args.export_nmap, webhook=args.webhook, ci=args.ci,
        ci_threshold=args.ci_threshold, json_stdin=args.json_stdin, resume=args.resume,
        quiet_exit=args.quiet_exit, verify_tls=args.verify_tls,
        waf_bypass=args.waf_bypass, soft404=args.soft404, no_progress=args.no_progress,
        timeout=request_timeout, max_body_capture=args.max_body,
        history_file=args.history_file, checkpoint_dir=args.checkpoint_dir, report_dir=args.report_dir,
        dns_limit=min(args.dns_limit, 200), waf_probe_limit=min(args.waf_probes, 20),
    )


def run_target(config: ScannerConfig) -> ScanBundle:
    """Run all enabled modules for one target."""
    started_clock = time.perf_counter()
    bundle = ScanBundle(config=config, started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    suppress_tls_warnings()
    try:
        entries = build_scan_entries(config)
    except (OSError, ValueError) as exc:
        bundle.errors.append(str(exc))
        bundle.duration_seconds = time.perf_counter() - started_clock
        return bundle
    if not config.quiet:
        LOGGER.info("Preparing %s mode: %d paths, %d workers", config.mode, len(entries), config.threads)
    if entries and config.soft404:
        baseline_session: Optional[Session] = None
        try:
            baseline_session = build_session(config)
            baseline_path, baseline = probe_baseline(baseline_session, config.target, config)
            config = replace(
                config,
                baseline_status=baseline.status_code,
                baseline_length=_content_length(baseline.headers, baseline.bytes_read),
                baseline_hash=baseline.content_hash,
                baseline_body=normalize_body(baseline.body),
                baseline_truncated=baseline.content_truncated,
                baseline_path=baseline_path,
            )
            bundle.config = config
            if not config.quiet:
                LOGGER.info("Soft-404 baseline: HTTP %s, %s", baseline.status_code or "ERR", baseline_path)
        except Exception as exc:
            LOGGER.debug("Soft-404 baseline failed: %s", exc)
        finally:
            if baseline_session is not None:
                baseline_session.close()

    try:
        bundle.results = scan_all(config, entries)
    except ScanCancelled as exc:
        bundle.results = exc.results
        bundle.interrupted = True
        bundle.errors.append("scan interrupted; partial results saved")
        bundle.duration_seconds = time.perf_counter() - started_clock
        return bundle
    except Exception as exc:
        LOGGER.error("Scan engine failed: %s", exc)
        LOGGER.debug(traceback.format_exc())
        bundle.errors.append(f"scan engine: {type(exc).__name__}: {exc}")

    module_session: Optional[Session] = None
    try:
        module_session = build_session(config)
        root = header_observation(module_session, config.target, config)
        root_result = ScanResult(
            path="/", url=config.target, method="GET", category="root", status_code=root.status_code,
            status_label=status_label(root.status_code, root.error), headers=root.headers,
            body_sample=normalize_body(root.body), content_length=_content_length(root.headers, root.bytes_read),
        )
        bundle.root_tech = detect_tech(root_result)
        if config.headers_enabled:
            bundle.headers = check_headers(module_session, config.target, config)
        if config.waf_bypass:
            targets = choose_bypass_targets(bundle.results, bundle.root_tech, config.waf_probe_limit)
            for result in targets:
                bundle.bypasses.extend(try_waf_bypass(module_session, result.url, config))
    except Exception as exc:
        LOGGER.warning("Header/technology module failed: %s", exc)
        bundle.errors.append(f"header/technology: {type(exc).__name__}: {exc}")
    finally:
        if module_session is not None:
            module_session.close()

    if config.force_ssl or urlparse(config.target).scheme == "https":
        try:
            host, port = target_host_port(config.target)
            bundle.ssl_report = analyze_ssl(host, port)
            hsts = next((item for item in bundle.headers if item.header == "Strict-Transport-Security"), None)
            if hsts:
                bundle.ssl_report.hsts = hsts.state
        except Exception as exc:
            bundle.errors.append(f"TLS analysis: {type(exc).__name__}: {exc}")

    if config.dns_enabled:
        try:
            bundle.dns = enumerate_dns(config)
        except Exception as exc:
            LOGGER.warning("DNS module failed: %s", exc)
            bundle.errors.append(f"DNS: {type(exc).__name__}: {exc}")

    bundle.history = history_diff_for_bundle(config, bundle.results)
    bundle.duration_seconds = time.perf_counter() - started_clock
    return bundle


def read_targets_from_stdin() -> List[str]:
    """Read non-empty, non-comment targets from stdin."""
    values = [line.strip() for line in sys.stdin if line.strip() and not line.lstrip().startswith("#")]
    return values


def resolve_cli_targets(args: argparse.Namespace) -> List[str]:
    """Resolve explicit, positional, interactive, or stdin targets."""
    if args.json_stdin:
        values = read_targets_from_stdin()
        if not values:
            raise TargetValidationError("--json-stdin received no targets")
        return values
    if args.target and args.target_positional:
        raise TargetValidationError("provide the target once, not both -t and positionally")
    value = args.target or args.target_positional
    if value:
        return [value]
    try:
        value = input(f"{Fore.CYAN}Enter target URL or IP: {Style.RESET_ALL}").strip()
    except (EOFError, KeyboardInterrupt) as exc:
        raise TargetValidationError("no target supplied") from exc
    if not value:
        raise TargetValidationError("no target supplied")
    return [value]


def print_post_run(bundle: ScanBundle, saved: Sequence[Path], screenshots: Sequence[str], nmap_path: Optional[Path]) -> None:
    """Print saved artifact paths and optional operation results."""
    if bundle.config.quiet or bundle.config.quiet_exit:
        print(credits_footer(), file=sys.stderr)
        return
    if saved:
        print(Fore.GREEN + "\nReports saved: " + ", ".join(str(path) for path in saved) + Style.RESET_ALL)
    if screenshots:
        print(Fore.GREEN + "Screenshots saved: " + ", ".join(screenshots) + Style.RESET_ALL)
    if nmap_path:
        print(Fore.GREEN + f"Nmap command saved: {nmap_path}" + Style.RESET_ALL)
    if bundle.config.history_enabled:
        print(Fore.GREEN + f"History updated: {bundle.config.history_file}" + Style.RESET_ALL)
    if not DNSLIB_AVAILABLE and bundle.config.dns_enabled:
        print(Fore.YELLOW + "Warning: dnslib is not installed; DNS used system socket resolution only." + Style.RESET_ALL)


def exit_code_for(bundle: ScanBundle) -> int:
    """Return 0 clean, 1 findings/CI failure, or 2 operational error."""
    if bundle.interrupted or (bundle.errors and not bundle.results):
        return 2
    if any(error.startswith(("scan engine:", "report output:")) for error in bundle.errors):
        return 2
    if bundle.results and all(result.error and result.status_code is None for result in bundle.results):
        return 2
    score = bundle_score(bundle)
    if bundle.config.ci and score > bundle.config.ci_threshold:
        return 1
    if any(result.exposed or result.suspicious or result.secrets for result in bundle.results):
        return 1
    if score > 0 and bundle.config.ci:
        return 1
    return 0


def run_one_target(config: ScannerConfig, save_artifacts: bool = True) -> Tuple[ScanBundle, int]:
    """Run, present, and optionally persist one configured target."""
    print_startup(config)
    bundle = run_target(config)
    print_terminal_output(bundle)
    screenshots = take_screenshots(bundle)
    nmap_path = export_nmap_command(bundle)
    saved: List[Path] = []
    if save_artifacts:
        try:
            saved = save_reports(bundle)
        except OSError as exc:
            bundle.errors.append(f"report output: {exc}")
            LOGGER.error("Could not write report: %s", exc)
    send_webhook(bundle)
    print_post_run(bundle, saved, screenshots, nmap_path)
    return bundle, exit_code_for(bundle)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint with clean error and interrupt handling."""
    parser = build_parser()
    args = parser.parse_args(argv)
    colorama_init(autoreset=False)
    if args.help2:
        print(extended_help())
        return 0
    try:
        targets = resolve_cli_targets(args)
        if len(targets) > args.max_targets:
            raise TargetValidationError(f"received {len(targets)} targets; --max-targets is {args.max_targets}")
        normalized_targets: List[str] = []
        seen_targets: Set[str] = set()
        for target in targets:
            normalized = normalize_target(target, bool(args.force_ssl))
            if normalized not in seen_targets:
                normalized_targets.append(normalized)
                seen_targets.add(normalized)
        if not requests:
            raise RuntimeError("requests is required; install with python3 -m pip install -r requirements.txt")
        configure_logging(args.log_file, args.verbose, bool(args.quiet or args.quiet_exit))
        worst_exit = 0
        for index, target in enumerate(normalized_targets):
            config = make_config(args, target)
            if index > 0:
                config = replace(config, output=None, sarif=None, history_enabled=False, compare_target=None, webhook=None, screenshot=False)
            defer_primary_report = bool(config.compare_target and index == 0)
            bundle, code = run_one_target(config, save_artifacts=not defer_primary_report)
            worst_exit = max(worst_exit, code)
            if config.compare_target and index == 0:
                compare_target = normalize_target(config.compare_target, config.force_ssl)
                compare_config = replace(
                    config, target=compare_target, output=None, sarif=None, history_enabled=False,
                    compare_target=None, webhook=None, screenshot=False, quiet=True,
                )
                second_bundle = run_target(compare_config)
                second_code = exit_code_for(second_bundle)
                bundle.comparison = compare_bundles(bundle, second_bundle)
                if not config.quiet:
                    print_comparison(bundle.comparison)
                try:
                    saved = save_reports(bundle)
                    print_post_run(bundle, saved, (), None)
                except OSError as exc:
                    bundle.errors.append(f"report output: {exc}")
                    LOGGER.error("Could not write comparison report: %s", exc)
                    worst_exit = max(worst_exit, 2)
                worst_exit = max(worst_exit, second_code)
        return worst_exit
    except TargetValidationError as exc:
        print(Fore.RED + f"Error: {exc}" + Style.RESET_ALL, file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(Fore.RED + f"Error: {exc}" + Style.RESET_ALL, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\nInterrupted. Use --resume to continue a checkpointed scan." + Style.RESET_ALL, file=sys.stderr)
        return 2
    except Exception as exc:
        LOGGER.error("Fatal error: %s", exc)
        if args.verbose:
            traceback.print_exc()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
