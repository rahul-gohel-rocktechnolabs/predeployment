#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Magento AI Review - server inspector ("the script").

Runs on a client's Magento server (usually every minute from cron). It asks the dashboard whether
there is work, and if so reads the requested files plus the server's software versions and sends them
back over HTTPS.

Safety rules (see docs/MASTER_PROMPT.md section 9):
  * READ-ONLY. Files are only opened with open(path, "rb"). Nothing is written, deleted, renamed or
    chmod-ed, no temporary files, no shell=True.
  * Never executes anything received from the dashboard. The only commands it runs are the fixed list in
    VERSION_COMMANDS / PACKAGE_NAMES below, with fixed arguments.
  * Requested paths must be relative, without "..", and their real path (after following symlinks) must
    stay inside the configured Magento root. Secrets files (app/etc/env.php, .env, auth.json, keys, .git)
    are never sent.
  * Limits: max files, max bytes per file, request timeouts, max response size. TLS verification on.
  * The token is read from a file and never printed or logged.
  * Anything it cannot determine is reported as "unavailable"; it never guesses.

Requirements: Python 3.6+ standard library only. No pip packages.

Usage:
  magento_inspector.py --config /etc/magento-ai-review/agent.ini            # = --once (cron)
  magento_inspector.py --config ... --register       # install check: connect and register
  magento_inspector.py --config ... --loop           # keep running (alternative to cron)
  magento_inspector.py --config ... --check app/etc/di.xml ../etc/passwd   # offline: test path rules
  magento_inspector.py --config ... --print-environment                    # offline: show server info
"""

from __future__ import print_function

import argparse
import base64
import configparser
import fcntl
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import time

try:  # Python 3
    import ssl
    import urllib.error
    import urllib.parse
    import urllib.request
except ImportError:  # pragma: no cover
    print("Python 3.6 or newer is required.", file=sys.stderr)
    sys.exit(2)

AGENT_VERSION = "1.0.0"
API_PREFIX = "/agent/v1"
DEFAULT_CONFIG = "/etc/magento-ai-review/agent.ini"

# Local hard caps. The dashboard may ask for less, never for more.
HARD_MAX_FILES = 500
HARD_MAX_BYTES_PER_FILE = 5 * 1024 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024        # biggest answer we accept from the dashboard
MAX_UPLOAD_BATCH_BYTES = 6 * 1024 * 1024    # raw bytes of file content per upload request
MAX_HASH_BYTES = 200 * 1024 * 1024          # TOO_LARGE files: hash at most this much
COMMAND_TIMEOUT = 15                        # seconds per version command
COMMAND_MAX_OUTPUT = 256 * 1024
EXTRA_PATH = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]

UNAVAILABLE = "unavailable"

# Never sent, even when requested: these hold passwords, keys or tokens.
SENSITIVE_EXACT = {"app/etc/env.php", "auth.json"}
SENSITIVE_NAMES = {".env", "auth.json", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".htpasswd", ".netrc", ".pgpass", ".my.cnf"}
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
SENSITIVE_DIRS = {".git", ".ssh", ".gnupg"}

log = logging.getLogger("magento-ai-review")


# ─────────────────────────────── configuration ───────────────────────────────

class ConfigError(Exception):
    pass


class Config(object):
    """Settings from the INI file ([agent] section). See agent.ini.example."""

    def __init__(self, path):
        parser = configparser.ConfigParser(interpolation=None)
        try:
            with open(path, "rb") as fh:
                parser.read_string(fh.read().decode("utf-8"), source=path)
        except (IOError, OSError) as exc:
            raise ConfigError("Cannot read config file {}: {}".format(path, exc.strerror or exc))
        if not parser.has_section("agent"):
            raise ConfigError("Config file {} has no [agent] section".format(path))
        sec = parser["agent"]

        self.api_url = sec.get("api_url", "").strip().rstrip("/")
        self.token_file = sec.get("token_file", "/etc/magento-ai-review/agent.token").strip()
        root = sec.get("magento_root", "").strip()
        self.ca_file = sec.get("ca_file", "").strip() or None
        self.php_binary = sec.get("php_binary", "").strip() or None
        self.composer_binary = sec.get("composer_binary", "").strip() or None
        self.timeout = _int(sec.get("timeout", "30"), "timeout", 5, 300)
        self.max_files = _int(sec.get("max_files", str(HARD_MAX_FILES)), "max_files", 1, HARD_MAX_FILES)
        self.max_bytes_per_file = _int(
            sec.get("max_bytes_per_file", str(HARD_MAX_BYTES_PER_FILE)), "max_bytes_per_file", 1024, HARD_MAX_BYTES_PER_FILE
        )

        if not root.startswith("/"):
            raise ConfigError("magento_root must be an absolute path, e.g. /var/www/magento")
        if not os.path.isdir(root):
            raise ConfigError("magento_root {} is not a directory (or not readable by this user)".format(root))
        self.magento_root = root.rstrip("/") or "/"
        # Real path of the root: every file must resolve inside it.
        self.root_real = os.path.realpath(self.magento_root)

    def check_api(self):
        """Only needed for network modes."""
        parsed = urllib.parse.urlparse(self.api_url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ConfigError("api_url must look like https://dashboard.example.com/api")
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ConfigError("api_url must use https:// (plain http is only allowed for localhost testing)")
        if parsed.username or parsed.password:
            raise ConfigError("api_url must not contain a user name or password")

    def read_token(self):
        try:
            st = os.stat(self.token_file)
            with open(self.token_file, "rb") as fh:
                token = fh.read(512).decode("utf-8").strip()
        except (IOError, OSError) as exc:
            raise ConfigError("Cannot read token file {}: {}".format(self.token_file, exc.strerror or exc))
        if st.st_mode & 0o077:
            log.warning("Token file %s is readable by other users. Run: chmod 600 %s", self.token_file, self.token_file)
        if not re.match(r"^mar_agt_[A-Za-z0-9_-]{20,90}$", token):
            raise ConfigError("Token file {} does not contain a valid script token".format(self.token_file))
        return token


def _int(value, name, low, high):
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ConfigError("{} must be a number".format(name))
    if number < low or number > high:
        raise ConfigError("{} must be between {} and {}".format(name, low, high))
    return number


# ─────────────────────────────── safe file reading ───────────────────────────────

class Rejected(Exception):
    pass


def is_sensitive(rel_path):
    parts = rel_path.split("/")
    name = parts[-1].lower()
    if rel_path in SENSITIVE_EXACT or name in SENSITIVE_NAMES:
        return True
    if name.startswith(".env") or name.endswith(SENSITIVE_SUFFIXES):
        return True
    return any(p in SENSITIVE_DIRS for p in parts)


def resolve_safe(root_real, rel_path):
    """
    Returns the real path of `rel_path` inside the Magento root, or raises Rejected.
    1. Reject absolute paths, "..", ".", empty segments, backslashes, NUL bytes.
    2. Follow symlinks (os.path.realpath) and require the result to stay inside the root.
    3. Refuse secrets files, both by the requested name and by the real name (a symlink to env.php).
    """
    if not isinstance(rel_path, str) or not rel_path or len(rel_path) > 1024:
        raise Rejected("invalid path")
    if "\0" in rel_path:
        raise Rejected("path contains a NUL byte")
    if rel_path.startswith("/") or "\\" in rel_path or re.match(r"^[A-Za-z]:", rel_path):
        raise Rejected("absolute paths and backslashes are not allowed")
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise Rejected('".." and empty path segments are not allowed')
    if is_sensitive(rel_path):
        raise Rejected("sensitive file (secrets); never sent")

    real = os.path.realpath(os.path.join(root_real, rel_path))
    prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep
    if not real.startswith(prefix):
        raise Rejected("resolves outside the Magento root (symlink?)")
    if is_sensitive(os.path.relpath(real, root_real).replace(os.sep, "/")):
        raise Rejected("points to a sensitive file (secrets); never sent")
    return real


def read_file(root_real, rel_path, max_bytes):
    """Reads one requested file. Returns the dict the dashboard expects (AgentFileSchema)."""
    result = {"path": rel_path, "status": "ERROR", "size": None, "sha256": None, "contentBase64": None, "error": None}
    try:
        real = resolve_safe(root_real, rel_path)
    except Rejected as exc:
        result.update(status="REJECTED_PATH", error=str(exc))
        return result

    try:
        st = os.stat(real)
    except FileNotFoundError:
        result.update(status="MISSING", error="file does not exist on the server")
        return result
    except PermissionError:
        result.update(status="NO_PERMISSION", error="the script's user cannot access this path")
        return result
    except OSError as exc:
        result.update(error="stat failed: {}".format(exc.strerror or exc))
        return result

    if not stat.S_ISREG(st.st_mode):
        result.update(status="REJECTED_PATH", error="not a regular file")
        return result

    try:
        with open(real, "rb") as fh:  # the ONLY way this script opens client files
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):  # re-check on the opened file
                result.update(status="REJECTED_PATH", error="not a regular file")
                return result
            data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                digest = hashlib.sha256(data)
                total = len(data)
                while total < MAX_HASH_BYTES:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                    total += len(chunk)
                complete = total < MAX_HASH_BYTES
                result.update(
                    status="TOO_LARGE",
                    size=st.st_size,
                    sha256=digest.hexdigest() if complete else None,
                    error="larger than {} bytes; content not sent".format(max_bytes),
                )
                return result
    except PermissionError:
        result.update(status="NO_PERMISSION", error="the script's user cannot read this file")
        return result
    except OSError as exc:
        result.update(error="read failed: {}".format(exc.strerror or exc))
        return result

    result.update(
        status="OK",
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        contentBase64=base64.b64encode(data).decode("ascii"),
    )
    return result


def read_text_in_root(root_real, rel_path, max_bytes=20 * 1024 * 1024):
    """Helper for server information (composer.lock, config.php). Same path rules. Returns text or None."""
    try:
        real = resolve_safe(root_real, rel_path)
        with open(real, "rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data.decode("utf-8", "replace")
    except (Rejected, OSError):
        return None


# ─────────────────────────────── server information ───────────────────────────────

def _search_path():
    parts = os.environ.get("PATH", "").split(os.pathsep)
    return os.pathsep.join([p for p in parts if p] + [p for p in EXTRA_PATH if p not in parts])


def which(name):
    return shutil.which(name, path=_search_path())


def run_fixed(args):
    """
    Runs one command from the fixed lists in this file (never from the dashboard).
    No shell, a timeout, capped output. Returns (exit code, stdout+stderr text) or (None, reason).
    """
    exe = args[0] if os.path.isabs(args[0]) else which(args[0])
    if not exe:
        return None, "not installed"
    env = {"PATH": _search_path(), "LANG": "C", "LC_ALL": "C", "COMPOSER_NO_INTERACTION": "1", "COMPOSER_DISABLE_NETWORK": "1"}
    if os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    try:
        proc = subprocess.Popen(
            [exe] + list(args[1:]),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            cwd="/",
        )
        try:
            out, _ = proc.communicate(timeout=COMMAND_TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return None, "timed out"
    except OSError as exc:
        return None, exc.strerror or str(exc)
    return proc.returncode, out[:COMMAND_MAX_OUTPUT].decode("utf-8", "replace").strip()


def first_version(text):
    match = re.search(r"(\d+\.\d+(?:\.\d+)?(?:[-.+~][0-9A-Za-z.+~-]*)?)", text or "")
    return match.group(1) if match else None


# Fixed PHP snippets. They only read values; they never change anything.
PHP_INFO_CODE = (
    "echo json_encode(["
    "'version'=>PHP_VERSION,"
    "'sapi'=>PHP_SAPI,"
    "'extensions'=>array_map(function($e){return strtolower($e).'='.(phpversion($e)?:'');},get_loaded_extensions()),"
    "'ini'=>["
    "'memory_limit'=>ini_get('memory_limit'),"
    "'max_execution_time'=>ini_get('max_execution_time'),"
    "'opcache.enable'=>ini_get('opcache.enable'),"
    "'opcache.enable_cli'=>ini_get('opcache.enable_cli'),"
    "'realpath_cache_size'=>ini_get('realpath_cache_size'),"
    "'date.timezone'=>ini_get('date.timezone')"
    "]]);"
)

# Reads app/etc/env.php and prints ONLY non-secret settings (no passwords, hosts, keys or credentials).
PHP_ENV_SUMMARY_CODE = (
    "$c=@include $argv[1];"
    "if(!is_array($c)){echo 'null';exit;}"
    "$g=function($a,$p){foreach($p as $k){if(!is_array($a)||!array_key_exists($k,$a)){return null;}$a=$a[$k];}"
    "return is_scalar($a)?$a:null;};"
    "echo json_encode(["
    "'mode'=>$g($c,['MAGE_MODE']),"
    "'cache_default_backend'=>$g($c,['cache','frontend','default','backend']),"
    "'cache_page_backend'=>$g($c,['cache','frontend','page_cache','backend']),"
    "'session_save'=>$g($c,['session','save']),"
    "'queue_amqp_configured'=>isset($c['queue']['amqp']),"
    "'queue_consumers_wait_for_messages'=>$g($c,['queue','consumers_wait_for_messages']),"
    "'lock_provider'=>$g($c,['lock','provider']),"
    "'search_engine'=>$g($c,['system','default','catalog','search','engine']),"
    "'db_connections'=>isset($c['db']['connection'])&&is_array($c['db']['connection'])?count($c['db']['connection']):null"
    "]);"
)

# Fixed version commands: name -> argument list. Output is parsed for a version number.
VERSION_COMMANDS = [
    ("composer", ["composer", "--version", "--no-ansi", "--no-interaction", "--no-plugins"]),
    ("mysql_client", ["mysql", "--version"]),
    ("redis_server", ["redis-server", "--version"]),
    ("nginx", ["nginx", "-v"]),
    ("apache2", ["apache2", "-v"]),
    ("httpd", ["httpd", "-v"]),
    ("varnish", ["varnishd", "-V"]),
    ("git", ["git", "--version"]),
]

# Installed packages to look up with dpkg-query (Debian/Ubuntu) or rpm (RHEL/Alma/Rocky).
PACKAGE_NAMES = [
    "mysql-server", "mysql-community-server", "mariadb-server", "MariaDB-server", "percona-server-server",
    "redis-server", "redis", "valkey", "elasticsearch", "opensearch", "rabbitmq-server",
    "nginx", "apache2", "httpd", "varnish",
]


def package_versions():
    found = {}
    dpkg = which("dpkg-query")
    rpm = which("rpm")
    for name in PACKAGE_NAMES:
        if dpkg:
            code, out = run_fixed([dpkg, "-W", "-f=${Status}|${Version}", name])
            if code == 0 and out.startswith("install ok installed|"):
                found[name] = out.split("|", 1)[1]
                continue
        if rpm:
            code, out = run_fixed([rpm, "-q", "--qf", "%{VERSION}-%{RELEASE}", name])
            if code == 0 and "not installed" not in out:
                found[name] = out
    return found


def collect_php(config):
    php = config.php_binary or which("php")
    info = {"binary": php or UNAVAILABLE, "note": "PHP CLI values; PHP-FPM may use a different php.ini"}
    if not php:
        info.update(version=UNAVAILABLE, extensions=UNAVAILABLE, ini=UNAVAILABLE)
        return info
    code, out = run_fixed([php, "-d", "display_errors=0", "-r", PHP_INFO_CODE])
    data = _json_or_none(out) if code == 0 else None
    if not isinstance(data, dict):
        info.update(version=UNAVAILABLE, extensions=UNAVAILABLE, ini=UNAVAILABLE, error=(out or "")[:300])
        return info
    extensions = {}
    for item in data.get("extensions") or []:
        name, _, version = str(item).partition("=")
        extensions[name] = version or UNAVAILABLE
    info.update(version=data.get("version") or UNAVAILABLE, sapi=data.get("sapi"), extensions=extensions, ini=data.get("ini") or {})
    return info


def collect_composer(config, root_real):
    result = {"version": UNAVAILABLE}
    composer = config.composer_binary or "composer"
    code, out = run_fixed([composer] + VERSION_COMMANDS[0][1][1:])
    if code == 0:
        result["version"] = first_version(out.replace("Composer version", "")) or UNAVAILABLE

    composer_json = _json_or_none(read_text_in_root(root_real, "composer.json"))
    if isinstance(composer_json, dict):
        require = composer_json.get("require") or {}
        result["require"] = {k: v for k, v in require.items() if isinstance(v, str)} if isinstance(require, dict) else {}
        platform_cfg = (composer_json.get("config") or {}).get("platform") or {}
        result["platform_php"] = platform_cfg.get("php", UNAVAILABLE) if isinstance(platform_cfg, dict) else UNAVAILABLE
    else:
        result["require"] = UNAVAILABLE

    lock = _json_or_none(read_text_in_root(root_real, "composer.lock"))
    packages = {}
    if isinstance(lock, dict):
        for section in ("packages", "packages-dev"):
            for pkg in lock.get(section) or []:
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                    packages[pkg["name"]] = str(pkg.get("version", UNAVAILABLE))
        result["installed_packages"] = packages
    else:
        result["installed_packages"] = UNAVAILABLE
    return result, packages


def collect_magento(config, root_real, packages):
    result = {"root": config.magento_root}
    if "magento/product-enterprise-edition" in packages:
        result.update(edition="Adobe Commerce", version=packages["magento/product-enterprise-edition"])
    elif "magento/product-community-edition" in packages:
        result.update(edition="Magento Open Source", version=packages["magento/product-community-edition"])
    elif "magento/magento2-base" in packages:
        result.update(edition=UNAVAILABLE, version=packages["magento/magento2-base"])
    else:
        result.update(edition=UNAVAILABLE, version=UNAVAILABLE)

    # Module list from app/etc/config.php: 'Vendor_Module' => 1 (enabled) / 0 (disabled). No secrets in this file.
    config_php = read_text_in_root(root_real, "app/etc/config.php")
    if config_php is None:
        result["modules"] = UNAVAILABLE
    else:
        enabled, disabled = [], []
        for name, flag in re.findall(r"'([A-Za-z0-9]+_[A-Za-z0-9]+)'\s*=>\s*([01])", config_php):
            (enabled if flag == "1" else disabled).append(name)
        result["modules"] = {
            "enabled": sorted(enabled),
            "disabled": sorted(disabled),
            "third_party_enabled": sorted(m for m in enabled if not m.startswith("Magento_")),
        }

    # Non-secret settings from app/etc/env.php, extracted by PHP itself (see PHP_ENV_SUMMARY_CODE).
    env_summary = UNAVAILABLE
    php = config.php_binary or which("php")
    env_real = os.path.join(root_real, "app", "etc", "env.php")
    if php and os.path.realpath(env_real).startswith(root_real + os.sep) and os.access(env_real, os.R_OK):
        code, out = run_fixed([php, "-d", "display_errors=0", "-r", PHP_ENV_SUMMARY_CODE, "--", env_real])
        parsed = _json_or_none(out) if code == 0 else None
        if isinstance(parsed, dict):
            env_summary = parsed
    result["settings"] = env_summary
    return result


def collect_environment(config):
    root_real = config.root_real
    composer, packages = collect_composer(config, root_real)
    commands = {}
    for name, args in VERSION_COMMANDS[1:]:
        code, out = run_fixed(args)
        commands[name] = (first_version(out) or out[:80]) if code is not None and code == 0 else UNAVAILABLE
    return {
        "collectedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agentVersion": AGENT_VERSION,
        "host": {
            "hostname": socket.gethostname(),
            "os": _os_release(),
            "kernel": platform.release() or UNAVAILABLE,
            "python": platform.python_version(),
        },
        "php": collect_php(config),
        "composer": composer,
        "magento": collect_magento(config, root_real, packages),
        "services": {
            "commands": commands,
            "packages": package_versions(),
            "note": "Client tools and installed packages on this server. Databases, Redis or search running on "
                    "other servers are not visible from here.",
        },
    }


def _os_release():
    try:
        with open("/etc/os-release", "rb") as fh:
            text = fh.read(64 * 1024).decode("utf-8", "replace")
        match = re.search(r'^PRETTY_NAME="?([^"\n]*)"?', text, re.M)
        if match:
            return match.group(1)
    except (IOError, OSError):
        pass
    return platform.platform() or UNAVAILABLE


def _json_or_none(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


# ─────────────────────────────── dashboard API client ───────────────────────────────

class ApiError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, "HTTP {}: {}".format(status, message))
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the token must not be sent to another address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError(code, "the dashboard answered with a redirect; check api_url (use https:// and the exact URL)")


class Api(object):
    def __init__(self, config, token):
        self.base = config.api_url + API_PREFIX
        self.timeout = config.timeout
        self._token = token
        context = ssl.create_default_context(cafile=config.ca_file) if config.ca_file else ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def call(self, method, path, body=None):
        data = None
        headers = {
            "Authorization": "Bearer " + self._token,
            "Accept": "application/json",
            "User-Agent": "magento-ai-review-agent/" + AGENT_VERSION,
        }
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            resp = self.opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_RESPONSE_BYTES) if exc.fp else b""
            message = raw.decode("utf-8", "replace")[:500]
            parsed = _json_or_none(message)
            if isinstance(parsed, dict) and parsed.get("message"):
                message = parsed["message"] if isinstance(parsed["message"], str) else json.dumps(parsed["message"])
            raise ApiError(exc.code, message)
        except urllib.error.URLError as exc:
            raise ApiError(0, "cannot reach the dashboard: {}".format(exc.reason))
        except socket.timeout:
            raise ApiError(0, "the dashboard did not answer within {} seconds".format(self.timeout))
        with resp:
            if resp.status == 204:
                return None
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiError(resp.status, "response too large")
        return _json_or_none(raw.decode("utf-8", "replace"))


def hello_body(config):
    return {
        "agentVersion": AGENT_VERSION,
        "hostname": socket.gethostname()[:255],
        "pythonVersion": platform.python_version(),
        "platform": platform.platform()[:300],
        "magentoRoot": config.magento_root,
    }


# ─────────────────────────────── one collection ───────────────────────────────

def process_request(api, config, request):
    """Acknowledge → read files → send in batches → send server info → complete."""
    req_id = str(request.get("id", ""))
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", req_id):
        raise ApiError(0, "invalid request id from dashboard")
    api.call("POST", "/requests/{}/ack".format(req_id), {})
    log.info("Request %s acknowledged", req_id)

    errors = []
    try:
        files = request.get("files") or []
        if not isinstance(files, list):
            files = []
        max_files = min(int(request.get("maxFiles") or 0), config.max_files)
        max_bytes = min(int(request.get("maxBytesPerFile") or 0), config.max_bytes_per_file)
        if len(files) > max_files:
            errors.append("{} files requested, limit is {}; extra files skipped".format(len(files), max_files))
            files = files[:max_files]

        batch, batch_bytes, counts = [], 0, {}
        seen = set()
        for rel in files:
            if not isinstance(rel, str) or rel in seen:
                continue
            seen.add(rel)
            item = read_file(config.root_real, rel, max_bytes)
            counts[item["status"]] = counts.get(item["status"], 0) + 1
            size = (item["size"] or 0) if item["status"] == "OK" else 0
            if batch and batch_bytes + size > MAX_UPLOAD_BATCH_BYTES:
                api.call("POST", "/requests/{}/files".format(req_id), {"files": batch})
                batch, batch_bytes = [], 0
            batch.append(item)
            batch_bytes += size
        if batch:
            api.call("POST", "/requests/{}/files".format(req_id), {"files": batch})
        log.info("Request %s: files sent %s", req_id, json.dumps(counts, sort_keys=True))

        if request.get("collectEnvironment"):
            api.call("POST", "/requests/{}/environment".format(req_id), {"data": collect_environment(config)})
            log.info("Request %s: server information sent", req_id)
    except ApiError as exc:
        if exc.status in (0, 401, 409, 410):  # network down, token revoked, or request gone: stop here
            raise
        errors.append("dashboard rejected data: {}".format(exc))  # e.g. 400: report it, then complete
    except Exception as exc:  # report unexpected local problems instead of leaving the request hanging
        log.exception("Request %s failed", req_id)
        errors.append("script error: {}".format(exc))

    api.call("POST", "/requests/{}/complete".format(req_id), {"error": "; ".join(errors)[:2000] or None})
    log.info("Request %s completed", req_id)


def poll_once(api, config):
    api.call("POST", "/heartbeat", hello_body(config))
    handled = 0
    while handled < 10:  # a few pending requests at most per run
        request = api.call("GET", "/requests/next")
        if not request:
            break
        try:
            process_request(api, config, request)
        except ApiError as exc:
            if exc.status in (409, 410):  # already taken or expired: skip and look for the next one
                log.warning("Request skipped: %s", exc)
            else:
                raise
        handled += 1
    return handled


# ─────────────────────────────── command line ───────────────────────────────

def acquire_lock():
    """Prevents two cron runs at once. Locks this script file (read-only; no lock file is created)."""
    handle = open(os.path.abspath(__file__), "rb")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, OSError):
        handle.close()
        return None
    return handle


def main(argv=None):
    parser = argparse.ArgumentParser(description="Magento AI Review server inspector (read-only).")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="INI file (default: %(default)s)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="heartbeat + handle pending requests, then exit (default)")
    mode.add_argument("--loop", action="store_true", help="keep running and poll every minute")
    mode.add_argument("--register", action="store_true", help="connect to the dashboard and register (install check)")
    mode.add_argument("--check", nargs="+", metavar="PATH", help="offline: apply the path rules to these paths and show the result")
    mode.add_argument("--print-environment", action="store_true", help="offline: print the server information as JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="more logging")
    parser.add_argument("--version", action="version", version="%(prog)s " + AGENT_VERSION)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    if os.name != "posix":
        log.error("This script runs on Linux servers only.")
        return 2
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        log.warning("Running as root is not recommended. Use a dedicated read-only user (see INSTALL.md).")

    try:
        config = Config(args.config)
    except ConfigError as exc:
        log.error("%s", exc)
        return 2

    # ── offline modes ──
    if args.check:
        width = max(len(p) for p in args.check)
        for rel in args.check:
            item = read_file(config.root_real, rel, config.max_bytes_per_file)
            detail = item["error"] or "{} bytes, sha256 {}".format(item["size"], item["sha256"])
            print("{:<{w}}  {:<13}  {}".format(rel, item["status"], detail, w=width))
        return 0
    if args.print_environment:
        print(json.dumps(collect_environment(config), indent=2, sort_keys=True))
        return 0

    # ── network modes ──
    try:
        config.check_api()
        api = Api(config, config.read_token())
    except ConfigError as exc:
        log.error("%s", exc)
        return 2

    if args.register:
        try:
            answer = api.call("POST", "/register", hello_body(config)) or {}
        except ApiError as exc:
            log.error("Registration failed: %s", exc)
            return 1
        env = answer.get("environment") or {}
        print("Connected. This server is registered as: {} / {} / {}".format(env.get("client"), env.get("project"), env.get("name")))
        if not answer.get("rootMatches", True):
            print("WARNING: magento_root here is {} but the dashboard has {}. Fix one of them.".format(
                config.magento_root, env.get("magentoRoot")))
        return 0

    lock = acquire_lock()
    if lock is None:
        log.info("Another run is still in progress; exiting.")
        return 0
    try:
        if args.loop:
            interval = 60
            while True:
                try:
                    poll_once(api, config)
                except ApiError as exc:
                    log.error("%s", exc)
                time.sleep(interval)
        try:
            handled = poll_once(api, config)
        except ApiError as exc:
            log.error("%s", exc)
            return 1
        log.debug("Handled %d request(s)", handled)
        return 0
    finally:
        lock.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
