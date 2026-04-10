"""
ffuf_tool.py — Directory and parameter fuzzing with ffuf.
Works on Windows, Linux, and macOS.
ffuf binary: https://github.com/ffuf/ffuf/releases (download .exe for Windows)
"""
import subprocess, json, logging, os, sys, platform
from scope.scope import ScopeEnforcer

logger = logging.getLogger(__name__)

IS_WINDOWS = platform.system() == "Windows"
FFUF_BIN = "ffuf.exe" if IS_WINDOWS else "ffuf"

# SecLists wordlist paths — auto-detected per OS
def _find_wordlist(name: str) -> str:
    candidates = {
        "dirs": [
            r"C:\Tools\SecLists\Discovery\Web-Content\common.txt",
            r"C:\SecLists\Discovery\Web-Content\common.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "/usr/share/wordlists/dirb/common.txt",
            os.path.join(os.path.dirname(__file__), "..", "wordlists", "common.txt"),
        ],
        "params": [
            r"C:\Tools\SecLists\Discovery\Web-Content\burp-parameter-names.txt",
            r"C:\SecLists\Discovery\Web-Content\burp-parameter-names.txt",
            "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt",
            os.path.join(os.path.dirname(__file__), "..", "wordlists", "params.txt"),
        ],
    }
    for path in candidates.get(name, []):
        if os.path.exists(path):
            return path
    return ""

# Built-in minimal wordlist (no SecLists required)
BUILTIN_DIRS = [
    "admin", "api", "backup", "config", "dashboard", "debug", "dev", "docs",
    "env", "files", "graphql", "health", "hidden", "internal", "login",
    "manage", "metrics", "old", "panel", "phpinfo.php", ".env", ".git",
    "wp-admin", "swagger", "swagger-ui", "openapi.json", "v1", "v2", "v3",
    "actuator", "console", "phpmyadmin", "adminer", "uploads", "static",
    "assets", "js", "css", "api/v1", "api/v2", "robots.txt", "sitemap.xml",
    ".htaccess", "web.config", "crossdomain.xml", "security.txt",
]


def fuzz_directories(url: str, scope: ScopeEnforcer,
                     wordlist: str = None, threads: int = 40,
                     status_filter: str = "200,201,301,302,401,403") -> list:
    """Fuzz directories on a URL. Returns list of found path dicts."""
    scope.check(url)
    url = url.rstrip("/")
    wl = wordlist or _find_wordlist("dirs")

    if not wl:
        logger.warning("No wordlist found — using built-in minimal list")
        return _builtin_fuzz(url, BUILTIN_DIRS, scope)

    try:
        result = subprocess.run(
            [FFUF_BIN, "-u", f"{url}/FUZZ", "-w", wl,
             "-mc", status_filter, "-t", str(threads),
             "-rate", "100", "-json", "-s"],
            capture_output=True, text=True, timeout=300,
        )
        findings = []
        try:
            data = json.loads(result.stdout)
            for r in data.get("results", []):
                findings.append({
                    "url": r.get("url"), "status": r.get("status"),
                    "length": r.get("length"),
                })
        except json.JSONDecodeError:
            for line in result.stdout.strip().split("\n"):
                if line and url in line:
                    findings.append({"url": line.strip(), "status": "?"})

        findings = [f for f in findings if scope.is_in_scope(f.get("url", ""))]
        logger.info(f"[ffuf] {len(findings)} paths found on {url}")
        return findings

    except FileNotFoundError:
        logger.warning(f"ffuf not found — using requests fallback")
        logger.warning("Download ffuf for Windows: https://github.com/ffuf/ffuf/releases")
        return _builtin_fuzz(url, BUILTIN_DIRS, scope)


def fuzz_parameters(url: str, scope: ScopeEnforcer, wordlist: str = None) -> list:
    """Discover hidden GET parameters on a URL."""
    scope.check(url)
    wl = wordlist or _find_wordlist("params")
    if not wl:
        logger.warning("[ffuf/params] No param wordlist found — skipping")
        return []

    sep = "?" if "?" not in url else "&"
    fuzz_url = f"{url}{sep}FUZZ=bounty_test"
    try:
        result = subprocess.run(
            [FFUF_BIN, "-u", fuzz_url, "-w", wl,
             "-mc", "200,201,302", "-t", "30", "-rate", "50", "-json", "-s"],
            capture_output=True, text=True, timeout=180,
        )
        params = []
        try:
            data = json.loads(result.stdout)
            for r in data.get("results", []):
                params.append({"param": r.get("input", {}).get("FUZZ", ""),
                               "url": r.get("url"), "status": r.get("status")})
        except Exception:
            pass
        logger.info(f"[ffuf/params] {len(params)} params on {url}")
        return params
    except FileNotFoundError:
        return []


def _builtin_fuzz(base_url: str, paths: list, scope: ScopeEnforcer) -> list:
    """Requests-based fallback — no ffuf needed."""
    import requests, time, random
    found = []
    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0 (security-research)"
    for path in paths:
        url = f"{base_url}/{path}"
        if not scope.is_in_scope(url):
            continue
        try:
            r = session.get(url, timeout=8, allow_redirects=False)
            if r.status_code in (200, 201, 301, 302, 401, 403):
                found.append({"url": url, "status": r.status_code,
                              "length": len(r.content)})
            time.sleep(random.uniform(0.1, 0.3))
        except Exception:
            pass
    logger.info(f"[ffuf/builtin] {len(found)} paths on {base_url}")
    return found
