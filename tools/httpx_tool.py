"""
httpx_tool.py — HTTP probe: which subdomains are live?
Works on Windows, Linux, macOS.
Windows binary: https://github.com/projectdiscovery/httpx/releases
"""
import subprocess, json, logging, tempfile, os, platform, requests

IS_WINDOWS = platform.system() == "Windows"
HTTPX_BIN = "httpx.exe" if IS_WINDOWS else "httpx"

logger = logging.getLogger(__name__)


def probe_hosts(hosts: list, scope) -> list:
    in_scope = scope.filter(hosts)
    if not in_scope:
        return []

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(in_scope))
        tmp = f.name

    try:
        result = subprocess.run(
            [HTTPX_BIN, "-l", tmp, "-json", "-silent",
             "-title", "-tech-detect", "-status-code",
             "-follow-redirects", "-timeout", "10", "-rate-limit", "50"],
            capture_output=True, text=True, timeout=300,
        )
        live = []
        for line in result.stdout.strip().split("\n"):
            if line:
                try:
                    live.append(json.loads(line))
                except Exception:
                    pass
        logger.info(f"[httpx] {len(live)}/{len(in_scope)} live")
        return live

    except FileNotFoundError:
        logger.warning("httpx not found — using requests fallback")
        logger.warning("Download httpx: https://github.com/projectdiscovery/httpx/releases")
        return _requests_probe(in_scope, scope)
    finally:
        os.unlink(tmp)


def _requests_probe(hosts: list, scope) -> list:
    """Pure Python fallback — checks each host with requests."""
    live = []
    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0 (security-research)"
    for host in hosts:
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            if not scope.is_in_scope(url):
                continue
            try:
                r = session.get(url, timeout=8, allow_redirects=True)
                live.append({
                    "url": url, "host": host,
                    "status-code": r.status_code,
                    "title": _extract_title(r.text),
                })
                break
            except Exception:
                pass
    logger.info(f"[httpx/fallback] {len(live)}/{len(hosts)} live")
    return live


def _extract_title(html: str) -> str:
    import re
    m = re.search(r"<title[^>]*>([^<]+)</title>", html, re.I)
    return m.group(1).strip() if m else ""
