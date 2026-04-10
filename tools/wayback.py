"""
wayback.py — Historical URL harvest.
Pure Python — works on Windows, Linux, macOS with no extra installs.
Tries gau first (if installed), falls back to Wayback CDX API.
"""
import subprocess, requests, logging, platform

IS_WINDOWS = platform.system() == "Windows"
GAU_BIN = "gau.exe" if IS_WINDOWS else "gau"

logger = logging.getLogger(__name__)

INTERESTING_EXTS = {
    ".php", ".asp", ".aspx", ".jsp", ".json", ".xml", ".env",
    ".bak", ".sql", ".conf", ".config", ".log", ".yaml", ".yml",
}


def harvest_urls(domain: str, scope) -> list:
    scope.check(domain)
    urls = set()

    try:
        result = subprocess.run(
            [GAU_BIN, "--subs", domain],
            capture_output=True, text=True, timeout=120,
        )
        for line in result.stdout.strip().split("\n"):
            if line.strip():
                urls.add(line.strip())
        logger.info(f"[gau] {len(urls)} URLs")
    except FileNotFoundError:
        logger.info("gau not found — using Wayback CDX (pure Python, no install needed)")
        logger.info("Download gau (optional): https://github.com/lc/gau/releases")
        urls.update(_wayback_cdx(domain))

    filtered = scope.filter(list(urls))
    logger.info(f"[wayback] {len(filtered)} in-scope URLs")
    return filtered


def filter_interesting(urls: list) -> dict:
    params = [u for u in urls if "?" in u]
    interesting = [u for u in urls
                   if any(u.lower().endswith(e) for e in INTERESTING_EXTS)]
    return {
        "params": params,
        "interesting_ext": interesting,
        "all": urls,
        "summary": {
            "total": len(urls),
            "with_params": len(params),
            "interesting_ext": len(interesting),
        },
    }


def _wayback_cdx(domain: str) -> list:
    try:
        r = requests.get(
            "http://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*", "output": "text",
                "fl": "original", "collapse": "urlkey", "limit": "5000",
            },
            timeout=30,
        )
        urls = [l.strip() for l in r.text.strip().split("\n") if l.strip()]
        logger.info(f"[wayback-cdx] {len(urls)} URLs")
        return urls
    except Exception as e:
        logger.error(f"[wayback-cdx] Failed: {e}")
        return []
