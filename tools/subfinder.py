"""
subfinder.py — Passive subdomain enumeration.
Works on Windows, Linux, macOS.
Windows binary: https://github.com/projectdiscovery/subfinder/releases
"""
import subprocess, json, requests, logging, platform

IS_WINDOWS = platform.system() == "Windows"
SUBFINDER_BIN = "subfinder.exe" if IS_WINDOWS else "subfinder"

logger = logging.getLogger(__name__)


def run_subfinder(domain: str, scope) -> list:
    scope.check(domain)
    logger.info(f"[subfinder] Enumerating: {domain}")

    try:
        result = subprocess.run(
            [SUBFINDER_BIN, "-d", domain, "-silent", "-json"],
            capture_output=True, text=True, timeout=120,
        )
        subs = []
        for line in result.stdout.strip().split("\n"):
            if not line:
                continue
            try:
                subs.append(json.loads(line).get("host", ""))
            except Exception:
                subs.append(line.strip())
        subs = [s for s in subs if s]

    except FileNotFoundError:
        logger.warning("subfinder not found — using crt.sh fallback (no install needed)")
        logger.warning("Download subfinder: https://github.com/projectdiscovery/subfinder/releases")
        subs = _crtsh(domain)

    in_scope = scope.filter(subs)
    logger.info(f"[subfinder] {len(subs)} found, {len(in_scope)} in scope")
    return in_scope


def _crtsh(domain: str) -> list:
    """Pure Python fallback — queries crt.sh certificate transparency logs."""
    try:
        r = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=30,
            headers={"User-Agent": "security-research/1.0"},
        )
        subs = set()
        for entry in r.json():
            for name in entry.get("name_value", "").split("\n"):
                name = name.strip().lstrip("*.")
                if name and domain in name:
                    subs.add(name)
        logger.info(f"[crt.sh] {len(subs)} subdomains")
        return list(subs)
    except Exception as e:
        logger.error(f"[crt.sh] Failed: {e}")
        return []
