"""
js_secrets.py — Extract secrets and endpoints from JavaScript files.
Downloads JS files from live hosts and scans for API keys, tokens, endpoints.
"""
import re, requests, logging
from urllib.parse import urljoin, urlparse
from scope.scope import ScopeEnforcer

logger = logging.getLogger(__name__)

# Regex patterns for common secrets
SECRET_PATTERNS = {
    "aws_access_key":    r"AKIA[0-9A-Z]{16}",
    "aws_secret_key":    r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
    "google_api_key":    r"AIza[0-9A-Za-z\-_]{35}",
    "github_token":      r"ghp_[0-9a-zA-Z]{36}",
    "slack_token":       r"xox[baprs]-[0-9a-zA-Z\-]{10,48}",
    "jwt_token":         r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
    "private_key":       r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "bearer_token":      r"(?i)bearer\s+[a-zA-Z0-9\-_\.=]{20,}",
    "api_key_generic":   r"(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[=:]\s*['\"][a-zA-Z0-9\-_]{16,}['\"]",
    "password_in_js":    r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{6,}['\"]",
}

ENDPOINT_PATTERN = re.compile(r"""(?:['"`])(/[a-zA-Z0-9_./-]{2,}(?:\?[^'"`]*)?)(?:['"`])""")


def extract_js_secrets(live_hosts: list, scope: ScopeEnforcer) -> dict:
    """
    For each live host, find JS files and extract secrets + endpoints.
    Returns: {"secrets": [...], "endpoints": [...], "js_files_scanned": int}
    """
    in_scope = scope.filter([h.get("url", h) if isinstance(h, dict) else h for h in live_hosts])

    all_secrets = []
    all_endpoints = []
    js_count = 0
    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0 (compatible; security-research)"

    for host_url in in_scope:
        try:
            js_urls = _find_js_urls(host_url, session, scope)
            for js_url in js_urls[:20]:  # Cap per host
                try:
                    r = session.get(js_url, timeout=10)
                    if r.status_code == 200:
                        js_count += 1
                        secrets = _scan_for_secrets(r.text, js_url)
                        endpoints = _extract_endpoints(r.text, host_url)
                        all_secrets.extend(secrets)
                        all_endpoints.extend(endpoints)
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"[js_secrets] Error on {host_url}: {e}")

    # Deduplicate endpoints
    all_endpoints = list(set(all_endpoints))
    logger.info(f"[js_secrets] Scanned {js_count} JS files, "
                f"found {len(all_secrets)} potential secrets, {len(all_endpoints)} endpoints")

    return {
        "secrets": all_secrets,
        "endpoints": all_endpoints,
        "js_files_scanned": js_count,
    }


def _find_js_urls(base_url: str, session, scope: ScopeEnforcer) -> list:
    """Fetch base URL and extract <script src> JS file URLs."""
    try:
        r = session.get(base_url, timeout=10)
        js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', r.text, re.I)
        resolved = []
        for url in js_urls:
            full = urljoin(base_url, url)
            if scope.is_in_scope(full):
                resolved.append(full)
        return resolved
    except Exception:
        return []


def _scan_for_secrets(content: str, source_url: str) -> list:
    found = []
    for secret_type, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        for match in matches:
            found.append({
                "type": secret_type,
                "match": match[:100],  # Truncate for safety
                "source": source_url,
            })
    return found


def _extract_endpoints(content: str, base_url: str) -> list:
    matches = ENDPOINT_PATTERN.findall(content)
    base = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    return [base + m for m in matches if len(m) > 2]
