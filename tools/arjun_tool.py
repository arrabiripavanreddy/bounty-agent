"""
arjun_tool.py — Hidden parameter discovery with Arjun.
Finds GET/POST params not exposed in the UI — prime targets for IDOR and injection.
"""
import subprocess, json, logging
from scope.scope import ScopeEnforcer

logger = logging.getLogger(__name__)


def discover_params(urls: list, scope: ScopeEnforcer,
                    methods: list = ["GET", "POST"],
                    threads: int = 5) -> dict:
    """
    Run Arjun parameter discovery on a list of URLs.
    Returns dict mapping url -> {GET: [...], POST: [...]}
    """
    in_scope = scope.filter(urls)
    if not in_scope:
        return {}

    results = {}
    for url in in_scope[:50]:  # Cap to avoid long runtimes
        found = _run_arjun(url, methods, threads)
        if found:
            results[url] = found

    total = sum(len(v.get("GET",[])) + len(v.get("POST",[])) for v in results.values())
    logger.info(f"[arjun] {total} params found across {len(results)} URLs")
    return results


def _run_arjun(url: str, methods: list, threads: int) -> dict:
    try:
        cmd = [
            "arjun",
            "-u", url,
            "-m", ",".join(methods),
            "-t", str(threads),
            "--stable",
            "-oJ", "/tmp/arjun_tmp.json",
        ]
        subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        try:
            with open("/tmp/arjun_tmp.json") as f:
                return json.load(f)
        except Exception:
            return {}
    except FileNotFoundError:
        logger.warning("arjun not installed. pip install arjun")
        return {}
    except Exception as e:
        logger.debug(f"[arjun] Error on {url}: {e}")
        return {}


def prioritise_for_idor(param_map: dict) -> list:
    """
    Flag endpoints with ID-like parameters — likely IDOR targets.
    Returns list of {url, param, method} dicts sorted by IDOR likelihood.
    """
    idor_keywords = {
        "high":   ["id", "user_id", "userid", "account_id", "order_id",
                   "invoice_id", "profile_id", "uid", "pid", "oid"],
        "medium": ["num", "ref", "key", "token", "hash", "record",
                   "object", "item", "doc", "file", "name"],
    }
    candidates = []
    for url, methods in param_map.items():
        for method, params in methods.items():
            if not isinstance(params, list):
                continue
            for param in params:
                p_lower = param.lower()
                priority = "low"
                for level, keywords in idor_keywords.items():
                    if any(kw in p_lower for kw in keywords):
                        priority = level
                        break
                candidates.append({
                    "url": url,
                    "param": param,
                    "method": method,
                    "idor_priority": priority,
                })

    # Sort: high → medium → low
    order = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda x: order[x["idor_priority"]])
    return candidates
