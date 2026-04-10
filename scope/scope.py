"""
scope.py — Scope enforcement for bug bounty agent.
Every tool wrapper calls ScopeEnforcer.check() before running.
Out-of-scope targets raise ScopeViolation — never silently skipped.
"""
from urllib.parse import urlparse
import ipaddress
import logging

logger = logging.getLogger(__name__)


class ScopeViolation(Exception):
    pass


class ScopeEnforcer:
    def __init__(
        self,
        allowed_domains: list,
        allowed_ips: list = [],
        excluded_domains: list = [],
        excluded_paths: list = [],
    ):
        """
        allowed_domains : e.g. ["*.example.com", "api.example.com"]
        allowed_ips     : CIDR ranges, e.g. ["203.0.113.0/24"]
        excluded_domains: always out of scope, e.g. ["admin.example.com"]
        excluded_paths  : path prefixes to skip, e.g. ["/logout", "/delete"]
        """
        self.allowed_domains = [d.lower() for d in allowed_domains]
        self.allowed_ips = [ipaddress.ip_network(ip, strict=False) for ip in allowed_ips]
        self.excluded_domains = [d.lower() for d in excluded_domains]
        self.excluded_paths = excluded_paths

    def _host_matches(self, host: str, pattern: str) -> bool:
        if pattern.startswith("*."):
            base = pattern[2:]
            return host == base or host.endswith("." + base)
        return host == pattern

    def is_in_scope(self, target: str) -> bool:
        parsed = urlparse(target if "://" in target else "https://" + target)
        host = (parsed.hostname or target).lower().strip()
        path = parsed.path or ""

        # Excluded paths
        for ep in self.excluded_paths:
            if path.startswith(ep):
                return False

        # Excluded domains
        for ex in self.excluded_domains:
            if self._host_matches(host, ex):
                logger.warning(f"Blocked excluded domain: {host}")
                return False

        # IP check
        try:
            addr = ipaddress.ip_address(host)
            return any(addr in net for net in self.allowed_ips)
        except ValueError:
            pass

        # Domain pattern check
        for pattern in self.allowed_domains:
            if self._host_matches(host, pattern):
                return True

        return False

    def check(self, target: str) -> str:
        """Assert target is in scope. Raises ScopeViolation if not. Returns target."""
        if not self.is_in_scope(target):
            raise ScopeViolation(
                f"\n{'='*60}\n"
                f"  SCOPE VIOLATION BLOCKED\n"
                f"  Target : {target}\n"
                f"  Allowed: {self.allowed_domains}\n"
                f"{'='*60}"
            )
        logger.info(f"[scope] OK: {target}")
        return target

    def filter(self, targets: list) -> list:
        """Filter list to in-scope targets only. Logs dropped count."""
        in_scope = [t for t in targets if self.is_in_scope(t)]
        dropped = len(targets) - len(in_scope)
        if dropped:
            logger.warning(f"[scope] Filtered {dropped} out-of-scope targets")
        return in_scope
