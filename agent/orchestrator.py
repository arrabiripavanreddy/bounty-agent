"""
orchestrator.py — Full bug bounty pipeline orchestrator.
Phases: subdomain enum → probe → URL harvest → JS secrets →
        directory fuzz → param discovery → Nuclei → triage → reports
"""
import logging, json, os, sys
from datetime import datetime

repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, repo_root)

from scope.scope import ScopeEnforcer, ScopeViolation
from tools.subfinder import run_subfinder
from tools.httpx_tool import probe_hosts
from tools.wayback import harvest_urls, filter_interesting
from tools.nuclei import nuclei_scan, ai_triage
from tools.js_secrets import extract_js_secrets
from tools.ffuf_tool import fuzz_directories
from tools.arjun_tool import discover_params, prioritise_for_idor
from report.bug_report import batch_reports

log_dir = os.path.join(repo_root, "logs")
os.makedirs(log_dir, exist_ok=True)
log_file = os.path.join(log_dir, f"bounty_agent_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(log_file),
    ],
)
logger = logging.getLogger(__name__)


def run_pipeline(
    target_domain: str,
    program_name: str,
    allowed_domains: list,
    excluded_domains: list = [],
    excluded_paths: list = [],
    platform: str = "HackerOne",
    nuclei_rate_limit: int = 30,
    report_min_severity: str = "medium",
) -> dict:
    """
    Full bug bounty recon + scan pipeline.
    Returns a structured results dict; also writes JSON + log + reports to disk.
    """
    started = datetime.now()
    logger.info("=" * 60)
    logger.info(f"  Bug Bounty Agent  —  {program_name}")
    logger.info(f"  Target  : {target_domain}")
    logger.info(f"  Platform: {platform}")
    logger.info(f"  Scope   : {allowed_domains}")
    logger.info(f"  Excl    : {excluded_domains}")
    logger.info("=" * 60)

    # ── Scope setup ───────────────────────────────────────────────
    scope = ScopeEnforcer(
        allowed_domains=allowed_domains,
        excluded_domains=excluded_domains,
        excluded_paths=excluded_paths,
    )

    results = {
        "target": target_domain,
        "program": program_name,
        "platform": platform,
        "started_at": started.isoformat(),
        "subdomains": [],
        "live_hosts": [],
        "urls": {},
        "js": {},
        "fuzz_findings": [],
        "params": {},
        "idor_candidates": [],
        "nuclei_findings": [],
        "triage": {},
        "reports": [],
    }

    # ── Phase 1 : Subdomain enum ──────────────────────────────────
    _phase("1", "Subdomain enumeration")
    try:
        subs = run_subfinder(target_domain, scope)
    except ScopeViolation as e:
        logger.error(e); return results

    if not subs:
        logger.warning("No subdomains found — continuing with root domain only")
        subs = [target_domain]
    results["subdomains"] = subs
    logger.info(f"  {len(subs)} in-scope subdomains")

    # ── Phase 2 : HTTP probe ──────────────────────────────────────
    _phase("2", "HTTP probing")
    live_hosts = probe_hosts(subs, scope)
    results["live_hosts"] = live_hosts
    live_urls = [
        h.get("url", f"https://{h}") if isinstance(h, dict) else f"https://{h}"
        for h in live_hosts
    ]
    logger.info(f"  {len(live_hosts)} live hosts")

    if not live_hosts:
        logger.warning("No live hosts — exiting"); return results

    # ── Phase 3 : URL harvest ─────────────────────────────────────
    _phase("3", "Historical URL harvest")
    raw_urls = harvest_urls(target_domain, scope)
    url_data = filter_interesting(raw_urls)
    results["urls"] = url_data
    s = url_data["summary"]
    logger.info(f"  {s['total']} URLs  |  {s['with_params']} with params  |  "
                f"{s['interesting_ext']} interesting extensions")

    # ── Phase 4 : JS secret extraction ───────────────────────────
    _phase("4", "JS secret extraction")
    js_data = extract_js_secrets(live_hosts, scope)
    results["js"] = js_data
    if js_data["secrets"]:
        logger.warning(f"  !! {len(js_data['secrets'])} potential secrets found in JS!")
        _save_secrets_report(js_data["secrets"], program_name)
    logger.info(f"  {js_data['js_files_scanned']} JS files  |  "
                f"{len(js_data['endpoints'])} endpoints extracted")

    # ── Phase 5 : Directory fuzzing (top 10 live hosts) ───────────
    _phase("5", "Directory fuzzing (top 10 hosts)")
    fuzz_results = []
    for host_entry in live_hosts[:10]:
        url = host_entry.get("url", "") if isinstance(host_entry, dict) else f"https://{host_entry}"
        url = url.rstrip("/")
        if not url:
            continue
        try:
            found = fuzz_directories(url, scope, threads=30)
            fuzz_results.extend(found)
        except ScopeViolation:
            pass
    results["fuzz_findings"] = fuzz_results
    logger.info(f"  {len(fuzz_results)} paths discovered via fuzzing")

    # ── Phase 6 : Parameter discovery ────────────────────────────
    _phase("6", "Parameter discovery (Arjun)")
    param_targets = (url_data["params"][:30] +
                     [f.get("url","") for f in fuzz_results if f.get("status") == 200][:20])
    param_targets = scope.filter([u for u in param_targets if u])
    if param_targets:
        param_map = discover_params(param_targets, scope)
        idor_candidates = prioritise_for_idor(param_map)
        results["params"] = param_map
        results["idor_candidates"] = idor_candidates
        high_idor = [c for c in idor_candidates if c["idor_priority"] == "high"]
        logger.info(f"  {len(param_map)} URLs with params  |  "
                    f"{len(high_idor)} high-priority IDOR candidates")
        if high_idor:
            logger.warning("  !! IDOR candidates require manual testing with your own account")
    else:
        logger.info("  No param targets found")

    # ── Phase 7 : Nuclei scan ─────────────────────────────────────
    _phase("7", "Nuclei vulnerability scan")
    scan_targets = list(set(
        live_urls +
        url_data["params"][:500] +
        [f.get("url","") for f in fuzz_results]
    ))
    scan_targets = scope.filter([u for u in scan_targets if u])
    logger.info(f"  Scanning {len(scan_targets)} URLs at {nuclei_rate_limit} req/s")

    findings = nuclei_scan(scan_targets, scope, rate_limit=nuclei_rate_limit)
    results["nuclei_findings"] = findings

    sev_counts: dict = {}
    for f in findings:
        sev = f.get("info", {}).get("severity", "unknown")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
    logger.info(f"  Findings: {sev_counts}")

    # ── Phase 8 : AI triage ───────────────────────────────────────
    _phase("8", "AI triage (Claude)")
    if findings:
        triage = ai_triage(findings, program_name)
        results["triage"] = triage
        logger.info(f"  {triage.get('summary', 'Triage complete')}")
    else:
        logger.info("  No Nuclei findings to triage")

    # ── Phase 9 : Report generation ───────────────────────────────
    _phase("9", "Bug report generation")
    reports_out = []
    if findings:
        reports_out = batch_reports(
            findings, program_name,
            platform=platform,
            min_severity=report_min_severity,
        )
        logger.info(f"  {len(reports_out)} reports → ./reports/")

    results["reports"] = [r["file"] for r in reports_out]

    # IDOR hint report
    if results["idor_candidates"]:
        _save_idor_report(results["idor_candidates"], program_name)

    # ── Save full results ─────────────────────────────────────────
    results["finished_at"] = datetime.now().isoformat()
    results["duration_seconds"] = (datetime.now() - started).seconds

    out_file = f"results_{target_domain}_{started.strftime('%Y%m%d_%H%M%S')}.json"
    with open(out_file, "w") as f:
        json.dump(results, f, indent=2, default=str)

    # ── Summary ───────────────────────────────────────────────────
    logger.info("\n" + "=" * 60)
    logger.info("  PIPELINE COMPLETE")
    logger.info(f"  Duration     : {results['duration_seconds']}s")
    logger.info(f"  Subdomains   : {len(results['subdomains'])}")
    logger.info(f"  Live hosts   : {len(results['live_hosts'])}")
    logger.info(f"  URLs scanned : {len(scan_targets)}")
    logger.info(f"  Fuzz paths   : {len(fuzz_results)}")
    logger.info(f"  JS secrets   : {len(js_data['secrets'])}")
    logger.info(f"  IDOR targets : {len(results['idor_candidates'])}")
    logger.info(f"  Nuclei hits  : {len(findings)}")
    logger.info(f"  Reports out  : {len(results['reports'])}")
    logger.info(f"  Results file : {out_file}")
    logger.info("=" * 60)
    return results


def _phase(n: str, label: str):
    logger.info(f"\n{'-'*50}")
    logger.info(f"  Phase {n}: {label}")
    logger.info(f"{'-'*50}")


def _save_secrets_report(secrets: list, program: str):
    os.makedirs("./reports", exist_ok=True)
    path = f"./reports/js_secrets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    with open(path, "w") as f:
        f.write(f"# JS Secrets — {program}\n\n")
        f.write("> Verify manually before reporting. May contain false positives.\n\n")
        for s in secrets:
            f.write(f"## `{s['type']}`\n")
            f.write(f"- **Source**: `{s['source']}`\n")
            f.write(f"- **Match**: `{s['match']}`\n\n")
    logger.info(f"  JS secrets report: {path}")


def _save_idor_report(candidates: list, program: str):
    os.makedirs("./reports", exist_ok=True)
    path = f"./reports/idor_candidates_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    high   = [c for c in candidates if c["idor_priority"] == "high"]
    medium = [c for c in candidates if c["idor_priority"] == "medium"]
    with open(path, "w") as f:
        f.write(f"# IDOR Candidates — {program}\n\n")
        f.write("> These require **manual testing with your own authenticated account**.\n")
        f.write("> Never automate IDOR exploitation.\n\n")
        if high:
            f.write(f"## High priority ({len(high)})\n\n")
            for c in high:
                f.write(f"- `{c['method']} {c['url']}` — param: `{c['param']}`\n")
        if medium:
            f.write(f"\n## Medium priority ({len(medium)})\n\n")
            for c in medium:
                f.write(f"- `{c['method']} {c['url']}` — param: `{c['param']}`\n")
    logger.info(f"  IDOR candidates report: {path}")
