"""
nuclei.py — Nuclei scanner wrapper + AI triage via OpenRouter.
Works on Windows, Linux, macOS.
Windows binary: https://github.com/projectdiscovery/nuclei/releases
"""
import subprocess, json, logging, tempfile, os, platform, sys

IS_WINDOWS = platform.system() == "Windows"
NUCLEI_BIN = "nuclei.exe" if IS_WINDOWS else "nuclei"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm import chat

logger = logging.getLogger(__name__)

DEFAULT_TEMPLATES = [
    "cves", "exposures", "misconfiguration",
    "technologies", "default-logins",
    "xss", "sqli", "ssrf", "open-redirect",
]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def nuclei_scan(urls: list, scope, templates=DEFAULT_TEMPLATES, rate_limit=30) -> list:
    in_scope = scope.filter(urls)
    if not in_scope:
        return []

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(in_scope))
        tmp = f.name

    template_flags = []
    for t in templates:
        template_flags += ["-t", t]

    try:
        cmd = [
            NUCLEI_BIN, "-l", tmp, "-json", "-silent",
            "-rate-limit", str(rate_limit),
            "-timeout", "10", "-retries", "1", "-no-color",
        ] + template_flags

        logger.info(f"[nuclei] Scanning {len(in_scope)} URLs @ {rate_limit} req/s")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)

        findings = []
        for line in result.stdout.strip().split("\n"):
            if line:
                try:
                    findings.append(json.loads(line))
                except Exception:
                    pass

        findings.sort(key=lambda f: SEVERITY_ORDER.get(
            f.get("info", {}).get("severity", "unknown").lower(), 5))
        logger.info(f"[nuclei] {len(findings)} findings")
        return findings

    except FileNotFoundError:
        logger.error("nuclei not found.")
        logger.error("Download nuclei for Windows: https://github.com/projectdiscovery/nuclei/releases")
        return []
    finally:
        try:
            os.unlink(tmp)
        except Exception:
            pass


def ai_triage(findings: list, program_name: str = "") -> dict:
    if not findings:
        return {"summary": "No findings.", "ranked_findings": [], "manual_followup": []}

    slim = []
    for f in findings[:50]:
        slim.append({
            "template_id": f.get("template-id", ""),
            "name": f.get("info", {}).get("name", ""),
            "severity": f.get("info", {}).get("severity", ""),
            "url": f.get("matched-at", f.get("host", "")),
            "description": f.get("info", {}).get("description", "")[:200],
            "extracted": f.get("extracted-results", [])[:3],
        })

    prompt = f"""You are a senior bug bounty triager.
Program: {program_name or 'Unknown'}
Nuclei findings: {json.dumps(slim, indent=2)}

Respond with a JSON object (no markdown, no backticks) with:
1. "ranked_findings": template_ids by real-world exploitability
2. "false_positive_candidates": list of {{template_id, reason}}
3. "manual_followup": top 3 as {{finding, steps}}
4. "summary": 2-3 sentence risk overview
Return ONLY valid JSON."""

    try:
        text = chat(prompt, max_tokens=1500).strip()
        if "```" in text:
            text = text.split("```")[1]
            if text.startswith("json"):
                text = text[4:]
        return json.loads(text.strip())
    except Exception as e:
        logger.error(f"[triage] {e}")
        return {"summary": "Triage parse error — check logs.", "ranked_findings": [], "manual_followup": []}
