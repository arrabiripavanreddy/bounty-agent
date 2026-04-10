"""
bug_report.py — AI-powered bug bounty report generator via OpenRouter (free models).
"""
import json, logging, os
from datetime import datetime
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm import chat

logger = logging.getLogger(__name__)

REPORT_PROMPT = """You are an expert bug bounty report writer.
Write a professional bug bounty report for the finding below.

Program: {program}
Platform: {platform}

Finding:
{finding}

Use this exact format. Be specific. Focus on business impact.

---
# [Severity] Short descriptive title

## Summary
2-3 sentences: what it is, where it is, what an attacker can do.

## Severity
**Rating**: Critical / High / Medium / Low
**CVSS**: score + brief justification

## Affected Asset
URL or endpoint

## Vulnerability Details
Root cause — why does this exist?

## Steps to Reproduce
1. Precise numbered steps a triager can follow exactly.

## Proof of Concept
```
curl command, payload, or request/response
```

## Impact
Concrete business impact. Be specific: "attacker can read all user emails" not "data exposure".

## Remediation
Specific fix. Code-level if possible.

## References
CVE/CWE number and OWASP link if applicable.
---
Return only the report, no commentary."""


def generate_report(finding: dict, program_name: str, platform: str = "HackerOne") -> str:
    return chat(
        REPORT_PROMPT.format(
            program=program_name,
            platform=platform,
            finding=json.dumps(finding, indent=2),
        ),
        max_tokens=2000,
    )


def save_report(report_text: str, finding: dict, output_dir: str = "./reports") -> str:
    os.makedirs(output_dir, exist_ok=True)
    tid = finding.get("template-id", finding.get("title", "finding")).replace("/", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = f"{output_dir}/{ts}_{tid}.md"
    with open(path, "w") as f:
        f.write(report_text)
    logger.info(f"[report] Saved: {path}")
    return path


def batch_reports(findings: list, program_name: str,
                  platform: str = "HackerOne", min_severity: str = "medium") -> list:
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    min_r = rank.get(min_severity.lower(), 2)
    filtered = [f for f in findings
                if rank.get(f.get("info", {}).get("severity", "info").lower(), 4) <= min_r]
    logger.info(f"[report] Generating {len(filtered)} reports (>= {min_severity})")
    results = []
    for f in filtered:
        try:
            text = generate_report(f, program_name, platform)
            path = save_report(text, f)
            results.append({"finding": f, "report": text, "file": path})
        except Exception as e:
            logger.error(f"[report] Failed for {f.get('template-id','?')}: {e}")
    return results
