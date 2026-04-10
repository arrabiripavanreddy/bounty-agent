"""
main.py — Bug Bounty Agent entry point.
Usage:
    python main.py --target example.com --program "Example Corp"
    python main.py --config config.yaml
    python main.py --target example.com --program "Test" --dry-run
"""
import argparse, yaml, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent.orchestrator import run_pipeline


def load_config(path):
    with open(path) as f:
        return yaml.safe_load(f)


def main():
    parser = argparse.ArgumentParser(description="Bug Bounty Recon + Scan Agent")
    parser.add_argument("--target",     help="Root domain (e.g. example.com)")
    parser.add_argument("--program",    help="Program name for reports")
    parser.add_argument("--platform",   default="HackerOne",
                        choices=["HackerOne","Bugcrowd","Intigriti","Direct"])
    parser.add_argument("--config",     help="Path to config.yaml")
    parser.add_argument("--severity",   default="medium",
                        choices=["critical","high","medium","low"])
    parser.add_argument("--rate-limit", type=int, default=30,
                        help="Nuclei req/s (default 30)")
    parser.add_argument("--dry-run",    action="store_true",
                        help="Print config and exit without scanning")
    args = parser.parse_args()

    if args.config:
        cfg      = load_config(args.config)
        target   = cfg["target"]
        program  = cfg["program"]
        platform = cfg.get("platform", "HackerOne")
        allowed  = cfg["scope"]["allowed_domains"]
        excluded = cfg["scope"].get("excluded_domains", [])
        ex_paths = cfg["scope"].get("excluded_paths", [])
        severity = cfg.get("min_severity", "medium")
        rate     = cfg.get("nuclei_rate_limit", 30)
    elif args.target and args.program:
        target   = args.target
        program  = args.program
        platform = args.platform
        allowed  = [f"*.{target}", target]
        excluded = []
        ex_paths = []
        severity = args.severity
        rate     = args.rate_limit
    else:
        parser.print_help()
        print("\nERROR: Provide --config OR both --target and --program")
        sys.exit(1)

    if args.dry_run:
        print(f"\nDRY RUN\n  Target  : {target}\n  Program : {program}")
        print(f"  Allowed : {allowed}\n  Excluded: {excluded}")
        print(f"  Severity: {severity}+  Rate: {rate}/s\nNo scan performed.")
        return

    print(f"\n{'='*60}\n  BUG BOUNTY AGENT — {program}\n{'='*60}")
    print(f"  Target  : {target}")
    print(f"  Allowed : {allowed}")
    print(f"  Excluded: {excluded}")
    print(f"\n  CONFIRM: You have written authorization to test {target}?")
    if input("  Type 'yes' to proceed: ").strip().lower() != "yes":
        print("  Aborted."); sys.exit(0)

    run_pipeline(
        target_domain=target,
        program_name=program,
        allowed_domains=allowed,
        excluded_domains=excluded,
        excluded_paths=ex_paths,
        platform=platform,
        nuclei_rate_limit=rate,
        report_min_severity=severity,
    )

if __name__ == "__main__":
    main()
