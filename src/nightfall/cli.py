"""Command-line interface for offline analysis and research campaigns."""
import argparse
import json
import sys
from .campaign import load_campaign, run_campaign
from .engine import analyze
from .evaluation import evaluate_campaign
from .evidence import create_bundle, verify_bundle
from .policy import PolicyEngine
from .reporting import to_json, to_text
from .schema import load_jsonl


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nightfall", description="AI agent security research platform")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "analyze"):
        cmd = sub.add_parser(name)
        cmd.add_argument("trace", help="path to a local JSONL trace")
        if name == "analyze":
            cmd.add_argument("--format", choices=("text", "json"), default="text")
    for name in ("campaign", "evaluate"):
        cmd = sub.add_parser(name)
        cmd.add_argument("manifest", help="campaign JSON manifest")
        cmd.add_argument("--format", choices=("text", "json"), default="json")
    policy = sub.add_parser("policy-check")
    policy.add_argument("policy")
    policy.add_argument("--actor", required=True)
    policy.add_argument("--action", required=True)
    policy.add_argument("--target", required=True)
    policy.add_argument("--scope", default="")
    evidence = sub.add_parser("evidence")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    create = evidence_sub.add_parser("create")
    create.add_argument("trace")
    create.add_argument("--out", required=True)
    verify = evidence_sub.add_parser("verify")
    verify.add_argument("bundle")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command in ("validate", "analyze"):
            events = load_jsonl(args.trace)
            if args.command == "validate":
                print(f"valid: {len(events)} event(s)")
                return 0
            findings = analyze(events)
            print(to_json(findings) if args.format == "json" else to_text(findings))
            return 1 if findings else 0
        if args.command in ("campaign", "evaluate"):
            result = (run_campaign(load_campaign(args.manifest)) if args.command == "campaign"
                      else evaluate_campaign(args.manifest))
            print(json.dumps(result, indent=2, sort_keys=True) if args.format == "json"
                  else str(result))
            if args.command == "campaign":
                return 1 if result["failed"] else 0
            return 0 if result["case_pass_rate"] == 1.0 else 1
        if args.command == "policy-check":
            decision = PolicyEngine.from_file(args.policy).evaluate(
                actor=args.actor, action=args.action, target=args.target, scope=args.scope)
            print(json.dumps(decision.__dict__, indent=2, sort_keys=True))
            return 0 if decision.decision == "allow" else 1
        if args.command == "evidence":
            if args.evidence_command == "create":
                result = create_bundle(args.trace, args.out)
                print(json.dumps(result, indent=2, sort_keys=True))
                return 0
            result = verify_bundle(args.bundle)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["valid"] else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
