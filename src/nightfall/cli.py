"""Command-line interface for offline analysis and research campaigns."""
import argparse
import json
import sys
from pathlib import Path

from .access import AccessController
from .audit import AuditLedger
from .campaign import load_campaign, run_campaign
from .deterrence import assess_deterrence
from .engine import analyze
from .evaluation import evaluate_campaign
from .evidence import create_bundle, verify_bundle
from .hunt import hunt_directory
from .policy import PolicyEngine
from .reporting import to_json, to_text
from .response import plan_response, validate_approval
from .schema import load_jsonl
from .signing import sign_bundle, verify_bundle_signature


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
    hunt = sub.add_parser("hunt", help="proactively scan a local directory of authorized JSONL traces")
    hunt.add_argument("source", help="local trace workspace")
    hunt.add_argument("--out", required=True, help="new output directory, outside source")
    hunt.add_argument("--max-files", type=int, default=500)
    hunt.add_argument("--no-recursive", action="store_true")
    deterrence = sub.add_parser(
        "deterrence-assess",
        help="assess local policy, access, audit, evidence, and approval controls",
    )
    deterrence.add_argument("--policy", required=True)
    deterrence.add_argument("--access", required=True)
    deterrence.add_argument("--audit", required=True)
    deterrence.add_argument("--evidence", required=True)
    deterrence.add_argument("--out", required=True)
    policy = sub.add_parser("policy-check")
    policy.add_argument("policy")
    policy.add_argument("--actor", required=True)
    policy.add_argument("--action", required=True)
    policy.add_argument("--target", required=True)
    policy.add_argument("--scope", default="")
    access = sub.add_parser("access-check")
    access.add_argument("config")
    access.add_argument("--principal", required=True)
    access.add_argument("--capability", required=True)
    evidence = sub.add_parser("evidence")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    create = evidence_sub.add_parser("create")
    create.add_argument("trace")
    create.add_argument("--out", required=True)
    sign = evidence_sub.add_parser("sign")
    sign.add_argument("bundle")
    sign.add_argument("--private-key", required=True, help="Ed25519 PEM private key outside the repository")
    verify = evidence_sub.add_parser("verify")
    verify.add_argument("bundle")
    verify.add_argument("--public-key", help="Trusted Ed25519 PEM public key for origin verification")
    audit = sub.add_parser("audit")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    audit_verify = audit_sub.add_parser("verify")
    audit_verify.add_argument("ledger")
    audit_append = audit_sub.add_parser("append")
    audit_append.add_argument("ledger")
    audit_append.add_argument("--principal", required=True)
    audit_append.add_argument("--action", required=True)
    audit_append.add_argument("--outcome", required=True)
    audit_append.add_argument("--ticket", default="")
    response = sub.add_parser("response-plan")
    response.add_argument("report", help="NIGHTFALL findings JSON")
    response.add_argument("--severity", default="medium",
                          choices=("low", "medium", "high", "critical"))
    approval = sub.add_parser("approval-check")
    approval.add_argument("--action-id", required=True)
    approval.add_argument("--approved-by", required=True)
    approval.add_argument("--ticket", required=True)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "hunt":
            result = hunt_directory(args.source, args.out, recursive=not args.no_recursive,
                                    max_files=args.max_files)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result["errors"] else 0
        if args.command == "deterrence-assess":
            result = assess_deterrence(
                policy_path=args.policy,
                access_path=args.access,
                audit_path=args.audit,
                evidence_path=args.evidence,
                output_path=args.out,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["summary"]["failed"] == 0 else 1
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
        if args.command == "access-check":
            controller = AccessController.from_config(
                json.loads(Path(args.config).read_text(encoding="utf-8")))
            allowed = controller.authorize(args.principal, args.capability)
            print(json.dumps({"principal": args.principal, "capability": args.capability,
                              "authorized": allowed}, sort_keys=True))
            return 0 if allowed else 1
        if args.command == "evidence":
            if args.evidence_command == "create":
                result = create_bundle(args.trace, args.out)
                print(json.dumps(result, indent=2, sort_keys=True))
                return 0
            if args.evidence_command == "sign":
                result = sign_bundle(args.bundle, args.private_key)
                print(json.dumps(result, indent=2, sort_keys=True))
                return 0
            if args.public_key:
                result = verify_bundle_signature(args.bundle, args.public_key)
            else:
                result = verify_bundle(args.bundle)
                result["signature_checked"] = False
                result["note"] = "hash integrity only; origin signature was not verified"
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["valid"] else 1
        if args.command == "audit":
            ledger = AuditLedger(args.ledger)
            if args.audit_command == "verify":
                result = ledger.verify()
                print(json.dumps(result, indent=2, sort_keys=True))
                return 0 if result["valid"] else 1
            result = ledger.append(principal=args.principal, action=args.action,
                                   outcome=args.outcome,
                                   details={"ticket": args.ticket} if args.ticket else {})
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.command == "response-plan":
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
            rule_ids = [item["rule_id"] for item in report.get("findings", [])]
            actions = plan_response(rule_ids, severity=args.severity)
            print(json.dumps({"mode": "plan-only", "actions": [item.__dict__ for item in actions]},
                             indent=2, sort_keys=True))
            return 0
        if args.command == "approval-check":
            validate_approval(args.action_id, approved_by=args.approved_by, ticket=args.ticket)
            print(json.dumps({"valid": True, "action_id": args.action_id,
                              "approved_by": args.approved_by, "ticket": args.ticket}))
            return 0
    except (OSError, ValueError, TypeError, PermissionError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
