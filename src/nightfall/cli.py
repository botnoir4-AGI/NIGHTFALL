"""Command-line interface."""
import argparse
import sys
from .engine import analyze
from .reporting import to_json, to_text
from .schema import load_jsonl


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nightfall", description="AI agent trace security analyzer")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "analyze"):
        cmd = sub.add_parser(name)
        cmd.add_argument("trace", help="path to a local JSONL trace")
        if name == "analyze":
            cmd.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        events = load_jsonl(args.trace)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.command == "validate":
        print(f"valid: {len(events)} event(s)")
        return 0
    findings = analyze(events)
    print(to_json(findings) if args.format == "json" else to_text(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
