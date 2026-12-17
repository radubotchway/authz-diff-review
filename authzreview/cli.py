"""Command line entry point.

    git diff main | authz-review --mode both
    authz-review path/to/change.diff --json
"""
from __future__ import annotations

import argparse
import json
import sys

from .diff import parse_diff
from .llm import review_llm
from .rules import review_rules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="authz-review", description=__doc__)
    parser.add_argument("diff", nargs="?", help="diff file to review (reads stdin if omitted)")
    parser.add_argument("--mode", choices=["rules", "llm", "both"], default="both")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args(argv)

    text = open(args.diff, encoding="utf-8").read() if args.diff else sys.stdin.read()
    findings = []
    if args.mode in ("rules", "both"):
        findings += review_rules(parse_diff(text))
    if args.mode in ("llm", "both"):
        findings += review_llm(text)

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    elif not findings:
        print("No authorization findings.")
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.file}:{f.line} {f.category} ({f.source})\n    {f.explanation}")

    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
