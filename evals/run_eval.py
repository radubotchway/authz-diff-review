"""Score the reviewers against the hand-labelled cases.

    python -m evals.run_eval --mode rules
    python -m evals.run_eval --mode llm      # needs ANTHROPIC_API_KEY

A case counts as flagged if the reviewer reports at least one finding.
For vulnerable cases we also record whether any finding used the
labelled category, because flagging the right diff for the wrong reason
is only half a catch.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from authzreview.diff import parse_diff
from authzreview.llm import DEFAULT_MODEL, InvalidReply, review_llm
from authzreview.rules import review_rules

HERE = Path(__file__).parent


def load_cases() -> list[tuple[str, str, dict]]:
    labels = json.loads((HERE / "labels.json").read_text())
    return [(name, (HERE / "cases" / f"{name}.diff").read_text(), meta) for name, meta in sorted(labels.items())]


def score_by_split(results: list[dict]) -> dict:
    out = {"all": score(results)}
    for split in sorted({r["split"] for r in results}):
        out[split] = score([r for r in results if r["split"] == split])
    return out


def score(results: list[dict]) -> dict:
    tp = sum(r["vulnerable"] and r["flagged"] for r in results)
    fp = sum((not r["vulnerable"]) and r["flagged"] for r in results)
    fn = sum(r["vulnerable"] and not r["flagged"] for r in results)
    tn = sum((not r["vulnerable"]) and not r["flagged"] for r in results)
    right_category = sum(r["vulnerable"] and r["category_match"] for r in results)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "category_match": f"{right_category}/{tp + fn}",
    }


def run(mode: str, model: str = DEFAULT_MODEL, client=None) -> tuple[list[dict], dict]:
    results = []
    for name, diff_text, meta in load_cases():
        error = None
        if mode == "rules":
            findings = review_rules(parse_diff(diff_text))
        else:
            try:
                findings = review_llm(diff_text, client=client, model=model)
            except InvalidReply as exc:
                # count it as "not flagged" and keep the raw reply, rather than crash the run
                findings, error = [], exc.raw[:2000]
        cats = sorted({f.category for f in findings})
        results.append({
            "case": name,
            "split": meta["split"],
            "vulnerable": meta["vulnerable"],
            "expected": meta["category"],
            "flagged": bool(findings),
            "category_match": meta["category"] in cats,
            "reported": cats,
            "invalid_reply": error,
        })
    return results, score_by_split(results)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["rules", "llm"], default="rules")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--out", help="write full results to this JSON file")
    args = parser.parse_args()

    results, summary = run(args.mode, args.model)
    print(f"{'case':32} {'label':26} {'reported'}")
    for r in results:
        mark = "ERR " if r["invalid_reply"] else "OK " if r["flagged"] == r["vulnerable"] else "MISS" if r["vulnerable"] else "FP "
        print(f"{mark} {r['case']:31} {r['expected']:26} {', '.join(r['reported']) or '-'}")
    errors = sum(1 for r in results if r["invalid_reply"])
    if errors:
        print(f"\n{errors} case(s) returned an unusable reply; see invalid_reply in the --out file")
    print()
    for split, numbers in summary.items():
        print(f"{split:8} {json.dumps(numbers)}")
    if args.out:
        Path(args.out).write_text(json.dumps({"mode": args.mode, "model": args.model if args.mode == "llm" else None,
                                              "summary": summary, "results": results}, indent=2))


if __name__ == "__main__":
    main()
