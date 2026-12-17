# authz-diff-review

A small reviewer that reads a code diff and flags missing authorization checks: endpoints that load a record by ID without checking who owns it, admin actions any signed-in user can call, and owner IDs that quietly default to a fixed user.

It ships with two reviewers and an eval that measures both:

- **rules**: a pattern-matching baseline for FastAPI and Flask routes
- **llm**: Claude reviewing the same diff, constrained to a fixed JSON schema and a fixed list of categories

The eval matters more than either reviewer. The point of the repo is to make claims about an AI code reviewer measurable instead of anecdotal.

## Why this exists

I was the sole engineer on a capital-markets platform built with AI coding agents (Claude, Cursor, Copilot), and I was the only reviewer of what they wrote. In June 2026, re-reading code that had already been merged, I found that two portfolio endpoints (`/{portfolio_id}/valuation` and `/performance`) had no ownership check. Any signed-in user could read any client's portfolio by changing an integer in the URL, and nothing in the code looked wrong at a glance.

Underneath it was a second bug. `portfolios.user_id` had no foreign key and a `default=1`, and four service functions had `user_id = 1` parameter defaults, so any insert that forgot the owner was silently attributed to user 1. The fix was an ownership gate that returns 404 rather than 403 (so IDs cannot be enumerated), a foreign key, `NOT NULL`, and removal of the defaults.

This class of bug is common in AI-written backends because the code is plausible and usually works for the user who wrote the test. Cases `01` and `03` in the eval are modelled on it.

## Results

16 hand-written diffs, each labelled vulnerable or clean, in two splits:

- **dev** (12 cases, 6 vulnerable): written alongside the rules
- **held-out** (4 cases, 3 vulnerable): written afterwards, specifically to break pattern matching. Examples: an ownership check that compares the record with itself, an ID that arrives in the request body instead of the path, and `and` where `or` was meant

A case counts as flagged if the reviewer reports anything. "Category" counts vulnerable cases where the reported category matched the label.

| Reviewer | Split | Precision | Recall | Category |
|---|---|---|---|---|
| rules | dev | 1.00 | 1.00 | 6/6 |
| rules | held-out | 0.00 | 0.00 | 0/3 |
| llm (claude-sonnet-5-5, 17 Dec 2026) | dev | 1.00 | 1.00 | 6/6 |
| llm (claude-sonnet-5-5, 17 Dec 2026) | held-out | 1.00 | 1.00 | 3/3 |

Read the rules row carefully. A perfect dev score means nothing, because the rules were written while looking at those cases. The held-out row is the honest one: the rules miss all three held-out bugs and raise a false alarm on correct code that uses an unfamiliar helper name. That gap is what an LLM reviewer has to close.

The LLM reviewer closed it on this set: every bug caught, no false alarms, the same result on two separate runs. That says more about the set than about the model. 16 cases that one person wrote are now too easy to tell good reviewers apart, so the next step is harder cases, not a bigger claim.

One result needs a caveat. On case `13` the LLM did not flag the call to `get_owned_or_404`, which is the right answer, but it cannot see that helper's body. It trusted the name. A helper with the same name that does no check would very likely pass too. That is the case to add next, together with giving the reviewer the definitions of the functions a diff calls.

Full per-case output is in `evals/results_*.json`.

## Usage

```bash
pip install -e ".[dev]"
export ANTHROPIC_API_KEY=...            # only needed for llm mode

git diff main | authz-review              # both reviewers
authz-review change.diff --mode rules     # no API key needed
authz-review change.diff --json

python -m evals.run_eval --mode rules
python -m evals.run_eval --mode llm --out evals/results_llm.json
pytest -q
```

The CLI exits with status 1 when any finding is high severity, so it can be dropped into CI as a gate.

The model defaults to `claude-sonnet-5-5` and can be changed with `AUTHZ_REVIEW_MODEL` or `--model`.

## Design choices

- **Only the new side of the diff is reviewed**, and a route counts as changed only if a non-comment line in it was added. A reviewer that complains about untouched legacy code gets ignored.
- **The LLM output is validated, not trusted.** Unknown categories become `other`, invalid severities become `medium`, and code-fenced JSON is accepted. A reviewer that invents categories is worse than no reviewer.
- **404 instead of 403 is treated as correct** in the prompt and the labels, because returning 403 confirms the record exists.
- **Public data is not a finding.** Case `10` is an unauthenticated route serving published stock prices. Flagging it would be a false positive, and false positives are what make teams switch reviewers off.
- **The API client is injected**, so the LLM path is unit tested without network access.

## Limitations

- 16 cases is a smoke test, not a benchmark. The numbers show direction, not a rate you could quote.
- The current Claude API does not accept a temperature setting, so LLM results can differ between runs. The reported numbers were identical across two runs (`evals/results_llm.json` and `results_llm_run2.json`).
- I wrote every case, so they reflect what I think these bugs look like. Held-out cases from someone else would be a stronger test.
- The rules only understand FastAPI and Flask decorators in Python.
- A diff does not show the rest of the codebase. Neither reviewer can see that a helper like `get_owned_or_404` actually checks ownership. The fix is to give the reviewer the definitions of functions the diff calls.

## Layout

```
authzreview/   diff parser, rules, Claude reviewer, CLI
evals/         cases/*.diff, labels.json, run_eval.py, results
tests/         pytest suite (no network)
```

MIT licensed.
