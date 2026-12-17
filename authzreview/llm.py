"""LLM reviewer: asks Claude to review a diff for authorization flaws.

The client is injected so the reviewer can be tested without network
access. Output is constrained to JSON and validated before use, because a
reviewer that invents categories or line numbers is worse than no reviewer.
"""
from __future__ import annotations

import json
import os
from typing import Any, Protocol

from .models import CATEGORIES, SEVERITIES, Finding

DEFAULT_MODEL = os.environ.get("AUTHZ_REVIEW_MODEL", "claude-sonnet-5-5")

SYSTEM_PROMPT = """You review code diffs for authorization and data-ownership flaws in web backends.

Report only these problems, introduced or left in place by the changed code:
- missing_ownership_check: a resource is loaded, changed or deleted by an id from the request without checking that it belongs to the caller.
- missing_authentication: a route that touches user or business data has no authenticated-user requirement.
- missing_role_check: a privileged or administrative action can be performed by any signed-in user.
- unsafe_default_owner: an owner or user id silently defaults to a fixed value.
- owner_reassignment: the caller can set or change who owns a record.
- other: a clear authorization flaw that fits none of the above.

Do not report style issues, performance, or anything you cannot point to in the diff.
Public, non-user data (health checks, published prices) does not need authentication.
Checking ownership and returning 404 instead of 403 is correct, not a flaw.

Reply with JSON only, no prose, in exactly this shape:
{"findings": [{"file": "<path>", "line": <new-file line number>, "category": "<one category>", "severity": "low|medium|high", "explanation": "<one sentence>"}]}
Return {"findings": []} if the diff is clean."""


class MessagesClient(Protocol):
    def create(self, **kwargs: Any) -> Any: ...


def _default_client() -> Any:
    import anthropic  # imported lazily so the rules mode works without the SDK

    return anthropic.Anthropic().messages


class InvalidReply(ValueError):
    """The model's reply held no usable findings object. Keeps the raw text for debugging."""

    def __init__(self, raw: str):
        super().__init__("model reply contained no JSON object with a 'findings' key")
        self.raw = raw


def _extract_json(text: str) -> dict:
    """Find the findings object in a reply, even if prose surrounds it.

    Prose can contain braces of its own (a route like /items/{item_id}), so
    taking the first "{" is not safe. Instead, try to decode a JSON object
    at every "{" and return the first one that has a "findings" key.
    """
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text, i)
        except ValueError:
            continue
        if isinstance(obj, dict) and "findings" in obj:
            return obj
    raise InvalidReply(text)


def parse_reply(text: str) -> list[Finding]:
    data = _extract_json(text)
    findings: list[Finding] = []
    for item in data.get("findings", []):
        category = item.get("category", "other")
        if category not in CATEGORIES:
            category = "other"
        severity = item.get("severity", "medium")
        if severity not in SEVERITIES:
            severity = "medium"
        try:
            line = int(item.get("line", 0))
        except (TypeError, ValueError):
            line = 0
        findings.append(
            Finding(
                file=str(item.get("file", "")),
                line=line,
                category=category,
                severity=severity,
                explanation=str(item.get("explanation", "")).strip(),
                source="llm",
            )
        )
    return findings


def review_llm(diff_text: str, client: MessagesClient | None = None, model: str = DEFAULT_MODEL) -> list[Finding]:
    client = client or _default_client()
    response = client.create(
        model=model,
        max_tokens=1500,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": f"Review this diff:\n\n{diff_text}"}],
    )
    text = "".join(getattr(block, "text", "") for block in response.content)
    return parse_reply(text)
