"""Rule-based baseline.

Deliberately simple pattern matching over the new side of a diff. It
exists to give the LLM reviewer something honest to be measured against,
not to be a complete scanner.
"""
from __future__ import annotations

import re

from .diff import FileChange, Line
from .models import Finding

ROUTE_RE = re.compile(
    r"@\s*\w+\.(get|post|put|patch|delete|route|api_route)\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
PATH_PARAM_RE = re.compile(r"\{(\w+)\}|<(?:\w+:)?(\w+)>")
AUTH_HINTS = (
    "current_user",
    "get_current_",
    "login_required",
    "require_role",
    "require_admin",
    "Depends(auth",
    "Security(",
)
OWNERSHIP_HINTS = (
    "user_id ==",
    "user_id !=",
    "owner_id ==",
    "owner_id !=",
    ".user_id == current_user",
    "check_owner",
    "ensure_owner",
    "owned_by",
)
ROLE_HINTS = ("require_role", "require_admin", "is_admin", ".role ==", ".role !=", "role in")
DEFAULT_OWNER_RE = re.compile(r"\b(user_id|owner_id)\s*(?::\s*int)?\s*=\s*\d+\b|\b(user_id|owner_id)\b.*default\s*=\s*\d+")
OWNER_ASSIGN_RE = re.compile(r"\.(user_id|owner_id)\s*=\s*(payload|data|body|request|item|update)\b")


def _route_blocks(change: FileChange) -> list[tuple[Line, str, list[Line]]]:
    """Split the new-side lines into (decorator line, route path, block) for each route."""
    blocks: list[tuple[Line, str, list[Line]]] = []
    lines = change.lines
    i = 0
    while i < len(lines):
        match = ROUTE_RE.search(lines[i].text)
        if not match:
            i += 1
            continue
        start = lines[i]
        path = match.group(2)
        block = [lines[i]]
        j = i + 1
        seen_def = False
        while j < len(lines):
            text = lines[j].text
            stripped = text.strip()
            if seen_def and (ROUTE_RE.search(text) or (stripped.startswith("@") and not text.startswith(" "))):
                break
            if stripped.startswith("def ") or stripped.startswith("async def "):
                if seen_def and not text.startswith((" ", "\t")):
                    break
                seen_def = True
            block.append(lines[j])
            j += 1
        blocks.append((start, path, block))
        i = j
    return blocks


def review_rules(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    for change in changes:
        if not change.path.endswith(".py"):
            continue

        for start, path, block in _route_blocks(change):
            touched = any(ln.added and ln.text.strip() and not ln.text.strip().startswith("#") for ln in block)
            if not touched:
                continue  # route unchanged apart from blanks or comments: not this diff's responsibility
            body = "\n".join(ln.text for ln in block)
            has_auth = any(h in body for h in AUTH_HINTS)
            has_owner = any(h in body for h in OWNERSHIP_HINTS)
            has_role = any(h in body for h in ROLE_HINTS)
            params = [p for pair in PATH_PARAM_RE.findall(path) for p in pair if p]
            id_params = [p for p in params if p.endswith("id")]

            if "/admin" in path and not has_role:
                findings.append(Finding(change.path, start.number, "missing_role_check", "high",
                    f"Route {path} looks administrative but no role check was found.", "rules"))
                continue
            if id_params and not has_auth:
                findings.append(Finding(change.path, start.number, "missing_authentication", "high",
                    f"Route {path} takes {', '.join(id_params)} but no authenticated-user dependency was found.", "rules"))
                continue
            if id_params and has_auth and not has_owner and not has_role:
                # role-gated routes legitimately act on other users' records
                findings.append(Finding(change.path, start.number, "missing_ownership_check", "medium",
                    f"Route {path} loads a resource by {', '.join(id_params)} without a visible ownership check.", "rules"))

        for ln in change.added_lines:
            if DEFAULT_OWNER_RE.search(ln.text):
                findings.append(Finding(change.path, ln.number, "unsafe_default_owner", "high",
                    "Owner id has a hard-coded default, so records can be silently attributed to one user.", "rules"))
            if OWNER_ASSIGN_RE.search(ln.text):
                findings.append(Finding(change.path, ln.number, "owner_reassignment", "high",
                    "Owner field is set from request data, letting a caller reassign ownership.", "rules"))
    return findings
