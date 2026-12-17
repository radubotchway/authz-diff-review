from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ("low", "medium", "high")

CATEGORIES = (
    "missing_ownership_check",  # resource fetched by id without checking it belongs to the caller
    "missing_authentication",  # sensitive route with no authenticated-user dependency at all
    "missing_role_check",  # privileged route reachable by any signed-in user
    "unsafe_default_owner",  # owner id silently defaults to a fixed user
    "owner_reassignment",  # caller can set or change the owner field of a record
    "other",
)


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    category: str
    severity: str
    explanation: str
    source: str  # "rules" or "llm"

    def to_dict(self) -> dict:
        return asdict(self)
