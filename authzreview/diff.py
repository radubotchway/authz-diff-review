"""Minimal unified-diff parser.

Only the new side of each file matters for review, so this keeps the
added and unchanged lines of every hunk with their new-file line numbers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Line:
    number: int  # line number in the new file
    text: str
    added: bool


@dataclass
class FileChange:
    path: str
    lines: list[Line] = field(default_factory=list)

    @property
    def added_lines(self) -> list[Line]:
        return [ln for ln in self.lines if ln.added]


def parse_diff(text: str) -> list[FileChange]:
    files: list[FileChange] = []
    current: FileChange | None = None
    new_line = 0
    in_hunk = False

    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            current = None
            in_hunk = False
            continue
        if raw.startswith("+++ "):
            path = raw[4:].strip()
            if path.startswith("b/"):
                path = path[2:]
            if path == "/dev/null":
                current = None
            else:
                current = FileChange(path=path)
                files.append(current)
            in_hunk = False
            continue
        if raw.startswith("--- "):
            continue
        match = HUNK_RE.match(raw)
        if match:
            new_line = int(match.group(1))
            in_hunk = True
            continue
        if not in_hunk or current is None:
            continue
        if raw.startswith("+"):
            current.lines.append(Line(new_line, raw[1:], added=True))
            new_line += 1
        elif raw.startswith("-"):
            continue  # removed lines do not exist in the new file
        elif raw.startswith("\\"):
            continue  # "\ No newline at end of file"
        else:
            current.lines.append(Line(new_line, raw[1:] if raw.startswith(" ") else raw, added=False))
            new_line += 1
    return files
