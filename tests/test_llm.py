from types import SimpleNamespace

import pytest

from authzreview.llm import InvalidReply, parse_reply, review_llm


class FakeMessages:
    def __init__(self, reply: str):
        self.reply = reply
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=self.reply)])


def test_review_llm_parses_findings_and_sends_diff():
    reply = '{"findings": [{"file": "a.py", "line": 7, "category": "missing_ownership_check", "severity": "high", "explanation": "x"}]}'
    client = FakeMessages(reply)
    findings = review_llm("DIFF TEXT", client=client, model="test-model")
    assert findings[0].line == 7 and findings[0].source == "llm"
    call = client.calls[0]
    assert call["model"] == "test-model"
    assert "DIFF TEXT" in call["messages"][0]["content"]


def test_parse_reply_accepts_code_fence_and_normalises_bad_values():
    reply = '```json\n{"findings": [{"file": "a.py", "line": "x", "category": "made_up", "severity": "critical"}]}\n```'
    (finding,) = parse_reply(reply)
    assert finding.category == "other"
    assert finding.severity == "medium"
    assert finding.line == 0


def test_parse_reply_empty():
    assert parse_reply('{"findings": []}') == []


def test_parse_reply_skips_braces_in_prose():
    reply = 'The route /portfolios/{portfolio_id} has no check.\n{"findings": [{"file": "a.py", "line": 3, "category": "missing_ownership_check", "severity": "high", "explanation": "x"}]}'
    (finding,) = parse_reply(reply)
    assert finding.line == 3


def test_parse_reply_raises_with_raw_text():
    with pytest.raises(InvalidReply) as err:
        parse_reply("I could not review this.")
    assert err.value.raw == "I could not review this."
