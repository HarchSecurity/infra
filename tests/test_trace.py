
"""Tests for gateway leak tracing: watermarking + audit."""
import json

from gateway.trace import AuditLog, key_id, mark_response, verify

SECRET = "test-wm-secret"
LONG = ("The finding is a stored cross-site scripting vulnerability in the "
        "comment handler where user input is rendered without encoding "
        "into the page and can be used to steal session identifiers.")


def test_key_id_stable_and_pseudonymous():
    a = key_id("alpha-key")
    assert a == key_id("alpha-key")
    assert a != key_id("beta-key")
    assert a.startswith("cust-")
    assert "alpha-key" not in a


def test_mark_response_roundtrip():
    marked = mark_response(LONG, "alpha-key", secret=SECRET)
    assert marked != LONG
    # visible word count unchanged (tags glue onto existing words)
    assert len(marked.split(" ")) == len(LONG.split(" "))


def test_verify_attributes_to_key():
    marked = mark_response(LONG, "alpha-key", secret=SECRET)
    keys = ("alpha-key", "beta-key")
    assert verify(marked, secret=SECRET, keys=keys) == key_id("alpha-key")


def test_verify_partial_transcript():
    marked = mark_response(LONG, "alpha-key", secret=SECRET)
    half = " ".join(marked.split(" ")[len(LONG.split(" ")) // 2:])
    assert verify(half, secret=SECRET, keys=("alpha-key",)) == key_id("alpha-key")


def test_verify_clean_text_none():
    assert verify(LONG, secret=SECRET, keys=("alpha-key",)) is None


def test_verify_forged_token_none():
    # attacker embeds a random tag token: not derivable from any issued key
    tag = "".join(chr(0xE0000 + ord(c)) for c in "deadbeef")
    forged = LONG + " " + tag
    assert verify(forged, secret=SECRET, keys=("alpha-key",)) is None


def test_verify_wrong_secret_none():
    marked = mark_response(LONG, "alpha-key", secret="other-secret")
    assert verify(marked, secret=SECRET, keys=("alpha-key",)) is None


def test_mark_short_text_noop():
    assert mark_response("short", "alpha-key", secret=SECRET) == "short"


def test_mark_disabled_without_secret():
    # no secret configured -> feature off, text untouched
    assert mark_response(LONG, "alpha-key", secret="") == LONG


def test_audit_log_records_without_payloads(tmp_path):
    log = AuditLog(str(tmp_path / "audit" / "events.jsonl"))
    log.record("alpha-key", "harch-zero-v0.1", "ok", findings=("secret",))
    log.record("alpha-key", "harch-pentest-v0.1", "blocked")
    path = tmp_path / "audit" / "events.jsonl"
    lines = [json.loads(ln) for ln in path.read_text().splitlines()]
    assert len(lines) == 2
    assert lines[0]["customer"] == key_id("alpha-key")
    assert lines[0]["findings"] == ["secret"]
    # payload-free: raw keys and request text never appear
    assert "alpha-key" not in path.read_text()


def test_audit_in_memory_only_without_path():
    log = AuditLog()
    log.record("k", "harch-zero-v0.1", "ok")
    assert len(log.events) == 1
    assert log.events[0]["model"] == "harch-zero-v0.1"
