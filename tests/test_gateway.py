
from lib import MODELS, check_auth, check_rate, validate_body


def test_check_auth_accepts_configured_key():
    assert check_auth("Bearer test-key-1")


def test_check_auth_rejects_wrong_key():
    assert not check_auth("Bearer wrong")
    assert not check_auth("Basic xyz")
    assert not check_auth(None)


def test_check_rate_burst():
    # burst=20 by default for the test env
    key = "test-key-1"
    allowed = sum(1 for _ in range(25) if check_rate(key, now=100.0))
    assert 15 <= allowed <= 21


def test_validate_body_happy_path():
    ok, err, norm = validate_body(
        {"model": "harch-zero-v0.1",
         "messages": [{"role": "user", "content": "hi"}],
         "max_tokens": 999999})
    assert ok
    assert norm["max_tokens"] == 4096      # clamped


def test_validate_body_rejects_unknown_model():
    ok, err, _ = validate_body(
        {"model": "gpt-4", "messages": [{"role": "user", "content": "x"}]})
    assert not ok
    assert "unknown model" in err


def test_validate_body_rejects_bad_messages():
    ok, err, _ = validate_body({"messages": []})
    assert not ok
    ok, err, _ = validate_body({"messages": [{"role": "root", "content": 1}]})
    assert not ok


def test_models_catalogue():
    assert "harch-zero-v0.1" in MODELS
    assert "harch-prguard-v0.1" in MODELS
