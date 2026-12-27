
from gateway.ratelimit import RateLimiter, TokenBucket


def test_bucket_allows_burst_then_blocks():
    b = TokenBucket(rate=1.0, capacity=3.0)
    now = 100.0
    assert b.take(now) and b.take(now) and b.take(now)
    assert not b.take(now)


def test_bucket_refills_over_time():
    b = TokenBucket(rate=1.0, capacity=2.0)
    now = 100.0
    assert b.take(now) and b.take(now)
    assert not b.take(now)
    assert b.take(now + 1.0)          # refilled by 1 token
    assert not b.take(now + 1.0)


def test_limiter_is_per_key():
    rl = RateLimiter(rate=1.0, capacity=2.0)
    now = 100.0
    assert rl.allow("a", now) and rl.allow("a", now)
    assert not rl.allow("a", now)
    assert rl.allow("b", now)
