"""The sign-in throttle's key table stays bounded (unauthenticated clients choose the email keys)."""

from bpc.server.portal import Throttle


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_asking_about_new_emails_from_a_blocked_address_adds_no_entries():
    clock = Clock()
    t = Throttle(limit=5, window=900, clock=clock)
    for _ in range(5):
        t.hit("email:a@x.test", "ip:203.0.113.9")
    for i in range(10_000):
        assert t.blocked(f"email:{i}@x.test", "ip:203.0.113.9")
    assert len(t) <= 2


def test_failures_with_ever_new_keys_cannot_grow_the_table_past_its_cap():
    t = Throttle(limit=5, window=900, clock=Clock(), max_keys=100)
    for i in range(5_000):
        t.hit(f"email:{i}@x.test", f"ip:198.51.100.{i % 250}")
    assert len(t) <= 100


def test_expired_failures_are_forgotten():
    clock = Clock()
    t = Throttle(limit=5, window=900, clock=clock)
    for _ in range(5):
        t.hit("email:a@x.test")
    assert t.blocked("email:a@x.test")
    clock.now += 901
    assert not t.blocked("email:a@x.test")
    assert len(t) == 0


def test_a_full_table_keeps_the_most_recent_lockouts():
    clock = Clock()
    t = Throttle(limit=5, window=900, clock=clock, max_keys=50)
    for _ in range(5):
        t.hit("ip:192.0.2.1")
    for i in range(200):
        clock.now += 0.01
        t.hit(f"email:{i}@x.test")
    clock.now += 0.01
    for _ in range(5):
        t.hit("ip:192.0.2.2")
    assert t.blocked("ip:192.0.2.2")
    assert len(t) <= 50
