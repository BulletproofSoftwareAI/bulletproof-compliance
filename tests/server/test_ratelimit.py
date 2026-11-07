"""Ingest rate limiting: one token bucket per credential, 429 with Retry-After when it runs dry."""

import uuid

from bpc.server.ratelimit import TokenBucket

from .conftest import REPO


class Tick:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def test_bucket_allows_a_burst_then_refills_at_the_rate():
    clock = Tick()
    b = TokenBucket(rate_per_s=2, burst=3, clock=clock)
    assert [b.take("k") for _ in range(3)] == [None, None, None]
    wait = b.take("k")
    assert wait is not None and 0 < wait <= 0.5
    clock.t += 0.5
    assert b.take("k") is None  # one token back after 1/rate seconds
    assert b.take("k") is not None


def test_buckets_are_per_key():
    b = TokenBucket(rate_per_s=1, burst=1, clock=Tick())
    assert b.take("a") is None and b.take("a") is not None
    assert b.take("b") is None


def test_refill_never_exceeds_the_burst():
    clock = Tick()
    b = TokenBucket(rate_per_s=10, burst=2, clock=clock)
    assert b.take("k") is None  # the bucket now exists, so the hour below is a real refill
    clock.t += 3600
    assert [b.take("k") for _ in range(3)] == [None, None, 0.1]


def test_key_table_is_bounded_and_drops_full_buckets_first():
    clock = Tick()
    b = TokenBucket(rate_per_s=1, burst=2, clock=clock, max_keys=3)
    b.take("drained")
    b.take("drained")
    for k in ("x", "y", "z", "w"):
        b.take(k)
    assert len(b) <= 3
    assert b.take("drained") is not None  # an exhausted bucket is not forgotten to dodge the limit


def body():
    return {"type": "agent_action", "idempotency_key": uuid.uuid4().hex, "attrs": {"repo": REPO, "tool": "Edit"}}


def test_ingest_answers_429_with_retry_after_once_the_burst_is_spent(server):
    server.svc.ingest_limiter = TokenBucket(rate_per_s=0.01, burst=2)
    assert [server.post_record(body()).status_code for _ in range(2)] == [201, 201]
    r = server.post_record(body())
    assert r.status_code == 429, r.text
    assert int(r.headers["retry-after"]) >= 1
    assert "rate limit" in r.json()["error"]
    assert server.svc.ledger.size("api") == 2  # the refused record was not written


def test_each_credential_has_its_own_bucket(server):
    server.svc.ingest_limiter = TokenBucket(rate_per_s=0.01, burst=1)
    assert server.post_record(body()).status_code == 201
    assert server.post_record(body()).status_code == 429
    assert server.post_record(body(), token=server.other_token, project="web").status_code == 201


def test_bad_credentials_are_refused_before_the_bucket_is_touched(server):
    server.svc.ingest_limiter = TokenBucket(rate_per_s=0.01, burst=1)
    for _ in range(5):
        assert server.post_record(body(), token="bpci_" + "x" * 43).status_code == 401
    assert server.post_record(body()).status_code == 201  # strangers cannot drain a project's bucket


def test_limit_comes_from_config_and_zero_turns_it_off(tmp_path, monkeypatch):
    from bpc.server.app import open_services
    from bpc.server.cli import init_server
    from bpc.server.config import ServerConfig

    from .conftest import PASSWORD, PUBLIC_URL

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="o", org_name="Acme", public_url=PUBLIC_URL, tsa_url="",
                       ingest_rate_per_min=120, ingest_burst=7)
    init_server(cfg, admin_email="a@acme.test", password=PASSWORD, totp_secret=b"0" * 20)
    svc = open_services(cfg)
    assert (svc.ingest_limiter.rate, svc.ingest_limiter.burst) == (2.0, 7)
    svc.ledger.close()
    cfg.ingest_rate_per_min = 0
    svc = open_services(cfg)
    assert svc.ingest_limiter is None
    svc.ledger.close()
