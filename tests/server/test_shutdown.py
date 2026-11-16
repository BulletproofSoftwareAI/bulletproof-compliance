"""Shutting down never closes the ledger under work that is still running in a worker thread.

Two kinds of work outlive the request or task that started them: a summary computation abandoned after
SUMMARY_COMPUTE_TIMEOUT_S (its caller got a 503, its thread keeps reading the ledger), and a periodic job
(checkpoint, GitHub sync, retention) whose asyncio task is cancelled while its body runs in a thread.
Closing the SQLite connection under either can crash the process (a segmentation fault was seen with a
cursor being iterated while `close()` ran). The lifespan waits for that work, for at most
SHUTDOWN_WAIT_S; work still running after that keeps the connection, which is left to process exit.

No sleep decides an outcome here: every computation blocks on an event the test sets only once the
shutdown is known to be waiting (or has returned), and a spy on `Ledger.close` records whether the
blocked work was still running when the ledger was closed. The spy does not close a ledger that is
still in use, so the old behaviour fails these tests instead of crashing the test run.
"""

import logging
import sqlite3
import threading

import pytest
import uvicorn
from fastapi.testclient import TestClient

from bpc.core.ledger import Ledger
from bpc.server import app as app_module
from bpc.server.app import create_app, single_process_lock
from bpc.server.cli import main
from bpc.server.config import ServerConfig, SingleProcessError

from .conftest import PUBLIC_URL


class Work:
    """Stands in for a slow piece of ledger work: it blocks until released, then does the real work."""

    def __init__(self, real):  # type: ignore[no-untyped-def]
        self.real = real
        self.entered, self.release, self.finished = threading.Event(), threading.Event(), threading.Event()
        self.running = False
        self.errors: list[BaseException] = []

    def __call__(self, *a, **k):  # type: ignore[no-untyped-def]
        self.running = True
        self.entered.set()
        try:
            assert self.release.wait(30), "never released"
            return self.real(*a, **k)  # reads (and for a job writes) the ledger
        except BaseException as exc:
            self.errors.append(exc)
            raise
        finally:
            self.running = False
            self.finished.set()


@pytest.fixture
def shutdown(server, tmp_path, monkeypatch):
    """Builds a second app on the `server` fixture's data directory (with the summary credential) and
    spies on Ledger.close and on the lifespan's wait for running work."""
    token_file = tmp_path / "summary-token"
    assert main(["token", "generate", "--kind", "summary", "--out", str(token_file)]) == 0
    cfg = server.cfg
    cfg.summary_token_file = str(token_file)
    cfg.save()
    server.client.__exit__(None, None, None)  # one server per data directory

    state = {"work": None, "closes": [], "draining": threading.Event()}
    real_close = Ledger.close

    def spy_close(self):  # type: ignore[no-untyped-def]
        work = state["work"]
        running = bool(work and work.running)
        state["closes"].append(running)
        if not running:  # closing under running work is what is tested; do not crash the test run with it
            real_close(self)

    monkeypatch.setattr(Ledger, "close", spy_close)
    real_wait = getattr(app_module, "_wait_for_workers", None)

    async def spy_wait(*a, **k):  # type: ignore[no-untyped-def]
        state["draining"].set()
        return await real_wait(*a, **k)

    monkeypatch.setattr(app_module, "_wait_for_workers", spy_wait, raising=False)

    def make(run_jobs=False, **changes):  # type: ignore[no-untyped-def]
        loaded = ServerConfig.load(cfg.data_dir)
        for k, v in changes.items():
            setattr(loaded, k, v)
        client = TestClient(create_app(loaded, run_jobs=run_jobs), base_url=PUBLIC_URL)
        client.__enter__()
        return client

    yield make, state, token_file.read_text()
    work = state["work"]
    if work is not None:
        work.release.set()
        assert work.finished.wait(30)
    server.client.__enter__()


def exit_in_background(client):  # type: ignore[no-untyped-def]
    t = threading.Thread(target=client.__exit__, args=(None, None, None), daemon=True)
    t.start()
    return t


def abandoned_summary(make, state, token, monkeypatch):  # type: ignore[no-untyped-def]
    """A summary computation that is past its deadline (its caller got 503) and still running."""
    monkeypatch.setattr(app_module, "SUMMARY_COMPUTE_TIMEOUT_S", 0.2)
    work = state["work"] = Work(app_module.cross_project_summary)
    monkeypatch.setattr(app_module, "cross_project_summary", work)
    client = make()
    svc = client.app.state.svc
    r = client.get("/v1/summary", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 503  # abandoned: its caller is answered, its thread still runs
    assert work.entered.is_set() and work.running
    return client, svc, work


def test_shutdown_waits_for_an_abandoned_summary_computation_then_closes(shutdown, monkeypatch):
    make, state, token = shutdown
    client, svc, work = abandoned_summary(make, state, token, monkeypatch)
    stopping = exit_in_background(client)
    assert state["draining"].wait(5), "the shutdown did not wait for the running computation"
    assert state["closes"] == []  # nothing closed yet: the computation still runs
    work.release.set()
    stopping.join(30)
    assert not stopping.is_alive()
    assert work.finished.is_set() and work.errors == []
    assert state["closes"] == [False]  # closed once, after the computation ended


def test_a_computation_still_running_after_the_bound_keeps_the_ledger_open(shutdown, monkeypatch, caplog):
    make, state, token = shutdown
    monkeypatch.setattr(app_module, "SHUTDOWN_WAIT_S", 0.2, raising=False)
    client, svc, work = abandoned_summary(make, state, token, monkeypatch)
    with caplog.at_level(logging.WARNING, logger="bpc.server.app"):
        client.__exit__(None, None, None)  # returns after the bound; the computation is still blocked
    assert work.running
    assert state["closes"] == [], "the ledger was closed under a running summary computation"
    assert any("left open" in r.getMessage() for r in caplog.records)
    work.release.set()
    assert work.finished.wait(30)
    assert work.errors == []  # it finished reading a ledger that was still open
    svc.ledger.close()  # what process exit would do


def try_lock(cfg):  # type: ignore[no-untyped-def]
    """A real second attempt to take the data directory's lock, as a second bpcd would. True if taken."""
    try:
        with single_process_lock(cfg.lock_file):
            return True
    except SingleProcessError as exc:
        assert "another bpcd process holds" in str(exc), exc
        return False


def test_the_lock_is_kept_while_abandoned_work_runs_and_released_when_it_ends(shutdown, monkeypatch, capsys):
    """Shutdown returns after SHUTDOWN_WAIT_S with a computation still running: the lock must stay held, so a
    replacement bpcd cannot open the ledger beside it, and must be released once that work has ended."""
    make, state, token = shutdown
    monkeypatch.setattr(app_module, "SHUTDOWN_WAIT_S", 0.2, raising=False)
    client, svc, work = abandoned_summary(make, state, token, monkeypatch)
    client.__exit__(None, None, None)  # returns after the bound; the computation is still blocked
    assert work.running
    cfg = svc.cfg
    assert not try_lock(cfg), "the lock was released while ledger work of the old server still runs"
    # What an operator sees: a second `bpcd serve` refused. The old process's connections are still open, so
    # its write-ahead logs usually hold changes and the startup check refuses first ("bpcd is running").
    def run(app, **_kw):  # type: ignore[no-untyped-def]
        with TestClient(app, base_url=PUBLIC_URL):
            pass

    monkeypatch.setattr(uvicorn, "run", run)
    capsys.readouterr()
    assert main(["--data-dir", str(cfg.data_dir), "serve"]) == 1
    err = capsys.readouterr().err
    assert "bpcd is running" in err or "another bpcd process holds" in err, err
    # With the logs settled that check passes, and the lock is what refuses: the guarantee that does not
    # depend on what is in the logs.
    for db in (cfg.store_db, cfg.ledger_db):
        con = sqlite3.connect(db)
        assert con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0  # not busy: fully settled
        con.close()
    assert main(["--data-dir", str(cfg.data_dir), "serve"]) == 1
    err = capsys.readouterr().err
    assert "another bpcd process holds" in err and "bpcd.lock" in err, err
    assert work.running  # still refused for as long as the work runs
    work.release.set()
    assert work.finished.wait(30) and work.errors == []
    assert client.app.state.process_lock.released.wait(30), "the lock was not released once the work ended"
    assert try_lock(cfg)
    svc.ledger.close()  # what process exit would do


def test_a_failing_final_checkpoint_does_not_release_the_lock_under_running_work(shutdown, monkeypatch):
    make, state, token = shutdown
    monkeypatch.setattr(app_module, "SHUTDOWN_WAIT_S", 0.2, raising=False)
    client, svc, work = abandoned_summary(make, state, token, monkeypatch)

    def broken_checkpoint():  # type: ignore[no-untyped-def]
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(svc.ledger, "checkpoint", broken_checkpoint)
    with pytest.raises(sqlite3.OperationalError):
        client.__exit__(None, None, None)
    assert work.running
    assert not try_lock(svc.cfg), "a failing final checkpoint released the lock under running work"
    assert state["closes"] == []
    work.release.set()
    assert work.finished.wait(30) and work.errors == []
    assert client.app.state.process_lock.released.wait(30)
    assert try_lock(svc.cfg)
    svc.ledger.close()


def test_with_no_work_running_the_lock_is_released_at_shutdown(shutdown):
    make, _state, _token = shutdown
    client = make()
    cfg = client.app.state.svc.cfg
    assert not try_lock(cfg)  # held while serving
    client.__exit__(None, None, None)
    assert client.app.state.process_lock.released.is_set()
    assert try_lock(cfg)


def test_shutdown_waits_for_a_periodic_job_running_in_a_worker(shutdown, monkeypatch):
    """The job's asyncio task is cancelled at shutdown, but cancelling it does not stop its thread."""
    make, state, _token = shutdown
    work = state["work"] = Work(app_module.checkpoint_job)
    monkeypatch.setattr(app_module, "checkpoint_job", work)
    client = make(run_jobs=True, checkpoint_interval_s=3600, sync_interval_s=0, retention_days=0)  # runs once at start
    assert work.entered.wait(10)
    stopping = exit_in_background(client)
    assert state["draining"].wait(5), "the shutdown did not wait for the running job"
    assert state["closes"] == []
    work.release.set()
    stopping.join(30)
    assert not stopping.is_alive()
    assert work.errors == []
    assert state["closes"] == [False]
