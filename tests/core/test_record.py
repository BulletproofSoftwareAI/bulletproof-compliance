"""Record schema validation: every malformed field is named."""

import pytest

from bpc.core.record import FIELDS, GENESIS, record_hash, shape_errors


def good():
    body = {
        "v": 1, "project": "proj-a", "seq": 1, "client_ts": None,
        "received_ts": "2026-06-01T00:00:00.000000Z", "type": "agent_action", "actor_ref": "a" * 32,
        "actor_kind": "agent", "assurance": "declared", "classification": "internal", "attrs": {},
        "payload_commit": "b" * 64, "payload_ref": "c" * 32, "idempotency_key": "k", "prev_hash": GENESIS,
    }
    return {**body, "hash": record_hash(body)}


def test_good_record_has_no_errors():
    assert shape_errors(good()) == []
    assert set(good()) == set(FIELDS)


@pytest.mark.parametrize(
    "field,value,expect",
    [
        ("v", 2, "version"),
        ("project", "Bad/Id", "project"),
        ("seq", 0, "seq"),
        ("seq", True, "seq"),
        ("client_ts", "today", "client_ts"),
        ("received_ts", "2026-13-01T00:00:00.000000Z", "received_ts"),
        ("type", "Has Space", "type"),
        ("actor_ref", "short", "actor_ref"),
        ("actor_kind", "robot", "actor_kind"),
        ("assurance", "high", "assurance"),
        ("classification", "secret", "classification"),
        ("attrs", [], "attrs"),
        ("payload_commit", "zz" * 32, "payload_commit"),
        ("payload_ref", "Z" * 32, "payload_ref"),
        ("idempotency_key", "", "idempotency_key"),
        ("idempotency_key", "x" * 129, "idempotency_key"),
        ("prev_hash", "0" * 63, "prev_hash"),
        ("hash", None, "hash"),
    ],
)
def test_each_bad_field_is_reported(field, value, expect):
    rec = good()
    rec[field] = value
    errs = shape_errors(rec)
    assert errs and any(expect in e for e in errs), errs


def test_payload_fields_must_be_set_together():
    rec = good()
    rec["payload_ref"] = None
    assert any("both" in e for e in shape_errors(rec))


def test_missing_and_extra_fields_and_non_objects():
    rec = good()
    del rec["attrs"]
    rec["extra"] = 1
    (err,) = shape_errors(rec)
    assert "missing ['attrs']" in err and "extra ['extra']" in err
    assert shape_errors([]) == ["record is not an object"]


def test_float_inside_attrs_is_not_canonical():
    rec = good()
    rec["attrs"] = {"x": 0.5}
    assert any("canonical" in e for e in shape_errors(rec))
