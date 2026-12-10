"""Tests for the public PayPal Activity CSV decoder (`paypal-activity`)."""

from __future__ import annotations

import pytest

from accounts_library.decoders import build_default_registry
from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS
from accounts_library.decoders.institutions.paypal import (
    _FIXTURE_ACTIVITY,
    PAYPAL_ACTIVITY_CATALOG_ID,
    PAYPAL_ACTIVITY_DECODER,
    PAYPAL_ACTIVITY_DECODER_NAME,
    PAYPAL_ACTIVITY_DECODER_VERSION,
    PAYPAL_ACTIVITY_FIXTURES,
    decode_paypal_activity,
    detect_paypal_activity,
)


def test_paypal_activity_spec_metadata_and_registration() -> None:
    spec = PAYPAL_ACTIVITY_DECODER
    assert spec.name == PAYPAL_ACTIVITY_DECODER_NAME == "paypal-activity"
    assert spec.version == PAYPAL_ACTIVITY_DECODER_VERSION == 2
    assert spec.catalog_ids == (PAYPAL_ACTIVITY_CATALOG_ID,) == ("paypal/activity-csv",)
    assert spec.source_kind == "export"
    assert spec in PUBLIC_INSTITUTION_DECODERS

    reg = build_default_registry()
    assert reg.get(spec.name) == spec
    assert reg.for_catalog_id(PAYPAL_ACTIVITY_CATALOG_ID) == [spec]


def test_paypal_activity_fixture_detection_and_integrity_checks() -> None:
    fx = PAYPAL_ACTIVITY_FIXTURES[0]
    assert decode_paypal_activity(fx.data, fx.facts, {}) == fx.expected
    assert detect_paypal_activity(_FIXTURE_ACTIVITY, {}) is True
    assert detect_paypal_activity(b'"Date","Description","Amount"\r\n', {}) is False

    text = _FIXTURE_ACTIVITY.decode("utf-8")
    # A running balance that does not chain within its currency is refused.
    with pytest.raises(ValueError, match="running balance mismatch in EUR"):
        decode_paypal_activity(text.replace('"65.00","Debit"', '"64.00","Debit"').encode(), {}, {})
    # Net must equal Gross + Fee, and agree with Balance Impact.
    with pytest.raises(ValueError, match="Net"):
        decode_paypal_activity(
            text.replace('"-25.00","0.00","-25.00"', '"-25.00","-0.35","-25.00"').encode(),
            {},
            {},
        )
    with pytest.raises(ValueError, match="Balance Impact"):
        decode_paypal_activity(text.replace('"75.00","Debit"', '"75.00","Credit"').encode(), {}, {})
    with pytest.raises(ValueError, match="unknown PayPal status"):
        decode_paypal_activity(
            text.replace('"Mobile Payment","Completed"', '"Mobile Payment","Held"').encode(),
            {},
            {},
        )
    # A denied row that leaves the balance unchanged moved no money and is dropped.
    denied = decode_paypal_activity(
        text.replace('"Mobile Payment","Completed"', '"Mobile Payment","Denied"')
        .replace('"0.00","Debit"', '"11.20","Debit"')
        .encode(),
        {},
        {},
    )
    assert len(denied["entries"]) == 3
    # A denied row whose balance chains did move money (a denied withdrawal paid back): it is
    # booked, and the running balance keeps chaining through it.
    returned = text.replace('"Mobile Payment","Completed"', '"Mobile Payment","Denied"') + (
        '"31/03/2099","08:00:00","CEST","","Bank Return Fee","Completed","USD","-2.00","0.00","-2.00",'
        '"","","5AA00000AA0000005","","-2.00","Debit"\r\n'
    )
    moved = decode_paypal_activity(returned.encode(), {}, {})
    assert [(e["amount"], e["status"], e["running_balance"]) for e in moved["entries"][-2:]] == [
        ("-11.20", "booked", "0.00"),
        ("-2.00", "booked", "-2.00"),
    ]
    assert moved["entries"][-2]["meta"] == {"paypal_status": "Denied"}
    empty = decode_paypal_activity(("\ufeff" + text.splitlines()[0][1:] + "\r\n").encode(), {}, {})
    assert empty["entries"] == [] and empty["period"] == {"start": None, "end": None}
