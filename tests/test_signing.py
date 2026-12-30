"""No part of a signed certificate can be changed, and older certificates still verify."""
from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from redline.core.evidence import sign_document, verify_document


@pytest.fixture()
def key(monkeypatch):
    monkeypatch.setenv("REDLINE_AUDIT_KEY", "test-key")
    return b"test-key"


@pytest.mark.parametrize("field,value", [("signed_at", 0.0), ("key_version", "v9"), ("alg", "none"),
                                         ("note", "added")])
def test_no_part_of_the_signature_block_can_change(key, field, value):
    doc = sign_document({"status": "ok"})
    assert verify_document(doc) == {"ok": True, "reason": "signature valid"}
    assert verify_document(json.loads(json.dumps(doc)))["ok"]
    doc["signature"][field] = value
    assert not verify_document(doc)["ok"]


def old_certificate(key: bytes) -> dict:
    """As 0.2.0 made them: the signature covers the document without its signature block."""
    doc = {"status": "ok"}
    body = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return {**doc, "signature": {"alg": "HMAC-SHA256", "signed": True, "key_version": "v1",
                                 "value": hmac.new(key, body, hashlib.sha256).hexdigest(),
                                 "signed_at": 1700000000.0}}


def test_older_certificates_still_verify_and_say_what_is_not_covered(key):
    doc = old_certificate(key)
    r = verify_document(doc)
    assert r["ok"] and "signed_at" in r["reason"]
    doc["status"] = "changed"
    assert not verify_document(doc)["ok"]


@pytest.mark.parametrize("value", ["\u00e9", "\ud800", "", None, 7, ["x"]])
def test_malformed_signature_value_is_a_mismatch_not_a_crash(key, value):
    doc = sign_document({"status": "ok"})
    doc["signature"]["value"] = value
    assert not verify_document(doc)["ok"]
