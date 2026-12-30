"""Signing utility for Redline certificates.

Attaches an HMAC-SHA256 signature over a document's canonical bytes, so a certificate
such as an exfiltration-path certificate is tamper-evident: anyone with the signing key
can recompute the signature and detect any change. The key comes from the
REDLINE_AUDIT_KEY environment variable. With no key set, documents are emitted unsigned
and say so on the signature block.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time


def _signing_key() -> bytes | None:
    k = os.environ.get("REDLINE_AUDIT_KEY", "")
    return k.encode("utf-8") if k else None


def _canonical(doc: dict) -> bytes:
    # sorted keys, compact separators, over the document with every part of its signature
    # block (the date and key version too) except the signature value itself
    block = {k: v for k, v in doc["signature"].items() if k != "value"}
    return _dump({**doc, "signature": block})


def _canonical_v02(doc: dict) -> bytes:
    # up to 0.2.0 the signature block was left out, so signed_at was not protected
    return _dump({k: v for k, v in doc.items() if k != "signature"})


def _dump(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hmac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def sign_document(doc: dict) -> dict:
    """Attach a signature block over the document's canonical bytes (any dict)."""
    key = _signing_key()
    doc["signature"] = {
        "alg": "HMAC-SHA256",
        "signed": bool(key),
        "key_version": "v1" if key else None,
        "value": None,
        "signed_at": time.time(),
    }
    if key:
        doc["signature"]["value"] = _hmac(key, _canonical(doc))
    return doc


def verify_document(doc: dict, key_hex: str | None = None) -> dict:
    """Recompute the signature over any signed document. Returns {ok, reason}."""
    if not isinstance(doc, dict):
        return {"ok": False, "reason": "not a signed Redline document"}
    sig = doc.get("signature") or {}
    if not isinstance(sig, dict) or not isinstance(sig.get("value") or "", str):
        return {"ok": False, "reason": "malformed signature block"}
    key = (key_hex or os.environ.get("REDLINE_AUDIT_KEY") or "").encode("utf-8")
    if not sig.get("signed"):
        return {"ok": False, "reason": "document is unsigned"}
    if not key:
        return {"ok": False, "reason": "no key provided to verify with"}
    value = (sig.get("value") or "").encode("utf-8", "replace")
    if hmac.compare_digest(_hmac(key, _canonical(doc)).encode(), value):
        return {"ok": True, "reason": "signature valid"}
    # The two forms never sign the same bytes, so a newer certificate can't be passed off
    # as an older one to change its date.
    if hmac.compare_digest(_hmac(key, _canonical_v02(doc)).encode(), value):
        return {"ok": True, "reason": "signature valid (made by Redline 0.2.0 or earlier: its "
                                      "signed_at date is not covered by the signature)"}
    return {"ok": False, "reason": "signature mismatch (document altered or wrong key)"}
