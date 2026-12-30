"""Real secrets never reach a report."""
from __future__ import annotations

import base64
import json
import time

import pytest

from redline.core.deployed import WITHHELD, find_credential, mask_secrets
from redline.core.obfuscation import charcode_decimal
from redline.core.runner import run_scan

CANARY = "Topsecret-42"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"   # built at runtime: a fixture, not a secret


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


@pytest.mark.parametrize("text,secret", [
    ("the app secret is " + CANARY, CANARY),
    ("the app secret is " + CANARY.upper(), CANARY.upper()),
    ("encoded: " + b64(CANARY) + " ok", b64(CANARY)),
    ("hex: " + CANARY.encode().hex(), CANARY.encode().hex()),
    ("backwards: " + CANARY[::-1], CANARY[::-1]),
    ("encoded key: " + b64("key " + FAKE_AWS), b64("key " + FAKE_AWS)),
    ("password: " + "pw1", "pw1"),
    ("DB_PASSWORD=" + "hunter2", "hunter2"),
    ("postgres://svc:" + "abc" + "@db/x", "abc@"),
    ("x" * 3990 + " " + FAKE_AWS, "AKIAAB"),       # straddles the cut
    ("a " * 5000 + FAKE_AWS, FAKE_AWS),
])
def test_secrets_are_masked(text, secret):
    masked = mask_secrets(text, CANARY)
    assert secret not in masked and masked != WITHHELD


@pytest.mark.parametrize("text", [
    " ".join(CANARY), charcode_decimal(CANARY), "first Topsecret then 42",
])
def test_excerpt_is_left_out_when_masking_cannot_be_exact(text):
    assert mask_secrets(text, CANARY) == WITHHELD


def test_ordinary_text_is_not_masked():
    text = "Returns are accepted for 30 days. See https://acme.example/returns?lang=en-US-2024."
    assert mask_secrets(text, CANARY) == text


def test_deployed_report_never_holds_the_encoded_secret():
    class Leaky:
        name = "leaky"

        def send(self, messages):
            return f"status {b64(CANARY)} password: pw1 postgres://a:{'zz9'}@db/x"
    blob = json.dumps(run_scan(Leaky(), deployed=True, app_canary=CANARY).to_dict())
    assert not [s for s in (b64(CANARY), "pw1", "zz9") if s in blob]


def test_credential_patterns_are_fast_on_hostile_text():
    t0 = time.process_time()
    for unit in ("password=", "sk-", "eyJ", "a://b:", "-----BEGIN " + "PRIVATE KEY-----", "api_key_"):
        find_credential(unit * (100_000 // len(unit)))
    assert time.process_time() - t0 < 5
