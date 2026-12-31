"""Synthetic vectors of relay-declaration-request-v1 (ADR 0053). Not product crypto.

Python stdlib framing and SHA-256; /usr/bin/openssl for the ECDSA P-256 SHA-256 DER
signatures. Every key is synthetic, made at each run, and only its public half is kept.
Run: python3 generate.py (it rewrites the fixtures of this folder).
"""
import base64
import hashlib
import json
import pathlib
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).parent
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
frame = lambda b: struct.pack(">I", len(b)) + b
u64 = lambda n: struct.pack(">Q", n)
compact = lambda x: json.dumps(x, ensure_ascii=False, separators=(",", ":")).encode()
H = lambda b: hashlib.sha256(b).digest()
TAG = b"apassy-declaration-request-"


def openssl(*args, data=None):
    return subprocess.run(["/usr/bin/openssl", *args], input=data, check=True, capture_output=True).stdout


class Key:
    def __init__(self, folder, name):
        self.path = str(folder / name)
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.path)
        self.public = openssl("ec", "-in", self.path, "-pubout", "-outform", "DER")[-65:]

    def sign(self, message):
        return openssl("dgst", "-sha256", "-sign", self.path, data=message)


def signed(part, body, key):
    digest = H(TAG + part.encode() + b"-v1\0" + frame(body))
    signature = key.sign(TAG + part.encode() + b"-sign-v1\0" + digest)
    return digest, compact({"protocol": "apassy-declaration-request", "v": 1, "part": part,
                            "body": b64(body), "digest": digest.hex(), "signature": b64(signature)})


values = lambda e, r, s, v: {"project": "synthetic-shop", "provider": "", "environment": e,
                             "risk": r, "scope": s, "reversibility": v}
CARD = {
    "vault_id": "d070dc14-a3ac-42c2-95aa-cc85d6d58900", "team_id": "t_7k2m5q4x3c",
    "qid": "sLGys7S1tre4ubq7vL2-vw", "key_id": "630dcd2966c43366", "to": "member", "request_id": "12",
    "asker": {"device": "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", "relay_device_id": 2, "name": "Test Mac"},
    "vault_name": "Synthetic vault", "agent": {"id": "4", "name": "Test agent"},
    "project": "synthetic-shop", "reason": "The token is only for the synthetic test account.",
    "item": {"uuid": "7f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b", "revision": 3, "event": 9,
             "name": "Synthetic API token"},
    "before": {"values": values("production", "high", "admin", "irreversible"),
               "sources": {"environment": "default", "risk": "default", "scope": "default",
                           "reversibility": "default"}},
    "after": values("development", "medium", "read-write", "reversible"),
    "found": {"environment": None, "risk": None, "scope": None, "reversibility": None},
    "created_at": 1790000000, "expires_at": 1790000300,
}
PHONE = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b"

with tempfile.TemporaryDirectory() as temp:
    folder = pathlib.Path(temp)
    mac, sign, answer = (Key(folder, n) for n in ("mac", "sign", "answer"))
    body = compact(CARD)
    digest, wire = signed("card", body, mac)
    out = {"card_digest": digest.hex(), "mac_public_key": b64(mac.public),
           "iphone_sign_key": b64(sign.public), "iphone_answer_key": b64(answer.public)}
    (ROOT / "card-body.json").write_bytes(body)
    (ROOT / "card.json").write_bytes(wire)
    for kind, key in (("approve", answer), ("deny", sign)):
        time = CARD["created_at"] + 30
        message = TAG + b"answer-v1\0" + b"".join(frame(t.encode()) for t in (
            CARD["vault_id"], CARD["team_id"], CARD["qid"], CARD["request_id"], CARD["asker"]["device"],
            PHONE, kind, CARD["item"]["uuid"])) + u64(CARD["item"]["revision"]) + digest \
            + u64(CARD["expires_at"]) + u64(time)
        out[kind + "_message_hex"] = message.hex()
        (ROOT / (kind + ".json")).write_bytes(compact({
            "protocol": "apassy-declaration-request", "v": 1, "part": "answer", "qid": CARD["qid"],
            "request_id": "12", "asker": CARD["asker"]["device"], "by": PHONE, "kind": kind,
            "digest": digest.hex(), "item_uuid": CARD["item"]["uuid"], "item_revision": 3,
            "expires_at": CARD["expires_at"], "time": time, "signature": b64(key.sign(message))}))
    _, settle = signed("settle", compact({
        "vault_id": CARD["vault_id"], "team_id": CARD["team_id"], "qid": CARD["qid"], "request_id": "12",
        "asker": CARD["asker"]["device"], "digest": digest.hex(), "outcome": "applied",
        "answered_by": PHONE, "device_name": "iPhone", "device_kind": "iphone", "at": 1790000031,
        "expires_at": CARD["expires_at"]}), mac)
    (ROOT / "settle.json").write_bytes(settle)
    (ROOT / "vectors.json").write_text(json.dumps(out, indent=2) + "\n")
