"""Synthetic vectors of relay-credential-request-v1 (ADR 0049). Not product crypto.

Stdlib framing, SHA-256 and RFC 8439 ChaCha20-Poly1305; Apple /usr/bin/openssl for
ECDSA P-256 SHA-256 DER signatures. Every key below is synthetic and published here:
never a live key. Run: python3 generate.py (it rewrites the fixtures of this folder).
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


def block(key, counter, nonce):
    words = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    x = words.copy()
    def qr(a, b, c, d):
        for i, j, k, rotate in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)]:
            x[i] = (x[i] + x[j]) & 0xffffffff
            x[k] ^= x[i]
            x[k] = ((x[k] << rotate) | (x[k] >> (32 - rotate))) & 0xffffffff
    for _ in range(10):
        for ids in [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]:
            qr(*ids)
    return struct.pack("<16I", *[(a + b) & 0xffffffff for a, b in zip(words, x)])


def seal(key, nonce, aad, plain):
    ciphertext = b"".join(bytes(a ^ b for a, b in zip(plain[i:i + 64], block(key, i // 64 + 1, nonce)))
                          for i in range(0, len(plain), 64))
    poly = block(key, 0, nonce)[:32]
    r = int.from_bytes(poly[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    pad = lambda b: b + b"\0" * ((-len(b)) % 16)
    message = pad(aad) + pad(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))
    accumulator = 0
    for i in range(0, len(message), 16):
        accumulator = ((accumulator + int.from_bytes(message[i:i + 16] + b"\1", "little")) * r) % ((1 << 130) - 5)
    tag = ((accumulator + int.from_bytes(poly[16:], "little")) % (1 << 128)).to_bytes(16, "little")
    return ciphertext + tag


# Synthetic SEC1 P-256 keys. The Mac key is the published key of the questions and
# access-request vectors; the two iPhone keys were made for these vectors only.
KEYS = {
    "mac": "bb684f0551ffd30d7040500bc8fa0d83efd5dbde18ea1e253f098b6ddfca5f1b",
    "iphone_sign": "5a1c3e4d7f90a2b4c6d8e0f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1",
    "iphone_answer": "6b2d4f6e8a01b3c5d7e9f1a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2",
}


def key_der(private_hex):
    return bytes.fromhex("30310201010420" + private_hex + "a00a06082a8648ce3d030107")


def public_key(private_hex):
    with tempfile.TemporaryDirectory() as temporary:
        path = pathlib.Path(temporary) / "k.der"
        path.write_bytes(key_der(private_hex))
        der = subprocess.run(["/usr/bin/openssl", "ec", "-inform", "DER", "-in", str(path), "-pubout",
                              "-outform", "DER"], check=True, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL).stdout
    return der[-65:]


def sign(private_hex, message):
    full = bytes.fromhex("30770201010420" + private_hex + "a00a06082a8648ce3d030107a144034200")
    full += public_key(private_hex)
    with tempfile.TemporaryDirectory() as temporary:
        path = pathlib.Path(temporary) / "k.der"
        path.write_bytes(full)
        return subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", str(path), "-keyform", "DER"],
                              input=message, check=True, stdout=subprocess.PIPE).stdout


public = {name: public_key(private) for name, private in KEYS.items()}
MAC = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d"
IPHONE = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
CREATED = 1790000000
card = {
    "vault_id": "d070dc14-a3ac-42c2-95aa-cc85d6d58900",
    "team_id": "t_7k2m5q4x3c",
    "qid": b64(bytes(range(0xb0, 0xc0))),
    "key_id": "630dcd2966c43366",
    "to": "member",
    "request_id": "12",
    "asker": {"device": MAC, "relay_device_id": 2, "name": "Test Mac"},
    "vault_name": "Synthetic vault",
    "agent": {"id": "4", "name": "Test agent"},
    "name": "Synthetic OAuth client",
    "purpose": "Sign in with the synthetic provider.",
    "where_to_get": "https://console.example.test/credentials",
    "where_domain": "example.test",
    "project": "synthetic",
    "fields": [
        {"name": "Client ID", "env_name": "SYNTH_CLIENT_ID", "secret": False, "kind": "text"},
        {"name": "Client secret", "env_name": "SYNTH_CLIENT_SECRET", "secret": True, "kind": "secret"},
        {"name": "Webhook secret", "env_name": None, "secret": True, "kind": "secret"},
    ],
    "created_at": CREATED,
    "expires_at": CREATED + 540,
}
body = compact(card)
D = H(b"apassy-credential-request-card-v1\0" + frame(body))
card_wrapper = {"protocol": "apassy-credential-request", "v": 1, "part": "card", "body": b64(body),
                "digest": D.hex(),
                "signature": b64(sign(KEYS["mac"], b"apassy-credential-request-card-sign-v1\0" + D))}


def values_digest(values):
    out = b"apassy-credential-request-values-v1\0" + struct.pack(">I", len(values))
    for value in values:
        out += frame(value["name"].encode()) + H(value["value"].encode())
    return H(out)


def answer(kind, values, time, key):
    V = values_digest(values)
    message = b"apassy-credential-request-answer-v1\0"
    for text in [card["vault_id"], card["team_id"], card["qid"], card["request_id"], MAC, IPHONE, kind,
                 card["name"]]:
        message += frame(text.encode())
    message += D + V + u64(card["expires_at"]) + u64(time)
    plain = {"protocol": "apassy-credential-request", "v": 1, "part": "answer", "qid": card["qid"],
             "request_id": card["request_id"], "asker": MAC, "by": IPHONE, "kind": kind, "digest": D.hex(),
             "item_name": card["name"], "values": values, "values_digest": V.hex(),
             "expires_at": card["expires_at"], "time": time, "signature": b64(sign(key, message))}
    return compact(plain), message, V


save, save_message, save_v = answer("save", [
    {"name": "Client ID", "value": "synthetic-client-id-0001"},
    {"name": "Client secret", "value": "FAKE-client-secret-canary-7781"},
    {"name": "Webhook secret", "value": "FAKE-webhook-secret-canary-7782"},
], CREATED + 30, KEYS["iphone_answer"])
dismiss, dismiss_message, dismiss_v = answer("dismiss", [], CREATED + 40, KEYS["iphone_sign"])
receipt = {"vault_id": card["vault_id"], "team_id": card["team_id"], "qid": card["qid"],
           "request_id": card["request_id"], "asker": MAC, "digest": D.hex(), "outcome": "saved",
           "answered_by": IPHONE, "device_name": "Test iPhone", "device_kind": "iphone", "at": CREATED + 31,
           "expires_at": card["expires_at"]}
settle_body = compact(receipt)
assert len(settle_body) <= 512
S = H(b"apassy-credential-request-settle-v1\0" + frame(settle_body))
settle = {"protocol": "apassy-credential-request", "v": 1, "part": "settle", "body": b64(settle_body),
          "digest": S.hex(), "signature": b64(sign(KEYS["mac"], b"apassy-credential-request-settle-sign-v1\0" + S))}

(ROOT / "card-body.json").write_bytes(body)
(ROOT / "card.json").write_bytes(compact(card_wrapper))
(ROOT / "save.json").write_bytes(save)
(ROOT / "dismiss.json").write_bytes(dismiss)
(ROOT / "settle-body.json").write_bytes(settle_body)
(ROOT / "settle.json").write_bytes(compact(settle))
(ROOT / "vectors.json").write_bytes(json.dumps({
    "generator": "generate.py: Python hashlib/struct, RFC 8439 in stdlib, Apple OpenSSL ECDSA P-256 SHA-256 DER; synthetic keys only",
    "mac_public_key": b64(public["mac"]),
    "iphone_sign_key": b64(public["iphone_sign"]),
    "iphone_answer_key": b64(public["iphone_answer"]),
    "card_digest": D.hex(),
    "save_values_digest": save_v.hex(),
    "dismiss_values_digest": dismiss_v.hex(),
    "save_message_hex": save_message.hex(),
    "dismiss_message_hex": dismiss_message.hex(),
}, indent=2).encode() + b"\n")

def pad(plain):
    """Spaces after the JSON up to the bucket: 1024 bytes, then powers of two to 8192."""
    bucket = 1 << (max(len(plain), 1024) - 1).bit_length()
    assert bucket <= 8192
    return plain + b" " * (bucket - len(plain))


question_key = bytes(range(32))
team, qid, kid = card["team_id"], card["qid"], card["key_id"]
outer = {}
for index, (name, parts, filename) in enumerate([
        ("card", ["apassy-question-v1", "card", team, qid, kid, "member", str(card["expires_at"])], "card.json"),
        ("save", ["apassy-question-v1", "answer", team, qid, kid, "3"], "save.json"),
        ("dismiss", ["apassy-question-v1", "answer", team, qid, kid, "3"], "dismiss.json"),
        ("settle", ["apassy-question-v1", "settle", team, qid, kid], "settle.json")]):
    aad = "\0".join(parts).encode()
    nonce = bytes(range(index * 12, index * 12 + 12))
    plain = (ROOT / filename).read_bytes()
    # The answers and the settle are padded (contract sections 4 and 6); the card is not.
    if name != "card":
        plain = pad(plain)
        assert len(plain) == 1024
    outer[name] = {"key_id": kid, "nonce": b64(nonce),
                   "ciphertext": b64(seal(question_key, nonce, aad, plain)),
                   "aad_hex": aad.hex()}
(ROOT / "carrier.json").write_bytes(json.dumps(outer, indent=2).encode() + b"\n")
print("ok", len(body), len(save))
