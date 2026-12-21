#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v3.crypto — 自包含密码学原语（零第三方依赖，不 import 任何 v2 模块）

secp256k1 + keccak-256 + RFC6979 + EIP-191 personal_sign + EIP-55。
DID = did:v3:<eip55 address>：密钥对即身份，无需任何注册中心。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Optional

# ---------------------------------------------------------------- keccak-256
_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_KECCAK_R = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK64 = (1 << 64) - 1


def _rotl(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak_f(state: list[int]) -> list[int]:
    for rc in _KECCAK_RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], _KECCAK_R[x][y])
        for y in range(5):
            row = b[5 * y:5 * y + 5]
            for x in range(5):
                state[x + 5 * y] = row[x] ^ ((~row[(x + 1) % 5] & _MASK64) & row[(x + 2) % 5])
        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:i * 8 + 8], "little")
        _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


# ---------------------------------------------------------------- secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _inv(a: int, m: int = P) -> int:
    return pow(a % m, -1, m)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _point_mul(pt, k):
    k %= N
    if k == 0 or pt is None:
        return None
    result = None
    addend = pt
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def to_checksum_address(address: str) -> str:
    h = address.lower()
    if h.startswith("0x"):
        h = h[2:]
    if not re.fullmatch(r"[0-9a-f]{40}", h):
        raise ValueError("地址格式不合法")
    digest = keccak256(h.encode("ascii")).hex()
    out = "".join(ch.upper() if ch in "abcdef" and int(digest[i], 16) >= 8 else ch for i, ch in enumerate(h))
    return "0x" + out


def private_key_to_address(priv: int) -> str:
    if not (1 <= priv < N):
        raise ValueError("私钥超出 secp256k1 范围")
    pub = _point_mul((GX, GY), priv)
    raw = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return to_checksum_address(keccak256(raw)[-20:].hex())


def did_from_priv(priv: int) -> str:
    return "did:v3:" + private_key_to_address(priv)


def did_to_address(did: str) -> str:
    m = re.fullmatch(r"did:v3:(0x[0-9a-fA-F]{40})", str(did or "").strip())
    if not m:
        raise ValueError("DID 需为 did:v3:0x<40 hex>")
    return to_checksum_address(m.group(1))


def new_private_key() -> int:
    return secrets.randbelow(N - 1) + 1


def _rfc6979_k(priv: int, msg_hash: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(msg_hash, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def eip191_hash(message: Any) -> bytes:
    msg = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    return keccak256(f"\x19Ethereum Signed Message:\n{len(msg)}".encode("ascii") + msg)


def sign_message(priv: int, message: Any) -> dict:
    digest = eip191_hash(message)
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(priv, digest)
    rx, ry = _point_mul((GX, GY), k)
    r = rx % N
    s = (_inv(k, N) * (z + r * priv)) % N
    recid = (ry & 1) | (2 if rx >= N else 0)
    if s > N // 2:
        s = N - s
        recid ^= 1
    if recid > 1:
        return sign_message(priv, (message + " ") if isinstance(message, str) else (message + b"\x00"))
    sig = "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + f"{27 + recid:02x}"
    return {"signature": sig, "message_hash": "0x" + digest.hex(),
            "address": private_key_to_address(priv)}


def _parse_sig(signature: Any) -> tuple[int, int, int]:
    sig = str(signature or "").strip().lower()
    if sig.startswith("0x"):
        sig = sig[2:]
    if len(sig) != 130 or not re.fullmatch(r"[0-9a-f]{130}", sig):
        raise ValueError("签名需为 65 字节 hex（r||s||v）")
    return int(sig[:64], 16), int(sig[64:128], 16), int(sig[128:], 16)


def recover_address(message: Any, signature: Any) -> Optional[str]:
    r, s, v = _parse_sig(signature)
    recid = v - 27 if v in (27, 28) else (v if v in (0, 1) else None)
    if recid is None:
        raise ValueError("v 值不合法")
    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("r/s 超出范围")
    x = r + (N if recid >= 2 else 0)
    if x >= P:
        raise ValueError("签名不可恢复")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if y * y % P != y_sq:
        raise ValueError("签名点不在曲线上")
    if (y & 1) != (recid & 1):
        y = P - y
    z = int.from_bytes(eip191_hash(message), "big")
    r_inv = _inv(r, N)
    q = _point_add(_point_mul((x, y), s), _point_mul((GX, GY), (N - (z % N)) % N))
    if q is None:
        raise ValueError("签名不可恢复")
    q_scaled = _point_mul(q, r_inv)
    raw = q_scaled[0].to_bytes(32, "big") + q_scaled[1].to_bytes(32, "big")
    return to_checksum_address(keccak256(raw)[-20:].hex())


def verify_message(address: str, message: Any, signature: Any) -> bool:
    try:
        rec = recover_address(message, signature)
        return bool(rec) and rec.lower() == str(address or "").strip().lower()
    except Exception:
        return False


# ------------------------------------------------------- canonical / CID
def canonical(obj: Any) -> str:
    """确定性 JSON：排序键、无空白、UTF-8。签名与 CID 的唯一输入形式。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def content_id(unsigned: dict) -> str:
    return "k" + keccak256(canonical(unsigned).encode("utf-8")).hex()
