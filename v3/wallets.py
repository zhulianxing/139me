#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v3.wallets — 多链公开钱包地址注册表

只登记**地址**（公开信息）：TRON 走 Base58Check 校验（0x41 前缀 + 双 SHA256 校验和），
EVM 走 0x+40hex + EIP-55 规范化。任何情况下都不需要、不接收、不保存私钥。
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Optional

from .crypto import to_checksum_address

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> bytes:
    num = 0
    for ch in s:
        if ch not in _B58:
            raise ValueError("Base58 含非法字符")
        num = num * 58 + _B58.index(ch)
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def validate_tron(address: str) -> str:
    if not re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", address or ""):
        raise ValueError("TRON 地址需为 T 开头 34 位 Base58")
    raw = _b58decode(address)
    if len(raw) != 25 or raw[0] != 0x41:
        raise ValueError("TRON 地址长度/前缀不合法")
    body, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != checksum:
        raise ValueError("TRON 地址 Base58Check 校验和不匹配")
    return address


def validate_evm(address: str) -> str:
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address or ""):
        raise ValueError("EVM 地址需为 0x + 40 位 hex")
    return to_checksum_address(address)


def validate(address: str, chain: Optional[str] = None) -> dict:
    """自动识别链并校验；返回 {chain, address}（EVM 归一化为校验和形式）。"""
    address = (address or "").strip()
    if chain in (None, "", "evm") and address.startswith("0x"):
        return {"chain": "evm", "address": validate_evm(address)}
    if chain in (None, "", "tron") and address.startswith("T"):
        return {"chain": "tron", "address": validate_tron(address)}
    raise ValueError(f"无法识别/校验该地址（chain={chain or 'auto'}）")


def _default_path() -> Path:
    return Path(__file__).resolve().parent / "wallets.json"


def load(home: Optional[str] = None) -> list[dict]:
    """节点本地注册表优先（V3_HOME/wallets.json），否则用随协议发布的默认表。"""
    path = Path(home) / "wallets.json" if home else _default_path()
    if not path.exists() and home:
        path = _default_path()
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("wallets", [])


def add(home: str, label: str, address: str, chain: Optional[str] = None,
        name: Optional[str] = None) -> dict:
    v = validate(address, chain)
    home_path = Path(home)
    home_path.mkdir(parents=True, exist_ok=True)
    path = home_path / "wallets.json"
    entries = load(home)
    if any(e["address"].lower() == v["address"].lower() for e in entries):
        raise ValueError("该地址已登记")
    entry = {"label": (label or v["chain"])[:40], "name": name or label or v["chain"],
             "chain": v["chain"], "address": v["address"]}
    entries.append(entry)
    path.write_text(json.dumps({"comment": "公开地址注册表，不保存私钥", "wallets": entries},
                               ensure_ascii=False, indent=2), encoding="utf-8")
    return entry
