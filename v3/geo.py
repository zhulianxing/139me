#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v3.geo — 同城地理工具：geohash 编码、haversine 距离、字段规范化。"""
from __future__ import annotations

import math
import re
from typing import Any, Optional

_BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"


def geohash_encode(lat: float, lng: float, precision: int = 7) -> str:
    lat_range, lng_range = [-90.0, 90.0], [-180.0, 180.0]
    bits = []
    even = True
    while len(bits) < precision * 5:
        if even:
            mid = (lng_range[0] + lng_range[1]) / 2
            if lng >= mid:
                bits.append(1)
                lng_range[0] = mid
            else:
                bits.append(0)
                lng_range[1] = mid
        else:
            mid = (lat_range[0] + lat_range[1]) / 2
            if lat >= mid:
                bits.append(1)
                lat_range[0] = mid
            else:
                bits.append(0)
                lat_range[1] = mid
        even = not even
    out = []
    for i in range(0, len(bits), 5):
        chunk = bits[i:i + 5]
        out.append(_BASE32[int("".join(str(b) for b in chunk), 2)])
    return "".join(out)


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def text(v: Any, maxlen: int = 120) -> Optional[str]:
    if v is None:
        return None
    s = str(v).strip()
    return s[:maxlen] if s else None


def country_code(v: Any) -> Optional[str]:
    s = text(v, 2)
    return s.upper() if s else None


def coords(lat: Any, lng: Any) -> tuple[Optional[float], Optional[float]]:
    """lat/lng 必须成对出现；范围不合法直接报错。"""
    if lat in (None, "") and lng in (None, ""):
        return None, None
    if lat in (None, "") or lng in (None, ""):
        raise ValueError("lat 与 lng 需同时提供")
    la, ln = float(lat), float(lng)
    if not (-90 <= la <= 90) or not (-180 <= ln <= 180):
        raise ValueError("lat/lng 超出合法范围")
    if not (math.isfinite(la) and math.isfinite(ln)):
        raise ValueError("lat/lng 需为有限数值")
    return la, ln


def price_value(v: Any) -> Optional[float]:
    if v in (None, ""):
        return None
    p = float(v)
    if not math.isfinite(p) or p < 0:
        raise ValueError("price 需为非负有限数值")
    return p


def currency_code(v: Any) -> Optional[str]:
    if v in (None, ""):
        return None
    s = str(v).strip()
    if not re.fullmatch(r"[A-Za-z]{3}", s):
        raise ValueError("currency 需为 3 位字母（如 CNY/USD）")
    return s.upper()


def tags_list(v: Any, limit: int = 12) -> list[str]:
    if not v:
        return []
    items = v if isinstance(v, (list, tuple)) else str(v).split(",")
    out = []
    for it in items:
        s = str(it).strip()[:32]
        if s and s not in out:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def attributes_dict(v: Any) -> dict:
    if not v:
        return {}
    if isinstance(v, str):
        import json
        v = json.loads(v)
    if not isinstance(v, dict):
        raise ValueError("attributes 需为对象")
    out = {}
    for k, val in list(v.items())[:24]:
        key = str(k).strip()[:40]
        if not key:
            continue
        if isinstance(val, (str, int, float, bool)) or val is None:
            out[key] = val
        else:
            out[key] = str(val)[:200]
    return out
