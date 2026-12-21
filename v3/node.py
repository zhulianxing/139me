#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v3.node — 去中心化同城信息节点

核心观念：
  * 无注册中心：密钥对即身份（did:v3:<EVM 地址>），本地生成、离线可用。
  * 一切写入都是「签名信封」：{v,kind,uid,seq,author,lamport,ts,payload} + cid + sig。
    cid = keccak256(canonical(无签名部分))；sig = EIP-191(canonical(无签名部分))。
    任何节点独立验签、独立判定，不需要信任转发者。
  * 本地优先：SQLite 物化当前状态（listings）+ 只增日志（envelopes）。
    同一 uid 只有作者本人可更新；按 (seq, lamport, cid) LWW 收敛。
  * 激励可重算：积分/信誉是公开日志的确定函数，每日 UTC Merkle Epoch 结算。
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from . import VERSION, PROTOCOL
from .crypto import (N, canonical, content_id, did_from_priv, did_to_address,
                     keccak256, new_private_key, private_key_to_address,
                     sign_message, verify_message)
from . import geo

CATEGORIES = ("housing", "job", "secondhand", "service", "event", "business", "dating", "general")
LISTING_TYPES = ("offer", "wanted", "service", "event")
KINDS = ("listing", "tombstone", "flag", "attest")
FLAG_QUORUM = 2                 # ≥2 个不同 DID 举报 → 本地下架
MAX_CLOCK_SKEW = 600            # 信封 ts 允许的未来漂移（秒）

# 激励参数（公开日志的确定函数；任何节点重算结果一致）
CREDIT_LISTING_CREATE = 2       # 发布一条新信息：作者 +2 积分 +2 信誉
CREDIT_ATTEST_AUTHOR = 2        # 信息被他人背书：作者 +2 积分
CREDIT_ATTEST_ATTESTER = 1      # 背书他人信息：背书者 +1 积分 +1 信誉
REP_FLAG_PENALTY = -10          # 信息被 ≥2 个不同 DID 举报：作者 −10 信誉


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_ts(ts: str) -> datetime:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def epoch_of(ts: str) -> str:
    return _parse_ts(ts).astimezone(timezone.utc).strftime("%Y%m%d")


def norm_listing_payload(p: dict) -> dict:
    """校验并规范化 listing 负载；不合法直接抛错（在签名前/验签后都执行）。"""
    if not isinstance(p, dict):
        raise ValueError("payload 需为对象")
    title = geo.text(p.get("title"), 160)
    content = geo.text(p.get("content"), 8000)
    if not title or len(title) < 2:
        raise ValueError("title 至少 2 个字符")
    if not content or len(content) < 4:
        raise ValueError("content 至少 4 个字符")
    category = (p.get("category") or "general").strip()
    if category not in CATEGORIES:
        raise ValueError(f"category 需为 {CATEGORIES} 之一")
    listing_type = (p.get("listing_type") or "offer").strip()
    if listing_type not in LISTING_TYPES:
        raise ValueError(f"listing_type 需为 {LISTING_TYPES} 之一")
    lat, lng = geo.coords(p.get("lat"), p.get("lng"))
    gh = geo.text(p.get("geohash"), 16)
    if lat is not None and not gh:
        gh = geo.geohash_encode(lat, lng)
    price = geo.price_value(p.get("price"))
    currency = geo.currency_code(p.get("currency")) or ("USD" if price is not None else None)
    expire_at = p.get("expire_at")
    if expire_at:
        expire_at = _parse_ts(str(expire_at)).astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return {
        "title": title, "content": content, "category": category,
        "tags": geo.tags_list(p.get("tags")),
        "country": geo.country_code(p.get("country")),
        "admin1": geo.text(p.get("admin1"), 80),
        "city": geo.text(p.get("city"), 80),
        "district": geo.text(p.get("district"), 80),
        "neighborhood": geo.text(p.get("neighborhood"), 80),
        "geohash": gh, "lat": lat, "lng": lng,
        "listing_type": listing_type,
        "attributes": geo.attributes_dict(p.get("attributes")),
        "price": price, "currency": currency,
        "source_url": geo.text(p.get("source_url"), 500),
        "expire_at": expire_at,
    }


class Node:
    """一个对等节点：身份 + 本地库 + 验签 ingest + 检索 + 同步 + 结算。"""

    def __init__(self, home: Optional[str] = None, db_path: Optional[str] = None,
                 private_key: Optional[str] = None, node_id: Optional[str] = None):
        self.home = Path(home or os.environ.get("V3_HOME") or (Path.cwd() / ".v3"))
        self.home.mkdir(parents=True, exist_ok=True)
        self.db_path = str(db_path or os.environ.get("V3_DB") or (self.home / "v3.db"))
        self._lock = threading.RLock()
        self._init_db()
        self.node_id = node_id or os.environ.get("V3_NODE_ID") or self._meta_get("node_id")
        if not self.node_id:
            self.node_id = "n_" + keccak256(os.urandom(16)).hex()[:12]
            self._meta_set("node_id", self.node_id)
        # 身份：参数 > 环境变量 > 本地密钥文件（不存在则生成）
        self.created_now = False
        priv_hex = (private_key or os.environ.get("V3_PRIVATE_KEY") or "").strip()
        if priv_hex:
            self.priv = int(priv_hex.replace("0x", ""), 16)
        else:
            keyfile = self.home / "identity.key"
            if keyfile.exists():
                self.priv = int(keyfile.read_text().strip().replace("0x", ""), 16)
            else:
                self.priv = new_private_key()
                keyfile.write_text(hex(self.priv))
                os.chmod(keyfile, 0o600)
                self.created_now = True
        if not (1 <= self.priv < N):
            raise ValueError("私钥超出 secp256k1 范围")
        self.address = private_key_to_address(self.priv)
        self.did = did_from_priv(self.priv)

    # ---------------------------------------------------------------- db
    def _connect(self):
        con = sqlite3.connect(self.db_path, timeout=15)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA busy_timeout=15000")
        return con

    def _init_db(self):
        with self._connect() as con:
            con.executescript("""
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS envelopes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cid TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, uid TEXT,
                author TEXT NOT NULL, seq INTEGER NOT NULL, lamport INTEGER NOT NULL,
                ts TEXT NOT NULL, payload TEXT NOT NULL, sig TEXT NOT NULL,
                raw TEXT NOT NULL, source TEXT, received_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_env_uid ON envelopes(uid, author, seq);
            CREATE INDEX IF NOT EXISTS idx_env_ts ON envelopes(ts);
            CREATE TABLE IF NOT EXISTS listings(
                uid TEXT PRIMARY KEY, author TEXT NOT NULL, seq INTEGER NOT NULL,
                lamport INTEGER NOT NULL, cid TEXT NOT NULL,
                title TEXT NOT NULL, content TEXT NOT NULL, category TEXT NOT NULL,
                tags TEXT NOT NULL DEFAULT '[]', country TEXT, admin1 TEXT, city TEXT,
                district TEXT, neighborhood TEXT, geohash TEXT, lat REAL, lng REAL,
                listing_type TEXT NOT NULL DEFAULT 'offer', attributes TEXT NOT NULL DEFAULT '{}',
                price REAL, currency TEXT, source_url TEXT, expire_at TEXT,
                status TEXT NOT NULL DEFAULT 'active', ts TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_list_geo ON listings(country, city, district);
            CREATE INDEX IF NOT EXISTS idx_list_cat ON listings(category, listing_type);
            CREATE TABLE IF NOT EXISTS flags(
                uid TEXT NOT NULL, author TEXT NOT NULL, cid TEXT NOT NULL,
                reason TEXT, ts TEXT NOT NULL, PRIMARY KEY(uid, author));
            CREATE TABLE IF NOT EXISTS attests(
                uid TEXT NOT NULL, author TEXT NOT NULL, cid TEXT NOT NULL,
                note TEXT, ts TEXT NOT NULL, PRIMARY KEY(uid, author));
            CREATE TABLE IF NOT EXISTS peers(
                url TEXT PRIMARY KEY, pull_cursor INTEGER NOT NULL DEFAULT 0,
                push_cursor INTEGER NOT NULL DEFAULT 0, last_sync TEXT, last_error TEXT);
            CREATE TABLE IF NOT EXISTS epochs(
                epoch_id TEXT PRIMARY KEY, root TEXT NOT NULL, entries INTEGER NOT NULL,
                credits INTEGER NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS epoch_entries(
                epoch_id TEXT NOT NULL, did TEXT NOT NULL, address TEXT NOT NULL,
                credits INTEGER NOT NULL, idx INTEGER NOT NULL,
                PRIMARY KEY(epoch_id, did));
            """)

    def _meta_get(self, k: str) -> Optional[str]:
        with self._connect() as con:
            r = con.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
            return r["v"] if r else None

    def _meta_set(self, k: str, v: str):
        with self._connect() as con:
            con.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

    def _tick(self, con) -> int:
        row = con.execute("SELECT v FROM meta WHERE k='lamport'").fetchone()
        cur = (int(row["v"]) if row and row["v"] else 0) + 1
        con.execute("INSERT INTO meta(k,v) VALUES('lamport',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                    (str(cur),))
        return cur

    # ---------------------------------------------------------------- identity
    def identity(self, include_private: bool = False) -> dict:
        out = {"did": self.did, "address": self.address, "node_id": self.node_id,
               "network": "Polygon PoS", "chain_id": 137, "version": VERSION}
        if include_private and self.created_now:
            out["private_key"] = hex(self.priv)
            out["warning"] = "私钥仅此一次返回；它同时是你的 DID 与 Polygon 钱包，丢失即身份丢失。"
        return out

    # ---------------------------------------------------------------- envelope
    def _sign(self, kind: str, uid: Optional[str], seq: int, payload: dict) -> dict:
        with self._lock, self._connect() as con:
            lamport = self._tick(con)
        unsigned = {"v": 3, "kind": kind, "uid": uid, "seq": int(seq), "author": self.did,
                    "lamport": lamport, "ts": _now(), "payload": payload}
        cid = content_id(unsigned)
        sig = sign_message(self.priv, canonical(unsigned))["signature"]
        return dict(unsigned, cid=cid, sig=sig)

    @staticmethod
    def verify_envelope(env: dict) -> dict:
        """纯函数验签：任何节点/第三方无需数据库即可复算。失败抛 ValueError。"""
        if not isinstance(env, dict):
            raise ValueError("信封需为对象")
        unsigned = {k: env.get(k) for k in ("v", "kind", "uid", "seq", "author", "lamport", "ts", "payload")}
        if unsigned["v"] != 3:
            raise ValueError("协议版本需为 v=3")
        if unsigned["kind"] not in KINDS:
            raise ValueError(f"kind 需为 {KINDS} 之一")
        address = did_to_address(unsigned["author"])
        if not isinstance(unsigned["seq"], int) or unsigned["seq"] < 1:
            raise ValueError("seq 需为 ≥1 的整数")
        if not isinstance(unsigned["lamport"], int) or unsigned["lamport"] < 1:
            raise ValueError("lamport 需为 ≥1 的整数")
        if not isinstance(unsigned["payload"], dict):
            raise ValueError("payload 需为对象")
        if unsigned["kind"] in ("listing", "tombstone", "flag", "attest") and not unsigned["uid"]:
            raise ValueError("该 kind 需要 uid")
        ts = _parse_ts(unsigned["ts"])
        if ts > datetime.now(timezone.utc) + timedelta(seconds=MAX_CLOCK_SKEW):
            raise ValueError("ts 超出允许的未来漂移")
        if content_id(unsigned) != env.get("cid"):
            raise ValueError("cid 与内容不匹配（内容被篡改）")
        if not verify_message(address, canonical(unsigned), env.get("sig")):
            raise ValueError("签名无效：签名者不是 author 对应私钥")
        return unsigned

    def ingest(self, env: dict, source: str = "remote") -> dict:
        """验签 → 去重 → 应用到本地物化状态。任何来源一视同仁。"""
        unsigned = self.verify_envelope(env)
        kind, uid, author = unsigned["kind"], unsigned["uid"], unsigned["author"]
        seq, lamport = unsigned["seq"], unsigned["lamport"]
        payload = unsigned["payload"]
        if kind == "listing":
            payload = norm_listing_payload(payload)
            unsigned = dict(unsigned, payload=payload)
        with self._lock, self._connect() as con:
            if con.execute("SELECT 1 FROM envelopes WHERE cid=?", (env["cid"],)).fetchone():
                return {"ok": True, "duplicate": True, "applied": False, "cid": env["cid"], "uid": uid}
            con.execute(
                "INSERT INTO envelopes(cid,kind,uid,author,seq,lamport,ts,payload,sig,raw,source,received_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (env["cid"], kind, uid, author, seq, lamport, unsigned["ts"],
                 canonical(payload), env["sig"], canonical(env), source, _now()))
            applied = False
            if kind in ("listing", "tombstone"):
                row = con.execute("SELECT * FROM listings WHERE uid=?", (uid,)).fetchone()
                if row and row["author"] != author:
                    raise ValueError("只有信息作者本人可以更新/删除该 uid")
                newer = (not row) or seq > row["seq"] or (
                    seq == row["seq"] and (lamport, env["cid"]) > (row["lamport"], row["cid"]))
                if newer:
                    if kind == "listing":
                        cols = ("uid,author,seq,lamport,cid,title,content,category,tags,country,"
                                "admin1,city,district,neighborhood,geohash,lat,lng,listing_type,attributes,price,"
                                "currency,source_url,expire_at,status,ts,updated_at")
                        vals = (uid, author, seq, lamport, env["cid"], payload["title"], payload["content"],
                                payload["category"], canonical(payload["tags"]), payload["country"], payload["admin1"],
                                payload["city"], payload["district"], payload["neighborhood"], payload["geohash"],
                                payload["lat"], payload["lng"], payload["listing_type"], canonical(payload["attributes"]),
                                payload["price"], payload["currency"], payload["source_url"], payload["expire_at"],
                                "active", unsigned["ts"], _now())
                        sets = ",".join(f"{c}=excluded.{c}" for c in cols.split(",") if c not in ("uid",))
                        con.execute(f"INSERT INTO listings({cols}) VALUES({','.join('?' * len(vals))}) "
                                    f"ON CONFLICT(uid) DO UPDATE SET {sets}", vals)
                    else:
                        con.execute("UPDATE listings SET seq=?,lamport=?,cid=?,status='removed',updated_at=? WHERE uid=?",
                                    (seq, lamport, env["cid"], _now(), uid))
                    applied = True
            elif kind == "flag":
                reason = geo.text(payload.get("reason"), 300)
                if not reason or len(reason) < 4:
                    raise ValueError("flag 需要 reason（≥4 字符）")
                target = con.execute("SELECT author FROM listings WHERE uid=?", (uid,)).fetchone()
                if not target:
                    raise ValueError("flag 目标 uid 不存在")
                con.execute("INSERT INTO flags(uid,author,cid,reason,ts) VALUES(?,?,?,?,?) "
                            "ON CONFLICT(uid,author) DO UPDATE SET cid=excluded.cid,reason=excluded.reason,ts=excluded.ts",
                            (uid, author, env["cid"], reason, unsigned["ts"]))
                applied = True
            elif kind == "attest":
                target = con.execute("SELECT author FROM listings WHERE uid=?", (uid,)).fetchone()
                if not target:
                    raise ValueError("attest 目标 uid 不存在")
                if target["author"] == author:
                    raise ValueError("不能给自己的信息背书")
                con.execute("INSERT INTO attests(uid,author,cid,note,ts) VALUES(?,?,?,?,?) "
                            "ON CONFLICT(uid,author) DO UPDATE SET cid=excluded.cid,note=excluded.note,ts=excluded.ts",
                            (uid, author, env["cid"], geo.text(payload.get("note"), 300), unsigned["ts"]))
                applied = True
            return {"ok": True, "duplicate": False, "applied": applied, "cid": env["cid"],
                    "uid": uid, "kind": kind, "stale": kind in ("listing", "tombstone") and not applied}

    # ---------------------------------------------------------------- write API
    def publish(self, payload: dict, uid: Optional[str] = None, seq: int = 1) -> dict:
        p = norm_listing_payload(payload)
        uid = uid or ("l_" + keccak256(os.urandom(16)).hex()[:20])
        env = self._sign("listing", uid, seq, p)
        res = self.ingest(env, source="local")
        res["envelope"] = env
        res["listing"] = self.get(uid)
        return res

    def update(self, uid: str, patch: dict) -> dict:
        row = self.get(uid, include_removed=True)
        if not row:
            raise ValueError("uid 不存在")
        if row["author"] != self.did:
            raise ValueError("只有作者本人可以更新")
        merged = {k: row.get(k) for k in ("title", "content", "category", "country", "admin1", "city", "district",
                                          "neighborhood", "geohash", "lat", "lng", "listing_type", "price",
                                          "currency", "source_url", "expire_at")}
        merged["tags"] = row["tags"]
        merged["attributes"] = row["attributes"]
        for k, v in (patch or {}).items():
            if k in merged or k in ("tags", "attributes"):
                merged[k] = v
        if ("lat" in (patch or {}) or "lng" in (patch or {})) and "geohash" not in (patch or {}):
            merged["geohash"] = None  # 坐标变化时重算 geohash
        return self.publish(merged, uid=uid, seq=row["seq"] + 1)

    def remove(self, uid: str) -> dict:
        row = self.get(uid, include_removed=True)
        if not row:
            raise ValueError("uid 不存在")
        if row["author"] != self.did:
            raise ValueError("只有作者本人可以删除")
        env = self._sign("tombstone", uid, row["seq"] + 1, {"reason": "author removed"})
        res = self.ingest(env, source="local")
        res["envelope"] = env
        return res

    def flag(self, uid: str, reason: str) -> dict:
        env = self._sign("flag", uid, 1, {"reason": reason})
        res = self.ingest(env, source="local")
        res["envelope"] = env
        return res

    def attest(self, uid: str, note: str = "") -> dict:
        env = self._sign("attest", uid, 1, {"note": note})
        res = self.ingest(env, source="local")
        res["envelope"] = env
        return res

    # ---------------------------------------------------------------- read API
    def _row_dict(self, con, row: sqlite3.Row) -> dict:
        d = dict(row)
        d["tags"] = json.loads(d.get("tags") or "[]")
        d["attributes"] = json.loads(d.get("attributes") or "{}")
        d["flag_count"] = con.execute("SELECT COUNT(*) n FROM flags WHERE uid=?", (d["uid"],)).fetchone()["n"]
        d["attest_count"] = con.execute("SELECT COUNT(*) n FROM attests WHERE uid=?", (d["uid"],)).fetchone()["n"]
        d["trust_level"] = min(1 + d["attest_count"], 3)
        d["live"] = d["status"] == "active" and d["flag_count"] < FLAG_QUORUM and \
            (not d.get("expire_at") or d["expire_at"] > _now())
        d["location"] = {k: d.get(k) for k in ("country", "admin1", "city", "district",
                                               "neighborhood", "geohash", "lat", "lng")}
        return d

    def get(self, uid: str, include_removed: bool = False) -> Optional[dict]:
        with self._connect() as con:
            row = con.execute("SELECT * FROM listings WHERE uid=?", (uid,)).fetchone()
            if not row or (row["status"] == "removed" and not include_removed):
                return None
            return self._row_dict(con, row)

    def search(self, city=None, district=None, country=None, admin1=None, category=None,
               listing_type=None, q=None, attributes=None, lat=None, lng=None, radius_km=None,
               status="live", sort="newest", limit=50, offset=0) -> dict:
        where, params = [], []
        if status == "live":
            where.append("status='active'")
        elif status != "all":
            where.append("status=?")
            params.append(status)
        for col, val, upper in (("city", city, False), ("district", district, False),
                                ("admin1", admin1, False), ("country", country, True),
                                ("category", category, False), ("listing_type", listing_type, False)):
            if val:
                where.append(f"{col}=? COLLATE NOCASE" if not upper else f"{col}=?")
                params.append(str(val).upper() if upper else str(val))
        if q:
            where.append("(title LIKE ? OR content LIKE ?)")
            params.extend([f"%{q}%", f"%{q}%"])
        if attributes:
            for k, v in geo.attributes_dict(attributes).items():
                where.append("CAST(json_extract(attributes,?) AS TEXT)=?")
                params.extend([f'$."{k}"', str(v)])
        limit = max(1, min(int(limit or 50), 100))
        order = {"newest": "ts DESC, uid DESC", "oldest": "ts ASC, uid ASC",
                 "price_asc": "price IS NULL, price ASC", "price_desc": "price IS NULL, price DESC"}.get(sort)
        if not order:
            raise ValueError("sort 需为 newest/oldest/price_asc/price_desc")
        sql = f"SELECT * FROM listings {'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY {order}"
        items = []
        with self._connect() as con:
            for row in con.execute(sql, params).fetchall():
                d = self._row_dict(con, row)
                if status == "live" and not d["live"]:
                    continue
                if radius_km not in (None, ""):
                    la, ln = geo.coords(lat, lng)
                    if d["lat"] is None:
                        continue
                    dist = geo.haversine_km(la, ln, d["lat"], d["lng"])
                    if dist > float(radius_km):
                        continue
                    d["distance_km"] = round(dist, 3)
                items.append(d)
        if radius_km not in (None, ""):
            items.sort(key=lambda x: x.get("distance_km", 1e9))
        total = len(items)
        return {"items": items[offset:offset + limit], "count": total, "offset": int(offset or 0),
                "limit": limit, "has_more": total > int(offset or 0) + limit}

    def envelope_get(self, cid: str) -> Optional[dict]:
        with self._connect() as con:
            row = con.execute("SELECT raw FROM envelopes WHERE cid=?", (cid,)).fetchone()
            return json.loads(row["raw"]) if row else None

    def geo_tree(self) -> dict:
        with self._connect() as con:
            rows = con.execute("SELECT country,admin1,city,COUNT(*) n FROM listings WHERE status='active' "
                               "GROUP BY country,admin1,city ORDER BY n DESC").fetchall()
        tree: dict = {}
        for r in rows:
            c = tree.setdefault(r["country"] or "UNKNOWN", {})
            a = c.setdefault(r["admin1"] or "-", {})
            a[r["city"] or "-"] = r["n"]
        return tree

    def stats(self) -> dict:
        with self._connect() as con:
            def n(sql):
                return con.execute(sql).fetchone()[0]
            return {"node_id": self.node_id, "did": self.did, "version": VERSION, "protocol": PROTOCOL,
                    "envelopes": n("SELECT COUNT(*) FROM envelopes"),
                    "listings": n("SELECT COUNT(*) FROM listings"),
                    "live": n("SELECT COUNT(*) FROM listings WHERE status='active'"),
                    "authors": n("SELECT COUNT(DISTINCT author) FROM envelopes"),
                    "flags": n("SELECT COUNT(*) FROM flags"), "attests": n("SELECT COUNT(*) FROM attests"),
                    "peers": n("SELECT COUNT(*) FROM peers")}

    # ---------------------------------------------------------------- reputation / credits
    def reputation(self, did: Optional[str] = None) -> dict:
        did = did or self.did
        did_to_address(did)
        with self._connect() as con:
            creates = con.execute("SELECT COUNT(*) n FROM envelopes WHERE kind='listing' AND seq=1 AND author=?",
                                  (did,)).fetchone()["n"]
            attests = con.execute("SELECT COUNT(*) n FROM attests WHERE author=?", (did,)).fetchone()["n"]
            got = con.execute("SELECT COUNT(*) n FROM attests a JOIN listings l ON a.uid=l.uid "
                              "WHERE l.author=? AND a.author<>?", (did, did)).fetchone()["n"]
            flagged = con.execute("SELECT COUNT(*) n FROM listings l WHERE l.author=? AND "
                                  "(SELECT COUNT(*) FROM flags f WHERE f.uid=l.uid AND f.author<>l.author)>=?",
                                  (did, FLAG_QUORUM)).fetchone()["n"]
        rep = creates * 2 + attests + flagged * REP_FLAG_PENALTY
        return {"did": did, "reputation": rep, "listings_created": creates,
                "attests_given": attests, "attests_received": got,
                "flagged_listings": flagged, "credits_all_time": self._credits_map().get(did, 0)}

    def _credits_map(self, epoch_id: Optional[str] = None) -> dict:
        """从公开日志确定性重算积分；任何节点对同一日志得到同一结果。"""
        credits: dict = {}
        with self._connect() as con:
            rows = con.execute("SELECT kind,uid,author,seq,ts FROM envelopes ORDER BY id").fetchall()
            targets = {r["uid"]: r["author"] for r in con.execute("SELECT uid,author FROM listings")}
        seen_attest = set()
        seen_create = set()
        for r in rows:
            if epoch_id and epoch_of(r["ts"]) != epoch_id:
                continue
            if r["kind"] == "listing" and r["seq"] == 1:
                if r["uid"] in seen_create:
                    continue  # 同一 uid 的创建只记一次（旧 seq 重放不重复计分）
                seen_create.add(r["uid"])
                credits[r["author"]] = credits.get(r["author"], 0) + CREDIT_LISTING_CREATE
            elif r["kind"] == "attest":
                key = (r["uid"], r["author"])
                if key in seen_attest:
                    continue
                seen_attest.add(key)
                credits[r["author"]] = credits.get(r["author"], 0) + CREDIT_ATTEST_ATTESTER
                owner = targets.get(r["uid"])
                if owner and owner != r["author"]:
                    credits[owner] = credits.get(owner, 0) + CREDIT_ATTEST_AUTHOR
        return credits

    # ---------------------------------------------------------------- epoch / Merkle
    @staticmethod
    def _leaf(epoch_id: str, did: str, address: str, credits: int) -> bytes:
        micro = int(round(credits * 1_000_000))
        packed = (int(epoch_id).to_bytes(32, "big") + did.encode("utf-8") +
                  bytes.fromhex(address[2:].lower()) + micro.to_bytes(32, "big"))
        return keccak256(packed)

    @staticmethod
    def _root(leaves: list[bytes]) -> bytes:
        if not leaves:
            return keccak256(b"")
        level = sorted(leaves)
        while len(level) > 1:
            nxt = []
            for i in range(0, len(level), 2):
                a = level[i]
                b = level[i + 1] if i + 1 < len(level) else a
                lo, hi = (a, b) if a <= b else (b, a)
                nxt.append(keccak256(lo + hi))
            level = nxt
        return level[0]

    def settle_epoch(self, epoch_id: Optional[str] = None) -> dict:
        epoch_id = epoch_id or (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
        if not re.fullmatch(r"\d{8}", str(epoch_id)):
            raise ValueError("epoch_id 需为 YYYYMMDD")
        credits = self._credits_map(str(epoch_id))
        entries = sorted(credits.items(), key=lambda kv: kv[0])
        leaves = [self._leaf(str(epoch_id), did, did_to_address(did), c) for did, c in entries]
        root = "0x" + self._root(leaves).hex()
        with self._lock, self._connect() as con:
            con.execute("INSERT INTO epochs(epoch_id,root,entries,credits,created_at) VALUES(?,?,?,?,?) "
                        "ON CONFLICT(epoch_id) DO UPDATE SET root=excluded.root,entries=excluded.entries,"
                        "credits=excluded.credits,created_at=excluded.created_at",
                        (str(epoch_id), root, len(entries), sum(credits.values()), _now()))
            con.execute("DELETE FROM epoch_entries WHERE epoch_id=?", (str(epoch_id),))
            for i, (did, c) in enumerate(entries):
                con.execute("INSERT INTO epoch_entries(epoch_id,did,address,credits,idx) VALUES(?,?,?,?,?)",
                            (str(epoch_id), did, did_to_address(did), c, i))
        return {"epoch_id": str(epoch_id), "root": root, "entries": len(entries),
                "credits": sum(credits.values()), "scheme": "keccak256(sorted-pair) / abi.encodePacked leaf"}

    def epoch_proof(self, epoch_id: str, did: str) -> dict:
        with self._connect() as con:
            ep = con.execute("SELECT * FROM epochs WHERE epoch_id=?", (str(epoch_id),)).fetchone()
            if not ep:
                raise ValueError("该 epoch 尚未结算")
            rows = con.execute("SELECT * FROM epoch_entries WHERE epoch_id=? ORDER BY idx", (str(epoch_id),)).fetchall()
        me = next((r for r in rows if r["did"] == did), None)
        if not me:
            raise ValueError("该 DID 在此 epoch 无积分")
        leaves = [self._leaf(str(epoch_id), r["did"], r["address"], r["credits"]) for r in rows]
        order = sorted(range(len(leaves)), key=lambda i: leaves[i])
        idx = order.index(me["idx"])
        level = [leaves[i] for i in order]
        pos, proof = idx, []
        while len(level) > 1:
            sib = pos ^ 1
            proof.append("0x" + level[min(sib, len(level) - 1)].hex())
            nxt = []
            for i in range(0, len(level), 2):
                a = level[i]
                b = level[i + 1] if i + 1 < len(level) else a
                lo, hi = (a, b) if a <= b else (b, a)
                nxt.append(keccak256(lo + hi))
            level, pos = nxt, pos // 2
        return {"epoch_id": str(epoch_id), "did": did, "address": me["address"], "credits": me["credits"],
                "creditsMicro": me["credits"] * 1_000_000,
                "leaf": "0x" + self._leaf(str(epoch_id), did, me["address"], me["credits"]).hex(),
                "proof": proof, "root": ep["root"]}

    @staticmethod
    def verify_proof(p: dict) -> bool:
        try:
            leaf = Node._leaf(str(p["epoch_id"]), p["did"], p["address"], int(p["credits"]))
            if leaf.hex() != str(p["leaf"]).replace("0x", "").lower():
                return False
            node = leaf
            for sib_hex in p["proof"]:
                sib = bytes.fromhex(sib_hex.replace("0x", ""))
                lo, hi = (node, sib) if node <= sib else (sib, node)
                node = keccak256(lo + hi)
            return "0x" + node.hex() == p["root"]
        except Exception:
            return False

    # ---------------------------------------------------------------- sync
    def peers(self, add: Optional[str] = None) -> list[dict]:
        with self._lock, self._connect() as con:
            if add:
                url = str(add).strip().rstrip("/")
                if not url.startswith("http"):
                    raise ValueError("peer 需为 http(s) URL")
                con.execute("INSERT INTO peers(url) VALUES(?) ON CONFLICT(url) DO NOTHING", (url,))
            return [dict(r) for r in con.execute("SELECT * FROM peers ORDER BY url").fetchall()]

    def export_since(self, cursor: int = 0, limit: int = 200) -> dict:
        limit = max(1, min(int(limit or 200), 500))
        with self._connect() as con:
            rows = con.execute("SELECT id,raw FROM envelopes WHERE id>? ORDER BY id LIMIT ?",
                               (int(cursor or 0), limit)).fetchall()
        return {"items": [json.loads(r["raw"]) for r in rows],
                "next_cursor": rows[-1]["id"] if rows else int(cursor or 0),
                "has_more": len(rows) == limit, "node_id": self.node_id}

    @staticmethod
    def _http(url: str, payload: Optional[dict] = None, timeout: int = 25) -> dict:
        data = canonical(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                     headers={"Content-Type": "application/json", "Connection": "close"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def sync_pull(self, peer: str) -> dict:
        url = str(peer).strip().rstrip("/")
        self.peers(add=url)
        got = 0
        with self._lock, self._connect() as con:
            cursor = con.execute("SELECT pull_cursor FROM peers WHERE url=?", (url,)).fetchone()["pull_cursor"]
        while True:
            res = self._http(f"{url}/v3/sync?since={cursor}&limit=200")
            items = res.get("data", res).get("items") or []
            if not items:
                break
            for env in items:
                r = self.ingest(env, source=url)
                got += 0 if r.get("duplicate") else 1
            cursor = res.get("data", res).get("next_cursor", cursor)
            with self._lock, self._connect() as con:
                con.execute("UPDATE peers SET pull_cursor=?,last_sync=? WHERE url=?", (cursor, _now(), url))
            if not res.get("data", res).get("has_more"):
                break
        return {"peer": url, "ingested": got, "cursor": cursor}

    def sync_push(self, peer: str) -> dict:
        url = str(peer).strip().rstrip("/")
        self.peers(add=url)
        sent = 0
        with self._lock, self._connect() as con:
            cursor = con.execute("SELECT push_cursor FROM peers WHERE url=?", (url,)).fetchone()["push_cursor"]
        while True:
            batch = self.export_since(cursor, 200)
            if not batch["items"]:
                break
            res = self._http(f"{url}/v3/envelopes", {"items": batch["items"]})
            results = res.get("data", res).get("results") or []
            bad = [r for r in results if not r.get("ok")]
            if bad:
                raise ValueError(f"对端拒收 {len(bad)} 条：{bad[0].get('error')}")
            sent += len(batch["items"])
            cursor = batch["next_cursor"]
            with self._lock, self._connect() as con:
                con.execute("UPDATE peers SET push_cursor=?,last_sync=? WHERE url=?", (cursor, _now(), url))
            if not batch["has_more"]:
                break
        return {"peer": url, "sent": sent, "cursor": cursor}
