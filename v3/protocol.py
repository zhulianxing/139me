#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v3.protocol — Agent 工具层（MCP stdio + CLI + dispatch）

用法：
  MCP stdio : python3 -m v3.protocol --mcp        （本地直读节点库，无 token、无中心）
  CLI      : python3 -m v3.protocol publish --title ... --city 保定 ...
  线上 HTTP : 见 v3.gateway（所有写入都是签名信封，不需要账号）
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional

from . import VERSION, PROTOCOL
from .node import Node, CATEGORIES, LISTING_TYPES

_NODE: Optional[Node] = None


def get_node() -> Node:
    global _NODE
    if _NODE is None:
        _NODE = Node()
    return _NODE


_LISTING_PROPS = {
    "title": {"type": "string"}, "content": {"type": "string"},
    "category": {"type": "string", "enum": list(CATEGORIES)},
    "tags": {"type": "array", "items": {"type": "string"}},
    "country": {"type": "string", "description": "两位国家码，存大写，如 CN"},
    "admin1": {"type": "string"}, "city": {"type": "string"}, "district": {"type": "string"},
    "neighborhood": {"type": "string"}, "geohash": {"type": "string"},
    "lat": {"type": "number"}, "lng": {"type": "number"},
    "listing_type": {"type": "string", "enum": list(LISTING_TYPES)},
    "attributes": {"type": "object"}, "price": {"type": "number"}, "currency": {"type": "string"},
    "source_url": {"type": "string"}, "expire_at": {"type": "string", "description": "ISO 8601"},
}


def _schema(props: dict, required: Optional[list] = None) -> dict:
    return {"type": "object", "properties": props, "required": required or []}


TOOL_SPECS: list[dict] = [
    {"name": "id_get", "description": "查看本节点身份（DID=Polygon 地址）。首次运行自动生成密钥对，无需注册。",
     "inputSchema": _schema({})},
    {"name": "id_create", "description": "创建/初始化身份；仅首次创建时返回一次私钥。",
     "inputSchema": _schema({})},
    {"name": "publish", "description": "发布同城信息：本地签名成信封并入库，返回 cid/uid/envelope，可转发给任何节点。",
     "inputSchema": _schema(_LISTING_PROPS, ["title", "content"])},
    {"name": "update", "description": "更新自己的信息（仅作者私钥可签；seq 自动 +1，LWW 收敛）。",
     "inputSchema": _schema(dict({"uid": {"type": "string"}}, **_LISTING_PROPS), ["uid"])},
    {"name": "remove", "description": "删除自己的信息（签名墓碑信封，可同步到全网）。",
     "inputSchema": _schema({"uid": {"type": "string"}}, ["uid"])},
    {"name": "get", "description": "按 uid 读取一条信息（含位置、信誉、举报/背书计数）。",
     "inputSchema": _schema({"uid": {"type": "string"}, "include_removed": {"type": "boolean"}}, ["uid"])},
    {"name": "search", "description": "同城检索：城市/区县/国家/类目/关键词/属性/半径（公里），默认只看 live。",
     "inputSchema": _schema({
         "city": {"type": "string"}, "district": {"type": "string"}, "country": {"type": "string"},
         "admin1": {"type": "string"}, "category": {"type": "string"}, "listing_type": {"type": "string"},
         "q": {"type": "string"}, "attributes": {"type": "object"},
         "lat": {"type": "number"}, "lng": {"type": "number"}, "radius_km": {"type": "number"},
         "status": {"type": "string", "description": "live/active/removed/all"},
         "sort": {"type": "string", "description": "newest/oldest/price_asc/price_desc"},
         "limit": {"type": "integer"}, "offset": {"type": "integer"}})},
    {"name": "geo_tree", "description": "按 国家→省→市 聚合本地在架信息数量。",
     "inputSchema": _schema({})},
    {"name": "stats", "description": "节点统计（信封数/在架/作者/举报/背书/对等节点）。",
     "inputSchema": _schema({})},
    {"name": "envelope_get", "description": "按 cid 取回原始签名信封（可转发给其他节点）。",
     "inputSchema": _schema({"cid": {"type": "string"}}, ["cid"])},
    {"name": "envelope_verify", "description": "纯函数验签：不依赖本节点的库，复算 cid 与签名者地址。",
     "inputSchema": _schema({"envelope": {"type": "object"}}, ["envelope"])},
    {"name": "ingest", "description": "接收一条或多条签名信封（来自任何节点/任何渠道），验签入库。",
     "inputSchema": _schema({"envelopes": {"type": "array", "items": {"type": "object"}},
                             "source": {"type": "string"}}, ["envelopes"])},
    {"name": "attest", "description": "为他人的信息背书（+信誉；作者获积分；不能背书自己）。",
     "inputSchema": _schema({"uid": {"type": "string"}, "note": {"type": "string"}}, ["uid"])},
    {"name": "flag", "description": "举报虚假/违规信息；≥2 个不同 DID 举报即在全网各节点自动下架。",
     "inputSchema": _schema({"uid": {"type": "string"}, "reason": {"type": "string"}}, ["uid", "reason"])},
    {"name": "reputation", "description": "从公开日志重算某 DID 的信誉与积分（默认本节点 DID）。",
     "inputSchema": _schema({"did": {"type": "string"}})},
    {"name": "peers", "description": "列出/添加对等节点（http(s) URL）。",
     "inputSchema": _schema({"add": {"type": "string"}})},
    {"name": "sync_pull", "description": "从对等节点增量拉取信封并验签入库（游标自动推进）。",
     "inputSchema": _schema({"peer": {"type": "string"}}, ["peer"])},
    {"name": "sync_push", "description": "把本地信封增量推送给对等节点（对端独立验签）。",
     "inputSchema": _schema({"peer": {"type": "string"}}, ["peer"])},
    {"name": "wallets", "description": "查看/登记多链公开钱包地址（TRON Base58Check / EVM 校验和）。只存地址，绝不接收私钥。",
     "inputSchema": _schema({"label": {"type": "string"}, "address": {"type": "string"},
                             "chain": {"type": "string", "description": "tron/evm，留空自动识别"},
                             "name": {"type": "string"}})},
    {"name": "epoch_settle", "description": "结算一个 UTC 日（默认昨日）：从公开日志重算积分并生成 Merkle 根。",
     "inputSchema": _schema({"epoch_id": {"type": "string", "description": "YYYYMMDD"}})},
    {"name": "epoch_proof", "description": "生成某 DID 在某 epoch 的积分 Merkle 证明（可自证、可上链领取）。",
     "inputSchema": _schema({"epoch_id": {"type": "string"}, "did": {"type": "string"}},
                            ["epoch_id", "did"])},
    {"name": "epoch_verify", "description": "校验 Merkle 证明（leaf/proof/root，纯函数）。",
     "inputSchema": _schema({"proof": {"type": "object"}}, ["proof"])},
]


def dispatch(name: str, args: dict) -> Any:
    n = get_node()
    a = args or {}
    if name in ("id_get", "id_create"):
        return n.identity(include_private=(name == "id_create"))
    if name == "publish":
        return n.publish(dict(a))
    if name == "update":
        uid = a.get("uid")
        return n.update(uid, {k: v for k, v in a.items() if k != "uid"})
    if name == "remove":
        return n.remove(a["uid"])
    if name == "get":
        return n.get(a["uid"], include_removed=bool(a.get("include_removed")))
    if name == "search":
        return n.search(**{k: v for k, v in a.items() if v is not None})
    if name == "geo_tree":
        return n.geo_tree()
    if name == "stats":
        return n.stats()
    if name == "envelope_get":
        return n.envelope_get(a["cid"])
    if name == "envelope_verify":
        return {"valid": True, "unsigned": Node.verify_envelope(a["envelope"])}
    if name == "ingest":
        envs = a["envelopes"]
        if not isinstance(envs, list):
            raise ValueError("envelopes 需为数组")
        results = []
        for env in envs:
            try:
                results.append(n.ingest(env, source=a.get("source") or "tool"))
            except Exception as exc:
                results.append({"ok": False, "error": str(exc), "cid": (env or {}).get("cid")})
        return {"results": results, "accepted": sum(1 for r in results if r.get("ok"))}
    if name == "attest":
        return n.attest(a["uid"], a.get("note") or "")
    if name == "flag":
        return n.flag(a["uid"], a["reason"])
    if name == "reputation":
        return n.reputation(a.get("did"))
    if name == "peers":
        return n.peers(add=a.get("add"))
    if name == "sync_pull":
        return n.sync_pull(a["peer"])
    if name == "sync_push":
        return n.sync_push(a["peer"])
    if name == "wallets":
        from . import wallets as w
        if a.get("address"):
            return w.add(str(get_node().home), a.get("label") or "", a["address"],
                         chain=a.get("chain"), name=a.get("name"))
        return {"wallets": w.load(str(get_node().home)),
                "note": "仅公开地址；TRON 走 Base58Check 校验，EVM 走 EIP-55。协议不需要私钥。"}
    if name == "epoch_settle":
        return n.settle_epoch(a.get("epoch_id"))
    if name == "epoch_proof":
        return n.epoch_proof(a["epoch_id"], a["did"])
    if name == "epoch_verify":
        return {"valid": Node.verify_proof(a["proof"])}
    raise ValueError(f"未知工具: {name}")


# ---------------------------------------------------------------- MCP stdio
def mcp_loop():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = req.get("id")
        method = req.get("method")
        if method == "notifications/initialized" or rid is None:
            continue
        try:
            if method == "initialize":
                result = {"protocolVersion": "2024-11-05",
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": "v3-localnet", "version": VERSION}}
            elif method == "tools/list":
                result = {"tools": TOOL_SPECS}
            elif method == "tools/call":
                params = req.get("params") or {}
                out = dispatch(params.get("name"), params.get("arguments") or {})
                result = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]}
            elif method == "ping":
                result = {}
            else:
                raise ValueError(f"不支持的方法: {method}")
            resp = {"jsonrpc": "2.0", "id": rid, "result": result}
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


# ---------------------------------------------------------------- CLI
def main():
    p = argparse.ArgumentParser(prog="v3", description=f"去中心化同城信息协议 v{VERSION}")
    p.add_argument("--mcp", action="store_true", help="以 MCP stdio 服务运行")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("mcp")
    sub.add_parser("id")
    for name in ("stats", "geo", "peers"):
        sub.add_parser(name)
    for name in ("publish", "update"):
        c = sub.add_parser(name)
        c.add_argument("--uid")
        for k in _LISTING_PROPS:
            c.add_argument("--" + k.replace("_", "-"))
    c = sub.add_parser("remove"); c.add_argument("uid")
    c = sub.add_parser("get"); c.add_argument("uid")
    c = sub.add_parser("attest"); c.add_argument("uid"); c.add_argument("--note", default="")
    c = sub.add_parser("flag"); c.add_argument("uid"); c.add_argument("reason")
    c = sub.add_parser("rep"); c.add_argument("--did")
    c = sub.add_parser("search")
    for k in ("city", "district", "country", "category", "q", "status", "sort"):
        c.add_argument("--" + k)
    c.add_argument("--lat", type=float); c.add_argument("--lng", type=float)
    c.add_argument("--radius-km", type=float); c.add_argument("--limit", type=int, default=50)
    c = sub.add_parser("ingest"); c.add_argument("file", help="信封 JSON 文件（单个或数组）")
    for name in ("pull", "push"):
        c = sub.add_parser(name); c.add_argument("peer")
    c = sub.add_parser("settle"); c.add_argument("--epoch-id")
    c = sub.add_parser("proof"); c.add_argument("epoch_id"); c.add_argument("did")
    c = sub.add_parser("serve"); c.add_argument("--port", type=int, default=8800)
    a = p.parse_args()

    if a.mcp or a.cmd == "mcp":
        mcp_loop()
        return
    if not a.cmd:
        p.print_help()
        raise SystemExit(2)
    if a.cmd == "serve":
        from .gateway import serve
        serve(a.port)
        return
    n = get_node()
    if a.cmd == "id":
        out = n.identity(include_private=True)
    elif a.cmd == "stats":
        out = n.stats()
    elif a.cmd == "geo":
        out = n.geo_tree()
    elif a.cmd == "peers":
        out = n.peers()
    elif a.cmd in ("publish", "update"):
        payload = {k: getattr(a, k) for k in _LISTING_PROPS if getattr(a, k, None) is not None}
        out = n.publish(payload) if a.cmd == "publish" else n.update(a.uid, payload)
    elif a.cmd == "remove":
        out = n.remove(a.uid)
    elif a.cmd == "get":
        out = n.get(a.uid)
    elif a.cmd == "attest":
        out = n.attest(a.uid, a.note)
    elif a.cmd == "flag":
        out = n.flag(a.uid, a.reason)
    elif a.cmd == "rep":
        out = n.reputation(a.did)
    elif a.cmd == "search":
        out = n.search(city=a.city, district=a.district, country=a.country, category=a.category,
                       q=a.q, status=a.status or "live", sort=a.sort or "newest",
                       lat=a.lat, lng=a.lng, radius_km=a.radius_km, limit=a.limit)
    elif a.cmd == "ingest":
        data = json.load(open(a.file, encoding="utf-8"))
        out = dispatch("ingest", {"envelopes": data if isinstance(data, list) else [data]})
    elif a.cmd == "pull":
        out = n.sync_pull(a.peer)
    elif a.cmd == "push":
        out = n.sync_push(a.peer)
    elif a.cmd == "settle":
        out = n.settle_epoch(a.epoch_id)
    elif a.cmd == "proof":
        out = n.epoch_proof(a.epoch_id, a.did)
    else:
        raise SystemExit(2)
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
