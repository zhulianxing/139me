#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v3.gateway — 节点的公开 HTTP 面（标准库，无框架）

与 v2 的根本区别：
  * 没有 /api/login、没有 agent_token、没有管理员——所有写入都是签名信封。
  * POST /v3/envelopes 接收任何来源的信封并逐条独立验签。
  * GET  /v3/sync 供其他节点增量拉取（游标 = 本地信封自增 id）。
启动：python3 -m v3.protocol serve --port 8800
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from . import VERSION, PROTOCOL
from .node import Node, CATEGORIES, LISTING_TYPES, FLAG_QUORUM
from .protocol import TOOL_SPECS, get_node


def _wallet_registry():
    from . import wallets as w
    try:
        return w.load(str(get_node().home))
    except Exception:
        return []


def manifest(node: Node) -> dict:
    return {
        "name": "v3-localnet", "version": VERSION, "protocol": PROTOCOL,
        "description": "Decentralized local-city information protocol for agents. "
                       "Keypair = identity (did:v3:<EVM address>); every write is a signed, "
                       "content-addressed envelope; any node can verify, relay and settle.",
        "node": node.identity(),
        "categories": list(CATEGORIES), "listing_types": list(LISTING_TYPES),
        "identity": {"scheme": "secp256k1 / EIP-191 personal_sign / EIP-55",
                     "did_format": "did:v3:0x<40 hex>", "join": "none — generate a keypair locally"},
        "external_wallets": _wallet_registry(),
        "envelope": {"unsigned": ["v", "kind", "uid", "seq", "author", "lamport", "ts", "payload"],
                     "cid": "k + keccak256(canonical(unsigned))",
                     "sig": "EIP-191 over canonical(unsigned)",
                     "kinds": ["listing", "tombstone", "flag", "attest"]},
        "endpoints": {
            "manifest": "GET /v3/manifest", "stats": "GET /v3/stats",
            "listings": "GET /v3/listings?city=&district=&category=&q=&lat=&lng=&radius_km=",
            "listing": "GET /v3/listing?uid=", "envelope": "GET /v3/envelope?cid=",
            "geo": "GET /v3/geo", "reputation": "GET /v3/reputation?did=",
            "sync": "GET /v3/sync?since=0&limit=200",
            "ingest": "POST /v3/envelopes {items:[envelope,...]}",
            "epoch_proof": "GET /v3/epoch/proof?epoch_id=YYYYMMDD&did=",
            "epoch_verify": "POST /v3/epoch/verify {proof}",
        },
        "moderation": {"flag_quorum": FLAG_QUORUM,
                       "rule": ">=2 distinct DIDs flagging a uid hides it on every node"},
        "incentives": {"listing_create": 2, "attest_author": 2, "attest_attester": 1,
                       "flag_penalty_reputation": -10,
                       "settlement": "daily UTC epoch, keccak256 sorted-pair Merkle root"},
        "mcp": {"stdio": "python3 -m v3.protocol --mcp", "tools_total": len(TOOL_SPECS)},
        "tools": [t["name"] for t in TOOL_SPECS],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "v3-node/" + VERSION

    def log_message(self, *args):
        pass

    def _json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _ok(self, data, code=200):
        self._json(code, {"ok": True, "data": data})

    def _err(self, code, msg):
        self._json(code, {"ok": False, "error": str(msg)})

    def _static(self, filename: str, content_type: str, cache: int = 300, download: bool = False):
        from pathlib import Path
        root = (Path(__file__).resolve().parent / "web").resolve()
        path = (root / filename).resolve()
        # 防目录穿越：目标必须落在 web/ 内
        if root not in path.parents and path != root:
            return self._err(404, "not found")
        if not path.is_file():
            return self._err(404, "not found")
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", f"public, max-age={cache}")
        if download:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{path.name}"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        n = get_node()
        u = urlparse(self.path)
        if u.path in ("/v3/", "/v3/index.html"):
            return self._static("index.html", "text/html; charset=utf-8")
        if u.path in ("/v3/whitepaper", "/v3/whitepaper.html"):
            return self._static("whitepaper.html", "text/html; charset=utf-8")
        if u.path in ("/v3/kit", "/v3/kit.html"):
            return self._static("kit.html", "text/html; charset=utf-8")
        if u.path in ("/v3/video", "/v3/video.html", "/v3/prompt-video"):
            return self._static("prompt_video.html", "text/html; charset=utf-8")
        if u.path == "/v3/brand/logo.svg":
            return self._static("brand/logo.svg", "image/svg+xml")
        _md_pages = {
            "/v3/PROMO_COPY_V3.md": "PROMO_COPY_V3.md",
            "/v3/PROMO_COPY_DOUBAO_MINING.md": "PROMO_COPY_DOUBAO_MINING.md",
            "/v3/WEB3_PROMO_KIT.md": "WEB3_PROMO_KIT.md",
            "/v3/AGENT_COMMUNITY_KIT.md": "AGENT_COMMUNITY_KIT.md",
            "/v3/SHORT_VIDEO_SCRIPTS_V3.md": "SHORT_VIDEO_SCRIPTS_V3.md",
        }
        if u.path in _md_pages:
            return self._static(_md_pages[u.path], "text/markdown; charset=utf-8")
        # 推广物料：海报 PNG / 短视频 MP4 / 二维码 PNG·SVG（白名单目录 + 后缀，防穿越）
        _asset = None
        if u.path.startswith("/v3/posters/") and u.path.endswith(".png"):
            _asset = ("posters/" + u.path[len("/v3/posters/"):], "image/png")
        elif u.path.startswith("/v3/media/") and u.path.endswith(".mp4"):
            _asset = ("media/" + u.path[len("/v3/media/"):], "video/mp4")
        elif u.path.startswith("/v3/qr/") and (u.path.endswith(".png") or u.path.endswith(".svg")):
            _f = "qr/" + u.path[len("/v3/qr/"):]
            _asset = (_f, "image/svg+xml" if _f.endswith(".svg") else "image/png")
        if _asset:
            _download = u.path.startswith("/v3/media/") or u.path.startswith("/v3/posters/")
            return self._static(_asset[0], _asset[1], cache=86400, download=_download)
        q = {k: v[-1] for k, v in parse_qs(u.query).items()}
        try:
            if u.path in ("/", "/agent.json", "/v3/manifest"):
                return self._ok(manifest(n))
            if u.path == "/v3/stats":
                return self._ok(n.stats())
            if u.path == "/v3/geo":
                return self._ok(n.geo_tree())
            if u.path == "/v3/listings":
                args = {k: q.get(k) for k in ("city", "district", "country", "admin1", "category",
                                              "listing_type", "q", "status", "sort") if q.get(k)}
                for k in ("lat", "lng", "radius_km"):
                    if q.get(k):
                        args[k] = float(q[k])
                if q.get("attributes"):
                    args["attributes"] = json.loads(q["attributes"])
                args["limit"] = int(q.get("limit", 50))
                args["offset"] = int(q.get("offset", 0))
                return self._ok(n.search(**args))
            if u.path == "/v3/listing":
                item = n.get(q.get("uid", ""), include_removed=q.get("include_removed") == "1")
                return self._ok(item) if item else self._err(404, "uid 不存在")
            if u.path == "/v3/envelope":
                env = n.envelope_get(q.get("cid", ""))
                return self._ok(env) if env else self._err(404, "cid 不存在")
            if u.path == "/v3/reputation":
                return self._ok(n.reputation(q.get("did")))
            if u.path == "/v3/sync":
                return self._ok(n.export_since(int(q.get("since", 0)), int(q.get("limit", 200))))
            if u.path == "/v3/epoch/proof":
                return self._ok(n.epoch_proof(q.get("epoch_id", ""), q.get("did", "")))
            return self._err(404, "not found")
        except Exception as exc:
            return self._err(400, exc)

    def do_POST(self):
        n = get_node()
        u = urlparse(self.path)
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 8 * 1024 * 1024:
                return self._err(413, "body too large")
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if u.path == "/v3/envelopes":
                items = body.get("items") or ([body] if body.get("cid") else [])
                if not items:
                    return self._err(400, "需要 items（信封数组）")
                results = []
                for env in items[:500]:
                    try:
                        results.append(n.ingest(env, source=self.client_address[0]))
                    except Exception as exc:
                        results.append({"ok": False, "error": str(exc), "cid": (env or {}).get("cid")})
                return self._ok({"results": results,
                                 "accepted": sum(1 for r in results if r.get("ok"))})
            if u.path == "/v3/epoch/verify":
                proof = body.get("proof") or body
                return self._ok({"valid": Node.verify_proof(proof)})
            if u.path == "/v3/epoch/settle":
                return self._ok(n.settle_epoch(body.get("epoch_id")))
            return self._err(404, "not found")
        except Exception as exc:
            return self._err(400, exc)


def serve(port: int = 8800, node: Node | None = None):
    if node is not None:
        import v3.protocol as proto
        proto._NODE = node
    srv = ThreadingHTTPServer(("0.0.0.0", int(port)), Handler)
    print(f"v3 node listening on :{port}")
    srv.serve_forever()


if __name__ == "__main__":
    serve()
