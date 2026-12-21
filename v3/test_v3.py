#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v3 端到端回归：python3 -m v3.test_v3（从仓库根目录运行）"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from . import VERSION
from .crypto import keccak256, private_key_to_address, sign_message, verify_message, canonical, content_id
from .node import Node, norm_listing_payload
from . import protocol as proto

PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok {name}")
    else:
        FAIL += 1
        print(f"FAIL {name}")


def raises(name, fn, needle=""):
    try:
        fn()
        check(name + "（应抛错）", False)
    except Exception as exc:
        check(name, needle in str(exc))


def http(url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


GEO = dict(country="cn", admin1="河北省", city="保定", district="莲池区", neighborhood="东湖",
           lat=38.874, lng=115.464)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="v3test_"))
    print("== 1. 密码学原语 ==")
    check("keccak 空串向量", keccak256(b"").hex() ==
          "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    check("priv=1 地址向量", private_key_to_address(1) == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf")
    sig = sign_message(1, "hello")
    check("EIP-191 签名验签", verify_message(sig["address"], "hello", sig["signature"]))
    check("篡改消息验签失败", not verify_message(sig["address"], "hello2", sig["signature"]))

    print("== 2. 身份：密钥对即 DID，无注册 ==")
    A = Node(home=str(tmp / "A"))
    B = Node(home=str(tmp / "B"))
    C = Node(home=str(tmp / "C"))
    check("DID 格式", A.did.startswith("did:v3:0x") and A.did.endswith(A.address))
    check("首次返回私钥", "private_key" in A.identity(include_private=True))
    check("不同节点不同身份", len({A.did, B.did, C.did}) == 3)

    print("== 3. 发布：签名信封 + 同城字段 ==")
    r = A.publish(dict(title="保定东湖两居室出租", content="拎包入住，近东湖公园，随时看房",
                       category="housing", listing_type="offer", price=1500, currency="cny",
                       tags=["两居室", "东湖"], attributes={"rooms": 2, "elevator": True}, **GEO))
    uid = r["uid"]
    li = r["listing"]
    check("uid/cid 生成", uid.startswith("l_") and r["cid"].startswith("k"))
    check("city 入库", li["city"] == "保定")
    check("district 入库", li["district"] == "莲池区")
    check("country 大写", li["country"] == "CN")
    check("geohash 自动生成", bool(li["geohash"]))
    check("currency 大写", li["currency"] == "CNY")
    check("attributes 保留", li["attributes"]["rooms"] == 2)
    check("默认 live", li["live"] and li["trust_level"] == 1)

    print("== 4. 同城检索 ==")
    check("按城市", A.search(city="保定")["count"] == 1)
    check("按城市+区县", A.search(city="保定", district="莲池区")["count"] == 1)
    check("区县不匹配为 0", A.search(city="保定", district="竞秀区")["count"] == 0)
    check("country 小写也命中", A.search(country="cn")["count"] == 1)
    check("类目过滤", A.search(category="housing")["count"] == 1)
    check("关键词", A.search(q="东湖")["count"] == 1)
    check("属性过滤", A.search(attributes={"rooms": 2})["count"] == 1)
    near = A.search(lat=38.88, lng=115.47, radius_km=5)
    far = A.search(lat=39.904, lng=116.407, radius_km=5)
    check("半径 5km 命中", near["count"] == 1 and near["items"][0]["distance_km"] < 5)
    check("北京 5km 不命中", far["count"] == 0)

    print("== 5. 验签与抗篡改 ==")
    env = r["envelope"]
    check("纯函数验签通过", Node.verify_envelope(env)["author"] == A.did)
    bad = json.loads(json.dumps(env))
    bad["payload"]["title"] = "被篡改的标题"
    raises("篡改 payload → cid 不匹配", lambda: Node.verify_envelope(bad), "cid")
    forged = dict(env, author=B.did)
    raises("冒充作者 → cid 不匹配", lambda: Node.verify_envelope(forged), "cid")
    _u = {k: forged.get(k) for k in ("v", "kind", "uid", "seq", "author", "lamport", "ts", "payload")}
    forged = dict(forged, cid=content_id(_u))
    raises("冒充作者重算 cid → 签名无效", lambda: Node.verify_envelope(forged), "签名无效")
    future = A.publish(dict(title="第二条保定信息", content="用于时间漂移测试", category="general",
                            city="保定", country="CN"))["envelope"]
    future_bad = dict(future, ts="2999-01-01T00:00:00Z")
    raises("未来时间漂移拒绝", lambda: B.ingest(future_bad), "漂移")
    dup = A.ingest(env)
    check("重复信封去重", dup["duplicate"] and not dup["applied"])

    print("== 6. 更新权限与 LWW ==")
    other = B.publish(dict(title="B 的信息", content="B 自己的内容", category="job", city="石家庄", country="CN"))
    forged_update = B._sign("listing", uid, 2, norm_listing_payload(
        dict(title="B 想篡改 A", content="篡改内容篡改内容", category="housing", city="保定")))
    raises("非作者更新被拒绝", lambda: A.ingest(forged_update), "作者本人")
    up = A.update(uid, {"city": "石家庄", "district": "长安区"})
    check("作者更新 seq=2", up["listing"]["seq"] == 2)
    check("更新后城市生效", A.search(city="石家庄")["count"] == 1)
    check("原城市不再命中", A.search(city="保定")["count"] == 1)
    stale = A.publish(dict(title="旧 seq 重放", content="旧版本内容旧版本内容", category="housing", city="保定"),
                      uid=uid, seq=1)
    check("旧 seq 重放不覆盖", stale["stale"] and A.get(uid)["seq"] == 2)
    B.ingest(up["envelope"], source="A")  # B 先拿到 A 的最新版本，再尝试越权
    raises("B 不能改 A 的信息", lambda: B.update(uid, {"city": "天津"}), "作者本人")

    print("== 7. 背书 / 举报治理 ==")
    target = other["uid"]
    for n in (A, C):
        n.ingest(other["envelope"], source="B")  # 先 gossip 目标信息
    at = A.attest(target, "真实房源")
    B.ingest(at["envelope"], source="A")
    check("背书成功", at["ok"] and B.get(target)["attest_count"] == 1)
    check("信任等级提升", B.get(target)["trust_level"] == 2)
    raises("不能背书自己", lambda: B.attest(target), "自己")
    raises("举报需要理由", lambda: A.flag(target, "x"), "reason")
    fa = A.flag(target, "疑似虚假信息")
    B.ingest(fa["envelope"], source="A")
    check("1 票举报仍 live", B.get(target)["live"])
    fc = C.flag(target, "确认虚假信息")
    B.ingest(fc["envelope"], source="C")
    check("2 票举报自动下架", not B.get(target)["live"])
    check("live 检索排除被举报", B.search(city="石家庄")["count"] == 1)
    repB = B.reputation(B.did)
    check("被举报作者信誉扣减", repB["reputation"] == 2 - 10 and repB["flagged_listings"] == 1)
    repA = A.reputation(A.did)
    check("背书者信誉 +1", repA["attests_given"] == 1)

    print("== 8. 删除（墓碑） ==")
    second = A.search(city="保定")["items"][0]["uid"]
    A.remove(second)
    check("删除后 get 为空", A.get(second) is None)
    check("墓碑保留可查", A.get(second, include_removed=True)["status"] == "removed")
    B.ingest(future, source="A")  # B 持有 A 的信息后尝试越权删除
    raises("B 不能删 A 的信息", lambda: B.remove(second), "作者本人")

    print("== 9. 积分重算 + Merkle Epoch ==")
    credits = A._credits_map()
    # A 的日志：uid(seq1) + future/second(seq1) + 对 B 的一次背书 → 2+2+1=5
    check("A 积分=两次创建+背书", credits[A.did] == 5)
    check("B 积分=创建+被背书", credits[B.did] == 4)
    epoch_id = time.strftime("%Y%m%d", time.gmtime())
    ep = A.settle_epoch(epoch_id)
    check("epoch 根格式", ep["root"].startswith("0x") and len(ep["root"]) == 66)
    check("epoch 条目数≥2", ep["entries"] >= 2)
    proof = A.epoch_proof(epoch_id, A.did)
    check("Merkle 证明自洽", Node.verify_proof(proof))
    bad_proof = dict(proof, credits=proof["credits"] + 1)
    check("篡改积分证明失败", not Node.verify_proof(bad_proof))
    check("积分与重算一致", proof["credits"] == credits[A.did])

    print("== 10. 直接信封同步（无 HTTP） ==")
    batch = A.export_since(0, 500)
    for e in batch["items"]:
        B.ingest(e, source="A-direct")
    check("B 收到 A 的信息", B.get(uid) is not None and B.get(uid)["city"] == "石家庄")
    check("墓碑同步", B.get(second, include_removed=True)["status"] == "removed")
    again = sum(1 for e in batch["items"] if B.ingest(e)["duplicate"])
    check("重复同步全去重", again == len(batch["items"]))

    print("== 11. 参数校验 ==")
    raises("非法类目", lambda: A.publish(dict(title="xx", content="yyyy", category="porn")))
    raises("lat/lng 不成对", lambda: A.publish(dict(title="xx", content="yyyy", lat=1.0)))
    raises("负价格", lambda: A.publish(dict(title="xx", content="yyyy", price=-1)))
    raises("非法币种", lambda: A.publish(dict(title="xx", content="yyyy", price=1, currency="cnyx")))
    raises("标题过短", lambda: A.publish(dict(title="x", content="yyyy")))

    print("== 12. HTTP 节点 + pull/push 同步 ==")
    home_http = tmp / "HTTP_A"
    H = Node(home=str(home_http))
    H.publish(dict(title="HTTP 节点保定信息", content="通过 HTTP 同步的同城信息",
                   category="secondhand", city="保定", district="竞秀区", country="CN", price=99))
    env = dict(os.environ)
    env["V3_HOME"] = str(home_http)
    proc = subprocess.Popen([sys.executable, "-m", "v3.protocol", "serve", "--port", "8931"],
                            cwd=str(Path(__file__).resolve().parent.parent), env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = "http://127.0.0.1:8931"
    try:
        for _ in range(60):
            try:
                http(base + "/v3/stats")
                break
            except Exception:
                time.sleep(0.2)
        man = http(base + "/agent.json")["data"]
        check("manifest 版本", man["version"] == VERSION)
        check("manifest 无需注册", man["identity"]["join"].startswith("none"))
        check("工具数 22", man["mcp"]["tools_total"] == 22 and len(man["tools"]) == 22)
        check("manifest 含钱包注册表", len(man["external_wallets"]) == 4)
        got = http(base + "/v3/listings?city=%E4%BF%9D%E5%AE%9A")["data"]
        check("HTTP 城市检索", got["count"] == 1 and got["items"][0]["district"] == "竞秀区")
        W = Node(home=str(tmp / "W"))
        pulled = W.sync_pull(base)
        check("pull 同步", pulled["ingested"] >= 1 and W.search(city="保定")["count"] == 1)
        pulled2 = W.sync_pull(base)
        check("二次 pull 无增量", pulled2["ingested"] == 0)
        W.publish(dict(title="W 的石家庄信息", content="推送方向同步测试", category="service",
                       city="石家庄", country="CN"))
        pushed = W.sync_push(base)
        check("push 同步（含 gossip 转发）", pushed["sent"] == 2)
        got2 = http(base + "/v3/listings?city=%E7%9F%B3%E5%AE%B6%E5%BA%84")["data"]
        check("对端已收到 push", got2["count"] == 1)
        forged2 = dict(H.export_since(0)["items"][0])
        forged2["payload"] = dict(forged2["payload"], title="篡改")
        res = http(base + "/v3/envelopes", {"items": [forged2]})["data"]
        check("HTTP 拒收篡改信封", res["accepted"] == 0 and not res["results"][0]["ok"])
        ep2 = http(base + "/v3/epoch/settle", {"epoch_id": epoch_id})["data"]
        pr = http(base + f"/v3/epoch/proof?epoch_id={epoch_id}&did={H.did}")["data"]
        check("HTTP 证明校验", http(base + "/v3/epoch/verify", {"proof": pr})["data"]["valid"])
        check("HTTP 根一致", ep2["root"] == pr["root"])
        tree = http(base + "/v3/geo")["data"]
        check("geo_tree 有 CN", "CN" in tree)
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    print("== 13. MCP stdio ==")
    env2 = dict(os.environ)
    env2["V3_HOME"] = str(tmp / "MCP")
    reqs = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "publish", "arguments": {
                        "title": "MCP 发布保定信息", "content": "通过 MCP stdio 发布",
                        "city": "保定", "country": "CN", "category": "general"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "search", "arguments": {"city": "保定"}}}),
    ]) + "\n"
    out = subprocess.run([sys.executable, "-m", "v3.protocol", "--mcp"],
                         cwd=str(Path(__file__).resolve().parent.parent), env=env2,
                         input=reqs, capture_output=True, text=True, timeout=90)
    lines = [json.loads(l) for l in out.stdout.strip().splitlines() if l.strip()]
    by_id = {l["id"]: l for l in lines}
    check("MCP initialize", by_id[1]["result"]["serverInfo"]["name"] == "v3-localnet")
    check("MCP tools/list 22", len(by_id[2]["result"]["tools"]) == 22)
    check("MCP publish", "error" not in by_id[3])
    search_out = json.loads(by_id[4]["result"]["content"][0]["text"])
    check("MCP 城市检索命中", search_out["count"] == 1)

    print("== 14. dispatch / 工具规格 ==")
    proto._NODE = Node(home=str(tmp / "D"))
    check("dispatch id_get", proto.dispatch("id_get", {})["did"].startswith("did:v3:"))
    check("dispatch 发布+检索", proto.dispatch("publish", {
        "title": "dispatch 测试", "content": "dispatch 内容", "city": "保定", "category": "event",
        "listing_type": "event"})["ok"])
    check("dispatch search", proto.dispatch("search", {"city": "保定"})["count"] == 1)
    check("dispatch reputation", proto.dispatch("reputation", {})["reputation"] >= 2)
    check("工具规格与分发一致", len(proto.TOOL_SPECS) == 22)
    proto._NODE = None

    print("== 15. 多链钱包注册表（只存地址） ==")
    from . import wallets as wmod
    entries = wmod.load()
    check("默认四个钱包", len(entries) == 4)
    check("三个 TRON + 一个 EVM", sum(1 for e in entries if e["chain"] == "tron") == 3 and
          sum(1 for e in entries if e["chain"] == "evm") == 1)
    for e in entries:
        check(f"地址校验 {e['label']}", wmod.validate(e["address"])["chain"] == e["chain"])
    check("EVM 校验仍支持", wmod.validate("0x88b2919d98334efe979a17284b623ff7ef8f1221")["address"] ==
          "0x88B2919d98334efE979a17284B623ff7ef8F1221")
    bad = entries[0]["address"][:-1] + ("2" if entries[0]["address"][-1] != "2" else "3")
    raises("TRON 校验和拒绝", lambda: wmod.validate(bad))
    raises("非法地址拒绝", lambda: wmod.validate("0x123"))
    raises("重复登记拒绝", lambda: wmod.add(str(tmp / "W2"), "binance", entries[0]["address"]), "已登记")
    added = wmod.add(str(tmp / "W2"), "extra", "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
    check("新地址登记并归一化", added["chain"] == "evm" and added["address"].startswith("0x7E5F"))
    check("节点注册表独立", len(wmod.load(str(tmp / "W2"))) == 5)

    print(f"\n==== v3 回归结果: {PASS} passed / {FAIL} failed ====")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
