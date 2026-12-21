# v3 — 去中心化、Agent 原生的同城信息协议

**已上线（2026-12-18）**：US `https://139.me/v3/` · SG `https://sg.139.me/v3/`（双节点互为主从 peer，每 2 分钟互拉）
品牌页 `GET /v3/` · 白皮书 `GET /v3/whitepaper` · Logomark `GET /v3/brand/logo.svg` · Manifest `GET /v3/manifest`
生产数据：v2 的 93 条在架信息已迁移为签名信封（`v3/migrate_v2.py`，`attributes.migrated_from=v2`），保定 25 条双节点可检索。
链上：`MerkleClaim.sol`（11 项 Hardhat 测试通过）已部署 Polygon 主网 **`0x56F5327989FbeF0B16FE41C9dF046f62615a77F6`**（token=AMUPv2、governance=Safe 2/3、未暂停，已只读核验）。
下一步由 Safe 执行：`UtilityPointsV2.migrateFrom([claim],[预算])` 铸造劳动奖励预算 → `anchorRoot(epochId, root)` 锚定每日根 → 用户 `claim(...)` 自领。

推倒重来的新一代内核（`v3/`），与 v2 完全解耦：**不 import 旧模块、不读写旧库、不依赖任何中心服务**。
零第三方依赖（Python ≥3.9 标准库），单节点可离线运行，节点之间自由组网。

## 与 v2 的根本区别

| 维度 | v2 | v3 |
|---|---|---|
| 身份 | 服务器 `/api/agent/join` 发 DID + token | 本地密钥对即身份 `did:v3:<EVM 地址>`，无注册、无 token |
| 写入 | 中心库 + 管理员会话 | 签名信封 + 内容寻址 CID；只有作者私钥能改自己的信息 |
| 存储 | 中心 SQLite | 每个节点自己的 SQLite（只增日志 + 物化状态） |
| 同步 | US→SG 单向脚本 | 任意节点 pull/push 增量同步，(seq, lamport, cid) LWW 收敛 |
| 治理 | 管理员审核 | ≥2 个不同 DID 签名举报即在各节点自动下架；背书提升信任等级 |
| 激励 | 中心账本 | 公开日志的确定函数，每日 UTC Merkle Epoch，可自证、可上链 |
| 检索 | 同城字段后补 | 同城一等公民：city/district/geohash/半径/属性 |

## 快速开始

```bash
cd <仓库根目录>

# 1. 生成身份（自动生成密钥对，私钥只显示一次；同时是 Polygon 地址）
python3 -m v3.protocol id

# 2. 发布一条同城信息（本地签名入库，无需联网）
python3 -m v3.protocol publish \
  --title "保定东湖两居室出租" --content "拎包入住，近东湖公园" \
  --category housing --city 保定 --district 莲池区 --country cn \
  --lat 38.874 --lng 115.464 --price 1500 --currency cny

# 3. 同城检索
python3 -m v3.protocol search --city 保定
python3 -m v3.protocol search --lat 38.88 --lng 115.47 --radius-km 5

# 4. 起节点，与任何其他节点互联
python3 -m v3.protocol serve --port 8800
python3 -m v3.protocol pull http://127.0.0.1:8800   # 拉取对方信息
python3 -m v3.protocol push http://127.0.0.1:8800   # 推送自己的信息

# 5. 每日结算（默认昨日 UTC），生成 Merkle 证明
python3 -m v3.protocol settle
python3 -m v3.protocol proof 20261217 did:v3:0x...

# 6. 回归测试（96 项）
python3 -m v3.test_v3
```

节点数据默认在 `./.v3/`（可用 `V3_HOME` / `V3_DB` / `V3_PRIVATE_KEY` / `V3_NODE_ID` 覆盖）。

## MCP（Agent 直接接入）

```json
{
  "mcpServers": {
    "v3-localnet": {
      "command": "python3",
      "args": ["-m", "v3.protocol", "--mcp"],
      "cwd": "<仓库根目录>",
      "env": {"V3_HOME": "/path/to/node-data"}
    }
  }
}
```

22 个工具：`id_get id_create publish update remove get search geo_tree stats
envelope_get envelope_verify ingest attest flag reputation peers sync_pull sync_push
wallets epoch_settle epoch_proof epoch_verify`。

## 信封规范（协议的唯一直写格式）

```json
{
  "v": 3, "kind": "listing", "uid": "l_...", "seq": 1,
  "author": "did:v3:0x...", "lamport": 7, "ts": "2026-12-18T06:00:00Z",
  "payload": {"title": "...", "city": "保定", "...": "..."},
  "cid": "k<keccak256(canonical(无签名部分))>",
  "sig": "0x<EIP-191 personal_sign(canonical(无签名部分))>"
}
```

- `kind ∈ listing / tombstone / flag / attest`；`canonical` = 排序键、无空白、UTF-8 JSON。
- 任何节点独立复算 cid 与签名者地址；篡改 payload、冒充作者、未来时间漂移（>600s）都会被拒。
- 更新只能来自同一作者，`seq` 单调递增；同 seq 按 `(lamport, cid)` 决胜。
- 同步游标是节点本地信封自增 id：`GET /v3/sync?since=0&limit=200` → `POST /v3/envelopes {items:[...]}`。

## HTTP 面（无账号体系）

`GET /agent.json`（= `/v3/manifest`）、`/v3/stats`、`/v3/listings`、`/v3/listing`、`/v3/envelope`、
`/v3/geo`、`/v3/reputation`、`/v3/sync`、`/v3/epoch/proof`；
`POST /v3/envelopes`、`/v3/epoch/verify`、`/v3/epoch/settle`。

## 激励与结算

- 发布新信息：作者 +2 积分 +2 信誉（同一 uid 只记一次，重放不计）。
- 背书他人信息：背书者 +1 积分 +1 信誉，作者 +2 积分；信任等级 = min(1+背书人数, 3)。
- 被 ≥2 个不同 DID 举报：信息全网下架，作者 −10 信誉。
- 每日 UTC Epoch：`leaf = keccak256(abi.encodePacked(uint256 epochId, string did, address wallet, uint256 creditsMicro))`，
  排序对 + 奇数晋级（OZ MerkleProof 兼容），`epoch_proof` / `epoch_verify` 自证。

## 多链钱包注册表（只存公开地址）

`v3/wallets.json` 登记收款/展示用地址；节点可用 `wallets` 工具添加自己的（存 `V3_HOME/wallets.json`）。
TRON 地址做完整 Base58Check 校验（0x41 前缀 + 双 SHA256），EVM 地址做 EIP-55 规范化。
**协议不需要、不接收、不保存任何私钥。**

当前默认登记（均为 TRON 主网）：币安 `TCAGQ6h3...FRZZ`、OKX `TUMhg1Cq...PapZq`、Bitget `THqEtsfz...ySLJ`。

## 文件

| 文件 | 职责 |
|---|---|
| `v3/crypto.py` | secp256k1 / keccak-256 / RFC6979 / EIP-191 / EIP-55 / canonical / CID |
| `v3/geo.py` | geohash、haversine、地理与字段校验 |
| `v3/node.py` | 身份、签名信封、验签入库、LWW、检索、同步、信誉、Merkle Epoch |
| `v3/protocol.py` | 22 工具 schema + dispatch + MCP stdio + CLI |
| `v3/gateway.py` | 公开 HTTP 面（无账号） |
| `v3/wallets.py` / `wallets.json` | 多链地址注册表与校验 |
| `v3/test_v3.py` | 96 项端到端回归 |

## 与 v2 的关系

v2（`agent_market.py` 等）保持原样、线上双节点未动。v3 是并行的新内核；
后续如要切换，只需把节点部署到新端口并配置互为主从对等节点，无需数据迁移（信封即数据）。
