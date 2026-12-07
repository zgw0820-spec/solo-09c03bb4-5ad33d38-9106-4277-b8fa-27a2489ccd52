# NetFlow v9 接口流量核对（缺数 vs 低负载）

网管把交换机上报的 NetFlow v9 记录用来核对接口流量。扩容前需要区分两件事：

- **负载真的低**：序号连续、模板可用、字节如实累计；
- **采集在缺数**：UDP 丢包/乱序、模板未到或缺口封存后旧模板不可信，导致部分包**未计量**。

本项目用 Python 接收**真实 NetFlow v9 UDP 报文**，按 `(发送方 IP, NetFlow v9 Source ID)` 分路，按包序去重/重排/解码，维护每路的补包时限、暂存上限、缺口封存与四类包号清单，并通过 FastAPI 输出各接口**已确认字节数**和待补/已封存/主动丢弃/缺模板未计量的包号；同时内置可通过 HTTP API 触发的**真实 UDP 乱序、重复、丢包样例发送器**和 CLI。

针对采集机长期运行、暂时停报的交换机仍占完整内存账本的问题，本项目还实现了**可配置的常驻账本数上限 + 空闲分路转存磁盘**：超限时把“没有待补、没有暂存包”的最久未活动分路完整序列化到磁盘并释放内存账本；续报时按 FIFO 载入并**沿用原模板、序号账本与累计字节**；慢盘读写期间其他驻留分路照常收包，同一路在转存/载入窗口内的报文、配置与重置按接收顺序交给原逻辑；写失败或无可转存路时保留原账、允许暂时超限并上报原因。转存仅在本次进程内有效。

## 1. 语义契约（实现与之一致）

每一路 `(sender_ip, source_id)` 独立维护序号账本：

1. **分路**：UDP 对端 IP + v9 头 `Source ID`（偏移 16 的 u32）。不同交换机/不同 Source ID 互不影响。
2. **先等模板**：每路第一个可解码的模板用于解码数据；模板从**所在包**起生效——同一包内先吸收 Template Flowset，再解码 Data Flowset。普通模板支持 `INPUT_SNMP`(type=10，入接口) 与 `IN_BYTES`(type=0，入站字节)，字段宽度任意（2/4/8 字节均可），模板中附带其他字段也能解析。
3. **去重**：同一序号的后续数据报视为重复，只计一次，重复序号记入 `duplicate_sequences`。
4. **按序解码**：只有 `next_seq` 对应的包才解码入账；超前到达的包进入有界暂存缓存，序号连续后按序释放。
5. **缺号等待与封存**：发现缺口后启动该路 `gap_timeout_seconds` 时限；到期把窗口内从未到达的序号记入 `sealed_sequences`（**封存**），随后释放整段缓存。封存是终态：
   - 封存后才到达的该序号包记入 `late_sequences`，**不补算**字节；
   - 封存后的数据只接受**出生包序号排在封存边界之后**的模板（`template.birth_seq > seal_boundary`）。仍引用缺口前模板的数据包记入 `unmetered_sequences`，原因 `template_before_sealed_gap`；
   - 完全找不到模板 ID 的包记 `no_template_for_id_<id>`；模板缺 10/0 字段、解码失败等也进同一清单并带原因。
6. **缓存上限两种策略**（每路可配 `max_buffer_packets` 与 `on_buffer_full`）：
   - `seal_early`（默认）：缓存满时立即封存当前缺口并释放积压，触发包随后入序；
   - `drop_excess`：缓存满时把新到的超额包直接丢弃，序号记入 `dropped_sequences`。
7. **不处理**设备重启（序号基线取该路首个收到的序号）与 32 位序号回绕。

> 为什么有“缺口后只认缺口之后的模板”这条保守规则：NetFlow v9 模板会周期重发且 Template ID 可能被重定义；丢包恰好可能丢掉携带新模板的包。若沿用缺口前的旧模板解码缺口后数据，可能把字段布局对不上的记录误算成字节。因此封存后要求看到缺口之后的模板才继续计量，其余包明确列入“因缺模板未计量”，让“低负载”和“缺数”在 API 里可分开核对。样例 `loss`（旧模板）与 `loss_refresh`（缺口后重发模板）对照演示这一点。

## 2. 目录结构

```
/workspace
├── app/
│   ├── netflow9.py    # NetFlow v9 编解码（真实报文解析 + 样例编码）
│   ├── lanes.py       # 分路状态机：去重/重排/超时封存/缓存策略/记账/账本聚合
│   ├── spill.py       # 常驻上限、转存磁盘序列化、慢盘线程 I/O、逐路 FIFO 协调
│   ├── receiver.py    # asyncio UDP 监听 + 缺口超时扫描 + 上限驱逐任务
│   ├── simulator.py    # 9 种乱序/重复/丢包场景的真实 UDP 发送器
│   ├── api.py         # FastAPI：查询、配置、场景触发、转存/载入/驱逐
│   ├── config.py      # 环境变量配置（含常驻上限与转存目录/故障注入）
│   └── main.py        # 入口 python -m app.main（HTTP+UDP 同进程）
├── scripts/
│   ├── send_samples.py  # CLI 样例发送（可指向任意采集器）
│   ├── e2e_check.py     # 启动真实服务 + HTTP/真实 UDP 的 48 项自检
│   └── spill_check.py   # 转存续报/慢写并发收包与重置/写失败的 31 项端到端自检
├── tests/
│   ├── test_netflow9.py  # 编解码单测（5）
│   ├── test_lanes.py     # 状态机单测（10，假时钟）
│   └── test_spill.py     # 转存/载入/并发顺序/故障单测（12，临时目录+asyncio）
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## 3. 快速启动

### 方式 A：Docker Compose（交付方式）

```bash
docker compose up -d --build
# 查看状态/日志
docker compose ps
docker compose logs -f netflow-collector
```

- HTTP/FastAPI：`http://localhost:8000`（交互式文档 `http://localhost:8000/docs`）
- NetFlow v9 UDP：`localhost:9995/udp`（compose 已发布 `9995:9995/udp`）

容器内 API 触发样例时默认向 `127.0.0.1:9995` 发包，即发给同进程的 UDP 监听，因此一条命令即可端到端演示：

```bash
curl -s -X POST http://localhost:8000/api/simulate/scenario \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"loss_refresh"}' | python3 -m json.tool
```

也可以用一次性 `sample-sender` profile 在同一 compose 网络里发样例：

```bash
docker compose --profile samples up sample-sender
# 或在采集器容器内执行 CLI（可换场景/目标）
docker compose exec netflow-collector \
  python scripts/send_samples.py --scenario mixed \
  --target-host 127.0.0.1 --target-port 9995 --api-base http://127.0.0.1:8000
```

真实交换机接入：把交换机的 NetFlow v9 导出目标指向运行本服务的主机 UDP `9995`（Docker 部署时即宿主机映射端口），模板包含 `INPUT_SNMP` 与 `IN_BYTES` 即可；无需任何额外配置，服务会按源 IP + Source ID 自动建路。

### 方式 B：本机直接运行（无 Docker 时）

需要 Python 3.11+：

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m app.main
# 默认监听 0.0.0.0:8000 (HTTP) 与 0.0.0.0:9995 (UDP)
```

## 4. HTTP API

所有响应均为 JSON。核心查询：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 健康检查、监听地址、**实际常驻/转存/不可用路数**、报文/解析错误计数 |
| GET | `/api/config` | 默认补包时限/缓存上限/策略 + 常驻上限与转存配置 |
| PUT | `/api/lanes/config` | 按 `{sender_ip, source_id}` 设置每路参数（路不存在会预建；转存路会先按 FIFO 载入再改） |
| GET | `/api/lanes` | **全部分路**完整快照（常驻实时 + 转存时缓存快照，带 `residency` 标签与计数） |
| GET | `/api/lanes/{sender_ip}/{source_id}` | 单路快照；**查转存路只读缓存、不触发载入**；读失败返回 503 且标记 unavailable |
| DELETE | `/api/lanes/{sender_ip}/{source_id}` | 删除/重置一路（含转存文件；转存/载入窗口内也按顺序生效） |
| POST | `/api/reset` | 清空全部路（body 可指定单路） |
| GET | `/api/interfaces` | 各车道各接口 `confirmed_bytes` 及按 if_index 汇总（含转存路缓存账，**不批量载回**） |
| GET | `/api/interfaces/{if_index}` | 某接口跨车道汇总与明细 |
| GET | `/api/lists` | 待补/已封存/主动丢弃/缺模板未计量（另含重复、迟到）包号，带车道归属与常驻状态 |
| GET | `/api/state` | 上述全部状态的聚合（global 含常驻/转存计数与 spill 状态） |
| GET | `/api/spill/status` | 转存子系统状态：目录、上限、计数、统计、每路 phase（spilling/loading/spilled/unavailable） |
| POST | `/api/spill/evict` | 立即按上限驱逐（body 可带 `max_resident_lanes` 运行时改上限），返回每路成功/失败/跳过原因 |
| POST | `/api/lanes/{sender_ip}/{source_id}/spill` | 手工转存一路；不可转存 409、写失败 507、已转存幂等 |
| POST | `/api/lanes/{sender_ip}/{source_id}/load` | 显式把转存路载回常驻（续报报文会自动触发，通常无需调用） |
| GET | `/api/simulate/scenarios` | 场景目录与预期 |
| POST | `/api/simulate/scenario` | **实发真实 UDP 样例**并等待结局，返回发送清单 + 车道快照 |

### 4.1 设置某一路的补包时限与暂存上限

```bash
curl -s -X PUT http://localhost:8000/api/lanes/config \
  -H 'Content-Type: application/json' \
  -d '{
    "sender_ip": "10.0.0.1",
    "source_id": 1001,
    "gap_timeout_seconds": 1.5,
    "max_buffer_packets": 32,
    "on_buffer_full": "seal_early"
  }'
```

- `gap_timeout_seconds`：发现缺号后等待补包的时限（秒，0.05–86400）。
- `max_buffer_packets`：乱序暂存包数上限（1–100000）。
- `on_buffer_full`：`seal_early`（提前封存）或 `drop_excess`（丢超额包并记序号）。

### 4.2 查询各接口已确认字节数

```bash
curl -s http://localhost:8000/api/interfaces | python3 -m json.tool
```

实测（连续跑过 loss / loss_refresh / duplicate / buffer_full_drop 四个场景后的全局汇总）：

```json
{
  "interfaces": [
    {"sender_ip": "127.0.0.1", "source_id": 334681, "if_index": 10,
     "confirmed_bytes": 1000, "record_count": 1, "packet_count": 1},
    {"sender_ip": "127.0.0.1", "source_id": 138093, "if_index": 10,
     "confirmed_bytes": 3000, "record_count": 3, "packet_count": 3},
    {"sender_ip": "127.0.0.1", "source_id": 434647, "if_index": 10,
     "confirmed_bytes": 4000, "record_count": 4, "packet_count": 4},
    {"sender_ip": "127.0.0.1", "source_id": 60624, "if_index": 10,
     "confirmed_bytes": 1000, "record_count": 1, "packet_count": 1}
  ],
  "total_confirmed_bytes_by_if_index": {"10": 9000}
}
```

### 4.3 四类包号清单

```bash
curl -s http://localhost:8000/api/lists | python3 -m json.tool
```

实测合并视图（每个条目带 `sender_ip/source_id/seq` 归属）：

```json
{
  "merged": {
    "pending_sequences":        [{"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 3}],
    "sealed_sequences":         [{"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 3},
                                 {"sender_ip": "127.0.0.1", "source_id": 138093, "seq": 3}],
    "dropped_sequences":        [{"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 7},
                                 {"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 8}],
    "unmetered_sequences":      [{"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 4},
                                 {"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 5},
                                 {"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 6}],
    "duplicate_sequences":     [{"sender_ip": "127.0.0.1", "source_id": 434647, "seq": 2}],
    "late_sequences": []
  }
}
```

单路快照里还带有 `unmetered_reasons`、`sealed_ranges`、`seal_boundary`、`templates[].birth_seq`、`counters` 与最近事件，便于核对判定依据。

### 4.4 通过 API 实发乱序 / 重复 / 丢包样例

`POST /api/simulate/scenario` 请求体：

```json
{
  "scenario": "loss",
  "target_host": "127.0.0.1",
  "target_port": 9995,
  "source_id": null,
  "if_index": 10,
  "byte_size": 1000,
  "gap_timeout_seconds": 0.7,
  "max_buffer_packets": 64,
  "on_buffer_full": "seal_early",
  "settle": true,
  "settle_timeout_seconds": 8
}
```

- `source_id` 缺省随机，保证每次演示是隔离的新车道；想复现同一车道可固定。
- 接口会先用场景配置（或请求覆盖值）预建车道，再在工作线程里用标准 UDP socket 发送**合法 NetFlow v9 报文**（含 20 字节 v9 头、Template/Data Flowset、4 字节对齐），最后轮询车道状态直到结局并返回 `settled`、`settle_elapsed_seconds`、发送步清单、预期值与最终车道快照。

场景目录（`GET /api/simulate/scenarios`）：

| scenario | 发送序列要点 | 实测结局（byte_size=1000, if=10） |
| --- | --- | --- |
| `ordered` | T1 + 数据 2–6 顺序 | 确认 5000；四个清单全空 |
| `duplicate` | T1、D2 发两次、D3–D5 | 确认 4000（D2 只计一次）；`duplicate=[2]` |
| `reorder` | 发送 1,3,4,5,6，0.8s 后补发 2（时限 3s） | 确认 5000；无封存/待补 |
| `loss` | T1、D2，**丢 3**，D4–D6 用旧模板；时限 0.7s | `sealed=[3]`；`unmetered=[4,5,6]`（`template_before_sealed_gap`）；确认 **1000** |
| `loss_refresh` | 丢 3；seq=4 缺口后重发同一模板；D5/D6 | `sealed=[3]`；无未计量；确认 **3000**（seq2/5/6）；模板 `birth_seq=4` |
| `missing_template` | 首包 D1 无模板，T2 后 D3 | `unmetered=[1]`（`no_template_for_id_256`）；确认 1000 |
| `buffer_full_drop` | 上限 3 + `drop_excess`：4/5/6 占缓存，7/8 超额 | `dropped=[7,8]`；`pending=[3]`；缓存 3；确认 1000 |
| `buffer_full_seal` | 上限 3 + `seal_early`：D7 触发提前封存 | `sealed=[3]`；`unmetered=[4,5,6,7]`；确认 1000 |
| `mixed` | D2 重复、丢 3、D4 旧模板、T5 刷新、D6/D7 | `duplicate=[2]`、`sealed=[3]`、`unmetered=[4]`；确认 **3000** |

一次 `loss` 调用的真实返回摘要（本机实测，`settle_elapsed_seconds=0.706`）：

```json
{
  "scenario": "loss",
  "lane_key": {"sender_ip": "127.0.0.1", "source_id": 334681},
  "settled": true,
  "sent": {"datagrams_sent": 5},
  "expectations": {"confirmed_bytes": 1000, "sealed_sequences": [3],
                   "unmetered_sequences": [4, 5, 6], "dropped_sequences": []},
  "lane": {
    "sealed_sequences": [3],
    "unmetered_sequences": [4, 5, 6],
    "unmetered_reasons": {"4": "template_before_sealed_gap",
                          "5": "template_before_sealed_gap",
                          "6": "template_before_sealed_gap"},
    "interfaces": [{"if_index": 10, "confirmed_bytes": 1000, "record_count": 1}]
  }
}
```

CLI 用法（可从任意主机向采集器发真实报文）：

```bash
python scripts/send_samples.py --list
python scripts/send_samples.py --scenario loss_refresh \
  --target-host 127.0.0.1 --target-port 9995 \
  --api-base http://127.0.0.1:8000
```

### 4.5 常驻账本上限与转存磁盘（长期运行的内存卸载）

长期运行时，暂时停报的交换机并不会从 `(sender_ip, source_id)` 分路表中消失，每路完整账本（序号集合、暂存包、四类清单、模板、接口累计字节、事件）都一直占内存。新增的转存机制按以下契约工作（实现见 `app/spill.py`，协调逻辑挂在 `LaneManager.spill`）：

1. **可配置常驻上限**：`MAX_RESIDENT_LANES`（默认 `0` = 不自动驱逐，保持原有行为）。扫描任务每 `SWEEP_INTERVAL_MS` 周期调用一次 `POST /api/spill/evict` 等价逻辑；也可随时 `POST /api/spill/evict` 手工触发，body 里的 `max_resident_lanes` 可运行时改上限。
2. **挑选可转存的路**：常驻数超限时，只挑满足 `buffer 为空 且 无活动缺口等待`（即**没有暂存包、没有待补序号**）的路，按 `last_activity_at` 最久未活动优先（LRU），逐路转存直到不超限或没有候选。
3. **转存过程**：在事件循环线程上把整路账本序列化为一个自包含 JSON（配置、序号账本、`seen_seqs`、暂存包原始报文 base64、四类清单及集合、模板与 `birth_seq`、接口累计字节、封存边界、计数器、事件、查询快照），JSON 文本交给工作线程写**临时文件 + fsync + 原子 rename**；提交在循环线程上做 revision/对象代际 CAS，成功后才 `mgr.lanes.pop` 并在 `mgr.spilled` 留一条带缓存快照的记录，内存账本随即释放。
4. **失败与无候选**：没有满足条件的路时返回 `reason=no_spillable_lane` 并保留全部账（`retained_over_cap` 给出超出数）；磁盘写/提交失败返回 `status=write_failed` 与 OS 错误，**原账原样保留**，该 key 进入 2 秒失败冷却避免每 50ms 狂刷；接口返回 507，`/api/spill/status` 与 `/api/state` 持续上报原因。允许暂时超限。
5. **慢盘不阻塞其他路**：所有磁盘读写都在 `asyncio.to_thread` 工作线程；转存/载入期间事件循环照常处理 UDP 回调，其他驻留分路实时收包入账（`scripts/spill_check.py` 在 1200ms 慢写窗口内实测另一路字节即时增长）。
6. **同一路的顺序保证**：所有状态变更都在事件循环线程按调用先后执行——
   - 转存进行中，**原 Lane 对象仍在 `mgr.lanes`**，该路收到的报文、`PUT /api/lanes/config`、`DELETE`/`/api/reset` 全部走原来的同步逻辑；转存提交时发现账本 revision 前进就重新快照重写（最多 4 次），发现路已被重置/替换（对象身份或 generation 不符）就删除临时文件并以 `cancelled_reset` 收场，**旧账不会复活**；
   - 转存完成后该 key 只有磁盘记录与缓存快照；此时到达的报文（或配置/重置操作）进入该 key 的**逐路 FIFO 邮箱**，载入任务在工作线程读盘、重建 Lane（原始模板、`next_seq`/`seen_seqs`、累计字节、各类清单全部还原），随后在循环线程按邮箱顺序把报文/配置/重置依次交给原 `Lane.ingest` / `config.update` / 重置逻辑。
7. **续报沿用原账**：载入后继续使用原模板（含 `birth_seq` 与字段宽度）、原序号账本（`first_seq/next_seq/seen_seqs`）和累计字节，不会另开新账。读盘/解析失败时记录 `load_error`，该路在 API 中为 `residency=unavailable`（单路查询 503），后续报文只重试读盘、**绝不新建 Lane**。
8. **查询不改变常驻状态**：`GET /api/lanes`、`GET /api/lanes/{ip}/{sid}`、`/api/lists`、`/api/state` 对转存路直接返回转存时缓存的完整快照；`/api/interfaces` 把转存路的缓存接口账并入汇总（每条带 `residency` 标签），但**不会成批载回**。只有该路收到新报文、配置修改或显式 `POST .../load` 才会触发载入。
9. **仅本次进程内有效**：默认 `SPILL_DIR` 是系统临时目录下每进程唯一的 `run-<pid>-<uuid>` 目录，进程关闭时删除；显式配置的目录在启动时清除上一进程遗留的 `lane-*.json`/临时文件，且新进程的 `mgr.spilled` 初始为空、不会扫描自动载入。重启后仍与旧版本一样内存账归零；转存不是持久化/高可用方案。

快速手工演示（三个固定 Source ID 的隔离车道 + 慢写注入用于观察并发窗口）：

```bash
# 终端 1：小上限 + 慢写 + 独立转存目录
SPILL_DIR=/tmp/nf-spill-demo MAX_RESIDENT_LANES=2 \
SPILL_SLOW_WRITE_MS=800 python -m app.main
# 终端 2：用样例 API 实发真实 UDP 建立两条车道
curl -s -X POST http://127.0.0.1:8000/api/simulate/scenario -H 'Content-Type: application/json' \
  -d '{"scenario":"ordered","source_id":910001}' | python3 -m json.tool | head -40
curl -s -X POST http://127.0.0.1:8000/api/simulate/scenario -H 'Content-Type: application/json' \
  -d '{"scenario":"ordered","source_id":910002}' >/dev/null
# 第三条路使常驻数超过上限，扫描任务会把最旧的空闲路转存
curl -s -X POST http://127.0.0.1:8000/api/simulate/scenario -H 'Content-Type: application/json' \
  -d '{"scenario":"ordered","source_id":910003}' >/dev/null
curl -s http://127.0.0.1:8000/api/spill/status | python3 -m json.tool
# 给转存路补发 seq=7 的真实 UDP（可用 scripts/spill_check.py 中的编码器，
# 或直接跑自检脚本覆盖“转存后续报”），随后单路查询应显示 resident 且字节连续
```

一键端到端自检（自动拉起两个真实服务：慢写并发/续报/重置 + 不可写目录的写失败）：

```bash
/tmp/nfvenv/bin/python scripts/spill_check.py
# 实测：31/31 checks passed / ALL SPILL E2E CHECKS PASSED
```

写失败演示只需把 `SPILL_DIR` 指向一个**已存在的普通文件**（或设置 `SPILL_FAIL_WRITES=1`）：转存返回 `507 write_failed` 与 `FileExistsError`/注入错误，路仍在 `/api/lanes` 中且字节不变，`/api/spill/status` 的 `stats.spill_failed` 增长。

## 5. 环境变量

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `HTTP_HOST` / `HTTP_PORT` | `0.0.0.0` / `8000` | FastAPI 监听 |
| `UDP_HOST` / `UDP_PORT` | `0.0.0.0` / `9995` | NetFlow v9 UDP 监听 |
| `GAP_TIMEOUT_SECONDS` | `2.0` | 新建车道的默认补包时限 |
| `MAX_BUFFER_PACKETS` | `64` | 新建车道的默认暂存上限 |
| `BUFFER_FULL_POLICY` | `seal_early` | 默认缓存满策略（`seal_early`/`drop_excess`） |
| `SWEEP_INTERVAL_MS` | `50` | 超时扫描周期（同时驱动常驻上限驱逐） |
| `LIST_CAP` | `5000` | 各类清单单路最多保留的序号条数（超出置 `*_truncated`） |
| `MAX_RESIDENT_LANES` | `0` | 常驻账本数上限；`0` 表示不自动驱逐（手工转存接口仍可用） |
| `SPILL_DIR` | 空 | 转存 JSON 目录；空则用 `/tmp/netflow-v9-spill/run-<pid>-<uuid>/` 每进程唯一目录 |
| `SPILL_SLOW_WRITE_MS` | `0` | 故障/演练注入：每次转存写盘前睡眠毫秒数（用于慢写并发自测） |
| `SPILL_SLOW_READ_MS` | `0` | 故障/演练注入：每次载入读盘前睡眠毫秒数 |
| `SPILL_FAIL_WRITES` | `false` | 置 `1/true/yes` 时所有转存写失败（写失败演示/测试） |
| `SPILL_FAIL_READS` | `false` | 置 `1/true/yes` 时所有转存读失败（不可用路演示/测试） |

车道级参数优先于环境变量，通过 `PUT /api/lanes/config` 设置。`MAX_RESIDENT_LANES` 也可经 `POST /api/spill/evict` 的 body 临时覆盖。

## 6. 自测与实测结果

本仓库自带三层自动化自测，均在本机（Linux，Python 3.11.2，FastAPI 0.165.2 / uvicorn 0.56.0）真实运行通过：

```bash
# 1) 编解码 + 状态机 + 转存协调单测（假时钟/临时目录/asyncio，确定性覆盖）
python -m unittest discover -s tests -v
# 结果：Ran 27 tests ... OK（5 codec + 10 lanes + 12 spill）

# 2) 端到端：脚本自动拉起 python -m app.main（HTTP 18080 / UDP 19995），
#    通过 HTTP 触发全部 9 个真实 UDP 场景并逐项断言，再验证查询/配置/重置/CLI
python scripts/e2e_check.py
# 结果：48/48 checks passed / ALL E2E CHECKS PASSED

# 3) 转存专项端到端：自动拉起两个真实服务（18081/19996 慢写 1200ms；
#    18082/19997 指向不可写目录），覆盖转存后续报、慢写期间收包/配置/
#    其他路收包、慢写期间重置且旧账不复活、查询不改常驻状态、写失败保留原账
/tmp/nfvenv/bin/python scripts/spill_check.py
# 结果：31/31 checks passed / ALL SPILL E2E CHECKS PASSED
```

e2e 覆盖的关键流程包括：顺序累计与重复去重（字节不双计）、乱序在时限内齐套按序释放、超时封存 + 缺口前模板失效 + 迟到包不补算、缺口后模板刷新恢复计量、模板先于/晚于数据、缓存满两种策略、按 IP+Source ID 分路、`/api/interfaces`、`/api/lists`、`/api/state`、车道配置校验与删除、CLI 子进程发真实 UDP 并被服务确认。

`spill_check.py` 的 31 项断言实测要点（2026-12-07 本机运行）：

- 三条 `ordered` 固定 Source ID 车道各确认 5000；慢写窗口中对 K1 补发 seq=7/8（+2000）与 `PUT` 配置（`gap_timeout=4.5`），转存因账本在写期间前进而**自动重快照重写（attempts≥2）**，提交的缓存快照为 7000 字节、`next_seq=9`、配置 4.5、模板 256 `birth_seq=1`；
- 同一慢写窗口内向 K2 补发 seq=7，K2 即时变为 6000（证明磁盘 I/O 不阻塞其他驻留路）；
- 转存后多次调用 `/api/lanes`、单路查询、`/api/interfaces`、`/api/lists`、`/api/state`，常驻/转存计数不变、`stats.loaded=0`（查账不载入）；`/api/interfaces` 汇总含转存缓存账合计 18000（K1 7000 + K2 6000 + K3 5000）；
- 向已转存 K1 补发 seq=9 真实 UDP 后自动载入，回到 resident 且 **8000 字节、`next_seq=10`、`datagrams=9`、原模板 birth_seq=1**——同一本账延续；
- K3 慢写期间发 seq=7 后 `DELETE`：转存结局 `cancelled_reset`，无 `lane-...-910003.json`/临时文件发布，查询 404；随后同 key 用 seq=100 模板 + seq=101 数据重新上报，新车道 `first_seq=100/next_seq=102/confirmed_bytes=1234`，旧 5000/6000 字节未复活；
- 不可写 `SPILL_DIR`（普通文件）+ 上限 2 + 三条车道：`POST /api/spill/evict` 返回 `reason=write_failed`、失败方 K4、`retained_over_cap=1`、计数 resident=3/spilled=0 且带 OS 错误；手工转存 K4 返回 **507**；K4/K5/K6 仍 resident 且各 5000；两服务日志均无 Traceback。

另外手工在默认端口（8000/9995）启动服务，用 API/CLI 实发了 `loss`、`loss_refresh`、`duplicate`、`buffer_full_drop`、`mixed`，返回数字与上文表格一致；服务日志仅有预期的 `gap_sealed` WARNING 与转存事件 INFO，无 Traceback。

### 本次交付环境的限制（如实说明）

- 构建沙箱内**没有 Docker CLI / daemon**（仅有基础镜像自带的 `docker-init`），因此 `docker compose build/up` 未在本机实际执行；`docker-compose.yml` 已通过 PyYAML 解析校验（两个服务、`spill-ledgers` 命名卷、新环境变量与挂载均正确），Dockerfile 已增加 `/app/.spill-ledgers` 预建并 `chown` 给 uid 10001 的非 root 用户，使命名卷首挂即有写权限。应用本体已用与容器完全相同的入口 `python -m app.main` 在本机实测（含 `spill_check.py` 拉起的两个实例）。在有 Docker 的主机上执行 `docker compose up -d --build` 即可复现；compose 默认 `MAX_RESIDENT_LANES=12`、`SPILL_DIR=/app/.spill-ledgers`。
- 沙箱系统 Python 3.11.2 无 pip/venv，验证用的 FastAPI 环境是用独立 `uv` 二进制在 `/tmp/nfvenv` 创建（实测 fastapi 0.165.2 / uvicorn 0.56.0）；27 个单测用系统 `python3` 直接运行（仅标准库）。
- 未做真实交换机联调（环境无设备）；编解码按 RFC 3954 实现并对字段宽度/ flowset 长度做了防御式解析，样例报文是标准 v9 结构，可用 Wireshark 按 NetFlow v9 dissector 验证。

## 7. 设计边界与未完成项

- 按需求**不处理设备重启**（不识别 uptime 重置）和 **32 位序号回绕**；序号按单调递增处理，基线为每路首个收到的序号。
- 只针对“入接口 + 入站字节”的核对场景做计量；模板若不含 type 10/0，其数据包进入未计量清单并给出原因，不会猜测字段偏移。
- 单进程 asyncio（UDP 回调与 FastAPI 同事件循环），状态在内存；重启后清单与字节归零。新增的转存磁盘只是**进程内内存压力卸载**：文件按 `(sender_ip, source_id)` 存完整账本，续报/查询可在同进程内还原，但启动时清理旧文件、不自动载入，不提供跨重启持久化/多副本；若需持久化或长期留存，可在 `app/spill.py` 的存储层之外加数据库与水平分片（按 `(sender_ip, source_id)` 粘滞）。
- 转存只挑选无待补、无暂存包的空闲路；正在经历缺口等待/乱序暂存的路不会被自动驱逐（手工 `POST .../spill` 带安全检查，`force` 仅保留在内部接口）。慢盘期间通过 revision CAS + FIFO 邮箱保证同路顺序与不丢账，但极端情况下某路在每个写窗口都持续变异会在 4 次重快照后放弃转存并保留原账、上报 `retained_busy`。
- API 无鉴权/限流，面向内网网管核对场景；暴露到不可信网络前应加反代认证与网络策略。转存目录可能含接口流量明细，应放在受控磁盘并限制权限（容器内为非 root 用户所有）。
- 未实现 NetFlow v5/IPFIX、Options Template 解析（目前跳过）、模板撤销与模板字段的变长编码（长度 0/65535）。
- 清单序号在极端超大缺口时以 `sealed_ranges`/压缩区间表示，普通及样例规模均逐号列出。
