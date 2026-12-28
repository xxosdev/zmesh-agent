# 按射频进行 WSC 配网与分片接收 / Per-radio WSC onboarding and fragment handling

**先看结论：** 如果你收到四条同频配置，想知道哪条是主网，直接看下方「实机样本」。此补丁能重组消息，但没有厂商的启用状态时会拒绝歧义。若只想复现通用修复，先跑 `test_radio_m1`，无需路由器。

**Start here:** If you see four profiles on one band, see “Field sample” below. Reassembly preserves the complete message; ambiguous fronthauls are rejected without a selection policy. To reproduce the generic fix without a router, start with `test_radio_m1`.

| 阅读顺序 / Reading order | 源码入口 / Source | 观察点 / What to inspect |
|---|---|---|
| 1 | [main.c:139,531](../zmesh-agent/src/agent/zmesh_agent_main.c#L139) · `broadcast_onboarding_burst` | Search 顺序、重试 / Search order and retries |
| 2 | [core.c:1882](../zmesh-agent/src/agent/zmesh_agent_core.c#L1882) · `radio_m1` | 哪块射频被选中 / Selected radio |
| 3 | [1905.c:1318](../zmesh-agent/src/common/zmesh_1905.c#L1318) · `put_radio_caps` → [build_m1](../zmesh-agent/src/common/zmesh_1905.c#L1782) | RUID、操作类别和 RF 字段 / RUID, classes and RF field |
| 4 | [core.c:1937](../zmesh-agent/src/agent/zmesh_agent_core.c#L1937) · `collect_wsc` → `zmesh_agent_handle_cmdu` | 先重组，后扫描 TLV / Reassemble before scanning TLVs |
| 5 | [1905.c:2053](../zmesh-agent/src/common/zmesh_1905.c#L2053) · `zmesh_wsc_parse_m2_tlv` → [core.c:2117](../zmesh-agent/src/agent/zmesh_agent_core.c#L2117) | 单条认证、整批校验、后端返回值 / Authentication, batch validation, backend result |
| 6 | [test_zmesh_agent.c:976](../zmesh-agent/tests/test_zmesh_agent.c#L976) · `test_radio_m1` | 合成输入与断言 / Synthetic inputs and assertions |

### 读懂一次交换 / Reading one exchange

`A` = Agent，`C` = Controller，RUID = 射频标识 / radio identifier，MID = 消息编号 / message identifier，FID = 分片序号 / fragment identifier。下图为可成功的通用示例，字母代表不同的消息编号。/ This is a successful generic example. Letters denote illustrative message IDs.

```text
A -> C  0x0007 Search    MID a    2.4 GHz
A -> C  0x0007 Search    MID b    5 GHz
C -> A  0x0008 Response  MID b    TLV 0x10 = 01
A -> C  0x0009 M1        MID c    TLV 0x85 = RUID[1] + caps; WSC 0x103C = 02
C -> A  0x0008 Response  MID a    active M1: no second M1
C -> A  0x0009 M2        MID c    FID 0, last=0 -> buffer only
C -> A  0x0009 M2        MID c    FID 1, last=1 -> parse; one valid 5 GHz profile
A -> C  0x0007 Search    MID d    2.4 GHz still pending
C -> A  0x0008 Response  MID d    TLV 0x10 = 00
A -> C  0x0009 M1        MID e    TLV 0x85 = RUID[0] + caps; WSC 0x103C = 01
C -> A  0x0009 M2        MID e    FID 0, last=1 -> one valid 2.4 GHz profile
```

| 时点 / Checkpoint | `wsc_selected` | `wsc_pending` | `wsc_completed` Δ | `configured` |
|---|---:|---:|---:|---|
| 5 GHz M1 | `0x02` | `0x03` | 0 | false |
| 仅收到首片 / First fragment only | `0x02` | `0x03` | 0 | false |
| 5 GHz 后端成功 / Backend success | `0x02` | `0x01` | 1 | false |
| 2.4 GHz M1 | `0x01` | `0x01` | 1 | false |
| 两次后端均成功 / Both calls succeeded | `0x01` | `0x00` | 2 | true |

假定首次配网、数组下标 0/1 分别为 2.4/5 GHz。`wsc_selected` 和 `wsc_pending` 按**数组下标**置位；`intent.band_mask` 按**频段**置位。交换数组顺序后两者会不同。`wsc_selected` 在结束后仍可保留上次选择，判断会话是否活动要看 `wsc.active`。五秒是会话保护期；主循环定时重搜还要求距上次 Search 至少八秒。Renew (`0x000a`) 可另行触发 M1。分片间 MID 必须相同；通用实现未强制 M2 的 MID 等于 M1，仍会验证会话随机数。

This example assumes first onboarding with 2.4/5 GHz at array indices 0/1. `wsc_selected` and `wsc_pending` use **radio indices**; `intent.band_mask` uses **bands**. Reversing the array exposes the distinction. The last selection may persist; check `wsc.active` for session state. The five-second guard and the main loop's minimum eight-second periodic Search interval are separate. Renew (`0x000a`) can trigger M1 separately. Fragment MIDs must agree with each other. The generic implementation does not require M2 to echo M1's MID; it verifies the session nonce.

### 实机样本 / Field sample

以下仅保留报文结构、长度和角色。/ Only structure, lengths and roles are retained.

| 实验 / Trial | 观察 / Observation | 能得出的结论 / Interpretation |
|---|---|---|
| 仅改射频 / Radio selection alone | 每频段 4 × 1024 字节全零 `0x11` / Four zero-filled WSC TLVs per band | 两个 M1 已发出，无可验证 M2 / Both M1s sent; no verifiable M2 |
| 补充 M1 属性并调整厂商信息 / Expanded M1 and vendor information | 5 GHz: FID 0 → `672 + 656`, FID 1 → `656 + 656`, FID 2 → no WSC; 2.4 GHz: `656 × 4` | 同时改变多项，未隔离单个必要属性 / Multiple variables changed; no single required attribute established |
| 本机额外查询 / Additional device-specific query | `GetSSIDConf`: index 0 on, 1 off, 2 off, 3 on + hidden | 启用状态来自独立查询 / Enable state came from a separate query |

| WSC 顺序 / Ordinal | Multi-AP | 实机角色 / Observed role | 通用补丁与本机版的区别 / Generic vs. device-specific |
|---|---|---|---|
| 1 | `0x20` | 主前传 / Primary fronthaul | 本机用索引 0 与启用状态复核 / Local adapter checks index 0 and enabled state |
| 2, 3 | `0x20` | 关闭的前传 / Disabled fronthauls | 角色位无法区分是否启用 / Role bits alone cannot identify disabled profiles |
| 4 | `0x40` | 纯回程 / Backhaul only | 两版都不用于主网 / Neither uses it as the primary WLAN |

`0x11` 是 WSC TLV，`0x82` 是 Radio Identifier，`0x85` 是 Radio Basic Capabilities。`0x20/0x40` 是 Multi-AP 角色位，不能与认证字段中的数值混读。**不要把索引 0 写成跨厂商默认规则。** 这个样本在通用版会因同频冲突被拒绝。实机适配版额外核实了启用状态，最终双频成功；直接运行此 PR 不保证得到同一结果。

`0x11` is the WSC TLV, `0x82` the Radio Identifier and `0x85` the Radio Basic Capabilities. Multi-AP role bits `0x20/0x40` have a different meaning from authentication values. **Do not generalize index 0 across vendors.** The generic code rejects this sample for overlapping bands. The device-specific build checked enable state separately and completed both bands. This PR alone does not guarantee that outcome.

### 定位失败位置 / Locating a failure

```sh
# OpenWrt, read only. Adapt the bridge and work directory locally.
tcpdump -ni br-lan -s0 -c 30 'ether proto 0x893a'
for key in controller_pinned configured wsc_completed intents_applied; do
    printf '%s: ' "$key"
    jsonfilter -i /tmp/zmesh-agent/status.json -e "@.$key"
done
```

| 表现 / Symptom | 下一步 / Next check |
|---|---|
| 发现成功但选错频段 / Discovery works, wrong band | 对比 `0x10`、`0x85` 的前六字节和 `0x103C`；5 GHz 分别是 `01`、目标 RUID、`02` / Compare these fields; 5 GHz expects `01`, selected RUID, `02` |
| 首片返回 OK，计数未变 / First fragment returns OK with no progress | `cmdu_len=0` 表示等待后续片；检查 FID 连续和末片标志 / Zero length means pending; check consecutive FIDs and the last flag |
| 完整报文仍无应用 / Complete message, no apply | 依次检查来源、时限、认证、角色、频段重叠。只记录错误码、片号和长度 / Check peer, deadline, authentication, role and overlap; log only codes, FIDs and lengths |
| 计数增加但未完成 / Count increases, still unconfigured | 看待处理射频和第二次后端返回值；计数按成功的配置条目累加 / Check pending radios and the next backend result; the counter tracks successful profiles |

`tcpdump` 上述命令只确认有 1905 流量。字段级检查请在隔离环境用 Wireshark 查看 `eth.type == 0x893a`，只分享脱敏后的字段表。`wsc_pending` 等内部字段需要在测试或调试器中查看。/ The command above only confirms 1905 traffic. For field-level inspection, use `eth.type == 0x893a` in Wireshark in an isolated lab and share only redacted field tables. Internal fields such as `wsc_pending` require the test harness or a debugger.

## 中文

### 现象与复现

使用两块主射频（2.4 GHz 和 5 GHz）及有线回程，让控制器分别响应两个频段的 AP-Autoconfiguration Search。基线版本的 Response 和 Renew 路径都取第一块射频。即使另一频段先收到响应，M1 仍会带固定操作类别 81、固定功率和双频 RF 标志。五秒内第二个响应会被忽略，以保护正在进行的会话。

另一个独立问题是接收方逐帧处理 WSC。实测某商用控制器在一次回复中使用三个分片、四个 WSC TLV，末片没有 WSC TLV。射频标识可能晚于首条凭据到达。逐帧处理会漏掉后续信息；连续应用同频的多条前传凭据还可能让最后一条覆盖主网。

### 处理流程

1. `zmesh_agent_main.c` 轮换 Search 的起点，跳过已完成或辅助射频。`zmesh_agent_core.c` 在多射频情况下按响应频段选择候选，保留单个活动会话和五秒保护期。超时后下一轮优先从下一块射频开始。单射频保留兼容路径。
2. `zmesh_1905.c` 让 M1 与 AP Capability Report 共用射频能力编码器，使用相同的 RUID、操作类别、带宽和功率数据。补充设备类型、设备名称、配置方法、WPS 状态等属性。原有 M1 API 继续可用。能力数据来自后端，缺省功率仍为估计值。
3. `collect_wsc()` 只为当前绑定控制器的活动会话重组 WSC。按顺序接收，检查消息头、MID 一致性、片号、容量和结束标记。上限为每个 Agent 上下文 8192 字节、16 片；不缓存乱序片。完整消息再交给原有解析器。其他 CMDU 类型不走该路径。
4. M2 保留原有会话随机数、Authenticator 和 Key Wrap Authenticator 校验。显式检查认证、加密和密钥字段。开放配置必须明确声明，损坏的受保护配置不能降级为开放网络。跳过纯回程与拆除条目。对一次消息中最多三个互不重叠的前传频段先校验，再调用后端。出现同频歧义或后续条目损坏时，整批拒绝。
5. 后端成功后才记录意图与 `wsc_completed`。仍有待配置射频时继续 Search。兼容以控制器地址标识共享配置的旧注册器。不同频段的后端调用仍然依次执行，第二次写入失败时不会自动撤销第一次写入。

### 验证与限制

从仓库根目录运行下方命令。默认套件需要可用的 sanitizer；第二条为本次在缺少 Clang ASan 运行库的环境中使用的替代命令。检查新增的 `test_radio_m1`、现有的 Renew、控制器绑定、分频 M2、QWRT 端到端和裁剪 WSC 测试。

```sh
make -C zmesh-agent -f Makefile.standalone clean all
# Alternative used for the reported native run:
make -C zmesh-agent -f Makefile.standalone clean all CC=clang SAN_FLAGS=-Wno-error=frame-larger-than
```

本次原生套件输出 53 行 PASS，另通过 AArch64 musl 编译（保留 1536 字节栈帧检查）。新增测试让 5 GHz 先响应，检查射频能力、跳过辅助射频、同频冲突、损坏的末条记录、跨 TLV 分片、缺片、异源及 MID 不一致。失败用例不能增加应用计数。

实机复核可在隔离测试网络抓取 EtherType `0x893a`，按方向、MID、FID 和末片标志对齐 `0x0007/08/09/0a`，观察两个频段的 M1 和后端计数。不要公开抓包、凭据或设备标识。实机实验使用了额外的厂商适配，包含设备标识和对启用槽位的查询。该适配未提交。通用版遇到同频多前传会拒绝猜测主网。后端按频段应用，同频多射频不能独立分配不同凭据。6 GHz 沿用兼容 RF 字段，未在硬件验证。回退时恢复原 Agent 包；已经应用的无线配置须另行恢复。

## English

### Symptoms and reproduction

Use a wired agent with primary 2.4 and 5 GHz radios. Have the controller respond to both AP-Autoconfiguration Searches. The original Response and Renew paths both select the first radio. Even when the other band responds first, M1 carries a fixed operating class of 81, a fixed power and a dual-band RF field. The five-second guard suppresses the next response to preserve the active session.

Independently, processing one frame at a time loses context. One commercial controller returned four WSC TLVs across three fragments, with no WSC TLV in the last fragment. The radio identifier can arrive after the first credential. Applying each same-band fronthaul in order can also overwrite the primary WLAN with the last entry.

### Processing sequence

1. `zmesh_agent_main.c` rotates the search order and skips completed and auxiliary radios. On multi-radio units `zmesh_agent_core.c` selects a candidate for the advertised band. One session remains active for up to five seconds. The next search starts at the next radio after a timeout. Single-radio compatibility is retained.
2. In `zmesh_1905.c`, M1 and the AP Capability Report share an encoder for the RUID, operating classes, bandwidth and power. M1 includes additional attributes such as device type, device name, configuration methods and WPS state. The existing M1 API remains available. Capability accuracy depends on the backend; default power is still an estimate.
3. `collect_wsc()` reassembles WSC only for an active session with the pinned controller. It checks fragment order, header and MID consistency, capacity and end-of-message placement. Each agent context reserves 8192 bytes for up to 16 in-order fragments. Only complete messages reach the existing parser. Other CMDU types are unaffected.
4. M2 retains the existing nonce, Authenticator and Key Wrap Authenticator checks. Authentication, encryption and key fields are checked explicitly. Open networks require an explicit declaration. Backhaul-only and teardown entries are skipped. The agent validates up to three non-overlapping fronthaul band profiles before calling the backend. A conflicting band or a malformed later entry rejects the batch.
5. A successful backend call records the intent and increments `wsc_completed`. Searches continue while radios remain pending. Legacy registrars using the controller address for a shared profile remain supported. Backend calls are sequential; failure of a later call does not roll back an earlier successful write.

### Validation and limits

Run the commands above from the repository root. The default suite requires the sanitizer runtime. The alternative Clang run produced 53 PASS lines with sanitizers disabled and the native frame warning relaxed. The AArch64 musl build retained the 1536-byte frame check. `test_radio_m1` covers 5 GHz first, capabilities, auxiliary exclusion, overlapping profiles, malformed trailing data, a split inside a TLV, missing fragments, wrong peer and inconsistent MID. Failed input must not increment the apply count. Existing Renew, controller pinning, split-band M2, QWRT end-to-end and WSC-disabled tests also run.

For hardware verification on an isolated network, filter EtherType `0x893a`, correlate `0x0007/08/09/0a` by direction, MID, FID and last-fragment flag, and inspect M1 per band and backend counters. Keep captures, credentials and identifiers private. The hardware experiment used additional vendor identification and enabled-slot queries outside this patch. The generic implementation rejects ambiguous same-band fronthauls. Band-scoped backends cannot assign independent credentials to multiple radios on one band. The 6 GHz compatibility RF field has not been verified on hardware. To revert, restore the previous agent package and separately restore any WLAN settings already applied.
