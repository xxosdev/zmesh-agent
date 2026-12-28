# 按射频进行 WSC 配网与分片接收 / Per-radio WSC onboarding and fragment handling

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
