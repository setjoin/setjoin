# Git Cherry Tree 重写 UI 对 Setjoin 的启发

- **日期**　2026-12-29
- **范围**　作者自述、Setjoin `406340f2b4` 的源码、四组独立实验及另行标注的组件候选版本。实验使用合成数据，未变更架构决策或上线范围。

**建议保留 SvelteKit 和 Electron，优先减少收件箱布局和离线同步中的重复计算。** 交换测试顺序后，集成版收件箱在 10 万封合成邮件上的滚动布局 P95 从 43.735 ms 降至 13.900 ms。键盘选择略慢。Iced 原型证明了定高列表可以离屏绘制，现有数据不足以支持替换整套桌面界面。

## 作者测到了什么

[重写记录](https://gitcherrytree.com/blog/rewriting-the-ui-in-rust/)描述了本地 Git 客户端从 React + Tauri 迁到 Rust + Iced 的经历。作者认为原版帧率够用，Linux 分发困难和 Windows 杀毒软件误报促使他动手。[项目日志](https://gitcherrytree.com/changelog/)也记录了 0.3.0 内部版本的重写和 Linux 软件渲染回退。以下均为作者自测，两份材料来自同一项目。

| 场景 | 作者报告 | 对 Setjoin 的意义 |
| --- | --- | --- |
| 快速滚动大 diff | 每帧约 9–10 ms 降至 3–6 ms | [旧版](https://gitcherrytree.com/blog/million-line-diffs-at-60fps/)已按视口解码。新版还改用简化高亮并提前计算，无法单独归因于语言。 |
| 百万行 diff | 点击至显示约 700 ms，作者估算快 3–4 倍 | 这是首次显示耗时，不能用来预测收件箱滚动帧率。 |
| Windows 上的 Tauri 通信 | 往返至少 3 ms，大块传输会让界面停顿 | [Tauri](https://v2.tauri.app/concept/process-model/) 和 [Electron](https://www.electronjs.org/docs/latest/tutorial/process-model) 都有进程边界，这组延迟不能套到 Setjoin。 |
| 功能对齐成本 | UI 约 2.4 万行 TS 增至 4.5 万行 Rust，二进制从 15 MB 变为优化后的 15.3 MB | 作者还自行处理了窗口缩放、命中测试等问题。[Iced](https://github.com/iced-rs/iced#features) 仍将自身标为实验性软件。 |

## Setjoin 原型测到了什么

下文的实验文件名均相对于**仓库外的实验资料目录**。Svelte、Iced 和 WASM 各用 10 万条合成记录，每次前进 17 行、访问 40 行，预热 50 步后测 500 步。各组首行 ID 总和均为 2,554,750。成对耗时按 P50 / P95 列出。平台和计时终点不同，不能用它们给框架排名。

### 1. Svelte 收件箱

Windows 11 x64、无头 Chromium 151，计时从程序调用 `scrollToIndex` 到布局完成，包含延后的计算。每种配置跑一轮，未含完整路由、Electron、后端或屏幕呈现。第一组采用实际组件源码，第二组在独立编译副本上验证思路。各自只与同组基线比较。

| 组件 | 行高 / 挂载行数 | 至布局完成（ms） | 超过 16.667 ms 的步数 |
| --- | --- | --- | --- |
| 源码对照，原版 [MessageList](../../webmail/src/lib/components/mail/MessageList.svelte) 和 [MailRow](../../webmail/src/lib/components/mail/MailRow.svelte) | 59 px / 53 | 35.200 / 50.070 | 500 / 500 |
| 源码对照，仅改 MessageList 的候选版本 | 59 px / 53 | 10.585 / 15.020 | 16 / 500 |
| 早期实验，原版组件 | 59 px / 53 | 37.975 / 60.105 | 500 / 500 |
| 早期实验，批量通知行高变化 | 59 px / 53 | 10.495 / 18.525 | 37 / 500 |
| 早期实验，简化单行组件且关闭额外预渲染 | 25 px / 40 | 0.950 / 2.260 | 0 / 500 |

首轮源码对照的 126 项输入中仅 `MessageList.svelte` 不同。最终截图字节一致，41 次键盘选择与焦点一致。按键至下次动画帧回调的 P95 从 16.520 增至 19.055 ms，因此又做了下列交替顺序测试。简化版视口和功能均不同。

源码对照见 `svelte/original-comparison.md` 和 `svelte/original-verification.json`。早期记录见 `svelte/README.md` 和 `svelte/verification.json`。

#### 交替顺序复测

使用 A、B、B、A 顺序，各版本独立启动两次，每次预热 50 步后计时 500 步。另有两次 V8 计数，不混入计时样本。同一轮中固定依赖、翻译和视口，只替换列表组件。A 使用 `88bc6c9fd` 的组件，B 使用表中指定版本。P50 和 P95 按每个版本的 1,000 次观测合并计算。

| 候选组件与依赖版本 | A 滚动布局 P50 / P95（ms） | B 滚动布局 P50 / P95（ms） | A → B 超过 16.667 ms | A → B 按键至下次帧回调 P95（ms） |
| --- | --- | --- | --- | --- |
| `c4abea8a2` | 35.385 / 43.470 | 11.115 / 15.265 | 1,000 → 31 | 16.000 → 16.200 |
| `d0b451473` | 34.970 / 43.735 | 10.720 / 13.900 | 1,000 → 13 | 16.125 → 16.280 |

第二轮固定集成版的高度索引和三份翻译目录。组件还包含焦点和会话标题处理的改动。两种顺序下滚动耗时都降低，合并 P95 降幅为 68.22%。独立计数显示每次跳转平均重建高度索引的次数从 17 降到 2。每个版本 82 次方向键的选择和焦点均符合预期，最终截图摘要相同。按键到选中行更新的 P95 从 0.820 增至 1.155 ms。动画帧回调发生在绘制之前，不能据此计算屏幕实际帧率或丢帧数。

测试在 Windows 无头 Chromium 上使用 1,000 × 2,360 CSS 像素视口、59 像素行高、40 行可见和 53 行挂载。首次交替测试有两轮在计时前因浏览器网络状态未确认而停止。驱动随后在页面导航后重新确认离线状态。第二轮六次运行全部首次完成，资源来自本地测试资料。详见 `svelte/verify-c4a/comparison.md` 与 `svelte/verify-d0b/comparison.md` 及各自的 `verification.json`。后者 SHA-256 为 `ba615e0b5fe956960dc7a72a8676f803eb4105e408b4a37a45ffb196d5ec7d13`。

### 2. Iced 离屏绘制

Iced 0.14 使用 tiny-skia 在 CPU 上绘制 1000 × 1000 像素的定高列表。两轮从组件构造到像素生成分别为 **10.335 / 11.786 ms** 和 **7.865 / 9.502 ms**。两次之间只注册了测试，差异反映运行波动。最终 3 项单元测试全部通过，两轮均通过 40 行与中文字形检查。第二轮布局中位数为 4.813 ms，栅格化为 2.981 ms。无头测试未测操作系统呈现、输入法、读屏、HTML 邮件或 GPU。见 `iced/README.md`、`iced/result.txt` 和 `iced/final-run.txt`。

### 3. Rust/WASM 到 JavaScript 的数据量

每步解码同样的 40 行，取全表需复制 5,600,000 B，只取可见行需 2,240 B。以下为同线程取数与解码总耗时，单位为微秒。两次使用同一 WASM 模块，宿主脚本和机器不同。

| 记录 | 每次全表 | 每次可见行 | 一次全表，随后读缓存 |
| --- | --- | --- | --- |
| Node 26.13.1，`wasm/result.json` | 345.38 / 1,981.53 | 10.69 / 65.13 | 8.91 / 34.01 |
| Windows x64 Node 26.8.1，`wasm/local-result.json` | 684.90 / 1,642.80 | 12.40 / 129.00 | 10.40 / 16.00 |

缓存组另付一次整表复制，并保留两份数据。2,500 倍指显式复制的字节量之比。实验没有模拟缓存更新、授权撤销、跨 Worker 消息或 PDF 绘制。见 `wasm/README.md`。

### 4. 桌面离线同步

Windows 11 上，实验复用项目的[同步适配器](../../webmail/src/lib/sync/webmail/adapters/offlineMail.ts)、[桥接映射](../../clients/desktop/electron/src/bridge.ts)和[数据库处理器](../../clients/desktop/electron/src/handlers/db.ts)，用 Node 子进程、内存 SQLite 和模拟 JMAP 跑 21 轮，每轮 64 封双标签邮件。计时至首次窗口扫描结束，未含后续增量追赶、真实网络、Electron IPC、Rust 原生校验或 SQLCipher 磁盘写入。

逐封直接调用 [`upsertMessage`](../../webmail/src/lib/offline/store-native.ts)写这 64 封邮件会发出 384 次写调用。正式[同步提交](../../webmail/src/lib/offline/mailPagePersistence.ts)已将每页变更和检查点合为一次事务。空库实验共提交 6 页，包含作业管理在内共 205 次桥接调用，其中 138 次读取消息。[仅元数据宿主](../../webmail/src/lib/offline/metadataBridge.ts)禁用直接写入的限制也不能外推到完整 Electron 桌面端。

空库实验中，[SQL 分词](../../webmail/src/lib/offline/nativeBatch.ts)调用 2,409 次，仅有 9 种文本。原型按完整 SQL 文本复用分词结果，仍逐次校验参数与预算。桥接调用维持 205 次，耗时从 **99.14 / 160.82 ms** 降至 **45.44 / 67.30 ms**。原版与原型各通过 14 项准入测试。见 `native/report.md`、`native/results.json`、`native/vitest.log` 和 `native/tokens.log`。

## 下一步验证

### 收件箱与 Exchange

先用实际分页规模、混合行高、字体切换、窗口缩放和会话展开复测行高批处理，检查滚动锚点、键盘焦点与读屏。再在真实 Electron 上复测分词缓存，限制文本总量及生命周期，保留[来源校验](../../clients/desktop/electron/src/ipc.ts)、[原生校验](../../clients/rust/offline-core/src/store.rs)、账号与租约检查。另查 [`applyRecord`](../../webmail/src/lib/offline/sync.ts) 与[暂存合并](../../webmail/src/lib/offline/stagedPage.ts)对同一 ID 的重复读取，覆盖并发编辑、待发冲突和失败回滚。

用 1 万封邮件复用[冷暖启动测试](../../webmail/e2e/webmail-performance.spec.ts)的 `inbox-list-visible`、`inbox-interactive`，再测快速翻页、搜索、打开附件的输入至显示耗时。把 [JMAP 请求](../../webmail/src/lib/jmap/client.ts)与[已有虚拟列表](../../webmail/src/lib/components/mail/MessageList.svelte)的布局、掉帧分开记录。

Exchange 另测真实 Outlook 的搜索、附件和断网重连同步。[进程内协议测试](../../server/crates/http-adapters/tests/exchange_ga_journeys_1_6_e2e.rs)与 Web 计时均不能替代 [ARCH-048 的四客户端、七流程验证](../adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md#5-exchange-clean-room-ga-exit-gate)，其中 iOS Mail 单列为兼容性探测。

### PdfSet 视口 #1521

[ARCH-048](../adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md) 已把 Rust/WASM 的目标限定为视口，保留 DOM 的输入法和无障碍交互。[桥](../../webmail/src/lib/pdfset/wasmViewportBridge.ts)默认 `phaseA`，[`wasmQualification` 宿主](../../webmail/src/lib/components/pdfset/wasm-viewport/wasmHostAdapter.ts)仅供隔离验证。[页面](../../webmail/src/routes/pdf/+page.svelte)创建宿主不等于完成真实绘制。

待两条渲染路径可运行，用同一份获准的中英混排 PDF、页码、缩放和 DPI，比较服务端瓦片与本地 WASM 的首块可见时间、连续缩放延迟、传输量和峰值内存。校验图像、输入法与读屏焦点，保留 [P01 准入和服务端脱敏审计](../../webmail/DOX.md#pdfset)，开关保持关闭。

## 如何决策

只有当多轮对照都改善用户操作至显示的 p95、没有增加卡顿且正确性检查通过时，才推进对应的局部改动。[ARCH-013](../adr/ARCH-013-chromium-desktop-runtime-electron.md) 已选择 Chromium 以适配信创桌面，Rust 核心已在 Electron 主进程内运行。另建整套桌面 UI 会增加[跨端共享界面](../../clients/AGENTS.md)的维护成本，目前没有证明收益足以覆盖这项成本。
