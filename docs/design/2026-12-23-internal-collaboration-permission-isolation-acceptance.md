# 内部协作权限与隔离验收表（Stage 0 静态候选）

2026-12-23 初稿；2026-12-24 静态复核 · **仅 Stage 0 静态设计** · 候选，未签审 · 全部动态验证 **NOT RUN / 未实测**

- 目标票：[#1005 交付内部协作权限与隔离验收表](https://github.com/setjoin/setjoin/issues/1005)
- 范围索引：[#967 Teams 与 Skype for Business](https://github.com/setjoin/setjoin/issues/967)（G01）
- 方向来源：[#957 Teams](https://github.com/setjoin/setjoin/issues/957)、[#954 Skype for Business](https://github.com/setjoin/setjoin/issues/954)、[#960 全阶段规格](https://github.com/setjoin/setjoin/issues/960)、[#948 总图](https://github.com/setjoin/setjoin/issues/948)
- 静态基线：`5f2985c2619f`（静态引用核对基线）；PR 基线：`48dd2ba470d9`（本分支 `dsh/g01-stage0-matrix`）
- 复核说明（2026-12-24）：引用行号固定自 `5f2985c2619f`，经 `48dd2ba470d9` 核对本表引用的 Chat/Meet/Drive/SQL/规范/ADR 文件未受改动（其间提交未修改本表引用范围）。后续如继续合入改动本表引用文件的提交，需整体重跑引用核对。
- 交付性质：候选权限/隔离设计、验收矩阵和签审清单，供负责人审阅。**不授权**实施、动态试点、登录、入会、开关变更、部署、迁移或发布。

## 0. 先读：状态、授权与阶段

### 0.1 结论摘要

- 本表按 Stage 0 要求列出 HTTP、实时、搜索、文件、媒体、管理六类入口的目标授权来源，并用合成身份说明首次加入、撤销、重入、独立授权的预期差异；同时给出隔离、证据留存、许可、量化门槛、停止线和签审清单。
- **当前只完成静态设计。** 没有登录、入会、执行动态对比、启用开关或接触任何真实数据。全部动态、原版对照、性能/容量、录制/恢复证据均为 **NOT RUN**。
- **目标不是现状。** 第 3 节"目标"来自已确认的方向与后续票；"现状"仅来自对基线源码和文档的静态阅读。第 5 节登记 8 项目标差异/待核（E-01 至 E-08）；它们大多由已登记的后续票（G05、G06、G08、G09、G10 等）承接，不阻断本票的文档交付，但阻断对应范围的任何 SP-A/SP-B 声明。
- 对 Teams 与 Skype for Business 的**对照状态为未实测**。没有获批的参考租户、参考终端或原版实测环境；安装状态、界面截图、模拟测试均不作为产品通过依据。
- 对照口径：批准范围取 [#957](https://github.com/setjoin/setjoin/issues/957) 与 [#954](https://github.com/setjoin/setjoin/issues/954) 于 2026-12-23 记录的决定评论（§1.1）；两票问题中的"作出决定前需要的对照"作为角色/副作用覆盖检查项，于 §6.1 逐项映射。§3 每个入口行新增"未知（未实测）"列；缺证据、缺审批或静态不一致均标待核，不构成通过。
- `ChannelRoute`（`server/crates/http-adapters/src/chat_channels.rs:122`, `pub struct ChannelRoute<K: KeySource + 'static>`；在 `server/bins/setjoind/src/runtime/routes.rs:372` 挂载）的逐用户授权、默认可达功能和附件边界说明在第 3.1、3.4、3.6，隔离和停止线在第 7 节。
- 本表**未**通过签审，也**未**证明产品达标；签署栏见第 8 节。

### 0.2 本票授权与禁止

| 允许（当前 Stage 0） | 禁止（本票任何阶段，除非另票明确批准） |
| --- | --- |
| 静态阅读基线代码、路由清单、SQL reducer、ADR 和公开 issue | 登录产品、建立会话、入会、发消息、上传/下载、录制、转写 |
| 在隔离工作树写候选设计文档；引用稳定代码路径与行号 | 修改产品代码、开关、导航、既有设计草案或部署配置 |
| 起草验收矩阵、证据模板、停止线与签审清单 | 运行试点或动态对比，包括"仅合成"的动态运行 |
| 只读 GitHub 查询公开票面 | 接触真实用户、生产数据、真实号码、紧急路由或外部通信 |
| 报告发现的目标差异和待核项 | 在未经批准下改动产品代码、部署配置或推进动态试点 |

### 0.3 阶段与独立批准（来自 #960）

| 阶段 | 内容 | 当前状态 | 与本表的关系 |
| --- | --- | --- | --- |
| Stage 0 | 静态权限、可达性、阈值和隔离设计 | **本次交付候选** | 仅定义目标与验收；不执行 |
| SP-0 | 证据治理：写入、审阅、撤回、过期 | 未申请、未批准 | 先签证据范围，见 G02 [#1043](https://github.com/setjoin/setjoin/issues/1043)、G03 [#1122](https://github.com/setjoin/setjoin/issues/1122) |
| SP-A | 基础内部协作；最小范围只在服务端能限域时开展，**不含文件分享**，含附件须另验 | 未申请、未批准 | 按本表挑选最小场景；G04 [#1152](https://github.com/setjoin/setjoin/issues/1152) |
| SP-B | 媒体与容量 | 未申请、未批准 | RTC、共享、录制/转写分别裁定 |
| SP-C | 录制治理 | 未申请、未批准 | G16 [#1188](https://github.com/setjoin/setjoin/issues/1188) |
| SP-D | 集成（Graph、扩展、连接器候选） | 未申请、未批准 | Graph 不能承担实时媒体或替换客户端 |
| SP-E | 迁移 | 未申请、未批准 | 独立连接器、只读源、逐对象切换 |

"STAGE 0 完成"仅指本表的静态文档与证据准备可供评审，不等于 SP-0 或 SP-A 获批。任何后续阶段均需新的范围、账户、站点、角色、数据处理、保留期限、许可和独立复核责任人签认。

### 0.4 读法与判定图例

| 标记 | 含义 |
| --- | --- |
| **已实现（静态）** | 基线代码/SQL/路由清单中存在对应机制；**未运行验证** |
| **缺口（静态）** | 既定目标要求与基线静态行为不一致；由后续票承接或需负责人裁定 |
| **待核** | 静态无法确认（跨入口一致性、运行行为、权限归属、口径）或需负责人补充 |
| **未实测** | 所有入口、角色的动态结果均未验证；**不得**据此声明通过 |
| **未知（未实测）** | §3 每行"未知"列登记该入口尚未运行验证的结果与静态待核项；所有行都未实测，不是"未发现" |
| 目标 | 本表提出的应允许/应拒绝结果，来自 #957/#954/#960 与已登记的后续票 |

## 1. 依据、基线与证据等级

### 1.1 外部依据（公开票与批准决定，2026-12-23 只读；2026-12-24 复核）

| 来源 | 与本表有关的已确认内容 |
| --- | --- |
| [#1005](https://github.com/setjoin/setjoin/issues/1005) | 仅 Stage 0 静态设计；逐入口列允许/拒绝/未知；合成身份说明首次加入/撤销/重入/独立授权；无动态试点；缺证据或审批标待核 |
| [#957](https://github.com/setjoin/setjoin/issues/957) | **决定评论（2026-12-23T10:20:03Z）**：先面向组织内部；标准频道跟随团队成员资格，私密频道仅限获准子集；可发现不代表可读取；内部首次加入可读原先授权且仍留存的历史，重入只见本次加入后消息；退出后即刻切断由该资格取得的内容、搜索、附件、订阅、会议与媒体权利；独立邀请和合规留存另判。Stage 0 只做静态权限与副作用矩阵、阈值与隔离设计；经独立批准先 SP-0、另批 SP-A 限定合成身份 Web 基础协作，初始不开放附件，附件授权另行验收；容量/录制/扩展/联邦/访客/历史导入分别放行。停止线：不能靠隐藏菜单限制范围；服务端无法限制试点对象、退出后仍可见或在会，即停该范围、保留源系统。Graph 不承担媒体通信；电话和会议室仅留接口。 |
| [#954](https://github.com/setjoin/setjoin/issues/954) | **决定评论（2026-12-23T10:20:07Z）**：Skype for Business 内部日常工作与 Teams 共用 Chat 和 Meet；手动勿扰优先于日历忙闲，在线、忙闲和用户选择的状态分别记录，不得从状态推断会议详情；甲乙私聊发起的会仅原参与者可入，第三人拿到链接也不能加入；单独受邀只有会议权限，不能读原私聊及附件；取消参会权必须使媒体断开，普通离会不删除原有私聊资格；通用组织开放会议不能替代私聊会议的入会判断；电话、紧急呼叫、会议室只预留能力查询、设备/站点引用和交接结果，未配置禁拨；保留专业系统，不接管号码、地址与路由，不承诺旧客户端或 SIP 联邦兼容。 |
| [#960](https://github.com/setjoin/setjoin/issues/960) | 标准频道随团队、私密频道限子集；首次准入见获准留存历史、重入仅从本次准入起；私聊会议默认只允许原参与者，另发邀请不授予原聊天权；撤销成员切断派生搜索/文件/订阅/媒体；独立授权另判 |
| [#967](https://github.com/setjoin/setjoin/issues/967) | G01–G25 工作项；G01 首批，G05/G06/G08/G09/G10/G11/G12/G13 等为后置实施或后续；不能从索引启动整组 |
| G02 [#1043](https://github.com/setjoin/setjoin/issues/1043)、G03 [#1122](https://github.com/setjoin/setjoin/issues/1122)、G04 [#1152](https://github.com/setjoin/setjoin/issues/1152) | 逐项批准/拒绝试点；证据绑定场景/角色/版本/开关/结果；SP-0 与 SP-A 独立授权；缺必需项保持原系统 |

两票决定评论的"证据状态"均明确：这是范围与验收条件的决定，实现、实机、迁移和生产适用性未由此验证；关闭票只表示决定已记录。两票问题中的"作出决定前需要的对照"（角色矩阵区分发现/读取/发送/下载/实时会话；对照首次入组、发消息、从频道发起会议、分享受控文件、移除和重新加入；勿扰/私聊会议/受邀/离会等）在本表作为对照要求保留，并在 §6.1 映射；与决定评论冲突时以决定评论为准。

### 1.2 仓库内规范与稳定依据

- [DES-008](../adr/DES-008-chat-visibility-discovery-not-access.md)：`visibility` 只控制发现与加入，不控制内容；内容读取必须先有成员行；DM 结构化私有。
- [DES-009](../adr/DES-009-chat-bound-drive-space-governance.md)：聊天/会议绑定空间的成员关系派生而非镜像；显式成员/ACL 被禁；owner 列在绑定空间不授权；附件不可变；录制按出席而非在线成员。
- [DES-011](../adr/DES-011-sfu-peripheral-reducers-are-authority.md)：reducer 是唯一会议权威；每次撤销是驱逐调用而非 TTL 希望；webhook 只是事实，不授权。
- [AI_ASSISTED_TESTING](../standards/AI_ASSISTED_TESTING.md)：验收标准到证据 100% 可追溯；关键边界必须列成功/拒绝/跨租户/重试/幂等/恢复/回滚；缺失、跳过或重试后才通过不算通过（`AI_ASSISTED_TESTING.md:20-36,183-194`）；独立 oracle（`AI_ASSISTED_TESTING.md:164-173`）；changed-line coverage 90%，关键路径 95%（`AI_ASSISTED_TESTING.md:89-96`）。
- [TASK_EXECUTION_AND_CLEANUP](../guides/TASK_EXECUTION_AND_CLEANUP.md)：证据绑定 commit、diff/输入指纹、选择器、fixture、锁文件、配置指纹、平台（`TASK_EXECUTION_AND_CLEANUP.md:125-139`）；启动前登记资源台账（`TASK_EXECUTION_AND_CLEANUP.md:140-156`）；结束清理（`TASK_EXECUTION_AND_CLEANUP.md:171-194`）。
- 路由全量来源：`server/crates/edge-contract/src/route_catalog.rs`（静态注册清单）。
- 工作区只读草案 `docs/design/2026-12-23-nine-apps-coexistence-design.md` 仅作方向参考；它**未跟踪、未纳入** `5f2985c2619f`，因此不作为规范性依据。草案引用的 `docs/audit/2026-12-23-nine-apps-audit/` 亦不在本基线，本表不引用其中数值。

### 1.3 证据等级与限制

- 本表全部"现状"都是**静态代码阅读**，不是运行结果；本表全部"实际差异"均为**未实测**，不存在实测值。
- 行号固定到 `origin/main` `5f2985c2619f`；合并或重排后需重新核对。
- 本次静态检查覆盖路由清单中 Chat/Meet/Drive 三族 178 条注册（family 12/13/14）及相关管理路由；`/api/v1/agent/*`、邮件/日历、DAV、SMTP 等相邻入口仅在 3.8 标注，不做完整审计。
- 2026-12-24 引用自检：反引号引用 297 个（展开为 344 个行区间；其中 255 个完整单段、6 个同段续引、36 个多段），覆盖 71 个引用名（解析到 69 个基线文件）；逐段解析均存在且行号在文件范围内，0 失效。13 个相对 Markdown 链接均存在；50 个外链均为 `github.com/setjoin/setjoin` 公开票/仓库地址。30 张表中 8 张入口矩阵共 62 行、7 列一致（含新增"未知"列）；路由家族 12/13/14 注册数复核为 52/47/79=178。
- 静态阅读不能证明并发、时序、缓存、浏览器行为或 SFU 实际状态；这些均列入第 9 节待验。

**路径简写约定**（正文 `path:line` 按此展开；Markdown 链接使用真实相对路径）：

| 简写 | 实际路径 |
| --- | --- |
| `chat_*.sql`、`drive_*.sql`、`meeting_*.sql`、`notify_*.sql`、`scope_revocations.sql`、`rust_drive_content_meta.sql`、`check_user_app_entitlement.sql`、`drive_effective_access.sql`、`drive_scope_helper.sql`、`chat_scope_helper.sql`、`meeting_scope_helper.sql` | `sql/reducers/<文件名>` |
| `chat_channels.rs`、`chat_b.rs`、`chat.rs`、`chat_compliance.rs`、`chat_unfurl.rs`、`compliance.rs`、`drive_core.rs`、`drive.rs`、`retention_audit.rs`、`search_facade.rs` | `server/crates/http-adapters/src/<文件名>` |
| `drive/b.rs`、`drive/content.rs`、`jmap/sync_store.rs` | `server/crates/http-adapters/src/...` |
| `chat/DOX.md`、`meet/DOX.md`、`drive/DOX.md` | `server/crates/domains/<domain>/DOX.md` |
| `search/DOX.md` | `server/crates/search/DOX.md` |
| `meet/src/http/{mod,b,c}.rs`、`meet/http/mod.rs`、`http/mod.rs`、`livekit.rs`、`worker.rs` | `server/crates/domains/meet/src/...` |
| `jmap/src/http/{push,sse,presence}.rs`、`sync_hub.rs` | `server/crates/domains/jmap/src/...` |
| `part_b.rs` | `server/crates/domains/drive/src/part_b.rs` |
| `feature_registry.rs` | `server/crates/schema/src/feature_registry.rs` |
| `user-settings/src/prefs.rs` | `server/crates/domains/user-settings/src/prefs.rs` |
| `admin-adapters/src/agent.rs` | `server/crates/admin-adapters/src/agent.rs` |
| `platform/src/http/mod.rs` | `server/crates/domains/platform/src/http/mod.rs` |
| `DES-008`、`DES-009`、`DES-011` | `docs/adr/DES-00x-...md`（见 §1.2 链接） |
| `AI_ASSISTED_TESTING.md`、`TASK_EXECUTION_AND_CLEANUP.md` | `docs/standards/AI_ASSISTED_TESTING.md`、`docs/guides/TASK_EXECUTION_AND_CLEANUP.md` |

## 2. 目标范围、角色与副作用

### 2.1 范围

**在范围内（目标）**：内部组织成员通过 Setjoin Chat、Meet 及 Drive 完成的频道/私聊/群聊、会议、文件附件、搜索、实时订阅、媒体会话、以及相关管理/审计入口。Teams 与 Skype for Business 共用这些 Chat/Meet 能力；Skype for Business 没有独立专用端点。

**需单独批准（不在本表的最小 Stage 0 放行范围）**：访客与外部人员、跨组织联邦、录制/转写/字幕/本地捕获、大型活动/网络研讨会、扩展应用/机器人、合规留存与 eDiscovery、迁移工具、电话/紧急服务/会议室硬件。

**明确不做**：接管真实号码或紧急路由；SIP 联邦/语音信箱/设备认证替代；真实 Office/Graph 集成；生产迁移、开关变更、对外投递。

### 2.2 角色与合成身份类别

| 类别 | 合成代号（示例） | 关系 | 本表用途 |
| --- | --- | --- | --- |
| 频道所有者 | `S-OWN` | 组织 O1；频道 C1 owner；会议 M1 host | 授权管理、最后所有者继任 |
| 频道管理员 | `S-ADM` | O1；C1 admin | 管理动作边界；admin 角色的授予/降级入口见 E-08 |
| 频道普通成员 | `S-MEM` | O1；C1 member | 成员读写、搜索、下载、订阅 |
| 重入成员 | `S-REJ` | O1；曾被移出 C1 后重新加入 | 历史区间 |
| 组织内无关成员 | `S-OUT` | O1；非 C1 成员、未受邀 | 拒绝/发现边界 |
| 独立受邀者 | `S-INV` | O1；非 C1 成员，仅单独受邀到 M1 | 独立授权不扩大原聊天权 |
| 出席过的非成员 | `S-ATT` | O1；参加过 M1、非 C1 成员，后离会 | 录制按出席的独立授权 |
| 普通空间 ACL 受权人 | `S-ACL` | O1；非 C1 成员，在普通空间 S2 有直接 ACL | 独立授权另判 |
| 访客（边界） | `S-GST` | 外部合成访客账号，C1 member，需单独批准 | 访客门、历史 floor、下载上限 |
| 合规管理员 | `S-COMP` | O1；持 `chat.compliance_view` 或 `chat.ediscovery`，非 C1 成员 | 管理入口 |
| 文件/录制管理员 | `S-DRV` | O1；持 `drive.view`，非空间成员 | 管理入口 |
| 禁用/过期身份 | `S-OFF` | 已禁用成员或过期访客 | 失败边界 |

以上全为假想标识；本票未创建任何账户或数据。

### 2.3 副作用列表（必须与所属授权同事务或可证明一致）

| 副作用 | 产生入口 | 目标一致性要求 |
| --- | --- | --- |
| 成员增删、自退、最后所有者继任 | `chat_channel_join`、`chat_member_add`、`chat_member_remove` | 立即影响 HTTP/搜索/文件/订阅及由该频道派生的会议/媒体（自动联动静态未证实 → **E-05**）；仅撤销该身份派生权限 |
| 角色/成员转换、踢出、结束会议 | `meeting_set_role`、`meeting_kick`、`meeting_end` | 同时影响会议、派生频道（仅 provisioned）、派生空间与媒体驱逐 |
| 消息发送/编辑/删除、反应、投票、置顶、收藏、定时 | `chat_message_send` 等 | 写入、审计、通知与搜索索引一致；删除后成员不可读附件 |
| 已读水位、通知偏好、typing、在线状态 | `chat_mark_read`、`chat_typing_signal`、presence | 不把内容写进推送；不因通知偏好放宽读取 |
| 搜索命中与索引 | `chat_search`、`drive_search_nodes`、Tier-2 reauth | 每次查询按当前 ACL 重新过滤；撤权后检索不到旧内容 |
| 媒体令牌签发、SFU 驱逐、分组移动 | `meeting_join`、`meeting_kick`、`meeting_breakout_*`、`meeting_end` | 令牌只由 reducer 规格生成；撤销以驱逐为准 |
| 录制/字幕/本地捕获/演示/语义录制 | `meeting_recording_*`、`meeting_captions_set`、`meeting_local_capture_*`、`meeting_presentation_*`、`meeting_semantic_*` | 另行批准；嘉宾排除、host/cohost 门、停止也是显式调用 |
| 附件/文件版本/导出 | `chat_message_send`、`drive_file_put_version`、`drive_export_*` | 绑定空间派生权限；附件不可变；导出按授权且一次消费 |
| 管理查询/导出/保留/分类/审计 | `admin/chat-*`、`admin/meet/recordings`、`admin/content-search`、`admin/sharing` | 独立管理员权限 + 审计；不等于成员权限 |
| 开关与默认值 | `admin/features`、`admin/switches` | 本票禁止变更；任何变更须单独批准并纳入证据快照 |

## 3. 入口 × 授权来源矩阵

说明：每行是一个可复核的授权决定；同一行路径共享同一决定。结论中的 E-01 至 E-08 指向第 5 节。"未知（未实测）"列逐条登记该入口尚未观察的运行结果与静态待核项；"目标"是应然，"静态现状"是基线阅读，**两者都不等于通过**。所有行默认 **未实测**。

### 3.1 HTTP 业务入口

#### 3.1.1 Chat 频道、消息与成员

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| C-01 | `GET /api/chat/channels/browse`、`GET /api/chat/conversations` | 允许：已认证且有 Chat 授权的组织成员发现公开频道元数据（名称/主题/人数），会话列表只列本人所在频道。拒绝：未认证 401；`feature.chat` 关 404；访客浏览 BZ215；私密频道和非成员会话不出现；不返回消息内容。 | 认证会话、`feature.chat`、组织成员、`chat_channel_members` 成员行 | 路由入口与 feature 门：`chat_channels.rs:260-281`；公开发现：`chat_channel.sql:16-36`；会话成员过滤：`chat_read.sql:101,232-234`。该路由未调用 `app_entitled`（对比 `chat_b.rs:157-181`）→ **E-06**。 | 部分已实现（静态）；entitlement 待核 | 动态未实测；E-06 entitlement 口径 |
| C-02 | `POST /api/chat/channels`、`PATCH /api/chat/channels/{id}`、`POST /api/chat/channels/{id}/space` | 允许：已认证成员建频道；owner/admin 更新/归档/确保附件空间。拒绝：非 owner/admin BZ161；访客建频道默认 BZ215（系统/会议代建例外另判）。 | 认证、`feature.chat`、频道角色、访客策略 | 创建：`chat_channel_create.sql:14-24,65-72`；更新：`chat_channel_update.sql:27-28,85`；空间：`chat_space_ensure.sql:21-93`、`DES-009:15-23`。 | 已实现（静态） | 动态未实测；访客/系统代建例外 |
| C-03 | `POST /api/chat/channels/{id}/join` | 允许：组织成员自助加入 public 且未归档频道；重复加入幂等。拒绝：访客 BZ215；private、archived、不存在、非 channel 类型统一 BZ170（不暴露存在性）。 | 认证、`feature.chat`、`chat_channels.visibility` 与 `is_archived`、成员插入 | `chat_channel_join.sql:15-50`；`DES-008:13-19`；HTTP 调用 `chat_channels.rs:459-462`。 | 已实现（静态）；加入后历史边界见 E-01 | 动态未实测；E-01 加入历史边界 |
| C-04 | `POST /api/chat/channels/{id}/members` | 允许：owner/admin 添加组织成员或符合访客策略的访客。拒绝：非 owner/admin BZ161；DM/group_dm BZ162；联邦频道加访客 BZ216；非活跃访客 BZ219。 | 频道角色（加锁读）、频道行锁、访客策略快照、联邦标记 | `chat_member_add.sql:22-101`；成员插入 `chat_member_add.sql:74-82`。 | 已实现（静态）；重入历史见 E-01 | 动态未实测；E-01 重入历史 |
| C-05 | `DELETE /api/chat/channels/{id}/members/{userId}` | 允许：本人退出（org-default 频道除外）；owner/admin 移除他人；最后一个 owner 离开时自动继任。拒绝：非 admin 移除他人 BZ161；退出 org-default BZ163；DM/group_dm BZ162。副作用：删成员行、审计、对 channel 和失权的 chat-bound space 发 scope_revoked、通知，并须联动撤销由该频道派生的会议/媒体（#957；静态未证实自动联动 → **E-05**）。 | 频道角色、org-default 状态、派生空间与派生会议/媒体的实时权限 | `chat_member_remove.sql:20-122`（scope_revoked `chat_member_remove.sql:73-90`；继任 `chat_member_remove.sql:99-122`）。静态未见移出频道自动触发 `meeting_kick`/SFU 驱逐。 | **部分实现**（频道/空间静态有；自动联动会议/媒体未证实 → **E-05**） | 动态未实测；撤权传播时延/自动联动/E-05 |
| C-06 | `GET /api/chat/channels/{id}/messages`、`/messages/since`、`/changes`、`GET /api/chat/messages/{id}/thread`、`/chat/my-threads`、`/chat/saves`、`/chat/pins`、`/readers` | 允许：当前成员读取未删除消息和本人可见的线程/收藏/置顶/已读列表；增量游标须在有效区间。拒绝：非成员 BZ163 或被过滤；剪枝/未来游标 BZ011→409；已删消息不返回。目标：所有读、引用、线程、搜索、摘要、离线恢复遵循同一历史范围。 | 成员行、`history_floor_seq` 与 `joined_at`、`deleted_at`、频道 `change_seq` | `chat_message.sql:818-878`（成员+floor `chat_message.sql:828-834,842-844`）；`chat_changes.sql:165-188`；HTTP 路由 `chat_channels.rs:1123-1161`。历史过滤只在 `history_floor_seq IS NOT NULL` 时生效 → **E-01**。 | 基础已实现；重入范围缺口 | 动态未实测；E-01 重入/游标 |
| C-07 | `POST /api/chat/channels/{id}/messages`、`PATCH/DELETE /api/chat/messages/{id}`、`.../reactions`、`.../pin`、`.../save`、`.../polls*`、`.../messages/schedule`、`.../translate`、`/chat/unfurl/image/{sha256}` 等 | **发送**（`POST /messages`）：成员+`can_post`+`post_permission`+未归档（附件需 `feature.drive`、≤8 个 `BZ172`，广播受 `broadcast_permission` `BZ166`，公告限 admin `BZ164`，只读 `BZ220`，归档 `BZ171`，限流 `BZ196`，父消息无效 `BZ165`，非成员 `BZ163`）。**编辑/删除**（`PATCH/DELETE /messages/{id}`）：限作者或频道 `owner`/`admin`（归档 `BZ171`）；非作者、非 `owner`/`admin`、**非成员/前成员**、已删或不存在统一 `BZ167` 反探测。**反应**（`.../reactions`）：须 active guest（`BZ219`）、消息存在未删（`BZ169`）且当前为成员（`BZ163`）。**收藏**（`.../save`）：取消收藏（删除本人 `(user_id, message_id)`）无门控（即使消息已删或已退频道）；收藏须未删（`BZ169`）且当前为成员（`BZ163`）；列表在 SQL 内关联当前成员（退频道后隐藏）。**置顶**（`.../pin`）：频道限 `owner`/`admin`（`BZ176`），DM/group-DM 限当前成员；非成员 `BZ163`，缺失/已删 `BZ169`。**投票**（`.../polls*`）：创建委托 `chat_message_send` 且 ≥2 个非空选项（`BZ177`）；投票须成员（`BZ163`）且未关/未删/选项有效（`BZ177` 反探测）；关闭限创建者或 `owner`/`admin`（`BZ161`）或随锚消息删除关闭。**定时**（`.../messages/schedule`）：`app.current_user_id` GUC 绑定，入队查成员（`BZ163`）与未来 `fireAt`（`BZ179`），触发时经 `chat_message_send` 复核；列表/取消限本人（`BZ179` 反探测）。**翻译**（`.../translate`）：Chat feature/entitlement/认证+消息/线程成员读取；`feature.chat_compliance=true` 时先审计 `translate_egress`（状态不可用返回 `503`），**`feature.chat_compliance=false` 时显式跳过 `translate_egress`**。**预览图**（`/chat/unfurl/image/{sha256}`）：Chat feature/entitlement/认证+合法 64 位小写 hex sha256+`members::image_type` 归属核验，否则统一不透明 `404`。 | 成员行与 `can_post`、作者/`owner`/`admin`、`app.current_user_id` 绑定、频道设置、`feature.drive`、`feature.chat_compliance`、preview 所有权、限流 | 发送/编辑/删除：`chat_message.sql:13-28,268-351`（BZ167 反探测含前成员）；反应：`chat_reaction.sql:17-48`（BZ219/BZ169/BZ163）；收藏：`chat_save.sql:6-59`（DELETE 无门控/INSERT 门控）；置顶：`chat_pin.sql:5-10,46-72`（BZ176/BZ163/BZ169）；投票：`chat_poll.sql:5-25,49-72,98-115`（BZ177/BZ161/BZ163）；定时：`chat_schedule.sql:25-45,67-115`（GUC+BZ163/BZ179）；翻译：`server/crates/http-adapters/src/translate.rs:1-4,58-65,105-142`；预览图：`chat_b.rs:326-352`、`chat_unfurl.rs:83-84`、`chat/DOX.md:57`。 | 已实现（静态；翻译在 `feature.chat_compliance=false` 时跳过 `translate_egress` 审计） | 动态未实测；限流/附件失权/定时 TOCTOU/预览缓存与合规关闭口子 |
| C-08 | `POST /api/chat/channels/{id}/typing`、`POST /read`、`PUT /notif`、`GET /api/chat/presence?userIds=` | 允许：成员 typing、已读、通知偏好；Chat 授权成员查询在线布尔；访客只能查询同频道成员。拒绝：非成员 typing BZ163；超过 32 人的频道 typing 静默；无 Chat 权限 403 并审计。目标：手动勿扰优先且状态可见范围受控（当前无手动勿扰模型）。 | 成员行、`feature.chat`、`check_user_app_entitlement('chat')`；presence 额外访客同频条件 | typing：`chat_presence.sql:16-32`；presence：`jmap/src/http/presence.rs:45-50,63-94,105-149`；→ **E-04**。 | 基础已实现；DND/可见范围缺口 | 动态未实测；E-04 状态模型 |
| C-09 | `POST /api/chat/dm`、`POST /api/chat/dm/federated` | 允许：组织成员创建 DM/群聊（访客受 `canInitiateDm` 策略限制）；成员集合就是频道身份，不允许后续加人/删人。拒绝：DM/group_dm 增删成员 BZ162；联邦场景属外部边界，另批。 | 成员集合、访客策略、`feature.federation` | `chat_dm_open.sql`；`chat_member_add.sql:36-39`；`chat_member_remove.sql:21-24`；`DES-008:19`；联邦默认关：`feature_registry.rs:409-415`。 | 内部已实现；联邦不在范围 | 动态未实测；联邦范围外 |
| C-10 | `GET/POST /api/chat/channels/{id}/federation*` | 允许：仅在单独批准后用于外部/跨组织通信。拒绝：`feature.federation` 默认关；联邦房间与 DM 规则另判。本票不批准。 | `feature.federation`、外部连接器审批 | `feature_registry.rs:409-415`；`chat/DOX.md:65-69`；G18 [#1189](https://github.com/setjoin/setjoin/issues/1189)。 | 范围外；未实测 | 动态未实测；范围外（G18） |

#### 3.1.2 Meet 会议与媒体控制

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| M-01 | `GET /api/meet`、`GET /api/meet/{id}`、`GET /api/meet/by-slug/{slug}` | 允许：已认证 Meet-entitled 成员读"我的会议"和按 id 的预入会事实；敏感字段只给 owner/participant/频道成员/knocker/attendee。拒绝：无关者得到脱敏预入会事实；guest 需 slug 能力或既有参与/敲门关系；未知 id BZ185。 | 认证、`feature.meet`、`check_user_app_entitlement('meet')`、LiveKit 配置、关系判定（owner/participant/channel member/knocker/attendee） | 门序：`meet/src/http/mod.rs:1419-1446`；投影：`meeting_read.sql:127-144,152-350`；#378/#531 脱敏：`meet/DOX.md:162-174`；关系 helper：`meeting_scope_helper.sql:21-39`。 | 已实现（静态）；默认 org-open 见 E-02 | 动态未实测；E-02 默认准入 |
| M-02 | `POST /api/meet` | 允许：已认证成员建会；在频道发起 huddle 须是该频道成员。拒绝：非成员发起 huddle BZ186；访客建会需 profile；日历事件非本人 BZ188。副作用：绑定原频道或新建私有频道并 post 系统消息、创建 host participant 行（未入会）。 | `feature.meet`、entitlement、频道成员、访客 profile、日历所有权 | `meeting_create.sql:36-43,84-114,127-140`；`meet/DOX.md:26-39`。 | 已实现（静态） | 动态未实测；E-02 从会话开会 |
| M-03 | `POST /api/meet/{id}/join` | 允许：未锁、未结束、未被禁的原会话/频道参与者或明确受邀成员入会（私聊发起的会议默认仅原参与者，符合 #954）；访客需 owner/频道成员/已批准 knock 且 active、entitled。拒绝：转发链接的无关组织成员（见 **E-02**）；结束 BZ190；被禁 BZ186；锁会且无既有 participant 行 BZ187；访客不满足 BZ215。签发：reducer 提交后按 grant spec 签发；`u:` 令牌上限 60 s；只能表达 `roomJoin`，无 `roomCreate`/`recorder`；`roomAdmin` 仅 host/cohost。 | 认证、`feature.meet`、entitlement、参与人允许列表/独立邀请（待补 E-02）、会议状态/participant 行、guest helper、LiveKit 配置 | `meeting_join.sql:31-88,128-169`；`livekit.rs:221-259`；`http/mod.rs:811-840`；`DES-011:13-18`。 | **部分/缺口**（静态基线为 org-open 默认，与 #954 冲突 → **E-02**） | 动态未实测；E-02 限制入会范围 |
| M-04 | `POST /api/meet/{id}/lock`、`/settings`、`/role`、`/kick`、`/end` | 允许：lock/settings/captions host 或 cohost；role 仅 host；kick host 或 cohost；end 仅 host。拒绝：非参与人 404、普通成员 403、越级 BZ186。副作用：kick 记 `left_at` 与 `banned_at`、清 breakout、仅对 meeting-provisioned 频道删成员、失权时发 scope_revoked、通知；end 停 Egress、删子房、置 left_at、返回房名供 DeleteRoom。 | `meeting_member_role`（live，`left_at IS NULL`）与 `meeting_require_authority`；host-only 额外检查；访客策略 | `meeting_control.sql:16-20,143-208,230-344,350-472`；`meeting_scope_helper.sql:21-39`；`http/mod.rs:842-885`；`meet/DOX.md:114-116`；`DES-011:13-18`。 | 已实现（静态）；驱逐补偿见 E-05 | 动态未实测；E-05 驱逐补偿 |
| M-05 | `POST /api/meet/{id}/knock`、`POST /api/meet/{id}/requests/{reqId}`、`POST/GET /api/public/meet/{slug}/join-request`（注册为 `/public/meet/...`） | 允许：已认证成员可 knock（guest 开关关也有效）；访客凭 slug、`guestAllowed`、`feature.meet`、`meet.guest_access` 敲门；host/cohost 决定 admit/deny；poll 只在 reducer fence 后由网关 mint token（进程内 15 分钟）。拒绝：无效/过期 401/404；防重放/防枚举。 | 会议状态/slug、`guestAllowed`、join-request 行、host/cohost、mint fence | `meeting_lobby.sql`；`meet/DOX.md:69-80`；`meet/src/http/mod.rs:886-929,1320-1401`。 | 已实现（静态）；访客另批 | 动态未实测；访客另批 |
| M-06 | `POST /api/meet/{id}/breakouts`、`/assign`、`/close`、`/join` | 允许：host/cohost 开/派/关；成员只能加入分配给自己且 open 的 breakout；访客不可分配。拒绝：非 host 403/404；BZ201；未分配不能加入；host/cohost  roam（无 breakout_id）。 | 会议角色、breakout 行、participant 分配 | `meeting_breakout.sql:23-273`；`meeting_join.sql:135-147`；feature `feature.meet_breakouts` 默认关：`feature_registry.rs:552-559`。 | 已实现（静态，默认关） | 动态未实测；默认关 |
| M-07 | `POST /api/meet/webhook` | 机器事实入口：LiveKit 签名校验、无调用者身份、不做授权；未知事件/非 UUID 200；坏签名 401；畸形 400。 | LiveKit webhook 签名；无授权决定 | `meet/src/http/mod.rs:1231-1298`；`DES-011:18`；`meet/DOX.md:69-80`；`meeting_participant_event.sql`、`meeting_recording.sql`。 | 已实现（静态）；仅事实 | 动态未实测；webhook/SFU 实态 |
| M-08 | 无显式 `POST /leave`；离会由 RTC 断连/缺席对账承载 | 目标：正常离会只结束本次媒体/会场资格，不误删既有聊天成员；录制读取按出席事实单独判断。当前：没有显式离会路由；`left_at` 由 webhook 事实/对账更新；不删既有频道成员；attendance 派生录制仍保留。 | RTC 会话、webhook 事实、对账、`meeting_attendee_role` | `meet/DOX.md:181-197`；`meeting_scope_helper.sql:29-39`；`drive_scope_helper.sql:41-46`；`notify_meet_state.sql:54-60`。 | 待核（无显式离会；动态未验） | 无显式离会；对账动态未实测 |

#### 3.1.3 Drive 空间、节点与共享（不含字节流）

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| D-01 | `GET /api/drive/spaces`（含 `?admin=1`）、`GET /api/drive/spaces/{id}/tree`、`GET /api/drive/nodes`、`GET /api/drive/changes`、`GET /api/drive/versions/{id}/preview`、`GET /api/drive/spaces/{id}/activity` 等（读）；写入入口 `POST /api/drive/spaces`、`PATCH /api/drive/spaces/{id}` 另需写授权 | 允许：读取需已认证、`feature.drive` 开，按 `drive_member_role` 根角色或节点能力读取（聊天/会议绑定空间不出现在 `/drive` 列表，管理员空间列表另需 `drive.view`）；`POST /api/drive/spaces` 须非访客（`BZ215`）且 `feature.drive` 开，非个人空间另需 `drive.space_creation` 开（默认 TRUE）或 `drive.manage` 管理权（`BZ140`），`gxp` 须 `feature.drive_compliance` 开（`BZ141`）；`PATCH /api/drive/spaces/{id}` 改策略/分级须空间根 `manage_acl` 能力（manager）或 `drive.manage` 管理权（无权统一 `BZ139`），改配额 `quotaBytes` 须 `drive.manage` 管理权（无权 `BZ140`）。拒绝：无能力节点 404/403；`PATCH` 策略/分级无权 `BZ139`（`notFound` 反探测），配额无权 `BZ140`；管理员列表无 `drive.view` 返回 403。 | `feature.drive`、`drive_member_role`（显式/chat/meeting 三臂）、`drive.space_creation`/`drive.manage`（POST）、空间根 `manage_acl`/`drive.manage`（PATCH 策略/分级）、`drive.manage`（PATCH 配额）、`drive_runtime_capability_sources_set`、节点能力、访客上限 | `drive_core.rs:87,641-678,695-725`；`drive_space_create.sql:16-50`；`drive_space_set_policy.sql:20-35`；`drive_space_set_classification.sql:1-20`；`drive_space_set_quota.sql:1-20`；`drive_rust_list_spaces.sql:20`；`drive_scope_helper.sql:28-47`；`drive_effective_access.sql:29-264`；`DES-009:17-23`。 | 已实现（静态）；普通成员 entitlement 待核 E-06 | 动态未实测；E-06 entitlement |
| D-02 | `POST /api/drive/nodes`、`PATCH/DELETE /api/drive/nodes/{id}`、`POST /api/drive/nodes/{id}/trash`、`/restore`、`/purge-restore`、`PUT/DELETE /api/drive/files/{id}/lock`、`POST /api/drive/files/{id}/versions`、`.../restore`、`POST /api/drive/branches`、`PATCH /api/drive/branches/{id}`、`POST .../resolve` | 允许：editor/manager 或节点能力（`create_child`/`modify_content`/`rename`/`move`/`delete`）写入；manager 专项另判。拒绝：无能力 403/404；被聊天/会议引用的节点经 Drive 修改抛 BZ175；硬锁 423 BZ149；基础版本冲突。 | 节点能力、space root role、锁/版本检查、绑定内容不可变 | `drive_effective_access.sql:29-264`；`drive_file_put_version.sql:46-53`；`drive_acl_mutation.sql:27-30`；`DES-009:20-23`；`drive/DOX.md:94-101`。 | 已实现（静态） | 动态未实测；并发/冲突 |
| D-03 | `GET/POST/DELETE /api/drive/spaces/{id}/members*`、`POST /api/drive/nodes/{id}/acl`、`.../acl/preview`、`PUT /api/drive/nodes/{id}/inheritance`、`.../inheritance/preview`、`.../folder-admins*`、`.../access-requests*`、`GET /api/me/sharing`、`PUT/DELETE /api/me/sharing/*`、`GET/POST/DELETE /api/admin/sharing/*` | 允许：manager 或 `manage_acl` 在普通空间授权；显式 root 成员只限普通空间；admin sharing 需 `sharing.manage`（管理）或 `sharing.read`/`sharing.manage`（读）。拒绝：聊天/会议绑定空间拒绝显式成员与 ad-hoc ACL（BZ256 等）；越权能力 BZ253；无管理权限 403 并审计。 | 根角色、节点 ACL 能力、绑定空间限制、`sharing.manage/read` 管理证明 | `drive_scope_helper.sql:28-47`；`drive_acl_mutation.sql:27-30,41-45`；`DES-009:20-23`；`drive.rs:673-692`；`drive_core.rs:707-716`。 | 已实现（静态）；独立授权口径见 §4 | 动态未实测；E-07 独立授权 |
| D-04 | `GET /api/drive/files/{id}/office/choices`、`POST .../office/launches`、`.../office/local-open`、`DELETE .../office/launches/{launchId}`、`POST /api/drive/export`、`GET /api/drive/export/{token}` 等 | 目标：Office 打开/本地打开/受管导出属独立受控入口；默认不扩大文件权限。当前：`feature.office_editing`、`feature.office_local_open`、`feature.office_managed_delivery` 默认关（`feature_registry.rs:617-637`），相关证据未在 G01 验证。 | 既有 Drive 能力、受控 export 授权、Office 专有开关 | `feature_registry.rs:617-637`；`drive/DOX.md:103-118`；G01 范围外。 | 已实现（静态，默认关）；未实测 | 默认关；Office/export 未实测 |

### 3.2 实时入口

| 编号 | 入口/事件 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| R-01 | WS `/api/jmap/ws`、SSE `/api/jmap/eventsource` 的 scope 订阅（channel、space、mailbox） | 允许：scope 附着前批量校验；channel 需成员行 + Chat entitlement + 访客 active；space 需 `drive_user_has_space_access` + Drive entitlement；被撤销后不得继续收事件。拒绝：无效 scope/超限/授权不可用一律拒绝；`scope_revoked` 后重验失败即摘除或重启连接。 | 认证会话、`SyncRead::Channels`/`Spaces` 查询、`check_user_app_entitlement`、scope 撤销日志（`scope_revocations`）、会话撤销检查 | 附着授权：`sync_hub.rs:1049-1169`；channel/space SQL：`jmap/sync_store.rs:74-96`；撤销重验：`sync_hub.rs:1687-1811`；`chat_member_remove.sql:73-90`；`scope_revocations.sql:19-45`。 | 已实现（静态）；传播时延未实测 | 动态未实测；撤权传播时延 |
| R-02 | WS/SSE 自频道 `chat:{uid}`、`meet:{uid}`、`drive-watch:{uid}` 与 `drive-alarm` | 允许：只有本用户、且对应 app entitlement 通过时订阅自己的频道；`drive-alarm` 还需 `drive.view` 管理权。拒绝：未认证/无 entitlement 不收；不得订阅他人频道。 | 认证身份、`check_push_app_entitlement(user, guest, app)`、`drive.view` | `jmap/src/http/push.rs:525-566`；`jmap/src/http/sse.rs:298-342`。 | 已实现（静态） | 动态未实测；越权订阅 |
| R-03 | `POST /api/chat/channels/{id}/typing` 与 `chat_ephemeral` 事件 | 允许：当前成员 typing；最多 32 人的频道才发；只投递给已附着该 channel scope 的连接。拒绝：非成员 BZ163；超过 32 人静默不发。 | 成员行、频道人数上限、channel scope 附着与撤销重验 | `chat_presence.sql:16-32`；`notify_chat_state.sql:32-42`；`sync_hub.rs:1636-1664`（仅按已附着 `ScopeKey::Channel` 投递）。 | 已实现（静态）；时序未实测 | 动态未实测；32 人边界/时序 |
| R-04 | `GET /api/chat/presence?userIds=` | 允许：Chat 授权成员查询任意 userId 的在线布尔；访客仅能查询同频道成员。拒绝：未认证/无 Chat 权限；访客跨频道查询一律 false。目标：手动勿扰优先、联系人只看到获准状态、断线显示未知——当前未见手动勿扰与精细隐私模型。 | 认证、`feature.chat`、`check_user_app_entitlement('chat')`、访客同频 | `jmap/src/http/presence.rs:45-50,63-94,105-149`；→ **E-04**；G08 [#1176](https://github.com/setjoin/setjoin/issues/1176)。 | 基础已实现；DND/隐私缺口 | 动态未实测；E-04 可见范围 |
| R-05 | `notify_chat_state` → `sync` 无内容唤醒；push/WS/SSE 投递 | 允许：成员仅收到无内容唤醒，随后经授权 HTTP 拉取；push dispatch 逐收件人检查 entitlement。拒绝：内容不得经推送旁路给无读取权的人；不因 `notif_level` 放宽读取。 | 成员关系为读取权威；推送仅作提示；收件人 entitlement 检查 | `notify_chat_state.sql:44-54`；`chat/DOX.md:73`；`chat_read.sql:119-126`（通知偏好仅偏好）。 | 已实现（静态）；推送路径未实测 | 动态未实测；push 旁路 |
| R-06 | `notify_meet_state` → `meet:{uid}` | 允许：只向 `left_at IS NULL` 的 live participant（按需限定 host/cohost）发会议事件；访客不参与 fan-out，改走 poll。拒绝：被踢/已离会者不收；无 participant 行者不收。 | `meeting_participants` 当前行、角色过滤、meeting state/reducer 提交 | `notify_meet_state.sql:40-60`；`meeting_control.sql:342`（kick 后通知）；`DES-011:18`。 | 已实现（静态）；队列内竞态待核 | 动态未实测；队列竞态 |
| R-07 | `/rtc` WebSocket 信令代理（`/rtc`、`/rtc/`） | 允许：仅持 reducer 签发、绑定房间/身份、`roomJoin` 的令牌建立媒体；host 先过 guest 门再进 SFU 代理。拒绝：无令牌/错房间/无权限；SFU 不能自行建房（room auto-create 关，由网关预建）；`roomCreate`/`recorder` 不可表达。 | 短期 JWT（`u:` ≤60 s）、grant spec、网关门、LiveKit 配置 | `meet/DOX.md:23-24,181-197`；`livekit.rs:221-259`；`DES-011:13-18`；`meet/src/http/mod.rs:1419-1450`。 | 已实现（静态）；媒体质量/容量未实测 | 动态未实测；媒体质量/容量 |
| R-08 | `GET /api/chat/channels/{id}/changes`、`/messages/since` 的增量同步 | 允许：成员按 `change_seq`/`seq` 增量读取；历史 floor 与删除/重入边界一致。拒绝：非成员 BZ163；剪枝或 `resync` 后 409 BZ011。 | 成员行、`change_seq`、`history_floor_seq` 与 `joined_at`、保留/墓碑水位 | `chat_changes.sql:120-198`；`chat_message.sql:936-1014`；`chat/DOX.md:61-63`。 | 已实现基础；**E-01** 同源缺口 | 动态未实测；E-01 重入/剪枝 |
| R-09 | `PUT/DELETE /api/drive/nodes/{id}/watch`、`/drive/watches` 与 `drive-watch` worker | 允许：仅当前 watcher 且具备 `read_metadata` 和匹配操作时接收节点事件；进程按用户/节点/操作 60 秒去重。拒绝：失效授权/不匹配操作/无 watch 行不收；权限撤销经 space/channel 失效信号处理。 | 当前 watcher 行、节点 `read_metadata`、`drive_access_invalidations` 与 scope revocation | `drive/DOX.md:134-143`；`drive_scope_helper.sql:28-47`；`scope_revocations.sql:110-245`；`drive_scope_helper.sql:154-160`。 | 已实现（静态）；动态撤销路径待核 | 动态未实测；撤销路径时延 |

### 3.3 搜索入口

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| S-01 | `GET /api/chat/search`（Tier-1 `chat_search`，可选 Tier-2 索引） | 允许：只返回调用者当前仍是成员的频道中、未删除且在当前历史范围内的消息；可按频道/作者/游标/附件过滤；无结果时不暴露隐藏频道存在。拒绝：未认证；无 Chat 权限 403 并审计；非成员频道不出现在结果也不报错。 | 成员行 + `history_floor_seq`/`joined_at` + `deleted_at`；Tier-2 每查询在单一 UserTx 内重验；`feature.chat`、entitlement | `chat_b.rs:486-543`；`chat_search.sql:44-71`；Tier-2：`search_facade.rs:475-601`（单事务 ACL 重验 + 同 canon 投影）；过滤回退 Tier-1：`search_facade.rs:506-508`。 | 已实现（静态）；**E-01** 重入命中缺口 | 动态未实测；E-01；索引延迟 |
| S-02 | `GET /api/drive/search`（`drive_search_nodes` + Tier-2） | 允许：返回当前具备 `read_metadata` 的节点，尊重直接用户/组 ACL、根角色、访客 caps；非成员空间返回 `[]` 不报错。拒绝：无权限节点不返回；不带 `space` 参数时只枚举可访问空间。 | `drive_runtime_capability_sources_set(...,'read_metadata')`、`drive_user_has_space_access`、Tier-2 actor-scoped 重验 | `drive/b.rs:183-226`；`drive_search_nodes.sql:29-59`；Tier-2：`search_facade.rs:603-694`；`search/DOX.md:32-34`。 | 已实现（静态）；索引时延/重建未实测 | 动态未实测；索引延迟/重建 |
| S-03 | `POST /api/admin/content-search/search`、`POST /api/admin/chat-ediscovery/search`、`POST /api/admin/ediscovery/search` | 允许：拥有独立管理权限的 console 用户跨成员边界检索，按权限审计；eDiscovery 可按设计覆盖合规保留/已删/修订内容。拒绝：无管理权限 403 + `console.denied` 行；content-search 对域级管理员 org-wide-only；非成员不得用成员搜索入口看到这些内容。 | 签名 admin claim + 当前 DB 权限（`chat.ediscovery`；`compliance.write`/`MAIL_CONSOLE` 等）；feature gate；审计 | Chat eDiscovery/导出：`chat_compliance.rs:141-197`；content-search：`retention_audit.rs:114-186`；合规搜索语义：`search/DOX.md:22-35`。 | 已实现（静态）；属管理面，不属 SP-A | 动态未实测；管理面不在 SP-A |
| S-04 | 索引新鲜度、删除与撤权（跨 S-01/S-02） | 允许：Tier-2 命中必须经 PG 当前 ACL 重验；降级/不一致时回退 Tier-1；删除/清除后不再返回。拒绝：重建中、watermark 不一致、提交失败、不可解码 ID 一律回退或失败关闭。 | outbox/watermark、`SearchRuntime` freshness、Tier-1 权威；每次查询重验 | `search/DOX.md:30-35`；`search_facade.rs:475-694`；`chat_search.sql:50-53`；`drive_search_nodes.sql:29-56`。 | 已实现（静态）；延迟/重建/清退未实测 | 动态未实测；新鲜度/清理 |
| S-05 | 跨频道/跨空间、搜索统计与摘要 | 目标：搜索、总数、片段、引用、线程、收藏、摘要都遵循同一可见范围，不暴露隐藏记录数。当前：`chat_search` 只返回命中数组，不提供总数；搜索过滤走成员 JOIN；收藏/置顶/线程另有成员检查。 | 成员/能力过滤；查询与摘要使用同一范围 | `chat_search.sql:44-71`；`chat_save.sql`、`chat_threads.sql:57-88`；`chat/DOX.md:57`；`G12 #1180`。 | 部分已实现；动态/总数行为待核 | 动态未实测；总数/摘要口径 |
| S-06 | Agent 搜索 `/api/v1/agent/drive/search`、`/api/v1/agent/mail/search` | 仅作记录：Agent 入口走独立 agent 访问门与 scope，不在 G01 内部协作矩阵内；不得因成员 HTTP 权限相同而推定 agent 权限相同。 | Agent access door / agent token scope（另票） | `route_catalog.rs` family 22；`admin-adapters/src/agent.rs:154,213`；ARCH-039。 | 范围外；不纳入本票 | 范围外；Agent scope 未审 |

### 3.4 文件入口

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| F-01 | `GET/HEAD /api/drive/versions/{id}/content` | 允许：具有节点 `download` 能力；聊天绑定空间还须该版本挂在未删除的本频道消息上、当前成员、满足历史 floor；会议绑定空间按出席/角色；受保护或 GxP 原件须受控 export。拒绝：无下载能力→404（不泄露存在）；非 regular 原件无导出授权→403 export-required；聊天消息已删/非成员→404。 | `drive_runtime_has_node_capability(...,'download')`、`drive_content_download_require`、聊天消息-附件-成员联合条件、绑定空间派生角色 | 旧版：`drive/b.rs:50-55`、`drive/content.rs:15-110`；下载门：`part_b.rs:387-397`、`drive_scope_helper.sql:55-80`；元数据+floor：`rust_drive_content_meta.sql:10-33`；`DES-009:23`。 | 已实现（静态）；重入附件范围缺口（G13/E-01） | 动态未实测；E-01 重入附件 |
| F-02 | `GET /api/drive/versions/{id}/preview`、预览请求/清单/审计 | 允许：具备 preview 能力且当前仍可读的版本；请求可生成/回退；打开已就绪预览会记 actor/version 15 分钟去重审计。拒绝：无能力；撤权后 manifest 重读为空；未配置预览存储 503；不返回字节前缀。 | 节点能力、预览状态与 manifest RLS 重读、审计去重 | `drive/DOX.md:80-85,103-110`；`rust_drive_content_meta.sql:25-32`；`drive_core.rs:97-150`。 | 已实现（静态）；动态未验 | 动态未实测；503/审计 |
| F-03 | `PUT/HEAD /api/drive/chunks/{sha256}`、`POST /api/drive/files/{id}/versions` | 允许：具备写能力且通过锁定/基础版本检查的成员上传分片、保存版本；先校验权限与锁再转存。拒绝：无写能力；硬锁 423 BZ149；版本变化冲突；未注册 claim 的 chunk 访问不可见。 | 节点写能力、上传 claim、版本基础/锁检查、S3 预签名/分片路径 | `drive/DOX.md:74-79,94-101`；`drive_effective_access.sql:29-264`；`drive_file_put_version.sql:46-53`。 | 已实现（静态）；并发/回滚未实测 | 动态未实测；并发/回滚 |
| F-04 | 聊天附件：发送时原子入库、通过 Drive 内容路由下载 | 允许：成员发送时附件存入 channel-bound 空间（首次用时懒建），不建显式成员行；附件是时间点记录，经 Drive 不可改；可下载者须当前成员且消息未删、在历史范围内。拒绝：非成员；消息删除后内容 404；对绑定空间做成员/ACL/改名/移走/新版本一律拒绝；访客 `attachmentsEnabled=false`。 | 成员+消息+历史 floor；`drive_member_role` chat 臂（owner/admin→manager，其余→editor，访客→viewer）；不可变绑定 | `chat_message.sql:82-99,241-267,345-351`；`chat_space_ensure.sql:21-93`；`rust_drive_content_meta.sql:19-23`；`drive_scope_helper.sql:28-47`；`DES-009:17-23`；`chat/DOX.md:21`。 | 已实现（静态）；撤权重入附件未实测（G13） | 动态未实测；E-01/G13 |
| F-05 | 会议录制文件：会议绑定空间 + 出席读取 | 允许：`meeting_recordings` 绑定的文件由出席者读取（host/cohost 或 `joined_at IS NOT NULL` 且未 banned）；录制列表只在 `meeting_attendee_role` 非空时返回；文件不显示在 `/drive`。拒绝：未出席、被踢（banned）、非 participant；会议结束后仍依出席保留读取（DES-009 扩展）；不可经 Drive 修改。 | `meeting_attendee_role` → `drive_member_role` meeting 臂；`meeting_participants.banned_at`；绑定内容不可变 | `drive_scope_helper.sql:41-46`；`meeting_scope_helper.sql:29-39`；`meeting_read.sql:294-303`；`DES-009:37-39`；`meeting_recording.sql`。 | 已实现（静态）；SP-B/C 未批准 | 动态未实测；SP-B/C 另批 |
| F-06 | 普通空间直接 ACL、文件夹管理员、显式根成员 | 允许：普通空间可按节点能力 `manage_acl` 给用户/组授受控能力（可带开始/到期/次数）；根成员授予只限普通空间；访问来源可追溯到 `source_kind/source_id`。拒绝：聊天/会议绑定空间拒绝成员与 ad-hoc ACL；越权委托、guest 超 caps 拒绝。 | `drive_effective_capability_sources_set` 的 source 列、根角色、节点 ACL、`drive_acl_capability_catalog` | `drive_effective_access.sql:29-90,291-370`；`drive_acl_mutation.sql:27-80`；`drive_scope_helper.sql:28-47`；`DES-009:20-23`。 | 已实现（静态）；独立授权判定依据 | 动态未实测；E-07 独立授权 |
| F-07 | `POST /api/drive/export`、`GET /api/drive/export/{token}` | 允许：受保护/GxP 原件或约定的受控导出；一次性授权在流式发送前提交消费。拒绝：无有效 grant 403；token 过期/已用/缺失 404；不因普通读取绕过导出限制。 | 受控 export grant、一次性消费、绑定能力 | `drive/DOX.md:111-118`；`drive/content.rs:25-110`；`drive_export_request.sql`、`drive_export_consume.sql`。 | 已实现（静态）；未实测 | 动态未实测；一次性消费 |
| F-08 | `POST /api/drive/nodes/{id}/trash`、`/restore`、`/purge-restore`、`DELETE /api/drive/nodes/{id}` 等删除/恢复 | 目标：普通空间由 editor/manager 操作；聊天/会议附件不可经 Drive 删除/移走；清理由受控清理路径。拒绝：无 delete 能力；绑定内容 BZ175；WORM/保留限制。 | 节点 `delete`/`move` 能力、不可变绑定、保留策略 | `drive/DOX.md:70-72`；`drive_file_put_version.sql:46-53`；`drive_node_*.sql`；`DES-009:22-23`。 | 已实现（静态） | 动态未实测；绑定不可变/WORM |

### 3.5 媒体入口

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| V-01 | 入会令牌：由 `POST /api/meet/{id}/join`（及 lobby poll）产生 | 允许：reducer 决定后签发，绑定单一房间与身份；`roomJoin` 仅当前房；无 `roomCreate`、无 `recorder`；`roomAdmin` 仅 host/cohost；`u:` TTL ≤60 s；breakout 中被分配者只能拿子房令牌。拒绝：被禁/已结束/被锁且无资格；不可由请求体指定 grant 身份/房间。 | `meeting_join`/`meeting_lobby`、`meeting_member_role`、LiveKit 签名器 | `meeting_join.sql:128-169`；`livekit.rs:221-259`；`http/mod.rs:811-840`；`DES-011:13-18`。 | 已实现（静态）；动态未实测 | 动态未实测；Token 绑定/上限 |
| V-02 | 驱逐：kick、end、breakout 移动、锁/嘉宾收回、会议结束 | 目标：每次撤权是显式 `RemoveParticipant`/`DeleteRoom`，不等 TTL；先提交 reducer 再调用 SFU；完成后才可对外表示成功；失败必须可发现和可补偿。拒绝：仅靠旧 token 到期或 webhook 推断授权。 | reducer 提交状态 + 网关 SFU 调用；LiveKit API；worker 对账 | kick/end：`meeting_control.sql:230-344,350-472`；HTTP 提交后驱逐：`meet/src/http/mod.rs:842-885`；breakout 移动 `meet/src/http/mod.rs:973-994`；`DES-011:16-18`；worker ended-room 重试：`worker.rs:331-361,918-923`。kick 失败返回 502 且"will be retried"（`http/mod.rs:849-851`），静态未见 kick 专项自动重试 → **E-05**。 | 已实现主路径；补偿待核 | 动态未实测；E-05 失败补偿 |
| V-03 | 文档演示（非应用窗口屏幕共享）：`POST /api/meet/{id}/presentation*`（11 条）、`.../annotation`、`.../checkpoint` | 允许：host/cohost 开始/结束/撤销/切换演示者/降级恢复；participant 读取 checkpoint/注释；非参与人 404、普通成员越权 403；代际 fencing 防旧演示者写入。拒绝：flags 关时 404；`feature.meet_document_presentation` + `feature.drive` 同时开。**注意**：应用窗口级屏幕共享（窗口选择、无关窗口隔离、撤销即停共享）在静态基线中**无独立证据，不能以文档演示替代**（#954）。 | 文档演示：会议角色、演示状态机与代际/序号检查、房间与版本清单（flags 默认关）。应用窗口共享：**未见独立模型/路由，待 G11 设计核定** | `meeting_presentation.sql`；`meet/src/http/b.rs:153-681`；`meet/DOX.md:87-117`；`feature_registry.rs:569-575`；G11 [#1186](https://github.com/setjoin/setjoin/issues/1186)。 | 文档演示：已实现（静态，默认关）；**应用窗口共享：未见静态证据 / 待核（SP-B 未批准）** | 默认关；文档演示未实测；窗口选择/排除/撤销无静态证据 |
| V-04 | 录制：`POST/DELETE /api/meet/{id}/recording` | 允许：host/cohost、live 会议、无在途录制、无已准入访客；先 reducer 提交状态，再由 Egress 启动；停止用显式调用，不由 TTL/room death 推断。拒绝：访客被准入 BZ199；非 host/cohost BZ186；`feature.meet_recording` 或 `feature.drive` 关 404/不可用；无 Egress 503。 | 录制状态 reducer、host/cohost、访客排除、Egress 配置与 feature flags | `meeting_recording.sql:36-271`；`meet/src/http/b.rs:217`；`meet/DOX.md:87-117`；`feature_registry.rs:585-591`；`DES-011:32-34`；G16 [#1188](https://github.com/setjoin/setjoin/issues/1188)。 | 已实现（静态，默认关）；SP-C 另批 | 默认关；Egress 未实测；SP-C |
| V-05 | 字幕：`POST/DELETE /api/meet/{id}/captions` | 允许：host/cohost、`feature.meet_captions` 开；ASR bot 只拿 reducer 签发的受限 seat（`'hidden': false` + 客户端 `cc:` 过滤、不可发布（见 `sql/reducers/meeting_control.sql:55-71,125`；LiveKit v1.13.3 对 `hidden:true` 会丢弃 data-packet 身份，故旧 DES-011:57 `hidden:true` 表述已过时））；停止是显式调用。拒绝：非 host/cohost、flag 关 404、无 ASR 配置 503。 | 会议角色、`meeting_captions_set`、ASR bot grant、flag 默认关 | `meeting_control.sql:85-138`；`meet/src/http/b.rs:310`；`meet/DOX.md:89-99`；`DES-011:49-64`；`feature_registry.rs:561-567`。 | 已实现（静态，默认关）；SP-B/C 另批 | 默认关；ASR 未实测；SP-B/C |
| V-06 | 本地捕获：`POST /api/meet/{id}/local/lease`、`.../heartbeat`、`.../stop`、`.../register` | 允许：host/cohost 授权；设备 owner 或 host/cohost 可续/停；注册描述符校验与摘要 seal。拒绝：非授权 403/404；`feature.meet_local_recording` 关 404；跨租户 lease 404；未知/外来 lease 409。 | 会议角色/租约所有者、flag、描述符校验、RLS | `meeting_local_capture.sql`；`meet/DOX.md:118-146`；`feature_registry.rs:577-583`。 | 已实现（静态，默认关）；不属 SP-A | 默认关；本地捕获未实测 |
| V-07 | 语义录制/回放：`GET /api/meet/{id}/semantic/{rid}/package`、`/replay`（写入由 worker/reducer 路径承载） | 允许：host/cohost 或受权读取者在包完成后读；录制同意/保留策略另审。拒绝：非参与/非受权；flag 关；未知/外来 409。 | 会议 attendee 角色、语义包状态与保留、flag 默认关 | `meeting_semantic_recording.sql`；`meet/DOX.md:118-146`；`feature_registry.rs:592-599`。 | 已实现（静态，默认关）；后续 G24 另批 | 默认关；语义录制未实测 |
| V-08 | 分组讨论室媒体：`POST /api/meet/{id}/breakouts/assign` 等 | 允许：host/cohost 分配；被分配成员的新 join 令牌被重定向到子房；host/cohost 可在父/子房 roam；访客不可分配。拒绝：成员自选他人；banned/left guest 分配 BZ201；越权 BZ186。 | `meeting_participants.breakout_id`、`meeting_breakouts.state`、`meeting_join` 重定向、reducer 驱逐+重签 | `meeting_breakout.sql`；`meeting_join.sql:135-147`；`http/mod.rs:930-1016`；`meet/DOX.md:36-39`；G15 [#1187](https://github.com/setjoin/setjoin/issues/1187)。 | 已实现（静态，默认关）；SP-B 另批 | 默认关；breakout 媒体未实测 |
| V-09 | 电话、紧急呼叫、会议室硬件、SIP/联邦/语音信箱/设备认证 | 允许：仅在将来独立批准后通过外部能力接口查询/引用/交接/回执；未配置时明确不可用。拒绝：本票不接管号码、紧急路由、SIP 或硬件；原系统继续负责。 | 外部能力目录、站点/设备引用、策略、交接、回执（未来接口） | 当前基线无这些端点；G23 [#1044](https://github.com/setjoin/setjoin/issues/1044)；#954/#960 明确排除。 | 范围外；无实现；不得接管 | 范围外；无实现；不得接管 |

### 3.6 管理入口

| 编号 | 入口 | 目标：允许 / 拒绝 | 授权来源（目标） | 静态现状与依据 | 结论 | 未知（未实测） |
| --- | --- | --- | --- | --- | --- | --- |
| A-01 | `GET /api/admin/chat-channels`、`GET .../{id}/audit`、`GET .../{id}/audit/verify`、`POST .../{id}/classification`、`POST .../{id}/hold`、`PUT .../{id}/retention` | 允许：签名 admin claim 且当前 DB 授权 `chat.compliance_manage`（写）或 `chat.compliance_view`/`chat.compliance_manage`（读/审计）；无需频道成员资格；拒绝：无权限 403 且写 `console.denied` 审计；`feature.chat` 关 404。 | 签名 admin claim + 当前持久授权 + feature gate；审计；受保护审计键 | `chat.rs:108-149`；`chat/DOX.md:28-49`。 | 已实现（静态）；管理面独立于成员 | 动态未实测；越权/审计 |
| A-02 | `GET /api/admin/chat-compliance/overview`、`/api/admin/chat-retention-policies*`、`/api/admin/chat-ediscovery/*`、`/api/admin/chat-purge/preview` | 允许：按路径要求 `chat.ediscovery`（eDiscovery 搜索/导出/频道消息）或 `chat.compliance_manage`（写/保留/清除）或 `chat.compliance_view`（读）；`feature.chat_compliance` 开；`console.denied` 审计。拒绝：缺权限 403；域级限制/org-wide 约束按路径；关闭时 404。 | admin claim + 当前授权 + `feature.chat_compliance` | `chat_compliance.rs:141-197`；`chat/DOX.md:28-49`。 | 已实现（静态）；G21 另批 | 动态未实测；G21 另批 |
| A-03 | `GET /api/admin/meet/recordings` | 允许：签名 admin 且 `drive.view`；独立于 `feature.meet`、Meet entitlement 和 LiveKit；最多 200 行、newest first；读后 best-effort 审计。拒绝：缺权限 403 并 `console.denied`。目标：录制治理需独立批准，管理读取也需有审计/范围约束。 | admin claim + `drive.view`；跨租户 worker 凭证；审计 | `meet/src/http/c.rs:778-813`；`meet/DOX.md:135-139`；`meet/src/http/mod.rs:1419-1421`。 | 已实现（静态）；SP-C 需复核跨租户范围 | 动态未实测；跨租户范围 SP-C |
| A-04 | `POST /api/admin/content-search/search`、`/delete`、`/api/admin/ediscovery/*`、`/api/admin/audit*`、`/api/admin/retention/*` | 允许：签名 admin + 对应权限（`compliance.write`、`audit.read`、`audit.export`、`MAIL_CONSOLE` 等）；content-search 仅 org-wide admin；拒绝：无权限 403 + `console.denied`；域级 principal 访问 org-wide 路径被拒。 | admin claim + 当前权限 + org-wide 限制 + 审计 | `retention_audit.rs:114-186`；`compliance.rs:213-256`；`chat_compliance.rs`。 | 部分已实现（静态）；邮件/eDiscovery 邻域，不在 G01 动态范围 | 邻域未实测；范围外 |
| A-05 | `GET /api/me/sharing`、`PUT/DELETE /api/me/sharing/*`、`GET /api/admin/sharing/*` | 允许：自助共享以本人/主邮箱为范围；admin sharing 需 `sharing.manage`（写）或 `sharing.read`/`sharing.manage`（读）；无权限 403 审计。拒绝：请求体身份不能改变自助范围；越域目标 404/403。 | 已认证 principal + 活跃主邮箱；admin claim + `sharing.*`；`DriveRoute` | `drive.rs:60-127,673-692`；`drive/DOX.md:14-30`。 | 已实现（静态）；非团队协作主路径 | 动态未实测；非团队主路径 |
| A-06 | `GET/PUT /api/admin/features`、`PUT /api/admin/features/{key}`、`PUT /api/admin/features/registry-mode`、`DELETE /api/admin/features/{key}`、`GET/PUT /api/admin/switches*` | 允许：签名 admin + `system.config`；审计；拒绝：无权限 403。**本票禁止变更开关**；后续任何开启须独立批准并记入证据快照。 | admin claim + `system.config`；feature registry 默认值 | `platform/src/http/mod.rs:120-128,152-163`；`feature_registry.rs:225-231,344-351,544-599,856-903`。 | 已实现（静态）；Stage 0 只读 | Stage 0 禁止变更；动态未实测 |
| A-07 | `GET/POST/DELETE /api/admin/federation/peers*` | 允许：仅外部通信单独批准后；admin 权限另判。拒绝：`feature.federation` 默认关；外部边界不在 Stage 0。 | admin + `feature.federation` + 外部连接器审批 | `feature_registry.rs:409-415`；G18 #1189。 | 范围外；未实测 | 范围外；未实测 |
| A-08 | Agent 管理：`PUT /api/admin/agent/feature` 与 `/api/v1/agent/*` | 仅记录：独立 agent 访问门/权限，不纳入 G01。 | Agent access door / agent scope（ARCH-039） | `route_catalog.rs` family 22；`admin-adapters/src/agent.rs:154,213`。 | 范围外；SP-D 另批 | 范围外；Agent 未审 |

### 3.7 跨入口失败边界（静态约定）

| 情形 | 期望响应 / 行为 | 依据 |
| --- | --- | --- |
| 未认证或无效会话 | 401；不泄露资源是否存在 | 共享 authz；`chat_channels.rs:260-265`；`meet/src/http/mod.rs:1419-1446` |
| 应用 entitlement 拒绝 | 403 + 独立 `app_blocked` 审计（Chat 部分入口 / Meet）；不得改变拒绝结果 | `chat_b.rs:157-181`；`meet/src/http/mod.rs:1431-1443` |
| feature 关 | 404（多数业务路由）；`feature.meet` 关时所有 Meet 路由不可用；`feature.drive` 关时 Drive 业务路由 404 | `chat_channels.rs:266-273`；`chat_b.rs:149-152`；`meet/src/http/mod.rs:1422-1427`；`drive_core.rs:87` |
| 无权限的私有资源/节点 | 不可见：404/空结果（不区分存在/不存在），而非让调用者枚举 | `DES-008:13-19`；`drive_effective_access.sql:558-577`；`drive_search_nodes.sql:57-59` |
| 可见但缺操作能力 | 403 BZ140 或对应 code | `drive_effective_access.sql:558-577` |
| 聊天非成员 | BZ163→403（除非被 JOIN 过滤；编辑/删除由 `chat_message.sql:19-24` 统一归入 `BZ167` 反探测） | `chat_read.sql`；`chat_message.sql:19-24,268-277`；`chat_require_role.sql:38-52` |
| 会议锁/结束/被禁 | BZ187 / BZ190 / BZ186；非参与者 404，普通成员越权 403 | `meeting_join.sql:62-77`；`meet/DOX.md:114-116` |
| 游标已剪枝/无效 | 409 BZ011 `cannotCalculateChanges`；客户端须全量重取 | `chat_changes.sql:170-180`；`chat/DOX.md:63` |
| 提交结果未知 | 503 且无 operation ID；不得用重试推断成功 | `chat/DOX.md:23-26`；`drive/DOX.md:22-25`；`meet/DOX.md:34-35` |
| SFU/Egress 不可用 | 503；提交后驱逐失败 502 且需要补偿；不能把"已提交"当"已驱逐" | `meet/src/http/mod.rs:849-851,881-883`；`meet/DOX.md:28-35,96-97,189-193` |
| 请求超限/畸形 | 400/413/422；未知字段拒绝（closed commands）；限制见 `drive/DOX.md:40-50` | 各 adapter；`chat/DOX.md:53-55` |

### 3.8 未列入矩阵（相邻/范围外）

`/api/v1/agent/chat/*`、`/api/v1/agent/drive/*`、`/api/v1/agent/mail/search`（agent 访问门与 scope）；JMAP/邮件/日历/通讯录；DAV；SMTP/IMAP；`/api/admin/exchange-replacement/*`（迁移评估）；`/api/admin/identity/*`（身份管理）；`/api/admin/audit*` 中仅与合规关联的部分。它们可能读写同一对象，但**不能**因本表未列就视为已授权或不受影响；进入范围前需单独补表。

## 4. 合成身份与生命周期预期

以下全部为假想合成身份（见 2.2），本票未创建任何账户、频道、会议或文件。表中的"目标"与"静态现状"是设计对照，不是实测结果；"实际差异"（原版/实测）全部未实测（NOT RUN），不填任何实测值。

### 4.1 首次加入

| 场景 | 合成身份/动作 | 目标：允许 | 目标：拒绝 | 静态现状（基线） | 判定 |
| --- | --- | --- | --- | --- | --- |
| 首个入口：公开频道自助加入 | `S-MEM` 调用 `join` C1（C1 public、未归档） | 成为 member；读取获准留存历史与加入后消息；按策略发送；搜索只命中成员频道；写入审计/通知 | 重复加入应幂等不重复审计/推送；访客、私密/归档/未知频道拒绝 | 插入成员行；重复 `ON CONFLICT DO NOTHING`；加入审计/通知仅实际插入；访客 BZ215；私密/归档同 BZ170 | 已实现（静态）；"获准留存历史"边界见 4.3/E-01 |
| 私密频道被添加 | `S-OWN` 调用 `members` 添加 `S-MEM` 到 private C1；`S-OUT` 尝试自助 join | owner/admin 可添加；被添加者成为 member | `S-OUT` 自助 join private 得统一 404/BZ170；非 admin 添加 BZ161 | `chat_channel_join.sql:25-28`；`chat_member_add.sql:57-62` | 已实现（静态） |
| 管理员代加成员 | `S-ADM`（C1 admin）添加 `S-MEM` 到 private C1；`S-OUT` 尝试添加 | owner/admin 可添加；被添加者成为 member | 非 admin 添加 BZ161；DM/group_dm BZ162 | `chat_member_add.sql:57-62` 要求调用者当前为 owner/admin；`chat_member_add.sql:74-82` 只写 member 角色；`S-ADM` 角色来源见 E-08 | 加人逻辑已实现（静态）；**E-08** S-ADM 来源待核 |
| 频道内 huddle | `S-OWN` 在既有 C1 发起会议 M1；`S-OUT` 尝试按 id 入会 | 仅 C1 成员可发起；受邀/与会者按会议规则 | 非成员发起 BZ186；按 #960，默认应仅原参与者可入 | 发起要求 C1 成员；`meeting_join` 对组织成员按 id **org-open**（`meeting_join.sql:72-88`） | **E-02**：目标与现状不一致 |
| 频道新建的会议频道 | `S-OUT` 加入由 `meeting_create` 新建的 M1 | 加入 M1 可按会议规则；新频道是新对象 | 不应由此获得无关既有聊天；访客不得被自动加入联邦频道 | `meeting_create` 新建 private 频道并置 `chat_channel_provisioned=true`；`meeting_join` 对非访客自动插入成员（`meeting_join.sql:97-124`） | 已实现（静态）；口径需负责人确认（§5） |

### 4.2 撤销（移除/退出/踢出/结束）

| 场景 | 合成身份/动作 | 目标：应允许 | 目标：应拒绝 | 静态现状（基线） | 判定 |
| --- | --- | --- | --- | --- | --- |
| 移出频道 | `S-OWN` 移除 `S-MEM`；或 `S-MEM` 自助退出 | 其他独立授权（普通空间 ACL、另会出席等）仍按各自来源判定；可重新申请加入 | 旧成员不能再读/写频道，不得搜索命中、下载附件、保持实时订阅，且须切断由该频道派生的会议与媒体（#957）；不得因移除失去与之无关的权限 | 删成员行；审计；对 channel 与失权 chat-bound space `emit_scope_revoked`；读取/搜索/下载用成员检查；订阅重验失败即摘除。**注意**：静态仅见分离的频道移出与显式 `kick` 路径，未证实移出频道会自动触发派生会议/媒体驱逐与 `meeting` scope 撤销（见 **E-05**）。 | **部分实现**（频道/空间静态有；自动联动会议/媒体未证实 → **E-05**） |
| 被踢出会议 | `S-OWN` 对 `S-MEM` 调 `kick` M1 | 该成员若仍保留既有 C1 成员关系，则 C1 聊天不因会议踢出自动丢失（除非是 provisioned 频道）；独立 ACL 另判 | 立即失去 M1 媒体/会议实时；被禁不可用旧邀请重入；依赖会议出席的录制应失权；provisioned 频道成员及 space 权限失去 | 置 `left_at`+`banned_at`、清 breakout；仅 provisioned 频道删成员；对失权 channel/space 发 scope_revoked；提交后 `RemoveParticipant`；被禁 join 拒绝；录制投影按 attendee 角色（banned 排除） | 已实现主路径；驱逐补偿 **E-05** |
| 会议结束 | `S-OWN` 调 `end` M1 | 已出席者仍可按出席读取录制归档；正常结束不应误删既有频道成员 | 新入会受到 BZ190；未出席/被禁者不得读录制 | 结束置 `left_at`；`meeting_attendee_role` 不筛 `left_at`，保留历史出席；`drive_member_role` meeting 臂按未 banned 且出席/主持；结束停 Egress、删房 | 已实现（静态）；离会/录制细节 SP-B/C 再验 |
| 管理员撤权 | `S-COMP` 失去 `chat.compliance_view`；`S-DRV` 失去 `drive.view` | 失去后不可再用旧 admin claim；独立成员身份不受影响 | 不能以"曾是管理员"继续读或导出；拒绝 403 并审计 | 每次重新读取当前 DB 授权；`console.denied`；`chat.rs:118-141`；`chat_compliance.rs:152-182`；`meet/src/http/c.rs:798-813` | 已实现（静态） |
| 身份禁用/访客过期 | `S-OFF` 被禁用或 guest 过期 | 登录/订阅/媒体都被拒绝；既有管理员对历史审计仍可查 | 旧会话、旧订阅、旧令牌不得恢复访问；不得因禁用身份继续 membership/媒体 | 共享 authz 拒绝禁用主体；guest helper 检查 active/expires；scope_revoked + 媒体驱逐由 guest worker 处理 | 部分已实现（静态）；动态未实测 |

### 4.3 重入

| 场景 | 合成身份/动作 | 目标：应允许 | 目标：应拒绝 | 静态现状（基线） | 判定 |
| --- | --- | --- | --- | --- | --- |
| 普通成员被移出后重加 | `S-REJ` 被移除后由 `S-OWN` 重新加入 C1 | 只能读本次新准入之后的记录；可发新消息；引用/线程/搜索/摘要/离线恢复/附件都遵循同一新边界 | 重入前消息、线程、搜索命中、摘要、旧附件、旧增量游标均不得可见（"独立留存不赋成员回读权"） | `chat_member_add` 仅对访客且 `history_from_join` 设置 `history_floor_seq`；普通成员为 NULL；`chat_channel_join` 也不设；所有读取条件在 NULL 时不生效。`chat_member_add.sql:70-81`；`chat_message.sql:828-834,842-844`；`chat_search.sql:51-58`；`chat_changes.sql:165,188`；`chat_attachment` 相关 `rust_drive_content_meta.sql:19-23` | **E-01**：普通成员重入无历史边界；由 G06 #1175 承接 |
| 访客重入（`historyFromJoin=true`） | `S-GST` 被移除后重加，`history_from_join=true` | 仅见重加后记录 | 之前记录不可见，包括搜索、线程、附件 | 添加时按当前 `change_seq` 写 `history_floor_seq`；所有读路径按 `seq > floor` 且 `created_at >= joined_at` 过滤（见上列行）；`chat_member_add.sql:75-80`；`chat_message.sql:573-574` | 已实现（静态，访客专用） |
| 会议 huddle 的 provisioned 频道重入 | 被踢后经 re-admit 再入 provisioned C1 | 重入仅见本次准入后 | 旧历史不恢复；旧邀请不能绕过 ban | `meeting_join` 自动加成员只在 provisioned 频道且按 guest 策略写 floor；普通成员仍 NULL；kick 清成员，banned 阻止直接 join，re-admit 清 banned | 部分实现；普通成员同 E-01；重入绕过 ban 待验（G06/G09/G10） |

### 4.4 独立授权（与成员/出席分离）

| 场景 | 合成身份/动作 | 目标：应允许 | 目标：应拒绝 | 静态现状（基线） | 判定 |
| --- | --- | --- | --- | --- | --- |
| 仅受邀到会议 | `S-INV`（非 C1 成员）受邀加入 M1 | 可加入 M1（经明确邀请/允许列表）；可读 M1 会议本身 | 不得读取 C1 原聊天、搜索 C1、下载 C1 附件；不得因转发链接让无关人进入；"另发会邀不授予原聊天权" | `meeting_create` 绑定既有 C1 时 `chat_channel_provisioned=false`；`meeting_join` 不为其插入 C1 成员；但 `meeting_join` 对组织成员 org-open，无法按"仅参与人"限制入会（E-02）。若 M1 是新建频道，加入会自动成为新频道成员。 | **E-02**；部分/待裁定 |
| 普通空间直接 ACL | `S-ACL` 在普通空间 S2 的节点有直接 ACL；非 C1 成员 | 可读 S2 中被授权节点；其访问来源为直接 ACL | 不得经此获得 C1 消息/附件；撤销 C1 成员不应撤销 S2 ACL；撤销 S2 ACL 不应影响 C1 | `drive_effective_capability_sources_set` 汇总 root/ACL，带 `source_kind`/`source_id`；聊天/会议绑定空间拒绝显式成员/ACL；`drive_member_role` 三臂 | 已实现（静态）；独立授权判定的主要依据 |
| 出席派生录制 | `S-ATT` 参加过 M1，非 C1 成员，后离会 | 会议结束后仍可按出席读录制（明确同意的录制例外）；可在 `meeting_get` 看 recordings | 若被 kick（banned）则不得读；未出席者不得读；不得因录制获得 C1 聊天/搜索/附件权限 | `drive_member_role` meeting 臂：host/cohost 或 `joined_at` 非空且未 banned → manager/viewer；`meeting_attendee_role`：未 banned 且有角色/出席，不筛 `left_at`；`meeting_read.sql:294-303` | 已实现（静态）；属独立授权，SP-B/C 需再确认 |
| 管理员能力 | `S-COMP`、`S-DRV` 以管理权限读/导出 | 仅按明确管理权限、审计并受范围约束；与成员/出席权限分开 | 不得以管理员能力绕过"成员搜索"边界去对外发布；不得把管理导出当成员授权；无权限 403 | Chat console/eDiscovery 与 `admin/meet/recordings` 权限见 A-01..A-04；A-03 仅 `drive.view` 且跨租户读取，需 SP-C 复核 | 已实现（静态）；范围/审计需签审 |
| 成员身份与独立授权并存 | `S-MEM` 同时凭 C1 membership 与 S2 ACL | 两者分别生效；移除 C1 成员只撤销前者；ACL 仍在则 S2 仍可读 | 撤销一个来源不得影响另一来源；重入不恢复旧 C1 历史 | `drive_member_role` 先显式成员、再 chat 派生、再 meeting 派生；`emit_scope_revoked` 仅在对绑定空间不再有访问时发；`chat_member_remove.sql:80-90`；但普通成员重入时 `history_floor_seq` 为 NULL（→ **E-01**） | 部分实现（静态）；重入历史边界见 **E-01**；需动态样本验证组合 |

### 4.5 预期差异摘要（给签审者）

1. **首次加入 vs 重入**：同一成员行结构承载两种状态；首次可读"获准留存历史"；重入只应从新准入起算。当前只有访客 `historyFromJoin` 有 floor；普通成员及重入附件/搜索/摘要没有 → E-01/G06。**这是目标差异，不是 Stage 0 文档缺陷。**
2. **撤销只撤销该身份派生的授权**：成员从 C1 移除 → 撤销 C1 及其绑定空间的派生访问；来自独立来源（普通空间直接 ACL、另会邀请、出席派生录制、管理权限）分别判断。实现上以 `emit_scope_revoked` 只对"失去访问"的绑定空间发出，以及 `drive_member_role` 三臂/`source_kind` 为依据。
3. **聊天成员 ≠ 会议参与者 ≠ 文件 ACL 受权人**：三个关系各有授权来源与生命周期；huddle 的 provisioned 频道自动成员是既有设计例外，必须与"另发邀请"区别并让负责人确认。
4. **访客是独立边界**：guest 不能浏览公开频道、不能自助加入、不能发起添加；加入历史默认按 `historyFromJoin`；下载受 `allow_download`；guest 默认开关关。访客/外部不在 SP-A 最小范围，需 G17 另批。
5. **管理员是独立角色**：`chat.compliance_*`、`chat.ediscovery`、`drive.view` 等不依赖频道成员资格，但必须每次校验当前授权并审计；不得将其视作成员权限的延伸。
6. **实时与媒体撤销不能只靠 TTL**：频道/空间用 `scope_revoked` 重验；会议用 reducer 提交 + SFU 驱逐；token TTL（`u:` ≤60 s）只是准入控制。当前 kick 驱逐失败后的自动补偿未见 → E-05，SP-B 前必须闭合。

## 5. 目标与现状差异 / 待核登记

以下差异均来自静态阅读；**没有实测值**。除特别说明外，均由后续票承接，不能在 G01 中声称实现或通过。

| 编号 | 目标（来源） | 静态现状与依据 | 影响 / 结论 | 承接 / 需谁决定 |
| --- | --- | --- | --- | --- |
| **E-01** 普通成员重入历史无边界 | 首次准入见获准留存历史；重入仅从本次准入起（#960；G06 #1175 验收"引用、线程、搜索、摘要和离线恢复均遵循同一范围；独立留存不赋予成员回读权"） | `history_floor_seq` 仅在访客且 `history_from_join` 时写入（`chat_member_add.sql:70-81`、`meeting_join.sql:110-118`）；普通成员为 NULL，所有 `history_floor_seq IS NULL OR ...` 条件不生效（`chat_message.sql:828-834,842-844,573-574`；`chat_search.sql:51-58`；`chat_changes.sql:165,188`；`chat_read.sql:186-188`；`rust_drive_content_meta.sql:19-23`） | 普通成员重入后仍可读全部留存历史/搜索/附件/摘要/增量；**目标缺口**。需确定"获准留存历史"的起点与迁移/升级口径（存量成员首次加入如何界定）。 | G06 [#1175](https://github.com/setjoin/setjoin/issues/1175) 后置实施；业务负责人+安全负责人裁定边界 |
| **E-02** 会话发起的会议默认仅原参与者；邀请与聊天权限分离 | "从会话发起的会议默认仅允许原参与者进入，以免转发链接扩大访问"；"另发会邀不授予原聊天权"（#960、#954）；G09 #1177 验收"仅持链接的其他人不能加入""受邀者只获得会议权限，不自动获得聊天、文件和录制权""移除独立邀请后断开对应媒体，正常离会不误删聊天成员" | `meeting_join` 对组织成员按 id org-open（`meeting_join.sql:72-88`）；`meeting_create` 仅校验 huddle 发起人是频道成员，不建立参与人允许列表（`meeting_create.sql:84-89`）；没有独立邀请/撤销邀请模型；只有 `locked` 与 knock 门槛（`meeting_read.sql`、`meeting_lobby.sql`）。加入既有频道 huddle 不自动加频道成员，但入会是 org-open；新建会议频道会自动加成员（`meeting_join.sql:97-124`） | 目标缺口：转发链接/任意组织成员可入会；没有可独立撤销的会议邀请；provisioned 频道会把会议加入变为聊天成员。 | G09 [#1177](https://github.com/setjoin/setjoin/issues/1177)、G10 [#1179](https://github.com/setjoin/setjoin/issues/1179) 后置实施；#954 私聊会议规则已锁定不可重开（见 D-02），产品/安全负责人仅裁定其余未锁细节 |
| **E-03** 团队 / 标准频道授权映射缺失 | 标准频道随团队授权，私密频道限子集（#960；G05 #1166 验收"标准频道与团队成员保持一致，私密频道仅取指定子集"） | 基线无 Team/团队成员对象；`chat_channels.visibility` 只管发现/自加入（`DES-008:13-19`）；组织默认频道自动加入（`chat_org_defaults.sql`）；`directory_groups` 存在但 `feature.directory_group_authority` 默认关（`feature_registry.rs:289,864`） | "团队"无对应模型。需决定：新增团队对象，还是映射到组织默认/目录组，或保持后置。 | G05 [#1166](https://github.com/setjoin/setjoin/issues/1166) 后置；产品负责人 |
| **E-04** 手动勿扰与状态可见范围 | 手动勿扰优先于日历忙闲；联系人只看到获准状态；断线显示未知（#954/#960；G08 #1176） | 仅有在线布尔 `presence`（`jmap/src/http/presence.rs:105-149`），普通 Chat 用户可查任意 userId，访客限制同频道；用户设置只有通知 DND 时间段（`user-settings/src/prefs.rs:35-63`），非状态模型；无日历/忙闲联动；无精细隐私关系/未知状态 | 目标缺口；不能把"在线"当"可接听/忙闲/勿扰"；需要独立状态模型与可见范围。 | G08 [#1176](https://github.com/setjoin/setjoin/issues/1176) 后置；产品+隐私负责人 |
| **E-05** 移出频道自动联动、媒体驱逐补偿与 `meeting` scope | 撤销成员时同时切断搜索、文件、订阅和会议/媒体；服务端无法限域、撤权后仍可访问则保持 R0（#957/#960；DES-011） | 静态仅见分离的 `chat_member_remove`（只对 channel/chat-bound space 发 `scope_revoked`，`chat_member_remove.sql:73-90`）与显式 `meeting_kick` 路径，**未证实**移出频道会自动触发派生会议/媒体驱逐；`meeting_kick` 提交后 `RemoveParticipant`，失败返回 502 "kicked, but eviction failed; will be retried"（`meet/src/http/mod.rs:849-851`）；静态只看到 worker 对 ended-room / closed-breakout 的 `DeleteRoom` 重试（`worker.rs:331-361,918-923`），未见针对 kick 失败且仍在线的 participant 的自动 RemoveParticipant 重试；`scope_revocations.scope_kind` 仅 mailbox/space/channel（`scope_revocations.sql:43`），无 meeting scope；`meeting_kick` 只对失权 channel/space 发 scope_revoked（`meeting_control.sql:315-339`）；`kick` 后 token 最多 60 s 只是准入控制（`livekit.rs:221-227`）；网关每次 request 也需重验 | **部分实现 / 未证实**：移出频道 → 派生会议/媒体自动撤销未证实，且显式 `kick` 失败补偿未见。SP-B 前须证明自动联动与失败补偿（且错误不会宣称已驱逐），或把无法保证的场景列为停止线。 | 工程负责人+安全负责人；SP-B 前闭合；当前保留 R0 |
| **E-06** 普通成员 app entitlement 的一致性 | 一个用户被 `user_app_entitlements` 禁用某应用时，同应用所有入口应一致拒绝（目标语义；#960 对象/权限一致性） | `check_user_app_entitlement` 对普通用户默认 true，只有显式行可拒绝（`check_user_app_entitlement.sql:48-52`）。Chat：`chat_b.rs:157-181` 与后台 `chat_unfurl.rs:83-84` 检查 `app_entitled`；`chat_channels.rs` 主路由与 `chat.rs` 管理路由未见该检查；presence 检查；`chat/DOX.md:57` 却描述会话/成员等入口"application entitlement denial returns 403"。Drive：`drive_effective_access` 仅对 guest 检查 entitlement（`drive_effective_access.sql:47-61,517-522,598-603`），`drive_core.rs` 只检 `feature.drive`；Meet 在 `meet/http/mod.rs:1431-1443` 检查 | 成员级 entitlement 是否应约束主 Chat 路由/Drive 未见统一实现，且 Chat DOX 的描述与 `chat_channels.rs` 的可见调用不一致。可能是产品口径（feature 开关 vs per-user entitlement），也可能是缺口或文档漂移 → **待核，不直接定为缺陷**。 | 安全/身份负责人确认口径；若要求一致，开修复票并在 SP-A 前置 |
| **E-07** 独立授权目录与管理员越权边界 | "移除成员时撤销该身份派生的授权，独立授权另判"；"独立留存不赋予成员回读权"；管理导出/录制跨租户范围需明确（#960/#1005；G13/G16/G21） | 独立来源存在：普通空间直接 ACL、meeting attendance、管理员权限、另会邀请（待实现 E-02）。`drive_runtime_capability_sources_set` 返回 `source_kind/source_id`，可追溯；绑定空间拒绝 ACL；`admin/meet/recordings` 仅 `drive.view` 即可跨租户读最多 200 行（`meet/src/http/c.rs:778-813`）；`admin/chat-channels` 管理权限可跨成员边界读/写（`chat.rs`）；现有独立留存/归档是否赋予回读权没有统一模型 | 需要负责人明确：哪些算独立授权（建议：另行授予的普通空间 ACL、另会与会权、出席派生录制、独立 admin 权限）；它们各自撤销条件；管理读取/导出的数据范围与审计；独立留存与成员回读的隔离。 | 产品/安全/合规负责人；G02 #1043、G13 #1181、G16 #1188、G21 #1153 决策 |
| **E-08** 频道管理员（`S-ADM`）角色的授予/降级入口 | 角色矩阵含频道管理员并说明管理动作边界（#957 角色矩阵要求；§2.2、§4.1） | 创建频道只写 `owner`（`chat_channel_create.sql:65-72`）；加成员只写 `member`（`chat_member_add.sql:74-82`）；`server/crates/edge-contract/src/route_catalog.rs:1086-1131` 的 Chat 成员路由为 `GET /members`（读成员列表，按当前成员资格鉴权）、`POST /members`（增成员，需 owner/admin）、`guest-preview`（访客预检，需 owner/admin）、`members/search`（成员搜索，按当前成员资格/范围过滤）、`DELETE /members/{userId}`（退/删成员，本人或 owner/admin），未见角色修改路由；`chat_channel_update.sql:24-29`、`chat_member_add.sql:57-62` 等只读取/要求 owner/admin，未见授予或降级 admin 的 reducer；`chat_member_remove.sql:99-122` 的继任逻辑假定 admin 已存在。 | `S-ADM` 可能只来自既有/种子/运维数据；公开流程能否产生、降级并审计 admin 角色**待核**，不直接定为缺陷。若 SP-A 要验证频道管理员，需要合法合成路径或改用 owner/cohost。 | 产品/工程/身份负责人（D-10）；若需要，后续票补入口与审计 |

补充静态线索（不单列为差异）：

- 旧 ADR 文本仍引用已删除 Go 时代的 `TestEveryRevokePathEvicts` / `TestEveryRecordingStopPathStopsEgress`（`DES-011:16,34`）；当前基线未见同名 Rust 测试。**待核** SP-B/SP-C 前是否有等价的全路径驱逐/停止覆盖；不能把 ADR 文本当现有测试证据。
- `feature.meet`、`feature.meet_*`、`feature.drive_access_governance`、`feature.chat_compliance` 等默认 OFF；`feature.chat`、`feature.drive` 默认 ON（登记表 `feature_registry.rs:856-903`）。默认值只是注册默认，**不等于租户已授权**；本次未改任何开关。
- 录制/字幕/本地捕获/语义录制/演示的默认关闭状态不构成安全证明；后续启用需按 SP-B/SP-C 独立审批。

## 6. Teams 与 Skype for Business 对照映射

口径：批准范围取 §1.1 的 #957/#954 决定评论；"目标"列来自 #957/#954/#960 与 G 子票；"静态现状"仅来自基线代码。**实际差异全部未实测（NOT RUN）**：下表"结论"只表示目标与基线静态现状的差异，不代表实测差异或通过；缺参考环境、证据或审批的项标"未实测/待核"（§9）。

| 批准范围 / 能力 | 目标入口与角色 | 静态现状 | 结论（不是实测） |
| --- | --- | --- | --- |
| 团队、标准频道、私密频道（#957/#960；G05 #1166） | 团队成员进标准频道；私密频道只限子集；非成员不可见 | 无 Team 对象；`visibility` 只控发现；私密频道 invite-only；org-default 自动加入；目录组授权默认关 | **E-03**；后置 G05 |
| 频道消息、线程、引用、摘要、搜索、离线/增量（#957/#960；G06/G12 #1180） | 成员按当前成员资格与历史区间读取；重入只从新准入起 | 成员 JOIN、历史 floor、搜索 JOIN；重入对普通成员无边界 | 基础已实现；**E-01**；G06/G12 后置 |
| 私聊/群聊（#954/#960；G07 #1167） | 组织成员可发起；成员集合不可变；访客受策略 | DM/group_dm 成员集合不可增删；访客发起受 `canInitiateDm`；联邦外置 | 内部基础已实现；访客/联邦另批 |
| 频道内会议、安排、角色、锁会、移除（#954/#960；G10 #1179） | host/cohost/participant 权限可核对；撤销频道派生权限同时停媒体与实时；独立授权另判；被拒重入不用旧邀请绕过 | 角色/锁/踢/结束/删除实现；kick 失败补偿待核；无独立邀请；组织成员 org-open | 主路径已实现；**E-02/E-05**；SP-B |
| 私聊发起仅参与人可入的会（#960；G09 #1177） | 链接外其他人不能入；受邀者只有会议权；撤销邀请断媒体；正常离会不误删聊天成员 | 当前 org-open by id；无独立邀请对象；离会依赖 RTC 断连/对账；加入既有频道 huddle 不加频道成员 | **E-02**；后置 G09 |
| 文件与聊天附件（#960；G13 #1181） | 获准成员下载；移除后失去成员派生访问；独立文件权限另判；重入不恢复旧附件 | 绑定空间派生角色；附件不可变；聊天消息删除后内容 404；无 ad-hoc ACL；重入 floor 缺口 | 基础已实现；**E-01**；G13 后置 |
| 屏幕共享（#960；G11 #1186） | 限定会议内共享应用窗口；明确演示者/停止/重连；撤权立即停止分享；不暴露其他窗口 | 文档演示/批注/检查点 reducer 与路由存在且默认关（`feature.meet_document_presentation` + `feature.drive`）；**应用窗口选择、无关窗口隔离与窗口级共享撤销无静态证据，未实测** | 文档演示 ≠ 应用窗口共享；**应用窗口共享：未见静态证据 / 待核（G11，SP-B 另批）** |
| 在线状态、忙闲、勿扰（#954；G08 #1176） | 手动勿扰优先；取消恢复；联系人只见允许状态；断线显示未知 | 仅在线布尔；无忙闲/手动勿扰/联系人隐私；通知 DND 时间不是状态 | **E-04**；后置 G08 |
| 撤权/离会/重入（#960；G06/G10） | 撤销覆盖读取、搜索、附件、实时订阅与媒体；正常离会不误删聊天成员；被拒重入不用旧邀请 | 频道/空间 scope_revoked + 重验；会议提交后驱逐；录制按出席；无显式 leave；无 meeting scope 撤销；kick 重试待核 | 部分已实现；**E-05** |
| 访客与外部用户（#957/#954；G17 #1182） | 访客受独立角色/历史范围/下载上限；外部人员单列 | guest 门、`historyFromJoin`、`allow_download`、`canInitiateDm`、lobby 存在；`feature.guest_accounts` 默认关；无外部租户数据 | 边界能力存在；SP-A 不含；另批 |
| 跨组织聊天/共享频道/联邦（#957；G18 #1189） | 跨组织边界、联邦关系、共享频道 | `feature.federation` 默认关；有 federation reducer/路由；未验证 | 范围外；另批 |
| 录制、转写、字幕（#960；G16 #1188） | 单独授权；同意、保留、访问、删除；访客排除 | 录制/字幕/本地捕获/语义录制 reducer 存在、默认关；访客排除已编码；未实测 | 范围外；SP-B/SP-C 另批 |
| 大型活动、应用/机器人、合规留存（#957/#960；G19/G20/G21） | 分别批准；不得按服务端限域推定 | 无大型活动模型；`feature.guest_accounts` 等默认关；合规搜索/留存存在但属管理面 | 范围外；另批 |
| 电话、紧急呼叫、会议室硬件、SIP/联邦/语音信箱/设备认证（#954/#960；G23 #1044） | 只留外部能力接口；未配置明确不可用；不接管号码/紧急路由；原系统继续负责 | 基线无这些端点/模型；本票不实现、不启用 | 范围外；不得接管 |
| Skype for Business 专用差异 | 复用 Chat/Meet；联系人分组/隐私关系、忙闲、勿扰、私聊、群聊、共享、邀请、离会、撤权；原 SIP/联邦/语音信箱/设备认证由原系统负责 | 没有独立 Skype 端点；复用 Chat/Meet 入口；状态/勿扰/联系人隐私不存在；共享能力默认关 | 不能用 Teams 结果给 Skype 记分；G08/G11/G14 分别验证；SP-A 只覆盖基础文本 |
| 原版对照（Teams/SfB） | 获批隔离参考环境、同合成输入、独立副本、相同操作；记录版本/语言/区域/配置 | **未申请、未获批、未实测**；未登录任何参考租户；未做界面/安装状态判定 | 未实测；不得声明等价或通过 |


### 6.1 批准范围、角色与副作用 → 本表覆盖对照

本节只做**覆盖映射**：把 §1.1 的 #957/#954 决定评论与两票问题中的对照要求，落到本表的入口、合成身份与生命周期行；**不等于实测或签审通过**。

#### 6.1.1 批准范围 → 入口与差异

| 批准范围 / 对照要求（§1.1） | 本表覆盖 | 静态判定 |
| --- | --- | --- |
| Teams：标准频道随团队，私密频道仅获准子集，可发现≠可读（#957 决定） | §3.1.1 C-01/C-03/C-04；§4.1；§5 E-03；G05 #1166 | 团队/标准频道对象缺失 → **E-03** |
| Teams：首次加入可读获准留存历史；重入只见本次加入后消息（#957 决定） | §4.1/§4.3；C-06/C-07；S-01/S-05；R-08；F-01/F-04；§5 E-01；G06 #1175 | 只有访客 history floor；普通成员重入 → **E-01** |
| Teams：退出后即刻切断内容、搜索、附件、订阅、会议与媒体（#957 决定） | §4.2；C-05；R-01/S-01/F-01/V-02；§7.5 停止线 2 | **部分实现 / 未证实**（频道/空间与显式 `kick` 路径静态分离；移出频道自动撤销派生会议/媒体未证实，驱逐失败补偿未见 → **E-05**） |
| Teams：独立邀请、合规留存另判；独立留存不赋予成员回读权（#957/#960 决定） | §4.4；A-01..A-04；§5 E-07；G13 #1181、G16 #1188、G21 #1153 | 独立授权目录/留存回读口径待裁定 → **E-07** |
| Teams：Stage 0 仅静态；先 SP-0、另批 SP-A 最小 Web 基础协作，初始不开放附件；容量/录制/扩展/联邦/访客/历史导入分别放行（#957 决定） | §0.2、§0.3、§7.1–7.3、§8；G02 #1043、G03 #1122、G04 #1152、G13 | 本表不授权；附件/访客/联邦/录制另批 |
| Teams 停止线：不能靠隐藏菜单；服务端不能限域、退出后仍可见或在会即停；Graph 不担媒体；电话/会议室仅留接口（#957 决定） | §7.5 引言、第 2/4/7 条；V-09；§6 电话行 | 已写入停止线；当前保持 R0 |
| SfB：共用 Chat/Meet；手动勿扰优先，在线/忙闲/选择分别记录，不得由状态推断会议详情（#954 决定） | C-08、R-04；§5 E-04；G08 #1176 | 仅在线布尔，无状态模型 → **E-04** |
| SfB：私聊发起的会仅原参与者；第三人持链接不能入会（#954 决定） | M-03；§4.4；§5 E-02；G09 #1177 | 当前 org-open、无独立邀请 → **E-02** |
| SfB：单独受邀只有会议权限，不能读原私聊及附件（#954 决定） | §4.4；§5 E-02/E-07；G09 #1177 | 独立邀请对象缺失 → **E-02** |
| SfB：取消参会权断开媒体；普通离会不删原私聊资格（#954 决定） | §4.2；M-08；V-02；§5 E-05；G09/G10 #1179 | 驱逐主路径有；补偿待核、无显式 leave → **E-05** |
| SfB：电话/紧急/会议室仅留能力查询、设备/站点引用、交接与结果回执；未配置禁拨，不接管号码/路由；保留专业系统（#954 决定） | V-09；§0.2；§7.5 第 7 条；G23 #1044 | 基线无端点；范围外，不得接管 |

#### 6.1.2 角色与副作用 → 合成身份与本表行

| 批准角色 / 副作用（#957/#954 问题与决定） | 合成身份 / 本表行 | 覆盖 / 缺口 |
| --- | --- | --- |
| 私聊、群聊参与者 | `S-MEM`；C-09；§4.1 | 内部 DM/群聊基础已实现（静态）；访客/联邦另批 |
| 频道所有者、管理员、成员、非成员 | `S-OWN`/`S-ADM`/`S-MEM`/`S-OUT`；C-02/C-04/C-05/C-06/C-07；§4.1/§4.2 | 管理动作已列；`S-ADM` 来源待核 → **E-08** |
| 团队成员（标准频道）与非成员 | 无 Team 对象；`S-MEM`/`S-OUT` 仅按频道映射；C-01、C-03；§4.1 | **E-03**；G05 |
| 访客、外部人员 | `S-GST`；§2.1、§4.5 第 4 条；§3.8；C-10、A-07 | 访客另批 G17 #1182；联邦/外部 G18 #1189 范围外 |
| 独立受邀者、原参与者 | `S-INV`；§4.4；M-03 | 仅会议权目标；现 org-open → **E-02** |
| 出席过的非成员 | `S-ATT`；§4.4；F-05；§4.2 会议结束 | 出席派生录制已实现（静态）；SP-B/C 另批 |
| 普通空间 ACL 受权人 | `S-ACL`；§4.4；D-03、F-06 | 来源可追溯；独立授权口径 → **E-07** |
| 合规、文件、录制管理员 | `S-COMP`/`S-DRV`；§4.4；A-01..A-04 | 管理面独立；跨租户/审计范围 → **E-07** |
| 禁用、过期身份 | `S-OFF`；§4.2；C-08 访客门 | 部分已实现（静态）；动态未实测 |
| 副作用：首次入组、自助加入、被添加 | `S-MEM`/`S-OWN`/`S-ADM`；C-03/C-04；§4.1 | 已实现（静态）；E-01 历史边界、E-08 角色来源 |
| 副作用：发消息、编辑/删除、附件、搜索、引用、摘要、离线恢复 | `S-MEM`/`S-REJ`；C-06/C-07；S-01/S-05；F-04；§4.3 | 基础已实现；E-01 统一重入边界缺口；G13 |
| 副作用：从频道发起会议、锁会、角色、移除、结束 | `S-OWN`（host）/`S-MEM`（participant）；M-02..M-04；§4.1/§4.2；§2.3 | 主路径已实现；E-02/E-05 |
| 副作用：分享受控文件、外部链接、独立文件权限 | `S-ACL`/`S-ATT`；D-01..D-04、F-01..F-08；§4.4 | 绑定空间/普通 ACL 已实现（静态）；G13 另批；E-07 |
| 副作用：手动勿扰/取消/获准联系人可见 | `S-OWN`/`S-MEM`；C-08、R-04 | 无状态模型 → **E-04**；G08 |
| 副作用：取消参会、普通离会 | `S-INV`/`S-ATT`/`S-MEM`；§4.2/§4.4；M-08、V-02 | 驱逐主路径有；普通离会不删聊天成员；E-05 |

## 7. 隔离方案、证据留存、许可、量化门槛与停止线

### 7.1 隔离方案（后续阶段候选；本票不执行）

Stage 0 当前实际隔离：仅在独立候选文档分支上做文档编辑与只读代码查询；未启动服务、未建数据库、未登录产品、未连接真实数据。

若负责人后来批准动态阶段，建议采用以下**候选**隔离，且每次开工前由安全/工程负责人确认：

| 面 | 候选控制 |
| --- | --- |
| 业务/租户 | 专用合成组织（如 `syn-g01`）；只用合成成员、频道、会议、空间、文件；不复用真实账号、邮箱、租户、日历或号码；不导入生产备份 |
| 数据 | 确定性合成语料（固定种子、唯一可追踪标记、无真实个人信息）；合成录制/字幕仅占位或批准后生成；与生产数据物理分离；仅批准的范围/样本进入 |
| 主机/服务 | 独立 disposable PG17 数据库；独立 gateway 实例与端口；独立 LiveKit/Egress/Valkey/FunASR 实例（loopback 或隔离网段）；独立 S3 bucket/prefix；不复用生产凭证、不使用共享会话/cookie；浏览器/客户端用独立 profile |
| 网络 | 禁止访问外部网络/真实邮件/真实消息投递/外部 webhook/真实 SIP/PSTN；不启用真实号码或紧急路由；参考版对照仅在另批的隔离参考环境进行，不接触生产租户 |
| 权限 | 仅创建验证所需的最小合成角色；`feature.meet*`、guest、federation、recording 等保持关闭，除非该阶段专项批准并记录开关快照；管理员权限仅给合成管理员；开关变更单独审批 |
| 资源台账与清理 | 启动前登记 task/run、路径、PID、容器/网络、镜像、卷、服务、保留期；结束按 [TASK_EXECUTION_AND_CLEANUP](../guides/TASK_EXECUTION_AND_CLEANUP.md) 精确清理；不清理未知/共享资源 |
| 隔离自证 | 运行前保存环境清单、构建/配置/开关指纹、数据摘要、网络阻断探针、账户/租户 ID 清单；运行后核对无外部出站、无生产对象；任何可疑互通立即停止 |

**证明责任**：不能只用"部署在隔离环境"口头说明；每个动态阶段需有可复核的环境清单、配置快照、网络/数据边界证据、清理记录。服务端无法按用户/频道/会议/文件限域时，不开展该范围的试点（#957、#960）。

### 7.2 证据留存

| 证据项 | 最小内容（候选） | 当前状态 |
| --- | --- | --- |
| 本静态交付 | 本文件；引用基线 `5f2985c2619f`（PR 基线 `48dd2ba470d9`）；变更路径；`check-agent-docs.sh` 与链接/行号核验结果 | **已有**（见本文件及 PR 核验记录） |
| 静态引用 | 每个判断的行号、文件摘要、读取日期；不把草稿当权威 | 本文件已带 |
| 动态场景回执（后续） | 用例编号、业务票/范围、构建 commit、客户端/服务端版本、语言/区域、开关快照、角色/合成身份、输入摘要、操作、预期、观察、结果码、失败边界、差异、时间戳、复核人、有效期 | **未开始**（NOT RUN） |
| 原版对照（后续） | 参考端与候选端构建、环境/许可、合成样本及摘要、相同操作、对照值、差异与容忍、证据引用、复核人/有效期 | **未开始**（NOT RUN） |
| 失败/停止证据 | 触发停止线的用例、现场快照、脱敏日志、恢复/清理回执 | **未开始** |
| 审查与签认 | 场景签收、复核人、撤回/过期状态；例外记录 | **未开始** |

规则：

- 证据绑定 commit、diff/输入指纹、选择器、fixture、锁文件/工具版本、配置指纹、平台（[TASK_EXECUTION_AND_CLEANUP](../guides/TASK_EXECUTION_AND_CLEANUP.md) `TASK_EXECUTION_AND_CLEANUP.md:125-139`）；不能用"同一 commit"替代环境绑定。
- 所有验收标准都要有自动化/发布阻断环境测试/带负责人和到期日的例外之一（`AI_ASSISTED_TESTING.md:20-36`）；缺失、跳过、重试后通过不算通过（`AI_ASSISTED_TESTING.md:183-194`）；不能用安装状态、单张截图、模拟界面或工单勾选判定通过（#1005）。
- 独立 oracle：规格/ADR/协议/安全不变量/独立审查；同实现者自证不能代替（`AI_ASSISTED_TESTING.md:164-173`）。
- 证据分层：公开 issue 只放脱敏结论；原始证据/配置/日志放受控存储，仅授权复核人可访问；不含密码、令牌、真实内容、真实个人数据。
- 管理操作审计（actor、对象 ID、动作、时间、结果）与验收证据分开保存；不复制正文/令牌/受限内容（#960）。
- 记录撤回/过期：过期、撤回、环境不符、缺独立复核的证据不能升级（#960）；G03 #1122 要求证据可写、审阅、撤回、过期，且跨范围不能复用。
- 保留期限、访问名单、销毁/复审责任由负责人签认（当前**待裁定**；见 7.4/8）。

### 7.3 许可与批准

| 事项 | 需要谁 | 当前状态 |
| --- | --- | --- |
| Stage 0 静态设计（本表） | 产品/业务、安全、隐私/合规、工程负责人评审 | **未签审**（见 §8） |
| 试点范围、账户、站点、角色、可用功能、禁止操作 | 主管逐项批准/拒绝，不只靠菜单隐藏（G02 #1043） | 未申请、未批准 |
| 数据分类、处理目的、保留期限、删除/复审、独立复核责任 | 隐私/合规负责人 + 业务负责人 | 未定 |
| SP-0 证据治理（写入/审阅/撤回/过期） | 安全/证据治理负责人（G03 #1122） | 未申请 |
| 文件分享/附件、媒体容量、录制/转写/字幕、访客/外部/联邦、迁移 | 各自范围的负责人分别批准（G13/G16/G17/G18/G14 等） | 未申请；`feature.meet*` 等默认关 |
| 第三方软件与 sidecar 许可（LiveKit、Egress、Valkey、FunASR 等） | 工程/法务/采购按当前部署清单与 `THIRD_PARTY_LICENSES.md` 核对 | **待核**；Stage 0 未新增依赖、未安装/启动 sidecar |
| 参考环境许可（Teams / Skype for Business 租户、客户端、设备） | 采购/法务/业务负责人；仅限获批隔离参考环境 | **未申请**；Stage 0 不登录任何租户 |
| 外部服务/数据出口（Graph、连接器、AI、邮件投递） | 隐私/安全/业务负责人逐项批准（#960） | 未申请；未接入 |
| 本票不含 | 号码/紧急路由/eSIM/SIP 中继/付费资源申请 | 禁止；不得接管 |

### 7.4 量化门槛

> **静态覆盖摘要**：6/6 静态入口类别（HTTP / 实时 / 搜索 / 文件 / 媒体 / 管理）已入表；E-01..E-08 共 8 项目标差异/待核仍挂后续承接票，全部动态/原版对照/性能容量证据均为 **NOT RUN**。

**已由仓库标准确定（可直接沿用；不另造数字）**

- 证据可追溯：目标 100% 验收标准 → 真实证据（`AI_ASSISTED_TESTING.md:20-36,81-84`）。
- 关键边界：认证、授权、租户/账号范围、撤销等改动须枚举成功、拒绝、跨租户、重试、幂等、恢复、回滚义务（`AI_ASSISTED_TESTING.md:31-36`）。
- 结构覆盖：新增/变更可测代码 changed-line ≥90%，关键路径 ≥95%（`AI_ASSISTED_TESTING.md:86-96`）；PL/pgSQL 用 reducer/需求/错误路径 pgTAP 证据，不编造行覆盖率（`AI_ASSISTED_TESTING.md:117-119`）。
- 不能用缺失、跳过、重试才通过、过期/撤回的证据（`AI_ASSISTED_TESTING.md:26-29`；#960）。
- 原版对照证据上限：取证据等级、产品声明上限、映射上限与例外限制中的最低值（#960）。

**待负责人裁定的量化项（本表不编造数值）**

| 指标 | 测量口径（建议） | 当前阈值 |
| --- | --- | --- |
| 越权成功数 | 任何非允许角色经 HTTP/实时/搜索/文件/媒体/管理读到、改到、下载、订阅或入会的合成结果 | **必须为 0（候选）**；待签审 |
| 撤权后剩余访问 | 从撤权提交成功到新请求被拒/订阅断开/媒体驱逐的可观察时间；逐入口测量 | 目标上限 **待裁定**（秒/毫秒）；本表不填猜测值 |
| 重入历史泄漏 | 重入前消息在列表、线程、引用、搜索、摘要、增量、附件、通知中出现次数 | **必须为 0（候选）**；待签审 |
| 幂等/重复副作用 | 重试、丢回执、并发加入/移除/踢出时的重复消息、重复审计、重复录制、重复通知 | **必须为 0** 的重复副作用（候选）；待签审 |
| 失败/恢复 | 中断 COMMIT、SFU 失败、Egress 停止失败、worker 重启后收敛与回执 | 每个失败点需预期与回执；时间/重试上限 **待裁定** |
| 容量/规模 | 频道成员数、并发会议/收件人、消息速率、附件大小、录制时长、搜索 QPS 等 | 由业务/工程负责人给出；**未给数字前不开展容量声明** |
| 证据有效期/保留 | 动态回执、原始日志、录制的保留时长、复审/撤回规则 | **待裁定**（G02/G03） |

以上候选阈值需签审确认；未确认前，任何"通过"或"SLA"表述均不成立。停止线是硬约束，不因数值门槛未定而放宽。

### 7.5 停止线（立即停止对应范围，保持 R0）

任一条件出现，停止正在进行的对应范围验证/试点，保留证据与现场，报告负责人；不得用"已知问题""后续修复""界面隐藏"继续或放行。

1. **越权/串读/身份错配**：任一未授权身份经任一入口读到、搜到、下载、订阅或加入不应可见的内容/媒体；跨合成租户或跨范围访问。
2. **撤权失效**：撤销后仍能读、搜、下载、订阅、入会，或旧令牌/旧邀请/旧缓存/旧离线队列恢复访问；SFU 驱逐未确认却宣称已驱逐。
3. **历史/独立授权错误**：重入看到重入前记录或旧附件；独立授权被错误撤销或被当作扩大原聊天权的依据；独立留存被成员回读。
4. **服务端不能限域**：无法按用户/频道/会议/文件限制可见范围或副作用；无法区分访客/外部/管理员范围（#957）。
5. **证据/审批缺口**：缺必需审批、许可、数据处理/保留范围、隔离证明；证据缺失、跳过、过期、撤回、环境不符或不可独立复核；仅有截图/安装状态/模拟界面。
6. **留存/回查不能证明**：必需留存、访问、复核或到期处置无法证明；无法保留可复核的用户结果与失败边界。
7. **未授权能力**：未经批准启用录制/转写/字幕/本地捕获/演示/访客/外部/联邦/扩展/迁移；启用或改变开关；接管真实号码、紧急路由、SIP/语音信箱/会议室硬件；向真实收件人投递或外部发送。
8. **真实环境/数据污染**：接触真实用户/生产数据/生产配置；测试环境出站或访问参考租户外生产系统；把已同步目录交给两套写入者；发生未解释的数据丢失或差异。
9. **测试失败与不稳定**：必需测试失败、跳过、重试后才通过、判定 flaky；出现未解释差异；没有独立复核而要求升级证据等级。
10. **许可/合同问题**：参考环境/侧车/第三方许可、数据处理协议未签或存疑；出现未批准的外部服务/数据出口。

解除停止需：独立复核确认根因与修复、重新跑受影响范围、负责人书面同意并登记新的范围/有效期；不能自动恢复。

## 8. 签审清单

### 8.1 待决定事项（给负责人）

| 编号 | 决定 | 建议选项 / 影响 | 责任人 | 状态 |
| --- | --- | --- | --- | --- |
| D-01 | "获准留存历史"的定义与重入边界（E-01） | 选项：a) 按 G06 后置实现普通成员 floor（首次加入保留获准历史，重入只从新准入）；b) 先限定 SP-A 只验证"不含历史"的最小范围。需明确存量成员、迁移、引用/线程/搜索/摘要/附件/离线恢复的统一边界 | 产品+安全负责人 | **待裁定** |
| D-02 | 会话发起的会议准入与独立邀请的实施排期与策略（E-02） | **已由 #954 锁定要求（不可重开）：**私聊发起的会议仅原参与者可入、转发链接不构成邀请、独立受邀者仅获会议权限且不获原聊天/附件权。待裁定仅限于**实现排期与阶段边界**：a) 按 G09 后置实现仅参与人+可撤销邀请；b) SP-A 暂不开放频道会议/私聊会议验证并保持 R0（不得放宽或视 org-open 为合规） | 产品+安全负责人 | **待裁定（排期/阶段）** |
| D-03 | 团队/标准频道授权映射（E-03） | 选项：a) 引入 Team 对象（G05 后置）；b) 映射到组织默认频道/目录组；c) 不把"团队"作为 SP-A 前置，仅记录差异 | 产品+架构负责人 | **待裁定** |
| D-04 | 手动勿扰与状态可见范围（E-04） | 选项：a) 按 G08 后置实现；b) 明确 SP-A 只显示在线且不宣称忙闲/勿扰；不得用在线状态代替 | 产品+隐私负责人 | **待裁定** |
| D-05 | 移出频道自动撤销派生会议/媒体、`meeting` scope 与 kick 驱逐失败补偿（E-05） | **已由 #957 锁定要求（不可重开）：**移出/退出频道后必须立即切断派生会议与媒体。待裁定仅限于**工程实现与过渡停止线**：自动联动机制与 `meeting` scope 设计、驱逐失败的可观察结果、重试/对账责任人、以及 SP-B 前未闭合时保持 R0 的停机规则（不得弱化 #957 立即撤销要求） | 工程+安全负责人 | **待裁定（实现/停止线）** |
| D-06 | 普通成员 `user_app_entitlements` 是否必须约束 Chat 主路由/Drive（E-06） | 选项：a) 统一在所有 app 路由校验 entitlement（可能改配置/行为）；b) 明确 per-user entitlement 仅用于 guest/其他入口并在文档中说明；需核对是否已是产品目标 | 安全/身份负责人 | **待核** |
| D-07 | 独立授权目录、管理员范围与留存回读（E-07） | 确认哪些授权算"独立"（普通空间 ACL、另会邀请、出席派生录制、admin 权限）；各自撤销；管理导出的范围审计；独立留存不得给成员回读 | 产品/安全/合规 | **待裁定** |
| D-08 | 量化门槛与证据保留 | 撤权传播时限、容量/并发/时延门槛、证据保留期/复审/撤回周期、样本规模；本表未填任何未确认数字 | 业务/安全/工程 | **待提供** |
| D-09 | 是否批准任何动态阶段（SP-0 → SP-A → SP-B）及范围 | 本表不授权；需按 0.3 逐项批准，并满足 G02 #1043 的权限/许可/数据/复核条件；服务端不能限域则保持 R0 | 项目/业务负责人 | **未申请** |
| D-10 | 频道管理员（`S-ADM`）角色的授予/降级路径（E-08） | 选项：a) 由后续票补管理员授予/降级入口并纳入审计；b) 明确 S-ADM 只来自既有/种子数据，SP-A 不验证该角色；c) 本表不设 S-ADM，只用 owner/cohost 管理角色。 | 产品/工程/身份负责人 | **待核** |

### 8.2 评审签署表（当前全部空白）

| 角色 | 评审内容 | 姓名/日期 | 结论（通过/有条件通过/拒绝） | 条件或到期日 |
| --- | --- | --- | --- | --- |
| 产品/业务负责人 | 范围、角色（含 `S-ADM` 入口）、目标差异（E-01..E-04、E-08）与 D-01..D-04、D-10 | — | — | — |
| 安全负责人 | 授权来源、撤权/历史/独立授权、E-05..E-07、停止线 | — | — | — |
| 隐私/合规负责人 | 数据分类、证据、保留、录制/外部/访客范围、许可 | — | — | — |
| 工程负责人 | 静态差距可修复性、SP 前置、实现票、容量/时延 | — | — | — |
| 独立 QA/复核人 | 证据设计、独立 oracle、后续 T0/T1/T2 签收方式 | — | — | — |
| 项目负责人 | 是否允许进入 SP-0/SP-A、范围与预算 | — | — | — |

### 8.3 需随签审提交的最小材料

- [ ] 本表与基线 commit、变更路径、检查结果（`git diff --check`；文档检查）
- [ ] 负责人确认的 0.2 授权边界、0.3 阶段、§5 差异处理决定（D-01..D-10）
- [ ] 若申请 SP-0：证据存储/访问/保留/撤回/复核责任人与期限（G02/G03）
- [ ] 若申请 SP-A：批准的合成账户/站点/角色/功能/禁止操作、隔离清单、开关快照、数据范围、复核人
- [ ] 若申请 SP-B/SP-C：媒体/容量/录制/同意的独立批准与停止线
- [ ] 不将本表当作产品达标、通过验收或允许发布的证据

## 9. 覆盖与未覆盖 / 未知

**本表已静态覆盖**

- Chat：频道创建/发现/自助加入/成员增删/消息读写/线程/收藏/置顶/反应/投票/已读/typing/presence/DM/搜索/附件/管理 console（路由清单 family 12 的 52 条注册与相关 admin 路由）。
- Meet：列表/详情/创建/加入/锁/设置/角色/踢/结束/knock/lobby/breakout/录制/字幕/本地捕获/语义录制/演示/批注/webhook/RTC（family 13 的 47 条注册与 admin recordings）。
- Drive：空间/节点/版本/分块/预览/内容/导出/ACL/共享/搜索/审计/告警/watch（family 14 的 79 条注册与 sharing admin）。
- 搜索、文件、实时、媒体、管理入口的目标授权来源与失败边界；合成身份的首次加入、撤销、重入、独立授权预期差异；隔离、证据、许可、门槛、停止线、签审清单。

**未覆盖 / 未知（不得推定）**

- 任何动态结果：未登录、未入会、未启动数据库/SFU/Egress/ASR/S3、未运行任何测试或对照；**全部 NOT RUN**。
- Teams / Skype for Business 原版行为与对照值：未获批参考环境，未实测；不能给出"可接受差异"的实测结论。
- 浏览器/客户端实际 UI、可访问性、键盘、多语言、移动端、离线；不在本票动态范围。
- 真实 SFU 的信号/媒体行为、加入/离开/断网/重连时序、录制停止与 egress 失败恢复、worker 对账实际收敛；仅见代码路径和测试资产。
- 搜索索引构建/重建延迟、Tantivy/ Tier-1 不一致、清退/缓存行为；仅静态看到 reauth/fallback 设计。
- 并发/竞态（撤权 vs 读取/搜索/下载/订阅；并发加人/移除；最后 owner 继任；重入与并发写入）；仅静态机制，无实测。
- 新成员/迁移成员/历史数据的"获准留存"口径、存量迁移、数据保留与回读边界（E-01/E-07）。
- 访客、外部、联邦、录制/转写/字幕、本地捕获、语义录制、大型活动、扩展/机器人、合规留存/eDiscovery、迁移；均需单独批准，未实测。
- 电话/紧急路由/会议室硬件/SIP/语音信箱/设备认证；未实现、未接管，原系统保留。
- 普通成员 entitlement 的预期（E-06）；管理员跨租户范围（A-03）与独立授权目录（E-07）；需负责人确认。
- 频道管理员（`S-ADM`）角色如何由公开流程产生、降级与审计（E-08）；待核，不以种子数据推定。
- 真实性能/容量/时延/SLA；未给数字，不做声明。
- 其他相邻入口（邮件、日历、通讯录、DAV、SMTP/IMAP、JMAP、agent API、身份管理、迁移控制面）未完整审计；见 3.8。

## 10. 引用与复核

- 票面：[#1005](https://github.com/setjoin/setjoin/issues/1005)、[#957](https://github.com/setjoin/setjoin/issues/957)、[#954](https://github.com/setjoin/setjoin/issues/954)、[#960](https://github.com/setjoin/setjoin/issues/960)、[#948](https://github.com/setjoin/setjoin/issues/948)、[#967](https://github.com/setjoin/setjoin/issues/967)、[#1043](https://github.com/setjoin/setjoin/issues/1043)、[#1122](https://github.com/setjoin/setjoin/issues/1122)、[#1152](https://github.com/setjoin/setjoin/issues/1152)、[#1166](https://github.com/setjoin/setjoin/issues/1166)、[#1175](https://github.com/setjoin/setjoin/issues/1175)、[#1176](https://github.com/setjoin/setjoin/issues/1176)、[#1177](https://github.com/setjoin/setjoin/issues/1177)、[#1179](https://github.com/setjoin/setjoin/issues/1179)、[#1180](https://github.com/setjoin/setjoin/issues/1180)、[#1181](https://github.com/setjoin/setjoin/issues/1181)、[#1186](https://github.com/setjoin/setjoin/issues/1186)、[#1188](https://github.com/setjoin/setjoin/issues/1188)、[#1189](https://github.com/setjoin/setjoin/issues/1189)。
- ADR：[DES-008](../adr/DES-008-chat-visibility-discovery-not-access.md)、[DES-009](../adr/DES-009-chat-bound-drive-space-governance.md)、[DES-011](../adr/DES-011-sfu-peripheral-reducers-are-authority.md)。
- 标准/指南：[AI_ASSISTED_TESTING](../standards/AI_ASSISTED_TESTING.md)、[TASK_EXECUTION_AND_CLEANUP](../guides/TASK_EXECUTION_AND_CLEANUP.md)、[CODE_QUALITY](../standards/CODE_QUALITY.md)。
- 路由全量：`server/crates/edge-contract/src/route_catalog.rs`；`server/crates/edge-contract/src/generated.rs`。
- 主要 reducer/helper：`sql/reducers/chat_scope_helper.sql`、`drive_scope_helper.sql`、`meeting_scope_helper.sql`、`chat_channel_join.sql`、`chat_member_add.sql`、`chat_member_remove.sql`、`chat_message.sql`、`chat_search.sql`、`chat_changes.sql`、`chat_presence.sql`、`notify_chat_state.sql`、`notify_meet_state.sql`、`meeting_join.sql`、`meeting_control.sql`、`meeting_read.sql`、`meeting_create.sql`、`meeting_recording.sql`、`meeting_breakout.sql`、`meeting_lobby.sql`、`drive_search_nodes.sql`、`drive_effective_access.sql`、`rust_drive_content_meta.sql`、`drive_acl_mutation.sql`、`scope_revocations.sql`。
- 主要适配器/网关：`server/crates/http-adapters/src/{chat_channels,chat_b,chat,chat_compliance,drive_core,drive}.rs`、`drive/{b,content,acl}.rs`、`jmap/sync_store.rs`、`jmap/src/{sync_hub.rs,http/push.rs,http/sse.rs,http/presence.rs}`（路径以本文件正文为准）、`server/crates/domains/meet/src/{http/mod.rs,http/b.rs,http/c.rs,livekit.rs,worker.rs}`、`server/crates/domains/chat/src/{channels.rs,members.rs}`、`server/crates/domains/drive/src/{part_b.rs,core.rs}`。

**复核方法**：审阅者先核对 §0 的状态与授权；再抽查 §3 的入口→授权源→代码行；按 §4 合成身份推演应允许/拒绝；对 §5 的 E-01..E-08 给出去留与承接票；最后在 §8 签署。未签署前本表仅为候选，不得作为任何通过或发布依据。
