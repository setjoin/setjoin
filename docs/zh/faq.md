# SetJoin 常见问题 (FAQ)

> 本文档汇总中国市场环境下的常见安装、配置和故障排除问题。

## 目录

1. [安装与部署](#安装与部署)
2. [数据库配置](#数据库配置)
3. [DNS 配置](#dns-配置)
4. [证书配置](#证书配置)
5. [邮件发送与接收](#邮件发送与接收)
6. [身份认证与 SSO](#身份认证与-sso)
7. [国产化平台适配](#国产化平台适配)
8. [性能优化](#性能优化)
9. [备份与恢复](#备份与恢复)
10. [合规与安全](#合规与安全)

---

## 安装与部署

### 首次单机安装从哪里开始？

先查阅[中文部署指南](deployment-guide.md)，再按[同一版本的单机安装手册](../guides/SINGLE_NODE_SETUP.md)依次准备数据库、连接池、对象存储和可信交付物。首个 Core GA 目标为 Ubuntu 24.04 LTS x86_64、PostgreSQL 18、PgBouncer 和本机 SeaweedFS。已安装的主机请走[升级流程](../guides/UPGRADE.md)。

### 为什么找不到独立的网关或认证服务？

本版本由 Rust 编写的 `setjoind` 同时提供 Webmail、登录、邮件协议和后台任务。用 `sudo setjoinctl status` 查看已注册的服务，核对 `setjoind.service` 和 `setjoind.socket`。早期 Release-N 的独立启动器已退役。管理和备份使用 `mailctl`，会议字幕才需要 `asrbotd`。

### 如何从源码验证？缺少 Webmail 怎么办？

在选定提交的干净副本上按[开发构建步骤](../guides/VERIFICATION_COMMANDS.md#development-build)操作。源码安装脚本需要同一版本的服务端及 Webmail 静态文件。请先安装 Webmail 的 npm 依赖，否则构建脚本会跳过前端。使用[协议检查](../guides/VERIFICATION_COMMANDS.md#focused-protocol-checks)核对实际选中的测试。开发测试用 PostgreSQL 17 的结果不能替代发布环境验收。

### 无法直接访问 GitHub，如何准备离线安装？

通过组织批准的渠道获取[签名介质、清单和签名](../ref/TRANSACTIONAL_RELEASE.md)。从独立渠道取得受信任的发布密钥并先验证交付物。手工复制的开发二进制文件不能作为已签名的安装包。

## 数据库配置

### 如何排查数据库连接问题？

核对[连接配置和端口](../guides/SINGLE_NODE_SETUP.md#2-provision-postgresql-and-pgbouncer)。应用和工作进程分别以 `setjoin_app`、`setjoin_worker` 连接 PgBouncer。数据库通知使用应用角色直连 PostgreSQL。迁移使用独立的 `setjoin_owner`，禁止将其凭据传入服务。检查端口、凭据和角色是否匹配，不要把所有连接改为同一管理员账号。

### 能否直接换用 PolarDB for PostgreSQL？

请按实际产品、版本和部署模式核对[数据服务验证要求](../design/release-maturity-and-first-ga-boundary.md#data-service-profiles)。需要单独验证扩展、事务、通知、行级安全和备份恢复。详见[信创平台说明](xinchuang-overview.md)。

---

## DNS 配置

### Q: 在中国电信网络下，DNS 记录传播很慢怎么办？

- 使用国内 DNS 服务商（DNSPod、阿里云 DNS、华为云 DNS）
- 减小 TTL 值（在迁移前设置为 300 秒）
- 等待 24-48 小时让全国 DNS 缓存刷新

### Q: 中国联通的用户收不到邮件怎么办？

- 检查服务器 IP 是否在联通的黑名单中
- 联通对 25 端口管控较严，建议使用 587 端口提交外发邮件
- 联系联通申请 IP 白名单（需要提供 ICP 备案号和企业资质）

### Q: 中国移动（CMCC）的用户邮件被拦截怎么办？

- 中国移动使用独立的垃圾邮件过滤系统
- 确保 SPF、DKIM、DMARC 全部正确配置
- 向中国移动提交 IP 信誉申诉

---

## 证书配置

### Q: 应该使用哪个 CA 的 SSL 证书？

国际通用：
- Let's Encrypt（免费，自动续期）
- DigiCert / GeoTrust

国内推荐：
- **CFCA（中国金融认证中心）**：金融和政府行业首选
- **沃通 (WoSign)**：国内 CA
- **天威诚信 (iTrusChina)**：国内 CA
- 阿里云 SSL 证书、腾讯云 SSL 证书、华为云 SSL 证书

### 如何部署和更新证书？

按[证书部署手册](../guides/EDGE_TLS_ACME_MIGRATION.md)提供服务器所需的 PEM 文件，核对 HTTPS、SMTP 和 IMAP 各自使用的证书。SM2 签名算法的测试不能证明特定国密 TLS 证书、浏览器或代理组合可用。

---

## 邮件发送与接收

### 如何评估第三方 SMTP 中继？

先核对供应商支持的协议、TLS 要求和组织发信政策。用测试邮件验证发件身份、回执和退信路径。第三方供应商的配置示例不能替代[本版本的 SMTP 契约](../../server/crates/protocols/smtp/DOX.md)。

### Q: 如何从网易企业邮/腾讯企业邮/阿里企业邮迁移到 SetJoin？

使用迁移管理功能：

1. 登录管理后台 → **迁移 (Migration)**
2. 点击 **新建迁移**
3. 选择源类型：
   - **网易企业邮**：IMAP 迁移 (`imap.qiye.163.com:993`)
   - **腾讯企业邮**：IMAP 迁移 (`imap.exmail.qq.com:993`)
   - **阿里企业邮**：IMAP 迁移 (`imap.qiye.aliyun.com:993`)
4. 输入源邮箱的账户密码（或管理员授权）
5. 启动迁移

**注意事项：**
- 部分企业邮服务商可能限制 IMAP 并发连接数
- 建议分批迁移（每次 50-100 个邮箱）
- 迁移完成前不要关闭源邮箱服务

---

## 身份认证与 SSO

### Q: 如何与钉钉集成 SSO？

SetJoin 支持钉钉 OIDC 协议。在钉钉开放平台创建应用后：
- 在 SetJoin 管理后台添加 OIDC 身份源
- 发行者 URL: `https://login.dingtalk.com`
- 填入客户端 ID 和密钥

### Q: 如何与飞书 (Feishu) 集成 SSO？

飞书支持 OIDC 和 SAML。推荐使用 OIDC：
- 在飞书开放平台创建企业自建应用
- 获取 App ID 和 App Secret
- 在 SetJoin 添加 OIDC 身份源

### Q: 如何与 Active Directory 集成？

1. 在管理后台 → **身份源** → 添加 LDAP 身份源
2. 配置 AD 连接参数：
   - 主机：`ldaps://dc01.example.com:636`
   - 基础 DN：`DC=example,DC=com`
   - 用户过滤器：`(&(objectClass=user)(mail=%s))`
3. 可选：启用 Kerberos/SPNEGO 实现域内 SSO

---

## 国产化平台适配

### 能否在麒麟、统信 UOS、鲲鹏或飞腾平台部署？

请先核对[构建目标和实测范围](xinchuang-overview.md)。ARM64 是构建目标之一。麒麟、统信 UOS 及各具体硬件组合需要独立的实机验证。记录 CPU、操作系统版本、数据库、密码算法、浏览器和实测结果后，再按客户采购或认证要求核验。

## 性能优化

### 如何评估 3000 用户的部署容量？

单机安装手册面向少于 100 名用户的场景。规划更大部署时，请结合[高可用设计](../guides/HA_OVERVIEW.md)，以实际并发、邮件量、存储、备份窗口和容量测试结果为依据。

### Q: 邮件搜索很慢怎么办？

- 确保 PostgreSQL 的 `shared_buffers` 和 `effective_cache_size` 配置合理
- 在搜索字段上创建适当的索引
- 使用内容搜索的 KQL 查询限定日期范围
- 考虑使用 PostgreSQL 全文搜索 (tsvector)

---

## 备份与恢复

### 如何验证备份可以恢复？能否使用 OSS 或 OBS？

按[升级手册](../guides/UPGRADE.md)创建并验证恢复集，再按[隔离还原演练](../guides/RESTORE_REHEARSAL.md)核对数据库、附件、配置和恢复后服务。单独的数据库转储不能证明应用可恢复。不要单独回退未同步的数据库虚拟机快照。

首个 Core GA 目标使用本机 SeaweedFS。外部对象存储需要对照[数据服务要求](../design/release-maturity-and-first-ga-boundary.md#data-service-profiles)验证实际版本、接口能力和恢复行为。

---

## 合规与安全

### Q: 如何满足等保三级要求？

参考 [合规功能说明](./compliance-features.md) 中的等保映射表，关键措施：
1. 启用 MFA 双因子认证（等保三级强制要求）
2. 配置国密算法（SM2/SM3/SM4）
3. 启用审计日志并保留 12 个月以上
4. 配置异地备份
5. 实施三权分立（超级管理员/用户管理员/只读管理员/审计员）

### Q: 如何配置 DLP 防止个人信息泄露？

具有 `mail.security` 权限的管理员可在管理后台的 **Rules** 页面打开 **DLP patterns**，填写名称和正则表达式，选择严重级别和启用状态后保存。[策略预览](../ref/RULES.md#preview-an-unsaved-policy)中的关键词、置信度、附件类型和大小仅用于预览。

下列正则表达式可用于初步匹配。请用测试数据核对误报和漏报。

- 身份证号正则：`[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]`
- 手机号正则：`1[3-9]\d{9}`
- 银行卡号正则：`\d{16,19}`

[外发策略](../../sql/DOX.md#dlp)可按严重级别执行拦截（`block`）、隔离已发送副本（`quarantine`）、标记管理员通知（`notify_admin`）或警告（`warn`）。只有 `block` 会拒绝发送。

首个 Core GA [不提供 DLP 豁免](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)。提交时命中拦截策略的邮件不会进入外发审批队列，也不会通知审批人。普通审批和管理员预览都不能放行此类邮件。发送前会根据当前策略重新检查最终内容。此时若命中拦截策略，系统会撤销本次审批决定，原申请保持待审批，邮件不会发出。

### Q: 邮件需要留存多久？

- 《网络安全法》要求网络日志留存不少于 6 个月
- 等保二级建议邮件留存 1 年以上
- 等保三级建议关键业务邮件留存 3-7 年
- 金融行业（银保监会要求）建议留存 5 年以上
- 建议在保留策略中设置分层保留规则

---

> 如有其他问题，请联系 SetJoin 技术支持团队或查阅英文文档。
