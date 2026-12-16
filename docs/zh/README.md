# SetJoin 管理文档（中文）

本目录包含面向中国系统管理员的 SetJoin 邮件系统管理文档。

[项目目录](../agents/PROGRAM_STATUS.md#first-core-ga)列出首个 Core GA 各阶段的负责工单和交付证据。[GitHub 工单](https://github.com/setjoin/setjoin/issues)记录规格与验收条件。[术语表](../../CONTEXT.md)解释项目用语。[架构决策索引](../README.md#decisions)说明两份 ARCH-012 的区别及历史工单编号的对应关系。[客户 Exchange 替代资格](https://github.com/setjoin/setjoin/issues/1)单独验收。

## 从这里开始

- 新主机先看[中文部署指南](deployment-guide.md)，再按[单机安装手册](../guides/SINGLE_NODE_SETUP.md)部署。已有主机请查阅[升级手册](../guides/UPGRADE.md)和[隔离还原演练](../guides/RESTORE_REHEARSAL.md)。
- 要了解服务器组成或验证源码，请查阅[架构](../architecture.md)、[开发构建](../guides/VERIFICATION_COMMANDS.md#development-build)和[协议检查](../guides/VERIFICATION_COMMANDS.md#focused-protocol-checks)。[部署就绪演练](../guides/UNIFIED_DEPLOYMENT_READINESS.md)另需专用环境。

## 文档索引

| 文档 | 说明 |
|------|------|
| [admin-console-guide.md](./admin-console-guide.md) | 管理控制台完整操作指南，涵盖全部 27 个管理模块 |
| [deployment-guide.md](./deployment-guide.md) | 部署指南，包含国产化平台（信创）适配说明 |
| [identity-sso-guide.md](./identity-sso-guide.md) | 身份源与单点登录配置指南（SAML/OIDC/Kerberos/LDAP） |
| [security-features.md](./security-features.md) | 安全功能说明（DLP、反垃圾邮件、DKIM/DMARC/SPF、隔离、频率限制） |
| [compliance-features.md](./compliance-features.md) | 合规功能说明（电子取证、内容搜索、保留策略、归档、审计日志） |
| [faq.md](./faq.md) | 常见问题与故障排除（中国市场场景） |

## 目标读者

- 企业 IT 系统管理员
- 信息安全管理员
- 合规审计人员
- 运维工程师

## 术语约定

本系列文档遵循以下术语规范：

| 英文术语 | 中文术语 | 说明 |
|----------|----------|------|
| Mailbox | 邮箱 | 不使用"邮件箱" |
| Administrator | 管理员 | 不使用"行政" |
| Console | 控制台 | 使用"管理后台"或"控制台" |
| Domain | 域 / 域名 | 根据上下文选用 |
| Compliance | 合规 | — |
| Audit | 审计 | — |
| eDiscovery | 电子取证 | — |
| Content Search | 内容搜索 | — |
| Retention Policy | 保留策略 | — |
| Migration | 迁移 | — |
| Trace | 跟踪 | — |
| Quarantine | 隔离 | — |
| Dashboard | 仪表盘 | — |
| Webhook | Webhook | 保留英文（业内通用） |
| DMARC | DMARC | 保留英文（协议名称） |
| SAML | SAML | 保留英文（协议名称） |
| OIDC | OIDC | 保留英文（协议名称） |
| LDAP | LDAP | 保留英文（协议名称） |

## 信创（Xinchuang）兼容性

参阅[信创平台评估](xinchuang-overview.md)，分别核对构建目标、实际测试记录和客户验收范围。首个 Core GA 目标为 Ubuntu 24.04 LTS x86_64、PostgreSQL 18、PgBouncer 和本机 SeaweedFS。其他操作系统、CPU 或数据库组合需要独立验证。

---

返回英文文档：[../README.md](../README.md)
