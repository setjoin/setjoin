# Setjoin 单机部署指南

第一次部署请先阅读[单机安装手册](../guides/SINGLE_NODE_SETUP.md)。本文说明中文操作顺序，具体文件格式、镜像摘要和命令以同一版本的安装手册为准。已有实例请直接使用[升级手册](../guides/UPGRADE.md)。

## 先确认版本和平台

首个 Core GA 的[目标环境](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles)是 **Ubuntu 24.04 LTS x86_64、PostgreSQL 18、PgBouncer 和本机 SeaweedFS**。单机安装器用于少于 100 人、无自动故障切换的部署。其他拓扑请参考[高可用设计](../guides/HA_OVERVIEW.md)。

- **准备正式安装**时，先核对[发布清单和签名](../ref/TRANSACTIONAL_RELEASE.md)、独立取得的信任根和交付物摘要。缺少可信介质或对应的[安装、补丁和恢复验证](https://github.com/setjoin/setjoin/issues/803)时，不应承诺该版本已通过生产验收。
- **本地开发**时，使用指定提交的干净副本，按照[开发构建](../guides/VERIFICATION_COMMANDS.md#development-build)编译 Rust 和 Webmail，再运行[协议检查](../guides/VERIFICATION_COMMANDS.md#focused-protocol-checks)。数据库测试使用独立、可丢弃的 PostgreSQL 17 测试库。测试脚本会改变数据，严禁接入生产库。
- **评估国产平台**时，按[信创平台说明](xinchuang-overview.md)核对具体 CPU、操作系统、数据库和客户环境的实测记录。能交叉编译 ARM64 只说明该构建目标存在。

## 服务和构建产物

[架构说明](../architecture.md)介绍邮件流和职责边界。`setjoind.service` 运行 `setjoind --subsystems=all`，处理 HTTP、登录认证、邮件协议和后台任务。systemd 持有 `setjoind.socket` 和[已启用的协议套接字](../../deploy/generated/unit-catalog.sh)。Webmail、登录和 MFA 共用同一个 HTTPS 站点。

`mailctl` 用于管理、迁移和备份。可选的 `asrbotd` 用于会议字幕。默认单机安装关闭会议和字幕，无需安装 LiveKit、Valkey、Egress 或 FunASR。旧版 Release-N 的独立网关和认证启动器不适用于此版本。

## 安装顺序

1. **选定一套完整的交付物。** 正式环境从已验证的安装包根目录操作。仅做源码安装评估时，先在 `webmail/` 执行 `npm ci`，回到仓库根目录执行 `bash scripts/ci/build.sh`。检查 `server/setjoind`、`server/mailctl`、`server/asrbotd` 和 `webmail/build/`。缺少依赖时脚本会跳过 Webmail，不能据此判定构建完整。
2. **准备专用数据库。** 使用 PostgreSQL 18.6 或后续 18.x 补丁版本，并安装匹配的 contrib 和 pgTAP 扩展包。首次安装需要空数据库、没有既存 Setjoin 角色的专用集群和临时引导管理员。安装器负责创建角色、加载迁移并重新加载 PL/pgSQL Reducer，完成后停用临时管理员。
3. **准备 PgBouncer。** 参考[事务池示例](../../deploy/pgbouncer.ini)与[凭据预置步骤](../guides/SINGLE_NODE_SETUP.md#2-provision-postgresql-and-pgbouncer)。两个连接提示必须指向同一数据库。第一个提供应用和工作进程的池化地址，第二个提供直连 PostgreSQL 的地址。示例分别使用本机端口 5433 和 5432。
4. **准备对象存储。** 按[本机 SeaweedFS 步骤](../guides/SINGLE_NODE_SETUP.md#3-provision-local-seaweedfs)先生成并预置同一组 S3 密钥，再挂载身份配置文件并启动固定摘要的镜像。仅在回环地址开放 9000 端口，验证 `mailblobs` 存储桶的读写权限。
5. **运行安装器。** 在所选版本的根目录执行 `sudo bash deploy/scripts/install.sh`，核对主机名、HTTPS 监听地址、两条数据库连接和 S3 端点。首次管理员由本机 `mailctl bootstrap-admin` 创建。若中途失败，保留脱敏记录，先查明已完成的步骤，切勿重复初始化数据库。

应用请求通过 `DB_DSN` 使用受行级安全策略约束的 `setjoin_app`。直连的 `DB_DIRECT_DSN` 用于监听数据库通知。跨租户任务使用独立的 `DB_WORKER_DSN`。迁移专用的 `DB_OWNER_DSN` 不得传给运行时服务。用安装器生成的配置文件启动服务，勿把整个 `config.env` 或数据库凭据文件载入服务。

## 验证和日常操作

在安装主机上查看服务及日志。

```bash
sudo setjoinctl status
systemctl status setjoind.service setjoind.socket
journalctl -u setjoind.service --since "5 min ago"
```

按[安装后检查](../guides/SINGLE_NODE_SETUP.md#5-verify-the-installation)验证受信任的 HTTPS 证书、`/health`、`/ready` 和 `/.well-known/jwks.json`。确认管理员可以登录，使用测试邮箱收发邮件、同步并读取附件。安装服务成功只完成了其中一步。

## TLS 和 DNS

按[证书续期与 PEM 部署](../guides/EDGE_TLS_ACME_MIGRATION.md)配置受信任的证书和私钥。内置 ACME 已退役。仅开放业务实际启用的监听端口。数据库、连接池和 S3 回环端口不应对外开放。

以下为 DNS 记录示例。发布前请替换域名、地址、公钥和策略，并核对实际发信路径。

| 记录类型 | 名称 | 值 | 说明 |
|----------|------|-----|------|
| A | mail.example.com | `<服务器公网 IP>` | 邮件服务器地址 |
| MX | example.com | `mail.example.com` 优先级 10 | 邮件交换记录 |
| TXT | example.com | `v=spf1 mx -all` | SPF 记录 |
| TXT | default._domainkey.example.com | `v=DKIM1; k=rsa; p=<公钥>` | DKIM 记录 |
| TXT | _dmarc.example.com | `v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com` | DMARC 记录 |

## 升级和恢复

按[升级手册](../guides/UPGRADE.md)准备 `mailctl backup` 恢复集及校验结果，在[独立环境演练还原](../guides/RESTORE_REHEARSAL.md)。仅有数据库转储无法恢复附件和配置。禁止单独回退未同步的数据库虚拟机快照。遇到中断时，保留状态和凭据，按[恢复手册](../guides/UPGRADE_RECOVERY.md)处理。

[部署就绪演练](../guides/UNIFIED_DEPLOYMENT_READINESS.md)在专用环境中验证不同阶段，不能替代所选签名版本的单机实测。参阅[常见问题](faq.md)和[中文索引](README.md)。
