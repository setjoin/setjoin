# Setjoin 信创平台评估

面向运维、采购和验收人员。请按具体版本、硬件和服务组合核对证据。[2026-05-31 的旧版概述](https://github.com/setjoin/setjoin/blob/6bb40717b15395775d6cbcfddb97b080d40c919c/docs/zh/xinchuang-overview.md)列举过鲲鹏、飞腾和龙芯等候选配置，不能据此推断已完成适配或认证。

## 构建目标

[Linux 构建脚本](../../scripts/ci/cross-build.sh)在对应的工具链容器中选择目标。下表只说明可选择的构建参数。

| 参数 | Rust 目标 | glibc 基线 |
|---|---|---|
| `x86_64` | `x86_64-unknown-linux-gnu` | 2.28 |
| `arm64` | `aarch64-unknown-linux-gnu` | 2.28 |
| `loong64` | `loongarch64-unknown-linux-gnu` | 2.36 |

本版本使用 Rust 服务端 `setjoind`、PostgreSQL 与 PL/pgSQL Reducer、SvelteKit Webmail 和按需部署的外围服务。参阅[架构](../architecture.md)与[单机部署步骤](deployment-guide.md)。

## 实测与发布范围

[开发实测记录](../guides/VERIFICATION_COMMANDS.md#development-run-on-2026-12-16)列出对应提交、WSL2 Ubuntu 26.04.1 x86_64 环境、PostgreSQL 17.12 测试结果和未验证项。

首个 Core GA 的[服务器和数据服务目标](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles)为 Ubuntu 24.04 LTS x86_64、PostgreSQL 18、PgBouncer 和本机 SeaweedFS。核对[发布验证工单](https://github.com/setjoin/setjoin/issues/803)中的最终介质摘要、全新安装、补丁升级、套接字交接和隔离恢复结果。

Ubuntu ARM64、麒麟、统信 UOS、openEuler、Anolis 和 LoongArch 需独立验证，在满足对应门槛前均按 Beta 处理。交叉编译、模拟器运行、开发用 PostgreSQL 17 测试和安装包目录结构都不能证明目标机器已通过验证。

针对外部数据库，请查阅[数据库能力与 Reducer 兼容性矩阵](../../sql/xinchuang/README.md)，核对每项结论及其证据。还需要验证扩展、角色与行级隔离、事务与通知、备份恢复及升级。连接成功无法覆盖这些要求。

## 客户验收

记录 CPU 型号、操作系统发行版及补丁、数据库版本、对象存储、密码算法与证书、浏览器版本和测试报告。对照客户要求核验真实设备和部署环境。国密算法单项测试不能代替整套系统的合规认证。[Exchange 替代验收](https://github.com/setjoin/setjoin/issues/1)单独核对 Outlook、AD 和迁移结果。

参阅[常见问题](faq.md)和[中文索引](README.md)。
