# Xshield

**基于会话上下文的越权拦截 WAF · Jev 模型判定 · Rust**

Xshield 部署在源站前，按登录会话检查访问路径。它关联源站返回的对象、具体操作和可选的页面观察，在请求到达源站前执行判定。对已配置保护的 JSON 响应，网关在交付前再检查一次。

在控制台选择 **四项接入 · Jev 逐次判定**，填写域名、源站、会话位置和基础入口。这个模式逐次分析业务请求，支持先观察再启用拦截。公开静态文件需要明确确认。既有站点保留原来的判定方式。参阅[接入与回退](docs/03-admin-config-audit.md#323-逐次判定)和[效果验证](docs/04-deployment-testing.md#48-逐次判定验收)。

## 当前状态

2026-11-01 设计重置为 v4：只保留"会话上下文 + Jev 判定"这一条主线，单管理员、配置最少，大量删减 v3 的审批、资格账本、探针、证据链和校准体系。

代码已按 v4 实现：网关（`xshield-edge` + `xshield-judge`）、控制面（`xshield-control`）、控制台（`web/console`）和 `migrations/` 都是 v4。`xshield-core` 的 v3 专用模块及相关测试已删除。v3 机制、模块和环境变量的去留见 [05 删减清单](docs/05-v3-removal.md)。v3 的文档、测试结果和 CI 状态记录在提交 `ad524d4` 及 [CHANGELOG](CHANGELOG.md) 中。

## 文档

| 编号 | 文档 |
|---|---|
| 00 | [产品定位与核心规则](docs/00-overview.md) |
| 01 | [请求判定流程](docs/01-request-flow.md) |
| 02 | [Jev 判定](docs/02-jev.md) |
| 03 | [管理员、配置与判定日志](docs/03-admin-config-audit.md) |
| 04 | [部署与验收](docs/04-deployment-testing.md) |
| 05 | [从 v3 到 v4 的删减清单](docs/05-v3-removal.md) |
| 06 | [控制台界面设计](docs/06-console-ui.md)（可点击原型：[design/console-v4](design/console-v4/README.md)） |
| 07 | [控制台与请求追溯：技术方案](docs/07-console-architecture.md) |
| 08 | [显式状态机](docs/08-state-machines.md)（对象学习的位置与自动变更，图由代码生成并由测试校验） |

## 仓库地图

`crates/`（Rust：`xshield-edge` 数据面、`xshield-judge` 模型判定、`xshield-control` 控制面、`xshield-core` 领域逻辑、`xshield-postgres` 存储）、`web/console`（控制台）、`migrations/`（PostgreSQL 迁移）、`scripts/`（验证与回归脚本）、`tests/`（靶场与集成回归）、`docs/`（v4 设计文档；`docs/design-records/` 是设计稿、规划和评审记录，不是规格）、`design/`（控制台可点击原型，不参与构建）。

## 运行与验证

```bash
python3 -m pip install -r scripts/requirements.txt
python3 scripts/validate_library.py     # Schema、样例与文档链接
python3 scripts/measure_effectiveness.py # 防护有效性快速测量，学习段需要 PostgreSQL（docs/04 4.6）
scripts/verify_all.sh                    # fmt、clippy、测试、PostgreSQL 与控制台
./dev.sh                                 # 本地开发栈
docker compose up -d --build             # 参考部署（先按 docs/04 4.1.1 准备 .env）
```

构建输出很大，请把 `CARGO_TARGET_DIR` 指向大容量卷。
