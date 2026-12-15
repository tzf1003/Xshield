# 在飞工作快照

更新于 2026-12-15。

状态以 GitHub 上的 issue 和标签为准，这里是快照。更新规则见 [AGENTS.md](AGENTS.md) 的"协作"一节。这里只写还没结束的事，结束后从这里删掉。待办和未核实的发现见 [plans/README.md](plans/README.md)。

## 在飞

- #350 访客创建与后继请求关联，分支 `antigravity/350-visitor-flow`（执行/antigravity）。草稿待评审。隔离验收使用模拟 Jev，现场站点继续沿用原配置。

- #333 每周文档审计 issue（执行/claude）：由 #334 合并时关闭。
- #334 文档审计 PR，草稿，分支 `claude/docs-audit-2026-12-14`（执行/claude）：等新 head 的独立评审和 CI；等协调者对 PR 正文「需要协调者判断的问题」作决定。合并后删除本节。

## 约定与已知情况

- `tests/security-lab/effectiveness/recordings/README.md`「录制步骤」写明验收线程不持有密钥，与业主批准由本线程执行补录的口径冲突；2026-12-12 的决定未涉及这一点，待业主统一。
- 标签已建（状态、执行、类型、发版前冒烟）。颜色和说明仍是 GitHub 默认值，尚未设置。
- 功能级越权的 T4d（原 #230 的后续，#230 已关闭未合并）范围没有确认，还没有建 issue。
- chrono 0.4.45 的 RUSTSEC-2026-0543 例外写在 `deny.toml`，复查日期 2027-02-26；chrono 不再在依赖图里时删掉这条例外。
