# 在飞工作快照

更新于 2026-12-16。

状态以 GitHub 上的 issue 和标签为准，这里是快照。更新规则见 [AGENTS.md](AGENTS.md) 的"协作"一节。这里只写还没结束的事，结束后从这里删掉。待办和未核实的发现见 [plans/README.md](plans/README.md)。

## 在飞

- #335 文档审计待判断项跟进（执行/claude），分支 `claude/335-docs-audit-followup`，PR #336 关联 #335。业主 2026-12-15 的决定已写入 PR 正文和计划表（§1、§8、§11、§12）。业主接受由 #346 一次合并全部批次（第 4 项，#341 已关闭）；第 5 项两句已实现、文档不改（#342 已由 #345 关闭）；第 2 项的按路由清除开 #348；第 8 项开 #343。第 6 项（导入上限）待业主定（峰值已测，见 plans/README.md 第 15 行）。console-e2e 低负载重跑通过（见 PR 正文）；#349 已由 #353 关闭。等交叉评审（业主安排）和 CI；合并后删除本节。
- `.github/workflows/ci.yml` 的 e2e 失败后串行补跑（`npx playwright test --last-failed --workers=1`）：#353 未动，是否去掉待协调者决定；需要的话另开 PR。决定后删掉这条。
- #343 控制台文档核对（docs/06 §6.4、docs/07 §7.10 对照 web/console，执行/claude），分支 `claude/343-console-doc-audit`，草稿 PR 关联 #343。等另一会话的交叉评审、Codex 对新 head 的结论和 CI；合并后删除本条。

## 约定与已知情况

- `tests/security-lab/effectiveness/recordings/README.md`「录制步骤」写明验收线程不持有密钥，与业主批准由本线程执行补录的口径冲突；2026-12-12 的决定未涉及这一点，待业主统一。
- 标签已建（状态、执行、类型、发版前冒烟）。颜色和说明仍是 GitHub 默认值，尚未设置。
- 功能级越权的 T4d（原 #230 的后续，#230 已关闭未合并）范围没有确认，还没有建 issue。
- chrono 0.4.45 的 RUSTSEC-2026-0543 例外写在 `deny.toml`，复查日期 2027-02-26；chrono 不再在依赖图里时删掉这条例外。
