# 在飞工作快照

更新于 2026-12-17。

状态以 GitHub 上的 issue 和标签为准，这里是快照。更新规则见 [AGENTS.md](AGENTS.md) 的"协作"一节。这里只写还没结束的事，结束后从这里删掉。待办和未核实的发现见 [plans/README.md](plans/README.md)。

## 在飞

- #350 访客创建与后继请求关联（PR #352，分支 `antigravity/350-visitor-flow`，执行/claude 接管）。已合入最新 main。独立评审 6376101789 的 P1（预览规则挤掉正式注册的列表和创建记录）与列表共享存储优化均已在新 head 完成并补回归；待新 head 的完整验证、CI、Codex 与独立复审，PR 保持草稿。隔离验收使用模拟 Jev，现场站点继续沿用原配置。合并后删除本条。
- `.github/workflows/ci.yml` 的 e2e 失败后串行补跑（`npx playwright test --last-failed --workers=1`）：#353 未动，是否去掉待协调者决定；需要的话另开 PR。决定后删掉这条。

## 约定与已知情况

- `tests/security-lab/effectiveness/recordings/README.md`「录制步骤」写明验收线程不持有密钥，与业主批准由本线程执行补录的口径冲突；2026-12-12 的决定未涉及这一点，待业主统一。
- 标签已建（状态、执行、类型、发版前冒烟）。颜色和说明仍是 GitHub 默认值，尚未设置。
- 功能级越权的 T4d（原 #230 的后续，#230 已关闭未合并）范围没有确认，还没有建 issue。
- chrono 0.4.45 的 RUSTSEC-2026-0543 例外写在 `deny.toml`，复查日期 2027-02-26；chrono 不再在依赖图里时删掉这条例外。
