# 在飞工作快照

更新于 2026-12-12（#297 用修复后的代码重新补录，连接失败重试按业主决定保留）。

状态以 GitHub 上的 issue 和标签为准，这里是快照。更新规则见 [AGENTS.md](AGENTS.md) 的"协作"一节。这里只写还没结束的事，结束后从这里删掉。待办和未核实的发现见 [plans/README.md](plans/README.md)。

## 在飞的 PR

| PR | 内容 | 状态 | 关联 issue |
|---|---|---|---|
| #308 | 靶场 Jev 回放零未命中的 CI 断言；录制器记录失败的 HTTP 状态码与原因；`--jev record-missing --no-early-stop` 增量补录（超时与非 2xx 照录，连接失败重试）；quick.jsonl 已用修复后的代码补录 123 次（2026-12-12），回放未命中 0，待评审合入。P4、P7 门槛未通过，超时条数差异与回放门槛退出码由 #329 跟踪，本 PR 不放宽门槛（`claude/issue-297-jev-replay-ci`） | 草稿 | #297 |
| 草稿（`claude/issue-330-jev-timeout-retry`） | Jev 单次调用超时后重发一次（`JEV_TIMEOUT_ATTEMPTS = 2`，`crates/xshield-judge/src/engine.rs`）。快速回放 `--jev replay` 因重发未命中 8 次（3395 次调用，与 `quick.jsonl` 的 8 条 `timed_out` 录制吻合），CI 回放步骤失败；回放门禁如何计重发待 owner 决定（方案 A/B/C，见 https://github.com/tzf1003/Xshield/issues/330#issuecomment-7649019784），决定前不合并 | 草稿，等用户 | #330 |

## 约定与已知情况

- `recordings/README.md`「录制步骤」写明验收线程不持有密钥，与业主批准由本线程执行补录的口径冲突；2026-12-12 的决定未涉及这一点，待业主统一。
- 标签已建（状态、执行、类型、发版前冒烟）。颜色和说明仍是 GitHub 默认值，尚未设置。
- 功能级越权的 T4d（原 #230 的后续，#230 已关闭未合并）范围没有确认，还没有建 issue。
- chrono 0.4.45 的 RUSTSEC-2026-0543 例外写在 `deny.toml`，复查日期 2027-02-26；chrono 不再在依赖图里时删掉这条例外。
- 远端仍有不符合 `claude/*`、`antigravity/*` 命名的旧分支（`feat/*`、`fix/*`、`ci/*`、`envelope-hook/*` 等）。它们保留，新工作不沿用这些名字；是否清理待定。
