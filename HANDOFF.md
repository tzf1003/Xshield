# 在飞工作快照

更新于 2026-12-11（#297 增量补录与探活早停）。

状态以 GitHub 上的 issue 和标签为准，这里是快照。更新规则见 [AGENTS.md](AGENTS.md) 的"协作"一节。这里只写还没结束的事，结束后从这里删掉。待办和未核实的发现见 [plans/README.md](plans/README.md)。

## 在飞的 PR

| PR | 内容 | 状态 | 关联 issue |
|---|---|---|---|
| #308 | 靶场 Jev 回放零未命中的 CI 断言；录制器逐次记录失败的 HTTP 状态码与原因，遇到超时或非 2xx 即停止；`--probe [N]` 探活，上限 20 次真实调用；Jev 中继复用 HTTP keep-alive 连接；`--jev record-missing` 增量补录（`claude/issue-297-jev-replay-ci`） | 草稿 | #297 |

## 等你决定

- #297 重录仍未开始。2026-12-11 的探活在复用连接后早停：1 次真实调用，第 1 次在读取应答时于 2002 ms 超时（`TimeoutError: The read operation timed out`，无 HTTP 状态码），未重录，`quick.jsonl` 未变（`jev-failures.jsonl`：seq 1，reason timeout，elapsed_ms 2002）。前一次探活（复用连接前）：3 次真实调用，第 1 次 200，第 2、3 次在 TLS 握手阶段分别于 2011 ms、2017 ms 超时。尚未区分的是：这次的读超时是上游推理耗时，还是预热的空闲连接被对端关闭后，重试时的握手吃掉了预算（失败行不记重试；连接在 `lab.py` 的 `_protection` 里、学习段之后才预热，之间隔着边缘启动）。待你定：何时再探活（`--probe`）。探活干净后用 `--jev record-missing` 增量补录，约 120 次真实调用；它已在本 PR 实现，未在真实 Jev 上跑。另：`recordings/README.md`「录制步骤」写明验收线程不持有密钥，与业主批准由本线程执行探活的口径冲突，待业主统一。

## 约定与已知情况

- 标签已建（状态、执行、类型、发版前冒烟）。颜色和说明仍是 GitHub 默认值，尚未设置。
- 功能级越权的 T4d（原 #230 的后续，#230 已关闭未合并）范围没有确认，还没有建 issue。
- chrono 0.4.45 的 RUSTSEC-2026-0543 例外写在 `deny.toml`，复查日期 2027-02-26；chrono 不再在依赖图里时删掉这条例外。
- 远端仍有不符合 `claude/*`、`antigravity/*` 命名的旧分支（`feat/*`、`fix/*`、`ci/*`、`envelope-hook/*` 等）。它们保留，新工作不沿用这些名字；是否清理待定。
