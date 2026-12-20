# Factory — Dark Factory Solo

Three seats in one Band Desktop room built this service. Every seat ran the
same free model, and the whole run cost **$0 in model/API spend**.

## Seats

| Seat | Owns | Harness | Model |
|---|---|---|---|
| Coordinator | Turns each stage spec into a numbered requirements ledger (one row per sentence/clause, obligation or written waiver, no blanks), routes ledger → Builder → Reviewer, tracks revisions. Writes no production code. | OpenCode 1.19.6 | `opencode/big-pickle` |
| Builder | Implements only the ledger rows assigned to it, building to the spec rather than to any shipped checks. Commits small (message cites row IDs) and posts the full committed revision to the room at handoff. | OpenCode 1.19.6 | `opencode/big-pickle` |
| Reviewer | Independent black-box verification from the spec and ledger. Writes its own checks, never reads the Builder's tests first, and gives a RED/GREEN verdict with a repro for every finding. Fixes loop Builder → Reviewer; nothing merges on a red or missing check. | OpenCode 1.19.6 | `opencode/big-pickle` |

The mandates in `mandates/` are the exact texts the seats ran with. They are
generic: they describe how each seat works, not what it is building, so the
same three mandates can be pointed at a different problem.

## Setup (enough to stand it up)

1. One Linux VPS (Ubuntu 24.04, 2 CPU / 16 GB, already owned) running
   Band Desktop 0.6.3, Docker, and OpenCode 1.19.6. No seat needed a paid
   login: `opencode/big-pickle` is a free-tier model in OpenCode.
2. Create three seats (Coordinator, Builder, Reviewer), paste each seat its
   mandate from `mandates/`, and put all three in one room.
3. Keep the result repository separate from the challenge package and the
   factory inputs. Each stage is its own complete folder (`stage-1/` …
   `stage-4/`) with its own Dockerfile, RUN.md and source; the next stage
   starts as a copy of the previous folder and widens the copy.
4. Dispatch once per stage: the human message mentions the Coordinator and
   carries the complete task and spec. Handoffs inside the room use literal
   `@handles` and paste the complete task and spec (split into numbered
   messages when long), so no seat depends on context outside the room.
5. Run one harness check at a time. Parallel checks overload a small
   machine and fail on timing, not on the code.

## Design choices and why

- **Ledger before code.** The Coordinator converts the spec into numbered
  rows before anyone builds. Ambiguity becomes a written ASSUMPTION row
  instead of a guess buried in code, and every commit and review verdict
  cites row IDs, so coverage is countable rather than a vibe.
- **Reviewer never sees the Builder's tests.** Checks are written from the
  spec and ledger only. That is what let review catch defects the shipped
  checks and the Builder both missed (below).
- **One room, one repository, stages in order.** A later spec is never
  opened early and an earlier stage folder is never changed once the next
  spec is open, so each folder honestly shows the requirements as they
  accumulated.
- **Free model everywhere.** The constraint was zero budget. The trade-off
  is speed and reliability: the free model is slow and one seat turn died
  mid-task (below). The factory design (ledger + independent review) is
  what made a weak free model produce a stage-4 service anyway.
- **Standard library only, no runtime network.** Each stage service is a
  single Python file on the standard library, state in a `/data` volume,
  so it builds and runs identically in a clean container.

## Measured time and cost

All times WIB (UTC+7). Delivery time as the guide defines it (first to last
seat message in the room) is in `room.json`; the commit timeline is:

| When | What |
|---|---|
| 2026-12-19 22:06 | Single dispatch sent to the room |
| 2026-12-19 22:39 | Stage-1 commit `da260cd` |
| 2026-12-19 22:46 | Reviewer verdict RED on stage 1 (104/110 ledger obligations checked) |
| 2026-12-19 22:47 → 2026-12-20 07:37 | Room dormant overnight (failure below) |
| 2026-12-20 07:37 | One human resume message (disclosed below) |
| 2026-12-20 07:40 | Stage-1 fix commit `704a08c` |
| 2026-12-20 08:05 | Stage-2 commit `9ac8a03` |
| 2026-12-20 08:43 | Stage-3 commit `a85ba2e`; review fixes `a2dfad7` 09:07 |
| 2026-12-20 09:32 | Stage-4 commit `4fcd263` |
| 2026-12-20 09:59 | Stage-4 fix commit `e22d9d6`; Reviewer recheck GREEN (95/95) |

Active building time was roughly 3.5 hours of seat work (22:06–22:47, then
07:37–10:03) inside a ~12-hour wall-clock window that includes the
overnight dormancy. **Cost: $0 model/API spend** — all seats ran the free
`opencode/big-pickle` model with no paid login; the VPS was already owned.
`usage.json` records 0 sessions because `harness usage` reads only Claude
Code and Codex logs; this section is the manual OpenCode usage report:
3 seats × OpenCode 1.19.6 / `opencode/big-pickle`, ~3.5 active hours,
$0 spend. Token counts are not exposed by the free tier, so time and spend
are what we report.

## What failed, and how the factory caught or recovered from it

- **Stage-1 review caught a real blocker.** Idempotent refusals returned
  HTTP 500 instead of 409/404, and exposure reset when an in-range version
  changed. The Reviewer's spec-derived checks (104/110 obligations) found
  both; a RED verdict blocked stage 2 until the fix commit landed.
- **Stage-4 review caught a defect the shipped checks passed.** After
  importing a stage-3 document, the computed `as_of` floor could exceed the
  highest accepted day, making every past read return 422. The shipped
  harness passed stages 1–4 on that revision; the Reviewer's 95 independent
  checks went 94/95, the Builder fixed the floor, and the recheck went
  GREEN at 95/95 with no regression.
- **The room went dormant overnight.** The Builder's turn died mid-fix at
  22:47 on 2026-12-19. Seat restarts did not wake it: Band refused to
  re-deliver the pending message ("cannot verify that this request was not
  submitted"), so the factory sat idle for ~9 hours with the fix half
  applied and uncommitted. Recovery was one human resume message at 07:37
  on 2026-12-20 restating the original dispatch and the pending task —
  no new design input, but it is human steering between dispatches and we
  disclose it rather than hide it; it is visible in `room.json`. Work then
  resumed from the pending fix and finished all four stages the same
  morning. Lesson: a free-model seat can die silently mid-turn; the ledger
  and the room log are what made the state recoverable without restarting
  the run.

## How bad results are caught

Independent review with spec-derived checks and reproducible findings
(input, expected, actual), coverage reported as
obligations-with-checks / total, a RED verdict blocking the next stage
until fix + recheck, and the shipped harness run against the exact
committed revision the Builder posted. Twice in this run that loop changed
the outcome: stage 1 and stage 4 both shipped a defect that only the
Reviewer caught.
