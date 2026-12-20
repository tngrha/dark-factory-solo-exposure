# Stage 2 Exposure service

Stage 1 plus ecosystems, four version grammars, slot-counted plans, yanked releases,
freezes, stage-1 state import and the operations dashboard.

## Build and run

```
docker build -t exposure-stage2 /home/birru/dark-factory/band-work/result/stage-2
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage2-data:/data exposure-stage2
```

`PORT` sets the listening port. State is persisted at `/data/state.json`; the named volume
keeps it across container restarts, including kill -9. No outbound network is used at
runtime.

Then open `http://localhost:8080/dashboard` for the operations dashboard, or use the API.

## Assumptions

- `POST /tokens` accepts exactly `{team_id, token, day}` to rotate a team token, or
  `{role: "feed"|"scanner", token, day}` to rotate the feed or scanner token.
- Packages are identified by ecosystem and name; an omitted `ecosystem` means `plain`.
  Records always carry the ecosystem, including `plain`.
- A release is matched by version order, not text, so a differently-written version that is
  the same version counts as already released or already yanked.
- Exposure instances are reconciled at scan/advisory publication days; fix-by is set when an
  exposure opens and never changes; continuous in-range version changes keep it open and
  update only its `version`.
- A plan's upgrades for one non-plain package to the same version share one slot; each
  plain upgrade uses its own slot.
- The starting policy (§14 with the Stage 2 changes) ranks open exposures by weight, skips
  frozen deployments on the plan day, skips yanked releases, and takes the oldest version
  that closes the exposure within the remaining slot budget, passing over exposures no
  version closes.
- Error responses use the documented `{"error":{"code","message"}}` shape; validation
  failures are 422.
