# Stage 4 Exposure service

Stage 1 to 3 plus advisory amendments and withdrawals, exploits reported late with `since`,
exposure history restated by moment, late scans, `known` views of what the service knew,
accepted risk, and Stage-3 export import.

## Build and run

```
docker build -t exposure-stage4 /home/birru/dark-factory/band-work/result/stage-4
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage4-data:/data exposure-stage4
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
- `requires` is stored beside the release feed. A requirement is `{package, range}` in the
  releasing package's ecosystem; ranges keep the text they were written with and compare in
  that ecosystem's order. Self-requirements, duplicates, more than 10, and malformed ranges
  are `422 validation_failed`.
- `via` is computed from the requirement graph of the packages the deployment runs, in
  package order (ecosystem, then name). Requirements that name a package the deployment
  does not run are ignored for edges but still make a requirement not hold.
- Plans carry a deployment's upgrades out together: rule 3 is checked against the
  post-upgrade versions of the whole deployment (requirements of, and on, every upgraded
  package), and rule 4 is checked against the whole plan's slots.
- The starting policy (§14 with the Stage 3 changes) walks ranked open exposures, only adds
  an upgrade when rule 3 allows it, takes the oldest closing version, passes over exposures
  no version closes, and when a walk adds nothing takes the first closable exposure and adds
  a smallest rule-3-allowed set of its deployment's upgrades (a bounded search).
- `as_of` is an integer from 0 to the highest accepted day (and at least the floor set by a
  Stage-2 import); past fleet state is rebuilt from recorded scans, changes, advisory
  publication and exploitation days. `fix_by` comes from the exposure instance open that day.
- Error responses use the documented `{"error":{"code","message"}}` shape; validation
  failures are 422.
- Exposures are derived from the recorded history (scans, advisory revisions, withdrawals) in
  moment order: requests by `day`, same-day requests in the order the service accepted them.
  `opened_day` is the first moment of the current run, and `fix_by` uses the advisory's
  severity on the day read (highest accepted day, or `as_of`).
- A scan may be up to 14 days behind the highest accepted day; after a Stage-3 import, no
  scan may be dated before the highest day the document records.
- `known` is accepted only with `as_of`, from `as_of` to the highest accepted day (and at
  least the import floor); it replays as if only requests accepted before the first request
  with a day greater than `known` had been made.
- An acceptance covers its deployment and advisory from its `day` to its `until`; on a
  covered day the exposure is not overdue and weighs 0, and rule 4 and the starting policy
  leave it out on the plan's day.
