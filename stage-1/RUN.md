# Stage 1 Exposure service

## Build and run

```
docker build -t exposure-stage1 /home/birru/dark-factory/band-work/result/stage-1
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage1-data:/data exposure-stage1
```

`PORT` sets the listening port. State is persisted at `/data/state.json`; the named volume keeps it across container restarts, including kill -9. No outbound network is used at runtime.

## Assumptions

- `POST /tokens` accepts exactly `{team_id, token, day}` to rotate a team token, or `{role: "feed"|"scanner", token, day}` to rotate the feed or scanner token.
- Exposure instances are reconciled at scan/advisory publication days; fix-by is set when an exposure opens and never changes.
- Plan selection follows the §14 baseline ranking by weight on the plan day, tie-broken by deployment_id then advisory_id, choosing the oldest released newer version outside every advisory range.
- Error responses use the documented `{"error":{"code","message"}}` shape; validation failures are 422.
