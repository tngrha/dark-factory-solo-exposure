# Dark Factory Solo — Exposure

Team: Dark Factory Solo (solo entrant). Track: Exposure.

Built by a three-seat Band Desktop factory (Coordinator / Builder / Reviewer),
all seats on OpenCode with the free `opencode/big-pickle` model. Total model
spend: **$0**.

## Stage reached

**Stage 4.** All four stage folders are complete services. On the shipped
checks the Reviewer recorded stages 1–4 passing
(`harness run --track exposure --stage 4 --mode host`), and the independent
spec-derived review of stage 4 finished GREEN (95/95 checks) at commit
`e22d9d6`. The organizers' full run decides the final claimed stage.

## How to read this repository

- `FACTORY.md` — the factory design, seat setup, measured time and cost,
  what failed, and how bad results are caught. Start here.
- `mandates/` — one generic mandate per seat (`coordinator.md`,
  `builder.md`, `reviewer.md`), exactly as the seats ran them, each naming
  its harness and model.
- `room.json` — the full Band room log the code came from, downloaded
  unchanged from the Band console.
- `usage.json` — output of `python -m harness usage`. It reads only Claude
  Code and Codex session logs, so it records 0 sessions for this factory;
  the OpenCode usage is reported manually in `FACTORY.md`.
- `stage-1/` … `stage-4/` — each folder is a complete, buildable service
  (Dockerfile + RUN.md + source) for that stage, carried forward and
  extended from the previous stage. Nothing under `stage-N/` was written
  or edited by hand; the commit history is the seats' history as made.

## Run a stage

Follow the folder's `RUN.md`. In short:

```sh
docker build -t exposure-stage4 stage-4
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage4-data:/data exposure-stage4
```

`PORT` sets the listening port, state persists in the `/data` volume across
restarts (including kill -9), and the service uses no outbound network at
runtime. `GET /health` returns `{"status":"ok"}`; the operations dashboard
is at `/dashboard`.
