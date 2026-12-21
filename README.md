# ghost-of-sparta-exposure

Submission repository for **Starfield x BAND: Dark Factory** — **Exposure** track.

Built by a 4-seat autonomous Band Desktop factory (`Planner`, `Builder`, `Checker`, and `Frontend Agent`) using pure Python stdlib services, append-only fsync'd persistence, and independent adversarial verification.

## Repository Contents

| Path | Description |
| :--- | :--- |
| `FACTORY.md` | Engineering report covering factory seats, handoffs, defects caught, performance, and Nebius spend |
| `mandates/` | Generic seat mandates (`planner.md`, `builder.md`, `checker.md`, `frontend-agent.md`) |
| `room.json` | Exported Band Desktop room transcript (gates 1 & 2 evidence) |
| `stage-1/` | Exposure Stage 1 service (verified commit `4e540c0`) |
| `stage-2/` | Exposure Stage 2 service + self-contained `/dashboard` UI (verified commit `9e09ff4`) |
| `stage-3/` | Exposure Stage 3 implementation (HEAD `8fbd7dd` — linear max-volume planning) |
| `stage-4/` | [Add if completed / pending remaining credits] |
| `submission-deck.pdf` | Judge presentation deck |
| `[Video Link]` | Demo video link (add before submission) |

## Verification Summary

- **Stage 1 (`4e540c0`):** 249 focused tests passed; shipped harness **8/8 pass** (0 leaks, 0 fabrications).
- **Stage 2 (`9e09ff4`):** 385 focused tests passed; shipped harness **8/8 Stage 1 + 12/12 Stage 2 pass** (0 leaks, 0 fabrications); 47,988 version-order pairs cross-checked with 0 mismatches.
- **Stage 3 (`8fbd7dd`):** Cold max-volume planning reduced from **120.8s → 0.54s** (`fe4c33b`); 1,000-slot max-volume plan budget pinned (`8fbd7dd`).
- **Docker / Isolated Mode:** Pending clean-container verification on GitHub Actions or a Docker-capable host (`stage-1/` and `stage-2/` hosts lacked a container runtime during the room run).

## Quick Verification Commands

```bash
# Run Stage 1 & 2 harness checks (requires challenge repo venv)
python -m harness check --all

# Run isolated Docker verification before flipping repo to Public
python -m harness check --mode isolated --all
```

> **Note:** Check `stage-2/RUN.md` before final push — the header text still reads `# Exposure — Stage 1` and should be updated to `# Exposure — Stage 2`.
