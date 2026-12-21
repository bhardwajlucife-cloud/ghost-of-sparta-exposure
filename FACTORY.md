# FACTORY.md — Starfield x BAND: Dark Factory (Exposure Track)

## 1. Factory Overview

This submission documents the autonomous 4-seat Dark Factory built for the **Starfield x BAND: Dark Factory — Exposure** track by **Pratyush Bhardwaj** (`bhardwajlucife`). All engineering stages were executed inside Band Desktop room `fb140390-fd18-40e5-90f4-7daf04cb713a` (`16 Dec 2026, 11:13:37 pm`), orchestrated by `dark-factory-runner` using the **BAND Python SDK (`band-sdk[langgraph]`)** and **LangGraph** (`LangGraphAdapter`, `InMemorySaver`, `recursion_limit=300`, `temperature=0.2`).

### Seats, Asymmetric Model Routing & Mandates

To balance reasoning depth with fast code iteration and token budget, the factory uses **asymmetric model routing** on **Nebius Token Factory** (`https://api.tokenfactory.nebius.com/v1/`):

| Seat Name | Handle | Model | Reasoning Effort | Tools | Mandate File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Planner** | `@bhardwajlucife/planner` | `moonshotai/Kimi-K3.1-Pro` | `max` | `read_file`, `list_files` | `mandates/planner.md` |
| **Builder** | `@bhardwajlucife/builder` | `deepseek-ai/DeepSeek-V4.1-Flash-1017-fast` | `high` | `read_file`, `list_files`, `write_file`, `run_shell` | `mandates/builder.md` |
| **Checker** | `@bhardwajlucife/checker` | `moonshotai/Kimi-K3.1-Pro` | `max` | `read_file`, `list_files`, `write_file`, `run_shell` | `mandates/checker.md` |
| **Frontend Agent** | `@bhardwajlucife/frontend-agent` | `deepseek-ai/DeepSeek-V4.1-Flash-1017-fast` | `high` | `read_file`, `list_files`, `write_file`, `run_shell` | `mandates/frontend-agent.md` |

**Design Rationale:**
- **Planner** has read-only tools (`read_file`, `list_files`) and cannot write application source code, enforcing strict separation between specification decomposition and implementation.
- **Checker** runs on `Kimi-K3.1-Pro` (`max` effort) so independent adversarial review, edge-case probing, and spec audits use the strongest reasoning tier.
- **Builder** and **Frontend Agent** run on `DeepSeek-V4.1-Flash-1017-fast` (`high` effort) for rapid implementation, test generation, and UI iteration, with non-overlapping file ownership (`Frontend Agent` owns only `dashboard.html`).
- A `practice` mode (`--mode practice`) routes all four seats to `DeepSeek-V4.1-Flash-1017-fast` for low-cost dry runs; the submitted run used `--mode final`.

---

## 2. How to Stand Up This Factory

1. Provision a Linux/Codespace environment with Python 3.12+ and Docker.
2. Run `scripts/setup.sh` from `dark-factory-runner` to clone `band-ai/starfield-buildathon-2026`, create `.venv`, install `harness/requirements.txt`, `band-sdk[langgraph]`, `langchain-openai`, and `playwright`, and initialize `band-work/result`.
3. Export `NEBIUS_API_KEY` and per-seat `*_AGENT_ID` / `*_API_KEY` environment variables.
4. Launch all four seats in `--mode final` via `scripts/start.sh` (which runs `run_factory.py --mode final` detached via `setsid` and logs token usage to `~/factory_usage.jsonl` via `UsageLogger`).
5. Dispatch each stage specification in Band Desktop; the band plans, implements, verifies, and commits autonomously.

---

## 3. Stage Progression & Defects Caught

### Stage 1 — Core Service & Durable Persistence (`4e540c0`)
- **Implementation:** Pure Python standard library (`19` tracked files under `stage-1/`), append-only `fsync`'d log + atomic snapshots, RW lock, and §14 starting policy.
- **Adversarial Review Loop (Checker Rejected `98aac36`):**
  1. `98aac36` — Initial build passed 173 focused tests and 8/8 shipped harness checks, but **Checker rejected it** for two §13 state-transfer defects:
     - Digest-valid malformed imports missing nested fields (`deployments.d1.last_scan_day`, advisory range `fixed`, plan upgrade `package`/`version`/`deployment_id`) raised `KeyError` and dropped the connection (`RemoteDisconnected`) instead of returning `422 validation_failed`.
     - Malformed cached idempotency entries lacking `response` imported as `204` and crashed retries with `KeyError: 'response'` at `api.py:164`.
  2. `02da383` — Builder added strict `field()`/`text_field()`/`int_field()` helpers, required `path`/`body`/`status`/`response` on cached entries, added defensive replay, and fixed a flaky concurrency test (213 tests passed; Checker verified 16 malformed-import cases, 50-way concurrency, and `SIGKILL` recovery).
  3. `4e540c0` — Full loader audit adding exact `validate.mapping` allowlists across 6 nested objects (`deployments`, `advisories`, `exposures`, `plans`, `changes`, `idem`) plus a `500 internal_error` catch-all in `Api.handle`.
- **Verified Outcome:** **249 focused tests passed**; shipped harness **8/8 pass** (0 leaks, 0 fabrications); 18 adversarial malformed-import cases rejected cleanly with unchanged state.

### Stage 2 — Multi-Ecosystem Ordering, Rules & Dashboard (`9e09ff4`)
- **Ownership Split:** `Builder` owned backend, tests, and integration (`stage-2/` excluding `app/dashboard.html`); `Frontend Agent` owned exclusively `stage-2/app/dashboard.html` (27,267 bytes, MD5 `684660332c12cda6295c7ed9860a7e0d`, zero external deps, 1 inline `<style>`, 1 inline `<script>`, no `innerHTML`, no storage APIs).
- **Key Features:** `plain`/`wren`/`heron`/`crane` version grammars and cached orders (Checker cross-checked **47,988 pairs against `world_2.order` with 0 mismatches**), `(ecosystem, package)` composite keys, `/yanks`, `/freezes`, slot-maximal planning, Stage-1 import normalization, and unauthenticated `GET /dashboard` with all 11 static `data-testid` anchors.
- **Verified Outcome:** **385 focused tests passed**; shipped harness **Stage 1: 8/8 pass** and **Stage 2: 12/12 pass** (`highest contiguous stage: 2`, 0 leaks, 0 fabrications).

### Stage 3 — Requirements, `via`, Historical Reads & Linear Planning (`8fbd7dd`)
- `a896900` — Initial Stage 3 implementation: `requires`, `via` top-level reachability, atomic set-maximal plans, `as_of` historical reads.
- `f064070` / `a89cf60` — Replaced fixed bundle cutoff with iterative deepening; made Rule 4 exact with no upgrade cutoff and a budget that cannot cost legality.
- `6bc97cd` / `878e282` — Refused missing, wrong-type, and unknown nested requirement fields cleanly with refusal-retry coverage.
- `fface76` / `f8498e2` — Enforced §4 permission and path-ID check order before body parsing and pinned path-ID vs. body-ID precedence.
- `fe4c33b` — Made maximum-volume planning linear: **120.8s → 0.54s cold** (**223.7× speedup**) with Rule 4 intact.
- `8fbd7dd` — Pinned the 1,000-slot maximum-volume plan budget.

---

## 4. Max-Volume Performance Benchmarks

Workload: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages/deployment, 180 days.

| Operation | Stage 1 (`02da383`) | Stage 2 (`9e09ff4`) | Stage 3 (`fe4c33b` / `8fbd7dd`) |
| :--- | ---: | ---: | :--- |
| Read | `0.054s` | `0.057s` | — |
| Write | `0.107s` | `0.138s` | — |
| Plan | `0.380s` | `0.496s` | **120.8s → 0.54s cold** (223.7× speedup, 1,000-slot budget pinned) |
| Reset | `0.012s` | `0.012s` | — |
| Import | `0.653s` | `0.827s` | Stage 2 export: `5,719 KiB` (Stage 1: `4,271 KiB`) |

---

## 5. Model Spend, Operational Recovery & Verification

- **Provider:** Nebius Token Factory (`https://api.tokenfactory.nebius.com/v1/`, tenant `aitenant-e00rwbbqeg8vtva8g8`)
- **Billing Window:** `16 Nov, 2026 – 16 Dec, 2026`
- **Measured Spend:** **\$32.04 subtotal** + **\$5.77 VAT** = **\$37.81 total** (halted at `-\$8.31` balance when credits exhausted after Stage 3).
- **Operational Recoveries:**
  - **Transient delivery errors:** Stage 2 initial message deliveries to Builder and Checker hit internal runtime errors on attempt 1 and succeeded on attempt 2.
  - **Alpine Chromium / Playwright musl mismatch:** Playwright's Debian Chromium binary failed on Alpine musl (`ENOENT` / missing `ld-linux-x86-64.so.2`) and Alpine Chromium crashed on `SkFontMgr_FontConfigInterface.cpp:163`; resolved using Alpine `chromium`, VS Code's bundled Alpine `node`, `LD_LIBRARY_PATH`, and a custom `FONTCONFIG_FILE` pointing to Open Sans.
  - **Container Verification:** Because the Alpine Codespace host lacked a Docker daemon, clean-container verification (`python -m harness run --track exposure --build . --mode isolated --all`) is automated via `.github/workflows/docker-verify.yml` on `ubuntu-latest`.
