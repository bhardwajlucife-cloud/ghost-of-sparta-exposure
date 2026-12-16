# Exposure — Stage 1

A backend that tracks what an organization's deployments run, which published
advisories that software is exposed to, and which upgrades to make each day with
the maintenance time available. Only the HTTP API is required.

## Build and run

```sh
docker build -t exposure-stage-1 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-1
```

The service listens on `PORT` (default `8080`) and keeps its state in `DATA_DIR`
(default `/data`). Mount a volume there to keep state across a container restart;
the service also survives a kill with no shutdown, because every acknowledged
mutation is fsync'd before its response is sent.

Without Docker:

```sh
PORT=8080 DATA_DIR=/tmp/exposure python -m app
```

The image is standard-library Python only: nothing is installed at run time and
the service makes no outbound requests.

## Health

```sh
curl -s localhost:8080/health
# {"status":"ok"}
```

## Callers

Every endpoint except `/health` and `/_test/*` needs `Authorization: Bearer <token>`.
A reset body names the feed, scanner, ops and team tokens:

```sh
curl -s -X POST localhost:8080/_test/reset -H 'Content-Type: application/json' -d '{
  "teams": [{"team_id": "t1", "token": "team-token-t1"}],
  "deployments": [{"deployment_id": "d1", "team_id": "t1",
                   "criticality": 3, "windows": [0, 3]}],
  "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token"}'
```

## Endpoints

| Method | Path | Caller |
|---|---|---|
| GET | `/health` | anyone |
| POST | `/_test/reset`, `/_test/import` | anyone |
| GET | `/_test/export` | anyone |
| POST | `/tokens` | ops |
| POST | `/releases` | feed |
| POST | `/advisories` | feed |
| POST | `/advisories/{advisory_id}/exploited` | feed |
| GET | `/advisories/{advisory_id}` | ops |
| POST | `/deployments/{deployment_id}/scans` | scanner |
| POST | `/deployments/{deployment_id}/changes` | ops |
| GET | `/deployments/{deployment_id}` | its team, ops |
| GET | `/exposures` | a team (its own), ops |
| POST | `/plans` | ops |
| GET | `/summary` | ops |

`POST /releases`, `POST /advisories`, `POST /advisories/{id}/exploited`,
`POST /deployments/{id}/scans`, `POST /deployments/{id}/changes`, `POST /tokens`
and `POST /plans` also need an `Idempotency-Key` header of 1 to 200 characters.

Errors are `{"error": {"code": "<code>", "message": "<text>"}}`.

## A worked example

```sh
H='Content-Type: application/json'
K='Idempotency-Key: k1'
curl -s -X POST localhost:8080/releases -H "$H" -H 'Authorization: Bearer feed-token' \
     -H "$K" -d '{"package":"libz","version":"1.0.0","day":0}'
curl -s -X POST localhost:8080/releases -H "$H" -H 'Authorization: Bearer feed-token' \
     -H 'Idempotency-Key: k2' -d '{"package":"libz","version":"1.2.0","day":0}'
curl -s -X POST localhost:8080/advisories -H "$H" -H 'Authorization: Bearer feed-token' \
     -H 'Idempotency-Key: k3' -d '{"advisory_id":"A1","package":"libz",
       "ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],
       "severity":75,"likelihood":120,"day":0}'
curl -s -X POST localhost:8080/deployments/d1/scans -H "$H" \
     -H 'Authorization: Bearer scanner-token' -H 'Idempotency-Key: k4' \
     -d '{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}'
curl -s localhost:8080/exposures -H 'Authorization: Bearer ops-token'
curl -s -X POST localhost:8080/plans -H "$H" -H 'Authorization: Bearer ops-token' \
     -H 'Idempotency-Key: k5' -d '{"day":0,"slots":1}'
curl -s localhost:8080/summary -H 'Authorization: Bearer ops-token'
```

## Tests

```sh
python -m pytest tests -q
```

The tests drive the service in-process through its HTTP handler, so they need no
network and no Docker.

## Layout

| Path | What it holds |
|---|---|
| `app/api.py` | routing, the order of checks, every response shape |
| `app/state.py` | the state and the rules that change it |
| `app/store.py` | the durable log, snapshots and the read/write lock |
| `app/domain.py` | fix-by days and exposure weights |
| `app/validate.py` | strict validation of the shapes the contract names |
| `app/server.py` | the threaded HTTP server |
| `tests/` | focused tests: contract, edge cases, concurrency, durability, planning |
