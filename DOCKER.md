# Running ECDAT with Docker

This document covers the full containerized stack: the FastAPI backend, the
React frontend, and the `runtime_lab` TLS demo services. One command builds
and starts all of it.

## What's containerized

```
docker-compose.yml (repo root)
    backend          FastAPI (analysis/api/), port 8000
    frontend         React build served via nginx, port 80 -> host 3000
    tls12-service    included from runtime_lab/docker-compose.yml, port 443 -> host 8443
    tls13-service    included from runtime_lab/docker-compose.yml, port 443 -> host 8444
```

`tls12-service`/`tls13-service` are not redefined here — the root
`docker-compose.yml` pulls them in via Compose's `include:` directive so
there is exactly one definition of those services. See
[`runtime_lab/README.md`](runtime_lab/README.md) for what they are and why
they exist (the short version: two real, throwaway TLS servers for the
Runtime Observation / Drift demo, so it doesn't depend on a public site).

## Prerequisites

- Docker Desktop (or an equivalent Docker Engine + Compose v2) running locally.
- Nothing else — the backend and frontend images build their own
  dependencies (`requirements.txt` and `package.json`/`package-lock.json`
  respectively) inside the container. You do not need Python, Node, or any
  package installed on your host to run this.

## Quick start

```bash
# One-time: generate the TLS lab's self-signed certs
# (re-run any time to rotate them, e.g. to demo drift)
./runtime_lab/certs/generate_certs.sh

# Build and start everything
docker compose up -d --build
```

Then:
- Frontend: **http://localhost:3000**
- Backend API docs (Swagger UI): **http://localhost:8000/docs**
- Backend health check: `curl http://localhost:8000/api/v1/dashboard/summary`
- TLS lab: `openssl s_client -connect localhost:8443 -brief` (expect `TLSv1.2`), `openssl s_client -connect localhost:8444 -brief` (expect `TLSv1.3`)

## Seeding real data

Nothing is pre-loaded — the dashboard starts empty until you scan something:

```bash
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{"repository_path": "demo_scenarios/runtime_corroborated"}'
```

Refresh `http://localhost:3000` — Dashboard, Findings, PQC, and Migration
should now show real data. `repository_path` is any path inside the
repository (see [Data & persistence](#data--persistence) below for why that
works from inside a container).

To exercise Runtime/Drift for real, observe the TLS lab services and save a
snapshot, then check the Runtime/Drift pages:

```bash
python3 -m analysis.intelligence.runtime.pipeline observe localhost:8443 localhost:8444
```

## Verifying it's actually working

`docker compose ps` alone isn't enough — we hit a case during development
where every container showed `Up` but two of them weren't actually
reachable (see [Troubleshooting](#troubleshooting)). Always confirm with a
real connection:

```bash
docker compose ps                                              # all 4 should show "Up" with 0.0.0.0:PORT-> mappings
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3000  # 200
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/docs  # 200
openssl s_client -connect localhost:8443 -brief                # CONNECTION ESTABLISHED, TLSv1.2
openssl s_client -connect localhost:8444 -brief                # CONNECTION ESTABLISHED, TLSv1.3
```

## Data & persistence

The backend container bind-mounts the entire repository (`.:/app` in
`docker-compose.yml`), not a snapshot copied in at build time. This means:

- `repository_path` values passed to `POST /api/v1/scans` (e.g.
  `demo_scenarios/runtime_corroborated`) resolve against your real,
  live project files — the same paths you'd use running the tool outside
  Docker.
- `data/ecdat.db` (the SQLite database) and `.ecdat/snapshots/` (runtime
  observation snapshots) are written straight back to your host disk, not
  into the container's throwaway filesystem. Stopping, removing, or
  rebuilding the backend container never loses this data — only deleting
  those files/folders on disk does.

## Common commands

| Goal | Command | Notes |
| --- | --- | --- |
| Pause everything, keep state | `docker compose stop` | Fast. No rebuild. Use this for routine "done for now." |
| Resume | `docker compose start` (or `docker compose restart`) | Picks up exactly where you left off. |
| Rebuild after a code change | `docker compose up -d --build` | Only rebuilds images whose inputs changed. |
| Tear down containers/network | `docker compose down` | Does **not** delete `data/ecdat.db` or `.ecdat/` — those are bind-mounted to your host, not stored in the container. Use this when you want a guaranteed-clean recreation, not just a pause. |
| View logs | `docker compose logs backend` / `logs frontend` | Add `-f` to follow. |
| Rebuild one service only | `docker compose up -d --build backend` | |

`stop`/`start` is the right default for day-to-day pausing — `down` is
heavier (destroys and recreates the containers/network) and is really only
needed when something is stuck in a broken state that a plain restart won't
clear, or when you've changed `docker-compose.yml`/a `Dockerfile` itself.

## Troubleshooting

**"Bind for 0.0.0.0:8443 failed: port is already allocated"**
Something else (often a leftover container from earlier manual testing) is
already using that port. Find it and remove it:
```bash
docker ps -a --format "table {{.Names}}\t{{.Ports}}"
docker stop <container-name> && docker rm <container-name>
docker compose up -d
```

**`docker compose ps` shows every container `Up`, but a service isn't reachable**
This can happen if a container was *created* while its port was still
blocked by something else — Compose will reuse that existing (silently
broken) container object on a later `up` rather than automatically retrying
the port bind. Confirm with:
```bash
docker inspect <container-name> --format '{{json .NetworkSettings.Ports}}'
```
An empty result for a port that should be bound confirms this. Fix with a
full recreation:
```bash
docker compose down
docker compose up -d
```

**Backend container fails to start with `ModuleNotFoundError`**
The backend's dependencies are declared in `requirements.txt` at the repo
root — if you've added a new backend dependency, add it there too, then
`docker compose up -d --build backend`.

**Frontend loads but shows "ECDAT API is unavailable"**
Check `docker compose logs backend` for a crash, and confirm
`ECDAT_CORS_ORIGINS` in `docker-compose.yml` includes the frontend's actual
origin (`http://localhost:3000` by default).

**The same repository shows up twice on the Inventory page**
`data/ecdat.db` is shared (via the bind mount) between however you run the
backend — a repository's identity includes its *absolute* path, and that
path resolves differently depending on where the scan was triggered from:
`/Users/you/.../demo_scenarios/x` if you ran `python3 -m analysis...` or
`pytest` directly on your host, versus `/app/demo_scenarios/x` if the scan
went through the containerized backend (`docker compose`). Scanning the
same repository from both contexts against the same database file creates
two separate repository rows for what is logically one repository. This
isn't a bug in the container setup — it's what you get from deliberately
sharing state between host and container runs. Pick one context per
database (container-only is simplest once you're using Docker), or reset
the database between them: `rm data/ecdat.db .ecdat -rf`.
