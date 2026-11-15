# Deployment (Phase 1 — Local Lab)

## Host baseline

- Windows 11 Pro, WSL2, Docker Desktop, Windows PowerShell 5.1.
- 16 GB RAM. WSL2 is capped in `C:\Users\<you>\.wslconfig`:

```ini
[wsl2]
memory=10GB
processors=12
swap=8GB
```

After editing it: quit Docker Desktop, run `wsl --shutdown`, then start Docker Desktop again.
Elasticsearch needs `vm.max_map_count >= 262144`; Docker Desktop already sets 1048576.

## Stacks

On 16 GB, run **core plus one heavy stack** at a time.

| Stack | Containers | RAM (idle, measured) | Start | Stop |
|---|---|---|---|---|
| core | Elasticsearch, Kibana, MongoDB, MinIO, Redis, NiFi, collectors, alerter (~30 MB) | ~3.9 GB | `.\scripts\start.ps1 core` | `.\scripts\stop.ps1 core` |
| ti | OpenCTI, worker, RabbitMQ (reuses core Elasticsearch, Redis, MinIO) | ~0.7 GB, more during first boot | `.\scripts\start.ps1 ti` | `.\scripts\stop.ps1 ti` |
| misp | MISP core, MariaDB, Valkey, misp-publisher (pipeline IOCs -> MISP, ~35 MB) | ~0.7 GB, more during first boot | `.\scripts\start.ps1 misp` | `.\scripts\stop.ps1 misp` |
| wazuh | Wazuh 4.14.8 indexer, manager, dashboard, the lab agent and its Docker-events proxy (`wazuh/single-node`, compose project `wazuh-lab`) | ~2.4 GB | `.\scripts\start.ps1 wazuh` | `.\scripts\stop.ps1 wazuh` |

- `stop.ps1 ti` and `stop.ps1 misp` stop only that stack; core keeps running.
- `stop.ps1 all` stops every lab container, Wazuh included. Nothing is deleted.
- `stop.ps1 <stack> -DryRun` shows what would be stopped.
- Starting Wazuh stops OpenCTI and MISP first to free memory, the MISP connector and publisher included.
  Measured on 2026-09-21 with core plus Wazuh: 6.9 of 9.7 GB used, 2.7 GB free.

Measured on 2026-09-14 with every stack up at once: about 7.3 GB of container memory,
7.5 of 9.7 GB used inside WSL and about 1 GB in swap. It runs, but that is the ceiling.

## After a host reboot

Only **core** starts by itself (`restart: unless-stopped`).
OpenCTI, MISP and Wazuh use `restart: "no"`; start the one you need.

Before this was changed, every stack came back at once after a reboot, memory ran into swap,
and MISP took port 8443 before NiFi could bind it.

## Bring-up order on a fresh machine

1. `.\scripts\install.ps1` creates `.env` with generated secrets.
2. `.\scripts\start.ps1 core`, then wait until `.\scripts\healthcheck.ps1` shows healthy.
3. `.\scripts\seed_data.ps1` creates the index templates and indices, and loads the synthetic
   reference IOCs into Elasticsearch, MongoDB and MinIO.
4. `.\scripts\nifi_deploy.ps1` deploys the NiFi flow that takes the collectors' batches into
   `ti-observables` and MongoDB. It needs the templates from step 3, because the index is strict.
5. `.\scripts\build_dashboard.ps1` imports the Kibana dashboards (live pipeline, alerts, reference set).
6. `.\scripts\start.ps1 ti`, then `.\scripts\opencti_seed.ps1` for the OpenCTI example graph.
7. `.\scripts\start.ps1 misp`, then `.\scripts\misp_seed.ps1` for the MISP example event.
8. `.\scripts\start.ps1 wazuh` generates the TLS certificates on first run and starts Wazuh.

On an existing lab, a change to a template in `elasticsearch/templates/` does not reach an
index that already exists. Add new fields to the live index with `PUT <index>/_mapping` as
well, before deploying a flow that writes them. `python elasticsearch/sync_mappings.py`
does it (`--dry-run` first): it only adds missing fields, so no data is touched. An index
restored from an older backup has the same problem: NiFi's `PutElasticsearchJson` gets bulk
errors and every document with a newer field is rejected.

## Tested startup on this workstation (verified 2026-11-11)

Docker Desktop, 32 GB for the Docker VM. If PowerShell blocks `.ps1` files, run each script
as `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\<name>.ps1 <args>`
(that affects only that run), or allow scripts once with
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

| Order | Command | Done when |
|---|---|---|
| 1 | `.\scripts\start.ps1 sync` | core, OpenCTI (6.2.18, geography build), RabbitMQ, MISP, the publisher and the MISP connector are healthy |
| 2 | `python nifi/build_flow.py` | 14 processors RUNNING, 21 connections, nothing queued (only needed on a new NiFi volume) |
| 3 | `python elasticsearch/sync_mappings.py` | every index says `up to date` |
| 4 | `.\scripts\wazuh_up.ps1 -KeepOthers` | agent 001 `Active` on the manager, dashboard answers on 8444 |
| 5 | `.\scripts\test.ps1 -E2E` | 140 unit and 20 end-to-end tests pass |

- The object store is SeaweedFS, started from `compose/docker-compose.seaweed-store.yml`
  (service `minio`, `minio:9000`, volume `osint-lab_minio_data`). `scripts\stack-files.ps1`
  adds that file to every stack, so `start`, `stop` and `test` always use it. Mixing it with plain
  `docker compose up` brings back the MinIO image, which can no longer be pulled.
- `ti`, `sync`, `full` and `leak` also use `compose/docker-compose.geography.yml`: it holds the
  `osint-opencti:6.2.18-geography-v1` image that `docker-compose.ti.yml` no longer names.
- On a host with plenty of RAM, `wazuh_up.ps1 -KeepOthers` leaves OpenCTI and MISP running.
  Measured with core, OpenCTI, MISP and Wazuh together on 32 GB.
- The MISP connector for OpenCTI 6.2.x needs `MISP_INTERVAL` (minutes). Without it the container
  imports once and then exits with `TypeError: int() argument must be ... not 'NoneType'`.
- RabbitMQ must be 3.13 with OpenCTI 6.2.18 (`RABBITMQ_VERSION=3.13-management`). RabbitMQ 4.3 resets
  OpenCTI's connection (`RabbitMQ seems down`).
- A MISP event reaches OpenCTI within one connector pass plus the worker's queue. After restoring
  RabbitMQ data from a backup, the worker may first have to drain old bundles (about 1.5 per second).

## Ports (host side, bound to 127.0.0.1 only)

| Service | Host port | Notes |
|---|---|---|
| Kibana | 5601 | http |
| MinIO API / Console | 9000 / 9001 | http |
| NiFi | 8445 | https (container listens on 8443) |
| OpenCTI | 8080 | http, `ti` stack |
| MISP | 8443 | https, `misp` stack |
| Wazuh Dashboard | 8444 | https, `wazuh/single-node` |
| Wazuh API | 55000 | https |
| Elasticsearch, MongoDB, Redis, RabbitMQ | none | internal Docker networks only |

## Compose files

- `docker-compose.yml`: core.
- `compose/docker-compose.ti.yml`: OpenCTI, worker, RabbitMQ.
- `compose/docker-compose.misp.yml`: MISP core, MariaDB, Valkey.
- `wazuh/single-node/docker-compose.yml`: Wazuh, a separate compose project (`wazuh-lab`).
- `compose/docker-compose.soc.yml`: empty placeholder, kept for compatibility.

Validate without starting anything:

```powershell
docker compose -f docker-compose.yml -f compose/docker-compose.ti.yml -f compose/docker-compose.misp.yml config --quiet
docker compose -f wazuh/single-node/docker-compose.yml config --quiet
```

## Lab-specific Wazuh settings

- Vulnerability detection is **disabled** in `wazuh/single-node/config/wazuh_cluster/wazuh_manager.conf`.
  The feed download fails inside the container, which had left about 38 GB of partial data in
  the `wazuh-lab_wazuh_queue` volume.
- One agent is enrolled: `osint-lab-host` (001), which watches Docker events and the lab's
  configuration files. It reaches the manager on the internal network, so ports 1514/1515
  stay unpublished. See [wazuh/README.md](../wazuh/README.md).
- `agents_disconnection_time` is **2m** (upstream 10m). The manager checks for lost agents
  only once per that period, so at 10m a killed agent was reported 10-20 minutes later.
  2m still clears the agent's 20 s keepalive and 60 s reconnect.
- The dashboard login is the Wazuh demo password. Change it before any shared use.
