# Lab monitoring with Wazuh

Wazuh watches the lab itself: which containers start, stop, fail or run out of
memory, and whether the lab's configuration files change. Its alerts are on the
Wazuh dashboard, https://127.0.0.1:8444 (**Threat Hunting**, filter on
`rule.groups: osint_lab`).

```
Docker ──socket──> docker-events (read-only, filtered) ──> wazuh.agent ──> wazuh.manager ──> dashboard
lab config files ──read-only mount──────────────────────────┘
```

| Part | Where | What it does |
|---|---|---|
| `docker-events` | [docker-events/haproxy.cfg](docker-events/haproxy.cfg) | the only container holding the Docker socket; answers `/_ping`, `/version` and a filtered `/events`, nothing else |
| `wazuh.agent` | [agent/](agent/) | Wazuh 4.14.8 agent built from the official packages: Docker events and file integrity |
| lab rules | [single-node/config/wazuh_cluster/local_rules.xml](single-node/config/wazuh_cluster/local_rules.xml) | ids 1001xx, copied into the manager at every start |

## Why the socket sits behind a proxy

Whoever holds the Docker socket controls Docker: they can start a container
that mounts the host. The agent needs three read calls, so the proxy allows
exactly those. Container listing, inspection, exec, create and every POST get a
403 (tested).

The proxy also filters the event stream, because Docker reports every health
check as `exec_*` events that carry the full command line. Some of this lab's
health checks have a password on it (Elasticsearch's `curl -u elastic:...`).
Measured on 2026-09-21: **249 exec events in 3 minutes against 5 lifecycle
events, 10 of them with the password.** The proxy replaces the client's query
with a fixed filter:

- containers: `create`, `start`, `restart`, `stop`, `die`, `oom`, `destroy`, `health_status`;
- volumes: `create`, `destroy`.

It held even when the client asked for exec events explicitly.

## Rules

| id | level | when |
|---|---|---|
| 100101 | 7 | a container started outside the lab's compose projects (`osint-lab`, `wazuh-lab`) |
| 100102 | 3 | a lab container started |
| 100103 | 10 | **the Tor proxy started** (`.onion` retrieval, which Phase 1 forbids) |
| 100104 | 12 | **a container ran out of memory** |
| 100105 | 7 | killed, exit 137: out of memory, or it ignored `docker stop` and was killed after the timeout |
| 100106 / 100110 | 3 | clean exit (0) / normal stop (143) |
| 100107 | 7 | failed with any other exit code |
| 100108 / 100109 | 8 / 3 | health check turned unhealthy / healthy again |
| 100120 | 10 | **`.env` (the secrets) changed** |
| 100121 | 8 | a compose file changed |
| 100122 | 6 | another monitored configuration file changed |
| 100130 | 7 | the Wazuh agent started: monitoring resumed, and files changed while it was stopped raised no alert |
| 100131 | 7 | the Wazuh agent stopped cleanly: from now on nothing is watched |
| 100132 | 10 | **the Wazuh agent was lost without a clean stop** (killed, crashed or cut off), reported within 2-4 minutes (`agents_disconnection_time` 2m) |

The Tor and memory rules come from real incidents in this lab. On 2026-09-20,
nifi, opencti and others were found dead with exit 137 hours after the fact. On
2026-09-21, the Tor container was started twice and nobody could say by whom.

### Two lessons about the rule engine

Both were found with `wazuh-logtest` on the manager. It is the quickest way to
check a rule:

```bash
docker exec -i wazuh-lab-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

- **Siblings are tried highest level first,** not in file order. A level-7
  catch-all took exit codes 0 and 143 from their level-3 rules. So a general
  case is the parent, and its special cases are children.
- **Docker 29 does not send the legacy `status` field**, which the built-in
  0560 rules match on. The lab rules match `Action`, and also hang off the
  built-ins in case `status` comes back.

## File integrity

The agent mounts the repository read-only at `/lab`. It scans only
`.env`, `docker-compose.yml`, `compose/`, `scripts/`, `nifi/build_flow.py`,
`elasticsearch/templates/` and Wazuh's own rules and config, every 5 minutes.
It sends hashes and attributes, never contents, so `.env` does not leave the
container.

- The scan runs on a schedule, not in real time: changes made on the Windows
  side of a Docker Desktop mount are not seen by inotify.
- `check_inode` is off because Docker Desktop hands out a new inode for a
  Windows file on every scan. With it on, every file "changed" every scan.
- To scan now instead of waiting:

  ```bash
  docker exec wazuh-lab-wazuh.manager-1 /var/ossec/bin/agent_control -r -u 001
  ```

## Two fixes to Wazuh's docker-listener

- **Bursts.** Wazuh's listener treats every read as one event. A burst (a
  restart is four events) can arrive in one read, the parse fails, the listener
  exits and restarts about a minute later, and everything in between is lost.
  [agent/patch_docker_listener.py](agent/patch_docker_listener.py) makes it
  split on newlines. The build refuses to apply it if Wazuh's code changes.
- **Enrollment key.** The key is kept in the `wazuh_agent_keys` volume, so
  recreating the agent keeps agent 001. The manager refuses a second enrollment
  under the same name for an hour.

## Verified on 2026-09-21

| Scenario | Alert |
|---|---|
| container that ignores `docker stop` | 100105, killed (137) |
| `docker restart` of a lab service | 100110 stopped (143) + 100102 started, with no listener crash |
| container over its memory limit | **100104, out of memory (level 12)** + 100105 |
| a container with the lab's `tor` service labels | **100103 (level 10)** |
| health check failing | 100108, unhealthy |
| `.env` touched (content unchanged) | **100120 (level 10)**, no content sent |
| file added to / removed from `compose/` | 100121 |
| two scans of unchanged files | nothing |

On 2026-09-22:
- `docker stop` of the agent raised 100131, and `docker start` raised 100130
  three seconds later;
- `docker kill` of the agent raised 100132 after 1 min 43 s.

With the upstream `agents_disconnection_time` of 10m, the kill raised nothing
in 15 minutes. The manager looks for lost agents only once per that period, so
the alert can take up to twice as long.

On 2026-09-26, after the upgrade to 4.14.8, the checks were repeated on the new
version: agent 001 stayed enrolled and active, the alert history was kept,
20/20 rule cases passed, a container started outside the lab's projects raised
100101 one second later, and a file added under `compose/` raised 100121 at the
next scan. The probe that ran 14 seconds before the listener finished starting
raised nothing, which is the start-up gap above, not a fault.

The Docker scenarios and the agent's start, stop and loss are also automated,
in [tests/wazuh](../tests/wazuh/). There, `wazuh-logtest` checks the winning
rule and its level for each event, as part of `.\scripts\ci.ps1`.

## Limits

- **Memory:** Wazuh needs about 2 GB of the VM's 9.7, and it cannot run
  alongside OpenCTI and MISP. `.\scripts\start.ps1 wazuh` stops them first, the
  MISP connector and publisher included. With core plus Wazuh, 2.7 GB was
  left free.
- **Gap at agent start:** for about a minute after the agent starts, the
  listener is not yet connected and Docker events are missed.
- **Changes made while Wazuh is down are not alerted.** The first scan after a
  restart takes the files as they are now, without an alert. Measured on
  2026-09-22: `compose/docker-compose.misp.yml` changed at 11:18 with Wazuh
  stopped; the manager recorded the new version at the 11:30 scan and raised
  nothing. The same kind of change made with Wazuh running raised 100121
  within five minutes. Since 2026-09-22 the window itself is visible:
  - 100131 marks a clean stop, though it is often missing when the whole stack
    stops, because the manager goes down with the agent;
  - 100130 marks every start;
  - 100132 marks an agent lost without a clean stop.

  What changed inside the window still is not. Treat the time between a stop
  (or the last alert) and 100130 as unwatched, and check `.env` and the compose
  files against git and the backups for that time.
- **Commands run inside containers are not watched.** Docker reports them the
  same way as health checks, password included, so the proxy drops all of them.
- The dashboard still uses the Wazuh demo passwords (loopback only). Change
  them before any shared use.
