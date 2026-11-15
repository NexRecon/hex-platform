# Docker recovery and reporting deployment log

## 2026-09-30

Expected: Docker starts containers, reporting binds 127.0.0.1:8090, original services return.

Prior observations: new empty Python container remained Created; existing exec worked. Docker restart hung. After full stop, backend failed opening malformed zero-byte AF_UNIX reparse endpoints. First `Docker/run` isolation moved startup beyond Ingest; next failure named `docker-secrets-engine/engine.sock`. A second isolation was NOT executed because approval review hit usage limit.

This turn: no Docker processes running. Both runtime folders inspected: only zero-byte socket endpoints, neither parent is a reparse point. Preserved folders at:
- C:\Users\ASUS\AppData\Local\Docker\run.before-province-20260930
- C:\Users\ASUS\AppData\Local\docker-secrets-engine.before-province-20260930

Created empty runtime folders and ran `docker desktop start --detach`, exit 0. No VHDX, database, image or named volume deleted. Startup success still requires engine and container checks.

## Recovery completed and verified

The second blocker was a hung WslService. After confirming the process belonged to wslservice.exe, an elevated repair restarted WSL. Additional socket-only runtime folders were preserved as run.after-wsl-repair-20260930 and docker-secrets-engine.after-wsl-repair-20260930. No VHDX or Docker data volume was deleted.

Docker 29.8.0 subsequently answered engine commands, built the reporting and OpenCTI images, and started containers. On 2026-10-03, OpenCTI, reporting, geography-sync, pipeline, connector, collector, approval and the database/broker services were healthy. NiFi and Kibana also reported healthy, but their complete workflows were not tested. This records a successful recovery, not a guarantee against future Docker/WSL faults.
