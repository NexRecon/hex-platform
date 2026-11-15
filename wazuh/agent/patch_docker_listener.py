"""Let Wazuh's docker-listener take several Docker events in one read.

DockerListener (Wazuh 4.9.0 through 4.14.8) hands every chunk the Docker SDK yields to
json.loads as one event. A burst - restarting a container produces four events
at once - can arrive as a single chunk through the docker-events proxy, and
json.loads then fails with "Extra data". The listener exits, modulesd starts it
again about a minute later, and every event in between is lost. Measured on
2026-09-21: an out-of-memory kill, a Tor start and a health change right after
a restart were all missed that way.

The patch keeps a buffer and hands on one newline-terminated event at a time;
Docker ends every event with a newline. It refuses to apply when the upstream
code is not the one it expects, so a Wazuh upgrade gets reviewed rather than
silently patched.

  python3 patch_docker_listener.py /var/ossec/wodles/docker/DockerListener
"""
import sys

ORIGINAL = (
    "            for event in self.client.events():\n"
    "                self.process(event)\n"
)
PATCHED = (
    "            pending = b\"\"\n"
    "            for chunk in self.client.events():\n"
    "                pending += chunk\n"
    "                *complete, pending = pending.split(b\"\\n\")\n"
    "                for event in complete:\n"
    "                    if event.strip():\n"
    "                        self.process(event)\n"
)

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    source = fh.read()
if source.count(ORIGINAL) != 1:
    sys.exit(f"{path}: listen() is not the code this patch expects (4.9.0-4.14.8) - review it")
with open(path, "w", encoding="utf-8") as fh:
    fh.write(source.replace(ORIGINAL, PATCHED))
print(f"patched {path}")
