"""Check the lab's Wazuh rules against recorded events, with wazuh-logtest.

Every *.json file here is a list of cases: an event and the rule that has to
win for it (id and level).
- docker_events.json: Docker events as the docker-listener wodle hands them to
  the manager, reduced to what the rules read. They are the scenarios checked by
  hand on 2026-09-21 (wazuh/README.md), plus the older event format that still
  carries `status`: the lab rules have to work on both paths into them.
- agent_status.json: the manager's own log lines for an agent starting,
  stopping or being lost - the window in which nothing is watched.

By default a throwaway manager is started from the image the lab runs, with
only this checkout's local_rules.xml mounted, so what is tested is the file on
disk. That is what CI does. --container tests a running manager instead, which
checks what is deployed: the manager copies local_rules.xml only when it starts.

  python tests/wazuh/run_logtest.py
  python tests/wazuh/run_logtest.py --container wazuh-lab-wazuh.manager-1

The file-integrity rules (100120-100122) are not covered: FIM events reach the
manager through the agent's own channel, not as log lines wazuh-logtest reads.

Standard library only; needs the docker CLI. Exit code 1 if any case fails.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RULES = ROOT / "wazuh" / "single-node" / "config" / "wazuh_cluster" / "local_rules.xml"
COMPOSE = ROOT / "wazuh" / "single-node" / "docker-compose.yml"
LOGTEST = "/var/ossec/bin/wazuh-logtest"


def manager_image():
    """The manager image the lab runs, so the test cannot drift from it."""
    found = re.search(r"image:\s*(wazuh/wazuh-manager:\S+)", COMPOSE.read_text(encoding="utf-8"))
    if not found:
        sys.exit(f"no wazuh-manager image in {COMPOSE}")
    return found.group(1)


def load_cases():
    cases = []
    for path in sorted(HERE.glob("*.json")):
        cases += json.loads(path.read_text(encoding="utf-8"))
    return cases


def event(case):
    """The log line for a case: given verbatim, or built as a Docker event."""
    if "log" in case:
        return case["log"]
    attributes = {"name": "ci-probe", "image": "alpine:3.20", **case.get("attributes", {})}
    docker = {"Type": case.get("type", "container"), "Action": case["action"],
              "Actor": {"ID": "ci", "Attributes": attributes},
              "scope": "local", "time": 1790000000}
    if "status" in case:
        docker["status"] = case["status"]
    return json.dumps({"integration": "docker", "docker": docker})


def logtest(container, line):
    """(rule id, level) that wins for one event, or None if logtest gave none."""
    try:
        run = subprocess.run(["docker", "exec", "-i", container, LOGTEST],
                             input=line + "\n", capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None
    rules = (run.stdout + run.stderr).split("**Phase 3", 1)
    if len(rules) < 2:
        return None
    rule = re.search(r"\bid: '(\d+)'", rules[1])
    level = re.search(r"\blevel: '(\d+)'", rules[1])
    return (rule.group(1), int(level.group(1))) if rule and level else None


def start_manager(image, rules):
    name = f"osint-ci-wazuh-manager-{os.getpid()}"
    subprocess.run(["docker", "run", "-d", "--name", name, "--memory", "1g",
                    "-v", f"{rules}:/wazuh-config-mount/etc/rules/local_rules.xml:ro", image],
                   check=True, capture_output=True, text=True)
    return name


def wait_ready(container, probe, timeout):
    """analysisd answers logtest only once the manager has started."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if logtest(container, probe):
            return True
        time.sleep(5)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--container", help="test this running manager instead of a throwaway one")
    parser.add_argument("--image", default=None, help="manager image (default: the lab's)")
    parser.add_argument("--rules", type=pathlib.Path, default=RULES,
                        help="rules file for the throwaway manager (default: the lab's)")
    parser.add_argument("--wait", type=int, default=300, help="seconds to wait for the manager")
    args = parser.parse_args()
    cases = load_cases()

    container, throwaway = args.container, None
    if not container:
        image = args.image or manager_image()
        rules = args.rules.resolve()
        print(f"starting a throwaway manager from {image} with {rules.name} from {rules.parent}")
        container = throwaway = start_manager(image, rules)
    try:
        started = time.monotonic()
        if not wait_ready(container, event(cases[0]), args.wait):
            print(f"FAIL  the manager never answered wazuh-logtest within {args.wait}s")
            return 1
        if throwaway:
            print(f"manager ready after {time.monotonic() - started:.0f}s\n")
        failed = 0
        for case in cases:
            want = (case["expect"]["rule"], case["expect"]["level"])
            got = logtest(container, event(case))
            ok = got == want
            failed += not ok
            shown = f"{got[0]} L{got[1]}" if got else "no result"
            miss = "" if ok else f"   (expected {want[0]} L{want[1]})"
            print(f"{'PASS' if ok else 'FAIL'}  {shown:<12} {case['name']}{miss}")
        print(f"\n{len(cases) - failed}/{len(cases)} rule cases passed")
        return 1 if failed else 0
    finally:
        if throwaway:
            subprocess.run(["docker", "rm", "-f", throwaway], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
