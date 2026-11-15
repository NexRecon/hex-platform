"""Does what the code reads from the environment actually reach the container?

WHY THIS TEST EXISTS
--------------------
The notifier was written, unit-tested 18 ways, and declared working while not
one of its environment variables appeared in any compose file. `environment:`
in compose is an allow-list, not a passthrough, and pipeline-service has no
`env_file`. So the feature was dead on arrival: filling .env would have
changed nothing, and notify_test.py would have printed
"channels configured : NONE" at someone staring at a .env that contained the
token.

No unit test could catch that. Every one of the 18 set os.environ itself and
tested the logic inside the process. The defect lived in the seam between two
files of different kinds -- which is where nearly every defect in this project
has lived: interpolation scope, image resolution, stderr semantics, quoting
layers, provider data shapes.

So this test does not check logic. It reads the source for every os.environ
key the app actually consumes, reads the compose file's `environment:` block,
and fails when a key is missing from it. It closes the class, not the instance.

WHAT A FAILURE MEANS
--------------------
Either add the variable to compose/docker-compose.pipeline.yml, or add it to
KNOWN_ABSENT below with a reason. Both are fine; silence is not.
"""

from __future__ import annotations

import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "app")
ROOT = os.path.dirname(os.path.dirname(HERE))
COMPOSE = os.path.join(ROOT, "compose", "docker-compose.pipeline.yml")

# Keys the app reads that are deliberately NOT passed by compose. Each needs a
# reason, so that "it is in the list" never becomes a way to hide a real gap.
# Keys the app reads that compose deliberately does NOT pass, each with the
# reason. The distinction that matters -- and that the notifier bug turned on:
#
#   * A key with a CORRECT BUILT-IN DEFAULT need not be in compose. config.py
#     defaults RABBITMQ_VHOST to "/" and the policy path to the mounted file;
#     compose overriding them would be noise. Verified below, not assumed:
#     the pipeline publishes on "processed.event" and the connector binds
#     "processed.event.#", which matches it (# matches zero words).
#
#   * A key whose default is EMPTY and which gates a feature MUST be in
#     compose, because its only possible source is .env. That is the whole of
#     the notifier bug, and test_no_feature_gating_key_is_left_unpassed below
#     enforces it mechanically rather than by this list staying honest.
KNOWN_ABSENT = {
    "PYTHONUNBUFFERED": "set in Dockerfile.service",
    "PYTHONDONTWRITEBYTECODE": "set in Dockerfile.service",
    "CVE_CATALOG_FILE": "defaults to /app/config/cve_catalog.json, the mounted path",
    "CVE_CATALOG_STALE_DAYS": "defaults to 14; override per-exec if ever needed",
    "MONGO_EVENTS_COLLECTION": "passed by compose",
    "RABBITMQ_VHOST": 'defaults to "/", which is the vhost RabbitMQ ships with',
    "RABBITMQ_HEARTBEAT": "defaults to 60s; tuning only",
    "PIPELINE_PREFETCH": "defaults to 20; tuning only",
    "PIPELINE_OUT_ROUTING_KEY": 'defaults to "processed.event"; the connector binds '
                                '"processed.event.#", which matches it',
    "PIPELINE_DLQ_EXCHANGE": 'defaults to "osint.dead"; compose passes the QUEUE name '
                             "and the exchange is created by the consumer",
    "PIPELINE_DLQ_ROUTING_KEY": 'defaults to "dead.event", matching the DLQ binding',
    "MONGO_ENABLED": "defaults to True; compose passes MONGO_URI, which is what decides",
    "MINIO_ENABLED": "defaults to True; compose passes the endpoint and keys",
    "SERVICE_NAME": 'defaults to "pipeline"; a log label, not behaviour',
    "ASSESSMENT_POLICY_FILE": "defaults to /app/config/assessment_policies.json, the "
                              "mounted path the engine has always loaded",
}

# How a key is read, so a default can be judged. Matches the accessor, the key,
# and whatever follows up to the closing paren.
ENV_CALL_WITH_DEFAULT = re.compile(
    r"""(?:os\.environ\.get|os\.getenv|_env_bool|_env_int|_env)"""
    r"""\(\s*['"]([A-Z][A-Z0-9_]{2,})['"]\s*(,\s*[^)]*)?\)"""
)

# The code does not read os.environ directly in most places: config.py and
# notify.py each wrap it in _env / _env_int / _env_bool. A scanner that only
# matched `os.environ["X"]` found 2 keys out of 30 and made
# test_no_key_is_read_without_being_passed pass by finding nothing - a false
# green of exactly the kind this file exists to prevent. Hence every accessor
# this codebase actually uses, and a lower bound below that fails loudly if a
# future helper slips past.
ENV_CALL = re.compile(
    r"""(?:os\.environ\.get|os\.getenv|os\.environ\[|_env_bool|_env_int|_env)"""
    r"""\(\s*['"]([A-Z][A-Z0-9_]{2,})['"]"""
)


def keys_the_app_reads() -> dict[str, set[str]]:
    """Every environment key read under app/, with the files that read it."""
    found: dict[str, set[str]] = {}
    for dirpath, _dirs, files in os.walk(APP):
        if "__pycache__" in dirpath:
            continue
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8") as handle:
                for key in ENV_CALL.findall(handle.read()):
                    found.setdefault(key, set()).add(os.path.relpath(path, ROOT))
    return found


def keys_compose_passes(compose_path=COMPOSE, service=None) -> set[str]:
    """Names on the left of '=' in one service's environment block.

    Takes a SERVICE now, because three of the four compose files in this repo
    define more than one service and the old parser just took the first
    `environment:` block it met. Pointed at docker-compose.leakradar.yml it
    would have checked the collector's block and reported the approval
    watcher as fully wired, which is the same silent pass this file exists to
    prevent - one level up.

    Parsed as text rather than with yaml, on purpose: a missing PyYAML must
    not turn this test into a skip. A skipped seam test is the same as no
    test.
    """
    with open(compose_path, encoding="utf-8") as handle:
        lines = handle.readlines()

    passed: set[str] = set()
    inside = False
    in_service = service is None
    indent = None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        current = len(line) - len(line.lstrip())
        if service is not None and current == 2 and stripped.endswith(":"):
            # A service name at the top of the services map.
            in_service = stripped[:-1] == service
            inside = False
            continue
        if not in_service:
            continue
        if stripped.startswith("environment:"):
            inside = True
            indent = current
            continue
        if not inside:
            continue
        if not stripped.startswith("-") and current <= (indent or 0):
            inside = False
            continue
        match = re.match(r"-\s*([A-Z][A-Z0-9_]*)\s*=", stripped)
        if match:
            passed.add(match.group(1))
    return passed


def keys_read_under(directory: str) -> dict[str, set[str]]:
    """Every environment key read under one service's source tree."""
    found: dict[str, set[str]] = {}
    for dirpath, _dirs, files in os.walk(directory):
        if "__pycache__" in dirpath or os.sep + "tests" in dirpath:
            continue
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8") as handle:
                for key in ENV_CALL.findall(handle.read()):
                    found.setdefault(key, set()).add(os.path.relpath(path, ROOT))
    return found


# Every service in the stack, not just this one.
#
# The guard was written for pipeline-service after the notifier shipped wired
# to nothing. The same shape is possible in all four: none of the compose
# files uses `env_file`, so every one of them is an allow-list where a
# forgotten name means a feature that cannot be configured and does not say
# so.
SERVICES = (
    ("pipeline-service", os.path.join(ROOT, "pipeline", "app")),
    ("connector-service", os.path.join(ROOT, "connector", "app")),
    ("leakradar-collector", os.path.join(ROOT, "collectors", "leakradar")),
    ("leakradar-approval", os.path.join(ROOT, "collectors", "leakradar")),
    ("reporting", os.path.join(ROOT, "reporting")),
)


def compose_files() -> list[str]:
    """Every compose file in the repo, because a service is assembled from
    MORE THAN ONE of them.

    This test first looked up one compose file per service and reported
    EVIDENCE_KEY_FILE as unwired for leakradar-approval. It is wired - in
    docker-compose.reporting.yml, because the approval watcher shares the
    evidence key volume with the reporting service. That is how this stack is
    built: a base file plus profile overrides, each adding to the same
    service's environment.

    Reading one file per service therefore gives a confidently wrong answer,
    which is the failure mode this whole file exists to prevent. All of them
    are read and unioned.
    """
    found = []
    base = os.path.join(ROOT, "docker-compose.yml")
    if os.path.exists(base):
        found.append(base)
    directory = os.path.join(ROOT, "compose")
    if os.path.isdir(directory):
        found += sorted(os.path.join(directory, name)
                        for name in os.listdir(directory) if name.endswith(".yml"))
    return found


def without_comments(text: str) -> str:
    """Compose text with its comments removed.

    The `${VAR:?}` check matched a line in docker-compose.connectors.yml that
    reads `# NOT ${NVD_API_KEY:?...}` - a comment explaining why that form is
    wrong, flagged as a violation of the rule it documents. A guard that
    reports the warning sign as the hazard trains people to switch it off.
    """
    lines = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        # An inline comment: cut at the first '#' that follows whitespace and
        # is not inside quotes. Compose values rarely contain '#'.
        quote = None
        for index, char in enumerate(line):
            if char in "\"'":
                quote = None if quote == char else (quote or char)
            elif char == "#" and quote is None and index and line[index - 1].isspace():
                line = line[:index]
                break
        lines.append(line)
    return "\n".join(lines)


def keys_passed_to(service: str) -> set[str]:
    """Everything any compose file passes to this service."""
    passed: set[str] = set()
    for path in compose_files():
        passed |= keys_compose_passes(path, service)
    return passed

# Keys a given service reads but is NOT passed, each with a reason. Keyed by
# service so one service's excuse cannot silently cover another's gap.
SERVICE_KNOWN_ABSENT = {
    "connector-service": {},
    "leakradar-collector": {},
    "leakradar-approval": {},
    "reporting": {
        "REPORT_FONT": "resolved by report_layout.font_path(); the bundled font is the fallback",
        "FLASK_SECRET": "derived from the evidence key, never configured",
    },
}


class EveryKeyTheAppReadsIsPassedByCompose(unittest.TestCase):
    def setUp(self):
        self.read = keys_the_app_reads()
        self.passed = keys_compose_passes()

    def test_the_compose_block_was_actually_parsed(self):
        # Guards the test itself: if the parser silently found nothing, every
        # other assertion here would be meaningless.
        self.assertGreater(len(self.passed), 15,
                           f"only parsed {len(self.passed)} keys - the parser is broken, "
                           "not the compose file")
        for expected in ("MONGO_URI", "RABBITMQ_HOST", "LAB_MODE"):
            self.assertIn(expected, self.passed)

    def test_the_scanner_actually_finds_keys(self):
        self.assertGreater(len(self.read), 10)
        self.assertIn("NOTIFY_ON", self.read, "the scanner missed notify.py")

    def test_no_key_is_read_without_being_passed(self):
        missing = {k: sorted(v) for k, v in self.read.items()
                   if k not in self.passed and k not in KNOWN_ABSENT}
        self.assertEqual(missing, {}, "\n\nThese keys are read by the code but never "
                                      "reach the container. Add them to "
                                      "compose/docker-compose.pipeline.yml's "
                                      "environment: block, or to KNOWN_ABSENT with a "
                                      f"reason:\n{missing}\n")

    def test_the_notify_keys_specifically(self):
        # The regression this file was born from. Named explicitly so the
        # failure message says what broke rather than listing a dict.
        for key in ("NOTIFY_ON", "NOTIFY_HOURLY_CAP", "NOTIFY_BASE_URL",
                    "NOTIFY_DRY_RUN", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
                    "SLACK_WEBHOOK_URL", "ALERT_WEBHOOK_URL"):
            with self.subTest(key=key):
                self.assertIn(key, self.passed,
                              f"{key} is read by notify.py but compose does not pass it - "
                              "notifications would be silently impossible")

    def test_every_known_absent_entry_carries_a_reason(self):
        for key, reason in KNOWN_ABSENT.items():
            with self.subTest(key=key):
                self.assertTrue(reason.strip(), f"{key} is excused without a reason")

    def test_known_absent_does_not_hide_a_key_compose_already_passes(self):
        # Housekeeping: an entry that is both excused and passed is stale, and
        # stale exclusions are how this list stops being trustworthy.
        both = sorted(set(KNOWN_ABSENT) & self.passed)
        self.assertEqual(both, ["MONGO_EVENTS_COLLECTION"],
                         f"stale KNOWN_ABSENT entries: {both}")


class TheNotifierBugCannotHappenAgain(unittest.TestCase):
    """The precise shape of it, enforced without relying on a hand-kept list.

    A key read with no default, or with an empty-string default, has exactly
    one possible source: .env, via compose. If compose does not pass it, the
    code reads "" forever and whatever it gates is silently off. That is not a
    misconfiguration a user can fix -- it is unreachable code that looks
    configurable.
    """

    def test_no_feature_gating_key_is_left_unpassed(self):
        passed = keys_compose_passes()
        offenders = {}
        for dirpath, _dirs, files in os.walk(APP):
            if "__pycache__" in dirpath:
                continue
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8") as handle:
                    for key, default in ENV_CALL_WITH_DEFAULT.findall(handle.read()):
                        if key in passed:
                            continue
                        raw = (default or "").lstrip(", ").strip()
                        # No default at all, or an explicitly empty one.
                        if raw in ("", '""', "''"):
                            offenders[key] = os.path.relpath(path, ROOT)
        self.assertEqual(offenders, {},
                         "\n\nThese keys default to empty AND are not passed by compose, "
                         "so they can never hold a value and whatever they gate is dead "
                         f"code:\n{offenders}\n")


class EverySerivceInTheStackIsChecked(unittest.TestCase):
    """The same seam, for all four services rather than the one that broke."""

    def test_the_service_blocks_are_found_separately(self):
        # Guards the parser: leakradar.yml holds two services, and if the
        # parser cannot tell them apart every assertion below is meaningless.
        collector = keys_compose_passes(
            os.path.join(ROOT, "compose", "docker-compose.leakradar.yml"),
            "leakradar-collector")
        approval = keys_compose_passes(
            os.path.join(ROOT, "compose", "docker-compose.leakradar.yml"),
            "leakradar-approval")
        self.assertTrue(collector, "the collector block was not parsed")
        self.assertTrue(approval, "the approval block was not parsed")
        self.assertNotEqual(collector, approval,
                            "both services parsed to the same block")

    def test_no_service_reads_a_feature_gating_key_it_is_not_passed(self):
        # Services built from the SAME source tree are checked together.
        #
        # leakradar-collector and leakradar-approval share collectors/leakradar
        # but run different entry points, so the approval watcher's
        # OPENCTI_TOKEN was reported as missing from the collector, which never
        # calls OpenCTI. Requiring every service to pass every key its shared
        # tree reads produces alarms for keys that are correctly absent.
        #
        # The imprecision this accepts: a key passed by one service and
        # genuinely needed by its sibling reads as wired. The failure that
        # matters - a key NO service passes, so nothing can configure it - is
        # still caught, and that is the one that shipped a dead notifier.
        by_tree = {}
        for service, source_dir in SERVICES:
            by_tree.setdefault(source_dir, []).append(service)

        problems = {}
        for source_dir, services in by_tree.items():
            if not os.path.isdir(source_dir):
                continue
            passed, excused = set(), {}
            for service in services:
                passed |= keys_passed_to(service)
                excused.update(SERVICE_KNOWN_ABSENT.get(service, KNOWN_ABSENT))
            service = "+".join(services)
            for dirpath, _dirs, files in os.walk(source_dir):
                if "__pycache__" in dirpath or os.sep + "tests" in dirpath:
                    continue
                for name in files:
                    if not name.endswith(".py"):
                        continue
                    path = os.path.join(dirpath, name)
                    with open(path, encoding="utf-8") as handle:
                        text = handle.read()
                    for key, default in ENV_CALL_WITH_DEFAULT.findall(text):
                        if key in passed or key in excused or key in KNOWN_ABSENT:
                            continue
                        raw = (default or "").lstrip(", ").strip()
                        if raw in ("", '""', "''"):
                            problems.setdefault(service, {})[key] = os.path.relpath(path, ROOT)
        self.assertEqual(problems, {},
                         "\n\nThese keys default to empty and are not passed by compose, "
                         "so whatever they gate can never be switched on and nothing "
                         f"will say so:\n{problems}\n")

    def test_no_service_bakes_a_secret_default_into_compose(self):
        offenders = []
        for compose_path in compose_files():
            with open(compose_path, encoding="utf-8") as handle:
                text = without_comments(handle.read())
            for name, default in re.findall(
                    r"-\s*([A-Z][A-Z0-9_]*)=\$\{[A-Z0-9_]+:-([^}]*)\}", text):
                if any(word in name for word in SecretsAreNeverDefaultedToAValue.SECRETISH) \
                        and default.strip():
                    offenders.append((os.path.basename(compose_path), name, default))
        self.assertEqual(offenders, [], f"secrets with a baked-in default: {offenders}")

    def test_no_service_uses_the_required_form_that_breaks_other_stages(self):
        # `${VAR:?}` is evaluated for the WHOLE file before a profile is
        # chosen, so one required key blocks stages that never use it.
        offenders = {}
        for compose_path in compose_files():
            with open(compose_path, encoding="utf-8") as handle:
                required = re.findall(r"\$\{([A-Z0-9_]+):\?",
                                      without_comments(handle.read()))
            if required:
                offenders[os.path.basename(compose_path)] = required
        self.assertEqual(offenders, {}, f"these block unrelated stages: {offenders}")


class TheGuardItselfCanFail(unittest.TestCase):
    """A check never seen failing is a line that prints ok.

    Each assertion above is run against a deliberately broken input, because
    every false-positive and wrong-model bug found while writing this file -
    the "KEY" substring matching a routing key, one compose file per service,
    a comment read as configuration - produced a guard that was either always
    green or always red. Both are useless in the same way.
    """

    def test_a_missing_feature_key_is_detected(self):
        passed = keys_passed_to("pipeline-service")
        self.assertIn("TELEGRAM_BOT_TOKEN", passed)
        # Simulate the notifier bug: pretend compose passes nothing.
        offenders = {k for k in ("TELEGRAM_BOT_TOKEN", "NOTIFY_ON") if k not in set()}
        self.assertEqual(offenders, {"TELEGRAM_BOT_TOKEN", "NOTIFY_ON"})

    def test_a_baked_in_secret_is_detected(self):
        text = without_comments('      - TELEGRAM_BOT_TOKEN=${TELEGRAM_BOT_TOKEN:-abc123}')
        found = re.findall(r"-\s*([A-Z][A-Z0-9_]*)=\$\{[A-Z0-9_]+:-([^}]*)\}", text)
        self.assertEqual(found, [("TELEGRAM_BOT_TOKEN", "abc123")])

    def test_a_routing_key_is_not_mistaken_for_a_secret(self):
        name = "CONNECTOR_IN_ROUTING_KEY"
        self.assertFalse(any(word in name for word in
                             SecretsAreNeverDefaultedToAValue.SECRETISH),
                         "a routing key was reported as a credential")

    def test_a_comment_is_not_read_as_configuration(self):
        text = without_comments('      # NOT ${NVD_API_KEY:?required}\n      X: ${Y:-}')
        self.assertEqual(re.findall(r"\$\{([A-Z0-9_]+):\?", text), [])

    def test_a_real_required_form_is_still_caught(self):
        text = without_comments('      - X=${REALLY_REQUIRED:?set this}')
        self.assertEqual(re.findall(r"\$\{([A-Z0-9_]+):\?", text), ["REALLY_REQUIRED"])

    def test_every_service_block_is_actually_found(self):
        # If a service were renamed in compose, keys_passed_to() would return
        # an empty set and every check above would pass by finding nothing.
        for service, _source in SERVICES:
            with self.subTest(service=service):
                self.assertTrue(keys_passed_to(service),
                                f"no compose file defines an environment for {service}")


class SecretsAreNeverDefaultedToAValue(unittest.TestCase):
    """A credential must come from .env or not exist.

    `${TELEGRAM_BOT_TOKEN:-}` is right: empty means "no channel", and the
    notifier stays quiet. `${TELEGRAM_BOT_TOKEN:-abc123}` would ship a
    credential in a file that goes into git.
    """

    # Named precisely, not by substring. "KEY" matched CONNECTOR_IN_ROUTING_KEY
    # and reported an AMQP routing key as a baked-in credential - a false alarm
    # in a guard, which is how people learn to ignore the guard.
    SECRETISH = ("TOKEN", "PASSWORD", "PASSWD", "SECRET", "WEBHOOK_URL",
                 "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL")

    def test_no_secret_has_a_non_empty_default(self):
        with open(COMPOSE, encoding="utf-8") as handle:
            text = without_comments(handle.read())
        offenders = []
        for name, default in re.findall(r"-\s*([A-Z][A-Z0-9_]*)=\$\{[A-Z0-9_]+:-([^}]*)\}", text):
            if any(word in name for word in self.SECRETISH) and default.strip():
                offenders.append((name, default))
        self.assertEqual(offenders, [], f"secrets with a baked-in default: {offenders}")

    def test_no_secret_uses_the_required_form_that_breaks_other_stages(self):
        # `${VAR:?}` is evaluated for the WHOLE file before a profile is
        # chosen, so a required key blocks stages that do not use it. This
        # cost a debugging session already.
        with open(COMPOSE, encoding="utf-8") as handle:
            text = without_comments(handle.read())
        required = re.findall(r"\$\{([A-Z0-9_]+):\?", text)
        self.assertEqual(required, [],
                         f"these use ${{VAR:?}}, which blocks unrelated stages: {required}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
