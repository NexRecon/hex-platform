"""Which collectors exist. Adding a source = one import plus one list entry."""
import logging

log = logging.getLogger("collector.registry")

# (module path, class name) - imported lazily so a connector whose optional
# dependency is missing cannot stop the other collectors from running.
# Dark-web collectors (ahmia, torbot, paste) live in experimental/ and are not wired.
_CONNECTORS = [
    ("collectors.rss.collector", "RssCollector"),
    ("collectors.telegram.collector", "TelegramCollector"),
]


def all_collectors(env=None):
    built = []
    for module_path, class_name in _CONNECTORS:
        try:
            module = __import__(module_path, fromlist=[class_name])
            built.append(getattr(module, class_name)(env))
        except Exception as e:                    # noqa: BLE001
            log.error("collector %s unavailable: %s", class_name, e)
    return built


def enabled_collectors(env=None):
    return [c for c in all_collectors(env) if c.enabled]
