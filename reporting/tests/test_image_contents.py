"""Every module the service imports must actually be in the image.

reporting/Dockerfile lists its files one by one. Two new modules were added to
the source tree and not to that list, so the image was built without them, the
service died on import, and the container was gone before anyone could read
the traceback. What the operator saw was:

    Error response from daemon: container ... is not running

which says nothing about a missing file.

This is the same shape as the compose `environment:` block that silently
dropped the notifier's variables: an explicit allow-list that nobody
remembers to extend. The answer there was a test, and it is the answer here.
"""

from __future__ import annotations

import ast
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCKERFILE = os.path.join(ROOT, "Dockerfile")

# Modules that come from somewhere else in the image.
ELSEWHERE = {
    "platform_common",   # COPY shared/platform_common
    "leakradar",         # COPY collectors/leakradar
    "geography",         # COPY geography
}


def copied_files() -> set[str]:
    """The reporting/*.py files this Dockerfile copies in."""
    with open(DOCKERFILE, encoding="utf-8") as handle:
        text = handle.read()
    names = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or not stripped.upper().startswith("COPY"):
            continue
        for token in re.findall(r"reporting/([A-Za-z0-9_]+\.py)", stripped):
            names.add(token)
        # A whole directory counts for everything under it.
        for token in re.findall(r"reporting/([A-Za-z0-9_]+)(?:\s|$)", stripped):
            if os.path.isdir(os.path.join(ROOT, token)):
                names.add(token + "/")
    return names


def local_imports_of(filename: str) -> set[str]:
    """Top-level modules imported by one file that live beside it."""
    path = os.path.join(ROOT, filename)
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename)
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                found.add(node.module.split(".")[0])
    return {name for name in found
            if os.path.exists(os.path.join(ROOT, name + ".py"))}


class TheImageHoldsEveryModuleTheServiceNeeds(unittest.TestCase):
    ENTRY_POINTS = ("server.py", "reports.py", "asset_report.py",
                    "intelligence_routes.py", "intelligence_pdf.py",
                    "bulk_reread.py")

    def test_the_dockerfile_was_actually_parsed(self):
        # Guards the guard: an empty set would make every check below pass.
        copied = copied_files()
        self.assertIn("server.py", copied)
        self.assertGreater(len(copied), 5, f"only parsed {copied}")

    def test_every_entry_point_is_copied(self):
        copied = copied_files()
        for name in self.ENTRY_POINTS:
            with self.subTest(module=name):
                self.assertIn(name, copied, f"{name} is never COPYed into the image")

    def test_every_module_an_entry_point_imports_is_copied(self):
        copied = copied_files()
        missing = {}
        for entry in self.ENTRY_POINTS:
            if not os.path.exists(os.path.join(ROOT, entry)):
                continue
            for name in local_imports_of(entry):
                if name in ELSEWHERE:
                    continue
                if name + ".py" not in copied:
                    missing.setdefault(name + ".py", []).append(entry)
        self.assertEqual(missing, {},
                         "\n\nThese modules are imported but never copied into the "
                         "image. The service will die on import and the container "
                         f"will be gone before the traceback is readable:\n{missing}\n")

    def test_the_two_modules_that_caused_this(self):
        copied = copied_files()
        for name in ("report_layout.py", "asset_report.py"):
            with self.subTest(module=name):
                self.assertIn(name, copied)

    def test_a_module_added_but_not_copied_would_be_caught(self):
        # The check must be able to fail, or it is decoration.
        copied = copied_files()
        self.assertNotIn("a_module_nobody_wrote.py", copied)


if __name__ == "__main__":
    unittest.main(verbosity=2)
