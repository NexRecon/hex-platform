"""Backport optional Stanza import handling to the pinned lightweight Argos build."""
from pathlib import Path


path = Path('/usr/local/lib/python3.12/site-packages/argostranslate/sbd.py')
source = path.read_text()
old = '\nimport stanza\n'
new = '\ntry:\n    import stanza\nexcept ImportError:\n    stanza = None\n'
if old in source:
    path.write_text(source.replace(old, new, 1))
elif 'except ImportError:\n    stanza = None' not in source:
    raise RuntimeError('Argos SBD import shape changed; review the compatibility patch')
