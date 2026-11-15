# Experimental

Dark-web collectors moved out of `collectors/` for the beta: `ahmia`, `torbot`, `paste`.
Not in the collector registry, not built into any image, not supported. Unit tests in
`tests/unit/test_collectors.py` still import them from here. To revive one, move it back
to `collectors/`, add it to `collectors/framework/registry.py`, and pass a legal/safety review.
