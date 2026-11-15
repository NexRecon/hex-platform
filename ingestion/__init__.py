"""Data collection / ingestion layer.

Receives output from the collectors and delivers it to the platform pipeline.
Collectors stay untouched: they call `Gateway.emit()` with whatever they
produced, and the layer handles envelopes, provenance, validation, retries,
dead-lettering and replay.
"""
from .envelope import DATA_TYPES, IOC_TYPES, SCHEMA_VERSION, ValidationError, build, validate
from .gateway import Gateway

__all__ = ["Gateway", "build", "validate", "ValidationError",
           "DATA_TYPES", "IOC_TYPES", "SCHEMA_VERSION"]
