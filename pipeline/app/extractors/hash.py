"""File hashes: MD5, SHA-1, SHA-256, told apart by length."""

from __future__ import annotations

import re

from .base import Context, register_extractor

HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")

LENGTH_TO_TYPE = {32: "md5", 40: "sha1", 64: "sha256"}


def _of_length(text: str, length: int):
    for match in HASH_RE.findall(text):
        if len(match) == length:
            yield match.lower()


@register_extractor("md5", order=50, description="32-character hex hashes")
def find_md5(text: str, _context: Context):
    yield from _of_length(text, 32)


@register_extractor("sha1", order=51, description="40-character hex hashes")
def find_sha1(text: str, _context: Context):
    yield from _of_length(text, 40)


@register_extractor("sha256", order=52, description="64-character hex hashes")
def find_sha256(text: str, _context: Context):
    yield from _of_length(text, 64)
