"""Offline English-to-Arabic translation helpers for news items."""
import re
from functools import lru_cache


MAX_CHUNK = 850
PROTECTED = re.compile(r'\b(?:CISA|KEV|CVSS|EPSS|NVD|FCEB|BOD)\b|\bCVE-\d{4}-\d{4,}\b')


@lru_cache(maxsize=1)
def _get_translation():
    import argostranslate.translate

    installed = argostranslate.translate.get_installed_languages()
    english = next((lang for lang in installed if lang.code == 'en'), None)
    arabic = next((lang for lang in installed if lang.code == 'ar'), None)
    if english is None or arabic is None:
        raise RuntimeError('English-Arabic model is not installed in this image')
    translation = english.get_translation(arabic)
    if translation is None:
        raise RuntimeError('English-Arabic translation pair is unavailable')
    return translation


def _chunks(text):
    # Keep sentence boundaries where possible; hard-split exceptionally long RSS paragraphs.
    sentences = re.split(r'(?<=[.!?])\s+', text.strip())
    parts, current = [], ''
    for sentence in sentences:
        sentence = sentence.strip()
        while len(sentence) > MAX_CHUNK:
            if current:
                parts.append(current)
                current = ''
            parts.append(sentence[:MAX_CHUNK])
            sentence = sentence[MAX_CHUNK:]
        if not sentence:
            continue
        if current and len(current) + len(sentence) + 1 > MAX_CHUNK:
            parts.append(current)
            current = sentence
        else:
            current = (current + ' ' + sentence).strip()
    if current:
        parts.append(current)
    return parts


def translate_english_to_arabic(text):
    """Translate text using the model baked into the Docker image; no network calls."""
    text = (text or '').strip()
    if not text:
        return ''
    preserved = []

    def keep(match):
        token = f'ZXQKEEP{len(preserved)}QXZ'
        preserved.append((token, match.group(0)))
        return token

    text = PROTECTED.sub(keep, text)
    translator = _get_translation()
    translated = '\n'.join(translator.translate(chunk) for chunk in _chunks(text))
    for token, original in preserved:
        translated = translated.replace(token, original)
    return translated
