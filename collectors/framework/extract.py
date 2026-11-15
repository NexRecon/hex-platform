"""Pull IOCs out of free text.

Regex-only, no extra dependency. Values are defanged-tolerant (hxxp, [.]) since
that is how indicators are usually published, and are refanged before matching
so `example[.]com` and `example.com` produce the same IOC.

The ioc_type values match the rest of the platform exactly - domain, ipv4, url,
email, sha256, md5 - so extracted IOCs flow through the same envelope, gate and
index as the synthetic ones.

Text from chat apps is normalised first (`normalise`): invisible characters
removed, lookalike dots and fullwidth characters folded, and a space put between
Arabic and Latin letters, so `اختبارevil.net` still yields `evil.net`.

`iso_timestamp` does the same for the date an IOC is attributed to.
"""
import re
import unicodedata
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

_DEFANG = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"(?i)\bhxxp(s?)://"), r"http\1://"),
    (re.compile(r"(?i)\[:\]"), ":"),
    (re.compile(r"(?i)\[at\]|\(at\)"), "@"),
]

# generic TLDs seen in threat reporting, plus the two-letter country codes,
# except those that are also file extensions (md, py, sh, pl, rs, so, ps): security
# writing is full of setup.py and run.sh. Reserved names stay for the lab's fixtures.
_GENERIC_TLDS = (
    "com|net|org|info|biz|io|co|ai|app|dev|me|tv|cc|ws|pro|mobi|name|asia|tel|"
    "top|xyz|site|online|shop|store|live|life|club|space|tech|website|fun|icu|"
    "buzz|cyou|cfd|sbs|bond|click|link|work|world|today|email|support|services|"
    "cloud|digital|network|systems|solutions|center|group|agency|company|global|"
    "news|blog|page|host|hosting|server|zone|one|run|rest|lol|monster|quest|"
    "vip|win|bid|loan|trade|date|party|review|stream|download|racing|men|"
    "onion|example|test|invalid|local|arpa"
)
_COUNTRY_TLDS = (
    "ac|ad|ae|af|ag|al|am|ao|ar|as|at|au|aw|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|"
    "bs|bt|bw|by|bz|ca|cd|cf|cg|ch|ci|ck|cl|cm|cn|cr|cu|cv|cw|cy|cz|de|dj|dk|dm|do|dz|"
    "ec|ee|eg|er|es|et|eu|fi|fj|fm|fo|fr|ga|gd|ge|gg|gh|gi|gl|gm|gn|gq|gr|gt|gu|gw|gy|"
    "hk|hn|hr|ht|hu|id|ie|il|im|in|iq|ir|is|it|je|jm|jo|jp|ke|kg|kh|ki|km|kn|kp|kr|kw|"
    "ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|mg|mk|ml|mm|mn|mo|mr|ms|mt|mu|mv|"
    "mw|mx|my|mz|na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pm|pr|"
    "pt|pw|qa|re|ro|ru|rw|sa|sb|sc|sd|se|sg|si|sk|sl|sm|sn|sr|ss|st|su|sv|"
    "sx|sy|sz|tc|td|tg|th|tj|tk|tl|tm|tn|to|tr|tt|tw|tz|ua|ug|uk|us|uy|uz|va|vc|ve|vg|"
    "vi|vn|vu|wf|ye|za|zm|zw"
)

_PATTERNS = {
    "url": re.compile(r"\bhttps?://[^\s<>\"'()]{4,2000}", re.I),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[A-Fa-f0-9]{64}\b"),
    "md5": re.compile(r"\b[A-Fa-f0-9]{32}\b"),
    "domain": re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                         rf"(?:{_GENERIC_TLDS}|{_COUNTRY_TLDS})\b", re.I),
}

# types whose matches are already covered by a longer match
_SUBSUMED = {"domain": ("url", "email"), "ipv4": ("url",)}


# dots that are not "." but read as one: Arabic full stop, ideographic full stop
_DOT_LIKE = str.maketrans({"\u06d4": ".", "\u3002": ".", "\uff61": "."})
_ARABIC = "\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff"
_SCRIPT_SEAM = re.compile(rf"(?<=[{_ARABIC}])(?=[A-Za-z0-9])|(?<=[A-Za-z0-9])(?=[{_ARABIC}])")


def normalise(text):
    """Fold the text the way a reader sees it, before any pattern runs.

    NFKC turns fullwidth letters and dots into ASCII; format characters (zero-width
    spaces, joiners, direction marks, which RTL chat clients insert around Latin
    text) are dropped; an Arabic letter next to a Latin one gets a space, since
    both count as word characters and a regex would read them as one word.
    """
    text = unicodedata.normalize("NFKC", text or "").translate(_DOT_LIKE)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return _SCRIPT_SEAM.sub(" ", text)


def refang(text):
    out = text or ""
    for pattern, replacement in _DEFANG:
        out = pattern.sub(replacement, out)
    return out


def iso_timestamp(value):
    """ISO 8601 (UTC) form of a source timestamp, or None if it does not parse.

    Sources publish dates as RFC 822 (RSS pubDate), RFC 3339 (Atom) or Unix
    epoch seconds (Telegram). ti-observables accepts only the ISO form and
    rejects the whole document otherwise, so a derived IOC should carry this
    value as first_seen, or no first_seen at all - NiFi then uses the
    collection time.
    """
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(value, tz=timezone.utc)
        else:
            text = str(value).strip()
            try:
                dt = datetime.fromisoformat(text)
            except ValueError:
                dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def extract_iocs(text, *, limit=200):
    """Return [{'ioc_type': ..., 'value': ...}] found in `text`.

    A value already inside a longer indicator is skipped: the domain inside a
    URL is not reported separately, which otherwise triples the IOC count for
    every page.
    """
    if not text:
        return []
    clean = refang(normalise(text))

    found = {}
    for ioc_type in ("url", "email", "sha256", "md5", "ipv4", "domain"):
        for match in _PATTERNS[ioc_type].finditer(clean):
            value = match.group(0).rstrip(".,;:)]}\"'")
            if ioc_type in _SUBSUMED:
                longer = found.get("url", ()) if "url" in _SUBSUMED[ioc_type] else ()
                if any(value in big for big in longer):
                    continue
                if "email" in _SUBSUMED[ioc_type] and any(
                        value == addr.split("@")[-1] for addr in found.get("email", ())):
                    continue
            found.setdefault(ioc_type, set()).add(value)

    records = []
    for ioc_type, values in found.items():
        for value in sorted(values):
            records.append({"ioc_type": ioc_type, "value": value})
            if len(records) >= limit:
                return records
    return records
