"""The report an analyst can act on: organised BY ASSET, not by discovery.

WHY A SECOND LEAK REPORT
------------------------
Two reports existed and neither answered the question a blue team actually
asks.

`intelligence_pdf.py` prints OpenCTI targeting relations - "country IN was
targeted by actor X" - 113 of them over 232 pages. Not one line of it names an
asset we own. It is a literature review, not an alert.

`reports.py` prints one page per discovery, led by nine metadata fields
(source, ingest time, validation state, remediation state, team notes,
discovery id, source reference...) before anything a person can do something
about. Read fifty of those and you still cannot answer "which of my hosts has
a leaked password on it".

That question is the whole product. So this report inverts the axis: the ASSET
is the heading, and under it sit the concrete things found on it -

    syriantec.com
      credentials leaked : user + password + where + when + what to do
      vulnerabilities    : CVE + CVSS + whether CISA says it is exploited
      still locked       : how many, and what unlocking them costs

ABOUT THE PASSWORDS
-------------------
They are printed, and that is deliberate. The reader owns these assets and the
reason to know a password is to invalidate it - a masked password cannot be
matched against a password manager, cannot be checked for reuse across hosts,
and cannot be confirmed as already-rotated. A leak report that withholds the
leak leaves the analyst exactly where they started.

What that costs is real, so it is handled rather than ignored:

  * the PDF says what it holds, on page one and in the footer of every page;
  * `reveal=False` produces the same report with passwords masked, for the
    copy that gets attached to a ticket or mailed;
  * nothing here writes a password anywhere - it reads from the encrypted
    evidence store and renders. The event, the archive, the queue and the logs
    stay exactly as clean as they were.

NOTHING IS INVENTED
-------------------
A finding appears only where the data supports it. No CVSS is guessed for a
CVE the catalog does not know, no severity is assumed for a locked record, and
"unknown" is printed as unknown rather than quietly rendered as low. A locked
record is reported as locked - the absence of content is a fact about our
access, not a fact about the leak.
"""

from __future__ import annotations

from typing import Any
import re
from urllib.parse import quote, unquote


_URL_AUTHORITY = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/<>\"?#]+)")


def _known_secrets(value) -> set[str]:
    """Collect explicit passwords and URL userinfo from report inputs."""
    secrets = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "password" and child:
                secrets.add(str(child))
            secrets.update(_known_secrets(child))
    elif isinstance(value, (list, tuple)):
        for child in value:
            secrets.update(_known_secrets(child))
    elif isinstance(value, str):
        for match in _URL_AUTHORITY.finditer(value):
            authority = match.group(2)
            if "@" in authority:
                userinfo = authority.rsplit("@", 1)[0]
                if ":" in userinfo:
                    password = userinfo.split(":", 1)[1]
                    if password:
                        secrets.update((password, unquote(password)))
    return secrets


def _sharing_text(value, secrets=()) -> str:
    """Sanitize at the text boundary, including titles, sources and labels."""
    text = str(value)
    text = _URL_AUTHORITY.sub(
        lambda m: m.group(1) + ("[hidden]@" + m.group(2).rsplit("@", 1)[1]
                                if "@" in m.group(2) else m.group(2)), text)
    variants = {variant for secret in secrets if secret
                for variant in (str(secret), quote(str(secret), safe=""))}
    if variants:
        text = re.sub("|".join(re.escape(s) for s in sorted(variants, key=len, reverse=True)),
                      "[hidden]", text)
    return text

# What to do about each kind of finding. Written as an instruction to a person,
# because "severity: high" is not an action and a report full of adjectives is
# what made the last one useless.
ACTIONS = {
    "credential_open": "غيّر كلمة المرور الآن، وافحص سجلّ الدخول منذ تاريخ الرصد. "
                       "إن كانت هذه الكلمة مستعملة على خدمة أخرى، غيّرها هناك أيضاً.",
    "credential_nopass": "اسم المستخدم مكشوف وكلمة المرور ليست في السجل. "
                         "افرض تغيير كلمة المرور لهذا الحساب وفعّل التحقق بخطوتين.",
    "vulnerability_kev": "ثغرة تؤكّد CISA أنها تُستغَل فعلياً. تحقّق من المنتج والإصدار لديك، "
                         "وصحّح أو اعزل قبل غيرها.",
    "vulnerability": "تحقّق من المنتج والإصدار المتأثرين لديك قبل جدولة التصحيح. "
                     "وجود CVE في تقرير لا يثبت أن نسختك متأثرة.",
    "locked": "السجل موجود ومحتواه مقفل. فتحه يكلّف نقطة واحدة لكل جزء عبر "
              "tools/approve.py بموافقة صريحة.",
    "mention": "ذكر اسم الأصل فقط، بلا بيانات اعتماد ولا ثغرة. راجع السياق قبل التصعيد.",
}

KIND_AR = {
    "credential": "بيانات دخول مسرّبة",
    "vulnerability": "ثغرة",
    "locked": "سجل مقفل — المحتوى غير متاح بعد",
    "mention": "ذكر للأصل",
}


def _record_of(document: dict) -> dict:
    """The credential record inside an evidence document, whatever it wraps."""
    payload = document.get("payload") or {}
    record = payload.get("record", payload)
    return record if isinstance(record, dict) else {}


def mask(secret: str) -> str:
    """Enough to recognise a password you already know, not enough to use."""
    secret = str(secret or "")
    if not secret:
        return ""
    if len(secret) <= 2:
        return "•" * len(secret)
    return f"{secret[0]}{'•' * (len(secret) - 2)}{secret[-1]}"


def password_note(secret: str) -> str:
    """What can be said about a password without printing it."""
    secret = str(secret or "")
    if not secret:
        return "غير متوفرة في السجل"
    classes = sum([
        any(c.islower() for c in secret), any(c.isupper() for c in secret),
        any(c.isdigit() for c in secret), any(not c.isalnum() for c in secret),
    ])
    weak = len(secret) < 8 or classes <= 2
    return f"طولها {len(secret)} محرفاً، {classes} أصناف محارف" + (" — ضعيفة" if weak else "")


def credential_rows(finding: dict, reveal: bool = True) -> list[tuple[str, str]]:
    """The label/value pairs printed for one leaked credential.

    Pulled out of the renderer so the decision "what reaches the page" can be
    tested without rendering one. A PDF is the wrong place to assert against:
    fpdf subsets the font, so the password is not in the output as bytes and
    `assertIn(b"...", pdf)` fails whether the code is right or wrong - which
    is exactly how a secret could start leaking into the masked copy without
    a single test noticing.
    """
    rows = [("اسم المستخدم", finding.get("username") or "—")]
    password = finding.get("password") or ""
    if password:
        rows.append(("كلمة المرور", password if reveal else mask(password)))
    elif finding.get("password_locked"):
        rows.append(("كلمة المرور", "موجودة في السجل ومقفلة — لم تُفتح بعد"))
    else:
        rows.append(("كلمة المرور", "غير موجودة في هذا السجل"))
    rows.append(("الموقع أو الخدمة", finding.get("url") or "—"))
    rows.append(("تاريخ الرصد",
                 f"{finding.get('observed_at', '—')}   ({finding.get('source', '')})"))
    if finding.get("evidence_sha256"):
        rows.append(("بصمة الدليل", finding["evidence_sha256"][:16]))
    if not reveal:
        secrets = _known_secrets(finding)
        rows = [(label, _sharing_text(value, secrets)) for label, value in rows]
    return rows


def assets_of(event: dict) -> list[str]:
    """Which of OUR assets this discovery concerns.

    classification.matched_values first: it is what the asset registry
    matched. risk.matched_assets is the fallback for events processed before
    classification existed.
    """
    meta = event.get("meta") or {}
    classification = meta.get("classification") or {}
    values = classification.get("matched_values") or []
    if "classification" not in meta:
        values = ((event.get("risk") or {}).get("matched_assets") or [])
    seen, out = set(), []
    for value in values:
        value = str(value or "").strip()
        if value and value.lower() not in seen:
            seen.add(value.lower())
            out.append(value)
    return out


def cves_of(event: dict) -> list[str]:
    out = []
    for observable in event.get("observables") or []:
        if isinstance(observable, dict) and observable.get("type") == "cve":
            value = str(observable.get("value") or "").upper().strip()
            if value and value not in out:
                out.append(value)
    return out


def _cvss_severity(score) -> str:
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if not 0 <= score <= 10:
        return "unknown"
    for threshold, severity in ((9, "critical"), (7, "high"), (4, "medium"), (0.1, "low")):
        if score >= threshold:
            return severity
    return "none"


def findings_of(entry: dict) -> list[dict]:
    """Every concrete thing this discovery says about an asset.

    One discovery can produce several findings: a block holding three leaked
    credentials for one domain is three rows a person has to act on
    separately, not one row saying "a leak exists".
    """
    event = entry.get("event") or {}
    assessment = event.get("assessment") or {}
    facts = assessment.get("facts") or {}
    documents = entry.get("evidence") or []

    common = {
        "event_id": event.get("id", ""),
        "title": event.get("title", ""),
        "source": event.get("source", ""),
        "observed_at": event.get("observed_at") or "غير متوفر",
        "severity": assessment.get("technical_severity", "unknown"),
        "priority": assessment.get("handling_priority", "needs_verification"),
        "applicability": assessment.get("asset_applicability", "unknown"),
        "assets": assets_of(event),
        "review": (entry.get("review") or {}),
    }

    findings: list[dict] = []
    info_type = assessment.get("information_type", "")

    # 1. credentials - the thing the whole platform exists to surface
    for document in documents:
        record = _record_of(document)
        username = str(record.get("username") or "").strip()
        password = str(record.get("password") or "")
        url = str(record.get("url") or "").strip()
        if not (username or password):
            continue
        # A block can contain accounts for independently classified assets.
        # Explicit document matches, including no matches, are authoritative.
        targets = (assets_of({"meta": {"classification": document["classification"]}})
                   if "classification" in document else common["assets"])
        findings.append({**common, "kind": "credential",
                         "assets": targets,
                         "username": username or "غير مذكور",
                         "password": password,
                         "url": url or "غير مذكور",
                         "evidence_id": document.get("id", ""),
                         "evidence_sha256": document.get("sha256", ""),
                         "evidence_at": document.get("available_at", ""),
                         "action": ACTIONS["credential_open" if password else "credential_nopass"]})

    # 2. vulnerabilities
    cves = cves_of(event)
    meta = event.get("meta") or {}
    per_cve = {**(meta.get("cve_facts") or {}), **(facts.get("cve_facts") or {})}
    for cve in cves:
        cve_facts = per_cve.get(cve)
        if not isinstance(cve_facts, dict):
            cve_facts = facts if len(cves) == 1 else {}
        kev = cve_facts.get("kev_listed")
        kev = kev if isinstance(kev, bool) else None
        findings.append({**common, "kind": "vulnerability", "cve": cve,
                         "severity": _cvss_severity(cve_facts.get("cvss_score")),
                         "cvss": cve_facts.get("cvss_score"),
                         "cvss_version": cve_facts.get("cvss_version", ""),
                         "kev": kev,
                         "kev_date": cve_facts.get("kev_date_added", ""),
                         "stale": cve_facts.get("cve_facts_stale"),
                         "facts_source": cve_facts.get("cve_facts_source", ""),
                         "facts_fetched_at": cve_facts.get("cve_facts_fetched_at", ""),
                         "action": ACTIONS["vulnerability_kev" if kev else "vulnerability"]})

    # 2b. a credential leak we know about but have not unlocked.
    #
    # THE CASE THAT ALMOST GOT DROPPED. The live platform holds 49
    # credential_pair events and 7 credential_no_password, and exactly 2
    # events carry evidence. Emitting a credential row only where evidence
    # exists would have printed 2 rows and silently swallowed 54 - each of
    # which names a real account on a real asset of ours.
    #
    # The username is known: it arrives in the observables from the provider's
    # notification. The password is not, and `meta.has_password` says whether
    # one exists in the record behind the lock. "A password for this account
    # is out there, and here is the account" is actionable on its own: it is
    # enough to force a rotation.
    if not findings and info_type in ("credential_pair", "credential_no_password",
                                      "session_token"):
        username, url = "", ""
        for observable in event.get("observables") or []:
            if not isinstance(observable, dict):
                continue
            kind, value = observable.get("type"), str(observable.get("value") or "").strip()
            if not value:
                continue
            if kind in ("email", "username") and not username:
                username = value
            elif kind == "url" and not url:
                url = value
        has_password = bool((event.get("meta") or {}).get("has_password"))
        findings.append({**common, "kind": "credential",
                         "username": username or "غير مذكور في الإشعار",
                         "password": "",
                         "password_locked": has_password,
                         "url": url or "غير مذكور",
                         "evidence_sha256": "", "evidence_at": "",
                         "action": ("كلمة المرور موجودة في السجل ومقفلة. غيّر كلمة مرور هذا "
                                    "الحساب الآن دون انتظار الفتح — معرفة قيمتها ليست شرطاً "
                                    "لإبطالها. افتح السجل فقط إن احتجت إثباتاً أو فحص إعادة "
                                    "استعمال."
                                    if has_password else ACTIONS["credential_nopass"])})

    # 3. nothing concrete yet: locked, or a bare mention. Kept apart because
    #    "we cannot see it" and "there is nothing in it" are different facts
    #    and a report that merges them is lying by omission.
    if not findings:
        locked = ("locked" in (event.get("tags") or [])
                  or assessment.get("information_type") == "raw_file_block")
        kind = "locked" if locked else "mention"
        findings.append({**common, "kind": kind, "action": ACTIONS[kind]})

    return findings


def build_asset_view(entries: list[dict]) -> dict[str, Any]:
    """Regroup discoveries under the assets they concern.

    A discovery naming two assets appears under both: an analyst reading the
    page for one host must see everything touching that host, and dropping it
    from the second asset to avoid repetition would hide it there.
    """
    assets: dict[str, dict] = {}
    orphans: list[dict] = []
    unique: dict[tuple, dict] = {}
    shown: set[tuple] = set()

    for entry_number, entry in enumerate(entries):
        for finding_number, finding in enumerate(findings_of(entry)):
            evidence_key = finding.get("evidence_id") or finding.get("evidence_sha256")
            if finding["kind"] == "credential" and evidence_key:
                identity = ("evidence", evidence_key, finding.get("username"),
                            finding.get("password"), finding.get("url"))
            else:
                identity = (finding.get("event_id") or entry_number,
                            finding["kind"], finding.get("cve", finding_number))
            unique.setdefault(identity, finding)
            targets = finding["assets"] or []
            if not targets:
                if (None, identity) not in shown:
                    orphans.append(finding)
                    shown.add((None, identity))
                continue
            for asset in targets:
                if (asset, identity) in shown:
                    continue
                shown.add((asset, identity))
                bucket = assets.setdefault(asset, {
                    "asset": asset, "credentials": [], "vulnerabilities": [],
                    "locked": [], "mentions": [],
                })
                bucket[{"credential": "credentials", "vulnerability": "vulnerabilities",
                        "locked": "locked", "mention": "mentions"}[finding["kind"]]].append(finding)

    def urgency(bucket: dict) -> tuple:
        # Order by what needs a person first: open credentials, then known
        # exploited vulnerabilities, then volume. Never by name.
        with_password = sum(1 for c in bucket["credentials"] if c.get("password"))
        kev = sum(1 for v in bucket["vulnerabilities"] if v.get("kev"))
        return (-with_password, -kev, -len(bucket["credentials"]), -len(bucket["locked"]))

    ordered = sorted(assets.values(), key=urgency)
    return {
        "assets": ordered,
        "orphans": orphans,
        "totals": {
            "assets": len(ordered),
            "credentials": sum(f["kind"] == "credential" for f in unique.values()),
            "with_password": sum(bool(f.get("password")) for f in unique.values()),
            "password_locked": sum(bool(f.get("password_locked")) for f in unique.values()),
            "vulnerabilities": sum(f["kind"] == "vulnerability" for f in unique.values()),
            "kev": sum(f.get("kev") is True for f in unique.values()),
            "locked": sum(f["kind"] == "locked" for f in unique.values()),
            "mentions": sum(f["kind"] == "mention" for f in unique.values()),
        },
    }


# --- rendering ---------------------------------------------------------------

import os  # noqa: E402
from datetime import datetime  # noqa: E402
from zoneinfo import ZoneInfo  # noqa: E402

from fpdf import FPDF  # noqa: E402

SEVERITY_AR = {"critical": "حرجة", "high": "مرتفعة", "medium": "متوسطة",
               "low": "منخفضة", "none": "لا شيء", "unknown": "غير محددة"}
PRIORITY_AR = {"urgent": "عاجلة", "high": "مرتفعة", "normal": "عادية",
               "track": "متابعة", "needs_verification": "تحتاج تحققاً"}
APPLICABILITY_AR = {"confirmed": "مؤكد", "probable": "محتمل", "mentioned": "ذكر اسم فقط",
                    "none": "لا يخصّنا", "unknown": "تعذّر التقييم"}


def make_asset_pdf(start, end, entries, reveal: bool = True, title: str = "",
                   dropped: dict | None = None) -> bytes:
    """One section per asset. Passwords in full unless reveal=False."""
    view = build_asset_view(entries)
    totals = view["totals"]
    secrets = _known_secrets([entries, title, start, end]) if not reveal else set()

    def display(value):
        return str(value) if reveal else _sharing_text(value, secrets)

    banner = ("سري — يحتوي كلمات مرور مسرّبة بنصها"
              if reveal else "نسخة للمشاركة — كلمات المرور مخفية")

    class ReportPDF(FPDF):
        def footer(self):
            self.set_y(-12)
            self.set_font("Arabic", size=7)
            self.set_text_shaping(True, direction="rtl")
            self.cell(0, 5, f"{banner}   |   صفحة {self.page_no()}", align="C")

    pdf = ReportPDF()
    pdf.set_auto_page_break(True, margin=18)
    pdf.set_margins(14, 14, 14)
    from report_layout import font_path
    pdf.add_font("Arabic", fname=font_path())
    pdf.set_title("تقرير الأصول — ما الذي عليها بالضبط")
    pdf.set_author("OSINT Threat Platform")

    def line(text, size=11, direction="rtl", height=6.2):
        """A paragraph. An empty string is a SPACER, not a missing value.

        It printed "غير متوفر" for every blank line in the first draft - the
        'missing value' fallback belongs to a labelled field, never to the
        vertical whitespace between sections.
        """
        text = "" if text is None else display(text)
        if not text:
            pdf.ln(2)
            return
        pdf.set_font("Arabic", size=size)
        pdf.set_text_shaping(True, direction=direction)
        wrap = "CHAR" if any(len(word) > 60 for word in text.split()) else "WORD"
        pdf.multi_cell(0, height, text=text, align="L" if direction == "ltr" else "R",
                       wrapmode=wrap, new_x="LMARGIN", new_y="NEXT")

    LABEL_W = 44

    def row(label, value, size=10.5, bold_value=False):
        """Label and value on ONE line: Arabic label right, data left.

        The first draft put the label on its own line and the value on the
        next, so a single leaked credential filled ten lines and a page held
        four findings. An analyst scans this looking for a username; two-line
        fields make that scan twice as long for no gain.
        """
        value = display(value) if value not in (None, "") else "—"
        pdf.set_font("Arabic", size=size)
        y = pdf.get_y()
        if y > pdf.h - pdf.b_margin - 12:
            pdf.add_page()
            y = pdf.get_y()
        pdf.set_text_shaping(True, direction="rtl")
        pdf.set_xy(pdf.w - pdf.r_margin - LABEL_W, y)
        pdf.cell(LABEL_W, 6, label, align="R")
        pdf.set_text_shaping(True, direction="ltr")
        width = pdf.w - pdf.l_margin - pdf.r_margin - LABEL_W - 2
        wrap = "CHAR" if any(len(word) > 46 for word in value.split()) else "WORD"
        pdf.set_xy(pdf.l_margin, y)
        pdf.set_font("Arabic", size=size + (0.5 if bold_value else 0))
        pdf.multi_cell(width, 6, text=value, align="L", wrapmode=wrap,
                       new_x="LMARGIN", new_y="NEXT")

    def need(millimetres):
        """Start a new page rather than orphan a heading at the foot of one.

        Without it, "الإجراء المطلوب" printed on the last line of a page and
        its bullets on the next, leaving a heading with nothing under it and a
        page that is 95% blank. A section heading separated from its content
        reads as an empty section.
        """
        if pdf.get_y() + millimetres > pdf.h - pdf.b_margin:
            pdf.add_page()

    def actions_of(findings):
        """Each distinct instruction once, at the end of its section.

        Printing the action under every finding repeated the same paragraph
        five times on one page. The instruction belongs to the KIND of
        finding, not to each row, so repeating it is pure noise in a document
        whose only job is to be scanned.
        """
        seen, out = set(), []
        for finding in findings:
            action = finding.get("action", "")
            if action and action not in seen:
                seen.add(action)
                out.append(action)
        if not out:
            return
        # Heading plus its bullets, kept together.
        need(10 + 9 * len(out))
        line("")
        line("الإجراء المطلوب", 11)
        for action in out:
            line("• " + action, 9.5)

    def rule():
        pdf.ln(1)
        pdf.set_draw_color(175, 175, 175)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(2.5)

    # --- page 1: what needs doing, before any detail --------------------
    pdf.add_page()
    line("تقرير الأصول", 22)
    line("ما الذي على كل أصل بالضبط، وما الإجراء", 13)
    line("")
    line(banner, 12)
    line("")
    row("الفترة بتوقيت دمشق", f"{start} / {end}")
    row("وقت إنشاء التقرير",
        datetime.now(ZoneInfo("Asia/Damascus")).strftime("%Y-%m-%d %H:%M"))
    if title:
        line(f"النطاق: {title}")
    rule()

    line("الخلاصة", 15)
    line(f"أصول عليها شيء: {totals['assets']}")
    line(f"بيانات دخول مسرّبة: {totals['credentials']}")
    line(f"    منها {totals['with_password']} بكلمة مرور " +
         ("كاملة في هذا التقرير" if reveal else "متاحة في الدليل ومخفية في هذه النسخة"), 10)
    line(f"    ومنها {totals['password_locked']} كلمة المرور فيها موجودة ومقفلة", 10)
    if totals["password_locked"]:
        line("    حساب معروف وكلمة مروره مقفلة يُغيَّر الآن: إبطال كلمة المرور "
             "لا يحتاج معرفتها.", 9)
    line(f"ثغرات: {totals['vulnerabilities']}  "
         f"(منها {totals['kev']} مؤكّدة الاستغلال لدى CISA)")
    line(f"سجلات مقفلة لم تُفتح بعد: {totals['locked']}")
    line(f"ذكر للأصل بلا بيانات: {totals['mentions']}")
    line("الأعداد لنتائج فريدة وتشمل غير المطابق؛ قد يظهر الدليل المشترك تحت أكثر من أصل.", 9)
    if view["orphans"]:
        line(f"نتائج بلا أصل مطابق: {len(view['orphans'])} — التفاصيل في قسم مستقل.", 10)
    if not view["assets"] and not view["orphans"]:
        line("")
        line("لا يوجد أي اكتشاف يخصّ أصولك ضمن هذا الاختيار. "
             "هذا لا يثبت عدم وجود تسريب — يثبت فقط أننا لم نرصد واحداً هنا.")

    if dropped:
        from report_layout import Report as _R  # noqa: F401
        from reports import EXCLUSION_LABELS
        shown = [(EXCLUSION_LABELS[k], v) for k, v in dropped.items()
                 if v and k in EXCLUSION_LABELS]
        if shown:
            line("")
            line("ما استُبعد من هذا التقرير", 12)
            line("هذه الأعداد ليست «لا يوجد» — هي ما لم يدخل، ولماذا.", 9)
            for label, count in sorted(shown, key=lambda item: -item[1]):
                line(f"• {label}: {count}", 9.5)

    if totals["locked"]:
        line("")
        line(f"{totals['locked']} سجلاً مقفلاً: نعلم أنها موجودة ولا نرى محتواها. "
             "«مقفل» ليس «فارغ» ولا «منخفض الخطورة» — هو حدّ وصولنا، لا حكم على التسريب.", 9)

    # --- the asset table, ordered by what needs a person first ----------
    if view["assets"]:
        rule()
        line("الأصول مرتّبة بما يحتاج تدخّلاً أولاً", 13)
        pdf.set_font("Arabic", size=9)
        pdf.set_text_shaping(True, direction="rtl")
        widths = (54, 22, 24, 22, 20, 20, 20)
        headers = ("الأصل", "كلمة مرور", "مقفلة", "حسابات", "ثغرات", "KEV", "سجلات مقفلة")
        pdf.set_fill_color(235, 235, 235)
        for width, header in zip(widths, headers):
            pdf.cell(width, 7, header, border=1, align="C", fill=True)
        pdf.ln()
        for bucket in view["assets"]:
            with_password = sum(1 for c in bucket["credentials"] if c.get("password"))
            locked_pw = sum(1 for c in bucket["credentials"] if c.get("password_locked"))
            kev = sum(1 for v in bucket["vulnerabilities"] if v.get("kev"))
            pdf.set_text_shaping(True, direction="ltr")
            pdf.cell(widths[0], 7, display(bucket["asset"])[:34], border=1, align="C")
            pdf.set_text_shaping(True, direction="rtl")
            for width, value in zip(widths[1:], (with_password, locked_pw,
                                                 len(bucket["credentials"]),
                                                 len(bucket["vulnerabilities"]), kev,
                                                 len(bucket["locked"]))):
                pdf.cell(width, 7, str(value), border=1, align="C")
            pdf.ln()
        pdf.ln(2)

    # --- one section per asset ------------------------------------------
    sections = list(view["assets"])
    if view["orphans"]:
        sections.append({"asset": None, **{
            plural: [f for f in view["orphans"] if f["kind"] == kind]
            for kind, plural in (("credential", "credentials"), ("vulnerability", "vulnerabilities"),
                                 ("locked", "locked"), ("mention", "mentions"))}})
    for bucket in sections:
        pdf.add_page()
        if bucket["asset"] is None:
            line("اكتشافات بلا أصل مُطابق", 15)
            line("وصلت ضمن الاختيار ولم تُطابق أصلاً في سجلّ الأصول. "
                 "راجعها يدوياً: قد يكون السبب أصلاً غير مسجّل بعد.", 10)
        else:
            line(bucket["asset"], 18, "ltr")
        rule()

        if bucket["credentials"]:
            line(f"بيانات دخول مسرّبة ({len(bucket['credentials'])})", 14)
            for number, finding in enumerate(bucket["credentials"], 1):
                line("")
                need(34)
                line(f"[{number}]  خطورة: {SEVERITY_AR.get(finding['severity'], finding['severity'])}"
                     f"   |   أولوية: {PRIORITY_AR.get(finding['priority'], finding['priority'])}"
                     f"   |   الانطباق: {APPLICABILITY_AR.get(finding['applicability'], '—')}", 10)
                for label, value in credential_rows(finding, reveal):
                    row(label, value, bold_value=label == "اسم المستخدم"
                        or (label == "كلمة المرور" and bool(finding.get("password"))))
                    if label == "كلمة المرور" and finding.get("password"):
                        line(password_note(finding["password"]), 8.5)
            actions_of(bucket["credentials"])
            rule()

        if bucket["vulnerabilities"]:
            line(f"ثغرات ({len(bucket['vulnerabilities'])})", 14)
            for number, finding in enumerate(bucket["vulnerabilities"], 1):
                line("")
                cvss = finding.get("cvss")
                need(30)
                line(f"[{number}]  {finding['cve']}", 12, "ltr")
                if cvss is None:
                    line("CVSS: غير متوفرة — لم تُدرج هذه الثغرة في الكتالوج المحلي. "
                         "غياب الدرجة ليس انخفاضاً في الخطورة.", 10)
                else:
                    version = finding.get("cvss_version")
                    row("CVSS", f"{cvss}" + (f" (v{version})" if version else ""),
                        bold_value=True)
                    line(f"الخطورة: {SEVERITY_AR.get(finding['severity'], finding['severity'])}", 10)
                if finding.get("kev") is True:
                    line("مدرجة في CISA KEV بحسب اللقطة المتاحة — استغلال مؤكّد" +
                         (f" منذ {finding['kev_date']}" if finding.get("kev_date") else ""), 11)
                elif finding.get("kev") is False and finding.get("facts_fetched_at"):
                    line("غير مدرجة في لقطة CISA KEV المتاحة؛ لا يثبت ذلك الحالة الحالية.", 9)
                elif finding.get("kev") is False:
                    line("عدم الإدراج في CISA KEV غير متحقق زمنياً — اللقطة بلا تاريخ.", 9)
                else:
                    line("حالة الإدراج في CISA KEV غير معروفة.", 9)
                row("مصدر حقائق الثغرة", finding.get("facts_source") or "غير متوفر")
                row("تاريخ جلب الحقائق", finding.get("facts_fetched_at") or "غير متوفر")
                if finding.get("stale"):
                    line("تنبيه: كتالوج الثغرات قديم، فنفي الاستغلال هنا غير موثوق.", 9)
                row("تاريخ الرصد", f"{finding['observed_at']}   ({finding['source']})")
            actions_of(bucket["vulnerabilities"])
            rule()

        if bucket["locked"]:
            line(f"سجلات مقفلة ({len(bucket['locked'])})", 14)
            line("موجودة ومحتواها غير متاح لنا بعد. مُدرجة بتواريخها حتى يمكن اختيار ما يُفتح.", 9)
            for number, finding in enumerate(bucket["locked"], 1):
                need(16)
                line(f"[{number}] {finding['title']}", 9, "ltr")
                line(f"      الرصد: {finding['observed_at']} | المصدر: {finding['source']}", 8, "ltr")
            line("الإجراء: " + ACTIONS["locked"], 10)
            rule()

        if bucket["mentions"]:
            line(f"ذكر للأصل بلا بيانات ({len(bucket['mentions'])})", 13)
            for finding in bucket["mentions"]:
                need(16)
                line(f"- {finding['title']}", 9, "ltr")
                line(f"      الرصد: {finding['observed_at']} | المصدر: {finding['source']}", 8, "ltr")
            line("الإجراء: " + ACTIONS["mention"], 10)

    return bytes(pdf.output())
