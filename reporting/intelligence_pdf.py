"""Targeting intelligence, as a working picture rather than a transcript.

WHAT WAS WRONG WITH IT
----------------------
Measured on the live store: 2,712 relationships, of which 2,711 are
unverified and exactly one has been reviewed. The report printed ONE FULL PAGE
per relationship, each carrying eighteen labelled fields of provenance. A
single export came to 232 pages for 113 relations, and the complaint was
exactly right: nothing in it was usable.

The problem was never a filter being too strict. It was volume with no shape.
Printing 2,711 pages of "actor X targeted country Y" is not a report, it is a
database dump with a cover sheet.

WHAT IT DOES INSTEAD
--------------------
The provenance is unchanged and nothing is dropped - every relation still
appears. What changed is the order and the density:

  1. WHO and WHERE, as counts. Which actors appear most, which countries.
     That is the page a person actually reads.
  2. Anything touching OUR assets or OUR countries, first and marked. A
     relation naming a country we own assets in is the reason to read any of
     this; it used to be buried on page 147 looking exactly like the rest.
  3. The relations themselves, four to a page instead of one, with the
     provenance a reviewer needs and nothing else.

The credibility rules are untouched. Unverified claims remain an explicitly
marked internal draft, `probable` is still not `verified`, and a CVSS is still
not printed against a targeting relation, because a relation does not have
one.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from urllib.parse import quote
from zoneinfo import ZoneInfo

from intelligence import _url, is_accepted_claim, period_bounds
from report_layout import Report

STATUS_AR = {'verified': 'موثّق بالمراجعة البشرية',
             'probable': 'مرجّح — غير مثبت قطعياً',
             'unverified': 'بانتظار التحقق — غير معتمد'}


def _country(entry):
    return (entry.get('country') or {}).get('name') or '—'


def _actor(entry):
    return (entry.get('actor') or {}).get('name') or '—'


def _opencti_report_url(report_id):
    base = __import__('os').environ.get('OPENCTI_PUBLIC_URL', 'http://127.0.0.1:8080').rstrip('/')
    return f"{base}/dashboard/analyses/reports/{quote(str(report_id), safe='')}"


def _reference_label(reference):
    source = reference.get('source_name') or 'مرجع المصدر'
    external_id = reference.get('external_id')
    return f"{source} — {external_id}" if external_id else source


def relevant_to_us(entry, our_countries) -> bool:
    """Does this relation name a country we hold assets in?

    This is the only line in the whole report that turns a literature review
    into an alert. Without it every relation looks identical and the one that
    concerns you is on page 147.
    """
    if not our_countries:
        return False
    country = entry.get('country') or {}
    names = {str(country.get('id') or ''), str(country.get('name') or ''),
             str(entry.get('country_code') or '').upper()}
    names |= {str(a) for a in (country.get('aliases') or [])}
    return bool({name.strip().casefold() for name in names if name.strip()} &
                {str(c).strip().casefold() for c in our_countries if str(c).strip()})


def make_intelligence_pdf(start, end, entries, include_unverified=False,
                          our_countries=(), dropped=None):
    """Return PDF bytes; unverified entries are allowed only in a marked draft."""
    period_bounds(start, end)
    if include_unverified:
        # The source_digest requirement is kept: a claim with no evidence
        # fingerprint cannot be re-checked later, and the measurement showed
        # zero claims are excluded by it, so loosening it would buy nothing
        # and weaken the audit trail.
        entries = [e for e in entries if e.get('status') == 'unverified'
                   and e.get('active') and not e.get('revoked') and e.get('source_digest')]
    else:
        entries = [e for e in entries if is_accepted_claim(e)]

    draft = bool(include_unverified)
    report = Report('مسودة مراجعة استهدافات' if draft else 'تقرير معلومات الاستهداف المُراجعة',
                    banner='مسودة غير معتمدة — ادعاءات لم تُتحقق' if draft else '')
    line, row, rule = report.line, report.row, report.rule

    ours = [e for e in entries if relevant_to_us(e, our_countries)]
    others = [e for e in entries if e not in ours]

    report.page()
    line('مسودة مراجعة استهدافات — غير معتمدة' if draft
         else 'تقرير معلومات الاستهداف المُراجعة', 19)
    line('')
    row('الفترة بحسب تاريخ دخول العلاقة إلى OpenCTI', f'{start} / {end}')
    row('وقت إنشاء التقرير',
        datetime.now(ZoneInfo('Asia/Damascus')).strftime('%Y-%m-%d %H:%M'))
    rule()

    line('الخلاصة', 15)
    line(f'عدد العلاقات: {len(entries)}')
    if not draft:
        verified = sum(e['status'] == 'verified' for e in entries)
        line(f'موثّقة بالمراجعة: {verified} | مرجّحة: {len(entries) - verified}')
    line(f'الدول: {len({_country(e) for e in entries})} | '
         f'الجهات أو البرمجيات: {len({_actor(e) for e in entries})}')
    if our_countries:
        line(f'منها ما يخصّ دولاً لنا فيها أصول: {len(ours)}', 12)
        if not ours:
            line('لا توجد علاقة في هذا الاختيار تخصّ دولة لك فيها أصل مسجّل. '
                 'هذا لا ينفي التهديد — ينفي ورودَه في هذه العلاقات.', 9)
    else:
        line('لم تُحدَّد دول لأصولك، فلا يمكن إبراز ما يخصّك. '
             'أسنِد دولة لأصولك ليفرز التقرير ما يعنيك.', 9)

    if not entries:
        line('')
        line('لا توجد علاقات تطابق الاختيار. هذا لا يثبت عدم وجود تهديدات.', 11)

    if dropped:
        report.exclusions(dropped, {'revoked': 'علاقات سُحبت لدى المصدر',
                                    'inactive': 'علاقات لم تعد فعّالة',
                                    'no_digest': 'علاقات بلا بصمة أدلة'})

    # --- who and where, as counts. The page a person actually reads. ----
    if entries:
        rule()
        line('أكثر الجهات أو البرمجيات تكراراً', 13)
        actors = Counter(_actor(e) for e in entries).most_common(12)
        report.table(('الجهة أو البرمجية', 'عدد العلاقات'), (120, 40),
                     [(name[:44], count) for name, count in actors])

        line('أكثر الدول ورودًا', 13)
        countries = Counter(_country(e) for e in entries).most_common(12)
        report.table(('الدولة', 'عدد العلاقات'), (120, 40),
                     [(name[:44], count) for name, count in countries])

    report.bullets('كيف تتحقق قبل التعامل مع أي من هذا كواقعة', [
        'راجع نص المصدر وابحث عن تصريح صريح باستهداف الدولة والجهة، ثم قارن بمصدر مستقل.',
        'قارن مؤشرات الحملة بسجلات أصولك. ذكر دولة أو CVE في تقرير مشترك ليس إصابة.',
        'عند إثبات ثغرة مرتبطة: تحقق من المنتج والإصدار وقابلية الوصول قبل التصحيح أو العزل.',
    ])
    line('«مرجّح» لا يعني ثبوت الاستهداف. والفترة هي تاريخ الإدخال في OpenCTI، '
         'لا تاريخ وقوع هجوم.', 9)
    # Said once, in the preamble, instead of on every relation. It is a real
    # safeguard - this importer has no explicit vulnerability edge, and
    # scanning a shared report's prose for a CVE would attach someone else's
    # severity to this relation - so it is stated, not repeated 2,711 times.
    line('CVSS: غير منطبق على علاقة استهداف دولة بحد ذاتها، ولا تُشتق درجة من نص '
         'تقرير حاضن. CVE / KEV: لا يُستنتج ارتباط بثغرة من ورود معرّف في تقرير '
         'مشترك؛ وغياب ذلك لا يعني انخفاض الخطورة.', 9)

    # --- the relations themselves, dense, ours first --------------------
    def block(entry, number, marked=False):
        report.need(42)
        line('')
        line(f'[{number}] {_actor(entry)}' + ('   ★ يخصّ دولة لك فيها أصل' if marked else ''), 12)
        row('الدولة المستهدفة بحسب الادعاء', _country(entry))
        row('نوع الاستهداف', 'استهداف دولة — STIX relationship_type=targets')
        row('نوع الجهة أو البرمجية', (entry.get('actor') or {}).get('type') or '—')
        row('اسم الجهة أو البرمجية', _actor(entry))
        row('المصداقية', STATUS_AR.get(entry.get('status'), entry.get('status', '—')))
        review = entry.get('review') or {}
        if review.get('reason'):
            row('سبب المراجعة', review['reason'])
            row('المراجع', review.get('reviewer') or '—')
        dates = entry.get('source_dates') or {}
        row('تواريخ المصدر',
            ' | '.join(f'{k}={dates[k]}' for k in ('created', 'start_time', 'stop_time')
                       if dates.get(k)) or '—')
        row('دخول العلاقة إلى OpenCTI', entry.get('created_at', '—'))
        row('مصدر العلاقة', (entry.get('author') or {}).get('name') or '—')
        row('هوية العلاقة', entry.get('id', '—'))
        urls = [u for u in (entry.get('evidence_urls') or []) if _url(u)]
        if urls:
            line('روابط الدليل الخارجي', 9.5)
            for url in urls[:5]:
                line(url, 8, 'ltr', link=url)
            if len(urls) > 5:
                line(f'… و{len(urls) - 5} رابط دليل آخر', 8)
        else:
            line('لا يوجد رابط دليل خارجي لهذه العلاقة؛ تبقى بانتظار التحقق ولا تصلح كواقعة معتمدة.', 8.5)
        reports = entry.get('reports') or []
        if reports:
            line('تقارير المصدر وروابط التحقق داخل OpenCTI', 9.5)
            for source_report in reports[:5]:
                name = source_report.get('name') or source_report.get('id') or 'تقرير مصدر بلا اسم'
                row('تقرير المصدر', name, size=9)
                if source_report.get('id'):
                    row('رابط فتح التقرير', _opencti_report_url(source_report['id']), size=7.5, link=_opencti_report_url(source_report['id']))
                refs = source_report.get('external_references') or []
                for reference in refs[:3]:
                    label = _reference_label(reference)
                    ref_url = reference.get('url')
                    row('مرجع المصدر', label, size=8)
                    if _url(ref_url):
                        row('رابط المرجع', ref_url, size=7.5, link=ref_url)
                if source_report.get('description'):
                    line('وصف تقرير المصدر: ' + str(source_report['description'])[:500], 8.5)
        else:
            line('لا يوجد تقرير مصدر مرتبط بهذه العلاقة؛ يلزم البحث عن دليل مستقل قبل اعتمادها.', 8.5)
        row('رابط التحقق في OpenCTI', _opencti_report_url((reports[0] or {}).get('id'))
            if reports and (reports[0] or {}).get('id') else 'لا يوجد تقرير OpenCTI مرتبط',
            link=_opencti_report_url((reports[0] or {}).get('id'))
            if reports and (reports[0] or {}).get('id') else None)
        row('قرار المحلل المطلوب', 'افتح رابط الدليل وتقرير OpenCTI، ثم قارنه بمصدر مستقل قبل اعتماد الاستهداف.')
        description = entry.get('description')
        if description:
            line('وصف العلاقة: ' + str(description)[:500], 8.5)
        else:
            line('وصف العلاقة: غير متوفر في المصدر؛ لا يمكن استنتاج نوع الهجوم من علاقة targets وحدها.', 8.5)

    number = 0
    if ours:
        report.page()
        line('ما يخصّ دولاً لك فيها أصول', 16)
        line('هذه أولاً لأنها الوحيدة التي قد تستدعي فعلاً منك.', 9)
        rule()
        for entry in ours:
            number += 1
            block(entry, number, marked=True)

    if others:
        report.page()
        line('بقية العلاقات', 16)
        line('مدرجة كاملة للمراجعة. لا تستدعي فعلاً ما لم تربطها بأصل لك.', 9)
        rule()
        for entry in others:
            number += 1
            block(entry, number)

    return report.output()
