"""Arabic period reports, rendered locally without network resources."""
import json
import os
from datetime import datetime
from zoneinfo import ZoneInfo
from fpdf import FPDF


# The four judgements, in Arabic, for the PDF. Kept beside the renderer rather
# than imported from the pipeline: the reporting service is a separate image
# and must render a report even when it cannot import pipeline code.
INFORMATION_TYPES_AR = {
    'credential_pair': 'بيانات دخول (اسم مستخدم وكلمة مرور)',
    'credential_no_password': 'اسم مستخدم بلا كلمة مرور',
    'session_token': 'جلسة أو مفتاح وصول',
    'raw_file_block': 'كتلة من أرشيف سارق بيانات',
    'vulnerability_reference': 'إشارة إلى ثغرة (CVE)',
    'ransomware_claim': 'ادعاء جهة ابتزاز',
    'personal_data': 'بيانات شخصية',
    'internal_file': 'ملف داخلي',
    'asset_mention': 'ذكر اسم أصل فقط',
    'unknown': 'غير محدد',
}
SEVERITY_AR = {
    'critical': 'حرجة', 'high': 'مرتفعة', 'medium': 'متوسطة',
    'low': 'منخفضة', 'none': 'لا شيء', 'unknown': 'غير محددة',
}
APPLICABILITY_AR = {
    'confirmed': 'مؤكد — معرّف أصل مطابق تمامًا',
    'probable': 'محتمل — يحتاج تأكيدًا',
    'mentioned': 'ذكر اسم فقط — ليس دليلًا على تعرّض',
    'none': 'لا يخصّ أصولنا',
    'unknown': 'تعذّر التقييم',
}
PRIORITY_AR = {
    'urgent': 'عاجلة', 'high': 'مرتفعة', 'normal': 'عادية',
    'track': 'متابعة', 'needs_verification': 'تحتاج تحققًا',
}


def _assessment_block(line, event):
    """Print the four judgements, or say plainly that none were made."""
    a = event.get('assessment') or {}
    line('')
    line('تفصيل التقييم:', 11)
    if not a:
        line('لم يُقيَّم — غياب التقييم ليس حكمًا بانخفاض الخطورة.', 9)
        return
    severity = a.get('technical_severity', 'unknown')
    applicability = a.get('asset_applicability', 'unknown')
    line(f"نوع المعلومة: {INFORMATION_TYPES_AR.get(a.get('information_type'), a.get('information_type', 'غير محدد'))}", 9)
    facts = a.get('facts') or {}
    if facts.get('cvss_score') is not None:
        line(f"درجة CVSS: {facts['cvss_score']}", 9)
    if facts.get('kev_listed'):
        line('مدرجة في CISA KEV — استغلال معروف في البرّية.', 9)
    for reason in (a.get('reasons') or []):
        line(f'- {reason}', 8.5)
    if severity == 'unknown' or applicability == 'unknown':
        line('قيمة «غير محددة» تعني أننا لم نستطع إثباتها، لا أنها منخفضة.', 8.5)


EXCLUSION_LABELS = {
    'no_asset_match': 'اكتشافات لم تطابق أصلاً مسجّلاً في السجل',
    'other_category': 'اكتشافات تخصّ تصنيفاً آخر غير المختار',
    'outside_period': 'اكتشافات خارج الفترة المختارة',
    'duplicate': 'تكرارات لنفس الجزء من نفس السجل',
    'test_data': 'بيانات اختبار المنصة',
}


def credential_lines(event, evidence):
    """username / password / where, pulled out of an evidence document.

    The old report printed the raw evidence payload as JSON or as the block\'s
    `_text`. That is the content, so nothing was hidden - but a reader hunting
    for one account had to read a 32,000-character stealer-log block to find
    it. The same data, named, is the entire difference between a dump and a
    report.
    """
    out = []
    for document in evidence:
        payload = document.get('payload') or {}
        record = payload.get('record', payload)
        if not isinstance(record, dict):
            continue
        username = str(record.get('username') or '').strip()
        password = str(record.get('password') or '')
        url = str(record.get('url') or '').strip()
        # A URL ALONE IS NOT A CREDENTIAL. Treating it as one sent records
        # whose content lives in `_text` down the credential branch, which
        # printed an empty username and an empty password and never printed
        # the body - silently dropping 60 lines of evidence and the secret
        # itself. A credential row needs an account; everything else is raw
        # content and is printed as such.
        if username or password:
            out.append({'username': username, 'password': password, 'url': url,
                        'sha256': document.get('sha256', ''),
                        'available_at': document.get('available_at', ''),
                        'raw': record})
    return out


def make_pdf(title, start, end, entries, dropped=None):
    """One block per discovery: what was found first, bookkeeping last.

    WHAT CHANGED AND WHY
    --------------------
    Every page used to open with nine metadata fields - source, ingest time,
    validation state, remediation state, team notes, discovery id, source
    reference - before anything a person could act on. Fifty pages of that and
    you still could not say which account on which host needed a password
    change.

    The order is now: what was found, then the judgement, then the evidence,
    and the bookkeeping at the end where it belongs. Nothing was removed; it
    was reordered so the first line of each block is the finding.
    """
    from report_layout import Report

    report = Report('تقرير متابعة التسريبات',
                    banner='سري — يحتوي محتوى التسريبات وقد يتضمن كلمات مرور')
    line, row, rule = report.line, report.row, report.rule
    statuses = {'pending': 'بانتظار المراجعة', 'confirmed': 'تم التأكد',
                'rejected': 'غير صحيح', 'working': 'قيد المعالجة',
                'resolved': 'تمت المعالجة'}

    report.page()
    line('تقرير متابعة التسريبات', 20)
    line(title, 14)
    line('')
    row('الفترة بتوقيت دمشق', f'{start} / {end}')
    row('وقت إنشاء التقرير',
        datetime.now(ZoneInfo('Asia/Damascus')).strftime('%Y-%m-%d %H:%M'))
    rule()

    with_evidence = sum(bool(e['evidence'] or e.get('evidence_shared_with')) for e in entries)
    credentials = sum(len(credential_lines(e['event'], e['evidence'])) for e in entries)
    line('الخلاصة', 15)
    line(f'عدد الاكتشافات: {len(entries)}')
    line(f'اكتشافات محتواها متاح: {with_evidence}')
    line(f'بيانات دخول مقروءة في هذا التقرير: {credentials}')

    counts, unassessed = {}, 0
    for entry in entries:
        assessment = (entry['event'].get('assessment') or {})
        if not assessment:
            unassessed += 1
            continue
        key = assessment.get('handling_priority', 'needs_verification')
        counts[key] = counts.get(key, 0) + 1
    if counts or unassessed:
        line('')
        line('حسب أولوية المعالجة', 13)
        for key in ('urgent', 'high', 'normal', 'track', 'needs_verification'):
            if counts.get(key):
                line(f'{PRIORITY_AR[key]}: {counts[key]}')
        if unassessed:
            line(f'لم تُقيَّم: {unassessed}')
        if counts.get('needs_verification'):
            line('«تحتاج تحققاً» ليست منخفضة الخطورة — هي ما لم نستطع الحكم عليه بعد.', 9)

    if dropped:
        report.exclusions(dropped, EXCLUSION_LABELS)

    line('')
    line('وجود بيانات مسربة لا يثبت صلاحية الدخول ولا سبب التسريب. '
         'الاكتشافات المتعددة ليست بالضرورة حوادث مستقلة.', 9)

    for number, entry in enumerate(entries, 1):
        event = entry['event']
        report.page()
        line(f'[{number}] {event.get("title", "")}', 14)
        if event.get('unmatched_asset'):
            line('لم يطابق هذا الاكتشاف أصلاً مسجّلاً في السجل — قد يكون الأصل غير مسجّل بعد.', 9)
        assessment = event.get('assessment') or {}
        if assessment:
            line(f'خطورة: {SEVERITY_AR.get(assessment.get("technical_severity"), "غير محددة")}'
                 f'   |   أولوية: {PRIORITY_AR.get(assessment.get("handling_priority"), "تحتاج تحققاً")}'
                 f'   |   الانطباق: {APPLICABILITY_AR.get(assessment.get("asset_applicability"), "تعذّر التقييم")}', 10)
        else:
            line('لم يُقيَّم — اكتشاف سابق لإضافة محرّك التقييم. غياب التقييم ليس حكماً بانخفاض الخطورة.', 9)

        matched = event.get('meta', {}).get('classification', {}).get('matched_values', [])
        row('الأصول المطابقة', '، '.join(matched) if matched else 'لا شيء')
        row('تاريخ الرصد لدى المصدر', event.get('observed_at', '—'))
        rule()

        # THE CONTENT, before any bookkeeping.
        credentials = credential_lines(event, entry['evidence'])
        if credentials:
            line(f'بيانات الدخول المسرّبة ({len(credentials)})', 13)
            for index, credential in enumerate(credentials, 1):
                report.need(26)
                line('')
                line(f'[{number}.{index}]', 10)
                row('اسم المستخدم', credential['username'] or '—', emphasis=True)
                row('كلمة المرور', credential['password'] or 'غير موجودة في هذا السجل',
                    emphasis=bool(credential['password']))
                row('الموقع أو الخدمة', credential['url'] or '—')
                if credential['sha256']:
                    row('بصمة الدليل', credential['sha256'][:16])
            rule()
        if entry['evidence']:
            # ALWAYS print the body as well, even when credential rows were
            # produced above. The named fields are a convenience; the raw
            # record is the evidence, and a report that shows a tidy summary
            # instead of the thing it summarises is how content goes missing
            # without anyone noticing.
            line('محتوى الدليل الكامل', 13)
            for document in entry['evidence']:
                row('تاريخ إتاحة الدليل', document.get('available_at', '—'))
                line('SHA-256: ' + str(document.get('sha256', '')), 8)
                payload = document.get('payload') or {}
                record = payload.get('record', payload)
                content = record.get('_text') if isinstance(record, dict) else None
                line(content or json.dumps(record, ensure_ascii=False, indent=2), 9, 'ltr')
            rule()
        elif entry.get('evidence_shared_with'):
            line('دليل مشترك سبق عرضه كاملاً ضمن الاكتشاف رقم: '
                 + '، '.join(map(str, entry['evidence_shared_with'])), 10)
        else:
            line('محتوى الدليل غير متوفر في المخزن المحمي. قد يكون السجل مقفلاً، '
                 'أو فُك قبل إضافة حفظ الأدلة. لا يعني ذلك عدم وجود تسريب.', 10)

        _assessment_block(lambda text, size=11, direction=None: line(text, size, direction or 'rtl'), event)

        rule()
        line('بيانات المتابعة', 11)
        review = entry.get('review', {}) or {}
        for label, value in (
            ('المصدر', event.get('source', '')),
            ('حالة التحقق', statuses.get(review.get('validation', 'pending'))),
            ('حالة المعالجة', statuses.get(review.get('remediation', 'pending'))),
            ('ملاحظات الفريق', review.get('notes', '')),
            ('تاريخ الوصول للمنصة', event.get('ingested_at', '—')),
            ('معرف الاكتشاف', event.get('id', '')),
            ('مرجع المصدر', event.get('meta', {}).get('leakradar_id') or event.get('url', '')),
        ):
            row(label, value)
        description = event.get('description', '')
        if description:
            line('وصف المصدر وقت الجمع (قد يسبق فك القفل):', 9)
            line(description, 9)

    return report.output()
