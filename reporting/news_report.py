"""Compact, source-attributed PDF for the cyber-news review inbox."""
import re
from datetime import datetime
from zoneinfo import ZoneInfo

from report_layout import Report


STATUS_AR = {
    'pending': 'بانتظار المراجعة — غير معتمد',
    'accepted': 'اختير للمراجعة الداخلية — ليس تأكيداً مستقلاً',
    'rejected': 'مستبعد من الفريق',
}

_CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
_VULN_TYPES = (
    (r'time[- ]of[- ]check.*time[- ]of[- ]use|TOCTOU|race condition', 'خلل في التوقيت أو ترتيب العمليات',
     'قد يستغل المهاجم فرق التوقيت بين فحص العملية وتنفيذها لتجاوز الفحص أو تنفيذ تصرف غير مصرح.'),
    (r'integer overflow|wraparound', 'تجاوز في الحسابات الرقمية',
     'قيمة رقمية تتجاوز الحد المتوقع؛ وقد يؤدي ذلك إلى سلوك غير آمن بحسب المنتج وطريقة الاستغلال.'),
    (r'command injection', 'حقن أوامر',
     'قد تُعامل مدخلات غير موثوقة كأوامر ينفذها النظام.'),
    (r'remote code execution|arbitrary code execution', 'تنفيذ تعليمات عن بُعد',
     'قد تسمح الثغرة بتشغيل تعليمات على الجهاز المتأثر، وفق شروط الإصدار والاستغلال.'),
    (r'buffer overflow|out[- ]of[- ]bounds', 'خلل في حدود الذاكرة',
     'يتعامل البرنامج مع بيانات خارج المساحة المتوقعة؛ وقد يسبب ذلك تعطلاً أو أثراً أمنياً.'),
    (r'privilege escalation|elevation of privilege', 'رفع للصلاحيات',
     'قد يتمكن مستخدم أو برنامج بصلاحيات محدودة من الحصول على صلاحيات أعلى.'),
    (r'authentication bypass|improper authentication', 'تجاوز تسجيل الدخول أو التحقق من الهوية',
     'قد تسمح الثغرة بالوصول من دون إتمام التحقق المعتاد، وفق شروطها.'),
    (r'sql injection', 'حقن استعلامات قاعدة بيانات',
     'قد تُفسر مدخلات المستخدم كجزء من استعلام قاعدة البيانات.'),
    (r'cross[- ]site scripting|\bXSS\b', 'تنفيذ محتوى ضار في المتصفح',
     'قد يُعرض محتوى غير موثوق داخل صفحة يفتحها مستخدم، بحسب طريقة استخدام الموقع.'),
    (r'path traversal|directory traversal', 'تجاوز مسارات الملفات',
     'قد تتيح معالجة المسار الوصول إلى ملفات خارج المجلد المسموح.'),
    (r'denial of service|\bDoS\b', 'تعطيل الخدمة',
     'قد تؤدي مدخلات أو طلبات معينة إلى توقف الخدمة أو جعلها غير متاحة.'),
    (r'null pointer|unchecked return value', 'خلل في معالجة قيمة أو نتيجة',
     'لا يتعامل البرنامج مع قيمة أو نتيجة غير متوقعة كما ينبغي؛ والأثر المحدد يعتمد على المنتج.'),
)


def _findings(item):
    """Split CISA roundup entries into one useful report card per CVE."""
    text = item.get('content_en') or item.get('summary') or ''
    matches = list(_CVE.finditer(text))
    if not matches:
        return [(None, text[:1600])]
    findings = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        excerpt = text[match.start():end]
        excerpt = re.split(r'\bThese (?:types|vulnerabilities)\b|\bBinding Operational Directive\b', excerpt, 1, flags=re.I)[0]
        findings.append((match.group(0).upper(), excerpt.strip(' .,:;')))
    return findings


def _vuln_explanation(excerpt):
    for pattern, label, explanation in _VULN_TYPES:
        if re.search(pattern, excerpt, re.I):
            return label, explanation
    return 'نوع الثغرة كما ورد في وصف المصدر', 'راجع وصف الجهة الناشرة لمعرفة الأثر الدقيق؛ لا يكفي عنوان التنبيه وحده لإثبات التأثر.'


def _product_name(excerpt, cve):
    value = re.sub(r'^' + re.escape(cve or '') + r'\s*', '', excerpt, flags=re.I).strip()
    for pattern, _, _ in _VULN_TYPES:
        found = re.search(pattern, value, re.I)
        if found:
            value = value[:found.start()]
            break
    value = re.sub(r'\b(vulnerability|security issue)\b.*$', '', value, flags=re.I).strip(' ,.-:;')
    return value[:240] or 'المصدر لم يحدد المنتج بوضوح في الموجز'


def _source_reliability(item):
    source = (item.get('source') or '').casefold()
    link = (item.get('link') or '').casefold()
    if 'cisa' in source and 'cisa.gov' in link:
        return ('مرتفعة — جهة رسمية ناشرة للمعلومة',
                'هذا يثبت أن التنبيه صادر عن CISA؛ ولا يثبت وحده أن أحد أصولكم متأثر.')
    return ('غير مصنّفة بعد', 'لم تُضبط لهذه الجهة درجة موثوقية داخل المنصة؛ تحقّق من المصدر الأصلي.')


def _risk(item, excerpt):
    import re
    score = re.search(r'CVSS(?:\s*v[23](?:\.\d)?)?\s*(?:score)?\s*(?:is\s*)?[:=]?\s*(\d{1,2}(?:\.\d+)?)', excerpt, re.I)
    if score:
        number = float(score.group(1))
        band = 'حرجة' if number >= 9 else 'عالية' if number >= 7 else 'متوسطة' if number >= 4 else 'منخفضة'
        return f'{score.group(1)} من 10 — {band} (كما وردت في المصدر)'
    if re.search(r'known exploited vulnerabilities|\bKEV\b|active exploitation',
                 (item.get('title') or '') + ' ' + (item.get('content_en') or ''), re.I):
        return 'درجة CVSS غير مذكورة؛ أولوية متابعة مرتفعة لأن CISA أدرجتها في KEV استناداً إلى استغلال معروف.'
    return 'لم يذكر المصدر درجة خطورة صريحة لهذا العنصر.'


def make_news_pdf(items, status='pending', asset_count=0):
    items = list(items)
    report = Report('تقرير الأخبار والتنبيهات الأمنية',
                    banner='معلومات مصدرية — تحتاج مراجعة بشرية')
    line, row, rule = report.line, report.row, report.rule
    report.page()
    line('تقرير الأخبار والتنبيهات الأمنية', 19)
    line('بطاقات مختصرة: المنتج والثغرة، معنى الخلل، درجة الخطورة، موثوقية المصدر، ورابط التحقق.', 10)
    row('حالة المراجعة', STATUS_AR.get(status, 'كل الحالات'))
    findings_count = sum(len(_findings(item)) for item in items)
    row('عدد التنبيهات / بنود الثغرات', f'{len(items)} تنبيه / {findings_count} بند')
    row('وقت إعداد التقرير', datetime.now(ZoneInfo('Asia/Damascus')).strftime('%Y-%m-%d %H:%M:%S %Z (UTC%z)'))
    dates = [item.get('published_at') for item in items if item.get('published_at')]
    row('نطاق تواريخ النشر المتاحة', (min(dates) + ' — ' + max(dates)) if dates else 'لا توجد تواريخ نشر صالحة')
    row('الأصول المسجلة في المنصة', asset_count)
    line('لا يعني وصول تنبيه CVE أن موقعكم مخترق أو متأثر. سجل الأصول الحالي يحوي عناوين IP ودومينات فقط؛ ما لم يتوفر اسم البرنامج وإصداره أو ارتباط موثق، ستظهر المطابقة «غير محسومة». درجة CVSS لا تُستنتج من KEV.', 9)
    rule()

    index = 0
    for item in items:
        reliability, reliability_note = _source_reliability(item)
        for cve, excerpt in _findings(item):
            index += 1
            report.need(30)
            line(f'[{index}] {cve or item.get("title_ar") or item.get("title") or "تنبيه أمني"}', 14)
            product = _product_name(excerpt, cve)
            row('الشركة / المنتج المذكور بالمصدر', product)
            if cve:
                row('معرّف الثغرة', cve)
                kind, meaning = _vuln_explanation(excerpt)
                row('نوع الخلل بلغة مبسطة', kind)
                row('شو يعني عملياً؟', meaning)
            else:
                row('موضوع الخبر', item.get('news_type') or 'تنبيه أمني')
                row('شرح مختصر', (item.get('content_ar') or item.get('summary') or 'راجع رابط المصدر للتفاصيل.')[:1200])
            row('الخطورة / الاستغلال', _risk(item, excerpt))
            row('موثوقية المصدر', reliability)
            row('أساس التقييم', reliability_note)
            row('هل ثبت تأثر أصل عندكم؟', 'غير محسوم — الأصول المسجلة دومينات وIP فقط؛ لا توجد بيانات برامج وإصدارات تكفي لإثبات التطابق.')
            row('الإجراء المقترح', 'طابق المنتج والإصدار مع أنظمتكم؛ إذا كان موجوداً، راجع تحديث أو تخفيف الشركة المصنّعة وافحص مؤشرات الاختراق. إذا لم يكن المنتج مستخدماً، سجّل ذلك وأغلق التنبيه.')
            row('تاريخ النشر بتوقيت دمشق', _damascus(item.get('published_at')))
            row('المصدر', item.get('source') or 'غير معروف')
            url = item.get('link') or ''
            row('رابط التحقق الأصلي', url or 'غير متوفر', link=url or None)
            row('حالة مراجعتنا', STATUS_AR.get(item.get('status'), 'بانتظار المراجعة'))
            if item.get('review_note'):
                row('ملاحظة المراجع', item['review_note'])
            rule()

    line('كيف نستخدم التقرير', 12)
    line('هذه بطاقات فرز أولي وليست إثبات اختراق. تفاصيل المنتج ونوع الخلل تُستخرج من نص الجهة الناشرة، والشرح العربي مبسّط. أكّد المنتج والإصدار ورابط الشركة قبل اتخاذ إجراء.', 9)
    return report.output()


def _damascus(value):
    if not value:
        return 'تاريخ النشر غير متوفر بالموجز'
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return 'المنطقة الزمنية غير محددة: ' + str(value)
        return stamp.astimezone(ZoneInfo('Asia/Damascus')).strftime('%Y-%m-%d %H:%M:%S %Z (UTC%z)')
    except (TypeError, ValueError, OverflowError):
        return 'تعذر تحويل الوقت: ' + str(value)
