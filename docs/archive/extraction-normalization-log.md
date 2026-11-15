# طبقتا Extraction و Normalization — سجل التنفيذ

**التاريخ:** 23 أيلول 2026
**المرجع:** `OSINT_Extraction_Normalizer_Design_Guide.md`
**النطاق:** تطبيق الدليل على الـ Pipeline القائم: فصل الطبقتين، تفكيك المصادر،
توثيق كل مصدر، واختبار الطبقة الجديدة.

---

## 1. ما كان قبل

ملف واحد، `pipeline/app/normalizer.py`، 270 سطرًا، يقوم بعملين مختلفين:

```
normalizer.py
├── 8 تعابير نمطية (regex) لاستخراج المؤشرات من النص
├── extract_observables()      ← الاستخراج
├── parse_timestamp()          ← أداة مشتركة
├── _first()                   ← أداة مشتركة
├── normalize_leakradar()      ← التوحيد
├── normalize_ahmia()
├── normalize_torbot()
├── normalize_ransomwatch()
├── normalize_paste()
├── normalize_generic()
└── normalize()                ← نقطة الدخول
```

**ما المشكلة عمليًا؟** ثلاث مشاكل، كلها تكبر مع عدد المصادر:

1. **الاستخراج غير قابل للاختبار وحده.** لاختبار «هل يلتقط الإيميل؟» كان لا بد
   من بناء حدث كامل وتمريره عبر normalizer مصدرٍ ما.
2. **إضافة مصدر تعني تعديل ملف مشترك.** شخصان يضيفان مصدرين في الوقت نفسه
   يتصادمان في نفس الملف.
3. **ترتيب الاستخراج كان ضمنيًا.** كان مكتوبًا في تسلسل الأسطر داخل دالة واحدة،
   لا في أي مكان يقول «هذا الترتيب مقصود ولماذا».

---

## 2. ما صار بعد

```
pipeline/app/
├── extractors/          "ما الموجود داخل البيانات؟"   ← عام، لا يعرف أي مصدر
│   ├── base.py          سجل الـ extractors + دالة extract()
│   ├── url.py           ترتيب 10
│   ├── onion.py         ترتيب 20
│   ├── email.py         ترتيب 30
│   ├── ip.py            ترتيب 40
│   ├── hash.py          ترتيب 50/51/52  (md5 / sha1 / sha256)
│   ├── cve.py           ترتيب 60
│   ├── crypto.py        ترتيب 70
│   └── domain.py        ترتيب 80  ← آخر واحد، وهذا مقصود
│
├── normalizers/         "كيف نمثّلها بشكلنا؟"          ← ملف لكل مصدر
│   ├── base.py          parse_timestamp · first_of · extract_observables
│   ├── registry.py      register · get · known_sources · source_of
│   ├── generic.py       الاحتياطي لمصدر بلا mapping
│   ├── leakradar.py
│   ├── ahmia.py
│   ├── torbot.py
│   ├── ransomwatch.py
│   └── paste.py
│
└── normalizer.py        ← 8 أسطر: shim للتوافق فقط
```

**10 extractors** مسجّلة، **6 normalizers**.

---

## 3. طبقة الاستخراج

### 3.1 كيف يُسجَّل extractor

```python
@register_extractor("email", order=30, description="email addresses in free text")
def find_emails(text: str, _context: Context):
    for match in EMAIL_RE.findall(text):
        yield match.lower()
```

ثلاثة حقول معلَنة: **النوع** الذي ينتجه، **الترتيب** الذي يعمل فيه، و**وصف**
يظهر في الاختبارات وعند التشخيص.

### 3.2 لماذا الترتيب مهم — المشكلة الحقيقية

خذ هذا النص:

```
contact admin@victim-corp.org or visit https://evil-site.ru/one,
mirror at abcdefghij234567.onion
```

كل واحد من هذه الثلاثة **يطابق شكل النطاق** بالتعبير النمطي نفسه:

| النص | ما هو فعلًا | ما يراه regex النطاق |
|---|---|---|
| `admin@victim-corp.org` | إيميل | `victim-corp.org` نطاق |
| `https://evil-site.ru/one` | رابط | `evil-site.ru` نطاق |
| `abcdefghij234567.onion` | خدمة Tor | `abcdefghij234567.onion` نطاق |

بلا ترتيب، العنوان الواحد يُسجَّل مرتين: مرة كما هو، ومرة كنطاق عارٍ. النتيجة
في OpenCTI: كيانات مكررة، وعلاقات مضلِّلة، ودرجات خطورة مضخَّمة لأن عدد
المؤشرات يبدو أكبر.

**الحل:** extractor النطاق يعمل **آخر واحد**، ويتلقى ما وجده من سبقه:

```python
@register_extractor("domain", order=80, ...)
def find_domains(text: str, context: Context):
    email_domains = {v.split("@", 1)[-1] for v in context.get("email", set())}
    onions = context.get("onion", set())
    for match in DOMAIN_RE.findall(text):
        candidate = match.lower().rstrip(".")
        if candidate.endswith(".onion") or candidate in onions:
            continue
        if candidate in email_domains:
            continue
        yield candidate
```

### 3.3 استثناء مقصود: مضيف الرابط

النطاق داخل الرابط **لا يُستثنى**. الرابط `https://evil-site.ru/one` ينتج
مؤشرين: `url` و `domain`.

**لماذا:** حدثان يشيران إلى صفحتين مختلفتين على المضيف نفسه لا يجمعهما شيء إن
سجّلنا الرابط الكامل فقط. النطاق هو ما يربطهما في رسم OpenCTI البياني.

هذا مكتوب في `domain.py` وفي اختبار يحمل اسم
`test_url_host_is_also_recorded_as_a_domain` — حتى لا يظنّه أحد خطأ ويصلحه.

### 3.4 الاستخراج يخضع للتحقّق عند لحظة الاكتشاف

```python
def _accept(type_: str, value: str) -> bool:
    if type_ in ("ipv4", "ipv6"):
        return keep_ip(value)          # النطاقات الخاصة + قاعدة LAB_MODE
    return validate_observable(type_, value)
```

النتيجة: `LAB_MODE` يعمل داخل الاستخراج نفسه، فالقيمة المرفوضة لا تصير مؤشرًا
أصلًا بدل أن تُسجَّل ثم تُرمى في المرحلة التالية.

### 3.5 مثال حقيقي

```
dump at http://leak.example/x from ops@corp.example.com,
host 203.0.113.10 and 8.8.8.8,
hash d41d8cd98f00b204e9800998ecf8427e, CVE-2024-3400,
mirror abcdefghij234567.onion,
wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa,
file report.pdf
```

| الترتيب | النوع | القيمة |
|---|---|---|
| 10 | url | `http://leak.example/x` |
| 20 | onion | `abcdefghij234567.onion` |
| 30 | email | `ops@corp.example.com` |
| 40 | ipv4 | `8.8.8.8` — و`203.0.113.10` **مرفوض** خارج LAB_MODE (نطاق توثيق) |
| 50 | md5 | `d41d8cd98f00b204e9800998ecf8427e` |
| 60 | cve | `CVE-2024-3400` |
| 70 | btc_address | `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` |
| 80 | domain | `leak.example` — وليس `corp.example.com` (نطاق إيميل)، ولا `abcdefghij234567.onion` (خدمة)، ولا `report.pdf` (اسم ملف) |

سطر واحد، ثمانية أنواع مختلفة، وأربع قيم مرفوضة لأسباب مختلفة — كلها معلَّلة.

---

## 4. طبقة التوحيد

### 4.1 السجل

```python
_REGISTRY: dict[str, Normalizer] = {}

def register(source: str):
    def decorator(func):
        _REGISTRY[source.lower()] = func
        return func
    return decorator
```

وفي `normalizers/__init__.py`:

```python
from . import leakradar, ahmia, torbot, ransomwatch, paste  # noqa: F401
```

الاستيراد وحده يُسجّل. **الخطوة السابعة في دليلك — «ربطه بالـ Pipeline» —
فارغة**، وهذا هو الاختبار الحقيقي للتصميم: لا جدول توزيع يحتاج تحديثًا، ولا
`if/elif`، ولا تعديل في `main.py`.

### 4.2 ما يشترك فيه الجميع

`normalizers/base.py`:

| الدالة | ماذا تفعل | لماذا هنا |
|---|---|---|
| `first_of(raw, *keys)` | أول مفتاح يحمل قيمة | الخلاصات تعيد تسمية حقولها بين الإصدارات؛ الكسر بسبب إعادة تسمية خسارة مجانية |
| `parse_timestamp(value)` | أي صيغة تاريخ ← ISO-8601 UTC | المصادر تستعمل: epoch بالثواني، epoch بالملي، `2026-01-15`، RFC 2822، ISO بـ Z |
| `extract_observables(event, *texts)` | يشغّل الاستخراج ويعلّق النتيجة | الجسر الوحيد بين الطبقتين |

`parse_timestamp` تعيد «الآن» عند الفشل بدل أن ترفع خطأ — **تاريخ خاطئ أهون من
حدث ضائع**.

### 4.3 إضافة مصدر جديد الآن

```
1. انسخ  docs/sources/_template.md   باسم المصدر
2. املأ الوثيقة                       ← هنا تظهر الأسئلة التي لا جواب لها بعد
3. اكتب الاختبارات
4. أنشئ  app/normalizers/<name>.py    ← 20-40 سطرًا
5. أضف سطرًا في normalizers/__init__.py
```

خمس خطوات، ولا واحدة منها تلمس الـ pipeline أو الـ connector أو OpenCTI.

---

## 5. نقطتان اختلفتا عن الدليل — بقصد

### 5.1 `assets` ليس حقلًا في الـ Schema

**الدليل يقول:**

```
Source    Canonical
domain    assets.domain
```

**التطبيق:** الـ normalizer يسجّل النطاق **مؤشرًا** (`observables[].domain`).
محرك الخطورة وحده يقرر لاحقًا إن كان هذا النطاق من أصولنا، فيكتبه في
`risk.matched_assets`.

**السبب:** «أصل» صفة نسبية لا نوع بيانات. `acme.example` أصلٌ لشركة Acme
ومجرد مؤشر بالنسبة لنا. لو سمحنا لكل مصدر بتسمية الأصول لصار لدينا مصدران
للحقيقة: `config/assets.json` وما يدّعيه كل مصدر.

**القاعدة:** المصدر يقول **ما رأى**؛ المنصة تقرر **ما يعنينا**.

**النتيجة العملية:** لتغيير ما يهمّك تعدّل ملفًا واحدًا وتعيد التشغيل — بلا لمس
أي normalizer.

### 5.2 `schema/event.py` بقي `schema.py`

**الدليل يقترح** `app/schema/event.py`.

**البقاء على `app/schema.py`** لسببين:

1. تفكيك ملف dataclasses من 200 سطر إلى حزمة يضيف مجلدًا ولا يضيف قدرة.
2. **سبب عملي أهم:** لا يمكن حذف ملفات من جهازك عن بُعد. لو أنشأت `schema/`
   لبقي `schema.py` إلى جانبه — وحزمة وملف بالاسم نفسه في المجلد نفسه وضع
   ملتبس، أسوأ من الوضع الحالي.

للسبب نفسه بقي `normalizer.py` **shim موثّقًا من 8 أسطر** بدل أن يبقى ملفًا
يتيمًا من 270 سطرًا:

```python
"""Compatibility shim — the implementation moved. ..."""
from .normalizers import normalize, known_sources, register, ...
```

---

## 6. الاختبارات

### 6.1 الجديد: `tests/test_extractors.py` — 19 اختبارًا

كلها تعمل على **نص عادي**: بلا حدث، بلا مصدر، بلا pipeline. هذا هو المكسب
المباشر من الفصل.

| الصنف | العدد | ماذا يحرس |
|---|---|---|
| `TestRegistry` | 2 | كل extractor يعلن نفسه؛ **الترتيب صحيح** (domain بعد email و onion و url) |
| `TestEachType` | 7 | كل نوع على حدة: إيميل، رابط (وقطع علامات نهاية الجملة)، onion بصيغتيه، البصمات الثلاث بالطول، CVE، محفظة، IP عام مقابل خاص |
| `TestOrderingRules` | 4 | نطاق الإيميل ليس نطاقًا عاريًا · `.onion` ليست نطاقًا · **مضيف الرابط نعم نطاق (مقصود)** · أسماء الملفات ليست نطاقات |
| `TestHygiene` | 4 | حذف المكرر عبر عدة نصوص · نص فارغ · قيم مشوّهة · نص طويل (20 ألف كلمة) |
| `TestLabModeAppliesToExtraction` | 2 | `LAB_MODE` يعمل داخل الاستخراج · البصمات وCVE ليست «قابلة للوصول شبكيًا» فتمرّ في الحالتين |

### 6.2 المجموع بعد التغيير

| المجموعة | قبل | بعد |
|---|---|---|
| استخراج | — | **19** |
| pipeline | 42 | 42 |
| تخزين (تكامل) | 10 | 10 |
| connector | 27 | 27 |
| **المجموع** | **79** | **98** |

---

## 7. التحقّق: صفر تغيير في السلوك

إعادة الهيكلة الناجحة هي التي لا يلاحظها أحد. الدليل:

**1. الاختبارات الـ42 القديمة مرّت بلا تعديل حرف واحد** — لم تُعدَّل أسماء ولا
توقعات ولا استيرادات.

**2. خرج الـ demo مطابق حرفيًا:**

```
قبل:  {"received": 7, "processed": 5, "duplicates": 1, "dead_lettered": 1, "filtered": 1, "published": 4}
بعد:  {"received": 7, "processed": 5, "duplicates": 1, "dead_lettered": 1, "filtered": 1, "published": 4}
```

**3. التشغيل الحي على جهازك:** 51 نجاح، صفر فشل، والسلسلة الكاملة مشت — حدث
فريد من الإرسال إلى MongoDB إلى MinIO إلى الـ connector إلى OpenCTI.

---

## 8. توثيق المصادر

`docs/sources/` — ملف لكل مصدر بقالب الدليل حرفيًا:

| الملف | الحجم | المحتوى المميّز |
|---|---|---|
| `README.md` | — | جدول حالة المصادر + الترتيب عند الإضافة + شرح فرق `assets` |
| `_template.md` | — | القالب، مع خانات للترخيص والحساسية وLAB_MODE والحالات الحدّية |
| `leakradar.md` | الأطول | ⚠️ كلمات المرور لا تُخزَّن — يُحفظ `has_password` فقط |
| `ahmia.md` | — | ❌ غير قابل للاختبار مع LAB_MODE (عناوين `.onion`) |
| `torbot.md` | — | القطع عند 5000 حرف ولماذا |
| `ransomwatch.md` | — | لماذا الافتراضي `critical` وليس `high` |
| `paste.md` | — | **هذا المصدر هو سبب وجود طبقة الاستخراج** |

كل ملف يحوي: معلومات المصدر · عيّنة خام · Field Mapping · قواعد الاستخراج
والتوحيد والتحقّق · Severity/Confidence Mapping مع تبرير الرقم · مثال كامل
(دخل ← خرج) · جدول حالات حدّية · حالة LAB_MODE · حالة الإنجاز.

### 8.1 خطأان في التوثيق، اكتُشفا بالتشغيل

كتبت أولًا أرقام الأمثلة من الذاكرة، ثم شغّلت العيّنات فعليًا للتأكد. وجدت:

| الملف | ما كتبته | الصحيح |
|---|---|---|
| `ahmia.md` | وسم `suspicious-tld` ضمن النتيجة | **لا يظهر** — النطاق `darkmail.tk` هو نطاق إيميل فيتخطّاه extractor النطاق، فلا يصل إلى فحص الـ TLD |
| `ahmia.md` | لم أذكر `corporate-email` | **يظهر** — `darkmail.tk` ليس مزوّد بريد مجاني معروفًا |

**الدرس:** الأرقام في التوثيق تُشغَّل لا تُكتب من الذاكرة. الوثيقة التي تكذب
أسوأ من غياب الوثيقة، لأن أحدًا سيبني عليها.

---

## 9. جرد الملفات

| الملف | الحالة |
|---|---|
| `app/extractors/` (10 ملفات) | ← جديد |
| `app/normalizers/` (9 ملفات) | ← جديد |
| `app/normalizer.py` | معدَّل: صار shim من 8 أسطر |
| `app/main.py` | سطر استيراد واحد: `.normalizer` ← `.normalizers` |
| `tests/test_extractors.py` | ← جديد (19 اختبارًا) |
| `scripts/verify_platform.ps1` | أُضيفت مجموعة الاستخراج |
| `docs/sources/` (7 ملفات) | ← جديد |
| `app/schema.py` · `validator.py` · باقي الـ pipeline | **لم تُلمس** |

---

## 10. ماذا تغيّر عمليًا

| | قبل | بعد |
|---|---|---|
| اختبار قاعدة استخراج | بناء حدث كامل عبر normalizer | `extract("some text")` |
| إضافة مصدر | تعديل ملف مشترك من 270 سطرًا | ملف جديد + سطر استيراد |
| ترتيب الاستخراج | ضمني في تسلسل الأسطر | معلَن برقم، ومحروس باختبار |
| «لماذا لا يُلتقط هذا؟» | قراءة الدالة كاملة | ملف الـ extractor وحده |
| توثيق المصدر | لا يوجد | ملف لكل مصدر قبل الكود |

**ولا شيء من هذا غيّر مخرجات المنصة.** 98 اختبارًا و51 فحصًا حيًّا تثبت ذلك.
