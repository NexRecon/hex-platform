# Ahmia

> ### ⚠️ مصدر هذا التوثيق
>
> **محقَّق** (شُغِّل وتُحقِّق من مخرجاته): سلوك الـ normalizer عندنا، الشكل
> الموحَّد الناتج، قيم `severity` و `confidence` الافتراضية، قواعد التحقّق،
> وسلوك `LAB_MODE`.
>
> **غير محقَّق** (معرفة عامة بالأداة، بلا اختبار مقابل الخدمة الحية): الشكل الدقيق لاستجابة الـ API، حدود الاستدعاء، وشروط الاستخدام. Ahmia خدمة عامة معروفة، لكن حقول استجابتها لم تُفحص هنا.
>
> **العيّنة الخام أدناه من صنعنا** — ليست استجابة حقيقية من الخدمة.
>
> **قبل بناء الـ Collector:** احصل على استجابة حقيقية، قارنها بجدول الـ Field
> Mapping، وحدّث هذا الملف. غالبًا سيتغيّر الجدول — وهذا طبيعي ومتوقَّع. بنية
> `first_of()` تقبل عدة تسميات لكل حقل تحديدًا لهذا السبب.

## معلومات المصدر

| | |
|---|---|
| **Name** | Ahmia — محرك بحث لخدمات Tor المخفية |
| **Type** | API / صفحات بحث |
| **Authentication** | لا شيء |
| **Frequency** | مقترح: كل ساعة لكل كلمة مفتاحية مراقَبة |
| **الحساسية** | متوسطة — نتائج عامة، لكنها تقود إلى محتوى دارك ويب |
| **الحالة** | Normalizer جاهز · Collector غير مبني |

## Raw Data Example

```json
{
  "source": "ahmia",
  "title": "Marketplace - databases and access",
  "url": "http://abcdefghij234567.onion/market",
  "description": "Selling RDP access and SQL dumps, fresh combolist, contact admin@darkmail.tk",
  "last_seen": "2026-02-10T14:00:00Z"
}
```

## Field Mapping

| Source field | Canonical | ملاحظة |
|---|---|---|
| — | `source` | ثابت: `ahmia` |
| — | `event_type` | ثابت: `onion_service` |
| `url` · `link` · `onion_url` | `url` | يُستخرج منه عنوان `.onion` |
| `title` · `name` | `title` | الافتراضي: `Onion service` |
| `description` · `snippet` · `content` | `description` | مصدر معظم المؤشرات |
| `last_seen` · `crawled_at` · `date` | `observed_at` | آخر مرة شوهدت الخدمة |
| `severity` | `severity` | الافتراضي `medium` |
| `confidence` | `confidence` | الافتراضي `60` |
| — | `tags[]` | ثابت: `darkweb`, `tor` |

## Extraction Rules

يُشغَّل الاستخراج على `url` + `title` + `description` — الثلاثة، لأن نتيجة
البحث نص حر بالكامل ولا حقول مهيكلة فيها.

ما يُلتقط عمليًا: عنوان `.onion` من الرابط، إيميلات تواصل البائع، نطاقات
وعناوين IP مذكورة، بصمات ملفات، معرّفات CVE، محافظ بيتكوين.

## Normalization Rules

- عنوان `.onion` يُسجَّل كنوع `onion` لا `domain` — كائن مختلف بالمعنى.
- كل الأحداث توسم `darkweb` و `tor`.
- الوسوم الموضوعية (`combolist`, `initial-access`, `rdp` ...) لا يضعها الـ
  normalizer: `enrichment.py` يستنتجها من الكلمات المفتاحية.

## Validation Rules

- بلا `url` وبلا `description` → لا شيء يُستخرج → الحدث يُفلتر.
- عنوان `.onion` غير صالح الطول (لا 16 ولا 56 حرفًا) → يُرمى.

## Severity Mapping

الافتراضي **`medium`**: وجود خدمة بحد ذاته ليس حادثة. ما يرفع الدرجة هو
الوسوم التي يضيفها الإغناء ومطابقة الأصول — وهذا ما يجعل إعلانًا يذكر نطاقك
يقفز فوق ألف إعلان لا يخصّك.

## Confidence Mapping

**الأساس: 60.** نتيجة بحث تعني «هذا النص ظهر»، لا أن محتواه صحيح. البائع قد
يكذب على ما يبيعه.

## Examples

**Output (مختصر):**

```json
{
  "source": "ahmia",
  "event_type": "onion_service",
  "title": "Marketplace - databases and access",
  "observables": [
    {"type": "url",   "value": "http://abcdefghij234567.onion/market"},
    {"type": "onion", "value": "abcdefghij234567.onion"},
    {"type": "email", "value": "admin@darkmail.tk"}
  ],
  "tags": ["darkweb", "tor", "combolist", "credential-leak", "corporate-email",
           "initial-access", "rdp", "data-leak", "database"],
  "severity": "medium",
  "confidence": 70,
  "risk": {"score": 66, "level": "high", "matched_assets": []}
}
```

من الوسوم التسعة، اثنان فقط (`darkweb`, `tor`) وضعهما الـ normalizer؛ السبعة
الباقية استنتجها الإغناء من نص الإعلان وحده. والدرجة 66 بلا أي مطابقة أصول —
الوسوم وحدها رفعتها من 45.

## الحالات الحدّية

| الحالة | السلوك |
|---|---|
| وصف فارغ | الحدث يبقى (نوعه `onion_service` قابل للنشر بلا مؤشرات) |
| نفس الخدمة تظهر كل ساعة | يُرمى بمنع التكرار ما لم يتغيّر النص |
| رابط بلا `.onion` | يُسجَّل `url` عادي |

## LAB_MODE

❌ **غير قابل للاختبار مع `LAB_MODE=true`** — عناوين `.onion` ليست ضمن نطاقات
المختبر المسموحة، فتُرمى كلها. اختبار هذا المصدر يتطلب `LAB_MODE=false`،
وعندها تدخل بيانات حقيقية إلى المختبر.

## الحالة

| | |
|---|---|
| **موثّق** | ☑ |
| **Normalizer** | ☑ `pipeline/app/normalizers/ahmia.py` |
| **اختبارات** | ☑ ضمن اختبارات LAB_MODE |
| **Collector** | ☐ **غير مبني** |
