# Paste Sites

> ### ⚠️ مصدر هذا التوثيق
>
> **محقَّق** (شُغِّل وتُحقِّق من مخرجاته): سلوك الـ normalizer عندنا، الشكل
> الموحَّد الناتج، قيم `severity` و `confidence` الافتراضية، قواعد التحقّق،
> وسلوك `LAB_MODE`.
>
> **غير محقَّق** (يعتمد على الموقع): لا يوجد شكل موحَّد لمواقع اللصق — كل موقع يختلف. الحقول أدناه شكل عام. Pastebin تحديدًا يتطلّب اشتراكًا مدفوعًا للبثّ المباشر، وهذا لم يُتحقَّق منه.
>
> **العيّنة الخام أدناه من صنعنا** — ليست استجابة حقيقية من الخدمة.
>
> **قبل بناء الـ Collector:** احصل على استجابة حقيقية، قارنها بجدول الـ Field
> Mapping، وحدّث هذا الملف. غالبًا سيتغيّر الجدول — وهذا طبيعي ومتوقَّع. بنية
> `first_of()` تقبل عدة تسميات لكل حقل تحديدًا لهذا السبب.

## معلومات المصدر

| | |
|---|---|
| **Name** | مواقع اللصق (Pastebin وما شابه) |
| **Type** | API أو زحف |
| **Authentication** | يختلف — Pastebin يتطلب اشتراكًا للبث المباشر |
| **Frequency** | مقترح: بث مستمر أو كل دقيقة |
| **الحساسية** | **عالية** — كل شيء يظهر هنا: كلمات مرور، مفاتيح، بيانات شخصية |
| **الحالة** | Normalizer جاهز · Collector غير مبني |

## Raw Data Example

```json
{
  "source": "paste",
  "title": "dump_2026",
  "content": "acme internal report leaked. hosts 203.0.113.10 and 192.0.2.44, hash d41d8cd98f00b204e9800998ecf8427e, exploit for CVE-2024-3400, contact ops@corp.example.com",
  "date": "2026-02-11"
}
```

## Field Mapping

| Source field | Canonical | ملاحظة |
|---|---|---|
| — | `source` | ثابت: `paste` |
| — | `event_type` | ثابت: `paste` |
| `title` · `key` | `title` | الافتراضي: `Paste` |
| `content` · `body` · `text` | `description` | **يُقتطع عند 10000 حرف** |
| `date` · `created_at` · `timestamp` | `observed_at` | |
| `url` · `link` | `url` | |
| `severity` | `severity` | الافتراضي `medium` |
| `confidence` | `confidence` | الافتراضي `50` |
| — | `tags[]` | ثابت: `paste` |

## Extraction Rules

**هذا المصدر هو سبب وجود طبقة الاستخراج.** لا حقول مهيكلة إطلاقًا: كل القيمة
في كتلة نص واحدة. تُشغَّل كل الـ extractors على `description` + `url`.

في مثال العيّنة أعلاه يُستخرج من سطر واحد: عنوانا IP، بصمة MD5، معرّف CVE،
إيميل، ونطاق — سبعة مؤشرات بلا أي حقل مهيكل.

## Normalization Rules

- القطع عند 10000 حرف (أكبر من TorBot: اللصق أقصر عادة وأكثف بالمؤشرات).
- لا وسوم موضوعية من الـ normalizer — الإغناء يستنتجها من الكلمات المفتاحية
  (`combolist`, `stealer`, `sql dump` ...).

## Validation Rules

- نص بلا أي مؤشر قابل للاستخراج → الحدث يُفلتر ولا يُنشر (`is_publishable`).
- أسماء الملفات في النص (`dump.sql`, `report.pdf`) **لا** تُسجَّل كنطاقات.
- في `LAB_MODE=true` كل مؤشر حقيقي يُرمى مع تسجيل `not lab-safe`.

## Severity Mapping

الافتراضي **`medium`**. اللصق نفسه ليس حادثة — ما يرفع الدرجة هو ما بداخله:
مطابقة الأصول ووسوم الإغناء. في مثال العيّنة قفزت الدرجة إلى **80 (high)**
لأن النص لمس عنوان IP مراقَبًا و CVE مراقَبًا وكلمة مفتاحية مراقَبة.

## Confidence Mapping

**الأساس: 50** — الأدنى بين كل المصادر. أي شخص ينشر أي شيء على موقع لصق،
ولا تحقّق ولا سمعة ولا مسؤولية.

## Examples

**Output (مختصر):**

```json
{
  "source": "paste",
  "event_type": "paste",
  "observables": [
    {"type": "url",   "value": "http://leak.example/dump"},
    {"type": "email", "value": "ops@corp.example.com"},
    {"type": "ipv4",  "value": "203.0.113.10"},
    {"type": "ipv4",  "value": "192.0.2.44"},
    {"type": "md5",   "value": "d41d8cd98f00b204e9800998ecf8427e"},
    {"type": "cve",   "value": "CVE-2024-3400"},
    {"type": "domain","value": "leak.example"}
  ],
  "severity": "medium",
  "confidence": 55,
  "tags": ["paste", "asset-match", "corporate-email", "cve-year:2024",
           "exploit", "file-hash", "vulnerability", "risk:high"],
  "risk": {
    "score": 80,
    "level": "high",
    "matched_assets": ["corp.example.com", "203.0.113.10", "192.0.2.44",
                       "CVE-2024-3400", "acme internal"]
  }
}
```

## الحالات الحدّية

| الحالة | السلوك |
|---|---|
| لصق بمئات آلاف الأسطر | القطع عند 10000 حرف؛ الأصل في MinIO |
| لصق مشفَّر أو base64 | لا يُستخرج شيء → يُفلتر. فك التشفير غير مطبَّق |
| نفس اللصق منشور على موقعين | حدثان مختلفان (البصمة تشمل المصدر) |
| نص بلغة غير لاتينية | المؤشرات التقنية تُلتقط عادة؛ الكلمات المفتاحية لا |

## LAB_MODE

✅ قابل للاختبار بعناوين RFC 5737 ونطاقات `.example`.

## الحالة

| | |
|---|---|
| **موثّق** | ☑ |
| **Normalizer** | ☑ `pipeline/app/normalizers/paste.py` |
| **اختبارات** | ☑ `test_pipeline.py::TestNormalizer::test_text_extraction` |
| **Collector** | ☐ **غير مبني** |
