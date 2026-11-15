# RansomWatch

> ### ⚠️ مصدر هذا التوثيق
>
> **محقَّق** (شُغِّل وتُحقِّق من مخرجاته): سلوك الـ normalizer عندنا، الشكل
> الموحَّد الناتج، قيم `severity` و `confidence` الافتراضية، قواعد التحقّق،
> وسلوك `LAB_MODE`.
>
> **غير محقَّق** (معرفة عامة بالمشروع، بلا فحص للملف الحي): الأسماء الفعلية في `posts.json` وبنيته. `post_title` و `group_name` و `discovered` مبنية على معرفة عامة بالمشروع ولم تُقارَن بالملف الحقيقي.
>
> **العيّنة الخام أدناه من صنعنا** — ليست استجابة حقيقية من الخدمة.
>
> **قبل بناء الـ Collector:** احصل على استجابة حقيقية، قارنها بجدول الـ Field
> Mapping، وحدّث هذا الملف. غالبًا سيتغيّر الجدول — وهذا طبيعي ومتوقَّع. بنية
> `first_of()` تقبل عدة تسميات لكل حقل تحديدًا لهذا السبب.

## معلومات المصدر

| | |
|---|---|
| **Name** | RansomWatch — تتبّع مواقع تسريب عصابات الفدية |
| **Type** | JSON عام (مستودع يُحدَّث) |
| **Authentication** | لا شيء |
| **Frequency** | مقترح: كل 30 دقيقة |
| **الحساسية** | متوسطة — أسماء ضحايا معلنة أصلًا من المهاجم |
| **الحالة** | Normalizer جاهز · Collector غير مبني |

## Raw Data Example

```json
{
  "source": "ransomwatch",
  "group_name": "LockBit",
  "post_title": "Acme Corp",
  "victim_domain": "acme.example",
  "discovered": "2026-02-03 09:12:00",
  "url": "http://lockbitapt...onion/post/77",
  "severity": "critical"
}
```

## Field Mapping

| Source field | Canonical | ملاحظة |
|---|---|---|
| — | `source` | ثابت: `ransomwatch` |
| — | `event_type` | ثابت: `ransomware_post` |
| `group_name` · `group` · `actor` | `tags[]` + `meta.actor` | يصير وسمًا: `actor:lockbit` |
| `post_title` · `victim` · `company` | `title` + `meta.victim` | العنوان: `<العصابة> claims <الضحية>` |
| `victim_domain` · `website` | `observables[].domain` | وصف: `victim domain` |
| `discovered` · `published` · `date` | `observed_at` | وقت ظهور المنشور |
| `url` · `post_url` | `url` | رابط المنشور على موقع التسريب |
| `severity` | `severity` | الافتراضي `critical` |
| `confidence` | `confidence` | الافتراضي `75` |

## Extraction Rules

يُشغَّل الاستخراج على `url` + `description` فقط. العنوان مولَّد من الحقول
نفسها فلا يُستخرج منه.

## Normalization Rules

- اسم العصابة → وسم بأحرف صغيرة والمسافات شرطات: `LockBit` → `actor:lockbit`.
- كل حدث يأخذ الوسم `ransomware`، ويمنحه محرك الخطورة +15.
- اسم الضحية يبقى نصًّا في `title` و `meta` — ليس مؤشرًا تقنيًا. مطابقته مع
  أصولك تتم عبر `brands` في `assets.json`.

## Validation Rules

- بلا اسم عصابة وبلا ضحية → العنوان يصير `unknown claims unknown victim`،
  والحدث يُنشر لأن نوعه قابل للنشر بلا مؤشرات.
- نطاق ضحية غير صالح → يُرمى، والحدث يبقى.

## Severity Mapping

الافتراضي **`critical`** — وهو الأعلى في المنصة. المنطق: منشور على موقع تسريب
يعني أن الاختراق **حصل** وأن البيانات بيد المهاجم. هذه ليست إشارة إلى خطر
محتمل بل إعلان عن خرق واقع.

## Confidence Mapping

**الأساس: 75.** المصدر ينقل ادعاء المهاجم لا تأكيدًا مستقلًا؛ العصابات تبالغ
وأحيانًا تدرج ضحايا لم تخترقها. عالٍ لكن ليس مطلقًا.

## الحالات الحدّية

| الحالة | السلوك |
|---|---|
| ضحية بلا نطاق | حدث بلا مؤشرات — يُنشر (نوعه ضمن القائمة القابلة للنشر) |
| العصابة تُعيد نشر ضحية قديمة | يُرمى بمنع التكرار |
| اسم ضحية عربي أو غير لاتيني | يُحفظ كما هو؛ المطابقة عبر `brands` |

## LAB_MODE

✅ قابل للاختبار مع نطاق `.example`، **ما لم** يُضبط رابط `.onion`.
العيّنة الجاهزة بلا رابط لهذا السبب.

## الحالة

| | |
|---|---|
| **موثّق** | ☑ |
| **Normalizer** | ☑ `pipeline/app/normalizers/ransomwatch.py` |
| **اختبارات** | ☑ `test_pipeline.py::TestRiskEngine::test_score_bounds` |
| **Collector** | ☐ **غير مبني** |
