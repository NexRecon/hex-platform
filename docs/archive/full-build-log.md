# OSINT Threat Platform — سجل البناء الكامل

**المشروع:** `F:\osint-lab\osint-threat-platform`
**الجلسة:** 22–23 أيلول 2026
**آخر تحديث:** 23 أيلول 2026
**النطاق:** بناء خدمة المعالجة (Pipeline) وخدمة التحويل لـ OpenCTI (Connector)، دمجهما بالستاك القائم، تدقيق المنصة كاملة، بناء أدوات فحص دائمة، ثم **طبقة حجب الأسرار، وتصحيح مقياس الخطورة، وبناء مجمّع LeakRadar** (الجزء الحادي عشر).

> هذا الملف مكتوب ليُقرأ من شخص لم يحضر الجلسة. كل قرار مذكور مع سببه، وكل
> خطأ مذكور مع أثره لو مرّ. القسم الأخير فيه شرح المصطلحات.

> **قبل القراءة — ثلاثة تصحيحات تغيّر ما تظنّه صحيحًا:**
> معادلة الخطورة في §4.3 **أُعيدت كتابتها** (كانت منهارة — §11.3) ·
> خريطة حقول LeakRadar كانت **مُختلَقة بالكامل** وأُعيد بناؤها من المواصفة
> الرسمية (§11.2) · واختبارات كانت **تمرّ وهي تختبر شكلًا غير موجود** (§11.4).

---

# الجزء الأول — الصورة الكبيرة

## 1.1 ما هي المنصة

سلسلة تجمع معلومات عن التهديدات من مصادر خارجية، تعالجها، وتضعها في OpenCTI
حيث يحقق فيها المحلل.

```
مصادر خارجية ──▶ Collector ──▶ RabbitMQ ──▶ Pipeline ──▶ RabbitMQ ──▶ Connector ──▶ OpenCTI
 (تسريبات، دارك ويب،              (يجمع)      (يوصّل)    (ينظّف ويقيّم)   (يوصّل)   (يحوّل STIX)  (تحقيق)
  تلغرام، RSS)                                    │
                                                  ├──▶ MongoDB   (الأحداث المعالجة)
                                                  └──▶ MinIO     (نسخة خام قبل المعالجة)
```

**التخزين فرع جانبي وليس محطة.** الحدث لا يمرّ عبر MongoDB ثم يكمل؛ تُحفظ منه
نسخة ويتابع طريقه في اللحظة نفسها.

## 1.2 حالة السلسلة الآن

| الحلقة | الحالة |
|---|---|
| Collector | ✅ **LeakRadar مبني ومختبَر** — انظر الجزء الثاني عشر · باقي المصادر لم تُبنَ بعد |
| Pipeline | ✅ مبني ومختبَر ويعمل |
| Connector | ✅ مبني ومختبَر ويعمل |
| OpenCTI | ✅ يستقبل ويعرض |
| التخزين | ✅ MongoDB + MinIO يعملان ومختبَران |
| حجب الأسرار | ✅ طبقة `redaction.py` — كلمات المرور لا تصل الأرشيف ولا اللوغات |

---

# الجزء الثاني — نقطة البداية

## 2.1 ما كان موجودًا

مجلد `pipeline/` كان يحوي أربعة ملفات، جميعها **دفعة تعمل مرة وتنتهي** لا خدمة
دائمة:

| الملف | دوره الفعلي |
|---|---|
| `generate.py` | مولّد بيانات وهمية (mock collector) |
| `process.py` | معالجة على مستوى **IOC مفرد**: normalize / validate / dedup / enrich |
| `seed.py` | يشغّل السلسلة مرة واحدة: generate → MinIO → process → Elasticsearch + Mongo |
| `opencti_seed.py` | يزرع بيانات اختبار في OpenCTI عبر `pycti` |

## 2.2 القيد الملزم

وثيقة المشروع تنصّ: **«الملفات الحالية لا يتم حذفها»** و**«OpenCTI لا يُعدَّل
داخليًا»**.

التُزم بالقيدين حرفيًا: **لم يُحذف ولم يُعدَّل أي ملف قائم**. الملفات الجديدة
سُمّيت لتتجنب التصادم (`Dockerfile.service` بدل `Dockerfile`،
`requirements.service.txt` بدل `requirements.txt`).

---

# الجزء الثالث — ما بُني

## 3.1 خدمة الـ Pipeline (13 وحدة)

`pipeline/app/`

| الملف | المسؤولية | ملاحظة تصميم |
|---|---|---|
| `main.py` | نقطة الدخول + `EventProcessor` | المعالجة منطق صافٍ بلا I/O — قابل للاختبار بلا RabbitMQ |
| `config.py` | كل الإعدادات من متغيّرات البيئة | لكل إعداد قيمة افتراضية؛ يقلع بلا `.env` |
| `logger.py` | لوغ JSON مهيكل | يُقرأ مباشرة من Filebeat/ES بلا grok |
| `schema.py` | الـ Canonical Schema | العقد الوحيد بين Pipeline والـ Connector |
| `validator.py` | التحقّق + قاعدة `LAB_MODE` | أهم ملف في التكامل |
| `normalizer.py` | صيغ المصادر ← الـ schema | **الملف الوحيد الذي يُعدَّل عند إضافة مصدر** |
| `dedup.py` | بصمة SHA-256 + TTL | مع fallback لذاكرة LRU |
| `enrichment.py` | tags وسياق وتعديل الثقة | offline بالكامل — لا API في المسار الساخن |
| `risk_engine.py` | الخطورة على الأصول المراقَبة | يسجّل سبب كل نقطة |
| `storage.py` | MongoDB + MinIO | كل دالة تتدهور بلطف |
| `consumer.py` | استهلاك RabbitMQ | ack يدوي + إعادة اتصال |
| `producer.py` | النشر + Dead Letter | topic exchange |
| `__init__.py` | — | |

## 3.2 خدمة الـ Connector (5 وحدات)

`connector/app/`

| الملف | المسؤولية |
|---|---|
| `main.py` | نقطة الدخول + `EventForwarder` (منطق الإرسال) |
| `stix_mapper.py` | **قلب العمل**: Canonical → STIX 2.1 |
| `consumer.py` | استهلاك `osint.processed` |
| `config.py` | الإعدادات |
| `logger.py` | لوغ JSON (نفس شكل الـ pipeline) |

`connector/compat/magic.py` — بديل لـ python-magic (السبب في 6.3.3).

## 3.3 الملفات المساندة

| الملف | الدور |
|---|---|
| `pipeline/Dockerfile.service` | صورة خدمة الـ pipeline (non-root uid 10001) |
| `connector/Dockerfile` | صورة الـ connector (non-root uid 10002، بلا apt) |
| `pipeline/requirements.service.txt` | `pika` · `pymongo` · `minio` |
| `connector/requirements.txt` | `pycti==6.2.18` · `pika` · `puremagic` |
| `pipeline/config/assets.json` | الأصول المراقَبة |
| `compose/docker-compose.pipeline.yml` | تعريف خدمة الـ pipeline |
| `compose/docker-compose.connector.yml` | تعريف خدمة الـ connector |
| `scripts/verify_platform.ps1` | فحص المنصة كاملة بأمر واحد |

## 3.4 أدوات التشخيص

| الأداة | ماذا تفعل |
|---|---|
| `pipeline/tools/run_local_demo.py` | السلسلة كاملة بلا أي بنية تحتية |
| `pipeline/tools/send_test_event.py` | إرسال عيّنات (`--fresh` = أحداث فريدة) |
| `pipeline/tools/inspect_dead.py` | قراءة الرسائل البايظة بدون استهلاكها |
| `pipeline/tools/storage_status.py` | حالة MinIO و MongoDB بصيغة آلية |
| `connector/tools/preview_bundle.py` | معاينة الـ STIX قبل أي تشغيل |
| `connector/tools/find_in_opencti.py` | سؤال OpenCTI: هل وصل الحدث؟ |
| `connector/tools/platform_status.py` | نسخة OpenCTI، الـ connectors، العدّادات |

**المجموع: 21 ملف pipeline + 12 ملف connector + سكربت فحص = 34 ملفًا جديدًا. صفر ملفات محذوفة أو معدّلة من القديم.**

---

# الجزء الرابع — كيف يعمل

## 4.1 مسار الحدث (8 مراحل)

```
RabbitMQ (osint.collected)
   │
   1. فحص شكل الرسالة    validator.validate_raw      ← بلا source → Dead Letter
   2. التوحيد             normalizer.normalize        ← أي مصدر → CanonicalEvent
   3. التحقّق + LAB_MODE   validator.validate_event    ← رمي كل قيمة غير صالحة مع تسجيل السبب
   4. منع التكرار         dedup.Deduplicator          ← بصمة SHA-256، TTL 30 يوم
   5. الإغناء             enrichment.enrich           ← tags، سياق، تعديل الثقة
   6. الخطورة             risk_engine.RiskEngine      ← 0-100 + مستوى + سبب كل نقطة
   7. التخزين             storage.Storage             ← MinIO (خام) ثم Mongo (معالَج)
   8. النشر               producer.Producer           ← osint.processed
   │
Connector → STIX 2.1 → OpenCTI worker → OpenCTI
```

**لماذا التخزين قبل النشر؟** لو فشل النشر يبقى الحدث محفوظًا ويمكن إعادة
إرساله. العكس يعني خسارته.

## 4.2 الـ Canonical Schema

```json
{
  "id": "uuid",
  "schema_version": "1.0",
  "source": "leakradar",
  "event_type": "credential_leak",
  "title": "...",
  "description": "...",
  "url": "...",
  "observables": [
    {"type": "email", "value": "ceo@corp.example.com", "description": "...", "valid": true}
  ],
  "tags": ["credential-leak", "asset-match", "risk:critical"],
  "severity": "high",
  "confidence": 90,
  "observed_at":  "2026-01-15T00:00:00+00:00",
  "ingested_at":  "...",
  "processed_at": "...",
  "risk": {"score": 100, "level": "critical", "matched_assets": [], "reasons": []},
  "dedup_hash": "sha256...",
  "raw_ref": "s3://raw-data/leakradar/2026/01/15/<id>.json",
  "validation_errors": [],
  "meta": {}
}
```

**أنواع الأحداث:** credential_leak · data_leak · ransomware_post · market_listing ·
forum_post · paste · onion_service · domain_mention · vulnerability_mention · other

**أنواع المؤشرات:** ipv4 · ipv6 · domain · url · onion · email · md5 · sha1 ·
sha256 · btc_address · cve · username · file_name

## 4.3 معادلة الخطورة

> ⚠️ **هذه المعادلة صُحِّحت في 2026-09-23.** النسخة الأولى كانت تجمع مكافأة
> الأصول بدل أن تضربها، وكانت **منهارة عمليًا** — التفاصيل في §11.3. ما يلي
> هو النموذج الحالي المطبَّق في الكود.

```
score = (وزن الـ severity × صلة الأصل + معدّلات الـ tags) × عامل الثقة
```

| المكوّن | القيم |
|---|---|
| وزن الـ severity | info 0 · low 20 · medium 45 · high 70 · critical 90 |
| **صلة الأصل (ضرب)** | domain/IP/email ×1.0 · CVE ×0.9 · brand ×0.7 · keyword ×0.6 · **لا مطابقة ×0.35** |
| معدّلات الـ tags | category:employees +12 · category:third_parties +2 · **category:customers −12** · locked −3 · ransomware +15 · initial-access +12 · credential-leak +10 · infostealer +10 · data-leak +10 · zero-day +10 · exploit +8 · carding +6 · pii +6 · corporate-email +4 · unmapped-source −5 (**محصورة بين −12 و +12**) |
| عامل الثقة | `0.6 + 0.4 × (confidence/100)` |
| أرضية | أي حدث يلمس أصلًا مراقَبًا لا ينزل تحت 40 |
| المستويات | ≥85 critical · ≥65 high · ≥40 medium · ≥15 low |

**الفكرة المركزية:** الـ `severity` يجيب «كم هذا الحدث سيّئ بالمطلق؟»،
والـ `risk` يجيب «كم هو سيّئ **علينا**؟». الفارق يصنعه `config/assets.json`.

**لماذا الضرب لا الجمع:** لأن `medium` وزنها 45، ومكافأة النطاق كانت 40 —
و 45 + 40 = 85 = عتبة `critical` **قبل احتساب أي وسم**. أي أن كل حدث يلمس
نطاقًا مراقَبًا كان يخرج `critical` بحكم البناء لا بحكم خطورته. الضرب يفصل
السؤالين: الخطورة تحدّد الفئة، والصلة تحدّد كم منها يخصّنا.

**سُلّم مُشغَّل فعليًا** (نطاق مراقَب واحد، مصدر LeakRadar):

| الحالة | النتيجة |
|---|---|
| موظّف · مفتوح · كلمة مرور ضعيفة | **100 critical** |
| موظّف · لسا مقفول | **75 high** |
| مورّد · مفتوح | **56 medium** |
| زبون · مقفول | **50 medium** |
| لا يخصّنا إطلاقًا | **23 low** |

يحرس هذا السُّلّم اختبارٌ اسمه `test_the_scale_actually_separates_cases`،
يثبّت **الترتيب** لا الأرقام: الثوابت قابلة للضبط، لكن لا يمكن ضبطها بحيث
يعود المقياس مسطّحًا.

### الأصول ≠ المصادر

| | |
|---|---|
| **المصادر (Sources)** | من أين تأتي البيانات: LeakRadar، تلغرام، GitHub، RSS. كل واحدة **Collector**. |
| **الأصول (Assets)** | ممتلكات الشركة نفسها: نطاقاتها، إيميلات موظفيها، عناوين سيرفراتها، اسمها التجاري. |

بدون الأصول، ألف حدث تصل بنفس الدرجة ولا شيء يميّز الحدث الذي يخصّك.

```json
{
  "domains":  ["شركتك.com"],
  "ips":      ["عنوان سيرفرك العام"],
  "emails":   ["ceo@شركتك.com"],
  "brands":   ["اسم شركتك"],
  "keywords": ["مشروع داخلي"],
  "cves":     ["ثغرات منتجاتك"]
}
```

الملف مربوط كـ volume: يُعدَّل ثم `restart` بلا إعادة بناء. مطابقة النطاقات
تشمل النطاقات الفرعية تلقائيًا.

## 4.4 LAB_MODE

`process.py` القائم يطبّق قاعدة defense-in-depth: لا يدخل المختبر إلا نطاقات
RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) ولواحق
`.example` / `.test` / `.example.com`.

الـ validator الجديد ينسخ القاعدة تحت مفتاح `LAB_MODE`:

| القيمة | `203.0.113.10` | `8.8.8.8` | `corp.example.com` | `acmecorp.com` | `xyz.onion` |
|---|---|---|---|---|---|
| `true` (الافتراضي) | ✅ | ❌ | ✅ | ❌ | ❌ |
| `false` | ❌ | ✅ | ❌ | ✅ | ✅ |

**تبعة:** `.onion` ليست lab-safe، فاختبار Ahmia/TorBot بعناوين حقيقية يتطلب
`LAB_MODE=false`. عند ذلك تدخل بيانات حقيقية إلى المختبر — قرار لا زرّ.

كل قيمة مرفوضة يُسجَّل سببها في `validation_errors` داخل الحدث.

## 4.5 تحويل STIX

| عندنا | في OpenCTI |
|---|---|
| `observables[]` | Observable (IPv4-Addr، Domain-Name، Email-Addr، Url، StixFile، User-Account، Cryptocurrency-Wallet) |
| نفس المؤشر | Indicator مع STIX pattern، مربوط بعلاقة `based-on` |
| `cve` | **Vulnerability** — الثغرة ليست مؤشر اختراق |
| الحدث | Report يجمع كل الكائنات |
| `source` | Identity (organization) ككاتب |
| `tags` | Labels |
| `risk.score` | `x_opencti_score` على المؤشرات |
| `risk.reasons` | وصف الـ Report — المحلل يرى **لماذا** |
| `validation_errors` | وصف الـ Report — ماذا رُمي ولماذا |
| `url` · `raw_ref` · `id` | External References |

**معرّفات ثابتة:** تُولَّد بـ `pycti.*.generate_id()`، فإعادة إرسال نفس الحدث
تحدّث نفس الكيان بدل إنشاء نسخة ثانية. اختبار يحرس هذا السلوك.

**ملاحظة:** OpenCTI لا يخزّن درجة على الـ Report — الدرجة على المؤشرات وفي
وصف التقرير.

## 4.6 إضافة مصدر جديد

ملف واحد فقط، `normalizer.py`:

```python
@register("my_new_source")
def normalize_my_source(raw: dict) -> CanonicalEvent:
    event = CanonicalEvent(source="my_new_source", event_type="data_leak")
    event.severity = "high"
    event.observed_at = parse_timestamp(raw.get("date"))
    event.title = raw.get("headline", "")
    event.description = raw.get("body", "")
    event.add_observable("domain", raw.get("target"))
    extract_observables(event, event.description)   # يستخرج IP/إيميل/هاش من النص
    return event
```

أي مصدر بلا `@register` يعمل بالـ generic normalizer ويُوسَم `unmapped-source`.
المصادر الجاهزة: `leakradar` · `ahmia` · `torbot` · `ransomwatch` · `paste`.

---

# الجزء الخامس — التكامل مع الستاك القائم

قُرئ `docker-compose.yml` و`compose/docker-compose.ti.yml` قبل أي قرار — لا تخمين.

| المورد | القرار | السبب |
|---|---|---|
| **RabbitMQ** | نفس الـ instance، exchanges خاصة `osint.collected` / `osint.processed` / `osint.dead` | OpenCTI يستعمل `amqp.opencti.*` — لا تضارب |
| **MongoDB** | نفس قاعدة `osint`، collections جديدة `events` و `dedup` | الـ seeder يستعمل `indicators` و `dedup_ledger` |
| **المصادقة** | `authSource=admin` ببيانات الجذر من `.env` | Mongo يفرض المصادقة |
| **MinIO** | bucket `raw-data` القائم | `minio-setup` ينشئه أصلًا |
| **Elasticsearch** | لا كتابة من الـ pipeline | OpenCTI يفهرس ما يستقبله بنفسه |
| **الشبكات** | `backend` + `collection` | rabbitmq/mongodb/minio كلها على `backend` |
| **الذاكرة** | `mem_limit: 512m`، `restart: "no"` | مطابقة لسياسة بروفايل `ti` على 16GB |

## 5.1 تصحيح على وثيقة الـ Overview

الوثيقة تذكر أن **MongoDB مسؤول عن تخزين بيانات OpenCTI الداخلية**.
`docker-compose.ti.yml` يقول غير ذلك: OpenCTI مربوط على **Elasticsearch +
Redis + MinIO + RabbitMQ** ولا يلمس Mongo.

**لماذا يهم:** الكتابة على Mongo آمنة تمامًا بالنسبة لـ OpenCTI، و`mongo_data`
volume ملك كامل للـ pipeline.

## 5.2 قيد شبكي

شبكة `backend` معرّفة `internal: true` وRabbitMQ بلا منفذ منشور — لا يمكن إرسال
أحداث تجريبية من ويندوز. لذلك `tools/` مضمّن داخل الصور، والإرسال عبر
`docker compose exec`.

---

# الجزء السادس — كل خطأ ظهر وكيف عولج

هذا أهم قسم في الملف. الترتيب زمني.

## 6.1 أثناء بناء الـ Pipeline

### (1) تعارض قاعدة أمان المختبر ⚠️ الأخطر على الإطلاق

**الخطأ:** الـ validator كان يعتبر نطاقات RFC 5737 عناوين خاصة ويرميها،
ويعتبر `example.com` نطاق ضجيج ويرميه — أي **عكس قاعدة `process.py` تمامًا**.

**الأثر لو مرّ:** كل بيانات `generate.py` تُرمى صامتة. التشغيل ينجح، اللوغ
نظيف، ولا حدث واحد يصل إلى OpenCTI. أسوأ أنواع الأعطال: لا رسالة خطأ تدلّ
على السبب.

**المعالجة:** مفتاح `LAB_MODE` ينسخ القاعدة حرفيًا، مع اختبار
`test_matches_existing_process_is_lab_safe` يقارن الحكمين على 13 حالة.

### (2) ترتيب الخطورة مقلوب

**الخطأ:** حدث يخصّ أصلًا مراقَبًا أخذ 48، وحدث لا يخصّنا أخذ 54.

**السبب:** إيميل `ceo@example.com` كان يُرمى بقائمة الضجيج قبل أن يصل إلى محرك
الخطورة، فلم تُحتسب مطابقة الأصل.

**كيف اكتُشف:** اختبار `test_unrelated_event_scores_lower` سقط.

### (3) نطاقات التوثيق تُعتبر خاصة في Python

`ipaddress` يصنّف `203.0.113.0/24` ضمن `is_private`، فكانت تُفلتر من استخراج
النص الحر. عولج ضمن منطق `keep_ip` المرتبط بـ `LAB_MODE`.

### (4) الـ demo يتطلّب مكتبات وهو يدّعي العكس

**الخطأ:** `run_local_demo.py` موصوف بأنه «بلا أي بنية تحتية» لكنه يستورد
`app.main` ← `consumer.py` ← `pika`.

**كيف ظهر:** سقط على جهاز المستخدم بـ `ModuleNotFoundError`. لم يظهر عندي
لأن `pika` كانت منصّبة.

**المعالجة:** نُقل استيراد `Consumer` و`Producer` إلى داخل `main()`.
**التحقّق:** أُزيلت `pika` و`pymongo` و`minio` من البيئة وأُعيد التشغيل —
الـ demo و33 اختبارًا نجحوا على Python فاضٍ.

### (5) نقل ملف قال «تم» ولم ينفّذ

بعد إصلاح (4) ظهر **نفس الخطأ حرفيًا**. السبب: أداة النقل أبلغت نجاحًا
وحدّثت تاريخ التعديل، لكن المحتوى على القرص بقي القديم (6324 بايت بدل 6565).

**الدرس الإجرائي:** نتيجة «تم» ليست إثباتًا. صار كل نقل يُتبع بفحص حجم الملف
على القرص فعليًا.

## 6.2 أثناء بناء الـ Connector

### (6) بايثون 3.14 + pydantic 2.8.2

`pip install pycti==6.2.18` فشل على ويندوز: `pycti` مثبّتة على
`pydantic~=2.8.2` التي لا wheel لها لبايثون 3.14، فحاول pip بناءها بـ Rust
واحتاج Visual Studio Build Tools.

**المعالجة:** التجربة المحلية تتم إما داخل الكونتينر، أو بـ
`pip install "pycti==6.2.18" --no-deps` ثم تثبيت التبعيات بلا تثبيت نسخ.
الـ pin الدقيق إلزامي داخل الصورة فقط (يجب أن يطابق نسخة المنصة).

### (7) gcc غير ضروري أوقف البناء

**الخطأ:** أُضيف `gcc` للـ Dockerfile احتياطًا. حجمه 52 ميغا، واتصال المستخدم
مع مرآة ديبيان كان ينقطع — فشل البناء ثلاث مرات عند نفس الحزمة.

**التحقّق:** كل تبعيات pycti لها wheels جاهزة لـ cp312 على لينكس. تم التأكد
بـ `pip download --only-binary=:all: --platform manylinux_2_17_x86_64`.

**المعالجة:** حُذف. البناء نزل من فشل بعد 95 ثانية إلى نجاح في 39 ثانية.

### (8) libmagic مطلوبة و apt غير قابل للوصول

**الخطأ:** بعد حذف gcc ظهر أن `python-magic` (تبعية pycti) غلاف حول
`libmagic.so`، وهي غير موجودة في `python:3.12-slim`. وapt نفسه توقف عن العمل
(فشل حتى `apt-get update` بسرعة 4 كيلوبايت/ثانية).

**البحث:** لا توجد حزمة على PyPI تجلب `libmagic` للينكس.

**التحليل:** pycti تستورد `magic` عند التحميل، لكنها تستعملها في ستة مواضع
فقط، جميعها دوال رفع ملفات (`upload_file`, `upload_pending_file`, `add_file`،
`upload_artifact`) — والـ connector لا يرفع ملفات إطلاقًا.

**المعالجة:** `connector/compat/magic.py` — بديل بنفس الواجهة مبني على
`puremagic` (بايثون صافٍ). موضوع في مجلد يسبق site-packages في `PYTHONPATH`،
وسطر في الـ Dockerfile يحذفه تلقائيًا إن كانت الصورة تملك `libmagic` فعلًا.

**التحقّق:** أُنشئت بيئة نظيفة، وُضع الشيم، وتأكد أن `magic.__file__` يشير
إليه فعلًا (المحاولة الأولى فشلت لأن `python-magic` تُنصَّب كمجلد لا ملف)،
واستوردت pycti فوقه، ونجحت الاختبارات.

**تبعة يجب تذكّرها:** إن أُضيف لاحقًا إرفاق ملفات على التقارير، ستُستعمل
`add_file` وتمرّ على `magic`. الشيم يعمل لكن دقّته أقل من libmagic.

### (9) أحداث تُنشر على exchange بلا طابور

**الخطأ:** الـ pipeline نشر أربعة أحداث بنجاح، ولم يصل منها شيء.

**السبب:** في RabbitMQ، رسالة تُنشر على exchange بلا طابور مربوط **تُرمى
صامتة**. الـ connector لم يكن قد شُغّل بعد، فلم يكن هناك طابور `connector.in`.

**المعالجة:** بعد أول تشغيل للـ connector يصبح الطابور موجودًا ودائمًا،
ويجمع الأحداث حتى لو كان الـ connector مطفأً.

### (10) منع التكرار يمنع إعادة الاختبار

**الخطأ:** إعادة إرسال العيّنات لم تنتج شيئًا — كانت كلها مكررة (البصمات
محفوظة 30 يومًا).

**المعالجة:** خيار `--fresh` يجعل كل إرسالة تولّد أحداثًا فريدة بعلامة
عشوائية. تستعمله أداة الفحص الشامل.

## 6.3 ما اكتُشف في التدقيق الشامل

هذه لم تظهر في التجربة — ظهرت بمراجعة الكود سطرًا سطرًا.

### (11) القناة الميتة بعد إعادة الاتصال ⚠️

**الخطأ:** الـ producer يشارك قناة الـ consumer، وكان يحتفظ بمرجع لها. عند
انقطاع RabbitMQ لثانية، ينشئ الـ consumer قناة جديدة — ويبقى الـ producer
ماسكًا القديمة المغلقة.

**الأثر:** **كل حدث بعد أول انقطاع يتوقف عن الوصول للـ connector**، والخدمة
تبدو سليمة وتسجّل «publish failed» فقط.

**المعالجة:** `attach_provider` — يسأل عن القناة الحيّة عند كل نشر.
**الحارس:** `TestProducerReconnect`.

### (12) حدث يضيع صامتًا عند فشل النشر

**الخطأ:** لو فشل النشر، يُحفظ الحدث في Mongo ويُعمل له ack — أي يُزال من
الطابور ولا يصل لأحد. والأسوأ: إعادة إرساله يدويًا تُرمى لأن البصمة مسجّلة.

**المعالجة:** `PublishFailed` — يتراجع عن تسجيل البصمة (`dedup.forget`) ثم
يرمي استثناء فتُعاد الرسالة للطابور.
**الحارس:** `TestPublishFailureIsNotSilent`.

### (13) أسماء الملفات تصير نطاقات

**الخطأ:** `report.pdf` و`dump.sql` و`creds.txt` تطابق شكل النطاق تمامًا.
الـ pastes مليئة بأسماء الملفات، فكانت كلها ستصل إلى OpenCTI كنطاقات.

**المعالجة:** `NON_DOMAIN_SUFFIXES` — قائمة امتدادات ليست TLDs حقيقية.
`.zip` و`.mov` تُركت لأنهما TLDs فعلية.
**الحارس:** `TestFileNamesAreNotDomains`.

### (14) رسائل الـ connector الفاشلة تُرمى

**الخطأ:** نفس منطق (9): الـ connector يرسل الرسائل البايظة على `osint.dead`
بمفتاح `dead.connector`، ولم يكن هناك طابور مربوط على هذا المفتاح.

**المعالجة:** طابور `connector.dead` يُعرَّف ويُربط قبل أي استهلاك.
**الحارس:** `TestQueueTopology`.

### (15) MinIO بلا مهلة اتصال

**الخطأ:** عميل MinIO يرث مهلات urllib3 الافتراضية. عنوان يبتلع الطلبات
(لا يرفضها) يعلّق الخدمة عند الإقلاع.

**كيف اكتُشف:** اختبار التكامل الذي يجرّب عنوانًا ميتًا عمدًا علّق دقيقتين.

**المعالجة:** مهلة اتصال 5 ثوانٍ وقراءة 30 ثانية.

### (16) سباق في منع التكرار

**الخطأ:** الكود كان يسأل «رأيت هذه البصمة؟» ثم يكتبها بخطوتين منفصلتين. مع
نسختين من الـ pipeline، قد يسأل الاثنان معًا، يجدا لا شيء، ويكتبا — والثاني
يصطدم بالفهرس الفريد.

**المعالجة:** `find_one_and_update` بـ `upsert=True` و`ReturnDocument.BEFORE`
— الحكم والكتابة عملية ذرّية واحدة.

## 6.4 أخطاء في أداة الفحص نفسها

### (17) علامات التنصيص تُمسخ عبر docker exec

كود بايثون مُمرَّر بالسطر عبر PowerShell ثم `docker exec` فقد علاماته:
`print(fBUCKET` بدل `print(f"BUCKET ...")`.

**المعالجة:** نُقل الكود إلى ملفين: `storage_status.py` و`platform_status.py`.

### (18) الرسائل البايظة المقصودة تُعدّ فشلًا

عيّنة `broken` تُرسل عمدًا كل تجربة لاختبار الـ dead letter، وكانت الأداة
تعدّها فشلًا. صارت تحذيرًا، ومرحلة الفحص من الطرف للطرف تتوقّع **زيادة واحدة
بالضبط**: أقل يعني التوجيه معطّل، أكثر يعني مشكلة حقيقية.

---

# الجزء السابع — الاختبارات

## 7.1 المجموعات (160 اختبارًا)

| المجموعة | العدد | ماذا تغطي | تحتاج بنية تحتية؟ |
|---|---|---|---|
| `pipeline/tests/test_pipeline.py` | 45 | التحقّق، التوحيد، استخراج المؤشرات، صيغ التواريخ، منع التكرار، الإغناء، **معايرة مقياس الخطورة**، LAB_MODE، دورة schema، إعادة اتصال الـ producer، فشل النشر، أسماء الملفات، سلسلة end-to-end بمخزن وهمي | لا |
| `pipeline/tests/test_redaction.py` | 19 | حجب كلمات المرور قبل الأرشفة وقبل الـ dead-letter، وعدم حجب ما هو إشارة (`password_strength`، بصمات الملفات) | لا |
| `pipeline/tests/test_extractors.py` | 19 | استخراج كل نوع مؤشر على حدة، وترتيب المستخرِجات | لا |
| `collectors/tests/test_leakradar.py` | 40 | **عدم صرف النقاط بالخطأ**، منع الدفع مرتين، السقف اليومي، ضيق القاعدة التلقائية، قائمة السماح للوغات، أشكال الاستجابة | لا |
| `pipeline/tests/test_storage_integration.py` | 10 | MongoDB و MinIO **الحقيقيين**: الفهارس، الحفظ والقراءة، الـ upsert، منع التكرار من القاعدة لا الذاكرة، انتهاء صلاحية البصمة، الأرشفة والاسترجاع، التدهور اللطيف | نعم |
| `connector/tests/test_connector.py` | 27 | أنماط STIX، الهروب من علامات التنصيص، صحة الـ bundle بمكتبة stix2 الرسمية، CVE كـ Vulnerability، العلاقات، ثبات المعرّفات، الحالات الحدّية، منطق الإرسال، طوبولوجيا الطوابير | لا |

**اختبار التكامل آمن:** يكتب على قاعدة منفصلة (`osint_selftest`) ومفاتيح تحت
بادئة `_selftest/`، ثم يمسح كل ما أنشأه. لا يلمس البيانات الحقيقية. وإن كانت
الخدمات غير متاحة، يتخطّى بدل أن يفشل.

## 7.2 الفحص الشامل

```powershell
.\scripts\verify_platform.ps1
```

| المرحلة | ماذا تفحص |
|---|---|
| 0 | الإعدادات: `.env` وكل المفاتيح المطلوبة |
| 1 | 9 كونتينرات أساسية + 4 اختيارية |
| 2 | **Elasticsearch** (صحة العنقود، المصادقة، الفهارس مع العدّادات) · **MongoDB** (المصادقة، عدّاد مجموعاتنا ومجموعات الـ seeder، الفهارس، فهرس TTL) · **MinIO** (الأربع buckets) · **Redis** |
| 3 | الـ exchanges الثلاثة، الطوابير الأربعة، **عدد المستهلكين**، الرسائل البايظة |
| 4 | **OpenCTI**: نسخة المنصة، كل الـ connectors وحالتها، عدّادات الكيانات، أخطاء الـ worker |
| 5 | Kibana · NiFi · **سلامة ملفات الـ seeder القديمة** · أن `process.py` لا يزال يطبّق قاعدة المختبر · أدوات النسخ الاحتياطي |
| 6 | المجموعات الثلاث داخل الكونتينرات |
| 7 | **حدث فريد من الطرف للطرف**: Mongo نما؟ الـ connector أرسل؟ الـ dead letter اشتغل؟ **وسؤال OpenCTI مباشرة** |

**الخيارات:** `-SkipE2E` (بلا إرسال أحداث) · `-Quick` (اختبارات منطقية فقط)
· `-PurgeDead` (تفريغ الطوابير البايظة).

**يرجع exit code 0** عند النجاح و**1** عند أي فشل.

## 7.3 آخر نتيجة

```
passed: 50    warnings: 2    failed: 0        ← فحص المنصة الشامل
```

التحذيران معروفان: `ti-events` فارغ، والرسائل البايظة من عيّنة `broken`
المقصودة (أثبتته `inspect_dead.py`: نفس السبب في الستّة).

**اختبارات الوحدة (2026-09-23):**

```
test_pipeline.py     45 OK        test_extractors.py   19 OK
test_redaction.py    19 OK        test_connector.py    27 OK
test_leakradar.py    40 OK
                                  ─────────────────────────
                                  150 اختبارًا · صفر فشل
```

مُشغَّلة على جهاز المستخدم لا على بيئة التطوير فقط. ثلاثة اختبارات تتخطّى
(`skipped`) على بيئة بلا `pika` — وهذا مقصود، انظر §11.5.

---

# الجزء الثامن — التشغيل

## 8.1 الأوامر

```powershell
cd F:\osint-lab\osint-threat-platform
$c = @("-f","docker-compose.yml","-f","compose/docker-compose.ti.yml",
       "-f","compose/docker-compose.pipeline.yml","-f","compose/docker-compose.connector.yml")

# تشغيل
docker compose @c up -d

# بعد تعديل الكود
docker compose @c up -d --build pipeline-service connector-service

# متابعة
docker compose @c logs -f pipeline-service
docker compose @c logs -f connector-service

# أحداث تجريبية (من داخل الكونتينر: الشبكة داخلية)
docker compose @c exec pipeline-service python tools/send_test_event.py --fresh
docker compose @c exec pipeline-service python tools/send_test_event.py leakradar 50

# تشخيص
docker compose @c exec pipeline-service python tools/inspect_dead.py pipeline.dead
docker compose @c exec pipeline-service python tools/storage_status.py
docker compose @c exec connector-service python tools/platform_status.py

# بلا أي بنية تحتية
cd pipeline; python tools/run_local_demo.py; python tests/test_pipeline.py
cd connector; python tools/preview_bundle.py
```

## 8.2 وتيرة الفحص

| الحالة | الأمر |
|---|---|
| بعد كل تعديل بالكود | `.\scripts\verify_platform.ps1` |
| فحص روتيني | `.\scripts\verify_platform.ps1 -SkipE2E` |
| بلا دوكر | `.\scripts\verify_platform.ps1 -Quick` |
| تنظيف | `.\scripts\verify_platform.ps1 -PurgeDead` |

**انتبه:** كل فحص كامل يضيف 5 أحداث + رسالة بايظة واحدة. استعمل `-SkipE2E`
للفحص اليومي.

## 8.3 قرارات تشغيلية

- **لا شيء يعود تلقائيًا بعد إعادة تشغيل الجهاز** — كل الخدمات `restart: "no"`
  عن قصد (الذاكرة). التشغيل يدوي.
- **النسخ الاحتياطي يغطي عملنا** — `scripts/backup.ps1` يأخذ نسخة من الـ
  volumes كاملة، فأحداثنا وملفاتنا داخلة تلقائيًا.
- **لا يُشغَّل `--remove-orphans`** — يحذف كونتينرات MISP العاملة من بروفايل آخر.
- **لا يتوقف بسبب التخزين** — سقوط Mongo أو MinIO ينتج تحذيرًا والمعالجة
  تستمر؛ الـ dedup يرجع لذاكرة LRU.
- **Manual ack** — الرسالة تُزال من الطابور بعد اكتمال المعالجة.
- **لا شيء يُرمى صامتًا** — رسالة فاسدة → `pipeline.dead` مع السبب؛ قيمة
  مرفوضة → `validation_errors` داخل الحدث.
- **النسخة الخام تُحفظ قبل المعالجة** — يمكن إعادة المعالجة بعد تغيير القواعد.
- **الإغناء offline بالكامل** — hook جاهز `enrichment.enrich_external` لـ
  VirusTotal/AbuseIPDB؛ يجب أن يكون worker منفصلًا مع cache وrate limit.
- **non-root** داخل الصورتين (uid 10001 و 10002).

---

# الجزء التاسع — ما لم يُنجز

| # | الناقص | الأثر |
|---|---|---|
| 1 | **Collector حقيقي** | لا شيء يجلب بيانات من العالم الخارجي. المنصة كاملة لكن فارغة. |
| 2 | **الأصول الحقيقية** | `assets.json` فيه أسماء وهمية. بدون أصول الشركة، درجة الخطورة بلا معنى. |
| 3 | **التنبيهات** | تسريب خطورته 100 يقعد في OpenCTI حتى يفتحه أحد. خانات `SMTP_` و`TELEGRAM_` و`SLACK_` فارغة في `.env`. |
| 4 | **`ti-events` فارغ** | لوحة Kibana تعرض بيانات الـ seeder فقط. القالب مصمَّم بحقول تطابق الـ Canonical Schema تقريبًا حرفًا بحرف — يحتاج مستهلكًا ثانيًا على `osint.processed`. |
| 5 | **`LAB_MODE=true`** | المنصة ترفض البيانات الحقيقية عمدًا. تبديله قرار لا زرّ. |
| 6 | **الإغناء الخارجي** | الـ hook فارغ. |
| 7 | **سطر `scripts/start.ps1`** | موجود في README جاهزًا للنسخ، لم يُطبَّق. |
| 8 | **`.env.pipeline.example`** | رُفض نقله (سياسة تمنع كتابة ملفات env عن بُعد). غير ضروري: الـ compose يوفّر قيمًا افتراضية. |

## 9.1 مسألة تخصيص واجهة OpenCTI

طُلب حذف روابط الخدمات المدفوعة من الواجهة. التقييم:

- **قانونيًا:** OpenCTI رخصته AGPL، التعديل مسموح، لكن AGPL تُلزم بإتاحة الكود
  المعدَّل لمستخدمي المنصة عبر الشبكة.
- **عمليًا:** الواجهة تطبيق React مترجَم داخل صورة `opencti/platform`.
  التعديل يعني fork وإعادة بناء، و**كل تحديث لـ OpenCTI يعيد الشغل**. وبما أن
  `pycti` يجب أن تطابق نسخة المنصة، أي تعليق بالنسخة يجرّ الـ connector معه.
- **يخالف قاعدة كتبها المشروع نفسه:** «OpenCTI لا يُعدَّل داخليًا».
- **البديل:** تخصيص رسمي من **Settings ▸ Parameters** (شعار، ألوان، اسم
  المنصة) — يبقى يعمل بعد كل تحديث بلا شغل إضافي. لا يزيل روابط الخدمات
  المدفوعة، لكنه يعطي الهوية البصرية.

**التوصية:** التخصيص من الإعدادات أولًا، والـ fork كمشروع منفصل بخطة تحديثات
واضحة إن بقي مزعجًا.

---

# الجزء العاشر — جرد الملفات

```
osint-threat-platform/
├── compose/
│   ├── docker-compose.pipeline.yml     ← جديد
│   ├── docker-compose.connector.yml    ← جديد
│   ├── docker-compose.ti.yml              (قائم)
│   ├── docker-compose.misp.yml            (قائم)
│   ├── docker-compose.soc.yml             (قائم)
│   └── docker-compose.sync.yml            (قائم)
│
├── pipeline/
│   ├── Dockerfile                         (قائم — seeder، لم يُلمس)
│   ├── Dockerfile.opencti                 (قائم — لم يُلمس)
│   ├── requirements.txt                   (قائم — لم يُلمس)
│   ├── opencti_requirements.txt           (قائم — لم يُلمس)
│   ├── generate.py                        (قائم — لم يُلمس)
│   ├── process.py                         (قائم — لم يُلمس)
│   ├── seed.py                            (قائم — لم يُلمس)
│   ├── opencti_seed.py                    (قائم — لم يُلمس)
│   │
│   ├── Dockerfile.service              ← جديد
│   ├── requirements.service.txt        ← جديد
│   ├── README.md                       ← جديد
│   ├── app/                            ← جديد (13 ملف)
│   ├── config/assets.json              ← جديد
│   ├── tests/
│   │   ├── test_pipeline.py            ← جديد (42 اختبار)
│   │   └── test_storage_integration.py ← جديد (10 اختبارات)
│   └── tools/
│       ├── run_local_demo.py           ← جديد
│       ├── send_test_event.py          ← جديد
│       ├── inspect_dead.py             ← جديد
│       └── storage_status.py           ← جديد
│
├── connector/                          ← جديد بالكامل
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── README.md
│   ├── app/            (5 ملفات + __init__)
│   ├── compat/magic.py
│   ├── tests/test_connector.py         (27 اختبار)
│   └── tools/
│       ├── preview_bundle.py
│       ├── find_in_opencti.py
│       └── platform_status.py
│
├── scripts/
│   ├── verify_platform.ps1             ← جديد
│   └── (backup, restore, start, stop, install ... قائمة)
│
└── docs/
    ├── full-build-log.md               ← هذا الملف
    ├── pipeline-implementation-log.md  ← سجل مرحلة الـ pipeline (جزء من هذا)
    ├── leakradar-runbook.md            ← جديد: دليل التشغيل اليومي لـ LeakRadar
    ├── sources/leakradar.md            ← أُعيدت كتابته من المواصفة الرسمية
    └── (architecture, deployment, security, troubleshooting ... قائمة)

collectors/                             ← جديد بالكامل
├── leakradar/
│   ├── __init__.py
│   ├── client.py                       ← عميل الـ API، الفتح محميّ بـ approved=True
│   ├── redact_log.py                   ← قائمة سماح لما يُكتب في اللوغ
│   ├── collector.py                    ← المرحلة المجانية
│   └── approval_watcher.py             ← المرحلة المدفوعة + سجلّ الصرف
├── tests/test_leakradar.py             ← 40 اختبارًا
├── requirements.txt
└── Dockerfile.leakradar

compose/docker-compose.leakradar.yml    ← جديد: خدمتان من صورة واحدة
```

---

---

# الجزء الحادي عشر — جلسة 2026-09-23

الجزء السابق يصف المنصة كما كانت مساء 22 أيلول. هذا الجزء يصف ما تغيّر بعدها،
ولماذا. **ثلاثة أشياء هنا تصحيحات لأخطاء حقيقية كانت ستؤذي لاحقًا**، لا إضافات
تجميلية — وهي مكتوبة بصراحة لأن إخفاءها يعني أن يكرّرها من يقرأ.

## 11.1 طبقة حجب الأسرار (`pipeline/app/redaction.py`)

### المشكلة

`storage.save_raw()` يؤرشف الحمولة **كما وصلت** — وهذا القرار صحيح لكل مصدر
إلا المصادر التي تحمل اعتمادات، وهي بالضبط سبب وجود هذه المنصة. الـ normalizer
كان يرفض وضع كلمة المرور في الحدث، لكن الأرشيف كان سيحتفظ بها بنصّ صريح إلى
الأبد. والـ dead-letter queue كذلك — وهو طابور يقرأه إنسان بعينه.

**الحماية يجب أن تُطبَّق حيث تُكتب البيانات، لا حيث يُبنى الحدث.**

### الحل — ثلاثة مسارات

| المسار | ما يحدث |
|---|---|
| الأرشفة إلى MinIO | `redact(raw, source)` قبل `save_raw` |
| رسالة مشوّهة | `redact_text(body)` قبل الـ dead-letter |
| فشل التوحيد | `redact_text(raw_body, source)` قبل الـ dead-letter |

```python
SECRET_KEYS       = {"password", "passwd", "secret", "token", "cookie", "cvv", ...}
SECRET_SUBSTRINGS = ("password", "passwd", "secret", "api_key", "private_key")
NOT_SECRET_KEYS   = {"password_strength", "has_password", "password_last_set", ...}
```

`redact_text` يجرّب JSON أولًا، وإن كانت الرسالة مشوّهة يسقط إلى regex — لأن
رسالة مكسورة يجب ألا تودِع سرًّا في الطابور لمجرّد أنها مكسورة.

### ما لا يُحجب عمدًا

**بصمات الملفات** (`hash`, `md5`, `sha256`) ليست أسرارًا بل **مؤشرات** —
حجبها يُفرغ الأحداث من مضمونها.

### خطأ وقع أثناء البناء

`password_strength` كان **يُحجَب** لأنه يحتوي السلسلة `password`. وهو تقييم
LeakRadar من 0 إلى 4، ويقود الخطورة — أي أن الحجب كان يرمي الإشارة ويُبقي
الضجيج. الحل: `NOT_SECRET_KEYS` تُفحَص **أولًا** قبل قاعدة السلسلة الجزئية.

يحرسه اختباران: `test_metadata_about_a_secret_is_not_a_secret` و
`test_leakradar_record_keeps_its_signal`. ولاحظ أن `password_hash` يبقى محجوبًا
— بصمة كلمة المرور قابلة للكسر، فهي سرّ.

## 11.2 إعادة كتابة normalizer الـ LeakRadar

### ما كان خطأ

الخريطة السابقة كانت **مُختلَقة بالكامل**: حقول `email` و `breach` و
`leak_date` لا وجود لها في أي مسار من مسارات LeakRadar. والأسوأ: **الاختبارات
كانت تمرّ** لأنها تتحقّق من نفس الشكل المُختلَق. مجموعة اختبارات خضراء تختبر
واقعًا غير موجود.

انكشف هذا حين سأل المستخدم: «على أي أساس وثّقت الـ LeakRadar؟» — وكان الجواب
الصادق: على لا أساس. ثم قدّم `openapi.json` الرسمي.

### الشكل الحقيقي

```
id · url · username · username_masked · password · password_strength
unlocked · is_email · added_at · status · category
```

**لا يوجد حقل اسمه `email`** — `username` يحمل العنوان، و `is_email` يقول إن
كان عنوان بريد.

### قراران يقودان الخريطة كلها

**١. `url` هو الموقع الذي **يفتحه** الاعتماد، لا الموقع الذي سُرّب منه.** سطر
سجلّ السارق يعني: «متصفّح هذه الضحية كان يحمل كلمة مرور **لهذا الموقع**». إذن
الـ url ومضيفه هما الأصل المتأثّر، وهما ما يُطابَق مع `assets.json`.

**٢. `category` هي السؤال التجاري.** اعتماد موظّف على VPN الشركة، وكلمة مرور
زبون على متجر عام — ليسا نفس الحادثة، والخطورة تقول ذلك:
`employees → high` · `third_parties / customers → medium`.

`username_masked` (`j***@corp.example.com`) **لا يصبح observable أبدًا**: لا
يطابق شيئًا ولا يصلح للمحورة. يُستخدم في العنوان فقط.

### حارس تغيّر الشكل — `LeakRadarShapeError`

سجلّ بلا `url` وبلا `username` كان ينتج حدثًا فارغًا: يمرّ من التحقّق، لا يحمل
أي observable، لا يطابق أي أصل، ويُسقَط بصمت عند `is_publishable`.

**أي أن تغييرًا في أسماء الحقول عند LeakRadar كان سيوقف وصول كل التسريبات،
والسجلّ نظيف تمامًا.** نفس صنف العطل الذي ضيّع أربعة أحداث سابقًا (§6.2).

الآن يرمي استثناءً يذكر **الحقول التي وصلت فعلًا**:

```
normalization failed: leakradar record has neither 'url' nor 'username';
keys present: ['id', 'login', 'password', 'source']
```

فيظهر الشكل الجديد في الـ dead-letter queue بدل أن يختفي — وكلمة المرور محجوبة.

## 11.3 انهيار مقياس الخطورة — التصحيح الأهمّ

### كيف انكشف

بعد إعادة كتابة الـ normalizer، جُرِّبت ثلاثة سجلات حقيقية الشكل فكانت
النتيجة: **كلها `critical`**. سجلّ زبون مقفول حصل على 94، وهي نفس فئة اعتماد
موظّف على VPN.

### السبب البنيوي

```
وزن medium = 45        مكافأة النطاق المراقَب = 40
45 + 40 = 85 = عتبة critical — قبل احتساب أي وسم
```

**كل حدث يلمس نطاقًا مراقَبًا كان `critical` بحكم البناء.** ومع وصول خمسمئة
سجل زبون، لا شيء يميّز الاعتماد الواحد المهمّ بينها. مقياس يقول إن كل شيء حرج
لا يقول شيئًا.

وفوقه ازدواج محاسبة: `credential-leak` (+10) و `infostealer` (+10) يشتعلان على
السجل نفسه — عشرون نقطة ثمنًا لحقيقة واحدة تقولها الخطورة أصلًا.

### الحل — الضرب بدل الجمع

```
score = (وزن الخطورة × صلة الأصل + معدّلات الوسوم) × عامل الثقة
```

السؤالان ينفصلان: **الخطورة تحدّد الفئة، والصلة تحدّد كم منها يخصّنا.** وحدّ
الوسوم أُنزل من ±30/−15 إلى **±12** — الوسوم تُرجّح، لا تنقل حدثًا فئة كاملة.

| قبل | بعد |
|---|---|
| موظّف مفتوح ضعيف → critical | **100 critical** |
| موظّف مقفول → critical | **75 high** |
| مورّد مفتوح → critical | **56 medium** |
| زبون مقفول → critical | **50 medium** |
| لا يخصّنا → — | **23 low** |

### حارس المعايرة

`test_the_scale_actually_separates_cases` يثبّت **الترتيب** لا الأرقام،
ويرفض أي ضبط يعيد المقياس مسطّحًا:

```python
self.assertEqual(scores, sorted(scores, reverse=True))   # الترتيب
self.assertGreater(len(set(scores)), 3)                  # لا تعادلات كثيرة
self.assertEqual(ours_now.level, "critical")
self.assertNotEqual(customer.level, "critical")
```

### فحص جانبي ضروري

`MIN_RISK_TO_PUBLISH` — لو كان مضبوطًا فوق الدرجات الجديدة الأوطأ، لتوقّف وصول
الأحداث إلى OpenCTI بصمت. فُحص: قيمته `0` وغير مُعدَّل في أي مكان. **لا خسارة.**

## 11.4 الاختبارات التي كانت تختبر وهمًا

بعد إعادة الكتابة ظهرت **10 حالات فشل** في `test_pipeline.py`. السبب واحد:
الاختبارات مبنية على شكل LeakRadar المُختلَق، فلم ينتج الـ normalizer أي
observable، فانهار ما بعده — بصمات منع التكرار تطابقت، ولا أصل طوبق، ولا حدث
نُشر.

**القرار: تصحيح الاختبارات لا الـ normalizer** — لأن الغاية كلها كانت التوقّف
عن البناء على حقول مُختلَقة. والشكل الحقيقي عُرِّف في دالة واحدة `leak()` في
رأس الملف حتى لا يتفرّع ثانية:

```python
def leak(url="", username="", **overrides):
    """الشكل الذي يعيده الـ API فعلًا.
    لا يوجد حقل 'email': username يحمل العنوان و is_email يقول إن كان بريدًا."""
```

ملاحظة مهمة: أغلب تلك الاختبارات **لم تكن عن LeakRadar أصلًا** — منع التكرار،
LAB_MODE، فشل النشر، السلسلة الكاملة. كانت تستخدم حمولة LeakRadar كناقل مريح
فحسب.

## 11.5 اختبارات تتخطّى بدل أن تفشل

تشغيل المجموعة على بيئة المستخدم أعطى **3 أخطاء** لا تظهر في بيئة التطوير:
`ModuleNotFoundError: No module named 'pika'`.

`TestProducerReconnect` وحدها تحتاج `pika` فعلًا. لكن خطأ صريح يجعل
`verify_platform.ps1` يعلن أن **المنصة خربانة** بينما الحقيقة أن اعتمادية
اختيارية غائبة. صارت `@unittest.skipIf` — والنتيجة `OK (skipped=3)`.

> **درس عام:** الاختبار يجب أن يميّز «الشيء مكسور» عن «الشيء غير مُنصَّب هنا».

## 11.6 مجمّع LeakRadar

### المبدأ

> **البحث مجاني · فكّ القفل نقطة لكل عنصر · النقاط تتجدد يوميًا ولا تتراكم**

السجل المقفول يحمل كل شيء إلا كلمة المرور: الرابط، المضيف، اسم الحساب،
التاريخ، الفئة. وهذا كافٍ لتوحيده وتقييمه ووضعه أمام إنسان **مرتّبًا بأهمّيته**
— بلا صرف نقطة.

```
المرحلة ١ (مجانية):  /notification_runs ──> Pipeline ──> OpenCTI
                                                           │
                                            المستخدم يضيف وسم unlock-approved
                                                           ▼
المرحلة ٢ (بنقاط):   approval_watcher ──> unlock ──> إعادة المرور بالـ Pipeline
```

### لماذا الموافقة بوسم

OpenCTI **لا يملك زرًّا** ينادي خدماتنا. فالموافقة تُعبَّر بما يعرفه OpenCTI
أصلًا: Label. والبنية اللازمة كانت موجودة سلفًا — الـ connector يضع في كل
Report مرجعًا خارجيًا `pipeline-event-id`، ويحوّل الوسوم إلى Labels. **لم
يحتج الـ mapper أي تعديل.**

| الوسم | المعنى |
|---|---|
| `unlock-approved` 🟠 | المستخدم طلب الفتح — تُصرف نقطة |
| `unlock-done` 🟢 | تمّ |
| `unlock-failed` 🔴 | فشل — اقرأ اللوغ |
| `unlock-auto` 🔵 | فتحته القاعدة التلقائية لا المستخدم |

### كيف يُمنع الصرف بالخطأ

**١. `unlock()` بمعامل مفتاحي إجباري.** لا حلقة ولا إعادة محاولة ولا إعادة
هيكلة تصل إليها صدفة:

```python
def unlock(self, leak_id, *, approved=False, reason=""):
    if not approved:
        raise PointsRefused(...)
```

`test_approved_must_be_keyword_only` يثبت أن `unlock(id, True)` لا يُترجَم
إلى موافقة.

**٢. `DRY_RUN=true` افتراضيًا.** النشر المُعدّ خطأً يجب أن يكلّف صفرًا.

**٣. لا إعادة محاولة على 4xx.** استدعاء يُحاسَب عليه قد يُحاسَب عليه لكل محاولة.

**٤. المجمّع لا يملك طريقًا إلى الفتح** — لا إعدادًا بل بنيةً.

### أخطر شي: الدفع مرتين

لو نجح الفتح ثم فشل تبديل الوسم (صلاحيات، انقطاع، إعادة تشغيل)، لرأت الدورة
التالية `unlock-approved` ما يزال موجودًا **فدفعت ثانية**.

الحل: **سجلّ الصرف يُكتب قبل الاستدعاء لا بعده.**

```
committed  ──> unlock() ──> done
    │
    └── انهيار هنا يترك "ربما دُفع"، لا "لم يُدفع"
```

> **الوسم هو نيّة المستخدم. السجلّ هو ما انصرف فعلًا. شيئان مختلفان،
> ولا يجوز أن يتشاركا مصدر حقيقة واحدًا.**

يحرسه `test_a_failed_label_swap_still_cannot_cause_a_second_payment`:
يُعطَّل تبديل الوسم عمدًا، تُشغَّل دورتان، وتُصرف نقطة واحدة.

### القاعدة التلقائية الضيّقة (مطفأة افتراضيًا)

النقاط تتجدد ولا تتراكم — فاليوم بلا قرار هو نقاط ضائعة. لكن «استعملها أو
تضيع» سبب رديء للصرف على الشيء الخطأ. فالقاعدة أضيق حالة ممكنة، **أربعة شروط
مجتمعة**:

> اعتماد **موظّف** · على **أصل في `assets.json`** · تقييمه **critical** ·
> و**لا يزال مقفولًا**

`label_filter()` يضع كل وسم في مُرشِّح مستقلّ بوضع `and` — لأن وضعها كقيم في
مُرشِّح واحد يعني `or`، والفرق بينهما هو الفرق بين «موظّفنا على نطاقنا» و
«أي سجل موظّف في الدنيا».

**مُشغَّل فعليًا:** عشر حوادث `critical` — أربعة موظفين وستة زبائن، السقف ٣:

```
auto-unlocking ... lr-emp-0   budget_left=3
auto-unlocking ... lr-emp-1   budget_left=2
auto-unlocking ... lr-emp-2   budget_left=1
انصرف: 3 نقاط → ['lr-emp-0','lr-emp-1','lr-emp-2']
دورة ثانية: automatic budget for today is used up
```

الستة تبع الزبائن **لم تُلمَس** رغم أنها نفس التقييم ونفس النطاق المراقَب.

السقف محفوظ في سجلّ الصرف — **إعادة التشغيل لا تمنح سقفًا جديدًا**. والمحاولة
التي كُتبت ثم فشلت تُحسب من السقف، لأنها قد تكون حوسبت عند المزوّد، والخطأ في
الاتجاه الآخر يجعل سلسلة أعطال تأكل نقاط اليوم كلها.

### حارس البدء الصامت

`objectLabel` مُرشِّح من جهة خادم OpenCTI، و pycti يمرّره كما هو. لو تغيّر
اسمه لما ظهر خطأ — بل **قائمة فارغة إلى الأبد**، والمراقب يبدو سليمًا وهو
يتجاهل كل موافقات المستخدم.

لذلك يُجرَّب الاستعلام مرة عند البدء، وإن فشل **يرفض المراقب أن يعمل**:

```
cannot query OpenCTI by label 'unlock-approved': ...
The approval watcher would silently never find approvals, so it refuses to start.
```

### قياس بدل تخمين

هل النقاط تتجدد أم تتراكم؟ المستخدم قال «أعتقد تتجدد». فبدل البناء على ظنّ،
يسجّل المجمّع الرصيد **مرة كل يوم** (قراءة الحساب مجانية):

```
[INFO] points balance date=2026-09-24 remaining=48
[INFO] points balance date=2026-09-25 remaining=48
```

بعد أسبوع تصبح الإجابة حقيقة: ثابت ← تتجدد (القاعدة التلقائية مفيدة) · يكبر ←
تتراكم (لا داعي لها أصلًا). وإن لم يُظهر الحساب رصيدًا، يُقال ذلك صراحةً ولا
يُعامَل الغياب كصفر.

### كلمات المرور — أين تصل وأين لا

| المكان | تصلها؟ |
|---|---|
| الحدث في Mongo | ❌ `has_password` و `password_strength` فقط |
| OpenCTI | ❌ أبدًا |
| الأرشيف الخام | ❌ `redaction.py` |
| الـ dead-letter queue | ❌ `redact_text` |
| اللوغات | ❌ **قائمة سماح** — الحقل الجديد لا يُطبع تلقائيًا |
| اسم المستخدم في اللوغ | مقنّع `j***@corp.example.com` |

`redact_log.py` عكس `redaction.py` عمدًا: الأول **قائمة سماح** لأن اللوغ ينتهي
في Loki وفي طرفيات وفي لقطات شاشة تُلصق في محادثات؛ والثاني **قائمة منع** لأن
أرشيفًا يفقد حقلًا يفقده للأبد.

## 11.7 ممارسة تثبّتت: تحقّق من الحجم بعد كل نقل

تكرّر في هذه الجلسة: أداة النقل **أعلنت النجاح** بينما الملف على القرص
قديم (24897 بدل 25352). نفس العطل وقع سابقًا (§6.3).

> **القاعدة: بعد كل نقل، تحقّق من الحجم على الجهاز. النجاح المُعلَن ليس دليلًا.**

الالتفاف: النقل باسم ملف جديد. وقد تحقّق من أحجام **الستة عشر ملفًا** في هذه
الجلسة واحدًا واحدًا.

## 11.8 ما ينقص من المستخدم

| # | المطلوب | لماذا يهمّ |
|---|---|---|
| 1 | `LEAKRADAR_TOKEN` في `.env` | بدونه لا يبدأ المجمّع |
| 2 | تعبئة `config/assets.json` بالنطاقات الحقيقية | **بدونها لا يتحقّق شرط `asset-match` أبدًا، والقاعدة التلقائية لن تعمل ولا مرة** |
| 3 | قرار `LAB_MODE=false` | ما دام `true` تُرفَض كل المؤشرات الحقيقية |
| 4 | تفعيل إخفاء كلمات المرور عند LeakRadar | `PATCH /profile/preferences` — أقوى حماية: السرّ لا يصلنا أصلًا |
| 5 | كلفة النقاط لكل نوع تسريب | لضبط السقف اليومي |

## 11.9 ثغرات المنصة التي لم تُعالَج بعد

هذه **ليست** من شغل هذه الجلسة، لكنها قائمة ويجب ألا تُنسى:

| الثغرة | الأثر |
|---|---|
| لا فهرسة لـ `ti-events` في Elasticsearch | لوحة Kibana تعرض بيانات الـ seeder فقط |
| لا تنبيهات (SMTP / Telegram / Slack فارغة) | لا يصل إشعار عند حدث حرج |
| خطّاف الإغناء الخارجي فارغ | لا VirusTotal ولا Shodan |
| مصادر أخرى غير مبنية | تلغرام، GitHub، Ahmia، TorBot، RansomWatch — الـ normalizers جاهزة والمجمّعات لا |

---

---

# الجزء الثاني عشر — شرح المصطلحات

| المصطلح | بالعربي البسيط |
|---|---|
| **Collector** | برنامج يجلب البيانات من مصدر خارجي |
| **Pipeline** | خدمة تنظّف البيانات وتوحّدها وتقيّمها |
| **Connector** | برنامج يحوّل البيانات للغة OpenCTI ويرسلها |
| **RabbitMQ** | ساعي بريد بين الخدمات |
| **Exchange** | مكتب البريد: يوزّع ولا يخزّن. بلا طابور مربوط، الرسالة تُرمى |
| **Queue (طابور)** | صندوق بريد: الرسائل تنتظر فيه حتى يأخذها أحد |
| **Dead Letter** | صندوق الرسائل التي فشلت، مع سبب كل واحدة |
| **ack** | إقرار الاستلام: الرسالة تُزال من الطابور بعد اكتمال المعالجة |
| **Observable** | مؤشّر تقني: IP، نطاق، إيميل، بصمة ملف |
| **Indicator** | مؤشّر مع نمط بحث — «ابحث عن هذا في شبكتك» |
| **STIX 2.1** | اللغة المعيارية لتبادل معلومات التهديدات |
| **Bundle** | حزمة كائنات STIX تُرسل دفعة واحدة |
| **Report** | في OpenCTI: حاوية تجمع مؤشرات حادثة واحدة |
| **Vulnerability** | ثغرة (CVE) — ليست مؤشر اختراق |
| **TLP** | تصنيف مشاركة: clear · green · amber · red |
| **Dedup** | منع التكرار ببصمة للمحتوى |
| **TTL** | مدة صلاحية: بعدها يُنسى السجل تلقائيًا |
| **Canonical Schema** | الشكل الداخلي الموحّد الذي تتحوّل إليه كل المصادر |
| **MinIO** | تخزين ملفات متوافق مع S3 |
| **Elasticsearch** | محرك بحث وفهرسة |
| **wheel** | حزمة بايثون جاهزة مترجَمة — لا تحتاج مترجِمًا |
| **manylinux** | معيار يجعل الـ wheel يعمل على معظم توزيعات لينكس |
| **Redaction (حجب)** | استبدال قيمة حسّاسة بـ `[redacted]` قبل كتابتها |
| **قائمة سماح / منع** | سماح: لا يمرّ إلا المذكور (اللوغات) · منع: يمرّ كل شيء عدا المذكور (الأرشيف) |
| **Label (وسم)** | في OpenCTI: بطاقة تُلصق على كيان — وهي هنا وسيلة موافقة المستخدم |
| **سجلّ الصرف (Ledger)** | ملف يسجّل ما دُفع فعلًا — يُكتب **قبل** الدفع لا بعده |
| **DRY_RUN** | وضع يُظهر ما كان سيحدث بلا تنفيذه ولا صرف نقاط |
| **نقطة (Point)** | عملة LeakRadar: فكّ قفل سجل واحد. تتجدد يوميًا ولا تتراكم |
| **مقفول / مفتوح** | سجل التسريب يصل بكل حقوله عدا كلمة المرور؛ فتحه يكشفها ويكلّف نقطة |
| **صلة الأصل (Relevance)** | مُعامِل ضرب يقول كم من خطورة الحدث تخصّنا فعلًا |
| **اختبار معايرة** | اختبار يثبّت **ترتيب** النتائج لا أرقامها — يسمح بالضبط ويمنع الانهيار |
| **Keyword-only argument** | معامل لا يُمرَّر إلا بالاسم — يمنع تمريره بالخطأ موضعيًا |
