# سجل تنفيذ الـ Pipeline Service

**المشروع:** OSINT Threat Platform — `F:\osint-lab\osint-threat-platform`
**التاريخ:** 22 أيلول 2026
**النطاق:** بناء خدمة المعالجة الدائمة (المرحلة الثالثة من خارطة الطريق) وربطها بالستاك القائم.

---

## 1. نقطة البداية — شو كان موجود

الـ `pipeline/` كان فيه أربع ملفات، كلّها **دفعة واحدة تشتغل وتنتهي** (batch/seeder) مش خدمة دائمة:

| الملف | الدور الفعلي |
|---|---|
| `generate.py` | مولّد بيانات وهمية (mock collector) |
| `process.py` | منطق المعالجة: normalize / validate / dedup / enrich — على مستوى **IOC مفرد** |
| `seed.py` | يشغّل السلسلة كاملة مرة وحدة: generate → MinIO → process → Elasticsearch + Mongo → MinIO |
| `opencti_seed.py` | يزرع بيانات اختبار داخل OpenCTI عبر `pycti` |

المطلوب حسب وثيقة التصميم: تحويل هذا إلى **خدمة دائمة** تستهلك من RabbitMQ وتعمل على مستوى **الحدث** (event) لا على مستوى الـ IOC المفرد، بحيث تُبنى بنية تسمح بإضافة مصادر جديدة بدون إعادة بناء المنصة.

**قيد صريح من وثيقة الـ Overview:** الملفات الحالية لا تُحذف ولا تُعدّل؛ تبقى كبيئة اختبار offline. هذا القيد التزمت به حرفيًا — **لم يُلمس أي ملف قائم**.

---

## 2. ما تم بناؤه

### 2.1 نواة الخدمة — 13 وحدة

| الملف | المسؤولية | ملاحظات تصميم |
|---|---|---|
| `app/main.py` | نقطة الدخول + `EventProcessor` (مراحل المعالجة الثمانية) | `EventProcessor` منطق صافٍ بلا I/O — قابل للاختبار بدون RabbitMQ |
| `app/config.py` | قراءة كل الإعدادات من متغيرات البيئة | كل إعداد له قيمة افتراضية معقولة؛ تشغيل بلا `.env` ممكن |
| `app/logger.py` | لوغ JSON مهيكل | صالح للقراءة مباشرة من Filebeat/Elasticsearch بلا grok pattern |
| `app/schema.py` | الـ Canonical Schema (`CanonicalEvent`, `Observable`, `Risk`) | العقد الوحيد بين الـ Pipeline والـ Connector |
| `app/validator.py` | تحقّق الشكل + قاعدة `LAB_MODE` | راجع القسم 4.1 — أهم ملف في التكامل |
| `app/normalizer.py` | تحويل صيغ المصادر إلى الـ schema | سجلّ مصادر بـ decorator؛ الملف الوحيد الذي يُعدَّل عند إضافة مصدر |
| `app/dedup.py` | بصمة SHA-256 على مستوى الحدث + TTL | مع fallback لذاكرة LRU إذا سقط Mongo |
| `app/enrichment.py` | tags، سياق، تعديل الثقة | offline بالكامل — لا استدعاء API في المسار الساخن |
| `app/risk_engine.py` | حساب الخطورة على الأصول المراقَبة | يسجّل سبب كل نقطة في `risk.reasons` |
| `app/storage.py` | MongoDB + MinIO | كل دالة تتدهور بلطف؛ سقوط التخزين لا يوقف المعالجة |
| `app/consumer.py` | استهلاك RabbitMQ | ack يدوي + prefetch + إعادة اتصال بتراجع تدريجي |
| `app/producer.py` | النشر للمرحلة التالية + Dead Letter | topic exchange حتى يمكن ربط مستهلكين آخرين لاحقًا |
| `app/__init__.py` | — | |

### 2.2 الملحقات

| الملف | الدور |
|---|---|
| `pipeline/Dockerfile.service` | صورة الخدمة (python:3.12-slim، مستخدم غير root uid 10001) |
| `pipeline/requirements.service.txt` | `pika` · `pymongo` · `minio` |
| `pipeline/config/assets.json` | الأصول المراقَبة — مربوط volume، التعديل بلا إعادة بناء |
| `pipeline/tests/test_pipeline.py` | 33 اختبار، بلا أي بنية تحتية |
| `pipeline/tools/run_local_demo.py` | تشغيل السلسلة كاملة على Python فاضي |
| `pipeline/tools/send_test_event.py` | إرسال عيّنات إلى RabbitMQ |
| `pipeline/README.md` | توثيق الخدمة |
| `compose/docker-compose.pipeline.yml` | تعريف الخدمة بنمط ملفات الـ compose القائمة |

**المجموع: 21 ملفًا جديدًا. صفر ملفات محذوفة أو معدّلة من القديم.**

---

## 3. مسار الحدث — المراحل الثماني

```
RabbitMQ (osint.collected)
   │
   1. فحص شكل الرسالة      validator.validate_raw     ← بلا source → Dead Letter
   2. التوحيد               normalizer.normalize       ← أي مصدر → CanonicalEvent
   3. التحقّق (+LAB_MODE)    validator.validate_event   ← رمي كل قيمة غير صالحة مع تسجيل السبب
   4. منع التكرار           dedup.Deduplicator         ← بصمة SHA-256، TTL 30 يوم
   5. الإغناء               enrichment.enrich          ← tags، سياق، تعديل الثقة
   6. الخطورة               risk_engine.RiskEngine     ← score 0-100 + سبب كل نقطة
   7. التخزين               storage.Storage            ← MinIO (خام) ثم Mongo (معالَج)
   8. النشر                 producer.Producer          ← osint.processed
   │
OpenCTI Connector (لم يُبنَ بعد)
```

### معادلة الخطورة

```
score = (وزن الـ severity + مكافأة مطابقة الأصول + معدّلات الـ tags) × عامل الثقة
```

- **وزن الـ severity:** info 0 · low 20 · medium 45 · high 70 · critical 90
- **مكافأة الأصول:** domain/IP +40 · email +35 · CVE +30 · brand/keyword +25
- **عامل الثقة:** `0.6 + 0.4 × (confidence/100)` — بلاغ غير مؤكّد لا يتفوّق على مؤكّد
- **أرضية:** أي حدث يلمس أصلًا مراقَبًا لا ينزل تحت 40
- **المستويات:** ≥85 critical · ≥65 high · ≥40 medium · ≥15 low

الفكرة المركزية: الـ `severity` يجيب على "كم هذا الحدث سيّئ بالمطلق؟"، والـ `risk` يجيب على "كم هو سيّئ **علينا**؟". `config/assets.json` هو ما يصنع الفرق.

---

## 4. المشاكل التي ظهرت وكيف عولجت

هذا القسم هو الأهم — كل بند هنا كان سيكلّف وقت تصحيح لاحقًا.

### 4.1 تعارض قاعدة أمان المختبر ⚠️ الأخطر

**المشكلة:** `process.py` القائم يطبّق قاعدة defense-in-depth: لا يدخل المنصة إلا نطاقات RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) ولواحق `.example` / `.test` / `.example.com`، حتى لا يدخل IOC حقيقي إلى المختبر بالخطأ.

الـ validator الذي كتبته كان يفعل **العكس تمامًا**: يعتبر نطاقات التوثيق عناوين خاصة ويرميها، ويعتبر `example.com` نطاق ضجيج ويرميه.

**الأثر لو مرّ:** كل بيانات `generate.py` كانت ستُرمى صامتة. التشغيل ينجح، اللوغ نظيف، ولا حدث واحد يصل إلى OpenCTI — وهو أسوأ أنواع الأعطال.

**المعالجة:** مفتاح `LAB_MODE` في `validator.py` ينسخ القاعدة حرفيًا:

| القيمة | `203.0.113.10` | `8.8.8.8` | `corp.example.com` | `acmecorp.com` | `xyz.onion` |
|---|---|---|---|---|---|
| `LAB_MODE=true` | ✅ | ❌ | ✅ | ❌ | ❌ |
| `LAB_MODE=false` | ❌ | ✅ | ❌ | ✅ | ✅ |

ومعه اختبار `test_matches_existing_process_is_lab_safe` يقارن الحكمين على 13 حالة للتأكد من التطابق.

**تبعة يجب تذكّرها:** عناوين `.onion` ليست lab-safe بحكم التعريف، فعند اختبار Ahmia/TorBot بعناوين حقيقية يجب `LAB_MODE=false`.

### 4.2 ترتيب الخطورة كان مقلوبًا

**المشكلة:** اختبار `test_unrelated_event_scores_lower` سقط: حدث يخصّ أصلًا مراقَبًا أخذ 48، وحدث لا يخصّنا أخذ 54.

**السبب:** إيميل `ceo@example.com` كان يُرمى بقائمة الضجيج قبل أن يصل إلى محرّك الخطورة، فلم تُحتسب مطابقة الأصل أصلًا.

**المعالجة:** تغيير بيانات العرض إلى نطاق واقعي، ثم معالجة جذر المشكلة عبر `LAB_MODE`. الاختبار الآن يحرس الترتيب.

### 4.3 نطاقات التوثيق تُعتبر خاصة في Python

`ipaddress` في Python يصنّف `203.0.113.0/24` ضمن `is_private`، فكانت تُفلتر من استخراج النص الحر. عولج ضمن منطق `keep_ip` المرتبط بـ `LAB_MODE`.

### 4.4 الـ demo كان يتطلّب مكتبات وهو يدّعي العكس

**المشكلة:** `run_local_demo.py` موصوف بأنه "بلا أي بنية تحتية"، لكنه يستورد `app.main` الذي يستورد `consumer.py` الذي يستورد `pika` — فسقط على جهازك بـ `ModuleNotFoundError`. عندي كانت `pika` منصّبة فلم يظهر الخطأ.

**المعالجة:** نُقل استيراد `Consumer` و`Producer` إلى داخل دالة `main()`، وكذلك `import pika` في `send_test_event.py`. الآن الجزء المنطقي مستقل كليًا عن مكتبات الشبكة.

**التحقّق:** أزلت `pika` و`pymongo` و`minio` من بيئتي وأعدت التشغيل — الـ demo و33 اختبارًا نجحوا على Python فاضي.

### 4.5 نقل ملف قال "تم" ولم ينفّذ

بعد إصلاح 4.4 ظهر لك **نفس الخطأ حرفيًا** (نفس رقم السطر). السبب: أداة النقل أبلغت نجاحًا وحدّثت تاريخ التعديل، لكن المحتوى على القرص بقي القديم (6324 بايت بدل 6565).

**المعالجة:** إعادة النقل والتحقّق من حجم الملف على القرص فعليًا بدل الاكتفاء بنتيجة الأداة. هذا درس إجرائي: نتيجة "تم" ليست إثباتًا.

---

## 5. التكامل مع الستاك القائم

قُرئ `docker-compose.yml` و`compose/docker-compose.ti.yml` قبل اتخاذ أي قرار — لا تخمين.

| المورد | القرار | السبب |
|---|---|---|
| **RabbitMQ** | نفس الـ instance، exchanges خاصة: `osint.collected` / `osint.processed` / `osint.dead` | OpenCTI يستعمل `amqp.opencti.*` — لا تضارب |
| **MongoDB** | نفس قاعدة `osint`، collections جديدة `events` و `dedup` | الـ seeder يستعمل `indicators` و `dedup_ledger` — منفصلان تمامًا |
| **المصادقة** | `authSource=admin` مع بيانات الجذر من `.env` | Mongo عندك يفرض المصادقة |
| **MinIO** | bucket `raw-data` القائم | `minio-setup` ينشئه أصلًا |
| **الشبكات** | `backend` + `collection` | rabbitmq/mongodb/minio كلّها على `backend` |
| **الذاكرة** | `mem_limit: 512m`, `restart: "no"` | مطابقة لسياسة بروفايل `ti` على جهاز 16GB |
| **Elasticsearch** | لا كتابة حاليًا | يمكن لاحقًا ربط مستهلك ثانٍ على `osint.processed` يكتب في `ti-events` بلا لمس كود الـ Pipeline |

### 5.1 تصحيح على وثيقة الـ Overview

الوثيقة تذكر أن **MongoDB مسؤول عن تخزين بيانات OpenCTI الداخلية**. ملف `docker-compose.ti.yml` يقول غير ذلك: OpenCTI مربوط على **Elasticsearch + Redis + MinIO + RabbitMQ** ولا يلمس Mongo إطلاقًا.

**لماذا يهمّ:** لأنه يعني أن الكتابة على Mongo آمنة تمامًا بالنسبة لـ OpenCTI، وأن الـ `mongo_data` volume ملك كامل للـ pipeline.

### 5.2 تفادي تضارب الأسماء

`pipeline/` كان فيه `Dockerfile` و`requirements.txt` للـ seeder. الملفات الجديدة أُسمّيت `Dockerfile.service` و`requirements.service.txt` حتى لا تُطمس القديمة.

### 5.3 قيد شبكي وحلّه

شبكة `backend` معرّفة `internal: true` وRabbitMQ بلا منفذ منشور — أي لا يمكن إرسال أحداث تجريبية من ويندوز مباشرة. لذلك `tools/` مضمّن داخل الصورة، والإرسال يتم عبر `docker compose exec`.

---

## 6. نتائج التشغيل الفعلي

### 6.1 الاختبارات

**33 اختبارًا، كلّها ناجحة** على جهازك وعلى Python بلا أي مكتبة منصّبة. التغطية: التحقّق، التوحيد، استخراج المؤشرات من نص حر، صيغ التواريخ، منع التكرار، الإغناء، محرّك الخطورة، `LAB_MODE` (بما فيه مقارنة بـ `process.py`)، دورة schema كاملة، وسلسلة end-to-end بمخزن ومنتج وهميين.

### 6.2 التشغيل داخل الستاك

البناء نجح من المحاولة الأولى، والاتصالات كلّها من المحاولة الأولى:

```
mongodb connected (db: osint)
minio connected (bucket: raw-data)
consumer connected (attempt: 1)
risk engine loaded (monitored_assets: 10)
waiting for events
lab_mode: true
```

### 6.3 الجولة الأولى — 6 عيّنات

| العيّنة | النتيجة |
|---|---|
| `leakradar` | منشور — **100 critical** (لمس أصلًا مراقَبًا) |
| `ransomwatch` | منشور — **100 critical** |
| `paste` | منشور — **80 high**، 7 مؤشرات مستخرجة من نص حر |
| `some-new-feed` | منشور — **28 low** (مصدر بلا mapping → ثقة أقل) |
| `rejected_real_ioc` | **مفلتر** — كل مؤشراته حقيقية، `LAB_MODE` رماها |
| `broken` | **Dead Letter** — بلا حقل `source` |

`received: 6 · processed: 5 · filtered: 1 · dead_lettered: 1 · published: 4`

### 6.4 الجولة الثانية — اختبار الضغط والتكرار

50 نسخة من نفس الرسالة → **صفر أحداث منشورة جديدة**. منع التكرار أدّى دوره تحت ضغط.

---

## 7. ما لم يُنجز بعد

1. **الـ Connector** — المرحلة الرابعة. يستهلك من `osint.processed`، يحوّل `observables` إلى STIX 2.1 (Indicator / Observed-Data / Report)، ويرسل لـ OpenCTI عبر `pycti` باستعمال `OPENCTI_ADMIN_TOKEN`.
2. **Collector حقيقي** — حاليًا لا يوجد منتج فعلي على `osint.collected`؛ `mock-collector` ما زال خاملًا. الـ normalizers جاهزة لـ `leakradar`, `ahmia`, `torbot`, `ransomwatch`, `paste`.
3. **الكتابة على Elasticsearch** — مستهلك ثانٍ على نفس الـ exchange.
4. **الإغناء الخارجي** — hook جاهز `enrichment.enrich_external` (VirusTotal / AbuseIPDB / MISP). يجب أن يكون worker منفصلًا مع cache وrate limit، لا داخل حلقة الاستهلاك.
5. **`.env.pipeline.example`** — رُفض نقله (سياسة تمنع كتابة ملفات env عن بُعد). غير ضروري: ملف الـ compose يوفّر قيمًا افتراضية لكل المتغيرات.
6. **سطر `scripts/start.ps1`** — موجود في الـ README جاهزًا للنسخ، لم يُطبَّق على السكربت.

---

## 8. ملاحظات تشغيلية

- **لا يتوقف بسبب التخزين:** سقوط Mongo أو MinIO ينتج تحذيرًا والمعالجة تستمر؛ الـ dedup يرجع لذاكرة LRU. طابور متوقّف أغلى من نسخة أرشيف ضائعة.
- **Manual ack:** الرسالة تُزال من الطابور بعد اكتمال المعالجة — سقوط الكونتينر في المنتصف يعني إعادة تسليم لا ضياعًا.
- **لا شيء يُرمى صامتًا:** رسالة فاسدة → `pipeline.dead` مع السبب؛ قيمة مرفوضة → `validation_errors` داخل الحدث.
- **النسخة الخام تُحفظ قبل المعالجة:** يمكن إعادة المعالجة بعد تغيير القواعد.
- **سطر الـ stats يُطبع مرة كل دقيقة وعند وصول رسالة فقط** — لذلك تبدو الأرقام متجمّدة بعد دفعة سريعة. العدّادات صحيحة، الطباعة فقط متأخرة.
- **تحذير `--remove-orphans`:** لا يُشغَّل — سيحذف كونتينرات MISP العاملة من بروفايل آخر.

---

## 9. أوامر مرجعية

```powershell
$c = @("-f","docker-compose.yml","-f","compose/docker-compose.ti.yml","-f","compose/docker-compose.pipeline.yml")

# بلا بنية تحتية
cd pipeline; python tools/run_local_demo.py; python tests/test_pipeline.py

# التشغيل (من جذر المشروع)
docker compose @c up -d --build pipeline-service
docker compose @c logs -f pipeline-service

# أحداث تجريبية (من داخل الكونتينر — الشبكة داخلية)
docker compose @c exec pipeline-service python tools/send_test_event.py
docker compose @c exec pipeline-service python tools/send_test_event.py leakradar 50

# التحقّق
docker compose @c exec rabbitmq rabbitmqctl list_queues name messages
docker compose @c exec mongodb mongosh -u <user> -p --authenticationDatabase admin `
  --quiet --eval "db.getSiblingDB('osint').events.countDocuments()"
```

---

## 10. جرد الملفات

```
pipeline/
├── Dockerfile                    (قائم — لم يُلمس)
├── Dockerfile.opencti            (قائم — لم يُلمس)
├── requirements.txt              (قائم — لم يُلمس)
├── opencti_requirements.txt      (قائم — لم يُلمس)
├── generate.py                   (قائم — لم يُلمس)
├── process.py                    (قائم — لم يُلمس)
├── seed.py                       (قائم — لم يُلمس)
├── opencti_seed.py               (قائم — لم يُلمس)
│
├── Dockerfile.service            ← جديد
├── requirements.service.txt      ← جديد
├── README.md                     ← جديد
├── app/  (13 ملف)                ← جديد
├── config/assets.json            ← جديد
├── tests/test_pipeline.py        ← جديد
└── tools/  (2 ملف)               ← جديد

compose/
└── docker-compose.pipeline.yml   ← جديد
```
