# Pipeline Service

الخدمة الدائمة اللي بتعالج الأحداث بين الـ Collectors و OpenCTI: تنظيف، توحيد،
تحقّق، منع تكرار، إغناء، وحساب خطورة على أصول الشركة.

```
Collector → RabbitMQ (osint.collected) → [ pipeline-service ] → RabbitMQ (osint.processed) → Connector → OpenCTI
                                                 │
                                                 ├─ MongoDB  osint.events / osint.dedup
                                                 └─ MinIO    raw-data/  (نسخة خام قبل المعالجة)
```

> **مهم:** هاي الخدمة **ما بتلغي** `seed.py` / `process.py` / `generate.py`.
> الملفات القديمة بتضلّ كبيئة اختبار offline متل ما هو متّفق. الخدمة الجديدة
> ملفاتها منفصلة كلّيًا:
> `Dockerfile.service` و `requirements.service.txt` (مش `Dockerfile` و
> `requirements.txt` تبع الـ seeder).

---

## LAB_MODE — اقرأ هاد أول شي

الـ `process.py` الموجود عندك بيطبّق قاعدة أمان: ما بيدخل المنصة إلا عناوين
RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) ونطاقات
`.example` / `.test` / `.example.com` — حتى ما يدخل IOC حقيقي للمختبر بالغلط.

الـ validator الجديد عندو نفس القاعدة تحت مفتاح `LAB_MODE`:

| | `LAB_MODE=true` (الافتراضي بالـ compose) | `LAB_MODE=false` |
|---|---|---|
| `203.0.113.10` | ✅ مقبول | ❌ مرفوض (نطاق توثيق) |
| `8.8.8.8` | ❌ `not lab-safe` | ✅ مقبول |
| `corp.example.com` | ✅ مقبول | ❌ مرفوض (قائمة الضجيج) |
| `acmecorp.com` | ❌ `not lab-safe` | ✅ مقبول |
| `xyz.onion` | ❌ مرفوض | ✅ مقبول |

يعني: **بالـ lab شغّل `LAB_MODE=true`**، ولمّا تجي تجرّب Ahmia/TorBot بعناوين
`.onion` حقيقية لازم تطفّيه (`LAB_MODE=false` بالـ `.env`).

كل قيمة بتنرمى بينكتب سببها بـ `validation_errors` داخل الحدث، فما في شي
بيضيع بصمت.

---

## 1) تجربة بدون أي بنية تحتية

ولا Docker ولا RabbitMQ — بس Python (وقت التطوير على ويندوز):

```powershell
cd pipeline
python tools/run_local_demo.py                    # النمط الحقيقي
$env:LAB_MODE="true"; python tools/run_local_demo.py   # نمط المختبر
python tests/test_pipeline.py                     # 33 اختبار
```

الـ demo بيعرض لكل عيّنة: المؤشرات المستخرجة، الـ tags، الـ score وسبب كل نقطة،
ورسالة بلا `source` كيف بتروح Dead Letter، وإعادة الإرسال كيف بتنرمى كتكرار.

## 2) التشغيل داخل الستاك

RabbitMQ معرّف بالـ `ti` profile، فلازم الاتنين مع بعض:

```powershell
docker compose -f docker-compose.yml `
               -f compose/docker-compose.ti.yml `
               -f compose/docker-compose.pipeline.yml up -d --build pipeline-service

docker compose -f docker-compose.yml -f compose/docker-compose.ti.yml `
               -f compose/docker-compose.pipeline.yml logs -f pipeline-service
```

لتضيفو لـ `scripts/start.ps1` كخيار جاهز، زيد هالسطر بالـ `switch`:

```powershell
"pipeline" { $files = @("-f","docker-compose.yml","-f","compose/docker-compose.ti.yml","-f","compose/docker-compose.pipeline.yml"); $others = '^(osint-lab-misp-core-1|wazuh-lab-)' }
```

## 3) إرسال أحداث تجريبية

شبكة `backend` معرّفة `internal: true` و RabbitMQ ما عندو منفذ منشور، فما فيك
تبعت من ويندوز مباشرة. الأداة موجودة جوا الصورة:

```powershell
docker compose ... exec pipeline-service python tools/send_test_event.py
docker compose ... exec pipeline-service python tools/send_test_event.py leakradar 50   # اختبار التكرار
```

الأداة بتقرأ نفس متغيّر `LAB_MODE` وبتبعت العيّنات المناسبة تلقائيًا. في عيّنة
اسمها `rejected_real_ioc` مقصودة: كل مؤشراتها حقيقية، فلازم تنرمى كاملة وتشوف
`not lab-safe` بالـ logs — هيك بتتأكّد إنو الحماية شغّالة.

## 4) التحقّق من النتيجة

```powershell
# MongoDB — الأحداث المعالجة (collections جديدة، ما بتلمس indicators/dedup_ledger تبع الـ seeder)
docker compose ... exec mongodb mongosh -u labadmin -p --authenticationDatabase admin `
  --eval "db.getSiblingDB('osint').events.countDocuments()"

# MinIO — النسخة الخام
# console: http://127.0.0.1:9001  → bucket: raw-data → <source>/YYYY/MM/DD/<id>.json

# RabbitMQ — الطوابير (ما في منفذ منشور، فمن جوا الكونتينر)
docker compose ... exec rabbitmq rabbitmqctl list_queues name messages
#   pipeline.in    -> لازم 0 إذا الخدمة عم تلحق
#   pipeline.dead  -> الرسائل البايظة مع سببها
```

---

## نقاط تماس مع الستاك الحالي (متحقَّق منها من الـ compose)

| المورد | القرار | ليش |
|---|---|---|
| **RabbitMQ** | نفس الـ instance، exchanges خاصة `osint.collected` / `osint.processed` / `osint.dead` | OpenCTI بيستعمل exchanges اسمها `amqp.opencti.*` — ما في تضارب |
| **MongoDB** | نفس قاعدة `osint`، collections جديدة `events` و `dedup` | الـ seeder بيستعمل `indicators` و `dedup_ledger` — منفصلين |
| **MinIO** | bucket `raw-data` الموجود أصلًا | `minio-setup` عم ينشئه، ما في داعي لواحد جديد |
| **Elasticsearch** | الـ pipeline ما بيكتب عليه حاليًا | تقدر تضيف consumer تاني على `osint.processed` يكتب بـ `ti-events` بدون ما تلمس كود الـ pipeline |
| **الشبكات** | `backend` + `collection` | rabbitmq/mongodb/minio كلّهن على `backend` |
| **الذاكرة** | `mem_limit: 512m`, `restart: "no"` | نفس سياسة الـ ti profile على جهاز 16GB |

**تصحيح صغير على ملف الـ Overview:** مكتوب إنو MongoDB بيخزّن بيانات OpenCTI
الداخلية — الـ compose بيقول غير هيك: OpenCTI بيستعمل Elasticsearch + Redis +
MinIO + RabbitMQ، وما بيلمس Mongo أبدًا. يعني الـ `mongo_data` volume كلّو
تبع الـ pipeline تبعك، وهاد خبر منيح: الكتابة عليه ما بتأثّر على OpenCTI نهائيًا.

---

## مسار الحدث (8 مراحل)

| # | المرحلة | الملف | النتيجة |
|---|---------|-------|---------|
| 1 | فحص شكل الرسالة | `validator.validate_raw` | رسالة بلا `source` → Dead Letter |
| 2 | التوحيد | `normalizer.normalize` | أي مصدر → `CanonicalEvent` |
| 3 | التحقّق (+ LAB_MODE) | `validator.validate_event` | رمي أي قيمة غير صالحة أو غير lab-safe |
| 4 | منع التكرار | `dedup.Deduplicator` | بصمة SHA-256، TTL 30 يوم |
| 5 | الإغناء | `enrichment.enrich` | tags، سياق، تعديل الثقة |
| 6 | الخطورة | `risk_engine.RiskEngine` | score 0-100 + level + سبب كل نقطة |
| 7 | التخزين | `storage.Storage` | Mongo + MinIO |
| 8 | النشر | `producer.Producer` | إلى exchange الـ Connector |

## معادلة الخطورة

```
score = (وزن الـ severity + مكافأة مطابقة الأصول + معدّلات الـ tags) × عامل الثقة
```

- severity: info 0 · low 20 · medium 45 · high 70 · critical 90
- مطابقة أصل: domain/IP +40، إيميل +35، CVE +30، brand/keyword +25
- عامل الثقة: `0.6 + 0.4 × (confidence/100)`
- أي حدث بيلمس أصل مراقَب ما بينزل تحت 40
- المستويات: ≥85 critical · ≥65 high · ≥40 medium · ≥15 low

الأصول بـ `config/assets.json` (مربوط volume، بتعدّلو وبتعمل restart بدون build).
هو اللي بيحوّل الـ severity (بشاعة الحدث بالمطلق) لـ risk (بشاعتو علينا).

## إضافة مصدر جديد

ملف واحد بس — `normalizer.py`:

```python
@register("my_new_source")
def normalize_my_source(raw: dict) -> CanonicalEvent:
    event = CanonicalEvent(source="my_new_source", event_type="data_leak")
    event.severity = "high"
    event.observed_at = parse_timestamp(raw.get("date"))
    event.title = raw.get("headline", "")
    event.description = raw.get("body", "")
    event.add_observable("domain", raw.get("target"))
    extract_observables(event, event.description)
    return event
```

أي مصدر بلا `@register` بيشتغل بالـ generic normalizer وبينتاشر `unmapped-source`.
المصادر الجاهزة: `leakradar`, `ahmia`, `torbot`, `ransomwatch`, `paste`.

## الـ Canonical Schema

```json
{
  "id": "uuid", "schema_version": "1.0",
  "source": "leakradar", "event_type": "credential_leak",
  "title": "...", "description": "...", "url": "...",
  "observables": [{"type": "email", "value": "ceo@corp.example.com", "valid": true}],
  "tags": ["credential-leak", "asset-match", "risk:critical"],
  "severity": "high", "confidence": 90,
  "observed_at": "...", "ingested_at": "...", "processed_at": "...",
  "risk": {"score": 100, "level": "critical", "matched_assets": [], "reasons": []},
  "dedup_hash": "sha256...", "raw_ref": "s3://raw-data/...",
  "validation_errors": [], "meta": {}
}
```

هاد العقد بين الـ Pipeline والـ Connector.

## قرارات تشغيلية

- **ما بيوقف بسبب التخزين**: وقع Mongo أو MinIO → تحذير وبيكمّل، والـ dedup
  بيرجع لذاكرة LRU داخلية.
- **Manual ack**: الرسالة بتنشال من الطابور بعد ما تخلص معالجة.
- **Dead Letter**: كل رسالة بايظة بتروح `pipeline.dead` مع سببها.
- **النسخة الخام بتنحفظ قبل المعالجة** → فيك تعيد المعالجة بعد ما تغيّر القواعد.
- **الإغناء offline بالكامل** — ما في API بالمسار الساخن. hook جاهز
  `enrichment.enrich_external` لمّا تجي تضيف VirusTotal/AbuseIPDB (خلّيه worker
  منفصل مع cache و rate limit).
- **non-root** داخل الكونتينر (uid 10001).

## الملفات

```
pipeline/
├── Dockerfile               (قديم) صورة الـ seeder — ما تغيّرت
├── requirements.txt         (قديم) تبع الـ seeder — ما تغيّرت
├── generate.py / process.py / seed.py / opencti_seed.py   (قديم) بيئة اختبار
│
├── Dockerfile.service       ← صورة الخدمة الجديدة
├── requirements.service.txt ← pika · pymongo · minio
├── .env.example             كل متغيّرات البيئة (الـ compose بيعطي defaults)
├── app/
│   ├── main.py              نقطة الدخول + EventProcessor
│   ├── config.py            الإعدادات من البيئة (+ LAB_MODE)
│   ├── consumer.py          استهلاك RabbitMQ (ack يدوي + إعادة اتصال)
│   ├── producer.py          نشر للـ Connector + Dead Letter
│   ├── schema.py            Canonical Schema
│   ├── normalizer.py        مصادر → الـ schema  ← الملف الوحيد لإضافة مصدر
│   ├── validator.py         تحقّق + قاعدة LAB_MODE
│   ├── dedup.py             بصمة SHA-256 + TTL
│   ├── enrichment.py        tags وسياق
│   ├── risk_engine.py       الخطورة على الأصول
│   ├── storage.py           MongoDB + MinIO
│   └── logger.py            لوغ JSON
├── config/assets.json       الأصول المراقَبة
├── tests/test_pipeline.py   33 اختبار
└── tools/
    ├── run_local_demo.py    تشغيل كامل بدون بنية تحتية
    └── send_test_event.py   إرسال عيّنات (من جوا الكونتينر)
```

## الخطوة الجاية

الـ **Connector**: يستهلك من `osint.processed`، يحوّل `observables` لـ STIX 2.1
(Indicator / Observed-Data / Report) ويبعت لـ OpenCTI عبر `pycti` باستعمال
`OPENCTI_ADMIN_TOKEN` الموجود بالـ `.env`.
