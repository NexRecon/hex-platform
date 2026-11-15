# OpenCTI Connector

بياخد الأحداث المعالجة من الـ Pipeline، بيحوّلها STIX 2.1، وبيحطّها بـ OpenCTI.

```
Pipeline ──▶ RabbitMQ (osint.processed) ──▶ [ connector ] ──▶ OpenCTI worker ──▶ OpenCTI
```

هو **connector مسجّل** بـ OpenCTI (مش كتابة مباشرة على الـ API): بيظهر بصفحة
Data ▸ Connectors، وبيبعت الـ bundles لطابور الـ worker اللي بيتكفّل بالإدخال
والدمج وإعادة المحاولة.

---

## التحويل — شو بيصير كل شي

| عنا | بـ OpenCTI |
|---|---|
| `observables[]` | Observable (IPv4-Addr، Domain-Name، Email-Addr، Url، StixFile، User-Account، Cryptocurrency-Wallet) |
| نفس المؤشر | Indicator مع STIX pattern، مربوط بعلاقة `based-on` بالـ Observable |
| `cve` | **Vulnerability** (مش Indicator — الثغرة مو مؤشر اختراق) |
| الحدث نفسه | Report بيلمّ كل الكائنات مع بعض |
| `source` | Identity (organization) — كاتب كل الكائنات |
| `tags` | Labels |
| `risk.score` | `x_opencti_score` — عمود الـ score بالواجهة |
| `confidence` | confidence |
| `risk.reasons` | وصف الـ Report — المحلّل بيشوف **ليش** الحدث أخد هالدرجة |
| `validation_errors` | بتنضاف لوصف الـ Report — شو انرمى وليش |
| `url` · `raw_ref` · `id` | External References — رابط المصدر، النسخة الخام بـ MinIO، ورقم الحدث بالمونغو |

### معرّفات ثابتة (مهم)

الـ IDs بتتولّد بـ `pycti.*.generate_id()`، يعني نفس الحدث لو انبعت مرتين
بيحدّث نفس الكيان بـ OpenCTI مش بيعمل نسخة تانية. في اختبار بيحرس هالسلوك.

---

## التجربة بدون OpenCTI

الأسهل والأضمن — جوا الكونتينر. `--no-deps` بيمنع تشغيل OpenCTI و RabbitMQ،
والاختبارات ما بتحتاجهن:

```powershell
docker compose @c build connector-service
docker compose @c run --rm --no-deps connector-service python tests/test_connector.py
docker compose @c run --rm --no-deps connector-service python tools/preview_bundle.py
docker compose @c run --rm --no-deps connector-service python tools/preview_bundle.py --full
```

**محليًا على ويندوز:** `pip install pycti==6.2.18` بيفشل على بايثون 3.13+
لأن `pydantic 2.8.2` المثبّتة عليها ما إلها wheel جاهز، فبيحاول يبنيها بـ Rust
وبدّو Visual Studio Build Tools. الحل — ثبّتها بلا تبعياتها وخلّي pip يختار
النسخ المناسبة لنسخة بايثون عندك:

```powershell
pip install "pycti==6.2.18" --no-deps
pip install stix2 pydantic requests pyyaml datefinder deprecation cachetools `
            simplejson "python-json-logger<3" opentelemetry-api opentelemetry-sdk `
            prometheus-client filigran-sseclient pika python-magic-bin

cd connector
python tools/preview_bundle.py            # شوف شو بيطلع من حدث نموذجي
python tools/preview_bundle.py --full     # الـ bundle كامل JSON
python tests/test_connector.py            # 24 اختبار
```

الـ pin الدقيق إلزامي **جوا الكونتينر** (لازم يطابق نسخة المنصّة)، بس للتجربة
المحلية للمحوّل ما إلو لزوم: pycti بيستعمل `TypeAdapter` من pydantic وهي ثابتة
عبر كل 2.x.

بتقدر كمان تمرّر حدث حقيقي من المونغو:
```powershell
python tools/preview_bundle.py my_event.json
```

## التشغيل

**قبل أي شي** — لازم يكون بالـ `.env`:
```
CONNECTOR_PIPELINE_ID=<أي UUID>
```
تولّدو: `[guid]::NewGuid()`

```powershell
cd F:\osint-lab\osint-threat-platform
$c = @("-f","docker-compose.yml","-f","compose/docker-compose.ti.yml",
       "-f","compose/docker-compose.pipeline.yml","-f","compose/docker-compose.connector.yml")

docker compose @c up -d --build connector-service
docker compose @c logs -f connector-service
```

**علامات النجاح بالـ logs:**
- `connector starting`
- `registered with opencti` مع `connector_id`
- `waiting for processed events`

وبواجهة OpenCTI: **Data ▸ Connectors** لازم يظهر **OSINT Pipeline**.

## التجربة الكاملة من أول السلسلة لآخرها

```powershell
# ابعت أحداث من داخل الـ pipeline
docker compose @c exec pipeline-service python tools/send_test_event.py

# راقب الاتنين
docker compose @c logs --tail 30 pipeline-service
docker compose @c logs --tail 30 connector-service
```

بتشوف بالـ connector سطر `event sent to opencti` لكل حدث، وبعدها بواجهة
OpenCTI بصفحة **Analyses ▸ Reports** بتلاقي التقارير، وبـ **Observations ▸
Indicators** المؤشرات.

> **ملاحظة:** الأحداث اللي بعتّها **قبل** ما يشتغل الـ connector أول مرة راحت،
> لأن الـ exchange ما كان عندو طابور مربوط. من بعد أول تشغيل، الطابور
> `connector.in` بيصير موجود ودائم، وبيجمّع الأحداث حتى لو الـ connector طافي.

---

## الإعدادات

| المتغيّر | الافتراضي | الوظيفة |
|---|---|---|
| `CONNECTOR_PIPELINE_ID` | — (إلزامي) | معرّف الـ connector عند OpenCTI |
| `CONNECTOR_TLP` | `amber` | تصنيف المشاركة: clear · green · amber · red |
| `CONNECTOR_MIN_RISK` | `0` | تجاهل أي حدث درجتو أقل من كذا |
| `CONNECTOR_IN_ROUTING_KEY` | `processed.event.#` | `processed.event.*.critical` = الحرجة بس |
| `CONNECTOR_CREATE_INDICATORS` | `true` | `false` = Observables بلا Indicators |
| `CONNECTOR_TRACK_WORK` | `true` | إدخال مرئي بواجهة OpenCTI لكل حدث — طفّيه لما يزيد الحجم |
| `CONNECTOR_UPDATE_EXISTING` | `true` | تحديث الكيانات الموجودة بدل تجاهلها |

## سلوك الأخطاء

| الحالة | التصرّف |
|---|---|
| OpenCTI واقع | الرسالة بترجع للطابور وبتتعاد — ما بتضيع |
| حدث ما بينقدر ينحوّل | بيروح `osint.dead` مع السبب |
| رسالة مو JSON | بتنرمى (ما في فايدة من إعادة المحاولة) |
| حدث بلا مؤشرات | بينبعت Report لحالو — Report بلا `object_refs` غير صالح بـ STIX فبنحطّ الـ Identity كأرضية |
| حدث تحت عتبة الخطورة | بينعدّ `skipped_low_risk` وبينعمللو ack — مو خطأ |

## نقطة نسخة مهمة

`pycti` **لازم** تطابق نسخة منصّة OpenCTI. عندك `OPENCTI_VERSION=6.2.18`،
فالـ `requirements.txt` مثبّت على `pycti==6.2.18`. لما تحدّث OpenCTI، حدّث
هالسطر كمان وإلا التسجيل بيفشل.

## الملفات

```
connector/
├── Dockerfile
├── requirements.txt          pycti==6.2.18 · pika
├── README.md
├── app/
│   ├── main.py               نقطة الدخول + EventForwarder (منطق الإرسال)
│   ├── config.py             الإعدادات من البيئة
│   ├── consumer.py           استهلاك osint.processed (ack يدوي + إعادة اتصال)
│   ├── stix_mapper.py        ← قلب الشغل: Canonical → STIX 2.1
│   └── logger.py             لوغ JSON
├── tests/test_connector.py   24 اختبار (بلا OpenCTI ولا RabbitMQ)
└── tools/preview_bundle.py   شوف الـ STIX قبل ما ترفع شي
```

## الخطوة الجاية

**Collector حقيقي** — آخر قطعة ناقصة. أول ما يصير في شي بيبعت على
`osint.collected`، السلسلة بتشتغل لحالها من المصدر لـ OpenCTI.
