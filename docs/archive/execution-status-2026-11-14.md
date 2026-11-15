# تقرير حالة التنفيذ: منصة OSINT Threat Intelligence

تاريخ التقرير: 2026-11-14. آخر فحص حي للخدمات كان في 2026-11-11. عند كتابة هذا التقرير كان Docker Desktop متوقفاً، فالمنصة غير مشغَّلة حالياً (التشغيل في القسم 7).

## 1. الخلاصة

| البند | الحالة |
|---|---|
| دمج النسخة الاحتياطية مع المشروع المحلي | تم، ومُودَع في git (`b3d50bf` ثم `04f9955`) |
| تشغيل المنصة على بيانات Docker | تم وتم التحقق منه |
| اختبارات الوحدة | 140 نجحت |
| اختبارات end-to-end | 20 نجحت (منها MISP) |
| تتبّع مؤشر اصطناعي عبر 7 مراحل | تم |
| إعادة التشغيل مع بقاء البيانات | تم التحقق منه |
| نسخة احتياطية باردة + تحقق | تمت: 35 volume، 4,143.5 MB، 0 فشل |
| استعادة بيانات النسخة الاحتياطية الأصلية | **جزئية** (الأرشيف مقطوع) |
| عرض الواجهات في المتصفح | **جزئي** (يحتاج تسجيل دخولك) |
| **الجاهزية العامة** | **جاهز مع ملاحظات** |

## 2. ما جرى بالترتيب

1. **فحص النسخة الاحتياطية.** `project-files.zip` تالف: نحو 574 MB من 814 MB بيانات حقيقية والباقي أصفار، ومفهرس الأرشيف مفقود. استرجعتُ 460 ملفاً بقراءة رؤوس الملفات يدوياً.
2. **المقارنة.** المشروعان تفرّعا من الإيداع `859c937`. عندك 43 إيداعاً جديداً (alerting وingestion وseaweed وrss)، وعند النسخة الاحتياطية إيداع واحد و109 ملفات غير محفوظة (leakradar وgeography وreporting وcompat).
3. **الدمج.** دمج ثلاثي في نسخة منفصلة، 6 تعارضات حُلّت. استُعيد 26 ملفاً سقطت بسبب الأرشيف المقطوع من آخر إيداع في النسخة الاحتياطية. ثم نُقل المشروع المدمج إلى `osint-migration-20261011\project\osint-threat-platform` وبقيت نسختك القديمة في `osint-threat-platform.pre-merge`.
4. **بيانات Docker.** أخذتُ نسخة أمان من volumes جهازك (352 MB) ثم استعدتُ ما أمكن من `docker-volumes.tar.gz`. الأرشيف مقطوع أيضاً، فالاستعادة جزئية. بيانات MinIO القديمة في `bk_minio_data` لأن SeaweedFS لا يقرؤها.
5. **تثبيت التخزين والتشغيل.** SeaweedFS بدل MinIO في كل الأوضاع عبر `scripts/stack-files.ps1`.
6. **تشغيل المنصة واختبارها وإصلاح الأعطال** (القسم 5).
7. **النسخة الاحتياطية، ثم الإيداع** `04f9955`.

## 3. حالة كل خدمة (آخر تحقق 2026-11-11)

| الخدمة | الحالة | ملاحظة |
|---|---|---|
| SeaweedFS (`minio:9000`) | سليم | دخول مصادق، 6 buckets، مرتبط بـ`127.0.0.1` |
| Elasticsearch / MongoDB / Redis | سليم | ES حالته green |
| Kibana | سليم | لوحة `TI Lab · Threat Indicators` موجودة |
| NiFi 2.12 | سليم | 14 معالجاً RUNNING، 21 اتصالاً، 0 في الطوابير |
| collectors / alerter | سليم | collector الـmock فقط مفعّل |
| MISP 2.5.45 + publisher | سليم | 28 حدثاً من lab feed |
| OpenCTI 6.2.18 + worker + موصل MISP | سليم | 1,104,938 كائن STIX |
| Wazuh 4.14.8 | سليم | الوكيل `001 osint-lab-host` نشط |

## 4. مسار المؤشر الاصطناعي

المؤشر `trace-0b93113a.verify-trace.example`، والدفعة `trace-20261111T075525Z-dc2dd070`:

1. collector ثم gateway: accepted=1 rejected=0
2. كائن في SeaweedFS: `raw-data/raw/trace/2026/11/11/…json`
3. NiFi ثم MongoDB `ingest_events`: خلال 7 ثوانٍ
4. NiFi ثم Elasticsearch `ti-observables`: مع `threat_actor` و`malware`
5. تنبيه `watchlist` بدرجة high: خلال 33 ثانية
6. publisher ثم MISP: event 28، مع الوسوم `LAB-APT-01` و`lab:synthetic` و`tlp:clear`
7. موصل MISP ثم OpenCTI: `Domain-Name` و`Indicator` و`Malware LAB-MALWARE-Xeno` داخل تقرير الحدث

بقي المؤشر موجوداً في المخازن الستة بعد إيقاف كامل وإعادة تشغيل، وبعد النسخة الاحتياطية.

## 5. الأعطال التي وُجدت وأُصلحت

| العطل | السبب الجذري | الإصلاح |
|---|---|---|
| 18 اختبار e2e فشلت | فهرسا `ti-observables` و`ti-alerts` المستعادان بحقول أقل من القالب الحالي، و`dynamic: strict` يرفض الوثائق | `elasticsearch/sync_mappings.py` يضيف الحقول الناقصة فقط |
| `start.ps1` يطلب صور MinIO المحذوفة | السكربت لا يستخدم SeaweedFS | `scripts/stack-files.ps1` يوحّد قوائم ملفات compose |
| `ti` و`sync` بلا صورة OpenCTI | النسخة الاحتياطية نقلت الصورة إلى ملف geography | إضافة الملف تلقائياً |
| OpenCTI يخرج بـ"RabbitMQ seems down" | RabbitMQ 4.3 مع OpenCTI 6.2.18 | `RABBITMQ_VERSION=3.13-management` في `.env` |
| موصل MISP ينهار بعد أول تشغيل | إصدار 6.2.18 يقرأ `MISP_INTERVAL` لا `CONNECTOR_DURATION_PERIOD` | إضافة `MISP_INTERVAL=5` |
| OpenCTI لا يعود بعد `backup.ps1 -Cold` | `docker start` يتجاهل `depends_on`، والتطبيقات `restart: "no"` | إعادة التشغيل على موجات مع انتظار الصحة |

## 6. ما لم يكتمل

1. **استعادة البيانات الأصلية.** `docker-volumes.tar.gz` و`project-files.zip` وصلا مقطوعين. بعض بيانات `es_data` وRedis ناقصة، ولا أعرف ما فُقد. الحل: إعادة نسخهما من جهاز الزميل.
2. **الواجهات في المتصفح.** Kibana وOpenCTI: صفحة الدخول فقط، ولم أدخل كلمات المرور. NiFi وMISP وWazuh بشهادات ذاتية التوقيع والمتصفح المدمج يرفضها، فتحققتُ منها عبر API. محتوى لوحات Kibana لم يُعرض.
3. **إصدار OpenCTI.** المنصة على 6.2.18 (إصدار النسخة الاحتياطية)، و`.env` جهازك القديم يحدد 7.260921.0. قرار معماري لك.
4. **مرحلة LeakRadar.** لم تُشغَّل: `.env` فيه مفتاح حقيقي و`LEAKRADAR_DRY_RUN=false` و`NOTIFY_DRY_RUN=false`.
5. **`LAB_MODE=false` في `.env`** يؤثر على `pipeline-service` (مرحلة `full`)، ولم تُشغَّل.
6. **الأسرار.** لم تُدوَّر أي كلمة مرور أو مفتاح. كلمة مرور Wazuh الافتراضية مكتوبة في ملف compose، ويُنصح بتدويرها.
7. **gstack.** استُخدم موجّه `/gstack` فقط، وخطوة `verify` لم تعمل لأن المستودع بلا `origin`. نُفّذت الفحوص المكافئة يدوياً.
8. **git.** لا يوجد remote، فلم يُدفع شيء. `graphify-out/` غير متتبَّع.

## 7. التشغيل (تحقق منها في 2026-11-11)

```powershell
# شغّل Docker Desktop أولاً، ثم:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start.ps1 sync
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\wazuh_up.ps1 -KeepOthers
```

- `python nifi/build_flow.py` و`python elasticsearch/sync_mappings.py` لازمان فقط عند حجم NiFi جديد أو فهارس قديمة.
- لا تضف `--remove-orphans` إلى أوامر `docker compose`.
- ملف `.env` والمجلد `backups\` سريان، فلا يُرفعان إلى أي رابط عام.

## 8. الخطوات المقترحة

1. إعادة نسخ `project-files.zip` و`docker-volumes.tar.gz` من الجهاز الأصلي، ثم استعادتها.
2. تسجيل الدخول إلى Kibana وOpenCTI لعرض اللوحات.
3. قرار إصدار OpenCTI (6.2.18 أم 7).
4. تدوير كلمات المرور والمفاتيح، وقرار تشغيل LeakRadar بوضع dry-run.
5. إضافة remote لـgit، ثم تشغيل `/gstack verify` و`/review`.
