# خريطة مشروع OSINT Threat Platform وتحديث الحالة

> آخر تحديث: 2026-09-27 (مراجعة ثانية — تصحيح مسار فك القفل وإضافة حاجزَي التوجيه)
>
> هذا الملف يشرح بنية المشروع ومسار البيانات وما تم التحقق منه فعلياً، ثم يسجل الأعمال المتبقية.

## 1. المسار الكامل

```text
مصدر خارجي
  -> Collector خاص بالمصدر
  -> RabbitMQ Exchange: osint.collected
  -> Queue: pipeline.in
  -> Pipeline: validate / normalize / extract / dedup / risk
  -> MongoDB + MinIO
  -> RabbitMQ Exchange: osint.processed
  -> Queue: connector.in
  -> Connector: Canonical Event -> STIX 2.1
  -> OpenCTI
```

مسار فك القفل منفصل عن السحب المجاني:

```text
OpenCTI: unlock-approved
  -> leakradar-approval
  -> LeakRadar unlock API
  -> collected.unlocked
  -> Pipeline
  -> تحديث الحدث والتقرير في OpenCTI
```

## 2. Exchange وQueue في RabbitMQ

هذه أسماء محطات داخل RabbitMQ وليست مجلدات على القرص.

- **Exchange**: موزّع رسائل يقرر إلى أي Queue تذهب الرسالة.
- **Queue**: طابور مؤقت تنتظر فيه الرسائل حتى تقرأها الخدمة.
- **Routing key**: عنوان الرسالة المستخدم للتوجيه.
- **Binding**: قاعدة تربط Exchange مع Queue.
- **Consumer**: الخدمة التي تقرأ من Queue.

في المشروع:

```text
Collector
  -> Exchange osint.collected
  -> collected.leak / collected.search / collected.backfill / collected.unlocked
  -> Queue pipeline.in
  -> pipeline-service
```

```text
pipeline-service
  -> Exchange osint.processed
  -> processed.event.<source>.<risk>
  -> Queue connector.in
  -> connector-service
```

الـPipeline مربوط بالقاعدة `collected.#`، لذلك كل routing key يبدأ بـ`collected.` يصل إلى `pipeline.in`.

### العطل الذي تم إصلاحه

كان الـCollector يرسل بمفاتيح مثل `leakradar.leak` بينما الـPipeline ينتظر `collected.#`. RabbitMQ قبل النشر، لكن لم يجد Binding مطابقاً، فاختفت الرسائل بدون وصولها إلى Queue. تم تغيير المفاتيح إلى `collected.*`.

**لماذا كان صامتاً تماماً:** Topic Exchange **لا يفشل** على رسالة غير قابلة للتوجيه. `basic_publish` ينجح، و`publish()` يعيد `True`، ولا شيء يُسجَّل. الكونتينر سليم واللوغ نظيف والرسالة مرمية.

### العطل نفسه كان لا يزال حياً في مسار فك القفل — 2026-09-27

`collectors/leakradar/approval_watcher.py` كان لا يزال ينشر بـ`leakradar.unlocked` بعد إصلاح الـCollector؛ لم يكن مشمولاً بالإصلاح. ما كان سيحدث لو صُرفت نقطة فعلاً:

1. النقطة تُخصم من الحساب — مال حقيقي.
2. LeakRadar يكشف كلمة المرور.
3. الرسالة تُنشَر وتُرمى بصمت.
4. الحدث في OpenCTI لا يُحدَّث أبداً، والوسم لا يصبح `unlock-done`.

أي **صرف مقابل لا شيء، دون أي أثر في اللوغ**. أُصلح إلى `collected.unlocked`.

> ملاحظة: القسم 6 في نسخة سابقة من هذا الملف كان يقول إن المسار يستخدم `collected.unlocked` — كان ذلك وصفاً للتصميم المقصود، لا للكود الفعلي. الكود كان يقول شيئاً آخر.

### الحماية الآن — حاجز يمنع تكرار هذا الصنف

لا شيء من الاختبارات السابقة كان يستطيع رؤية هذا: اختبارات الوحدة تنادي `publish()` عبر fake، وفحص التكامل يتأكد أن الكونتينر يعمل، وحتى تشغيل رسالة حقيقية عبر الصورتين (`preview_messages.py | replay_message.py`) **يتجاوز RabbitMQ تماماً** فيبقى أخضر.

| الحاجز | الموقع | ماذا يفعل |
|---|---|---|
| `TestRoutingKeysCanActuallyReachThePipeline` | `collectors/tests/` | يفحص **مصدر** كل ملف في `collectors/` ويرفض أي `routing_key` لا يبدأ بـ`collected.` — فيلتقط أيضاً أي ناشر يُضاف مستقبلاً |
| `TestPublishedKeysReachTheConnector` | `pipeline/tests/` | يبني المفتاح بالـProducer **الحقيقي** لكل risk band ويطابقه على `processed.event.#`، لأن المفتاح يُبنى في وقت التشغيل من المصدر ومستوى التقييم |
| القسم 10 في `verify_wiring.ps1` | تشغيل حقيقي | يتحقق من الـBindings الحيّة، ومن أن كل Queue لها Consumer، ثم يشغّل الحاجزين **داخل الصورتين** لا على القرص |

الحاجزان مُثبَت أنهما **يفشلان** عند إرجاع العطل — حاجز ينجح دائماً لا يحمي شيئاً.

الـExchange لا يحفظ الرسائل بشكل دائم؛ الـQueue يحتفظ بها مؤقتاً. التخزين الدائم في MongoDB وMinIO وOpenCTI.

## 3. LeakRadar Collector

الملفات الأساسية:

```text
collectors/leakradar/client.py
collectors/leakradar/collector.py
collectors/leakradar/assets.py
collectors/leakradar/approval_watcher.py
```

الـCollector:

1. يقرأ `notification_runs` و`notification_runs/<id>/items` من LeakRadar.
2. يقرأ المراقبات من `/notifications`.
3. يربط `notification_id` بالقيمة المراقبة مثل domain أو IP.
4. يرسل السجل إلى `osint.collected`.
5. يحفظ أرقام التشغيلات التي أرسلها كي لا يكررها.

هذا المسار مجاني ولا يستدعي API فك القفل.

### أشكال LeakRadar

سجل credential قد يحمل URL وusername وpassword_strength وcategory. أما `raw_files` فيحمل غالباً `container_id` و`entry_path` و`seq` و`ingested_at`. هذا يعني أن الأصل المراقب ظهر داخل ملف أو أرشيف، وليس أن كلمة مرور كاملة وصلت.

## 4. Pipeline

الملفات الأساسية:

```text
pipeline/app/main.py
pipeline/app/schema.py
pipeline/app/normalizers/leakradar.py
pipeline/app/extractors/
pipeline/app/redaction.py
pipeline/app/risk_engine.py
pipeline/app/storage.py
pipeline/app/producer.py
```

عند وصول الرسالة إلى `pipeline.in`:

1. Validate لشكل الرسالة الخام.
2. Normalize إلى `CanonicalEvent` موحد.
3. Extract لاستخراج domain وIP وemail وhash وURL وCVE من النصوص الحرة.
4. Validate للحدث والـObservables.
5. Dedup لمنع التكرار.
6. Enrichment وإضافة معلومات مساعدة.
7. حساب risk score وrisk level.
8. Redaction لحذف الأسرار قبل الأرشفة.
9. تخزين الحدث في MongoDB والنسخة المنقحة في MinIO.
10. نشر الحدث الموحد إلى `osint.processed`.

الـNormalizer هو كود خاص بالمصدر داخل `normalizers/leakradar.py`. مجلد `extractors` مساعد لاستخراج المؤشرات من النص، وليس بديلاً عن الـNormalizer.

### التخزين الآمن

- MongoDB يخزن `CanonicalEvent` وmetadata مثل `has_password` و`password_strength`.
- MinIO يخزن JSON بعد استبدال الحقول الحساسة بـ`[redacted]`.
- OpenCTI لا يستقبل كلمة المرور نفسها.

## 5. Connector وSTIX وOpenCTI

الملفات الأساسية:

```text
connector/app/stix_mapper.py
connector/app/main.py
```

الـConnector يحول الحدث الموحد إلى STIX 2.1:

- `Report`: يمثل الحادثة أو التسريب.
- `Observable`: domain أو IP أو URL أو email أو file hash.
- `Indicator`: مؤشر قابل للتحليل.
- `Relationship`: علاقة بين العناصر.
- Labels: مثل `locked`, `asset-match`, `risk:medium`, `dataset:raw_files`.

العلاقات الحالية:

- Indicator مرتبط بالـObservable بعلاقة `based-on`.
- Report يشير إلى الـIndicators والـObservables الخاصة به.
- الأصول المراقبة يمكن ربطها بمنظمة داخل OpenCTI بعلاقة `related-to`.

## 6. فك القفل

التحكم الحالي يتم عبر وسم OpenCTI، وليس زر مخصصاً:

| الوسم | المعنى |
|---|---|
| `locked` | السجل لم يُفتح |
| `unlock-approved` | موافقة بشرية على صرف نقطة |
| `unlock-done` | تم الفتح أو كان مفتوحاً |
| `unlock-failed` | فشل الفتح |
| `unlock-auto` | فتح تلقائي وفق قاعدة |

المسار:

1. المشغل يضيف `unlock-approved` إلى Report.
2. Approval Watcher يحل Report إلى الحدث في MongoDB.
3. يستخرج `leakradar_id` و`notification_run_id`.
4. يطلب فتح سجل واحد فقط من LeakRadar.
5. يعيد السجل عبر `collected.unlocked` — **أُصلح في 2026-09-27، كان `leakradar.unlocked` وغير قابل للتوجيه** (القسم 2).
6. يعالجه Pipeline من جديد.
7. يحدّث التقرير ويضع `unlock-done`.

**لم يُختبر هذا المسار بصرف حقيقي بعد.** الخطوة 5 كانت مكسورة، فأي تجربة سابقة كانت ستخسر النقطة بصمت. الآن أصبحت التجربة آمنة للمحاولة — لكنها تحتاج موافقتك الصريحة على نقطة واحدة.

الحماية الحالية:

- `LEAKRADAR_DRY_RUN=true` افتراضياً.
- `LEAKRADAR_AUTO_UNLOCK=false`.
- كل موافقة تفتح سجلاً واحداً كحد أقصى.
- Spend Ledger يمنع الدفع مرتين.

## 7. التحقق الفعلي

تم التحقق من DNS وTLS والتوكن والمراقبات. تم إصلاح routing، ثم تنفيذ Backfill آمن لـ20 notification runs:

```text
published = 65
withheld = 0
already_seen = 0
```

الـPipeline عالج الرسائل بدون `dead_lettered` جديدة، والـConnector أرسلها إلى OpenCTI. آخر فحص أظهر:

```text
COUNT reports 126
COUNT indicators 155
COUNT observables 155
```

هذه أعداد إجمالية في OpenCTI وليست كلها من Backfill وحده.

## 8. التنبيهات

المراقبات موجودة والـCollector يسحب التشغيلات، لكن قناة Push مثل Telegram أو Email أو Webhook ليست مفعلة حالياً.

المطلوب:

1. اختيار قناة الإشعار.
2. إرسال إشعار عند تطابق domain أو IP مراقب.
3. وضع score وrisk level ورابط OpenCTI.
4. منع تكرار الإشعار عند إعادة التسليم.
5. إبقاء كلمات المرور خارج الإشعار.

التصميم المقترح Notifier اختياري داخل Pipeline، لا يوقف النظام إذا لم تكن القناة مضبوطة.

## 9. NiFi وKibana

### Apache NiFi

NiFi موجود ضمن `core` ويستخدم الـflows في `nifi/flows`. وضعه الحالي مرتبط بالـMock والبيانات التجريبية القديمة. مسار LeakRadar لا يمر عبر NiFi؛ يذهب مباشرة إلى RabbitMQ ثم Pipeline.

العنوان:

```text
https://127.0.0.1:8445/nifi
```

### Kibana

Kibana وElasticsearch موجودان ضمن `core`، لكن Pipeline لا يكتب أحداث LeakRadar إلى Elasticsearch حالياً. لذلك تعرض Kibana بيانات Seeder أو بيانات تجريبية، وليس التسريبات الحية الموجودة في OpenCTI.

العنوان:

```text
http://127.0.0.1:5601
```

المطلوب لاحقاً: Consumer يقرأ `osint.processed`، يكتب index للأحداث، ثم Dashboard حسب domain وIP وrisk والزمن.

## 10. الأعمال المتبقية

### أ. إنهاء LeakRadar

- ✅ **تصحيح routing key في مسار فك القفل** — 2026-09-27، مع حاجزين يمنعان التكرار.
- تثبيت مزامنة الأصول داخل OpenCTI.
- جعل إنشاء منظمة الأصول والعلاقات idempotent حتى لا تتكرر.
- إضافة Notifier اختياري.
- تجربة فك قفل حقيقية لسجل واحد فقط بعد موافقة صريحة — **صارت آمنة الآن، لم تكن كذلك قبل الإصلاح**.
- التحقق من `unlock-done` وتحديث الحدث.

### ب. العلاقات

- كل domain وIP مراقب يمثل Observable.
- Observables ترتبط بمنظمة الأصول.
- Report يرتبط بالـObservables والـIndicators الخاصة به.
- من أي domain أو IP يمكن رؤية التقارير التي ذكرته.

### ج. Kibana

- ربط `osint.processed` بـElasticsearch.
- إنشاء index وDashboard للأحداث الحية.

### د. NiFi

- إبقاؤه لمسار البيانات التجريبية حالياً.
- عدم تمرير نفس حدث LeakRadar عبر NiFi وPipeline معاً قبل وجود dedup واضح.

## 11. أوامر الفحص

```powershell
.\scripts\start.ps1 leak
docker exec osint-lab-leakradar-collector-1 python tools/check_access.py --runs
docker exec osint-lab-rabbitmq-1 rabbitmqctl list_queues name messages consumers
docker exec osint-lab-rabbitmq-1 rabbitmqctl list_bindings source_name destination_name routing_key
docker exec osint-lab-connector-service-1 python tools/platform_status.py
docker exec osint-lab-connector-service-1 python tools/find_in_opencti.py "syriantec.com" --wait 30
docker logs osint-lab-pipeline-service-1 --tail 30
docker logs osint-lab-connector-service-1 --tail 30
```

الفحص الشامل — يشغّل كل ما سبق ويقارن الصور بالقرص والـBindings الحيّة بمفاتيح
النشر داخل الصور:

```powershell
.\scripts\verify_wiring.ps1
```

الأدوات التي تفحص المسار بلا نشر وبلا صرف نقاط:

```powershell
docker exec osint-lab-leakradar-collector-1 python tools/inspect_run.py --full
docker exec osint-lab-leakradar-collector-1 python tools/preview_messages.py
docker exec osint-lab-pipeline-service-1 python tools/replay_message.py --sample raw_files
docker exec osint-lab-pipeline-service-1 python tools/inspect_dead.py

# السلسلة كاملة عبر الصورتين (تفحص توافق الأشكال، لا التوجيه - القسم 10 يفحص التوجيه)
docker exec osint-lab-leakradar-collector-1 python tools/preview_messages.py --json |
  docker exec -i osint-lab-pipeline-service-1 python tools/replay_message.py -
```

لا تحذف `leakradar-state` أثناء التشخيص؛ يحتوي على سجل التشغيلات المشاهدة وسجل الصرف.

## 12. قاموس سريع

| المصطلح | المعنى |
|---|---|
| Collector | خدمة تسحب البيانات من مصدر |
| Exchange | موزع رسائل في RabbitMQ |
| Queue | طابور مؤقت للرسائل |
| Routing key | عنوان التوجيه |
| Pipeline | المعالجة والتوحيد والتقييم والتخزين |
| Normalizer | تحويل شكل المصدر إلى CanonicalEvent |
| Extractor | استخراج مؤشرات من النص |
| CanonicalEvent | الشكل الداخلي الموحد |
| Observable | قيمة تقنية مثل domain أو IP |
| Indicator | مؤشر STIX قابل للتحليل |
| Report | تقرير الحادثة في OpenCTI |
| Connector | تحويل الحدث إلى STIX وإرساله إلى OpenCTI |
| MinIO | Object Storage |
| MongoDB | تخزين الأحداث وdedup |

## 13. قواعد مهمة

1. لا تضع Tokens أو كلمات مرور في Git أو المحادثة.
2. لا تفعل فك القفل الحقيقي قبل التأكد من خصم النقطة.
3. لا تفعل Auto Unlock حالياً.
4. لا تحذف Volumes أثناء التشخيص.
5. استخدم `scripts/start.ps1` مع ملفات Compose المتعددة.
6. أي مصدر جديد يحتاج Collector وNormalizer خاصين به، بينما Pipeline وConnector مشتركان.
7. أي تعديل على RabbitMQ يجب أن يراجع Exchange وQueue وBinding وrouting key معاً.
8. **أي ناشر جديد إلى `osint.collected` يجب أن يبدأ مفتاحه بـ`collected.`** — الحاجز في `collectors/tests/` سيرفض غير ذلك، لأن RabbitMQ لن يرفضه.
9. عند إصلاح عطل في ملف، ابحث عن **نفس النمط في بقية الملفات** قبل إغلاقه. عطل الـrouting أُصلح في `collector.py` وبقي حياً في `approval_watcher.py` أسبوعاً.

