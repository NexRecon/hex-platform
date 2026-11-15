# LeakRadar

> ### ⚠️ مصدر هذا التوثيق
>
> **محقَّق من المواصفة الرسمية** (`openapi.json` — LeakRadar.io API 1.0.0، قدّمها
> صاحب الحساب): أسماء الحقول، المسارات (endpoints)، آلية المصادقة، وشكل السجل.
>
> **محقَّق بالتشغيل**: سلوك الـ normalizer عندنا، الشكل الموحَّد الناتج، قيم
> `severity` و `confidence`, قواعد التحقّق، وسلوك `LAB_MODE`.
>
> **من صاحب الحساب** (لا من المواصفة): أن البحث مجاني، وأن فكّ القفل يصرف نقاطًا
> تتجدّد يوميًا، وأن الكلفة تختلف باختلاف نوع التسريب.
>
> **غير معروف بعد**: حدود الاستدعاء (rate limits)، والكلفة بالنقاط لكل نوع
> تسريب بالأرقام.
>
> ### ما تغيّر — ولماذا يهمّ
>
> النسخة السابقة من هذا الملف كانت **كلها مُختلَقة**: حقول `email` و `breach`
> و `leak_date` لا وجود لها في أي مسار من مسارات LeakRadar. كانت الاختبارات
> تمرّ وهي تتحقّق من شكل غير موجود أصلًا. الجدول أدناه مبنيّ على المواصفة
> الرسمية، والاختبارات أُعيدت كتابتها على الشكل الحقيقي.

## معلومات المصدر

| | |
|---|---|
| **Name** | LeakRadar |
| **Base URL** | `https://api.leakradar.io` |
| **Authentication** | `Authorization: Bearer <token>` (المخطّط `BearerAuth`) |
| **Type** | REST API |
| **Rate limit** | **غير معروف** |
| **الحساسية** | ⚠️ **عالية** — تصل كلمات مرور فعلية بنصّ صريح |
| **الحالة** | Normalizer جاهز ومختبَر · **Collector مبني ومختبَر** (40 اختبارًا) · الحساب مدفوع وفعّال |

## اقتصاد النقاط — الأساس الذي يُبنى عليه الـ Collector

هذه أهم نقطة في الملف كلّه:

| العملية | الكلفة |
|---|---|
| البحث (`/search/...`) | **مجاني** |
| قراءة `/notification_runs` | **مجاني** |
| **فكّ قفل سجل (unlock)** | **نقطة واحدة لكل عنصر** |

ما يعنيه هذا عمليًا: **نعرف عن التسريب قبل أن ندفع مقابله.** المسار
`/notification_runs` يُرجع `notification_value` (القيمة المراقَبة التي طابقت)
و `new_leaks_count` و `dataset` — كلّها قبل فكّ القفل. لذلك:

> **محرّك المخاطر عندنا هو الذي يقرّر أين تُصرف النقاط.**
> السجل المقفول يُسجَّل ويُقيَّم ويصل إلى OpenCTI بدون صرف أي نقطة؛ لا يُفكّ
> القفل إلا إذا استحقّ السجل ذلك. هذا هو سبب وجود الوسم `locked` والمُعدِّل
> `-3` في `risk_engine.py`.

## شكل السجل الحقيقي

نفس الشكل يعود من كل المسارات التي تُرجع تسريبات:

```json
{
  "id": "lr-8f21c3",
  "url": "https://vpn.corp.example.com/login",
  "username": "jdoe@corp.example.com",
  "username_masked": "j***@corp.example.com",
  "password": "Summer2026!",
  "password_strength": 0,
  "unlocked": true,
  "is_email": true,
  "added_at": "2026-01-15T09:22:00Z",
  "status": "new",
  "category": "employees"
}
```

**لا يوجد حقل اسمه `email`.** الحقل `username` هو الذي يحمل العنوان، و
`is_email` هو الذي يقول إن كان عنوان بريد أم اسم مستخدم عادي.

## Field Mapping (محقَّق)

| Source field | Canonical | ملاحظة |
|---|---|---|
| — | `source` | ثابت: `leakradar` |
| `dataset` | `event_type` | `stealer_logs`/`combolist` → `credential_leak`؛ `databases`/`raw_files` → `data_leak`؛ `dark_web` → `forum_post` |
| `url` | `url` + `observables[].url` | **الموقع الذي يفتحه الاعتماد، لا الموقع الذي سُرّب منه** |
| `url` → المضيف | `observables[].domain` | يُستخرج من الـ url — هذا هو الأصل المتأثّر فعليًا |
| `username` | `observables[].email` أو `.username` | يقرّر `is_email` أيّهما |
| `username_masked` | — | **لا يصبح observable**: `j***@x.com` لا يطابق شيئًا ولا يصلح للمحورة؛ يُستخدم في العنوان فقط |
| `email_domain` | `observables[].domain` | في الـ combolists |
| `password` | `meta.has_password` **فقط** | ⚠️ القيمة نفسها **لا تُخزَّن أبدًا** |
| `password_strength` | `meta.password_strength` | 0–4. الضعف مع `unlocked` يرفع الخطورة إلى `critical` |
| `unlocked` | `meta.unlocked` + وسم `unlocked`/`locked` | يرفع الثقة 70 → 85 |
| `is_email` | `meta.is_email` | |
| `added_at` | `observed_at` | |
| `status` | وسم `remediation:<status>` | `new` · `in_progress` · `fixed` · `accepted_risk` |
| `category` | `severity` + وسم `category:<x>` | `employees` → `high`؛ `third_parties`/`customers` → `medium` |
| `id` | `meta.leakradar_id` | |

### لماذا `category` هي الأهمّ

`employees` و `customers` ليسا نفس الحادثة. اعتماد موظّف على VPN الشركة يعني أن
حسابًا داخليًا مفتوح الآن؛ كلمة مرور زبون على متجر عام مخاطرتها أساسًا عليه هو.
لذلك `category` تحدّد الخطورة، ولها مُعدِّلات في `risk_engine.py`
(`employees +12`, `third_parties +2`, `customers -12`) — بدونها كان كل تسريب
يلمس نطاقًا مراقَبًا يخرج بتقييم `critical`، فيضيع الاعتماد الواحد المهمّ بين
خمسمئة سجل زبون.

## الشكل الثاني: `raw_files` — وهو الشكل الموجود فعليًا على حسابك

هذا الجزء مكتوب بعد فحص الحساب الحقيقي بـ `tools/inspect_run.py`، وليس من
المواصفة. النتيجة كانت مفاجئة ومهمّة:

> **الـ 20 `notification_run` كلّها `dataset='raw_files'`** — ولا واحد منها
> `stealer_logs`. أي أنّ كل الخَريطة أعلاه، التي بُنيت للاعتمادات، لا تقرأ
> شيئًا من بياناتك.

### شكل العنصر كما يعود فعلًا

```json
{
  "id": "215414:f3285f9c__150a7b21.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt:4",
  "item_type": "raw",
  "container_id": 215414,
  "entry_path": "f3285f9c__150a7b21.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt",
  "seq": 4,
  "ingested_at": "2026-09-27T04:23:51.822Z"
}
```

وشكل الـ run نفسه:

```json
{ "id": 204997, "dataset": "raw_files", "notification_type": "raw",
  "notification_id": 14919, "notification_value": null,
  "new_leaks_count": 3, "points_spent": 0, "status": "new" }
```

### المشكلة الجوهرية: لا يوجد مؤشّر ولا دليل

انظر إلى العنصر مرّة ثانية: **لا `url`، ولا `username`، ولا IP، ولا أيّ شيء
يذكر أصلًا من أصولك بالاسم.** كل ما يقوله: «النصّ الذي تراقبه موجود في السطر 4
من هذا الملف داخل هذه الحاوية». والـ run نفسه يقول `notification_value: null`.

الرابط الوحيد بين الاكتشاف وأصولك هو `notification_id` — رقم المراقبة. ولمعرفة
ما تراقبه تلك المراقبة يجب سؤال endpoint ثانٍ (`GET /notifications`، مجاني)،
وقيمتها تكون في `filters.q` لا في `value` لأنّ نوعها `raw`.

**لو لم يُحلّ هذا الرقم**، يصل اكتشاف حقيقي عن مُضيفك بلا مؤشّر واحد، فلا يطابق
أيّ أصل، ويُقيَّم كأنّه مشكلة شخص غريب، ثم يُرمى بـ `is_publishable` — وكل سجلّ
في اللوغ أخضر. هذا بالضبط نوع الفشل الصامت الذي تكرّر في هذا المشروع.

### الحلّ: المُجمِّع يحلّ الرقم، والمُطبِّع يرفض ما لم يُحلّ

| المكان | ما يفعله |
|---|---|
| `collector.refresh_monitor_index()` | يبني خريطة `notification_id → القيمة المراقَبة` من `/notifications` (مجاني، كل 15 دقيقة) |
| `collector.resolve_monitored_value(run)` | يجرّب حقل الـ run أولًا، ثمّ الخريطة، ثمّ **تحديثًا قسريًا واحدًا** — لأنّ السبب المعتاد للفوات هو مراقبة أُضيفت للتوّ |
| `collector.poll_once()` | إذا فشل الحلّ: **يحجز الـ run ولا يعلّمه كمقروء**، ويسجّل `error`. لا يُنشَر ولا يُفقد — يُعاد في الدورة القادمة وحده |
| `normalize_raw_file_record()` | إن وصلت رسالة بلا قيمة مراقَبة يرفع `LeakRadarShapeError` — الرسالة تذهب للـ dead letter **مرئية** بدل أن تُسقَط بصمت |

### خَريطة `raw_files`

| Source field | Canonical | ملاحظة |
|---|---|---|
| `notification_value` (يضيفها المُجمِّع) | `observables[].ipv4`/`.domain`/`.email` | **هذا هو المؤشّر الوحيد.** النوع يُقرَّر من القيمة نفسها لا من تسمية المصدر |
| `entry_path` → اسم الملف | `observables[].file_name` | قابل للمحورة: تكرار الاسم نفسه عبر اكتشافات غير مرتبطة هو ما يُعرّف عائلة الـ stealer |
| اسم الملف + مجلّده | `severity` + وسوم | جدول `RAW_FILE_SIGNALS` — انظر أدناه |
| تاريخ في مسار المجلّد | وسمَا `infostealer` + `stealer-log` | `RU_ISlM5_22.09.2026_23-08-31` → دليل أنّه تفريغ جهاز لا تصدير قاعدة بيانات |
| `container_id` · `entry_path` · `seq` | `meta` | يُقرأ `container_id` مباشرة لا عبر `first_of()` لأنّ الأخير يحوّله لنصّ |
| `notification_id` · `notification_run_id` | `meta` | للرجوع إلى المصدر |
| `ingested_at` | `observed_at` | |
| — | `meta.has_password = false`, `unlocked = false`, وسم `locked` | هذا المسار **لا يفكّ قفلًا ولا يصرف نقطة أبدًا** |

### اسم الملف هو الذي يحدّد الخطورة

اسم الملف هو الشيء الوحيد الذي يقول أيّ نوع سرّ يجاور الاكتشاف: عنوانك في سطر من
`All Passwords.txt` تعرّض اعتمادات، ونفس العنوان في `System Info.txt` استطلاع.

| الاسم يحتوي | الخطورة | الوسم |
|---|---|---|
| `All Passwords` · `passwords` · `Login Data` · `credential` | `high` | `credential-leak` · `stored-passwords` |
| `ImportantAutofills` · `autofill` | `high` | `credential-leak` · `autofill-data` |
| `Cookies` · `session` | `high` | `session-cookies` |
| `wallet` · `metamask` · `exodus` | `high` | `crypto-wallet` |
| `token` · `discord` · `telegram` | `high` | `session-tokens` |
| `cards` · `cc.txt` · `bank` | `high` | `carding` · `payment-cards` |
| `vpn` · `rdp` · `putty` · `winscp` · `ssh` | `high` | `initial-access` · `remote-access` |
| `history` · `bookmark` · `download` | `medium` | `browser-artifacts` |
| `UserInformation` · `System` · `ProcessList` | `medium` | `host-profile` |
| **غير معروف** | `medium` | لا شيء — والوصف يقول صراحةً إنّنا لا نعرف ما فيه |

**السقف `high` مقصود.** لا شيء هنا قُرئ فعلًا، فلا شيء هنا مؤكَّد.
`critical` محفوظة حصرًا لاعتماد فُكّ قفله وتبيّن ضعفه.

**نطاق قراءة الاسم**: الملف ومجلّده المباشر فقط (آخر جزأين من المسار). لأنّ
`Cookies/chrome.txt` معناه في المجلّد لا في الورقة، ولأنّ الأجزاء الأعلى هي اسم
الحاوية العشوائي ومجلّد الغَرف — توسيع النطاق إليها يدعو لقراءة خطورة خاطئة من
اسم جهاز يصادف احتواؤه كلمة مفتاحية.

### ثلاثة أسطر في ملف واحد = ثلاثة أحداث

الـ run 204997 أبلغ `new_leaks_count: 3` — عنوانك على ثلاثة أسطر منفصلة في ملف
كلمات مرور واحد. تلك ثلاثة قيود مسرّبة، لا واحدة. و `compute_hash` يبصم على
العنوان، فوضع رقم السطر في العنوان (`(entry 4)`) هو ما يمنع انطباقها على حدث
واحد وتقليل حجم التعرّض. مؤكَّد باختبار، لا بالحظّ.

النتيجة الفعلية على أصلك `94.231.199.98`:

```
high  score=72  pub=True  94.231.199.98 found in leaked file All Passwords.txt (entry 4)
   obs:  ipv4=94.231.199.98 · file_name=All Passwords.txt
   tags: asset-match · credential-leak · infostealer · locked · raw-file
         · stealer-log · stored-passwords · risk:high
   why:  severity 'high' = 70 → IP مراقَب مطابق (relevance ×1.0)
         → وسوم +17 محدودة إلى +12 → × عامل ثقة 0.88 = 72
```

## الأمان — طبقتا الحماية

كلمات المرور تصل بنصّ صريح، والأرشيف الخام يُخزَّن كما وصل. لذلك الحماية
مطبَّقة **حيث يُكتب البيان، لا حيث يُبنى الحدث**:

1. **عند المصدر** — `PATCH /profile/preferences` يتيح إخفاء كلمات المرور من جهة
   LeakRadar نفسها. هذا الأفضل: السرّ لا يصل إلينا أصلًا. *(غير مفعَّل بعد — قرار
   لصاحب الحساب.)*
2. **عندنا** — `pipeline/app/redaction.py` ينظّف الحمولة قبل الأرشفة وقبل
   الـ dead-letter queue. يغطّي الحالة التي يكون فيها الإعداد الأول مطفأً، أو
   يتغيّر، أو يُضاف مصدر جديد من شخص لم يقرأ هذا الملف.

الحقل `password_strength` **لا يُحجب** رغم احتوائه على كلمة `password`: هو
إشارة نحتاجها لا سرًّا. (كان يُحجب فعلًا — صُحِّح عبر `NOT_SECRET_KEYS`.)

## إذا تغيّر شكل السجل

`normalize_leakradar` يرمي `LeakRadarShapeError` إذا وصل سجل بلا `url` وبلا
`username` معًا. هذا متعمَّد: الحدث الفارغ كان سيمرّ من التحقّق، ولا يحمل أي
observable، ولا يطابق أي أصل، ويُسقَط بصمت — أي أن **التسريبات تتوقّف عن الوصول
والسجلّ نظيف تمامًا**. الرمي يُرسله إلى الـ dead-letter queue مع ذكر الحقول التي
وصلت فعلًا، فيظهر الشكل الجديد بدل أن يختفي.

## المسارات المعروفة

| Endpoint | الاستخدام | الكلفة |
|---|---|---|
| `GET /search/domain/{domain}/{category}` | البحث عن تسريبات نطاق | مجاني |
| `GET /notification_runs` | ما الجديد منذ آخر مرة | مجاني |
| `GET /notification_runs/{run_id}/items` | عناصر تنبيه معيّن | مجاني |
| `GET /profile/unlocked` | ما فُكّ قفله سابقًا | مجاني |
| `PATCH /profile/preferences` | إعدادات الحساب (منها إخفاء كلمات المرور) | مجاني |
| فكّ القفل | كشف الاعتماد كاملًا | **نقطة/عنصر** |

## تصميم الـ Collector (مبنيّ — `collectors/leakradar/`)

مرحلتان، والفصل بينهما هو بيت القصيد:

```
المرحلة ١ (مجانية):  /notification_runs  →  سجلات مقفولة
                             ↓
                      المسار الطبيعي: normalize → validate → risk score
                             ↓
                          OpenCTI — مرتّبة بأهمّيتها
                             ↓
              صاحب الحساب يضيف الوسم  unlock-approved
                             ↓
المرحلة ٢ (بنقاط):   approval_watcher  →  unlock  →  إعادة المرور
                                                       بالـ Pipeline كاملًا
```

**لا عتبة رقمية تصرف النقاط.** التقييم يُستعمل للترتيب لا للتشغيل: السجل
المقفول يصل ويُفهرس ويُبحث فيه بلا صرف، والنقطة لا تُصرف إلا بقرار بشري
صريح — أو بالقاعدة التلقائية الضيّقة إن فُعّلت (موظّف + أصل مراقَب + critical
+ مقفول، بسقف يومي).

| الملف | الدور |
|---|---|
| `client.py` | الـ API. `unlock()` يرفض العمل بلا `approved=True` |
| `collector.py` | المرحلة المجانية — لا تملك طريقًا إلى الفتح |
| `approval_watcher.py` | المرحلة المدفوعة + سجلّ الصرف المانع للدفع مرتين |
| `redact_log.py` | قائمة سماح لما يُكتب في اللوغ |

التفاصيل التشغيلية في `docs/leakradar-runbook.md`، وقصة البناء في
`docs/full-build-log.md` §11.6.
