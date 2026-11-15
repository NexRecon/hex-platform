# LeakRadar — دليل التشغيل

> ملف العمل اليومي. للتفاصيل التقنية وخريطة الحقول: `docs/sources/leakradar.md`.

## الفكرة بجملة وحدة

كل التسريبات بتوصل لـ OpenCTI **مجانًا**. النقطة ما بتنصرف إلا لمّا **انت** تحطّ
وسم على الحادثة.

```
   LeakRadar ──(مجاني)──> collector ──> Pipeline ──> OpenCTI
                                                        │
                                              انت بتحطّ وسم unlock-approved
                                                        │
                                                        ▼
                                          approval watcher ──(نقطة واحدة)──> unlock
                                                        │
                                                        ▼
                                         بيرجع يمرّ بنفس الـ Pipeline محدَّثًا
```

## خدمتان منفصلتان — والفصل مقصود

| الخدمة | شو بتعمل | الكلفة |
|---|---|---|
| `leakradar-collector` | بتسحب كل ٥ دقائق وبتنشر التسريبات المقفولة | **صفر** — خلّيها شغّالة |
| `leakradar-approval` | بتراقب وسم الموافقة وبتفكّ القفل | **نقطة لكل سجل توافق عليه** |

خدمة السحب **ما عندها طريقة** تصرف نقطة: دالة `unlock()` بترفض الاشتغال بدون
`approved=True`، وما في شي بالـ collector بينادي عليها. هاد مضمون باختبار.

## التشغيل أول مرة

**١. ضيف التوكن على `.env`:**

```
LEAKRADAR_TOKEN=<التوكن تبعك من LeakRadar>
LEAKRADAR_DRY_RUN=true
```

**٢. شغّل:**

```powershell
docker compose -f docker-compose.yml `
               -f compose/docker-compose.ti.yml `
               -f compose/docker-compose.pipeline.yml `
               -f compose/docker-compose.connector.yml `
               -f compose/docker-compose.leakradar.yml up -d
```

**٣. تأكّد إنه ما صُرفت نقاط:**

```powershell
docker compose logs leakradar-collector --tail 50
docker compose logs leakradar-approval  --tail 50
```

لازم تشوف `dry_run=True` و `label query verified`. إذا مراقب الموافقة **وقف
فورًا** ورسالتو فيها `silently never find approvals` — هاد مقصود: معناها ما
بيقدر يقرأ الوسوم من OpenCTI، وأحسن يوقف من إنو يشتغل شكليًا وما يشوف موافقاتك.

## الشغل اليومي

1. افتح OpenCTI ▸ **Analyses ▸ Reports**، رتّب حسب `x_opencti_score`.
2. الحادثة المقفولة عليها وسوم: `locked` + `category:employees` + `risk:high`.
3. افتح يلي بتهمّك. بتلاقي بالوصف **لماذا أخذ هذا التقييم** سطرًا سطرًا.
4. قرّرت تشوف الاعتماد؟ ضيف الوسم **`unlock-approved`**.
5. خلال دقيقتين: النقطة بتنصرف، الوسم بيتبدّل لـ `unlock-done`، والحادثة بتنحدث
   بالاعتماد الكامل.

الوسوم الثلاثة بتنعمل لحالها أول تشغيل، فبتلاقيهم بالقائمة جاهزين.

| الوسم | المعنى |
|---|---|
| `unlock-approved` | 🟠 انت طلبت الفتح — بتنصرف نقطة |
| `unlock-done` | 🟢 انفتح (أو كان مفتوح من قبل) |
| `unlock-failed` | 🔴 ما قدر — اقرأ لوغ `leakradar-approval` |

## لمّا تجهز تصرف نقاط فعليًا

بعد ما تتفرّج على دورة dry-run وتقتنع بيلي بيختارو:

```
LEAKRADAR_DRY_RUN=false
```

```powershell
docker compose up -d leakradar-approval
```

**هاد القرار الوحيد يلي بيصرف مصاري بالمنصة كلها.**

## الحماية من الدفع مرتين

أكتر شي خطر هون مو إنه ما ينفتح — الخطر إنه **ينفتح مرتين وتندفع نقطتين**.

في **سجلّ صرف** (`/var/lib/leakradar/spent.json`) بينكتب **قبل** الاستدعاء لا
بعدو. يعني إذا الخدمة وقعت بنصّ العملية، الـ id بيضلّ مسجّل، والمرّة الجاية
بتتخطّاه بدل ما تدفع من جديد.

الوسم هو **نيّتك**، والسجلّ هو **يلي انصرف فعليًا** — شغلتين مختلفتين ومخزّنين
بمكانين. لهيك حتى لو فشل تبديل الوسم (صلاحيات، انقطاع)، ما في دفع تاني. هاد
مغطّى باختبار اسمو `test_a_failed_label_swap_still_cannot_cause_a_second_payment`.

السجلّ على volume، فبيعيش بعد إعادة التشغيل وبعد `docker compose down`.

## كلمات المرور — وين بتروح ووين ما بتروح

| المكان | بتوصلها كلمة المرور؟ |
|---|---|
| الحدث بالـ Mongo | ❌ بس `has_password` و `password_strength` |
| OpenCTI | ❌ أبدًا |
| الأرشيف الخام بالـ MinIO | ❌ `redaction.py` بينظّفها قبل الكتابة |
| الـ dead-letter queue | ❌ منظّفة كمان |
| اللوغات | ❌ قائمة سماح — الحقل الجديد ما بينطبع تلقائيًا |
| اسم المستخدم باللوغ | مقنّع: `j***@corp.example.com` |

الاعتماد الكامل بيضلّ **عند LeakRadar بس**. المنصة بتقلّك "في اعتماد مكشوف
لهالحساب على هالموقع وقوّته ٠" — والقيمة نفسها بتشوفها بحسابك عندهم.

> **إذا بدّك حتى LeakRadar ما تبعتلنا كلمة المرور أصلًا:** عندهم إعداد
> `PATCH /profile/preferences` بيخفيها من جهتهم. هي أقوى حماية لأن السرّ ما
> بيوصلنا من الأساس. القرار قرارك.

## لمّا يتغيّر شكل البيانات عندهم

إذا وصل سجل بلا `url` وبلا `username`، الـ normalizer **بيرمي خطأ** وبيروح
للـ dead-letter queue مع ذكر الحقول يلي وصلت.

سبب هالتشدّد: الحدث الفارغ كان بيمرّ من التحقّق، ما بيحمل ولا observable، ما
بيطابق أي أصل، وبينحذف بصمت — يعني **التسريبات بتوقف توصل والسجلّ نظيف تمامًا**.
الرمي بيخلّي المشكلة تبيّن.

```powershell
# شوف إذا في شي واقف بالطابور
docker compose exec rabbitmq rabbitmqctl list_queues name messages
```

## الاختبارات

```powershell
docker compose exec leakradar-collector python tests/test_leakradar.py
```

٢٥ اختبار، ولا واحد فيهم بيلمس الشبكة أو بيصرف نقطة. أهمّهم:

- `test_unlock_refuses_without_approval` — ما في طريق يوصل للفتح بدون موافقة
- `test_second_approval_does_not_pay_twice` — الموافقة مرتين = نقطة وحدة
- `test_ledger_survives_restart_and_still_blocks_a_second_payment`
- `test_unknown_fields_are_not_logged` — حقل جديد من LeakRadar ما بينطبع
- `test_a_4xx_on_unlock_is_not_retried` — ما منعيد استدعاء بينحاسب عليه

## القاعدة التلقائية الضيّقة (اختيارية — مطفأة افتراضيًا)

النقاط بتتجدد كل يوم وما بتتراكم، يعني اليوم يلي ما بتفتح فيه شي = نقاط ضاعت.
بس "استعملها لتضيع" سبب سيّئ تصرف فيه ع الشي الغلط. لهيك القاعدة **أضيق حالة
ممكنة** — الحالة يلي الجواب فيها مو محلّ نقاش أصلًا:

> اعتماد **موظّف عندك** · على **أصل موجود بـ `assets.json`** · تقييمو
> **critical** · و**لسا مقفول**

أربع شروط **مجتمعة**. أي شي تاني — زبائن، موردين، أي شي ما بيلمس أصولك —
بينطر قرارك مهما كان في نقاط فاضية.

### التفعيل

```
LEAKRADAR_AUTO_UNLOCK=true
LEAKRADAR_AUTO_MAX_PER_DAY=3
```

السقف اليومي **إجباري**: إذا خلّيتو صفر، القاعدة ما بتشتغل حتى لو `AUTO_UNLOCK=true`.
والسقف محفوظ بسجلّ الصرف، فإعادة التشغيل **ما بتعطي سقف جديد**.

اللي بينفتح تلقائيًا بياخد وسم **`unlock-auto`** (أزرق) — مشان تعرف بلمحة شو
انفتح بقرارك وشو انفتح بالقاعدة.

### مثال حقيقي مشغَّل

عشر حوادث `critical`: أربعة موظفين وستة زبائن، السقف ٣:

```
auto-unlocking: our own employee credential on a monitored asset  lr-emp-0
auto-unlocking: our own employee credential on a monitored asset  lr-emp-1
auto-unlocking: our own employee credential on a monitored asset  lr-emp-2

انصرف: 3 نقاط  →  ['lr-emp-0', 'lr-emp-1', 'lr-emp-2']
دورة تانية: automatic budget for today is used up (spent=3 limit=3)
```

الستة تبع الزبائن **ما انلمسوا**، مع إنهم نفس التقييم ونفس النطاق المراقَب.

## قياس النقاط — بدل التخمين

خدمة السحب بتسجّل الرصيد المتبقي **مرة كل يوم** (قراءة الحساب مجانية):

```
[INFO] points balance date=2026-09-24 remaining=48
[INFO] points balance date=2026-09-25 remaining=48
```

بعد أسبوع بتعرف يقين: إذا الرقم رجع لنفسو كل يوم → **بتتجدد** (وقتها القاعدة
التلقائية مفيدة). إذا كان بيكبر → **بتتراكم** (وقتها ما في داعي للقاعدة أصلًا،
خلّي كلشي ع قرارك).

```powershell
docker compose logs leakradar-collector | Select-String "points balance"
```

إذا طلعت رسالة `the account does not expose one`، يعني الـ API ما بيرجّع الرصيد
وبتحتاج تشوفو من لوحة الحساب بإيدك.

## أسئلة لسا بدها جواب

1. **الكلفة بالنقاط لكل نوع تسريب؟** انت قلت بتختلف — الأرقام بتساعد نضبط
   الترتيب والسقف.
2. **مين غيرك عندو صلاحية كتابة على OpenCTI؟** أي حدا فيه يحطّ وسم
   `unlock-approved` فيه يصرف من نقاطك. حاليًا انت لحالك فما في مشكلة، بس لمّا
   يكبر الفريق هاد بيصير موضوع صلاحيات لازم ينتبهلو.
