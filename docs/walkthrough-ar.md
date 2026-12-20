# شرح المشروع بالعربي (للإنترفيو)

الملف ده مش جزء من الكود، هو شرح للكلام اللي هتقوله لما حد يسألك عن المشروع.

## الفكرة في سطر واحد

بناخد بيانات الثغرات من مصادر عامة (NVD و CISA KEV و FIRST EPSS)، نطابقها مع
السيرفرات والبرامج اللي عندنا فعلاً، وندّي كل ثغرة درجة من 0 لـ 100، ونبعت تنبيه
على اللي فوق 85 بس. يعني: بدل قائمة فيها آلاف ثغرات، قائمة مرتّبة باللي يهمنا.

## اللي بيحصل بالترتيب

1. **Ingest**: بنسحب الـ CVEs من NVD API، وقائمة KEV من CISA، ودرجات EPSS من
   FIRST، وملف الـ asset inventory بتاعنا. كل حاجة بنخزنها زي ما جت بالظبط في
   طبقة اسمها **bronze**، مع وقت السحب و SHA-256 وعدد السجلات.
2. **Silver**: بنحوّل الـ JSON الخام لجداول منظّمة: `cve`, `cve_cpe`, `kev`,
   `epss`, `asset`, `asset_software`. كل جدول ليه primary key طبيعي، فأي تشغيل
   تاني بيـ update مش بيكرر.
3. **Gold**: بنبني dimensional model من نوع **galaxy schema** - أربع dimensions
   (date, vulnerability, asset, product) وتلات facts بثلاث مستويات مختلفة.
4. **Scoring**: بنحسب درجة 0-100 لكل ثغرة، وبنعلّم اللي فوق 85.
5. **Alerts**: بنبعت digest على Telegram أو Email. في الـ demo بيطبع بس
   (`ALERTS_DRY_RUN=true`) عشان ما يبعتش لحد.

## الطبقات التلاتة - ليه؟

- **Bronze**: عشان تقدر تعيد أي حاجة من غير ما تنزل الداتا من الـ API تاني (و
  NVD عندها rate limit). لو لقيت غلط في التحويل، بتصلّح الكود وتعيد من bronze.
- **Silver**: طبقة واحدة نظيفة كل الجداول فيها typed ومفيهاش تكرار، وكل
  normalization دالة pure (input: payload، output: DataFrame) فبتتختبر من غير
  database.
- **Gold**: ده الـ model اللي بيتسأل منه، مش نسخة من الداتا. عشان كده في 3 facts
  مش fact واحد.

## الـ 3 facts والفرق بينهم

| Fact | السطر فيه إيه | بيجاوب على إيه |
| --- | --- | --- |
| `fact_vulnerability_daily` | يوم × ثغرة | الثغرة نفسها خطيرة قد إيه، بغض النظر عن أجهزتنا |
| `fact_cve_asset_exposure` | يوم × ثغرة × جهاز | الثغرة دي موجودة على جهاز عندنا؟ وخطورتها عليه قد إيه |
| `fact_asset_posture` | يوم × جهاز | الجهاز ده مكشوف قد إيه بشكل عام |

عشان كده نفس الثغرة بتطلع رقمين مختلفين: 89.36 لوحدها، و99.36 على سيرفر
internet-facing. الفرق هو الـ exposure points.

## الـ score

```
score = min(100, CVSS + KEV + EPSS + Exposure)
```

- **CVSS**: من 0 لـ 40 (`40 × cvss / 10`).
- **KEV**: 25 كاملة لو الثغرة في قائمة CISA المعروفة إنها مستغلة فعلاً. مش
  scale، لأنها حقيقة مش احتمال.
- **EPSS**: من 0 لـ 25 (`25 × epss`) - احتمال الاستغلال في 30 يوم.
- **Exposure**: 10 لو الجهاز internet-facing، 6 لو داخلي، 0 لو مش موجودة عندنا.

سبب التوزيع: CVSS لوحده أقصى حاجة 40، يعني ثغرة 10/10 مش موجودة عندنا ولا
حد استغلها مش هتوصل لـ critical. وده مقصود.

## أهم جزء تقني: مطابقة النسخ

المشكلة الحقيقية مش "البرنامج موجود ولا لأ"، المشكلة "النسخة الموجودة جوه
الـ range ولا لأ". NVD بيقول مثلاً Log4Shell من 2.0 لـ 2.15 (ما عدا). فالسيرفر
اللي عليه 2.17.1 مش متأثر، واللي عليه 2.14.1 متأثر.

عملت `versioning.py`: بيقسّم النسخة على النقط والشرطات، ويقارن الأجزاء رقم
برقم، وبيعرف حدود الـ range (start inclusive / end exclusive). مش comparator
كامل زي Debian، وفي الـ README مكتوب كده بصراحة، والـ tests بتثبت سلوك الحدود
(2.15.0 مش جوه `< 2.15.0`).

## أوامر التشغيل

```bash
docker compose up -d db dashboard
docker compose run --rm pipeline python -m cti.pipeline run --sample   # offline
docker compose run --rm pipeline python -m cti.pipeline run            # live feeds
pytest -q                                                              # 33 tests
```

## أسئلة متوقعة وإجاباتها

**ليه medallion architecture؟**
عشان كل طبقة ليها مسؤولية واحدة: bronze تحفظ، silver تنظّف، gold تمذج. لو حصل
مشكلة تعرف بالظبط فين، وتقدر تعيد من أي طبقة.

**ليه galaxy مش star؟**
لأن عندنا أكتر من fact table بيشاركوا نفس الـ dimensions. Star بيبقى fact واحد.

**إيه الفرق بين الـ surrogate key والـ natural key؟**
الـ surrogate (integer) بيدخل في الـ facts عشان تبقى صغيرة، والـ natural key
(cve_id, asset_id) بيفضل unique في الـ dimension عشان الـ upsert ما يكررش.

**إزاي بتضمن إن الـ pipeline idempotent؟**
كل load فيه `INSERT ... ON CONFLICT DO UPDATE` على الـ natural key، والـ alerts
ليها unique constraint على (التاريخ، الثغرة، الجهاز، القناة).

**إزاي بتتعامل مع فشل مصدر؟**
كل سحب ليه صف في `bronze.ingest_run`: running قبل، success أو failed بعد، مع نص
الخطأ. وفي `python -m cti.pipeline check` بوابة جودة بتفشّل الـ DAG لو مصدر
مانزلش أو في score بره 0-100.

**لو الداتا كبرت جداً؟**
الـ local هنا pandas. التصميم نفسه في AWS: S3 بدل الملفات، Glue/PySpark بدل
الـ loaders، Redshift بدل gold في Postgres. ده مكتوب كـ mapping في
docs/architecture.md، ومش مدّعي إن فيه Terraform في الريبو.

**إيه اللي مكنتش هتعمله تاني؟**
الـ version comparator: كنت هستخدم `packaging.version` مع fallback، بدل ما أكتب
comparator بنفسي.

## حاجات لازم تكون صادق فيها

- الـ sample payloads في `data/samples` شكلها زي الـ API الحقيقي، بس الأرقام
  snapshot مش live. الحقيقي هو اللي من غير `--sample`.
- المشروع local بالكامل، مفيش deployment على AWS.
- Power BI مش موجود كـ `.pbix` في الريبو (binary)؛ فيه docs/powerbi.md فيه خطوات
  الاتصال والـ DAX. الداشبورد اللي بيشتغل فعلاً هو Streamlit.
- التنبيهات digest واحد لكل تشغيل، مفيش escalation أو acknowledgement وراها.
