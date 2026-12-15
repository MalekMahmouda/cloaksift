# CloakSift CLI 0.5.0

دي نسخة سطر أوامر بس، مفيش صفحة ديمو. بتشتغل محليا من غير حساب أو API key. مش جدار حماية ومش بتضمن كشف كل الأسرار.

## أول مرة

1. نزّل Node.js إصدار 20 أو أحدث لو مش موجود.
2. ثبّت الأداة من npm بالأمر ده مرة واحدة:

```sh
npm install -g https://github.com/MalekMahmouda/cloaksift/releases/download/v0.5.0/cloaksift-0.5.0.tgz
```

ولو حابب تشغّلها من الكود المصدري بدل npm: نزّل الريبو أو اعمل git clone، افتح Terminal جوه فولدر cloaksift، واكتب `npm install -g . --offline --ignore-scripts --no-audit --no-fund`.

بعدها افتح الأداة بكلمة واحدة:

```sh
cloaksift
```

أو `cloak-sift`. الأمر كلمة واحدة. هتفتح قائمة في التيرمنال: تفحص ملف/فولدر أو تلصق نص. في وضع لصق النص اكتب `.scan` في سطر لوحده لما تخلص. النص بيبان في سجل التيرمنال، فاستخدم ملف لو فيه أسرار حقيقية.

لو Windows PowerShell منع تشغيل سكريبت npm، استخدم `npm.cmd` بدل npm، و`cloaksift.cmd` بدل cloaksift. لو الأمر مش معروف اقفل التيرمنال وافتحه تاني. لو فيه مشكلة صلاحيات بلاش تشغله كمسؤول لمجرد التثبيت، جرّبها من غير تثبيت:

```sh
npx --yes https://github.com/MalekMahmouda/cloaksift/releases/download/v0.5.0/cloaksift-0.5.0.tgz
```

## استخدام مباشر

```sh
cloaksift scan examples/prompt.txt
cloaksift scan ./src
cloaksift scan --staged
cloaksift prepare examples/prompt.txt -o cleaned-prompt.txt
cloaksift scan ./src --format json -o report.json
cloaksift --help
```

المثال فيه سر تجريبي متعمد، فخروج الأمر بكود 1 طبيعي. `prepare` بيكتب ملف جديد من غير تعديل الأصل، وبيرفض التصدير لو لقى عبارات محتاجة مراجعة. راجع الناتج قبل إرساله لأي حد.

الخروج 0 معناه مفيش منع حسب السياسة، مش ضمان أمان. 1 معناه فيه نتيجة مانعة، و2 معناه الفحص ناقص أو فيه خطأ. الافتراضي بيمنع الأسرار بس. عشان تضيف البيانات الشخصية وعبارات التعليمات:

```sh
cloaksift scan ./src --block secret,pii,injection
```

فيه سياسة إعدادات، استثناءات واضحة، baseline للمراجعة وتقارير SARIF وGit hook. التفاصيل في README.md. ملفات binary أو أكبر من 1 MB مش بتتفحص وبتخلي النتيجة ناقصة. مفيش نشر تلقائي، ومفيش إرسال نصوص للإنترنت. إزالة التثبيت: `npm uninstall -g cloaksift`، ولو ركبت Git hook شيله الأول بـ `cloaksift hook uninstall` جوه الريبو المقصود.

## الجديد في 0.5.0

- ألوان للنتايج، وبانر ASCII، ومينيو مقسمة لفحص وأدوات.
- بعد أي عملية دوس Enter عشان ترجع للمينيو. 0 للخروج.
- اختيار 3 لفحص Git staged، واختيار 4 لفحص التشغيل والإعدادات.
- الألوان بتتقفل تلقائي لو بتحفظ تقرير أو بتستخدم pipe. لو مش عايزها خالص استخدم NO_COLOR.
- لو عندك baseline قديم لازم تراجعه وتعمله من جديد للإصدار ده.
- الشكل الجديد مش معناه إن الكشف مضمون، ومفيش وعد بعدد stars.
