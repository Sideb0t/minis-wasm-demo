# Open Minis: локальні інструменти для IPA та Mach-O

Проєкт має локальну HTML-сторінку для тесту WebAssembly, інспекції iOS IPA та експериментального запуску дуже обмеженої підмножини Mach-O. Це ще **не LiveContainer і не повноцінне середовище запуску iOS-застосунків**.

## Запуск на Alpine / Open Minis

Потрібні Python 3 і C-компілятор (`cc`/`gcc`; на Alpine це зазвичай пакет `build-base`). Звичайний quick start нижче запускайте як non-root користувач; для root shell діють додаткові вимоги та команда в розділі Native execution.

```sh
python3 build_wasm.py && python3 server.py
```

У браузері Minis відкрийте `http://127.0.0.1:8080/`. Сервер слухає лише localhost. `build_wasm.py` створює тестовий `demo.wasm` та, якщо є C-компілятор, збирає `app_macho_exec`.

### Тест WASM

Натисніть **Run WASM test** — очікуваний результат `19 + 23 = 42`. Необов’язкова кнопка збереження створює або перезаписує лише `data/result.txt` у теці проєкту.

### Інспекція IPA

Після успішного аналізу можна окремо завантажити JSON-звіт із метаданими та висновками. Експорт відбувається в браузері з уже отриманої відповіді; IPA не додається до JSON і не надсилається на інший сервіс.

Під час відкриття сторінка перевіряє `/health`: якщо ізольований IPA-worker недоступний або його стан не вдалося підтвердити, вибір файла й кнопка аналізу залишаються вимкненими. Сервер і надалі окремо перевіряє worker перед прийманням IPA.

Кнопка **Inspect IPA** приймає файл до 512 MiB, але не розпаковує bundle paths на диск і не виконує app code. ZIP/IPA та Mach-O парсяться в окремому Python worker-процесі: він отримує read-only fd завантаження, обмежений 20 секундами CPU, 30 секундами wall time, 768 MiB address space/data, 50 000 entries, 512 MiB на entry та 2 GiB сумарного заявленого розпакованого розміру. Для entry понад 16 MiB також діє межа стиснення 1000:1; archive paths мають обмеження довжини/глибини й відхиляють absolute, `..` та backslash-шляхи. Якщо сервер запущено як root, endpoint відмовляє до читання body, доки root-owned runtime не підтвердить worker із приватними mount/network/IPC/UTS namespaces, UID/GID `nobody`, `no_new_privs` і resource limits; якщо сервер не root, worker залишається окремим процесом під тим самим unprivileged UID із no-new-privileges і тими самими ресурсними лімітами. Усі межі fail closed. Звіт містить метадані застосунку, архітектуру/платформу, сегменти Mach-O, точку входу, обмежено декодовані назви export-trie символів і транзитивний граф шляхів до вбудованих framework/dylib. Export trie обмежений 8 MiB на таблицю та 16 MiB на образ. Це лише статичний аналіз: не завантажує образи в runtime, не вирішує symbol binds і не перевіряє системні бібліотеки як наявні на хості. Завантажений файл видаляється після аналізу.

### Native execution `.app`

**Native execution endpoint fail-closed і недоступний.** У веб-інтерфейсі немає кнопки запуску IPA. `/launch` повертає `501` до читання upload body; environment opt-in або позитивний safe preflight це не обходять. Ворота не змінюються від результату діагностики й можуть бути переглянуті лише після окремої перевірки повної реалізації та фізичного Minis. Same-origin/Fetch Metadata — лише browser CSRF mitigation, не автентифікація від локального процесу.

### Однотапова перевірка ізоляції

На цій сторінці натисніть **Check this host's isolation**. Кнопка викликає лише same-origin `POST /preflight` без request body: сервер створює тимчасову порожню теку mode `0555`, запускає власний фіксований діагностичний subprocess і видаляє теку після перевірки. Запит не приймає IPA, не читає завантажень і не запускає користувацький ELF/Mach-O. Дочірній процес перевіряє mount, network, IPC та UTS namespace flags окремо, а також Linux/AArch64 target, акаунт `nobody`, mount propagation, chroot у порожній read-only root, кожен production hard/soft resource limit, UID/GID і порожні capability sets, `no_new_privs`, parent-death `SIGKILL` та встановлення/примусове спрацювання deny-by-default seccomp allowlist. Помилки контролів містять errno (число й символічне ім'я); окремо звіт показує доступні поля `/proc/self/status` (`Seccomp`, `NoNewPrivs`, `Cap*`) для host-процесу й disposable child, обидва зняті до chroot. Відсутність `/proc` усередині навмисно порожнього jail очікувана й не є помилкою системного контролю. Prctl widths та розкладка seccomp-структур також показуються для пов'язаних перевірок. Це дає більше даних, щоб розрізнити помилку setup від обмеження ядра чи контейнера, але саме по собі не доводить причину відмови. Перевірки відбуваються лише в disposable child; жодна зміна системної конфігурації не зберігається.

Звіт стосується тільки поточної ОС/процесу. Він не перевіряє static helper, jail staging, IPA worker, Mach-O execution або повну безпеку launcher; навіть повністю позитивний звіт показує `Native launch enabled: no`, і `/launch` залишається жорстко закритим. Позитивний результат на Sandbox не є підтвердженням для фізичного Minis. Якщо крок недоступний, UI показує його окремо з errno; snapshots залишаються лише діагностикою. `EINVAL` разом із відповідними `/proc` полями — підказка, а не доказ помилкових ctypes widths, побічного ефекту `no_new_privs` або конкретної політики контейнера.

Якщо runner колись буде відкритий, йому потрібні Linux/AArch64, root-supervisor із можливістю створити окремі mount/network/IPC/UTS namespaces і chroot, системний акаунт `nobody`, статичний AArch64 helper без dynamic loader та зібраний seccomp profile. Код supervisor і helper, а також усі каталоги над ними мають бути root-owned і недоступні на запис групі/іншим користувачам; звичайна user-owned тека checkout навмисно не проходить перевірку. Root server має запускатися лише з чистим environment та Python `-I -S`; стартова перевірка це вимагає до імпорту project modules. Python runtime відхиляє також `TMPDIR`/`TEMP`/`TMP`, щоб root-created jail не опинився у змінному каталозі. Кожен child перед chroot порівнює власні namespace IDs із supervisor; production helper отримує відкритий fd довіреного jail-root і звіряє його з фактичним `/`, перевіряє режим каталогу та точний allowlist файлів. Експериментальний `app_runner.py` тепер може передати головний образ і, лише за наявності рівно однієї валідованої dylib, фіксований `/embedded.dylib`; jail містить тільки read-only helper, `app.macho` та, за потреби, `embedded.dylib`. Helper перевіряє dropped identity, порожні Linux capability sets, `no_new_privs`, parent-death signal, жорсткі CPU/address-space/data/file-size/file-descriptor/stack/core/process/memlock limits та успадкований `SOCK_SEQPACKET` socket від root-supervisor. Launcher створює цей capability socket лише для sandboxed child; helper закриває його перед входом у app code. Перед передачею керування `LC_MAIN` helper вмикає deny-by-default seccomp: для app-коду дозволені лише `write`, `exit`, `exit_group` та `rt_sigreturn`; інші syscalls завершують процес. Будь-яка відсутня capability, помилка setup або невідповідний helper — відмова без запуску. Цей вузький runner все одно не є LiveContainer: немає Darwin, повного dyld, UIKit, Foundation, app lifecycle чи звичайної сумісності з iOS-застосунками.

Потенційний deployment preflight (це **не** вмикає `/launch`): довірений checkout мав би бути у `/opt/open-minis`, з власником `root:root` і без group/other write прав; helper збирався б там у чистому середовищі та ізольованим інтерпретатором:

```sh
cd /opt/open-minis
chown -R root:root .
chmod -R go-w .
env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -S build_wasm.py
chmod -R go-w .
env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -S server.py
```

Підставте фактичний шлях до системного Python, якщо він інший. Це не відкриє `/launch`: endpoint залишиться `501`, доки фізичний Minis не пройде перевірку sandbox preflight. Не запускайте root-supervisor безпосередньо з user-writable checkout або без `env -i` та `-I -S`.

ZIP/IPA та Mach-O аналізатори більше не запускаються в root supervisor: root лише приймає upload у межі 512 MiB і передає read-only fd worker-у; без worker preflight він відмовляє до читання body і ніколи не переходить до root parsing. Для root worker приватизує mount/network/IPC/UTS namespaces та скидає UID/GID до `nobody`, але не використовує chroot і не має окремої deny-by-default seccomp-політики; отже, скомпрометований parser усе ще може читати доступні `nobody` файли й діяти в межах дозволів цього UID. На non-root інсталяції worker працює під тим самим unprivileged UID, а не окремим системним акаунтом. Цей поділ зменшує наслідки parser-вразливості, але не є гарантією ізоляції фізичного Minis; same-origin header не є захистом від локального процесу.

Експериментальний IPA шлях через `app_runner.py` тепер підтримує лише вузький image-set випадок: тонкий, незашифрований ARM64 `MH_EXECUTE` для iOS device з `LC_MAIN` та без dylib залежності, або рівно одна додаткова dylib. Для другого випадку worker приймає лише `MH_DYLIB` із точного шляху `Payload/<App>.app/Frameworks/lib*.dylib`, відповідним `@rpath/<name>` install ID та єдиним дозволеним `LC_RPATH` у головному образі; перевіряються ZIP traversal/symlink, межі розміру, архітектура й ім'я dependency. Worker також перевіряє рівно один strong chained bind ordinal `1` до звичайного export без re-export. Лише перевірені байти передаються як фіксований `embedded.dylib` у read-only jail з точним allowlist. C helper підтримує `DYLD_CHAINED_PTR_64_OFFSET` / import format 1 з нульовим addend; системні бібліотеки, re-export, кілька image/dependency чи інші fixup chains не підтримуються. Класичні dyld потоки, arm64e, sliding і невідомі Mach-O load commands відхиляються. Сам факт наявності ARM64 helper або проходження preflight не доводить безпеку всієї реалізації ядра Linux; запускайте лише те, чому довіряєте.

Development Sandbox не є фізичним Minis і не може підтвердити стан його kernel namespaces або конфігурації; його негативний результат перевіряє fail-closed шлях, а позитивний unit-test — лише звітну логіку. `/launch` лишається жорстко закритим у коді навіть за environment opt-in чи позитивного локального звіту. Тому не стверджується, що ця ізоляція перевірена на Minis. QEMU/fixture тести нижче — лише окремі синтетичні ARM64 перевірки, не перевірка production sandbox, реального iOS `.app` чи довільної IPA.

## Перевірки розробки

Запустити модульні й HTTP-тести:

```sh
python3 -m unittest -v
```

За наявності `aarch64-linux-gnu-gcc` і `qemu-aarch64` повний Python suite також генерує C fixture, компілює статичний Linux/AArch64 ELF і запускає його в QEMU. Окремий test-only bridge напряму зв’язує типізовані function pointers для восьми явних C imports із Linux libc; fixture викликає `strlen`, `getenv`, variadic `snprintf` і `fopen`/`fgets`/`fclose`/`remove`. Файлова перевірка працює лише з власним свіжим `/tmp` шляхом `mkstemp`, відкритим для читання; `_abort` ніколи не викликається. `___stack_chk_fail`, `___stack_chk_guard`, `_dlopen` і `_dlsym` перевіряються як відхилені, а не підміняються. Цей тест підтверджує лише підписи та виклик звичайної Linux libc на Linux/AArch64 ABI — це не Darwin `libSystem`, dyld, повний runtime чи запуск LiveContainer; він не підключений до production `/launch`.

Перевірити Mach-O smoke-прототип, обмежений chained-fixup декодер і синтетичні fixtures під QEMU, якщо cross-compiler та QEMU встановлені:

```sh
cd prototype/macho-smoke && ./test.sh
```

QEMU smoke-suite збирає той самий `app_macho_exec.c`; end-to-end fixture test передає згенеровану пару `MH_EXECUTE` + `MH_DYLIB` через справжній IPA worker, перевіряє звіт/hash, стейджить точний read-only jail і запускає fixture-only helper під QEMU. Native mapper розміщує обидва образи, резолвер зв'язує ordinal `1` / символ `answer`, а виклик повертає `42`. Окремий runner integration test перевіряє, що `app_runner.py` передає тільки фіксований `/embedded.dylib` шлях і дозволені jail файли. Регресії відхиляють неправильний ordinal/symbol, некоректний bind pointer, multi-start сторінку, невідповідний install name, обрізані `LC_LOAD_DYLIB`/`LC_ID_DYLIB`, duplicate/conflicting platform declarations, непідтримувану платформу, невирівняну VM-адресу entry та зіпсований export trie; worker tests також відхиляють ZIP traversal/symlink, завелику dylib та невалідні architecture/dependency. Regular export-trie terminal value трактовано як offset від завантаженого image header; так його застосовує Apple dyld (`MachOLoaded::hasExportedSymbol`) і наявна Python-модель. Цей QEMU binary збирається з `OPEN_MINIS_QEMU_FIXTURE_ONLY`: прапорець обходить sandbox перевірки й seccomp лише у тестовій збірці, тому це не production launch і не запуск реальної IPA. Окремо звичайна production-збірка під QEMU відхиляє прямий запуск без sandbox. Результат `42` доводить тільки проходження синтетичної ARM64 Linux fixture, а не sandbox фізичного Minis, iOS ABI чи сумісність справжнього iOS `.app`.

Синтетичний `.app` можна створити командою:

```sh
python3 prototype/macho-smoke/make_minimal_app.py /tmp/mini-smoke.ipa
```

Його машинний код повертає `42`, не звертається до iOS API й існує лише для перевірки шляху розпакування/завантаження/входу.

## Що ще потрібно для LiveContainer-подібної сумісності

Інспектор рекурсивно відстежує знайдені в IPA `MH_DYLIB` залежності та читає назви з export trie. Python image-set model зберігає аналіз-only підтримку явних синтетичних ARM64 images, ordinal binds і локальних re-export-ів. Тепер вузький synthetic image-set шлях також проходить через worker extraction, app_runner jail staging і C helper; це ще не означає підтримку звичайних IPA чи реальних `.app`. Наступний крок — перевірити sandbox preflight і цей обмежений шлях на фізичному Minis, не послаблюючи `/launch` gate до підтвердження. Далі залишаться граф залежностей, system libraries, arm64e, classic dyld streams, code signatures, Objective-C/Swift runtime, Darwin syscalls, app lifecycle, UIKit/графіка та служби Apple. Збіг ARM64 не замінює ці компоненти: LiveContainer працює всередині iOS, тоді як Alpine Linux їх не надає.

Інспектор і runner обмежують IPA до 512 MiB; chained rebase preprocessor має окремий ліміт 64 MiB на головний Mach-O. Архівні файли не розпаковуються за шляхами IPA: worker передає тільки перевірені байти головного Mach-O та, якщо відповідає вузькому контракту, однієї dylib у fixed-name staging. `/launch` повертає `501` до читання upload; same-origin не захищає від локальних процесів, а OS sandbox setup має проходити заново перед кожним запуском. Жоден результат fixture/QEMU не слід трактувати як перевірку фізичного Minis або сумісності з реальним iOS `.app`.

### Статичний контрольний зразок LiveContainer 3.8.10

Реальний `Payload/LiveContainer.app/LiveContainer` прочитано лише зі ZIP у пам'ять; код не запускався. Це тонкий ARM64 iOS executable (мінімум iOS 15), з одним прямим dylib dependency `/usr/lib/libSystem.B.dylib` і 12 strong chained binds до нього: `___stack_chk_fail`, `___stack_chk_guard`, `_abort`, `_dlopen`, `_dlsym`, `_fclose`, `_fgets`, `_fopen`, `_getenv`, `_remove`, `_snprintf`, `_strlen`. Це перелік імпортів лише головного executable, не всі символи в IPA.

Усі 12 знайдених binds мають нульовий addend; synthetic resolver також відхиляє ненульові addend-и.

Python policy subset у `dyld_libsystem_compat.py` класифікує вісім стандартних C imports і може зв’язати їх лише з caller-supplied адресами в окремій синтетичній моделі. Окремий test-only C bridge має ту саму явну allowlist і для перевірки ARM64 ABI напряму бере адреси Linux libc (`&strlen`, `&getenv`, тощо); він не використовує довільний `dlsym` і не підставляє їх у LiveContainer Mach-O. Файлові API перевіряються тільки на власному `mkstemp`-файлі; `FILE *` передається всередині однієї Linux libc й не трактується як спільний Darwin/Linux об’єкт.

У звичайному C-import bridge `_dlopen` і `_dlsym` лишаються відхиленими: Linux ELF loader не є dyld і не відтворює Mach-O image loading, handles та правила пошуку символів. `___stack_chk_guard` — ABI-залежний data symbol, а `___stack_chk_fail` потребує явного compiler-runtime bridge; жоден не проходить через звичайний C allowlist. `_abort` має явний pointer у тестовому allowlist, але fixture його навмисно не викликає. C fixture лише перевіряє ABI стандартних Linux libc функцій під AArch64/QEMU; це не Darwin/libSystem і не runtime compatibility shim.

Окремий test-only прототип у `prototype/macho-dlopen/` тепер завантажує лише synthetic `Frameworks/libAnswer.dylib`: ARM64 fixture реально викликає `macho_dlopen` і `macho_dlsym`, а resolver приймає лише regular export-trie entries. Re-export, dependencies/cycles, constructors, невідомі шляхи й формати відхиляються. Це не Linux `dlopen`, не production runner і не запуск LiveContainer; `/launch` залишається закритим. Деталі та команда: [`prototype/macho-dlopen/README.md`](prototype/macho-dlopen/README.md).

Наступний бар'єр перед будь-яким обмеженим запуском — перевірити потрібний production sandbox preflight на фізичному Minis; зараз він недоступний, і `/launch` лишається закритим. Навіть після цього LiveContainer вимагає реального Mach-O loader та узгодженого `dlopen`/`dlsym`, рішення stack-protector ABI, повного графа вбудованих dependencies (в IPA також є 3 extensions і 4 frameworks), а далі — Objective-C/Swift runtime, Darwin services і UIKit/SwiftUI. Цей C-import ABI fixture нічого з цього не реалізує і не є runtime compatibility shim.
