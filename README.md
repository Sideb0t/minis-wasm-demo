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

Кнопка **Inspect IPA** читає локальну IPA (до 512 MiB) без розпакування її файлів на диск і без виконання коду. Звіт містить метадані застосунку, архітектуру/платформу, сегменти Mach-O, точку входу, обмежено декодовані назви export-trie символів і транзитивний граф шляхів до вбудованих framework/dylib. Export trie обмежений 8 MiB на таблицю та 16 MiB на образ. Це лише статичний аналіз заголовків і шляхів: він не завантажує образи, не вирішує symbol binds і не перевіряє системні бібліотеки як наявні на хості. Тимчасове завантаження видаляється після аналізу.

### Native execution `.app`

**Native execution endpoint вимкнений за замовчуванням.** У веб-інтерфейсі немає кнопки запуску IPA. `/launch` повертає `501` до читання upload body, якщо оператор явно не задав `OPEN_MINIS_ENABLE_NATIVE_EXECUTION=1`; навіть тоді endpoint залишається закритим, доки runtime preflight не підтвердить кожну обов'язкову межу. Same-origin/Fetch Metadata — лише browser CSRF mitigation, не автентифікація від локального процесу.

Для opt-in потрібен Linux/AArch64, root-supervisor із можливістю створити окремі mount/network/IPC/UTS namespaces і chroot, системний акаунт `nobody`, статичний AArch64 helper без dynamic loader та зібраний seccomp profile. Код supervisor і helper, а також усі каталоги над ними мають бути root-owned і недоступні на запис групі/іншим користувачам; звичайна user-owned тека checkout навмисно не проходить перевірку. Root server має запускатися лише з чистим environment та Python `-I -S`; стартова перевірка це вимагає до імпорту project modules. Python runtime відхиляє також `TMPDIR`/`TEMP`/`TMP`, щоб root-created jail не опинився у змінному каталозі. Кожен child перед chroot порівнює власні namespace IDs із supervisor; production helper отримує відкритий fd довіреного jail-root і звіряє його з фактичним `/`, перевіряє режим каталогу та дозволені файли. Helper також перевіряє dropped identity, порожні Linux capability sets, `no_new_privs`, parent-death signal, жорсткі CPU/address-space/data/file-size/file-descriptor/stack/core/process/memlock limits та успадкований `SOCK_SEQPACKET` socket від root-supervisor. Launcher створює цей capability socket лише для sandboxed child; helper закриває його перед входом у app code. Child отримує порожній chroot із read-only helper та образом, без supplementary groups. Перед передачею керування `LC_MAIN` helper вмикає deny-by-default seccomp: для app-коду дозволені лише `write`, `exit`, `exit_group` та `rt_sigreturn`; інші syscalls завершують процес. Будь-яка відсутня capability, помилка setup або невідповідний helper — відмова без запуску. Цей вузький runner все одно не є LiveContainer: немає Darwin, dyld, UIKit, Foundation, app lifecycle чи звичайної сумісності з iOS-застосунками.

Приклад розгортання для opt-in: розмістіть довірений checkout у `/opt/open-minis`, встановіть власника `root:root`, приберіть group/other write права, зберіть helper там, потім запускайте з чистим середовищем та ізольованим інтерпретатором:

```sh
cd /opt/open-minis
chown -R root:root .
chmod -R go-w .
env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -S build_wasm.py
chmod -R go-w .
env -i PATH=/usr/bin:/bin OPEN_MINIS_ENABLE_NATIVE_EXECUTION=1 \
  /usr/bin/python3 -I -S server.py
```

Підставте фактичний шлях до системного Python, якщо він інший. Не запускайте root-supervisor безпосередньо з user-writable checkout або без `env -i` та `-I -S`.

Навіть з opt-in IPA обробляється Python supervisor до запуску child jail, а server має root для створення ізоляції. Тому endpoint не слід відкривати іншим користувачам/мережі чи подавати йому недовірені архіви: sandbox обмежує native app code, але не захищає root supervisor від можливої вразливості в ZIP/Mach-O аналізаторах. Same-origin header не є захистом від локального процесу.

IPA й надалі повинна бути тонким, незашифрованим ARM64 `MH_EXECUTE` для iOS device, з `LC_MAIN`, без dylib/framework залежностей. Класичні dyld rebase/bind потоки, symbol binds і невідомі Mach-O load commands відхиляються. Chained-fixup preprocessing підтримує лише заявлену вузьку rebase-підмножину. Сам факт наявності ARM64 helper або проходження preflight не доводить безпеку всієї реалізації ядра Linux; запускайте лише те, чому довіряєте.

Тут execution не opt-in: Sandbox не має дозволу створювати потрібні namespaces, а фізичний Minis недоступний для перевірки. Тому не стверджується, що ця ізоляція перевірена на Minis. QEMU/fixture тести нижче — лише окремі синтетичні ARM64 перевірки, не перевірка production sandbox і не шлях для довільної IPA.

## Перевірки розробки

Запустити модульні й HTTP-тести:

```sh
python3 -m unittest -v
```

Перевірити Mach-O smoke-прототип, обмежений chained-fixup декодер і синтетичні fixtures під QEMU, якщо cross-compiler та QEMU встановлені:

```sh
cd prototype/macho-smoke && ./test.sh
```

У QEMU smoke-suite є окремий **fixture-only** ARM64 runner для однієї згенерованої пари `MH_EXECUTE` + `MH_DYLIB`: він перевіряє ordinal `1`, bind символу `answer`, експортує лише фіксований тестовий код і перевіряє міжобразний виклик, який повертає `42`. Цей runner відхиляє змінені fixtures і не приймає IPA чи довільні Mach-O. Окремий synthetic `MH_EXECUTE` smoke build має явний прапорець `OPEN_MINIS_QEMU_FIXTURE_ONLY`: user-mode QEMU не може перевірити host seccomp policy, тому прапорець обходить seccomp лише в fixture test binary; його marker позначає sandbox як `unsupported`, production `build_wasm.py` його не використовує. Ці перевірки не запускають production endpoint і не доводять sandbox-ізоляцію, роботу на фізичному Minis або повну iOS/dyld сумісність.

Синтетичний `.app` можна створити командою:

```sh
python3 prototype/macho-smoke/make_minimal_app.py /tmp/mini-smoke.ipa
```

Його машинний код повертає `42`, не звертається до iOS API й існує лише для перевірки шляху розпакування/завантаження/входу.

## Що ще потрібно для LiveContainer-подібної сумісності

Інспектор рекурсивно відстежує знайдені в IPA `MH_DYLIB` залежності та читає назви з export trie. Для контрольованих тестів додано обмежений local-symbol resolver і bytearray-only image-set model: він може завантажити явно передані синтетичні ARM64 images, зіставити chained binds за ordinal і пройти локальні re-export-и. Це лише вузький `DYLD_CHAINED_PTR_64_OFFSET` / `DYLD_CHAINED_IMPORT` шлях із незжатими symbol names; модель не виконує завантажений код, не завантажує довільну IPA автоматично й не під'єднана до production runner. Загальна dyld-сумісність, звичайне завантаження Framework/.dylib під час запуску, arm64e fixups, classic dyld streams, кодові підписи, Objective-C та Swift runtime, Darwin syscalls, системні бібліотеки, app lifecycle, UIKit/графіка та служби Apple залишаються нереалізованими. Збіг ARM64 не замінює ці компоненти. LiveContainer працює всередині iOS; Alpine Linux їх не надає. Тому ця гілка є перевірюваним Mach-O execution prototype, а не способом запускати довільні сучасні IPA.

Інспектор і runner обмежують IPA до 512 MiB; chained rebase preprocessor має окремий ліміт 64 MiB на головний Mach-O. Архівні файли не розпаковуються за шляхами IPA; виконується лише єдиний бінарник із головного `Info.plist`. `/launch` залишається вимкненим за замовчуванням; same-origin не захищає від локальних процесів, а OS sandbox setup має проходити заново перед кожним запуском. Жоден результат Sandbox/QEMU не слід трактувати як перевірку фізичного Minis.
