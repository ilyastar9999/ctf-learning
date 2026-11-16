import type { Module } from '@/data/types';

// Windows Dojo — модуль m03: PE-формат и загрузчик.
export const m03: Module = {
  id: 'm03',
  title: 'PE-формат и загрузчик',
  icon: 'Package',
  tagline: 'Анатомия PE: заголовки, секции, импорт/экспорт, релокации и TLS — язык, на котором говорит любой бинарь.',
  chapters: [
    {
      id: 'm03-ch1',
      title: 'Анатомия PE: от DOS header до секций',
      summary: 'Разбор PE сверху вниз: DOS header, COFF, Optional Header, Data Directories и секции — база для всего реверса Windows-бинарей.',
      blocks: [
        {
          type: 'p',
          text: 'Portable Executable (PE) — единый формат для EXE, DLL и SYS в Windows: что бы ни лежало на диске, загрузчик читает его по одной схеме. Для реверсера PE-структура — это карта: где точка входа (entry point, EP), какие DLL и функции нужны образцу, что спрятано в ресурсах, когда он собран. Официальный источник — спецификация Microsoft PE/COFF Format; на практике достаточно знать поля, влияющие на загрузку, и карту Data Directories.',
        },
        {
          type: 'sub',
          text: 'DOS header и PE signature',
        },
        {
          type: 'p',
          text: 'Файл начинается с **IMAGE_DOS_HEADER** (64 байта): первое поле `e_magic` = `0x5A4D` — буквы `MZ`. Живое поле фактически одно — `e_lfanew` по смещению `0x3C`: это DWORD-смещение до PE-заголовка. Парсер прыгает на `e_lfanew`, валидирует сигнатуру `PE\\0\\0` (`0x00004550`) и дальше читает COFF. Сразу за DOS header лежит DOS stub — легендарное «This program cannot be run in DOS mode»; модифицированный stub — популярное место для шеллкода и водяных знаков упаковщиков.',
        },
        {
          type: 'sub',
          text: 'IMAGE_FILE_HEADER и IMAGE_OPTIONAL_HEADER64',
        },
        {
          type: 'p',
          text: '**IMAGE_FILE_HEADER** (COFF header, 20 байт) — «паспорт» бинаря: `Machine` (`0x8664` x64, `0x014C` x86, `0xAA64` ARM64), `NumberOfSections`, `SizeOfOptionalHeader`, `Characteristics` (например, `0x0002` — executable, `0x2000` — DLL). Поле `TimeDateStamp` — Unix-время линковки в UTC: быстрая оценка возраста семпла и один из ключей кластеризации. Первый пункт проверки — но доверять ему наивно нельзя (см. callout ниже).',
        },
        {
          type: 'p',
          text: '**IMAGE_OPTIONAL_HEADER64** (Magic `0x20B`; у 32-бит PE32 Magic `0x10B`) — центральный блок: `AddressOfEntryPoint` (RVA точки входа), `ImageBase` (по умолчанию `0x140000000` для x64 EXE), `SectionAlignment`/`FileAlignment` (типично `0x1000`/`0x200`), `SizeOfImage`, `SizeOfHeaders`, `Subsystem` (`2` — GUI, `3` — console). Поле `NumberOfRvaAndSizes` (норма — 16) задаёт длину массива Data Directories. EP в первой секции — норма; EP в последней секции — классический маркер упаковщика.',
        },
        {
          type: 'table',
          head: ['Флаг DLLCharacteristics', 'Значение', 'Смысл для анализа'],
          rows: [
            ['`0x0020`', 'HIGH_ENTROPY_VA', 'образ поддерживает high-entropy 64-битный ASLR'],
            ['`0x0040`', 'DYNAMIC_BASE', 'ASLR: база образа рандомизируется при загрузке'],
            ['`0x0100`', 'NX_COMPAT', 'DEP/NX: страницы данных и стека неисполняемые'],
            ['`0x0400`', 'NO_SEH', 'SEH-обработчики регистрировать нельзя'],
            ['`0x4000`', 'GUARD_CF', 'Control Flow Guard (CFG): валидация косвенных вызовов, таблицы в Load Config'],
            ['`0x8000`', 'TERMINAL_SERVER_AWARE', 'учёт терминальной сессии'],
          ],
        },
        {
          type: 'sub',
          text: 'Data Directories, секции и адресация',
        },
        {
          type: 'table',
          head: ['Index', 'Каталог', 'Зачем аналитику'],
          rows: [
            ['0', 'Export', 'EAT: экспортируемые функции, ординалы, forwarders'],
            ['1', 'Import', 'ILT/IAT: карта поведения и зависимостей'],
            ['2', 'Resource', 'иконки, VERSIONINFO, RT_RCDATA payload, RT_MANIFEST'],
            ['4', 'Security', 'таблица сертификатов (Authenticode-подпись)'],
            ['5', 'BaseRelocation', 'релокации `.reloc` — без них ASLR сломает образ'],
            ['6', 'Debug', 'часто живой путь к PDB — след машины разработчика'],
            ['9', 'TLS', 'TLS directory и массив callbacks — код до entry point'],
            ['12', 'IAT', 'адрес IAT (дубликат Import для загрузчика)'],
            ['13', 'Delay Import', 'delay-load DLL: сетевой стек часто именно тут'],
            ['14', 'COM Descriptor', '.NET: IMAGE_COR20_HEADER, managed-образ'],
          ],
        },
        {
          type: 'p',
          text: 'Стандартные секции: `.text` — код (RX); `.rdata` — read-only данные: константы, строки, у MSVC здесь же IAT; `.data` — пишемое; `.rsrc` — ресурсы; `.reloc` — релокации. Нестандартные имена (`UPX0`, `UPX1`, `.aspack`, `.themida`) почти всегда указывают на упаковщик, а секция с флагами write+execute — на самораспаковку. Адресация: **RVA** — смещение от ImageBase; **VA** — фактический адрес в процессе: `VA = ImageBase + RVA`. На диске всё в RVA, в памяти после ASLR ImageBase меняется — поэтому смещения между файлом и дампом сравнивай только через RVA.',
        },
        {
          type: 'code',
          title: 'Разбор заголовков через pefile',
          lang: 'python',
          code: 'import pefile\n\npe = pefile.PE("sample.exe")\nfh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER\nprint("Machine:", hex(fh.Machine), "| Sections:", fh.NumberOfSections)\nprint("TimeDateStamp:", fh.TimeDateStamp, "| Magic:", hex(oh.Magic))\nprint("EP RVA:", hex(oh.AddressOfEntryPoint), "| ImageBase:", hex(oh.ImageBase))\nprint("SizeOfImage:", hex(oh.SizeOfImage), "| DLLChars:", hex(oh.DllCharacteristics))\nfor s in pe.sections:\n    name = s.Name.decode(errors="ignore").rstrip("\\x00")\n    print(f"{name:10s} VA=0x{s.VirtualAddress:X} VS=0x{s.Misc_VirtualSize:X} "\n          f"entropy={s.get_entropy():.2f}")',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'TimeDateStamp подделывают',
          text: 'Компилятору и упаковщику ничего не стоит переписать `TimeDateStamp`. Сверяй время сборки по независимым точкам: Rich header (ключ XOR привязан к таймстампу), debug directory, артефакты в ресурсах и overlay. Расхождение — само по себе индикатор ручной сборки или намеренной обфускации.',
        },
      ],
    },
    {
      id: 'm03-ch2',
      title: 'Импорт и экспорт: IAT, EAT, delay-load',
      summary: 'Как загрузчик понимает, какие функции нужны образцу: ILT/IAT, hint/name table, ординалы, bound и delay-load импорт, EAT и forwarders.',
      blocks: [
        {
          type: 'p',
          text: 'Если заголовки — паспорт, то таблицы импорта и экспорта — биография: по IAT видно, чем образец собирается заниматься. Загрузчик Windows работает с теми же структурами, поэтому понимание IAT/EAT — одновременно и статический анализ, и подготовка к главе о загрузке (m03-ch4).',
        },
        {
          type: 'sub',
          text: 'IMAGE_IMPORT_DESCRIPTOR: ILT и IAT',
        },
        {
          type: 'p',
          text: 'Import table — нуль-терминированный массив **IMAGE_IMPORT_DESCRIPTOR**: `OriginalFirstThunk` (RVA на ILT), `TimeDateStamp`, `ForwarderChain`, `Name` (RVA на имя DLL), `FirstThunk` (RVA на IAT). Конец массива — дескриптор из нулей. ILT (Import Lookup Table) и IAT (Import Address Table) — параллельные массивы **IMAGE_THUNK_DATA**; до загрузки они указывают на одинаковые элементы.',
        },
        {
          type: 'p',
          text: 'Элемент массива: если выставлен старший бит (`0x8000000000000000` на x64) — импорт по ординалу (ordinal import), имя нигде не хранится; иначе RVA на **IMAGE_IMPORT_BY_NAME** — структура `Hint` (WORD, подсказка индекса в EAT) + ASCII-имя функции (hint/name table). При загрузке загрузчик ищет адрес в EAT DLL и вписывает его прямо в IAT; ILT остаётся нетронутым — по нему всегда видно, что именно импортировалось.',
        },
        {
          type: 'sub',
          text: 'Bound и delay-load импорт',
        },
        {
          type: 'p',
          text: 'Bound imports: если `TimeDateStamp` в дескрипторе не ноль, адреса заранее вписаны под конкретную версию DLL — оптимизация старых версий Windows, сегодня редкость, но по ней видно, под чей `ntdll` образ привязывали. Delay-load (Data Directory 13, **IMAGE_DELAYLOAD_DESCRIPTOR**) — противоположность: DLL подгружается при первом вызове через helper `__delayLoadHelper2`. Для конфиг-экстракции это важно: `wininet`, `winhttp`, `WS2_32` в delay-load выглядят в статике чисто, а сетевой стек появляется только после первого обращения.',
        },
        {
          type: 'sub',
          text: 'Экспорт: EAT и forwarders',
        },
        {
          type: 'p',
          text: 'Export table описывается **IMAGE_EXPORT_DIRECTORY** (Data Directory 0): `NumberOfFunctions`, `NumberOfNames`, `Base` (начало ординалов) и три массива — `AddressOfFunctions`, `AddressOfNames`, `AddressOfNameOrdinals`. Forwarder — случай, когда RVA «функции» указывает не на код, а на строку вида `NTDLL.strcpy`: вызов переправляется в чужой модуль. Так классически работают строковые функции `msvcrt` → `ntdll` и часть экспортов `kernelbase` → `ntdll`; для аналитика forwarder — подсказка, где искать реальную реализацию.',
        },
        {
          type: 'p',
          text: 'В чистых утилитах IAT читается как план действий: `WSAStartup` + `connect` — сеть, `RegSetValue` — персистентность, `IsDebuggerPresent` — анти-отладка. Обфускация ломает эту карту: ручная загрузка через `LdrLoadDll`/`LoadLibraryA` + обход EAT по хешу (классика — ROR13), прямые syscalls, резолвер в TLS callback. Тогда IAT сжимается до `VirtualAlloc`/`VirtualProtect`/`GetProcAddress` — и это само по себе вердикт.',
        },
        {
          type: 'table',
          head: ['Подозрительный импорт', 'Что означает'],
          rows: [
            ['`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`', 'инъекция кода в чужой процесс (MITRE T1055)'],
            ['`NtUnmapViewOfSection` + `SetThreadContext`', 'process hollowing'],
            ['`SetWindowsHookEx`', 'глобальные хуки: перехват клавиатуры/мыши'],
            ['`GetAsyncKeyState` / `GetKeyboardState`', 'кейлоггер'],
            ['`URLDownloadToFile` / `InternetOpenUrl`', 'дозагрузка второй стадии'],
            ['`RegSetValue` / `CreateService`', 'персистентность (Run keys, service)'],
            ['`CryptEncrypt` / `CryptAcquireContext`', 'шифрование файлов — ransomware-кластер'],
            ['`IsDebuggerPresent` / `CheckRemoteDebuggerPresent`', 'анти-отладка (m04-ch4)'],
            ['`WSAStartup` + `connect` + `send`', 'C2-канал'],
          ],
        },
        {
          type: 'code',
          title: 'Вывод импортов через pefile',
          lang: 'python',
          code: 'import pefile\n\npe = pefile.PE("sample.exe")\nif hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):\n    for entry in pe.DIRECTORY_ENTRY_IMPORT:\n        print(entry.dll.decode())\n        for imp in entry.imports:\n            name = imp.name.decode() if imp.name else "ord#" + str(imp.ordinal)\n            print(f"  IAT 0x{imp.address:X}  {name}")\nelse:\n    print("[!] импортов нет — почти наверняка упакован")',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Минимальный IAT — это диагноз',
          text: 'Три-пять импортов с `VirtualAlloc`/`VirtualProtect`/`GetProcAddress` — упаковщик или self-resolver. Не трать время на угадывание: проверь Data Directory 13 (Delay Import) на сетевые DLL и сразу планируй run-to-OEP (m04-ch5).',
        },
      ],
    },
    {
      id: 'm03-ch3',
      title: 'Релокации, TLS, ресурсы и .NET',
      summary: 'Механизмы, которые срабатывают до и вокруг основного кода: base relocation, TLS callbacks, ресурсы, Rich header и managed-образы.',
      blocks: [
        {
          type: 'sub',
          text: 'Base relocation',
        },
        {
          type: 'p',
          text: 'Компилятор не знает, по какому адресу образ ляжет в памяти, поэтому абсолютные адреса помечаются и собираются в `.reloc`: цепочку блоков **IMAGE_BASE_RELOCATION** (`VirtualAddress`, `SizeOfBlock`) с записями-WORD: старшие 4 бита — тип, младшие 12 — смещение от `VirtualAddress`. Тип `10` — **IMAGE_REL_BASED_DIR64** (патчим 8 байт на x64), тип `3` — HIGHLOW (4 байта, x86), тип `0` — IMAGE_REL_BASED_ABSOLUTE, чистый паддинг. При ASLR и смещённой базе загрузчик проходит `.reloc` и применяет дельту к каждой записи. EXE с флагом `DYNAMIC_BASE`, но без `.reloc` — аномалия ручной сборки.',
        },
        {
          type: 'sub',
          text: 'TLS directory и callbacks',
        },
        {
          type: 'p',
          text: '**IMAGE_TLS_DIRECTORY** (Data Directory 9) хранит границы статического TLS и `AddressOfCallBacks` — указатель на нуль-терминированный массив адресов функций (**TLS callbacks**). Загрузчик вызывает их при создании процесса до передачи управления на entry point и при каждом attach потока. Легитимно — инициализация CRT и `__declspec(thread)`; у малвари — классическое место первой стадии: анти-отладка и распаковка происходят до того, как аналитик доберётся до EP.',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'TLS callback исполняется раньше entry point',
          text: 'Если в Data Directory 9 лежит непустой массив, брейкпоинт на EP бесполезен: часть работы уже случилась. В x64dbg включи события TLS Callbacks (Options → Preferences → Events) или ставь брейк прямо на адрес из `AddressOfCallBacks`.',
        },
        {
          type: 'sub',
          text: 'Ресурсы (.rsrc)',
        },
        {
          type: 'p',
          text: 'Ресурсы — дерево с типами: `RT_ICON`/`RT_GROUP_ICON` (подделка иконки под легитимное приложение), `RT_VERSION` (VERSIONINFO: компания, версия, оригинальное имя — быстрые IOC, но их часто спуфят), `RT_STRING`, `RT_MANIFEST` (в т.ч. запрошенный уровень UAC `requireAdministrator`). Наиболее интересен `RT_RCDATA` — произвольный blob: там регулярно лежит второй PE или конфиг. MZ-сигнатура внутри RCDATA размером в сотни килобайт — почти всегда дроппер.',
        },
        {
          type: 'sub',
          text: 'Rich header',
        },
        {
          type: 'p',
          text: 'Rich header — неофициальная структура между DOS stub и PE header: блок `DanS`, XOR-ключ привязан к `TimeDateStamp`, дальше — пары (ID инструмента, счётчик): версии Visual Studio, линкера, MASM. Это отпечаток сборочной среды, поэтому Rich header активно используют для фингерпринтинга компилятора и классификации семейств, в том числе в публичных отслеживателях образцов. У упаковщиков и минимальных сборок Rich header часто срезан — тоже маркер.',
        },
        {
          type: 'sub',
          text: '.NET PE',
        },
        {
          type: 'p',
          text: 'Managed-образ распознаётся мгновенно: Data Directory 14 (COM Descriptor) → **IMAGE_COR20_HEADER**, а в импорте — `mscoree._CorExeMain`. Код хранится в IL (CIL), метаданные — в кучах `#~`, `#Strings`, `#US`; ресурсы .NET лежат в отдельном потоке. Для RE это означает почти полный декомпилятор (dnSpyEx/ILSpy, m04-ch7) вместо дизассемблера. Исключение — образы, собранные NGEN: IL превращён в native-код, и путь только через дизассемблер.',
        },
        {
          type: 'table',
          head: ['Аномалия', 'Возможный смысл'],
          rows: [
            ['TLS callbacks при минимальном объёме кода', 'стадия 1: анти-отладка/распаковка до EP'],
            ['EXE с `DYNAMIC_BASE`, но пустым `.reloc`', 'ручная сборка или самодельный loader'],
            ['EP в последней секции', 'упаковщик: stub кладут в конец образа'],
            ['Секция с флагами write+execute', 'самораспаковка или записанный shellcode'],
            ['`RT_RCDATA` с MZ внутри', 'встроенный payload — дроппер'],
            ['Rich header отсутствует', 'кастомный toolchain или упаковщик'],
            ['Debug directory с валидным путём PDB', 'след машины разработчика — IOC'],
            ['`NumberOfSections` = 0 или секции с `SizeOfRawData` = 0 при большом `VirtualSize`', 'анти-анализ или упаковка'],
          ],
        },
      ],
    },
    {
      id: 'm03-ch4',
      title: 'Загрузчик: как образ становится процессом',
      summary: 'Путь образа от CreateProcess до entry point, контроль потока в ntdll и форензик-эхо, которое загрузчик оставляет в памяти.',
      blocks: [
        {
          type: 'p',
          text: 'Файл PE на диске и образ PE в памяти — разные сущности: между ними стоит загрузчик Windows, и он же оставляет форензик-эхо. Понимание его шагов объясняет, почему брейкпоинт на `VirtualAlloc` ловит упаковщик и почему удалённый с диска файл продолжает существовать как mapped image в памяти.',
        },
        {
          type: 'sub',
          text: 'Путь образа: от CreateProcess до entry point',
        },
        {
          type: 'list',
          ordered: true,
          items: [
            'Открытие файла и создание секции: `NtCreateSection` с флагом `SEC_IMAGE` — PE валидируется и создаётся mapped image',
            '`NtMapViewOfSection` — отображение в адресное пространство процесса; при ASLR фактическая база отличается от заявленного `ImageBase`',
            'Релокации: если база сместилась, загрузчик патчит абсолютные адреса по `.reloc` (тип DIR64 на x64)',
            'Импорт: рекурсивная загрузка DLL-зависимостей — каждая DLL проходит те же шаги',
            'Заполнение IAT адресами функций из EAT загруженных DLL',
            'TLS callbacks — исполнение до передачи управления на EP',
            'Защита страниц: `.text` → RX (запрет write), данные → RW — модель W^X; инициализация CFG из Load Config (`GuardCFCheckFunctionPointer`)',
            'Старт главного потока: `RtlUserThreadStart` → `LdrInitializeThunk` → передача управления на `AddressOfEntryPoint`',
          ],
        },
        {
          type: 'p',
          text: 'Управление уходит в ntdll: `RtlUserThreadStart` — точка старта любого user-mode потока, `LdrInitializeThunk` — хук, через который загрузчик доинициализирует процесс (TLS, импорты, internal-этапы вроде `LdrpInitializeProcess`). Всё это происходит до EP, поэтому «брейкпоинт на entry point» не гарантирует первую инструкцию образца — особенно при TLS callbacks или packer stub.',
        },
        {
          type: 'sub',
          text: 'Packers: где они спотыкаются',
        },
        {
          type: 'p',
          text: 'Упаковщик держит оригинальный код в сжатом/зашифрованном виде (entropy секций около 8.0), а его stub при старте выделяет новую память (`VirtualAlloc` RWX), расшифровывает образ, динамически пересобирает импорты и прыгает на **OEP** (original entry point). Момент прыжка — узкое место: память с расшифрованным кодом уже существует, переход RWX → RX в рамках W^X почти всегда виден. Поэтому run-to-OEP работает на подавляющем большинстве упаковщиков (m04-ch5).',
        },
        {
          type: 'sub',
          text: 'Forensic-эхо загрузчика',
        },
        {
          type: 'p',
          text: 'В живом процессе: `PEB.ImageBase` — фактическая база (заявленная могла измениться при ASLR), VAD-записи типа Mapped ссылаются на имя файла образа, рабочий набор (working set) хранит след секций. Объект секции сохраняет полный путь образа (`\\Device\\HarddiskVolume...\\sample.exe`) — поэтому имя малвари живёт в памяти даже после удаления файла. При анализе дампов памяти это мост между процессом и файловым артефактом.',
        },
        {
          type: 'table',
          head: ['Шаг загрузчика', 'Оставляемый артефакт'],
          rows: [
            ['`NtCreateSection(SEC_IMAGE)`', 'объект секции с полным путём образа'],
            ['`NtMapViewOfSection`', 'VAD типа Mapped в адресном пространстве'],
            ['Релокации', 'патченные абсолютные адреса; сама секция `.reloc` в файле'],
            ['Загрузка импорта', 'записи в `PEB.Ldr` (InLoadOrderModuleList), заполненный IAT'],
            ['TLS callbacks', 'исполненный до EP код — след в дампе памяти'],
            ['Защита страниц', 'RX-страницы `.text` в protection VAD'],
            ['CFG-инициализация', 'таблицы Guard CF из Load Config'],
          ],
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Mapped image переживёт удаление файла',
          text: 'Образец, удалённый с диска через секунду после запуска, продолжает жить как объект секции и VAD с именем пути. На live response дамп памяти и Memory Map в Process Explorer — способ вернуть имя образца, которого на диске уже нет.',
        },
      ],
    },
    {
      id: 'm03-ch5',
      title: 'Практика: разбор PE инструментами',
      summary: 'Практический workflow триажа PE: от хешей и pestudio до pefile-скрипта и первичного прохода в x64dbg, с чеклистом подозрительных признаков.',
      blocks: [
        {
          type: 'p',
          text: 'Триаж PE — это дисциплина порядка действий, а не знание всех полей: 10–15 минут на образец хватает, чтобы получить гипотезу (упакован? семейство? поведение?). Workflow ниже сознательно расставляет инструменты по цене минуты: сначала то, что даёт вердикт быстрее всего.',
        },
        {
          type: 'list',
          ordered: true,
          items: [
            'Хеши: MD5 и SHA256, пробивка по VirusTotal/MalwareBazaar — чужой отчёт экономит день',
            'pestudio: автоматические флаги, entropy, подпись, ресурсы, подозрительные импорты',
            'PE-bear или CFF Explorer: ручной аудит заголовков, Data Directories, секций',
            'pefile-скрипт (ниже): entropy секций, аномалии, выгрузка импортов',
            'strings (`-n 8`) и strings UTF-16 (`-e l`): URL, пути, mutex, base64-блобы',
            'Сверка `TimeDateStamp` с Rich header и debug directory',
            'x64dbg первичный проход, если статика малоинформативна',
          ],
        },
        {
          type: 'sub',
          text: 'Инструменты первого прохода',
        },
        {
          type: 'cards',
          items: [
            { title: 'pestudio', text: 'Мгновенный список флагов и индикаторов PE; бесплатной версии достаточно для 90% триажа.' },
            { title: 'PE-bear', text: 'Аккуратный просмотр всех структур PE без правки — удобно сверять поля между собой.' },
            { title: 'CFF Explorer', text: 'Explorer Suite: просмотр и редактирование ресурсов, полей, экспорта.' },
            { title: 'Detect It Easy', text: 'Определение компилятора и упаковщика по сигнатурам; CLI-вариант `diec` для скриптов.' },
          ],
        },
        {
          type: 'p',
          text: 'Что считать аномалией: `NumberOfSections` = 0; нестандартные имена секций (non-standard section names); `SizeOfRawData` = 0 при большом `VirtualSize`; entropy секции выше 7.2; EP в последней секции; большой overlay за последней секцией. По отдельности каждый признак шумит, связка из двух-трёх — почти приговор упаковщику или ручной сборке.',
        },
        {
          type: 'code',
          title: 'pefile triage: заголовки, директории, секции, импорты',
          lang: 'python',
          code: 'import pefile, hashlib, sys\n\npath = sys.argv[1]\ndata = open(path, "rb").read()\nprint("SHA256:", hashlib.sha256(data).hexdigest())\npe = pefile.PE(path)\nfh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER\nprint("Machine:", hex(fh.Machine), "| Sections:", fh.NumberOfSections, "| TS:", fh.TimeDateStamp)\nprint("EP RVA:", hex(oh.AddressOfEntryPoint), "| DLLChars:", hex(oh.DllCharacteristics))\nfor i, d in enumerate(oh.DATA_DIRECTORY):\n    if d.VirtualAddress:\n        print(f"DataDir {i:2d} {d.name:36s} RVA=0x{d.VirtualAddress:X} size=0x{d.Size:X}")\nfor s in pe.sections:\n    name = s.Name.decode(errors="ignore").rstrip("\\x00")\n    flag = " [!] entropy>7.2" if s.get_entropy() > 7.2 else ""\n    print(f"{name:12s} entropy={s.get_entropy():.2f}{flag}")\ntry:\n    for e in pe.DIRECTORY_ENTRY_IMPORT:\n        print(e.dll.decode(), "->", len(e.imports), "imports")\nexcept AttributeError:\n    print("[!] import table отсутствует — упакован?")',
        },
        {
          type: 'sub',
          text: 'x64dbg первичный проход',
        },
        {
          type: 'p',
          text: 'Открывай образец под отладчиком (никогда не двойным кликом) и включи события TLS Callbacks в Options → Preferences → Events. Первый проход — не глубокая отладка, а reconnaissance: где EP, что делают TLS callbacks, сколько памяти выделяется на старте. Разово пройди `erun` и смотри Memory Map: появление новой RWX-секции — признак распаковки в памяти, и это точка перехода к run-to-OEP (m04-ch5).',
        },
        {
          type: 'sub',
          text: 'Чеклист: 10 признаков подозрительного PE',
        },
        {
          type: 'list',
          items: [
            'Entropy секций выше 7.0 — упаковка или шифрование данных',
            'IAT из 3–5 функций: `VirtualAlloc`, `VirtualProtect`, `GetProcAddress`',
            'Нестандартные имена секций или секции с флагами write+execute',
            '`AddressOfEntryPoint` в последней секции или вне первой',
            'TLS callbacks при малом объёме кода',
            '`TimeDateStamp` не согласуется с Rich header или debug directory',
            'Delay-load `wininet`/`winhttp`/`WS2_32` при чистом основном IAT',
            '`RT_RCDATA` размером в сотни килобайт или MZ внутри ресурса',
            '`NumberOfSections` = 0 или секции с `SizeOfRawData` = 0',
            'Заявленная компания в VERSIONINFO при отсутствии подписи — спуфинг под легитимный софт',
          ],
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Срезай шум',
          text: 'В 80% случаев вердикт дают Data Directories и импорты: посмотри индексы 1 (Import), 9 (TLS), 13 (Delay Import), 14 (COM) и IAT — остальное редко меняет мнение. Глубокий разбор секций оставь для целевого анализа, а не для триажа.',
        },
      ],
    },
  ],
};
