import type { Module } from '@/data/types';

// Windows Dojo — модуль m03: PE-формат и загрузчик.
export const m03: Module = {
  id: 'm03',
  title: 'PE-формат и загрузчик',
  icon: 'Package',
  category: 'windows',
  tagline: 'Анатомия PE: заголовки, секции, импорт/экспорт, релокации и TLS — язык, на котором говорит любой бинарь.',
  chapters: [
    {
      id: 'm03-ch1',
      title: 'Анатомия PE: от DOS header до секций',
      summary: 'Разбор PE сверху вниз: DOS header, COFF, Optional Header, Data Directories и секции — база для всего реверса Windows-бинарей.',
      blocks: [
        {
          type: 'p',
          text: 'Portable Executable (PE)— единый формат для EXE, DLL и SYS в Windows:что бы ни лежало на диске, загрузчик читает его по одной схеме. Для реверсера PE-структура — это карта: где точка входа (entry point, EP),какие DLL и функции нужны образцу, что спрятано в ресурсах, когда он собран. Официальный источник — спецификация Microsoft PE/COFF Format;на практике достаточно знать поля, влияющие на загрузку, и карту Data Directories.',
        },
        {
          type: 'sub',
          text: 'DOS header и PE signature',
        },
        {
          type: 'p',
          text: 'Файл начинается с **IMAGE_DOS_HEADER** (64 байта): первое поле `e_magic` =`0x5A4D` — буквы `MZ`. Живое поле фактически одно — `e_lfanew` по смещению `0x3C`: это DWORD-смещение до PE-заголовка. Парсер прыгает на `e_lfanew`, валидирует сигнатуру `PE\\0\\0` (`0x00004550`) и дальше читает COFF.Сразу за DOS header лежит DOS stub— легендарное «This program cannot be run in DOS mode»;модифицированный stub— популярное место для шеллкода и водяных знаков упаковщиков.',
        },
        {
          type: 'sub',
          text: 'IMAGE_FILE_HEADER и IMAGE_OPTIONAL_HEADER64',
        },
        {
          type: 'p',
          text: '**IMAGE_FILE_HEADER** (COFF header, 20 байт) — «паспорт» бинаря: `Machine` (`0x8664` x64,`0x014C` x86,`0xAA64` ARM64),`NumberOfSections`, `SizeOfOptionalHeader`, `Characteristics` (например, `0x0002` — executable,`0x2000` — DLL).Поле `TimeDateStamp` — Unix-время линковки в UTC:быстрая оценка возраста семпла и один из ключей кластеризации. Первый пункт проверки — но доверять ему наивно нельзя (см. callout ниже).',
        },
        {
          type: 'p',
          text: '**IMAGE_OPTIONAL_HEADER64** (Magic`0x20B`; у 32-бит PE32 Magic`0x10B`) — центральный блок: `AddressOfEntryPoint` (RVA точки входа), `ImageBase` ( по умолчанию `0x140000000` для x64 EXE),`SectionAlignment`/`FileAlignment` ( типично `0x1000`/`0x200`), `SizeOfImage`, `SizeOfHeaders`, `Subsystem` (`2` — GUI,`3` — console).Поле `NumberOfRvaAndSizes` ( норма — 16) задаёт длину массива Data Directories. EP в первой секции — норма; EP в последней секции — классический маркер упаковщика.',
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
          text: 'Data Directories,секции и адресация',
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
          text: 'Стандартные секции: `.text` — код (RX);`.rdata` — read-only данные: константы, строки, у MSVC здесь же IAT;`.data` — пишемое; `.rsrc` — ресурсы; `.reloc` — релокации. Нестандартные имена (`UPX0`, `UPX1`, `.aspack`, `.themida`) почти всегда указывают на упаковщик, а секция с флагами write+execute— на самораспаковку. Адресация: **RVA** — смещение от ImageBase;**VA** — фактический адрес в процессе: `VA = ImageBase +RVA`. На диске всё в RVA,в памяти после ASLR ImageBase меняется — поэтому смещения между файлом и дампом сравнивай только через RVA.',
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
          text: 'Компилятору и упаковщику ничего не стоит переписать `TimeDateStamp`. Сверяй время сборки по независимым точкам: Rich header( ключ XOR привязан к таймстампу), debug directory,артефакты в ресурсах и overlay.Расхождение — само по себе индикатор ручной сборки или намеренной обфускации.',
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
          text: 'Если заголовки — паспорт, то таблицы импорта и экспорта — биография: по IAT видно, чем образец собирается заниматься. Загрузчик Windows работает с теми же структурами, поэтому понимание IAT/EAT— одновременно и статический анализ, и подготовка к главе о загрузке (m03-ch4).',
        },
        {
          type: 'sub',
          text: 'IMAGE_IMPORT_DESCRIPTOR: ILT и IAT',
        },
        {
          type: 'p',
          text: 'Import table— нуль-терминированный массив **IMAGE_IMPORT_DESCRIPTOR**: `OriginalFirstThunk` (RVA на ILT),`TimeDateStamp`, `ForwarderChain`, `Name` (RVA на имя DLL),`FirstThunk` (RVA на IAT).Конец массива — дескриптор из нулей. ILT (Import Lookup Table) и IAT (Import Address Table)— параллельные массивы **IMAGE_THUNK_DATA**; до загрузки они указывают на одинаковые элементы.',
        },
        {
          type: 'p',
          text: 'Элемент массива: если выставлен старший бит (`0x8000000000000000` на x64)— импорт по ординалу (ordinal import),имя нигде не хранится; иначе RVA на **IMAGE_IMPORT_BY_NAME** — структура `Hint` (WORD,подсказка индекса в EAT) +ASCII-имя функции (hint/name table).При загрузке загрузчик ищет адрес в EAT DLL и вписывает его прямо в IAT; ILT остаётся нетронутым — по нему всегда видно, что именно импортировалось.',
        },
        {
          type: 'sub',
          text: 'Bound и delay-load импорт',
        },
        {
          type: 'p',
          text: 'Bound imports:если `TimeDateStamp` в дескрипторе не ноль, адреса заранее вписаны под конкретную версию DLL— оптимизация старых версий Windows,сегодня редкость, но по ней видно, под чей `ntdll` образ привязывали. Delay-load (Data Directory 13,**IMAGE_DELAYLOAD_DESCRIPTOR**) — противоположность: DLL подгружается при первом вызове через helper`__delayLoadHelper2`. Для конфиг-экстракции это важно: `wininet`, `winhttp`, `WS2_32` в delay-load выглядят в статике чисто, а сетевой стек появляется только после первого обращения.',
        },
        {
          type: 'sub',
          text: 'Экспорт: EAT и forwarders',
        },
        {
          type: 'p',
          text: 'Export table описывается **IMAGE_EXPORT_DIRECTORY** (Data Directory 0):`NumberOfFunctions`, `NumberOfNames`, `Base` (начало ординалов) и три массива — `AddressOfFunctions`, `AddressOfNames`, `AddressOfNameOrdinals`. Forwarder— случай, когда RVA«функции» указывает не на код, а на строку вида `NTDLL.strcpy`: вызов переправляется в чужой модуль. Так классически работают строковые функции `msvcrt` → `ntdll` и часть экспортов `kernelbase` → `ntdll`; для аналитика forwarder— подсказка, где искать реальную реализацию.',
        },
        {
          type: 'p',
          text: 'В чистых утилитах IAT читается как план действий: `WSAStartup` +`connect` — сеть, `RegSetValue` — персистентность, `IsDebuggerPresent` — анти-отладка. Обфускация ломает эту карту: ручная загрузка через `LdrLoadDll`/`LoadLibraryA` +обход EAT по хешу ( классика — ROR13),прямые syscalls,резолвер в TLS callback.Тогда IAT сжимается до `VirtualAlloc`/`VirtualProtect`/`GetProcAddress` — и это само по себе вердикт.',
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
          text: 'Три-пять импортов с `VirtualAlloc`/`VirtualProtect`/`GetProcAddress` — упаковщик или self-resolver.Не трать время на угадывание: проверь Data Directory 13 (Delay Import) на сетевые DLL и сразу планируй run-to-OEP (m04-ch5).',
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
          text: 'Компилятор не знает, по какому адресу образ ляжет в памяти, поэтому абсолютные адреса помечаются и собираются в `.reloc`: цепочку блоков **IMAGE_BASE_RELOCATION** (`VirtualAddress`, `SizeOfBlock`) с записями-WORD: старшие 4 бита — тип, младшие 12— смещение от `VirtualAddress`. Тип `10` — **IMAGE_REL_BASED_DIR64** ( патчим 8 байт на x64),тип `3` — HIGHLOW (4 байта, x86),тип `0` — IMAGE_REL_BASED_ABSOLUTE,чистый паддинг. При ASLR и смещённой базе загрузчик проходит `.reloc` и применяет дельту к каждой записи. EXE с флагом `DYNAMIC_BASE`, но без `.reloc` — аномалия ручной сборки.',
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
          text: 'Если в Data Directory 9 лежит непустой массив, брейкпоинт на EP бесполезен: часть работы уже случилась. В x64dbg включи события TLS Callbacks (Options→ Preferences→ Events) или ставь брейк прямо на адрес из `AddressOfCallBacks`.',
        },
        {
          type: 'sub',
          text: 'Ресурсы (.rsrc)',
        },
        {
          type: 'p',
          text: 'Ресурсы — дерево с типами: `RT_ICON`/`RT_GROUP_ICON` ( подделка иконки под легитимное приложение), `RT_VERSION` (VERSIONINFO:компания, версия, оригинальное имя — быстрые IOC,но их часто спуфят), `RT_STRING`, `RT_MANIFEST` ( в т.ч. запрошенный уровень UAC`requireAdministrator`). Наиболее интересен `RT_RCDATA` — произвольный blob:там регулярно лежит второй PE или конфиг. MZ-сигнатура внутри RCDATA размером в сотни килобайт — почти всегда дроппер.',
        },
        {
          type: 'sub',
          text: 'Rich header',
        },
        {
          type: 'p',
          text: 'Rich header— неофициальная структура между DOS stub и PE header:блок `DanS`, XOR-ключ привязан к `TimeDateStamp`, дальше — пары (ID инструмента, счётчик): версии Visual Studio,линкера, MASM.Это отпечаток сборочной среды, поэтому Rich header активно используют для фингерпринтинга компилятора и классификации семейств, в том числе в публичных отслеживателях образцов. У упаковщиков и минимальных сборок Rich header часто срезан — тоже маркер.',
        },
        {
          type: 'sub',
          text: '.NET PE',
        },
        {
          type: 'p',
          text: 'Managed-образ распознаётся мгновенно: Data Directory 14 (COM Descriptor)→ **IMAGE_COR20_HEADER**, а в импорте — `mscoree._CorExeMain`. Код хранится в IL (CIL),метаданные — в кучах `#~`, `#Strings`, `#US`; ресурсы .NET лежат в отдельном потоке. Для RE это означает почти полный декомпилятор (dnSpyEx/ILSpy, m04-ch7) вместо дизассемблера. Исключение — образы, собранные NGEN: IL превращён в native-код, и путь только через дизассемблер.',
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
          text: 'Файл PE на диске и образ PE в памяти — разные сущности: между ними стоит загрузчик Windows,и он же оставляет форензик-эхо. Понимание его шагов объясняет, почему брейкпоинт на `VirtualAlloc` ловит упаковщик и почему удалённый с диска файл продолжает существовать как mapped image в памяти.',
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
            'Защита страниц: `.text` → RX( запрет write),данные → RW— модель $W^X$;инициализация CFG из Load Config(`GuardCFCheckFunctionPointer`)',
            'Старт главного потока: `RtlUserThreadStart` → `LdrInitializeThunk` → передача управления на `AddressOfEntryPoint`',
          ],
        },
        {
          type: 'p',
          text: 'Управление уходит в ntdll:`RtlUserThreadStart` — точка старта любого user-mode потока, `LdrInitializeThunk` — хук, через который загрузчик доинициализирует процесс (TLS,импорты, internal-этапы вроде `LdrpInitializeProcess`). Всё это происходит до EP,поэтому «брейкпоинт на entry point»не гарантирует первую инструкцию образца — особенно при TLS callbacks или packer stub.',
        },
        {
          type: 'sub',
          text: 'Packers:где они спотыкаются',
        },
        {
          type: 'p',
          text: 'Упаковщик держит оригинальный код в сжатом/зашифрованном виде (entropy секций около 8.0),а его stub при старте выделяет новую память (`VirtualAlloc` RWX),расшифровывает образ, динамически пересобирает импорты и прыгает на **OEP** (original entrypoint).Момент прыжка — узкое место: память с расшифрованным кодом уже существует, переход RWX→ RX в рамках $W^X$ почти всегда виден. Поэтому run-to-OEP работает на подавляющем большинстве упаковщиков (m04-ch5).',
        },
        {
          type: 'sub',
          text: 'Forensic-эхо загрузчика',
        },
        {
          type: 'p',
          text: 'В живом процессе: `PEB.ImageBase` — фактическая база (заявленная могла измениться при ASLR),VAD-записи типа Mapped ссылаются на имя файла образа, рабочий набор (working set) хранит след секций. Объект секции сохраняет полный путь образа (`\\Device\\HarddiskVolume...\\sample.exe`) — поэтому имя малвари живёт в памяти даже после удаления файла. При анализе дампов памяти это мост между процессом и файловым артефактом.',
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
          text: 'Образец, удалённый с диска через секунду после запуска, продолжает жить как объект секции и VAD с именем пути. На live response дамп памяти и Memory Map в Process Explorer— способ вернуть имя образца, которого на диске уже нет.',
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
          text: 'Триаж PE— это дисциплина порядка действий, а не знание всех полей: 10–15 минут на образец хватает, чтобы получить гипотезу (упакован? семейство? поведение?). Workflow ниже сознательно расставляет инструменты по цене минуты: сначала то, что даёт вердикт быстрее всего.',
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
            { title: 'pestudio', text: 'Мгновенный список флагов и индикаторов PE;бесплатной версии достаточно для 90% триажа.' },
            { title: 'PE-bear', text: 'Аккуратный просмотр всех структур PE без правки — удобно сверять поля между собой.' },
            { title: 'CFF Explorer', text: 'Explorer Suite:просмотр и редактирование ресурсов, полей, экспорта.' },
            { title: 'Detect It Easy', text: 'Определение компилятора и упаковщика по сигнатурам; CLI-вариант `diec` для скриптов.' },
          ],
        },
        {
          type: 'p',
          text: 'Что считать аномалией: `NumberOfSections` = 0;нестандартные имена секций (non-standard section names);`SizeOfRawData` = 0 при большом `VirtualSize`; entropy секции выше 7.2; EP в последней секции; большой overlay за последней секцией. По отдельности каждый признак шумит, связка из двух-трёх — почти приговор упаковщику или ручной сборке.',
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
          text: 'Открывай образец под отладчиком (никогда не двойным кликом) и включи события TLS Callbacks в Options→ Preferences→ Events.Первый проход — не глубокая отладка, а reconnaissance:где EP,что делают TLS callbacks,сколько памяти выделяется на старте. Разово пройди `erun` и смотри Memory Map:появление новой RWX-секции — признак распаковки в памяти, и это точка перехода к run-to-OEP (m04-ch5).',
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
          text: 'В 80% случаев вердикт дают Data Directories и импорты: посмотри индексы 1 (Import), 9 (TLS), 13 (Delay Import), 14 (COM) и IAT— остальное редко меняет мнение. Глубокий разбор секций оставь для целевого анализа, а не для триажа.',
        },
      ],
    },
    {
      id: 'm03-ch6',
      title: 'PE-заголовки руками: парсинг на Python',
      summary: 'Полный разбор PE-заголовков без библиотек: собираем минимальный валидный PE64 прямо в памяти и парсим его struct-ом — DOS header, COFF, Optional, DataDirectory, секции, RVA→offset.',
      blocks: [
        { type: 'p', text: 'pefile, pestudio и PE-bear дают готовый ответ, но парсер, написанный руками, — это окончательное понимание раскладки из m03-ch1:ты больше не «смотишь в PE-bear»,а знаешь, откуда каждая цифра. Практические поводы написать свой парсер: Pyodide и чистые Python-окружения без pip (pefile недоступен), учебные и экзаменационные задачи «распечатай заголовки PE»,а также разбор битых/нестандартных образцов, которые библиотеки отказываются читать. Код этой главы самодостаточен: он сам собирает минимальный валидный PE64 прямо в памяти и тут же его парсит — runnable без единого файла.'},
        { type: 'sub', text: 'Шаг 1:собираем подопытный PE в памяти'},
        { type: 'p', text: 'Чтобы парсер был честным, ему нужен настоящий PE.Мы соберём его по схеме из m03-ch1: DOS header 64 байта (живое поле одно — e_lfanew по смещению 0x3C),сигнатура PE\\0\\0, COFF header 20 байт, Optional header PE32+ (112 байт) плюс 16 пустых Data Directory(по 8 байт — итого SizeOfOptionalHeader 240),таблица секций по 40 байт на запись. Две секции: исполняемый .text и .idata с непустой директорией Import— так, чтобы в выводе было что разбирать. Заголовки добиваются нулями до FileAlignment (0x200),тела секций кладутся по PointerToRawData.'},
        { type: 'code', title: 'Сборка минимального PE64 + полный парсер заголовков', lang: 'python', runnable: true, code: `import math
import struct
from datetime import datetime, timezone

def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for x in data:
        freq[x] += 1
    e = 0.0
    for f in freq:
        if f:
            p = f / len(data)
            e -= p * math.log2(p)
    return e

# ---------- 1. Собираем минимальный валидный PE64 в памяти ----------
dos = bytearray(0x80)
dos[0:2] = b'MZ'
struct.pack_into('<I', dos, 0x3C, 0x80)      # e_lfanew: PE-заголовок сразу за DOS

b = bytearray(dos)
b += b'PE\\x00\\x00'                           # сигнатура
b += struct.pack('<HHIIIHH',                 # IMAGE_FILE_HEADER (20 байт)
    0x8664,      # Machine: x64 (0x014C x86, 0xAA64 ARM64)
    2,           # NumberOfSections
    1700000000,  # TimeDateStamp: Unix-время линковки
    0, 0,        # символьной таблицы нет
    240,         # SizeOfOptionalHeader: 112 + 16*8
    0x0022)      # Characteristics: executable + large addresses

b += struct.pack('<H2B5IQ2I6H4I2H4Q2I',      # IMAGE_OPTIONAL_HEADER64 (112 байт)
    0x20B,       # Magic: PE32+ (у PE32 - 0x10B)
    14, 0,       # linker 14.0
    0x200, 0, 0,
    0x1000,      # AddressOfEntryPoint (это RVA!)
    0x1000,      # BaseOfCode
    0x140000000, # ImageBase, типичная для x64 EXE
    0x1000, 0x200,        # SectionAlignment / FileAlignment
    6, 0, 0, 6, 0, 0,     # версии OS/Image/Subsystem
    0, 0x3000, 0x200, 0,  # Win32Ver, SizeOfImage, SizeOfHeaders, CheckSum
    3, 0x0160,            # Subsystem=console; DllChars: HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT
    0x100000, 0x1000,     # стек reserve/commit
    0x100000, 0x1000,     # heap reserve/commit
    0, 16)                # LoaderFlags, NumberOfRvaAndSizes

data_dirs = [(0, 0)] * 16
data_dirs[1] = (0x2000, 0x28)                # Import Directory -> на секцию .idata
for rva, size in data_dirs:
    b += struct.pack('<II', rva, size)

b += struct.pack('<8sIIIIIIHHI', b'.text\\x00\\x00', 0x400, 0x1000, 0x200, 0x200,
                 0, 0, 0, 0, 0x60000020)     # CODE|EXECUTE|READ
b += struct.pack('<8sIIIIIIHHI', b'.idata\\x00', 0x100, 0x2000, 0x200, 0x400,
                 0, 0, 0, 0, 0xC0300040)     # INITIALIZED_DATA|READ|WRITE

b += b'\\x00' * (0x200 - len(b))              # добивка заголовков до FileAlignment
b += b'\\xCC' * 0x200                          # 'код' .text: заглушка int3
b += b'\\x00' * 0x200                          # тело .idata
pe = bytes(b)

# ---------- 2. Парсер: те же шаги, что делает загрузчик ----------
def parse_pe(data):
    assert data[:2] == b'MZ', 'нет DOS-сигнатуры MZ'
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]      # прыжок по e_lfanew
    assert data[e_lfanew:e_lfanew + 4] == b'PE\\x00\\x00', 'нет сигнатуры PE'
    off = e_lfanew + 4
    machine, nsec, ts, _p, _n, opt_size, chars = struct.unpack_from('<HHIIIHH', data, off)
    oh = off + 20                                           # Optional header за COFF
    magic = struct.unpack_from('<H', data, oh)[0]
    assert magic in (0x10B, 0x20B), 'неизвестная магия OptionalHeader'

    print('=== COFF (IMAGE_FILE_HEADER) ===')
    print('Machine    = 0x%X (%s)' % (machine,
          {0x8664: 'x64', 0x14C: 'x86', 0xAA64: 'ARM64'}.get(machine, '?')))
    print('Sections   = %d' % nsec)
    print('TimeDateStamp = %d (%s)' % (ts, datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')))
    print('Characteristics = 0x%04X%s' % (chars, ' [DLL]' if chars & 0x2000 else ' [EXE]'))

    if magic == 0x20B:
        fields = struct.unpack_from('<H2B5IQ2I6H4I2H4Q2I', data, oh)
        dd_off = oh + 112
    else:  # PE32: ImageBase 4 байта, стек/heap 4-байтные, DD со смещения 96
        fields = struct.unpack('<H2B5IIII2I6H4I2H4I2I', data[oh:oh + 96])
        dd_off = oh + 96
    (ep, image_base, salign, falign, size_image, size_hdr,
     subsystem, dllchars, ndirs) = (fields[6], fields[8], fields[9], fields[10],
                                    fields[18], fields[19], fields[21], fields[22], fields[28])

    print('')
    print('=== Optional header (magic 0x%X = PE%s) ===' % (magic, '32+' if magic == 0x20B else '32'))
    print('EP RVA     = 0x%X   ImageBase = 0x%X' % (ep, image_base))
    print('Alignments = Section 0x%X / File 0x%X' % (salign, falign))
    print('SizeOfImage= 0x%X   SizeOfHeaders = 0x%X' % (size_image, size_hdr))
    print('Subsystem  = %d (%s)' % (subsystem, {2: 'GUI', 3: 'console'}.get(subsystem, '?')))
    dflags = [n for bit, n in [(0x20, 'HIGH_ENTROPY_VA'), (0x40, 'DYNAMIC_BASE (ASLR)'),
                               (0x100, 'NX_COMPAT (DEP)'), (0x400, 'NO_SEH'), (0x4000, 'GUARD_CF')]
              if dllchars & bit]
    print('DllChars   = 0x%04X -> %s' % (dllchars, ', '.join(dflags) or 'защит нет'))

    names = ['Export', 'Import', 'Resource', 'Exception', 'Security', 'BaseReloc',
             'Debug', 'Arch', 'GlobalPtr', 'TLS', 'LoadConfig', 'BoundImport',
             'IAT', 'DelayImport', 'CLR', 'Reserved']
    print('')
    print('=== DataDirectory (только непустые) ===')
    for i in range(min(ndirs, 16)):
        rva, size = struct.unpack_from('<II', data, dd_off + i * 8)
        if rva or size:
            print('  [%2d] %-12s RVA=0x%X size=0x%X' % (i, names[i], rva, size))

    print('')
    print('=== Секции ===')
    print('%-9s %-9s %-9s %-7s %-7s %-4s %s' % ('Name', 'VirtSize', 'VirtAddr', 'RawSize', 'RawPtr', 'RWE', 'Entropy'))
    ep_sec = None
    for i in range(nsec):
        nm8, vsz, va, rsz, rptr, _pr, _pl, _nr, _nl, sflags = \\
            struct.unpack_from('<8sIIIIIIHHI', data, oh + opt_size + 40 * i)
        nm = nm8.rstrip(b'\\x00').decode('ascii', 'replace')
        body = data[rptr:rptr + rsz] if rsz else b''
        rwx = ('X' if sflags & 0x20000000 else '-') + ('W' if sflags & 0x80000000 else '-') + ('R' if sflags & 0x40000000 else '-')
        print('%-9s 0x%06X 0x%06X 0x%05X 0x%05X %-4s %.2f' % (nm, vsz, va, rsz, rptr, rwx, entropy(body)))
        if sflags & 0x20000000 and sflags & 0x80000000:
            print('    [!] секция исполняемая И записываемая: самораспаковка или шеллкод')
        if va <= ep < va + max(vsz, 1):
            ep_sec = nm
    print('')
    print('Вердикт: EP 0x%X лежит в секции %s - %s' % (ep, ep_sec, 'норма' if ep_sec == '.text' else 'подозрительно, для упаковщика характерно'))
    return oh, opt_size, nsec

def rva_to_off(rva, data, oh, opt_size, nsec):
    # Внутри секции: file_offset = RVA - VirtualAddress + PointerToRawData
    for i in range(nsec):
        _nm, vsz, va, rsz, rptr = struct.unpack_from('<8sIIII', data, oh + opt_size + 40 * i)[:5]
        if va <= rva < va + max(vsz, rsz):
            return rptr + (rva - va)
    return None  # не попали ни в одну секцию: заголовки или overlay

oh, opt_size, nsec = parse_pe(pe)
for r in (0x1000, 0x2000):
    off = rva_to_off(r, pe, oh, opt_size, nsec)
    print('RVA 0x%X -> файловый офсет %s' % (r, hex(off) if off is not None else 'вне секций'))`},
        { type: 'p', text: 'Разбор вывода. Блок COFFповторяет «паспорт»: Machine 0x8664говорит, что это x64-образ, TimeDateStampпечатается и числом, и датой — быстрая оценка возраста. Блок Optional headerпоказывает EPкак RVA(не абсолютный адрес! в памяти EP = ImageBase + RVA),выравнивания и флаги защит из DllCharacteristics— собранный нами 0x0160распечатался как HIGH_ENTROPY_VA + DYNAMIC_BASE + NX_COMPAT,то есть ASLRи DEPвключены. DataDirectoryнапечатал только непустую запись [1] Import— так в триаже и ищут: пустые каталоги не читают. Таблица секций даёт колонку RWE(права страницы) и энтропию: у наших заглушек энтропия 0.00 (int3и нули — монотонные данные), у упакованных секций в реальных образцах она под 8.0.Вердикт «EPв .text— норма» — то самое правило триажа из m03-ch1: EPв последней секции у упаковщиков.'},
        { type: 'table', head: ['Печатается', 'На что смотреть', 'Что делать при аномалии'], rows: [
          ['Machine / Characteristics', 'Архитектура и тип (EXE/DLL)', 'Несовпадение Machine и секций — ручная сборка; DLL-флаг у «утилиты» — sideload-заготовка'],
          ['TimeDateStamp', 'Возраст сборки (UTC)', 'Сверять с Rich header и debug directory: расхождение = подделка (m03-ch3)'],
          ['DllChars', 'ASLR/DEP/CFG защиты', 'Отсутствие NX_COMPAT у 64-бит EXE — намеренно слабая сборка под эксплойт'],
          ['DataDirectory (непустые)', 'Какие механизмы живы: Import, TLS, Delay, Reloc, CLR', 'Пустая Import Directory при живом коде — резолв в рантайме; непустой TLS при малом коде — стадия до EP'],
          ['RWE секций', 'Права страниц', 'Флаг X+W (исполняемая и записываемая) — самораспаковка или шеллкод'],
          ['Entropy', 'Сжатость/шифрование данных секции', 'Выше 7.2 — упаковка или шифрование; у .text чистого образца — 5-6.5'],
          ['EP-секция', 'Норма — первая (.text)', 'EP в последней секции или в RWX — упаковщик, план run-to-OEP (m04-ch5)'],
        ]},
        { type: 'sub', text: 'RVA→ файловый офсет: главная формула' },
        { type: 'p', text: 'Один и тот же адрес существует в двух координатах: RVA(в заголовках и в памяти до загрузки) и файловый офсет (позиция в байтах файла). Формула перехода внутри секции: file_offset = RVA − VirtualAddress + PointerToRawData.В нашем образце EP RVA 0x1000лежит в .text (VA 0x1000, raw 0x200),значит файловый офсет = 0x1000 − 0x1000 + 0x200 = 0x200— парсер печатает именно это. До первой секции (внутри заголовков) RVAравен офсету напрямую. Формула нужна везде, где ты переходишь от декомпилятора (адреса в памяти) к правке файла (патчинг в r06-ch4: «RVA 0x29CC =файловый 0x1FCCу #83» — это ровно эта формула) и к извлечению ресурсов или overlay.'},
        { type: 'list', items: [
          '**Прыжок только по e_lfanew** — DOS header фиксирован, а позиция PE-заголовка нет: парсер, читающий «PE» на адресе 0x40, сломается на первом же нестандартном образе.',
          '**SizeOfOptionalHeader обязателен для прыжка к секциям** — у чужих/битых образцов он не всегда 240; заодно проверяй magic (0x20B/0x10B), чтобы выбрать 64- или 32-разбор.',
          '**VirtualSize vs SizeOfRawData**: VirtualSize может быть 0 (тогда берут RawSize) или больше RawSize — остаток в памяти обнуляется (классический BSS). RawSize больше VirtualSize — читай только VirtualSize байт.',
          '**Имя секции — ровно 8 байт** без терминатора: 8-символьные имена не имеют нуля, rstrip по \\x00 обязателен.',
          '**NumberOfRvaAndSizes** может быть меньше 16 — читай каталоги с ограничением, иначе выйдешь за Optional header.',
          '**CheckSum EXE никто не проверяет**: подделка не мешает запуску, но ломает подпись — несоответствие пересчитанному значению само по себе IOC.',
        ]},
        { type: 'callout', variant: 'tip', title: 'Как растить этот парсер', text: 'Это каркас: каждый непустой каталог из DataDirectoryпарсится по своему смещению — Import (1)в m03-ch2, TLS (9)и Reloc (5)в m03-ch3, Delay Import (13)в m03-ch7.Порядок расширения: сначала печатай RVA/sizeкаталога, потом добавляй разбор его структуры по тем же struct-форматам. Для реальных файлов добавь чтение файла в bytesи тот же parse_pe— код выше не меняется.'},
      ],
    },
    {
      id: 'm03-ch7',
      title: 'Импорт, экспорт и релокации: что это говорит реверсеру',
      summary: 'Взгляд реверсера на три таблицы: как GetProcAddress находит функцию по имени, как ловят IAT-хуки, что даёт delay-load и что ломается без релокаций. Кейс duckerz #83: минимальный IAT как диагноз.',
      blocks: [
        { type: 'p', text: 'В m03-ch2разобраны сами структуры импорта и экспорта; здесь та же тема с другой стороны — реверсера, который по этим таблицам принимает решения. Три вопроса, на которые отвечают таблицы: откуда образец берёт чужие функции (импорт и экспорт), как найти нужную функцию вручную, когда символов нет, и переживёт ли код переезд в памяти (релокации). Плюс самый частый практический вопрос триажа: что означает маленький IAT.' },
        { type: 'sub', text: 'Поиск функции по имени: как на самом деле работает GetProcAddress' },
        { type: 'p', text: 'Механика поиска по экспорту DLL:имя ищется в массиве AddressOfNames(в реальном PEимена отсортированы, поэтому загрузчик делает бинарный поиск); найденный индекс iподставляется в массив AddressOfNameOrdinals— там лежит индекс в AddressOfFunctions;берём RVAпо этому индексу и прибавляем ImageBase.Ординал функции =этот индекс плюс поле Baseиз IMAGE_EXPORT_DIRECTORY.Отдельный случай — форвардер: если RVAуказывает внутрь самой export directory(а не на код), по этому адресу лежит не байты кода, а ASCII-строка вида NTDLL.strcpy— вызов переправляется в другой модуль. Весь маршрут ниже проделан руками на миниатюрной модели экспортной таблицы (код самодостаточен, файла не требует):' },
        { type: 'code', title: 'Поиск по EAT руками (runnable)', lang: 'python', runnable: true, code: `EXPORT_RVA, EXPORT_SIZE = 0x8000, 0x100   # границы самой export directory

# AddressOfFunctions: RVA кода по индексу (индекс = ординал - Base)
functions = [0x1500, 0x1810, 0x2A40, 0x8030]
# строки имён и строка форвардера лежат в одном пуле строк DLL:
strings = {
    0x9000: b'GetConfig\\x00',
    0x9010: b'DecryptFlag\\x00',
    0x9020: b'Setup\\x00',
    0x9030: b'strcpy\\x00',
    0x8030: b'NTDLL.strcpy\\x00',   # по RVA 0x8030 лежит не код, а текст форвардера
}
name_ptrs = [0x9000, 0x9010, 0x9020, 0x9030]   # AddressOfNames (в реале отсортирован)
name_ords = {0x9000: 1, 0x9010: 2, 0x9020: 0, 0x9030: 3}  # AddressOfNameOrdinals
BASE = 1                                        # поле Base из IMAGE_EXPORT_DIRECTORY

def get_str(rva):
    return strings.get(rva, b'\\x00\\x00'.replace(b'\\x00\\x00', b'')).decode('ascii', 'replace')

def resolve(name):
    # шаг 1: имя -> индекс в массиве имён (в реале бинарный поиск)
    for p in name_ptrs:
        if strings.get(p, b'').split(b'\\x00')[0].decode() == name:
            idx = name_ords[p]                  # шаг 2: индекс имени -> индекс функции
            rva = functions[idx]                # шаг 3: RVA кода
            if EXPORT_RVA <= rva < EXPORT_RVA + EXPORT_SIZE:
                # RVA внутри export directory = форвардер: там лежит текст
                return 'FORWARDER -> ' + strings[rva].split(b'\\x00')[0].decode()
            return 'RVA 0x%X (ordinal %d)' % (rva, BASE + idx)
    return None  # GetProcAddress вернёт NULL, GetLastError = 127 (ERROR_PROC_NOT_FOUND)

for want in ['DecryptFlag', 'Setup', 'strcpy', 'Nope']:
    print('%-10s -> %s' % (want, resolve(want) or 'NULL (ERROR 127: PROC_NOT_FOUND)'))

# импорт по ординалу имени не ищет вовсе: загрузчик сразу берёт functions[ord - Base]
print('')
print('импорт по ординалу 2 -> RVA 0x%X (имени нигде нет: статика его не увидит)'
      % functions[2 - BASE])`},
        { type: 'p', text: 'Вывод показывает три исхода поиска: обычная функция (DecryptFlag-> RVA 0x2A40,ординал 3),форвардер (strcpy— RVAпопал в границы export directory,и по нему лежит текст NTDLL.strcpy)и промах (NULLс ошибкой 127).Где это нужно на практике: в шеллкод-резолверах (m02-ch3)та же механика, только вместо сравнения строк — сравнение хэша имени; при разборе дампов и memory-mappedобразцов без символов; и при чтении форвардеров — подсказка, где искать реальную реализацию (строковые функции msvcrtна самом деле живут в ntdll).'},
        { type: 'sub', text: 'IAT-хуки: механика и детект'},
        { type: 'p', text: 'В файле на диске элемент IATсодержит RVAзаписи hint/name(то есть имя функции); заполняться реальными адресами IATначинает только при загрузке — загрузчик проходит ILTи вписывает в IATадреса из EAT DLL.Отсюда главная особенность: IAT-хук живёт только в памяти. Перехватчик (EDR,утилита, зловред) перезаписывает заполненный элемент IATна свой адрес, и все call-через-IAT идут к нему; ILTпри этом остаётся нетронутой, поэтому «что импортировалось» видно по-прежнему, а вот куда ведёт вызов — уже нет.'},
        { type: 'p', text: 'Детект строится на инварианте: после загрузки каждый элемент IATдолжен указывать в пределы модуля, чьё имя стоит в дескрипторе импорта (от ImageBaseдо ImageBase + SizeOfImageэтой DLL).Проверка: для каждого элемента IATнайти модуль по адресу, сверить с заявленным в дескрипторе; не совпало — хук или форвардер (форвардеры резолвятся честно, но указывают на другой модуль — их исключают по списку). Инструменты, которые делают это автоматически: PE-sieve(сканирует память живого процесса и репортит патчи IATи inline-хуки), Volatility-плагин apihooksпо дампу. В декомпиляторе без таких инструментов признак косвенный: вызов через IATуходит по адресу, который не бьётся с ожидаемой DLL.'},
        { type: 'table', head: ['Сигнал', 'Что это значит', 'Что делать'], rows: [
          ['Элемент IAT указывает в другой модуль, чем заявлено в дескрипторе', 'IAT-хук (или честный форвардер)', 'PE-sieve / apihooks; сверить с ILT: имя в ILT честное, адрес в IAT подменён'],
          ['IAT в файле на диске заполнен адресами, а не RVA имён', 'Bound imports (привязка к конкретной версии DLL)', 'Норма для старых сборок; по таймстампу дескриптора видно, под чью версию DLL привязывали'],
          ['IAT пуст, а код работает', 'Резолв в рантайме: LoadLibrary+GetProcAddress или delay-load', 'Искать Data Directory 13 и обходы EAT (m02-ch3)'],
          ['IAT и ILT расходятся в дампе памяти', 'В IAT записали чужой адрес после загрузки', 'Признак перехвата; сравнить с эталонной загрузкой на чистой машине'],
        ]},
        { type: 'sub', text: 'Delay-load:чистый IATпри живой сети'},
        { type: 'p', text: 'Delay-load (Data Directory 13)откладывает загрузку DLLдо первого вызова: в таблице импортов стоит дескриптор IMAGE_DELAYLOAD_DESCRIPTOR,а каждая ячейка его IATуказывает на helper (__delayLoadHelper2).При первом вызове helperгрузит DLL (LoadLibrary),находит функцию и вписывает настоящий адрес — дальше вызовы идут напрямую. Для реверсера это два следствия. Первое: статический IATчист: сетевые и криптографические DLL (wininet, winhttp, WS2_32, bcrypt)прячутся в delay-таблицу и в основном импорте не видны — pefileпоказывает их в DIRECTORY_ENTRY_DELAY_IMPORT,а в PE-bearэто Data Directory 13.Второе: в динамике первая нагрузка происходит не на EP,а на первом вызове delayed-функции — брейк на LoadLibrary/LdrLoadDllи на helperпоказывает момент появления сетевого стека. Пара «чистый основной IAT +непустая Data Directory 13с сетевыми DLL»— сильный маркер умышленного занижения видимости.'},
        { type: 'sub', text: 'Релокации: что ломается без них'},
        { type: 'p', text: 'Релокации (m03-ch3)с точки зрения реверсера — это ответ на вопрос «переживёт ли код переезд». Загрузчик считает дельту (фактическая база минус ImageBaseиз заголовка) и патчит каждую DIR64-запись в .reloc.Три практических следствия. Первое: если ты сам мапишь PEв память — эмулятор (Unicorn), manual mapper,восстановление дампа в файл — применить релокации обязан ты, иначе при несовпавшей базе все абсолютные адреса укажут мимо и код упадёт на первом же callпо абсолютному адресу. Типичный краш «чужого» дроппера под эмулятором — именно неприменённые релоки. Второе: шеллкод без .relocобязан быть position-independent:только RIP-относительная адресация, никаких абсолютных адресов — поэтому он и переживает любой адрес. Третье: EXEс флагом DYNAMIC_BASE,но с пустой секцией .reloc— ручная сборка или урезанный упаковщик (см. m03-ch3)— аномалия для триажа.'},
        { type: 'sub', text: 'Кейс duckerz#83: минимальный IATкак диагноз'},
        { type: 'p', text: 'super_protected_bank.exe (duckerz#83, PE32+ console)— учебный пример того, как IATсужает поиск. objdumpпоказывает: 9 DLL, 58импортов, и все — канонический рантайм: KERNEL32 (14функций CRT-старта) плюс восемь api-ms-win-crt-* (UCRT: heap, stdio, string, mathи т.д.). Ни wininet,ни advapi32,ни bcrypt:через этот импорт невозможны ни сеть, ни реестр, ни криптографические вызовы. Диагноз: SHA-256и расшифровка реализованы прямо в .text(самописный decodeс movabs-константами), флаг собирается на месте — значит, мониторить APIбессмысленно, работать надо с кодом: найти проверку пина и патчить jneпосле неё (файловый офсет 0x1FCC, RVA 0x29CC),чтобы decodeвыполнился при любом вводе.'},
        { type: 'code', title: 'Проверка IAT реального образца (objdump)', lang: 'bash', code: `$ objdump -p super_protected_bank.exe | grep -A17 "KERNEL32.dll"
        DLL Name: KERNEL32.dll
        0000c2e0  DeleteCriticalSection
        0000c2e8  EnterCriticalSection
        0000c2f8  GetLastError
        0000c300  GetModuleHandleA
        0000c308  GetProcAddress
        0000c320  LoadLibraryA
        0000c330  SetUnhandledExceptionFilter
        0000c338  TlsGetValue
        0000c340  VirtualProtect
        0000c348  VirtualQuery
        ...                               # всего 14 функций KERNEL32
$ objdump -p super_protected_bank.exe | grep -c "DLL Name"   # (в русской локали: "Имя DLL")
9
$ objdump -p super_protected_bank.exe | grep "DLL Name"
  KERNEL32.dll + api-ms-win-crt-{environment,heap,math,private,runtime,stdio,string,time}`},
        { type: 'p', text: 'Отдельная ловушка этого кейса: в IATвидны GetProcAddressи LoadLibraryA— по m03-ch2это маркеры динамического разрешения. Но здесь они не признак обфускации: их вызывает CRT-стартап MinGW(компилятор виден по api-ms-win-crt-*и Rich header).Урок: признак читается только в контексте полного набора импортов — если весь IATэто CRT-стартап, это чистый C-бинарь; если весь IATэто LoadLibrary+GetProcAddress+VirtualAllocбез всего остального — вот тогда резолвер.'},
        { type: 'list', items: [
          '**Поиск по имени**: имя -> индекс в AddressOfNames -> индекс в AddressOfFunctions -> RVA; ординал = индекс + Base.',
          '**Форвардер**: RVA внутри границ export directory — по нему лежит текст DLL.функция, а не код; реализация живёт в другом модуле.',
          '**IAT-хуки живут в памяти**: в файле IAT хранит имена; детект — сверка адресов IAT с EAT заявленных DLL (PE-sieve, Volatility apihooks).',
          '**Delay-load** (Data Directory 13) прячет сетевые и крипто-DLL из основного IAT; в динамике ловится брейком на LoadLibrary/helper.',
          '**Релокации**: сам мапишь PE — сам применяешь; шеллкод без .reloc обязан быть position-independent; DYNAMIC_BASE без .reloc — аномалия сборки.',
          '**Минимальный IAT — диагноз**: CRT-набор = вся логика внутри .text, работай дизассемблером и патчем; LoadLibrary+GetProcAddress без остального = резолвер в рантайме.',
        ]},
        { type: 'callout', variant: 'tip', title: 'Порядок действий при минимальном IAT', text: '1)Проверь Data Directory 13 (delay)и 9 (TLS):не спрятана ли активность. 2)Смотри строки (strings -a -n 6и -e l)— у CRT-бинарей строки часто выдают поведение. 3)В динамике брейк на LoadLibraryW/GetProcAddressи LdrLoadDll. 4)Если IATминимальный и секции с высокой энтропией — это упаковщик: run-to-OEP (m04-ch5),дальше импорты восстановятся сами.'},
      ],
    },
  ],
};