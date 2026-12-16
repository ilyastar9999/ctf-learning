import type { Module } from '@/data/types';

export const m01: Module = {
  id: 'm01',
  title: 'Windows изнутри: архитектура и структуры',
  tagline: 'Как ядро устроено: от syscall до EPROCESS — фундамент и форензики, и реверса.',
  icon: 'Cpu',
  category: 'windows',
  chapters: [
    {
      id: 'm01-ch1',
      title: 'Архитектура Windows: режимы, ядро и подсистемы',
      summary: 'Режимы процессора, состав ядра и путь вызова из user mode в kernel mode — база, на которую опираются и форензика, и реверс.',
      blocks: [
        {
          type: 'p',
          text: 'Процессор x64 предоставляет два режима исполнения: привилегированный ring 0 (kernel mode) и пользовательский ring 3 (user mode).Код ядра исполняет любые инструкции и видит любую память, код приложения ограничен правами записей таблиц страниц (page table entries, PTE) и набором инструкций. Граница пересекается только через предопределённые точки входа: инструкцию `syscall`, прерывания и исключения. Следствие для аналитика: телеметрия уровня ядра (ETW,minifilter-драйверы, kernel callbacks) фундаментально сложнее подделать, чем любые user-mode данные.',
        },
        { type: 'sub', text: 'Компоненты ядра' },
        {
          type: 'p',
          text: 'Образ ядра — `C:\\Windows\\System32\\ntoskrnl.exe` — объединяет Executive(менеджеры Ps, Mm, Ob, Cm, Se, Io:процессы, память, объекты, реестр, безопасность, I/O)и Kernel,или микроядро (Ke:планирование, IRQL, DPC, DISPATCHER_HEADER).Аппаратная абстракция — `hal.dll`, хотя со временем значительная часть её кода переехала в ntoskrnl.exe.Драйверы (`*.sys`) загружаются в то же адресное пространство и исполняются с той же привилегией: один скомпрометированный драйвер — полные права в ядре, поэтому техника BYOVD (bring your own vulnerable driver)так популярна у атакующих.',
        },
        {
          type: 'table',
          head: ['Компонент', 'Режим', 'Что делает', 'Зачем знать аналитику'],
          rows: [
            ['Executive (Ps, Mm, Ob, Cm, Se, Io)', 'Kernel', 'Менеджеры процессов, памяти, объектов, реестра, безопасности, I/O', 'Все NT-вызовы и события телеметрии рождаются здесь'],
            ['Kernel (Ke)', 'Kernel', 'Планирование, IRQL, DPC, DISPATCHER_HEADER', 'Состояния потоков и тайминги в дампах памяти'],
            ['HAL (hal.dll)', 'Kernel', 'Абстракция оборудования, прерывания', 'Часть стеков вызовов драйверов упирается в hal.dll'],
            ['win32kbase.sys / win32kfull.sys', 'Kernel', 'GUI: окна, сообщения, GDI', 'win32k-сисколлы через win32u.dll — частый вектор LPE'],
            ['Драйверы (*.sys)', 'Kernel', 'Устройства и фильтры (minifilter, NDIS)', 'Sysmon EID 6, драйвер-персистенция, BYOVD'],
            ['ntdll.dll', 'User', 'Стабы Nt*/Zw*, рантайм Rtl*, загрузчик', 'Точка хуков EDR и отправная точка прямых syscall'],
          ],
        },
        {
          type: 'p',
          text: 'Подсистема GUI живёт в ядре набором win32k:`win32kbase.sys` содержит общий код, `win32kfull.sys` — реализацию win32k-сисколлов, `win32k.sys` — тонкий композитор, собирающий их в сессию. Вызовы идут из user mode через `win32u.dll` ( до Windows 10— напрямую из user32.dll) в отдельное пространство системных номеров, отличное от ntoskrnl.exe.Исторически win32k— крупнейшая атакуемая поверхность ядра: уязвимости LPE в win32k( например, CVE-2021-1732) регулярно применяются в реальных атаках.',
        },
        { type: 'sub', text: 'Подсистемы и ntdll.dll' },
        {
          type: 'p',
          text: 'Подсистема определяет модель исполнения процесса: подавляющее большинство процессов относится к Windows-подсистеме (IMAGE_SUBSYSTEM_WINDOWS_GUI или WINDOWS_CUI),обслуживаемой `csrss.exe` и win32k;подсистемы OS/2 и POSIX удалены, а WSL работает через Pico-провайдеры (`lxcore.sys`, `lxss.sys`). Поле подсистемы хранится в PEB (ImageSubsystem).`ntdll.dll` — единственная гарантированно загруженная DLL каждого процесса: она экспортирует стабы Nt*/Zw*,рантайм Rtl*,реализует загрузчик (Ldr*) и связь с csrss.exe через ALPC.Хуки EDR ставятся именно на стабы ntdll— и именно оттуда уходят прямые syscall( модуль m02,глава 3).',
        },
        {
          type: 'list',
          items: [
            'Из user mode в ядро ведут два канала вызовов: ntdll.dll (NT API) и win32u.dll (win32k) — точки монтирования хуков.',
            'Всё, что логируют Sysmon и ETW-TI, рождается в kernel mode: подделать событие на user-уровне невозможно.',
            'Драйверы исполняются в ring 0: уязвимый подписанный драйвер — это права в ядре (BYOVD).',
            'Состав ядра зависит от сборки: смещения структур и номера системных вызовов меняются между Windows 10 и Windows 11.',
            'Отладка ядра ведётся через KDNET/KDUSB; при включённой VBS часть данных живёт в Secure Kernel (`securekernel.exe`).',
          ],
        },
        {
          type: 'p',
          text: 'Ключевые защиты современных сборок: PPL (Protected Process Light) маркирует процесс в EPROCESS (SignatureLevel, SectionSignatureLevel, Protection) и урезает права при OpenProcess— так защищены lsass.exe и антивирусы. Windows 10 добавила VBS (Virtualization-Based Security): HVCI (Hypervisor-enforced Code Integrity) контролирует целостность кода ядра, Credential Guard выносит секреты в Secure Kernel. Windows 11 включает HVCI по умолчанию на новом оборудовании и защищает LSA (RunAsPPL),а на ARM64 добавляет эмуляцию x86/x64. PatchGuard (Kernel Patch Protection) на x64 блокирует модификацию критических структур ядра — DKOM из ring 3 без уязвимого драйвера больше не вариант.',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Почему память ядра недоступна из user mode',
          text: 'Недоступность аппаратна, а не «программная»: биты U/S в PTE помечают верхнюю половину адресного пространства как supervisor-only,а SMEP/SMAP запрещают ядру исполнять и читать user-страницы. Извлечь EPROCESS и KTHREAD можно тремя путями: отладчиком ядра (KDNET),полным дампом памяти (kernel-драйвер) или уязвимостью/драйвером в ring 0.Поэтому Volatility требует полный дамп памяти, а не дамп процесса.',
        },
        {
          type: 'cards',
          items: [
            { title: 'ntoskrnl.exe', text: 'Ядро: Executive + Kernel.Смещения структур зависят от сборки — нужны PDB-символы (Volatility 3).' },
            { title: 'ntdll.dll', text: 'Шлюз syscall и рантайм user mode.Здесь стоят хуки EDR;обход — прямые syscall.' },
            { title: 'win32kbase.sys', text: 'GUI в ядре. Отдельное пространство syscall через win32u.dll— частый вектор LPE.' },
            { title: 'PPL / HVCI', text: 'Защиты ядра: урезание доступа к защищённым процессам и контроль целостности кода.' },
          ],
        },
      ],
    },
    {
      id: 'm01-ch2',
      title: 'Процесс и поток: жизненный цикл',
      summary: 'Полный путь от CreateProcessW до точки входа: какие объекты ядра рождаются и какие события это оставляет в телеметрии.',
      blocks: [
        {
          type: 'p',
          text: 'Процесс в Windows— не «программа», а контейнер ресурсов: объект ядра EPROCESS,приватное адресное пространство, хэндл-таблица, токен и минимум один поток. Поток — исполняемая единица: ETHREAD/KTHREAD со своим стеком, контекстом и TEB;планировщик работает исключительно с потоками. Оба объекта создаются диспетчером объектов (object manager) и доступны через хэндлы: владелец хэндла и granted access— источник событий Sysmon EID 10 (ProcessAccess).',
        },
        { type: 'sub', text: 'Цепочка запуска процесса' },
        {
          type: 'p',
          text: 'Полный путь запуска из user mode:`CreateProcessW` (kernel32.dll)→ `CreateProcessInternalW` (kernelbase.dll)→ `NtCreateUserProcess` (ntdll.dll)→ syscall→ `nt!NtCreateUserProcess` (ntoskrnl.exe).Ядро создаёт объекты, а инициализацию user mode выполняет уже сам новый процесс через initial APC.Последовательность ниже — канонический порядок, с которым удобно сверять телеметрию.',
        },
        {
          type: 'list',
          ordered: true,
          items: [
            '`CreateProcessW` (kernel32.dll) разбирает параметры и вызывает `CreateProcessInternalW` (kernelbase.dll).',
            'Открытие файла образа через `NtOpenFile`/`NtCreateSection`, проверка PE-заголовка и подсистемы.',
            '`NtCreateUserProcess` (ntdll.dll) выполняет `syscall` — управление переходит в `nt!NtCreateUserProcess` (ntoskrnl.exe).',
            '`PspAllocateProcess`: выделение EPROCESS, создание адресного пространства, копирование хэндлов родителя по флагу наследования.',
            'Построение начального PEB: `ImageBaseAddress` из `_SECTION_IMAGE_INFORMATION`, резервирование адреса PEB.',
            'Копирование `RTL_USER_PROCESS_PARAMETERS` в адресное пространство нового процесса (CommandLine, ImagePathName, Environment).',
            'Создание первичного потока: `PspCreateThread` строит ETHREAD/KTHREAD, стек ядра и user-стек, TEB и начальный CONTEXT с RIP = `RtlUserThreadStart`.',
            'Вызов callbacks `PsSetCreateProcessNotifyRoutine` и `PsSetCreateThreadNotifyRoutine` — ядерный источник Sysmon EID 1 и Security 4688.',
            'EPROCESS вставляется в `ActiveProcessLinks`; клиенту возвращаются хэндлы процесса и потока (структура `PS_CREATE_INFO`).',
            'Первичный поток получает initial APC: `KiUserApcDispatcher` передаёт управление `LdrpInitializeProcess` — загрузчик ntdll строит `PEB->Ldr`, грузит зависимые DLL, исполняет TLS callbacks.',
            '`RtlUserThreadStart` вызывает точку входа PE (`AddressOfEntryPoint` из заголовка образа); CRT инициализирует рантайм и передаёт управление main/WinMain.',
            'Процесс входит в рабочий цикл; артефакты первого запуска (Prefetch `C:\\Windows\\Prefetch\\*.pf`, Amcache.hve) фиксируются в это же время.',
          ],
        },
        {
          type: 'table',
          head: ['Этап', 'Событие или артефакт', 'Что проверяет аналитик'],
          rows: [
            ['Открытие файла образа', 'Sysmon EID 1: Image, CommandLine, Hashes', 'Хэш образа против заявленной командной строки'],
            ['Создание EPROCESS', 'Security 4688, ETW Microsoft-Windows-Kernel-Process', 'Полнота 4688 против Sysmon (обход аудит-политики)'],
            ['Kernel callbacks', 'Sysmon EID 1, EDR-телеметрия', 'ParentImage: PPID-спуфинг виден в несоответствии'],
            ['Копирование ProcessParameters', 'PEB в дампе памяти (Volatility cmdline)', 'Расхождение CommandLine с EID 1 — spoofing'],
            ['Создание первичного потока', 'Sysmon EID 8 (при удалённом создании), ETW-TI', 'Win32StartAddress вне образа — инъекция'],
            ['Инициализация загрузчика и вход', 'Prefetch (*.pf), Amcache.hve', 'Время первого запуска, пути исполнения'],
          ],
        },
        {
          type: 'p',
          text: 'Поток создаётся тем же механизмом: `nt!PspCreateThread` строит ETHREAD и KTHREAD,выделяет стек ядра и user-стек, инициализирует TEB и начальный CONTEXT.Состояния потока (Ready, Running, Waiting, Suspended) читаются из KTHREAD.ThreadState и WaitReason— это видно в дампе памяти и в live-инструментах (Process Explorer). Win32StartAddress( адрес, с которого поток начинается с точки зрения Win32) отличается от StartAddress (RtlUserThreadStart):по несоответствию Win32StartAddress диапазону образа ищут инжектированные потоки.',
        },
        {
          type: 'p',
          text: 'Завершение: `NtTerminateProcess` обходит потоки, выставляет ExitStatus и ExitTime,после чего объект может остаться в памяти, пока хэндлы держат ссылки. Типичный «зомби»: ExitTime ненулевой при ActiveThreads == 0,но объект ещё в ActiveProcessLinks.В дампах такие объекты находит psscan,тогда как pslist их уже не показывает — стандартный источник расхождений в отчётах.',
        },
        {
          type: 'p',
          text: 'Job object (EPROCESS.Job) группирует процессы: лимиты памяти/CPU/IO, ограничение числа процессов (JOB_OBJECT_LIMIT_ACTIVE_PROCESS), mandatory integrity level,а также Silo (server silo— контейнеры Windows).Аналитически job важен: процесс может быть ограничен родительским job(например, sandbox-процессы Chromium),и попытки инъекции из такого процесса закончатся отказом — учитывайте при моделировании.',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Телеметрия создания процесса собирается в ядре',
          text: 'Callbacks PsSetCreateProcessNotifyRoutine вызываются до старта первого потока: Sysmon EID 1 фиксирует командную строку до того, как вредонос успеет переписать PEB->ProcessParameters. Тот же callback— источник Security 4688 и ETW-провайдера Microsoft-Windows-Kernel-Process.',
        },
        {
          type: 'cards',
          items: [
            { title: 'EPROCESS', text: 'Объект ядра процесса: PID,списки, токен, VAD.База Volatility-плагинов pslist/psscan.' },
            { title: 'PEB', text: 'User-mode копия данных процесса: образ, параметры, загрузчик. Читается самим процессом и его инжектами.' },
            { title: 'ETHREAD', text: 'Объект ядра потока: CID,стартовые адреса, стек. Несоответствие Win32StartAddress— маркер инъекции.' },
            { title: 'Job object', text: 'Группа процессов с лимитами. Учитывайте ограничения job при моделировании инъекций.' },
          ],
        },
      ],
    },
    {
      id: 'm01-ch3',
      title: 'EPROCESS: поля, важные для DFIR',
      summary: 'Разбор EPROCESS поле за полем: идентификация, связи, токен, VAD — и как по этим полям работают Volatility и DKOM.',
      blocks: [
        {
          type: 'p',
          text: 'EPROCESS— непрозрачный (opaque) объект ядра размером в несколько килобайт, включающий вложенный KPROCESS.Смещения полей меняются между сборками: Volatility 3 восстанавливает их из PDB-символов (GUID ntoskrnl.exe извлекается из дампа), ручные скрипты — по сигнатурам. Ниже — поля, которые чаще всего решают исход расследования.',
        },
        { type: 'sub', text: 'Идентификация и связи' },
        {
          type: 'p',
          text: 'UniqueProcessId (PID) уникален среди живых процессов; ImageFileName— имя образа без пути, обрезанное до 15 байт ( массив `ImageFileName[15]`). InheritedFromUniqueProcessId хранит PID родителя: спуфинг PPID через `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` делает «виновной» подставную цепочку, поэтому родителя сверяют по CreateTime и по kernel-данным. CreateTime/ExitTime— 64-битные значения FILETIME( отсчёт с 1601 года); ненулевой ExitTime у объекта в списке — признак зомби.',
        },
        {
          type: 'table',
          head: ['Поле', 'Смысл', 'Применение в DFIR/RE'],
          rows: [
            ['UniqueProcessId', 'PID процесса (ULONG64)', 'Корреляция событий, pivot между логами'],
            ['ImageFileName', 'Имя образа без пути, максимум 15 байт', 'Быстрая идентификация; masquerading (подмена имени) тривиальна'],
            ['ActiveProcessLinks', 'LIST_ENTRY, двусвязный список всех процессов', 'База pslist; unlink из списка = DKOM-скрытие'],
            ['InheritedFromUniqueProcessId', 'PID родителя (PPID)', 'Цепочка атаки; обнаружение PPID-спуфинга'],
            ['CreateTime', 'FILETIME создания', 'Таймлайн; сверка с Security 4688'],
            ['ExitTime', 'FILETIME завершения', 'Зомби-процессы: завершён, но объект ссылаем'],
            ['ActiveThreads', 'Число живых потоков', 'Зомби: ActiveThreads == 0 при живом объекте'],
            ['Token', 'EX_FAST_REF на объект TOKEN', 'Эскалация привилегий, token stealing'],
            ['Peb', 'Указатель на PEB (user mode)', 'Командная строка, загрузчик, база образа'],
            ['VadRoot', 'RTL_AVL_TREE (Win10+) — корень дерева VAD', 'Обнаружение инъекций, mapped vs private'],
            ['ObjectTable', 'HANDLE_TABLE* — хэндл-таблица', 'Кто держит хэндлы (например, на lsass.exe)'],
            ['DebugPort', 'Указатель на DEBUG_OBJECT', 'Подключённый отладчик; анти-attach'],
            ['SignatureLevel', 'Требования подписи образа и секций', 'PPL-защита процесса (Protection)'],
            ['ThreadListHead', 'Список потоков процесса', 'Перечисление потоков, анализ hijacking'],
          ],
        },
        {
          type: 'p',
          text: 'ActiveProcessLinks— двусвязный список `LIST_ENTRY` всех процессов системы; pslist идёт от PsInitialSystemProcess по нему. DKOM-скрытие (Direct Kernel Object Manipulation)— это unlink:выведение своего EPROCESS из списка. Нескрытый в `PspCidTable` объект всё равно находится: Volatility psscan ищет EPROCESS по пул-тегу `Proc`, а psxview сверяет pslist, psscan, thrdproc, pspcid и csrss— расхождения почти всегда означают скрытие.',
        },
        { type: 'sub', text: 'Токен и подписи' },
        {
          type: 'p',
          text: 'Token— `EX_FAST_REF` на объект TOKEN( низкие биты — счётчик ссылок): украденный или подменённый токен виден сравнением с родительским процессом. SignatureLevel/SectionSignatureLevel задают требования подписи образа и секций — здесь закодирована PPL-защита ( например, lsass.exe с Protection = PsProtectedSignerWinTcb). DebugPort— указатель на DEBUG_OBJECT подключённого отладчика; его обнуление из ядра — приём анти-attach, ломающий открытую сессию отладки.',
        },
        {
          type: 'list',
          items: [
            'Есть ли процессы, которых нет в pslist, но находит psscan (DKOM-скрытие).',
            'Совпадает ли InheritedFromUniqueProcessId с реальной цепочкой по CreateTime (PPID-спуфинг).',
            'Есть ли зомби: ExitTime ненулевой при ActiveThreads == 0 — остаток инъекции или самоудаления.',
            'Чей токен: сравнение AuthenticationId (логон-сессия) с родителем (token stealing).',
            'Не ведёт ли VadRoot к приватным RX/RWX-областям без файла-бэкенда (шеллкод).',
          ],
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'ImageFileName обрезается до 15 байт',
          text: 'Поле хранит максимум 15 символов без пути: `svchost.exe` помещается, длинные имена обрезаются. Полный путь и командную строку берите из Sysmon EID 1 / 4688 на живой системе, а в дампе — из VAD mapped image и LDR_DATA_TABLE_ENTRY.Подмена ImageFileName(копирование имени `svchost.exe`) тривиальна — поле подходит для пивотировки, но не для атрибуции.',
        },
        {
          type: 'code',
          title: 'Проверка скрытия процессов (Volatility 3)',
          lang: 'bash',
          code: 'vol -f mem.dmp windows.pslist     # ход по ActiveProcessLinks\nvol -f mem.dmp windows.psscan     # pool-scanning по пул-тегу Proc\nvol -f mem.dmp windows.psxview    # cross-view: pslist/psscan/thrdproc/pspcid/csrss',
        },
      ],
    },
    {
      id: 'm01-ch4',
      title: 'PEB, TEB и KUSER_SHARED_DATA',
      summary: 'Структуры user mode, которые видит любой процесс: PEB, TEB и KUSER_SHARED_DATA — источник данных для реверса и мишень для абьюза.',
      blocks: [
        {
          type: 'p',
          text: 'PEB (Process Environment Block)— структура user mode,читаемая самим процессом без syscall:база образа, загрузчик, параметры запуска, отладочные флаги. Она же — главный ориентир для инжектов: шеллкод находит kernel32.dll через PEB->Ldr, не обращаясь к API. TEB (Thread Environment Block)— парная структура потока: на x64 TEB доступен через `gs:[0x30]`, а PEB— через `gs:[0x60]`; на x86— `fs:[0x18]` и `fs:[0x30]`.',
        },
        { type: 'sub', text: 'PEB_LDR_DATA и ProcessParameters' },
        {
          type: 'p',
          text: 'PEB->Ldr указывает на PEB_LDR_DATA с тремя циклическими списками модулей: `InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`; элементы — LDR_DATA_TABLE_ENTRY с DllBase, SizeOfImage, FullDllName/BaseDllName.Классика шеллкода: идти по InMemoryOrderLinks,сравнивая BaseDllName с хэшем — так находят kernel32.dll без единого вызова API. DKOM в этих списках прячет DLL от Process Explorer;в дампе памяти скрытие ловит Volatility ldrmodules,сверяющий списки PEB с VAD.',
        },
        {
          type: 'p',
          text: 'PEB->ProcessParameters — RTL_USER_PROCESS_PARAMETERS: ImagePathName, CommandLine, CurrentDirectory, Environment,хэндлы стандартных потоков. Часть инструментов читает командную строку именно повторным чтением PEB— этим пользуется подмена: зловред после запуска переписывает `UNICODE_STRING.CommandLine` на безобидную строку, и последующие user-mode чтения показывают подмену, тогда как kernel-телеметрия (Sysmon EID 1) сохранила оригинал. Разбор инцидента всегда сверяет обе версии данных.',
        },
        {
          type: 'table',
          head: ['Поле', 'Назначение', 'Аналитика'],
          rows: [
            ['PEB.ImageBaseAddress', 'База главного образа', 'Несоответствие VAD mapped image — hollowing'],
            ['PEB.Ldr', 'PEB_LDR_DATA, списки модулей', 'Скрытые DLL: сверка с VAD (ldrmodules)'],
            ['PEB.ProcessParameters', 'RTL_USER_PROCESS_PARAMETERS', 'CommandLine/ImagePathName; спуфинг'],
            ['PEB.BeingDebugged', 'Флаг активного отладчика (BYTE)', 'Anti-debug; типичный патч — обнуление'],
            ['PEB.NtGlobalFlag', 'Флаги отладки (ULONG)', 'Под отладчиком содержит FLG_HEAP_* (0x70)'],
            ['PEB.SessionId', 'Номер сессии', 'Сессия 0 — сервисы, 1+ — интерактивные'],
            ['TEB.ClientId', 'CLIENT_ID (PID/TID)', 'Связка потока с процессом при разборе'],
            ['TEB.StackBase / StackLimit', 'Границы стека потока', 'Валидация указателей шеллкода, рекурсия'],
            ['TEB.TlsSlots / TlsExpansionSlots', 'TLS-хранилище потока', 'Пейлоады прячут состояние (указатель на конфиг)'],
            ['TEB.LastStatusValue', 'Последний NTSTATUS', 'Быстрая проверка результата syscall'],
          ],
        },
        {
          type: 'p',
          text: 'TEB: NtTib содержит StackBase, StackLimit, ExceptionList( цепочка SEH на x86) и Self( самоадресация). ClientId— CLIENT_ID потока; LastStatusValue— последний NTSTATUS( быстрая проверка результата без GetLastError); TlsSlots (64 слота) и TlsExpansionSlots— TLS-хранилище. LastErrorValue дублирует Win32-ошибку для совместимости с 32-битным миром.',
        },
        { type: 'sub', text: 'KUSER_SHARED_DATA' },
        {
          type: 'p',
          text: 'KUSER_SHARED_DATA— единственная страница, разделяемая ядром и каждым процессом в read-only режиме: user-mode копия по адресу `0x7FFE0000`, зеркальная копия ядра — `0xFFFFF78000000000`. Внутри — SystemTime/InterruptTime/TickCount(замеры времени без syscall),`NtSystemRoot` (обычно `C:\\WINDOWS`), ActiveProcessorCount, NtProductType, KdDebuggerEnabled.Зловреды читают её напрямую: узнать корень Windows,посчитать процессоры (детект песочницы с одним CPU) и замерить время между шагами — всё без единого вызова API.',
        },
        {
          type: 'list',
          items: [
            'ImageBaseAddress и факт несоответствия VAD mapped image (hollowing).',
            'CommandLine/ImagePathName из ProcessParameters — против версии из телеметрии (spoofing).',
            'Список модулей из PEB->Ldr против VAD (скрытые DLL).',
            'BeingDebugged/NtGlobalFlag — был ли процесс под отладкой в момент съёмки.',
            'SessionId — контекст сессии: сервисные процессы (0) против интерактивных.',
          ],
        },
        {
          type: 'code',
          title: 'Чтение отладочных флагов без syscall (x64)',
          lang: 'c',
          code: '// TEB = gs:[0x30], PEB = gs:[0x60]\nPCHAR peb = (PCHAR)__readgsqword(0x60);\nBOOLEAN debugged = *(PBOOLEAN)(peb + 0x3);   // PEB->BeingDebugged\nULONG gflags = *(PULONG)(peb + 0xBC);        // PEB->NtGlobalFlag (x64)\n// Под отладчиком gflags содержит FLG_HEAP_ENABLE_TAIL_CHECK (0x10),\n// FLG_HEAP_ENABLE_FREE_CHECK (0x20), FLG_HEAP_VALIDATE_PARAMETERS (0x40)\n\n// KUSER_SHARED_DATA: read-only копия по адресу 0x7FFE0000\nULONG tick = *(PULONG)0x7FFE0000;            // TickCountMultiplier',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Абьюз PEB: патч BeingDebugged и подмена ProcessParameters',
          text: 'Самая дешёвая антианалитика — обнулить BeingDebugged и NtGlobalFlag или переписать ProcessParameters.CommandLine.Отладчик видит изменения памяти, а ядерная телеметрия — нет: Sysmon EID 1 пишет командную строку из kernel, ETW-TI добавляет call stack.Противоречия PEB против kernel-данных доводите до версии инцидента, а не до «ошибки лога».',
        },
      ],
    },
    {
      id: 'm01-ch5',
      title: 'Виртуальная память: адресное пространство и VAD',
      summary: 'Адресное пространство x64, трансляция страниц и дерево VAD — как отличить mapped image от инжектированной приватной памяти.',
      blocks: [
        {
          type: 'p',
          text: 'На x64 адресное пространство делится пополам: user mode— `0x0000000000000000`–`0x00007FFFFFFFFFFF`, kernel mode— от `0xFFFF800000000000`. Выделения ниже `0x10000` запрещены (защита от NULL-разыменования), верхние страницы user-диапазона выше `0x00007FFFFFFEFFFF` тоже недоступны. Каждый процесс получает собственные таблицы страниц, а ядро отображается во все процессы одинаково в верхней половине — поэтому дамп процесса без kernel-части всегда неполон.',
        },
        {
          type: 'p',
          text: 'Память выдаётся в два шага: reserve резервирует регион адресов, commit гарантирует backing(физическую страницу или pagefile);оба шага можно сделать одним вызовом (`MEM_RESERVE |MEM_COMMIT`). Working set— резидентные страницы процесса; выгруженные живут в pagefile или были demand-zero.Для анализа критично происхождение backing: file-backed(файл на диске) против private(pagefile/память) — это основа различения легитимного кода и инжекта.',
        },
        { type: 'sub', text: 'Трансляция адресов' },
        {
          type: 'p',
          text: 'x64 использует четырёхуровневую трансляцию: PML4→ PML3→ PML2→ PTE;корень в CR3(`DirectoryTableBase` в KPROCESS).Флаги PTE решают безопасность: Present, Writable, User/Supervisor и NX (XD)— отсутствие права исполнения и есть DEP. KVA Shadow( митигация Meltdown) дублирует таблицы страниц: в user-режиме записи ядра выведены — учитывайте при разборе CR3 в дампах Windows 10+.',
        },
        {
          type: 'list',
          items: [
            'Present (P) — страница валидна; иначе page fault.',
            'Writable (R/W) — право записи; нарушение даёт исключение 0xC0000005 (ACCESS_VIOLATION).',
            'User/Supervisor (U/S) — доступность из ring 3: ядро защищено аппаратно.',
            'NX/XD (No Execute) — запрет исполнения: механика Data Execution Prevention.',
            'Accessed/Dirty (A/D) — трассировка использования страниц при реконструкции активности.',
          ],
        },
        { type: 'sub', text: 'Дерево VAD' },
        {
          type: 'p',
          text: 'Менеджер памяти ведёт на процесс дерево VAD (Virtual Address Descriptors):корень — EPROCESS.VadRoot(`RTL_AVL_TREE` в Windows 10+),узлы — MMVAD/MMVAD_SHORT с диапазонами StartingVpn/EndingVpn и флагами `u.VadFlags` (PrivateMemory, ProtectionMask, NoChange).Volatility-плагины vadinfo/vaddump/vadyarascan читают именно это дерево. Ключевое различение: mapped image( бэкенд — файл образа) против private executable memory( бэкенда нет) — второе почти всегда результат инъекции или шеллкода.',
        },
        {
          type: 'table',
          head: ['Сигнал', 'Возможное объяснение', 'Следующий шаг анализа'],
          rows: [
            ['Приватная RWX (PrivateMemory + PAGE_EXECUTE_READWRITE)', 'Шеллкод или инъекция', 'Дамп региона (vaddump), YARA-скан (vadyarascan)'],
            ['Mapped image не соответствует файлу', 'Process hollowing', 'Сверка PEB->ImageBaseAddress, бэкенд VAD, хэши секций'],
            ['PAGE_NOACCESS на весь образ', 'Anti-dump защита пэкера', 'Поиск копии образа в других регионах, чтение через PTE'],
            ['Множество мелких private RX-областей', 'Staging инжекта (виртуальные вызовы)', 'Трассировка потоков с RIP в этих регионах'],
            ['Разрывы диапазонов VPN, аномальные размеры', 'Спуфинг дерева VAD (DKOM)', 'Сравнение VAD с физическими PTE (memmap)'],
            ['Много mapped файлов из Temp', 'Dropper', 'Извлечение бэкенд-файлов, статистика по ImageFileName'],
          ],
        },
        {
          type: 'p',
          text: 'ProtectionMask— 5-битный индекс защиты, эквивалентный константам `PAGE_*`: PAGE_READWRITE (0x04), PAGE_EXECUTE_READ (0x20), PAGE_EXECUTE_READWRITE (0x40). Volatility расширяет его типом региона (MEM_IMAGE/MEM_MAPPED/MEM_PRIVATE) и помечает аномалии: приватная исполняемая память, image-регионы с WRITECOPY при живом процессе, области без файла-бэкенда. Именно эта комбинация отличает инжект от легитимной загрузки образа.',
        },
        {
          type: 'code',
          title: 'Исследование VAD процесса (Volatility 3)',
          lang: 'bash',
          code: 'vol -f mem.dmp windows.vadinfo --pid 4012    # дерево VAD процесса\nvol -f mem.dmp windows.vaddump --pid 4012    # дампы регионов\nvol -f mem.dmp windows.vadyarascan --pid 4012 --yara-file rules.yar',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Зачем нужен полный дамп',
          text: 'User/kernel split— причина, почему дамп только процесса всегда уступает полному дампу памяти: без kernel-половины не видны EPROCESS чужих процессов, диспетчер объектов и сетевые структуры. Для живой реакции комбинируйте процессный дамп (PEB/TEB/VAD) с полным дампом — Volatility 3 поддерживает оба сценария.',
        },
        {
          type: 'cards',
          items: [
            { title: 'Reserve/Commit', text: 'Двухступенчатое выделение: резерв адресов и гарантия backing. MEM_COMMIT с PAGE_EXECUTE_READWRITE— маркер staging.' },
            { title: 'Working set', text: 'Резидентные страницы. Выгруженные живут в pagefile:часть кода может отсутствовать в дампе.' },
            { title: 'PTE/CR3', text: 'Четырёхуровневая трансляция, флаги NX и U/S. CR3 = DirectoryTableBase для перевода адресов.' },
            { title: 'VAD', text: 'Дерево регионов процесса. VadRoot + MMVAD_SHORT— база vadinfo и поиска инжектов.' },
          ],
        },
      ],
    },
    {
      id: 'm01-ch6',
      title: 'Токены, SID и диспетчер объектов',
      summary: 'Токены, SID, привилегии и диспетчер объектов: как устроен контроль доступа и что из этого злоупотребляют.',
      blocks: [
        {
          type: 'p',
          text: 'Токен — описатель security-контекста: SID пользователя и групп, привилегии, integrity level,источник (LogonSession).У процесса есть primary token (EPROCESS.Token,`EX_FAST_REF`), а поток может временно нести impersonation token (SetThreadToken /`NtSetInformationThread` с классом ThreadImpersonationToken).Все проверки доступа (AccessCheck) сравнивают SID и привилегии токена с DACL объекта.',
        },
        {
          type: 'p',
          text: 'TOKEN: TokenId (LUID,уникален на объект), AuthenticationId (LUID логон-сессии — ключ к корреляции с 4624), TokenType (Primary/Impersonation) и ImpersonationLevel (SecurityAnonymous...SecurityDelegation), Privileges— массив LUID_AND_ATTRIBUTES с атрибутами SE_PRIVILEGE_ENABLED, UserAndGroups— SID_AND_ATTRIBUTES с флагами (SE_GROUP_ENABLED, SE_GROUP_INTEGRITY). Mimikatz`token::elevate` делает именно подмену этих полей через дублирование чужого TOKEN.',
        },
        {
          type: 'table',
          head: ['Привилегия', 'Злоупотребление', 'Событие'],
          rows: [
            ['SeDebugPrivilege', 'OpenProcess к защищённым процессам: дамп lsass.exe (Mimikatz sekurlsa::logonpasswords, GrantedAccess 0x1410)', 'Sysmon EID 10 (ProcessAccess), Security 4673/4672'],
            ['SeBackupPrivilege', 'Чтение любых файлов: `reg.exe save HKLM\\SAM` и `HKLM\\SYSTEM`', 'Sysmon EID 1 (reg.exe), Security 4673'],
            ['SeLoadDriverPrivilege', 'Установка kernel-драйвера (BYOVD)', 'Sysmon EID 6 (Driver Load), System 7045'],
            ['SeImpersonatePrivilege', 'Potato-атаки: impersonation через Named Pipe и DCOM', 'Security 4673, Sysmon EID 10'],
            ['SeRestorePrivilege', 'Перезапись защищённых файлов и hive под видом восстановления', 'Security 4673, Sysmon EID 11'],
            ['SeTakeOwnershipPrivilege', 'Захват владельца ключей и файлов (отключение защиты)', 'Security 4673/4674, Sysmon EID 12/13'],
          ],
        },
        { type: 'sub', text: 'SID и целостность' },
        {
          type: 'p',
          text: 'SID— структура переменной длины: Revision, IdentifierAuthority( обычно S-1-5),счётчик SubAuthority и RID( последний элемент). Локальный домен машины — S-1-5-21-x-y-z; RID 500— встроенный Administrator, RID 501— Guest, 512— Domain Admins, S-1-5-18— LocalSystem, S-1-5-19/20— Local/Network Service. Integrity level— отдельный SID с префиксом S-1-16-: Low (4096), Medium (8192), High (12288), System (16384)— UAC и AppContainer используют IL для изоляции, а TokenIntegrityLevel в TOKEN показывает уровень процесса.',
        },
        {
          type: 'list',
          items: [
            '`S-1-5-21-...-500` — встроенный Administrator; вход под ним виден в 4624 (Logon Type, RID).',
            '`S-1-5-21-...-501` — Guest.',
            '`S-1-5-18` — LocalSystem: контекст служб и целевой токен для эскалации.',
            '`S-1-5-20` — Network Service.',
            '`S-1-16-12288` — High integrity (UAC elevated); по умолчанию у пользователя Medium — 8192.',
          ],
        },
        { type: 'sub', text: 'Диспетчер объектов' },
        {
          type: 'p',
          text: 'Диспетчер объектов (object manager) создаёт все типы ядра: Process, Thread, Token, File, Key, Section, Event, Mutant, ALPC Port и другие; каждый тип описан OBJECT_TYPE с обратными вызовами (ParseProcedure, DeleteProcedure) и ValidAccessMask.Пространство имён — иерархия каталогов (`\\`, `\\Device`, `\\BaseNamedObjects`, `\\RPC Control`) — видна в WinObj.Аудит обращений и granted access хэндлов — источник многих детектов: открытие lsass.exe или `\\Device\\HarddiskVolumeShadowCopy` с READ_DATA/PROCESS_VM_READ.',
        },
        {
          type: 'p',
          text: 'HANDLE_TABLE— на процесс (EPROCESS.ObjectTable): TableCode указывает на многоуровневую таблицу HANDLE_TABLE_ENTRY,где кроме указателя на объект хранятся биты GrantedAccess (PROCESS_VM_READ— 0x0010, PROCESS_VM_WRITE— 0x0020, PROCESS_CREATE_THREAD— 0x0002).Референс-подсчёт объясняет «потерянные» объекты: пока хэндлы живы, процесс-зомби не исчезнет из памяти. `NtDuplicateObject`/`NtClose` — механизм передачи прав между процессами; EDR отслеживают дублирование хэндлов на lsass.exe.',
        },
        {
          type: 'callout',
          variant: 'danger',
          title: 'Token stealing',
          text: 'Атакующий подменяет указатель EPROCESS.Token или дублирует чужой TOKEN— процесс получает права SYSTEM без эскалации через UAC. Mimikatz (privilege::debug→ token::elevate) и модуль incognito в Metasploit делают именно это. В дампе ловится сравнением TokenId/AuthenticationId с родителем и списком логон-сессий (logonsessions);в телеметрии — Security 4673/4674 и ETW-TI.',
        },
        {
          type: 'cards',
          items: [
            { title: 'Primary token', text: 'Токен процесса по умолчанию; живёт в EPROCESS.Token.' },
            { title: 'Impersonation token', text: 'Токен потока: SecurityImpersonation/Delegation;источники — Named Pipe, DCOM,токен клиента.' },
            { title: 'GrantedAccess', text: 'Права хэндла в HANDLE_TABLE_ENTRY:маска 0x1410 к lsass.exe— классический признак дампа.' },
            { title: 'Integrity level', text: 'S-1-16-: Low/Medium/High/System.Ограничивает запись между уровнями (UAC, AppContainer).' },
          ],
        },
      ],
    },
    {
      id: 'm01-ch7',
      title: 'Реальные структуры: читаем WinDbg (dt nt!_EPROCESS, _ETHREAD)',
      summary: 'Практика с dt: символы, чтение вывода dt nt!_EPROCESS и _ETHREAD по полям, ходьба по ActiveProcessLinks вручную — база, на которой стоят все плагины Volatility.',
      blocks: [
        { type: 'p', text: 'Volatility 3 автоматизирует чтение структур ядра, но по сути это «dt на автопилоте»: те же ntoskrnl.exe,те же PDB-символы, те же поля EPROCESS и ETHREAD,что разбирались в m01-ch3.Разница между «данные в дампе битые» и «плагин ошибся» решается только умением прочитать структуру руками. Команда dt (display type) отладчика WinDbg печатает раскладку любой структуры ядра: смещение каждого поля, его тип и — если дать адрес — текущие значения. Это язык, на котором написана вся memory forensics,поэтому глава — чистая практика: что набрать, что ты увидишь, что с этим делать.' },
        { type: 'sub', text: 'Шаг 0:символы. Без них dt ничего не скажет' },
        { type: 'p', text: 'dt берёт раскладку структуры не из памяти, а из PDB-символов. Без символов команда отвечает `no typeinformation` и на этом заканчивается польза. Символы качаются с публичного сервера Microsoft по GUID конкретной сборки ntoskrnl.exe( он извлекается из самого дампа), поэтому локальный кэш настраивают один раз и дальше всё работает офлайн-кэшем:' },
        { type: 'code', title: 'WinDbg: подключение символов и первая проверка', lang: 'windbg', code: `0: kd> .symfix+ c:\\symbols          // добавить сервер Microsoft к пути символов
0: kd> .reload
...
SYMSRV:  ntoskrnl.exe from https://msdl.microsoft.com/download/symbols ... loaded.
0: kd> dt nt!_EPROCESS
nt!_EPROCESS
   +0x000 Pcb             : _KPROCESS` },
        { type: 'p', text: 'Если строка SYMSRVне появилась и dtотвечает `no typeinformation` — проверь путь командой `.sympath` и наличие доступа к msdl.microsoft.com;в изолированной лабе символы носят с собой (каталог +`.sympath+ c:\\tools\\syms`). Вторая частая причина — модифицированный/собранный ntoskrnlв учебном полигоне: тогда символы берут у соседней чистой сборки той же версии, а смещения сверяют по сигнатурам.' },
        { type: 'sub', text: 'dtnt!_EPROCESS: как читать вывод' },
        { type: 'p', text: 'Каждая строка вывода — это «смещение +имя +тип». Смещение (например +0x2e8)— расстояние от начала структуры, именно его используют форензик-скрипты: адрес поля =адрес EPROCESS +смещение. После двоеточия тип: `Ptr64 Void` — указатель, `_LIST_ENTRY` — вложенная структура, `[15] UChar` — массив из 15байт. Важная оговорка: смещения зависят от сборки Windows— во фрагменте ниже значения для одной из сборок Win10 x64,у твоего дампа они будут своими, поэтому их не заучивают, а читают из своего вывода dt.' },
        { type: 'code', title: 'dt nt!_EPROCESS — фрагмент (вывод сокращён)', lang: 'windbg', code: `0: kd> dt nt!_EPROCESS
nt!_EPROCESS
   +0x000 Pcb              : _KPROCESS
   +0x2e8 UniqueProcessId  : Ptr64 Void
   +0x2f0 ActiveProcessLinks : _LIST_ENTRY
   +0x2f8 ProcessQuotaUsage : [2] Uint8B
   ...
   +0x358 Token            : _EX_FAST_REF
   ...
   +0x418 ObjectTable      : Ptr64 _HANDLE_TABLE
   ...
   +0x450 ImageFileName    : [15] UChar
   ...` },
        { type: 'table', head: ['Строка в выводе', 'Что это', 'Что с ней делает аналитик'], rows: [
          ['+0x000 Pcb : _KPROCESS', 'Вложенный блок планировщика (KPROCESS): контекст, CR3, приоритеты', 'Отсюда берут DirectoryTableBase (CR3) для перевода виртуальных адресов в физические'],
          ['+0x2e8 UniqueProcessId', 'PID процесса', 'Корреляция с логами: Sysmon, Security 4688'],
          ['+0x2f0 ActiveProcessLinks : _LIST_ENTRY', 'Двусвязный список всех процессов', 'База pslist; выведение себя из списка = DKOM-скрытие'],
          ['+0x358 Token : _EX_FAST_REF', 'Указатель на объект TOKEN (низкие биты — счётчик ссылок)', 'Token stealing: сравнить с токеном родителя; Mimikatz читает именно это поле'],
          ['+0x418 ObjectTable', 'Таблица хэндлов процесса', 'Кто открыл lsass.exe и с какими правами (Sysmon EID 10)'],
          ['+0x450 ImageFileName [15]', 'Имя образа, максимум 15 байт, без пути', 'Быстрая идентификация; подмена тривиальна — только для пивота, не для атрибуции'],
        ] },
        { type: 'p', text: 'Сам по себе `dt nt!_EPROCESS` печатает только раскладку (типы и смещения без значений). Чтобы увидеть значения конкретного процесса, дают его адрес и список полей: `dt nt!_EPROCESS ffffbe0c8e9a1080 ImageFileNameToken`. Адреса процессов проще всего взять не из списка структур, а командой `!process`, которая печатает готовую сводку по каждому объекту.' },
        { type: 'code', title: '!process: готовая сводка и полное дерево потоков', lang: 'windbg', code: `0: kd> !process 0 0
**** NT ACTIVE PROCESS DUMP ****
PROCESS ffffbe0c8e9a1080
    SessionId: 1  Cid: 125c    Peb: 000000ebd2d4c000  ParentCid: 0f28
    DirBase: 1a3f4002  ObjectTable: ffffd7818c40ec40  HandleCount: 46.
    Image: notepad.exe

0: kd> !process ffffbe0c8e9a1080 0x7      // флаг 0x7 = все потоки со стеками
    THREAD ffffbe0c8d3a1080  Cid 125c.0b34  Teb: 000000ebd2d50000 Win32Start: 0x00007ff6a5c41230` },
        { type: 'p', text: 'Разбор строк: `PROCESS` — адрес объекта EPROCESSв памяти (его и кормят в dt);`Cid` — PIDпроцесса; `ParentCid` — PIDродителя (сверка с телеметрией ловит PPID-спуфинг); `DirBase` — CR3процесса, тот самый DirectoryTableBaseиз KPROCESS;`Peb` — адрес PEBв «пользовательской» половине адресного пространства; `Win32Start` в потоках — адрес, с которого поток начал работу в Win32-терминах: если он вне диапазона образа процесса — классический маркер инъекции (см. m01-ch2).Дальше по адресу из строки `PROCESS` можно переключиться в контекст процесса и читать его память:' },
        { type: 'code', title: 'Переключение в контекст процесса', lang: 'windbg', code: `0: kd> .process /i ffffbe0c8e9a1080   // /i = "invasive": переключиться на следующем g
0: kd> g
1: kd> !peb                            // теперь PEB текущего процесса читается напрямую
1: kd> lm m no                          // модули процесса (notepad) с базами` },
        { type: 'p', text: 'Разобрав !process,полезно уметь ходить по списку процессов вручную — это ровно то, что делает pslist,и то, что ломает DKOM-скрытие. Поле ActiveProcessLinks— двусвязный список: Flinkуказывает на ActiveProcessLinksследующего EPROCESS,а не на начало объекта. Чтобы получить начало следующего объекта, вычитаем смещение самого поля. Команда poi(x)разыменовывает указатель (pointer dereference):' },
        { type: 'code', title: 'Ходьба по ActiveProcessLinks вручную', lang: 'windbg', code: `0: kd> dt nt!_LIST_ENTRY poi(ffffbe0c8e9a1080+2f0)
   [ 0xffffbe0c8f4235f8 - 0xffffbe0c8e9a1048 ]
   +0x000 Flink            : 0xffffbe0c8f4235f8
   +0x008 Blink            : 0xffffbe0c8e9a1048

// Flink - это ActiveProcessLinks следующего объекта; смещение поля 0x2f0:
0: kd> dt nt!_EPROCESS poi(0xffffbe0c8f4235f8)-2f0 ImageFileName
   +0x450 ImageFileName    : [15]  "explorer.exe"` },
        { type: 'sub', text: 'ETHREADи KTHREAD:потоки' },
        { type: 'p', text: 'Поток описывается парой: ETHREAD(объект диспетчера объектов, на него дают хэндлы) и вложенный KTHREAD (Tcb— то, что читает планировщик). Адрес ETHREADполучает каждый поток в выводе !process 0x7(строка THREAD).Ключевые поля: Cid(пара PID/TID), StartAddressи Win32StartAddress(два стартовых адреса — расхождение между ними и диапазоном образа — маркер инъекции), ThreadListEntry— звено в списке ThreadListHeadсвоего процесса.' },
        { type: 'code', title: 'ETHREAD и состояние потока', lang: 'windbg', code: `0: kd> dt nt!_ETHREAD
nt!_ETHREAD
   +0x000 Tcb              : _KTHREAD
   ...
   +0x440 Cid              : _CLIENT_ID
   ...

0: kd> dt nt!_KTHREAD ffffbe0c8d3a1080 State WaitReason
   +0x074 State            : 5 ''      // _KTHREAD_STATE: 2=Running, 5=Waiting, 4=Terminated
   +0x07c WaitReason       : 7 ''      // 7=UserRequest — обычное ожидание; Suspended выглядит иначе` },
        { type: 'p', text: 'Практика: поток с State = 5 (Waiting)и WaitReason = 7 (UserRequest)— обычное ожидание в APIвроде WaitForSingleObject.Suspended-поток (созданный с CREATE_SUSPENDEDпод инъекцию) видно по-другому: State Waitingс Suspended-флагом и Win32StartAddressвне образа. Комбинация «suspended + Win32StartAddressвне образа +очередь APC»— это почти вердикт по инъекции, и все три факта читаются именно из этих структур.' },
        { type: 'sub', text: 'Зачем это форензике' },
        { type: 'p', text: 'Volatility 3делает ровно то же самое автоматически: тянет PDB-символы по GUID ntoskrnlиз дампа, восстанавливает смещения полей и проходит те же списки. Отсюда три практических вывода. Первый: если плагин выдал странное — открой дамп в WinDbg (File→ Open memory dumpдля полного дампа) и проверь поля руками; расхождение почти всегда означает либо битый дамп, либо манипуляцию. Второй: свои мини-скрипты (pykd,или Volatility-плагин) пишутся за минуты, когда знаешь смещения. Третий: детекты DKOMстановятся понятными на механике: pslistидёт по ActiveProcessLinks, psscanищет объекты по pool-тегу Proc— расхождение двух проходов и есть признак unlink-а.' },
        { type: 'list', items: [
          '**dt без символов бесполезен**: сначала .symfix/.reload, потом структуры.',
          'Смещения (+0x2e8 и т.п.) — свойство конкретной сборки: читать из своего вывода dt, не заучивать.',
          '!process 0 0 — быстрый список EPROCESS с Cid/ParentCid/DirBase; флаг 0x7 добавляет потоки со Win32StartAddress.',
            'Ходьба по ActiveProcessLinks: poi(Flink) минус смещение поля = адрес следующего EPROCESS.',
          'Поток: Cid связывает с процессом, Win32StartAddress вне образа — маркер инъекции, State/WaitReason — жизненный цикл.',
          'Проверка Volatility: те же поля те же списки — расхождение плагина и ручного dt = сигнал.',
        ] },
        { type: 'callout', variant: 'warn', title: 'Смещения не переносимы между сборками', text: 'Разборы в интернете с «Token = 0x358»верны для своей сборки. Windows 11и Windows 10разных релизов дают другие смещения — подделать «универсальный скрипт» по чужим оффсетам нельзя. Единственный честный источник — dtпо символам твоего дампа (или symbolsот Volatility 3,который делает то же самое автоматически).' },
        { type: 'cards', items: [
          { title: 'dt', text: 'Раскладка структуры: смещения и типы из PDB-символов. С адресом — значения полей конкретного объекта.' },
          { title: '!process', text: 'Готовые сводки процессов и потоков. 0 =без потоков, 0x7 =со стеками и Win32Start.' },
          { title: 'poi()', text: 'Разыменование указателя в выражениях WinDbg:основа ручной ходьбы по спискам.' },
          { title: '.process /i', text: 'Переключение в контекст процесса: после gдоступны его PEB,модули, память.' },
        ] },
      ],
    },
    {
      id: 'm01-ch8',
      title: 'Практика: чем смотреть процессы, потоки и хендлы',
      summary: 'Живой триаж тремя инструментами: tasklist (колонки и фильтры), handle.exe (кто что открыл), Process Hacker/System Informer (потоки, хендлы, сеть) — команды, вывод и интерпретация каждой колонки.',
      blocks: [
        { type: 'p', text: 'Полный дамп памяти есть не всегда: первый ответ на инцидент почти всегда начинается на живой системе, где доступны три инструмента по возрастанию глубины. tasklistесть в каждой Windowsи отвечает «кто запущен и под кем»; handle.exe (Sysinternals)отвечает «кто что открыл» — вопрос, на котором ловится дампирование lsass; Process Hacker(с 2023года — System Informer)— это GUIнад всем сразу: процессы, потоки, хендлы, сеть, память с kernel-драйвером, который видит больше, чем «пользовательские» запросы. Разберём все три: команды, реальный вид вывода и как читать каждую колонку.' },
        { type: 'sub', text: 'tasklist:базовая съёмка процессов' },
        { type: 'code', title: 'tasklist /v — подробный список', lang: 'bash', code: `C:\\> tasklist /v /fi "imagename eq svchost.exe"

Image Name        PID Session Name    Session#   Mem Usage  Status  User Name          CPU Time  Window Title
=============== ====== ============== ======== ============ ====== ================== ========= =================
svchost.exe       1824  Services             0    27 404 K  Running  NT AUTHORITY\\SYSTEM   0:00:12  N/A
svchost.exe       2120  Services             0    18 112 K  Running  NT AUTHORITY\\SYSTEM   0:01:37  N/A` },
        { type: 'table', head: ['Колонка', 'Что показывает', 'На что смотреть аналитику'], rows: [
          ['Image Name / PID', 'Имя образа (без пути!) и PID', 'PID — главный pivot: им сцепляются все остальные инструменты и логи (Sysmon, netstat -ano). Имя без пути = masquerading не видно, только по PID уточняй путь в Process Hacker'],
          ['Session Name / Session#', 'Сессия: Services (0) — сервисы, 1+ — интерактивные/RDP', 'GUI-программа в сессии 0 — ненормально; процесс в чужой RDP-сессии — признак lateral movement'],
          ['Mem Usage', 'Рабочий набор (working set), КБ', 'Резкие скачки — шифрование/инъекция; маленький svchost с большой памятью — маскировка'],
          ['Status', 'Running / Not Responding / Suspended', 'Suspended у «пользовательской» утилиты — редко бывает легитимно'],
          ['User Name', 'Владелец токена процесса', 'svchost.exe от имени пользователя (не SYSTEM/LOCAL SERVICE) — красный флаг; эксешник в Temp от имени администратора'],
          ['CPU Time', 'Суммарное процессорное время', 'Утилита-заглушка, съевшая часы CPU — майнер или брутфорс'],
          ['Window Title', 'Заголовок главного окна', 'GUI-процесс без окна и заголовка — скрытность; заголовок консоли иногда выдаёт команду запуска'],
        ] },
        { type: 'code', title: 'tasklist /svc и /m: службы и DLL', lang: 'bash', code: `C:\\> tasklist /svc /fi "imagename eq svchost.exe"
Image Name        PID    Services
================= ====== ========================================
svchost.exe       1824   Audiosrv, AudioEndpointBuilder
svchost.exe       2120   Dnscache, dps, nsi

C:\\> tasklist /m ntdll.dll | more       :: кто загрузил модуль ntdll.dll
C:\\> tasklist /fo csv /nh > procs.csv   :: машиночитаемый вывод для скриптов` },
        { type: 'p', text: 'Читается это так: начиная с Windows 10 1703каждый svchostобязан работать в отдельном процессе с одной службой, поэтому «один PID— много служб» на современных сборках — само по себе аномалия (или старая система, или подделка пути запуска). Ключевой вопрос к svchost— путь бинарника и параметры командной строки: легитимный всегда живёт в C:\\Windows\\System32 и запускается с -k<группа>; tasklistпути не показывает — это делает Process Explorer/Process Hackerили `wmic process wherename="svchost.exe" getprocessid,commandline`. /mвыгружает «кто загрузил модуль»: DLLиз Temp,загруженная в 40процессов, — это либо sideloading,либо инъекция. /fo csv /nh— формат для регулярных снимков: два снимка через час и diffпокажут, что появилось нового.' },
        { type: 'sub', text: 'handle.exe:кто что открыл' },
        { type: 'p', text: 'Хендл — фактическое право доступа: дампирование lsassначинается с OpenProcess,шифровальщик держит открытыми жертвы-файлы, инъекция начинается с хендла к чужому процессу. Утилита handle.exeиз Sysinternalsперечисляет хендлы процессов: по умолчанию только файлы, флаг -a— все типы (Process, Key, Section, ALPC Port, Mutant...).Классический hunt— найти процессы, которые держат хендл на lsass:' },
        { type: 'code', title: 'handle.exe: охота за хендлами на lsass', lang: 'bash', code: `C:\\Tools> handle.exe -accepteula -a -nobanner lsass

svchost.exe            pid: 3312   NT AUTHORITY\\SYSTEM
    19D4: Process      lsass(708)

explorer.exe           pid: 2140   DESKTOP\\user
    2A1C: Process      lsass(708)` },
        { type: 'p', text: 'Как читать вывод: каждая строка — «номер хендла: тип объекта — имя объекта». Поиск идёт по подстроке в имени объекта, поэтому строка `Process lsass(708)` означает: процесс держит открытый хендл к объекту процесса lsass (PID 708).Утилита показывает факты владения, но не права — маску доступа (GrantedAccess)смотри в Process Explorer/Process Hacker:колонка в свойствах процесса-жертвы → Handles. 0x1410 (PROCESS_VM_READ | QUERY_INFORMATION | DUP_HANDLE)к lsass— классика Mimikatz;детали масок — в m01-ch6.Следующий шаг аналитика: сопоставить PIDдержателя с Sysmon EID 10(там есть и маска, и call trace)и решить — закрыть ли хендл (handle -c 19D4 -p 3312 -y,нужны права и осторожность: LSASSможет лечь) или изолировать хост.' },
        { type: 'table', head: ['Флаг handle.exe', 'Что делает', 'Когда нужен'], rows: [
          ['-a', 'Все типы объектов, а не только файлы', 'Охота за Process/Section/Key-хендлами — основная работа'],
          ['-p <pid|имя>', 'Фильтр по процессу', 'Разобрать хендлы конкретного подозрительного процесса'],
            ['-s', 'Сводка: счётчики по типам объектов', 'Быстрая оценка «нормально ли много» хендлов'],
          ['-c <hex> -p <pid> -y', 'Закрыть хендл', 'Реакция: отобрать хендл у дампера/шифровальщика (осторожно: можно уронить систему)'],
          ['-nobanner, -accepteula', 'Убрать баннер, принять EULA', 'Скрипты и autostart-сбор данных без пауз'],
        ] },
        { type: 'sub', text: 'Process Hacker (System Informer):всё в одном GUI' },
        { type: 'p', text: 'Process Hacker(форк — System Informer)ставит свой драйвер (kprocesshacker)и потому видит больше, чем «пользовательские» запросы через NtQuerySystemInformation:скрытые из списка процессы, детали хендлов, недокументированные поля. Для живого триажа это основной инструмент: всё, что ниже, — в одном окне. Колонки вкладки Processes:' },
        { type: 'table', head: ['Колонка / элемент', 'Что показывает', 'На что смотреть'],
          rows: [
            ['Name + подпись (Verified signer)', 'Имя и результат проверки подписи', 'Имя системного процесса без подписи или с подписью «Unable to verify» = masquerading'],
            ['PID / Parent', 'Идентификаторы процесса', 'Родитель, не совпадающий с ожидаемым (explorer у системного процесса) — PPID-спуфинг'],
            ['Status', 'Running / Suspended (0) / Exiting', 'Suspended-процесс — заготовка для инъекции или замороженный дроппер'],
            ['Threads', 'Число потоков', 'Двойной клик → вкладка Threads: Start address вне образа = инъекция, Wait reason = Wait:Suspension'],
            ['Handles', 'Число открытых хендлов', 'Резкий рост — утечка или активный сбор; вкладка Handles показывает типы и имена объектов'],
            ['Private WS', 'Приватная память', 'Аномальный рост — шифрование, распаковка в памяти'],
            ['Command line / Start time', 'Полная строка запуска и время старта', 'Сверка с Sysmon EID 1: расхождение = подмена PEB (m01-ch4)'],
          ] },
        { type: 'table', head: ['Вкладка / действие', 'Что даёт', 'Типовой сценарий'],
          rows: [
            ['Handles (в свойствах процесса)', 'Все хендлы с типом, именем и правами доступа', 'Найти чужой хендл к lsass или к файлу-жертве; права видны как маска (0x1410)'],
            ['Threads', 'Стартовые адреса, Wait reason, стек каждого потока', 'Поток со стартом в приватной памяти = инъекция; Suspended-потоки дроппера'],
            ['Network', 'Соединения процесса с адресами и процессами', 'C2-канал: какой процесс держит соединение на подозрительный IP'],
            ['Memory (в свойствах) → Strings', 'Строки из приватной памяти', 'Распакованный конфиг/C2-домен без расшифровки своими руками'],
            ['Find Handles or DLLs (Ctrl+F)', 'Глобальный поиск: кто открыл файл/ключ/маппинг', 'Файл заблокирован — найти, кто держит; кто читает SAM-файл',],
            ['Right-click → Suspend / Create dump file', 'Заморозить процесс / снять дамп', 'Заморозить зловреда до шифрования, снять дамп для Volatility'],
          ] },
        { type: 'p', text: 'Практический порядок осмотра подозрительного процесса: сначала Command lineи подпись (понять, что это вообще такое), затем Threads(нет ли чужих стартовых адресов), затем Handles(не держит ли он чужие секреты), затем Network(куда ходит), и только потом решение: Suspend→ Create dump file→ разбор дампа в Volatility. Suspendважен: замороженный процесс не успеет зашифровать файлы или самоудалиться, пока ты снимаешь дамп. Terminatить до дампа нельзя — убьёшь доказательства в памяти.' },
        { type: 'table', head: ['Задача', 'Инструмент', 'Действие'],
          rows: [
            ['Кто держит хендл на файл/ключ', 'handle.exe или Ctrl+F в Process Hacker', 'handle -a <имя> | findstr /i <имя>; или Ctrl+F → вкладка Handles у найденного PID'],
            ['Какая служба прячется за svchost', 'tasklist /svc', 'Сопоставить PID со службой, сверить путь и параметры запуска'],
            ['Кто загрузил подозрительную DLL', 'tasklist /m', 'Список процессов, в адресном пространстве которых модуль'],
            ['Поток из чужой памяти', 'Process Hacker → Threads', 'Start address вне диапазона образа; правый клик → изучить стек'],
            ['Куда ходит в сеть', 'Process Hacker → Network', 'Соединение с IP/портом в привязке к процессу'],
            ['Заморозить и снять на разбор', 'Process Hacker', 'Right click → Suspend, затем Properties → Create dump file'],
          ] },
        { type: 'list', items: [
          '**tasklist видит не всё**: он идёт через NtQuerySystemInformation из «пользовательского» режима, поэтому DKOM-скрытие из списка процессов у него срабатывает. Process Hacker с драйвером и Volatility по дампу памяти видят больше — расхождение между ними само по себе индикатор скрытия.',
          '**handle.exe показывает владение, но не права** — маску доступа смотри в Process Explorer/Hacker или Sysmon EID 10.',
          '**Не все хендлы именованы**: у части объектов имени нет, и handle их не покажет по поиску — обходи процессы построчно через -p.',
          '**Зловред знает про инструменты**: многие семейства ищут процесс Process Hacker/procmon по имени и меняют поведение. Работай копией с переименованным бинарём и под suspектом считай, что за инструментом наблюдают.',
          '**Снимай дважды**: хендлы и потоки живут секунды; два прохода с разницей в минуту и diff между ними дают больше, чем один идеальный снимок.',
        ] },
        { type: 'callout', variant: 'warn', title: 'Порядок реакции: Suspend → dump → решение', text: 'Найдя подозрительный процесс, не завершай его: сначала Suspendв Process Hacker(заморозить выполнение), затем Create dump file,и только потом — решение о TERMINATEи изоляции хоста. Завершение процесса уничтожает его память — главный источник индикаторов (распакованный конфиг, ключи, домены C2).Дамп потом разбирается в Volatility 3 (m01-ch3и ch5).'},
      ],
    },
  ],
};