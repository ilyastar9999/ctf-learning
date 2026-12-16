import type { Module } from '@/data/types';

export const m02: Module = {
  id: 'm02',
  title: 'WinAPI и NT API: слои вызовов',
  tagline: 'kernel32 → ntdll → syscall: что откуда вызывается и как это видно в анализе.',
  icon: 'Terminal',
  category: 'windows',
  chapters: [
    {
      id: 'm02-ch1',
      title: 'Слои вызовов: Win32 → Native → Syscall',
      summary: 'Путь вызова от kernel32 через ntdll к syscall: слои, апиксеты, syscall-стаб и нестабильность номеров SSN.',
      blocks: [
        {
          type: 'p',
          text: 'Слои вызовов существуют ради совместимости: приложения линкуются с Win32-экспортами, а Windows при этом свободно меняет ядро. Вызов проходит цепочку: `kernel32.dll` ( совместимый слой; реализация живёт в `kernelbase.dll`) → `ntdll.dll` (native API и рантайм) → `syscall` → ntoskrnl.exe.Апиксеты (API sets,имена `api-ms-win-*` или прямые имена вроде `api-ms-win-core-file-l1-1.dll`) — виртуальные модули, которые загрузчик резолвит в физические DLL:они скрывают реорганизацию кода между сборками.',
        },
        {
          type: 'table',
          head: ['Слой', 'DLL', 'Пример вызова'],
          rows: [
            ['Win32 (файлы/процессы)', 'kernel32.dll → kernelbase.dll', 'CreateFileW'],
            ['Win32 (реестр/безопасность)', 'advapi32.dll', 'RegOpenKeyExW'],
            ['GUI (win32k)', 'user32.dll → win32u.dll', 'ShowWindow → NtUserShowWindow'],
            ['Native', 'ntdll.dll', 'NtCreateFile'],
            ['Syscall', 'ntoskrnl.exe', 'nt!NtCreateFile'],
          ],
        },
        {
          type: 'p',
          text: 'kernel32.dll, advapi32.dll и user32.dll— тонкие обёртки: почти каждая функция заканчивается вызовом Nt*-экспорта ntdll.dll(`CreateFileW` → `NtCreateFile`; `RegOpenKeyExW` → `NtOpenKey`; `ShowWindow` → `NtUserShowWindow` через win32u.dll).Поэтому хук на kernel32 перехватывает лишь часть трафика: зловред вызывает NtCreateFile напрямую, минуя верхний слой. Таблица выше — карта слоёв, по которой удобно читать стек вызовов в отладчике.',
        },
        { type: 'sub', text: 'Syscall-стаб и SSN' },
        {
          type: 'p',
          text: 'Каждый Nt*-экспорт ntdll.dll— короткий стаб: `mov r10,rcx` (syscall требует адрес блока аргументов в r10),`mov eax,SSN`, `syscall`, `ret`. Системный номер (SSN, system service number) назначается при сборке ядра и меняется от сборки к сборке — таблицы вида «Win10 1909: NtCreateFile = 0x55»ломаются на Windows 11 вместе с переносом реализации. Поэтому статические шеллкоды с захардкоженным SSN непереносимы между сборками, а определение SSN в рантайме — отдельная задача (HellsGate,см. m02-ch3).',
        },
        {
          type: 'code',
          title: 'Стаб Nt-вызова (x64, SSN условный)',
          lang: 'asm',
          code: '; ntdll!NtCreateFile, x64 (SSN условный — зависит от сборки)\nmov r10, rcx          ; syscall берёт аргументы из r10\nmov eax, 0x55         ; системный номер (SSN)\nsyscall               ; KiSystemCallDispatcher -> nt!NtCreateFile\nret',
        },
        {
          type: 'p',
          text: '32-битный процесс на x64 Windows живёт в WOW64:32-битная ntdll(`C:\\Windows\\SysWOW64\\ntdll.dll`) переходит в 64-битное ядро через `wow64.dll`/`wow64cpu.dll`. Heaven\'s gate(переход 32→64 внутри WOW64 через far jump в селектор 0x33)— приём эпохи Windows 7:в современных сборках он ненадёжен и бессмыслен при эмуляции x86/x64 на ARM64 (Windows 11 подгружает эмуляцию). Опциональная `wow64log.dll` логирует переходы WOW64— полезный артефакт при анализе 32-битного зловреда на 64-битной системе.',
        },
        {
          type: 'p',
          text: 'Windows 11 продолжает пересборку нумерации: часть функций переезжает между ntoskrnl.exe и win32kbase.sys,а win32k-сисколлы имеют своё пространство номеров через win32u.dll,которое тоже меняется. Рабочие практики: снимать SSN с работающей сборки ( отладка ntdll,скрипты по паттерну стаба) или генерировать код под конкретную сборку (SysWhispers,шеллкод Metasploit).',
        },
        {
          type: 'list',
          items: [
            'Стаб ntdll — точка входа syscall: хуки EDR монтируются на пролог из 10-20 байт.',
            'SSN нестабилен между сборками: любые таблицы номеров верны только для конкретной версии Windows.',
            'WOW64 добавляет слой transition: стек вызовов 32-битного процесса содержит wow64.dll/wow64cpu.dll.',
            'Win32k-сисколлы живут в win32u.dll, а не в ntdll.dll: у GUI-вызовов своё пространство номеров.',
          ],
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Хуки ntdll против ядерной телеметрии',
          text: 'Хук на ntdll видит только user-mode вызовы; обход — прямые syscall из собственного кода. Но ядерная телеметрия (ETW-TI, minifilter, PsNotify* callbacks) не зависит от стабов ntdll: syscall виден как таковой. Поэтому «обход хуков» сокращает user-mode видимость, но не ядерную.',
        },
        {
          type: 'cards',
          items: [
            { title: 'Win32 слой', text: 'kernel32/kernelbase/advapi32:совместимость и документированный API.' },
            { title: 'Native слой', text: 'ntdll.dll:стабы Nt*/Zw*,рантайм Rtl*,загрузчик. Мишень хуков.' },
            { title: 'Syscall', text: 'Инструкция syscall + SSN.Номера меняются от сборки к сборке.' },
          ],
        },
      ],
    },
    {
      id: 'm02-ch2',
      title: 'Каталог API по классам DFIR/RE',
      summary: 'Карта API по классам задач DFIR/RE: ключевые вызовы каждой группы и их NT-эквиваленты с тем, что попадает в логи.',
      blocks: [
        {
          type: 'p',
          text: 'Каталог API (apis.ts) сгруппирован по задачам аналитика: процессы, потоки, память, файлы, реестр, сеть, токены, криптография, службы, сбор информации, инъекции, антианализ. Одна задача обычно имеет и Win32-обёртку, и NT-эквивалент, а иногда несколько путей через разные DLL (ShellExecuteExW против CreateProcessW).Сопоставление групп с техниками ATT&CK ускоряет выбор сигнатур.',
        },
        {
          type: 'list',
          items: [
            'Процессы: `CreateProcessW`, `OpenProcess`, `TerminateProcess`, `CreateToolhelp32Snapshot` + `Process32FirstW`/`Process32NextW`, `EnumProcesses`.',
            'Потоки: `CreateRemoteThread`, `NtCreateThreadEx`, `SetThreadContext`/`GetThreadContext`, `ResumeThread`, `QueueUserAPC`.',
            'Память: `VirtualAllocEx`/`VirtualAlloc`, `VirtualProtectEx`, `WriteProcessMemory`/`ReadProcessMemory`, `NtMapViewOfSection`, `MapViewOfFile` + `CreateFileMapping`.',
            'Файлы: `CreateFileW`, `WriteFile`/`ReadFile`, `DeleteFileW`, `FindFirstFileW`, `NtCreateFile`/`NtQueryDirectoryFile`.',
            'Реестр: `RegOpenKeyExW`, `RegCreateKeyExW`, `RegSetValueExW`, `RegQueryValueExW`, `NtOpenKey`/`NtCreateKey`.',
            'Сеть: ws2_32 (`socket`, `connect`, `send`, `recv`), winhttp (`WinHttpOpen`, `WinHttpConnect`, `WinHttpSendRequest`), wininet (`InternetOpenUrlA`), urlmon (`URLDownloadToFileW`).',
            'Токены: `OpenProcessToken`, `AdjustTokenPrivileges`, `DuplicateTokenEx`, `LogonUserW`, `ImpersonateNamedPipeClient`, `CreateProcessWithTokenW`.',
            'Криптография: advapi32 (`CryptAcquireContextW`, `CryptEncrypt`, `CryptDecrypt`), crypt32 (DPAPI: `CryptProtectData`/`CryptUnprotectData`), bcrypt (`BCryptOpenAlgorithmProvider`, `BCryptEncrypt`).',
            'Службы: `OpenSCManagerW`, `CreateServiceW`, `StartServiceW`, `ChangeServiceConfigW`, `ControlService`, `DeleteService`.',
          ],
        },
        { type: 'sub', text: 'Как читать документацию' },
        {
          type: 'p',
          text: 'Страница функции в документации даёт четыре обязательных блока: Signature(SAL-аннотации `_In_`/`_Out_` показывают направление данных), Parameters( валидные комбинации флагов), Remarks( подводные камни: выравнивание, NTSTATUS,ограничения буферов) и RequiredPrivileges( например, CreateProcessWithTokenW требует SeImpersonatePrivilege).Заголовочные прототипы NT удобнее всего брать из phnt( поддерживаемая коллекция заголовков ntdll),для Win32— Windows SDK.Из Remarks часто можно вытащить и логику детекта: какие флаги меняют поведение и что возвращает функция при отказе.',
        },
        {
          type: 'p',
          text: 'Найти NT-вызов за Win32-функцией можно тремя путями. Первый — дизасм: открыть kernelbase.dll,найти функцию, увидеть ntdll-вызов. Второй — API Monitor с фильтром Native API.Третий — отладчик с брейкпоинтом на `ntdll!NtCreateFile` и чтение стека вызовов. Таблица ниже — готовый маппинг для самых частых пар и то, что из этого попадает в телеметрию.',
        },
        {
          type: 'table',
          head: ['Win32 API', 'NT API', 'Что логируется'],
          rows: [
            ['CreateProcessW', 'NtCreateUserProcess', 'Sysmon EID 1, Security 4688'],
            ['OpenProcess', 'NtOpenProcess', 'Sysmon EID 10 (ProcessAccess, GrantedAccess)'],
            ['VirtualAllocEx', 'NtAllocateVirtualMemory', 'ETW-TI AllocVMRemoteCall'],
            ['WriteProcessMemory', 'NtWriteVirtualMemory', 'ETW-TI WriteVMRemoteCall'],
            ['ReadProcessMemory', 'NtReadVirtualMemory', 'ETW-TI ReadVMRemoteCall, Sysmon EID 10'],
            ['CreateRemoteThread', 'NtCreateThreadEx', 'Sysmon EID 8, ETW-TI'],
            ['SetThreadContext', 'NtSetContextThread', 'ETW-TI SetThreadContextRemoteCall'],
            ['QueueUserAPC', 'NtQueueApcThread', 'ETW-TI QueueUserApcRemoteCall'],
            ['LoadLibraryW', 'LdrLoadDll → NtMapViewOfSection', 'Sysmon EID 7 (Image Loaded)'],
            ['CreateFileW', 'NtCreateFile', 'Sysmon EID 11 (FileCreate)'],
            ['DeleteFileW', 'NtSetInformationFile (FileDispositionInformation)', 'Sysmon EID 23 (FileDelete)'],
            ['RegSetValueExW', 'NtSetValueKey', 'Sysmon EID 13, Security 4657'],
            ['AdjustTokenPrivileges', 'NtAdjustPrivilegesToken', 'Security 4673/4674'],
            ['LogonUserW', 'LsaLogonUser', 'Security 4624 (Logon Type 9)'],
            ['CreateServiceW', 'NtCreateKey (раздел Services) + RPC MS-SCMR', 'System 7045, Sysmon EID 12/13'],
          ],
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'События отражают NT-вызов, а не обёртку',
          text: 'Sysmon и ETW логируют на уровне ядра: зловред может обойти kernel32,но не может обойти NtCreateFile.Цепочка поиска детекта: Win32-поверхность → NT-вызов → kernel-источник (ETW, minifilter, PsNotify* callbacks).',
        },
        {
          type: 'p',
          text: 'В каталоге apis.ts поля структурированы: dll— где экспортирована функция, native— NT-вызов (если есть), abuse— реальный паттерн злоупотребления с привязкой к инструментам (Mimikatz, Cobalt Strike, Metasploit) и событиям. Используйте каталог как индекс: при разборе вызова в отладчике сверяйте группу и поле abuse с гипотезой.',
        },
        {
          type: 'cards',
          items: [
            { title: 'Sysmon EID 1/8/10', text: 'Процессы, удалённые потоки, доступ к процессу — ядро телеметрии инъекций.' },
            { title: 'Security 4624/4688', text: 'Логоны и создание процессов: корреляция с токенами и привилегиями.' },
            { title: 'ETW-TI', text: 'Ядерные события (AllocVMRemoteCall и другие) для защищённых PPL-процессов.' },
          ],
        },
      ],
    },
    {
      id: 'm02-ch3',
      title: 'Абьюз API в вредоносном коде',
      summary: 'Как вредонос абьюзирует легитимный API: инъекции, динамическое разрешение, API hashing и прямые syscall.',
      blocks: [
        {
          type: 'p',
          text: 'Вредонос почти не нуждается в «злых» API:зло — в последовательности легитимных вызовов. Аналитику важны цепочки (alloc→ write→ execute),а не отдельные функции: детект на CreateRemoteThread без контекста даёт ложные срабатывания, а детект на цепочке `VirtualAllocEx` +`WriteProcessMemory` +`CreateRemoteThread` — минимальный шум.',
        },
        { type: 'sub', text: 'Инъекция кода' },
        {
          type: 'p',
          text: 'Классика: `VirtualAllocEx` (RWX в жертве) → `WriteProcessMemory` ( копия шеллкода или пути DLL)→ `CreateRemoteThread` ( старт на `LoadLibraryW` или на буфер). Альтернативы: `NtMapViewOfSection` (mapping injection— секция с кодом проецируется без WriteProcessMemory),`QueueUserAPC` ( код исполняет suspended-поток при alertable),`SetWindowsHookExW` (DLL загружается в GUI-процессы при обработке сообщений), thread hijacking(`GetThreadContext` → `SetThreadContext` RIP→ `ResumeThread`). Process hollowing:`NtUnmapViewOfSection` снимает оригинальный образ suspended-процесса, новый образ пишется в PEB->ImageBaseAddress, `SetThreadContext` указывает RIP на новую точку входа.',
        },
        {
          type: 'table',
          head: ['Техника', 'Используемые API', 'Артефакт/детект'],
          rows: [
            ['Remote thread injection', 'CreateRemoteThread / NtCreateThreadEx', 'Sysmon EID 8, ETW-TI, поток вне образа жертвы'],
            ['APC injection', 'QueueUserAPC (NtQueueApcThread)', 'ETW-TI QueueUserApcRemoteCall; suspended-поток с APC'],
            ['Process hollowing', 'NtUnmapViewOfSection + WriteProcessMemory + SetThreadContext', 'Несоответствие PEB->ImageBaseAddress и VAD; ETW-TI WriteVMRemoteCall'],
            ['Mapping injection', 'NtMapViewOfSection', 'ETW-TI MapViewRemoteCall; RX-секция без WriteProcessMemory'],
            ['SetWindowsHookExW', 'NtUserSetWindowsHookEx', 'DLL, загруженная в неожиданные GUI-процессы (Sysmon EID 7)'],
            ['DLL sideloading', 'LoadLibraryW с управляемым порядком поиска', 'Sysmon EID 7: подпись/путь несоответствуют ожидаемым'],
            ['Thread hijacking', 'GetThreadContext + SetThreadContext + ResumeThread', 'ETW-TI SetThreadContextRemoteCall; RIP в приватной памяти'],
            ['Shellcode через callbacks', 'EnumWindows/EnumFonts с адресом буфера', 'Нет прямых событий: поведенческий анализ стека вызовов'],
          ],
        },
        { type: 'sub', text: 'Динамическое разрешение и API hashing' },
        {
          type: 'p',
          text: 'Импорты выдают план атаки, поэтому пейлоады резолвят функции в рантайме: `GetProcAddress`/`LdrGetProcedureAddress` или ручной обход EAT— парсинг PE-экспортов прямо в памяти (PEB->Ldr → DllBase→ Export Directory). API hashing заменяет строки числами: классический ROR13 (block_api из Metasploit) или циклические хэши (CRC32, djb2)— по хэшу имени находится адрес функции. Статический анализ без таблицы хэшей бессилен, а в динамике вызовы не содержат имён.',
        },
        {
          type: 'code',
          title: 'Классический ROR13-хэш (block_api, Metasploit)',
          lang: 'c',
          code: 'DWORD ror13_hash(const char *name) {\n    DWORD h = 0;\n    while (*name) {\n        h = _rotr(h, 13);\n        h += (BYTE)*name++;\n    }\n    return h;\n}\n\n// kernel32!LoadLibraryA = 0x0726774C — значение, зашитое в шеллкоде',
        },
        {
          type: 'p',
          text: 'HellsGate/HalosGate— рантайм-поиск SSN:сканирование стабов ntdll в памяти процесса. У хукнутого стаба в прологе мусор ( переход), у чистого — `mov eax,<SSN>`; если целевой стаб хукнут, у соседних (HalosGate: +2/-2/+4/-4) читают SSN и интерполируют номер. Результат — прямой syscall со своим стабом: ни один хук ntdll не задействован, а SSN корректен для текущей сборки.',
        },
        { type: 'sub', text: 'Прямые syscall и call stack spoofing' },
        {
          type: 'p',
          text: 'Прямые syscall( собственный стаб с SSN) обходят хуки в ntdll— user-mode слой EDR слепнет. Но не ETW-TI:провайдер Microsoft-Windows-Threat-Intelligence работает в ядре, видит syscall независимо от пролога ntdll и отдаёт события с call stack только PPL-антивирусам. Ответ атакующих — call stack spoofing:подделка цепочки возвратов (ROP-gadgets,синтетические фреймы), чтобы стек выглядел как вызов из легитимной DLL;детект сместился в анализ аномалий фреймов и несоответствий стека.',
        },
        {
          type: 'callout',
          variant: 'danger',
          title: 'Прямые syscall ломают user-mode хуки, но не ETW-TI',
          text: 'События AllocVMRemoteCall, WriteVMRemoteCall, SetThreadContextRemoteCall, QueueUserApcRemoteCall генерируются в ядре и не зависят от пролога ntdll.Инструменты вроде SysWhispers генерируют стабы под конкретную сборку; валидация SSN (HellsGate) обязательна, иначе syscall уйдёт в мусор.',
        },
      ],
    },
    {
      id: 'm02-ch4',
      title: 'Инструментирование вызовов',
      summary: 'Инструменты наблюдения за вызовами: hooking, API Monitor, Frida, Procmon и ETW-TI — уровень наблюдения и обходимость.',
      blocks: [
        {
          type: 'p',
          text: 'Hooking— подмена пролога функции: код-детур перепрыгивает на хук, а trampoline сохраняет оригинальные байты для честного вызова. Detours (Microsoft Research)— каноническая реализация: `DetourAttach` ставит детур, trampoline-функция позволяет вызвать оригинал; альтернативы — IAT-hooking(замена адреса в таблице импорта) и inline-патчинг. Все методы живут в user mode и видны в памяти процесса.',
        },
        {
          type: 'code',
          title: 'Перехват CreateProcessW через Detours',
          lang: 'c',
          code: 'static BOOL (WINAPI *Real_CreateProcessW)(\n    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,\n    BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);\n\nBOOL WINAPI Hooked_CreateProcessW(\n    LPCWSTR appName, LPWSTR cmdLine, LPSECURITY_ATTRIBUTES pa,\n    LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags,\n    LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {\n    Log(L"CreateProcessW: %ls", cmdLine);\n    return Real_CreateProcessW(appName, cmdLine, pa, ta, inherit, flags, env, dir, si, pi);\n}\n\n// Установка детура:\nDetourTransactionBegin();\nDetourUpdateThread(GetCurrentThread());\nDetourAttach(&(PVOID&)Real_CreateProcessW, Hooked_CreateProcessW);\nDetourTransactionCommit();',
        },
        {
          type: 'p',
          text: 'API Monitor (rohitab)— GUI-инструмент: фильтры по категориям (Process and Thread, Memory, Registry),декодирование параметров в структуры (STARTUPINFOW, SECURITY_ATTRIBUTES),hex-вид буферов, стек вызовов. Ограничения: только user mode;зловред с прямыми syscall проходит мимо; нагрузка высокая — фильтруйте узко. Полезен для точного понимания, какие поля структур заполняет код.',
        },
        { type: 'sub', text: 'Frida' },
        {
          type: 'p',
          text: 'Frida— динамическая инструментация: agent на JavaScript вживляется в процесс, `Interceptor.attach` вешает хуки на экспорты, Stalker трассирует блоки кода. Скрипты пишутся быстро, память читается и пишется на лету — идеален для расшифровки конфига или перехвата буферов `send`/`recv`. Анти-фрида-приёмы (сканирование потоков, поиск строк frida-agent) встречаются в пэкерах и EDR.',
        },
        {
          type: 'code',
          title: 'Перехват CreateProcessW через Frida',
          lang: 'js',
          code: 'const target = Module.getExportByName("kernel32.dll", "CreateProcessW");\nInterceptor.attach(target, {\n  onEnter(args) {\n    const cmd = args[1].readUtf16String();\n    console.log("[+] CreateProcessW: " + cmd);\n  },\n  onLeave(retval) {\n    console.log("    ret=" + retval);\n  }\n});',
        },
        {
          type: 'p',
          text: 'Procmon— «strace для Windows»:kernel-драйвер логирует file/registry/process/network-операции с путями, результатом и стеком вызовов ( колонка Stack показывает NT-вызов: `NtCreateFile` под `CreateFileW`). Фильтры по пути, операции и процессу превращают шум в цепочку; экспорт в PML годится для офлайн-разбора. Аналог strace по системным вызовам — ETW( провайдеры Microsoft-Windows-Kernel-*) и API Monitor.',
        },
        { type: 'sub', text: 'ETW-TI' },
        {
          type: 'p',
          text: 'ETW-TI (Microsoft-Windows-Threat-Intelligence)— kernel-side провайдер: события AllocVMRemoteCall, WriteVMRemoteCall, SetThreadContextRemoteCall, QueueUserApcRemoteCall, SuspendResumeThreadRemoteCall с call stack;подписка доступна только процессам с PPL Antimalware.Это телеметрия, на которой стоят современные EDR:подделка user-mode данных ничего не даёт. Для ручного анализа доступны читаемые версии через Sysmon(конфигурация) и через разбор потоков ETW.',
        },
        {
          type: 'table',
          head: ['Метод', 'Уровень', 'Что видно', 'Обходимость'],
          rows: [
            ['Hooking (Detours)', 'User mode', 'Параметры и возвращаемые значения функций', 'Прямые syscall, снятие хука'],
            ['API Monitor', 'User mode', 'Полные структуры и буферы', 'Прямые syscall; требует запуск под мониторингом'],
            ['Frida', 'User mode (agent в процессе)', 'Произвольные скрипты, память, трассировка', 'Анти-фрида проверки (сканирование потоков)'],
            ['Procmon', 'Kernel (драйвер)', 'Файлы/реестр/процессы с путями и NT-стеком', 'Низкая: драйвер в ядре'],
            ['ETW-TI', 'Kernel', 'Защищённые события с call stack', 'Практически нет: user-mode подделка не помогает'],
          ],
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Комбинация в лабе',
          text: 'В лабе комбинируй: Procmon— что случилось (файлы/реестр/процессы с NT-стеком), API Monitor— как именно (параметры и буферы), Frida— точечно (скрипты на конкретных вызовах, расшифровка буферов). Порядок: базовая Procmon-сессия → фильтр по подозрительному процессу → API Monitor по категории → Frida-скрипт на найденный вызов.',
        },
      ],
    },
    {
      id: 'm02-ch5',
      title: 'Каталог Windows API по классам: файлы, реестр, процессы, сеть',
      summary: 'Прототипы 4-6 реальных функций на каждый класс задач с подводными камнями: A/W-пары, INVALID_HANDLE_VALUE, WOW64-редирект,mutable командная строка, WSA-ошибки.',
      blocks: [
        { type: 'p', text: 'm02-ch2 дал карту групп API;здесь подход другой: берём рабочие функции четырёх самых частых классов — файлы, реестр, процессы, сеть — и разбираем прототипы так, как их видит реверсер в декомпиляторе. Знание прототипа — это умение мгновенно ответить на три вопроса: что функция делает, что вернёт при отказе и где в этой сигнатуре прячется подвох. Подвохи ниже — то, из-за чего разбор чужого кода расходится с документацией: неверные проверки возврата, редиректы, строки не той кодировки.' },
        { type: 'sub', text: 'Механика A и W:почему суффикс важен' },
        { type: 'p', text: 'Каждая строковая функция Windows существует в двух версиях: A (ANSI) и W (wide, UTF-16).Версия A— тонкая обёртка: она конвертирует строки в UTF-16 через активную кодовую страницу (CP_ACP) и вызывает W-версию; реальная логика живёт только в W.Следствия для анализа. Первое: в декомпиляторе суффикс показывает, что компилировал автор — `char[260]` и CreateFileA говорят, что проект собран с ANSI-макросами. Второе: ANSI-версия теряет данные: символы вне локальной кодовой страницы при конвертации портятся, поэтому кириллические пути в A-функциях превращаются в мусор или `?`. Третье: зловреды часто берут A-варианты — короче строки, меньше размера; это не признак легитимности, а признак экономии. В своих скриптах и инструментах всегда используй W-версии.' },
        { type: 'table', head: ['Что видишь в декомпиле', 'Что это значит', 'Что делать'], rows: [
          ['CreateFileA + массивы char', 'Проект собран с ANSI (не определён UNICODE)', 'Строки в CP локали; кириллические пути — вероятный мусор; проверяй GetACP()'],
          ['CreateFileW + wchar_t / L"..."', 'Unicode-сборка', 'Строки UTF-16LE; strings -e l показывает их'],
          ['Оба варианта в импорте', 'Смешанный код или CRT-обвязка', 'Смотреть, какая функция вызывается в интересующей ветке'],
          ['A-функция + ручная MultiByteToWideChar', 'Код делает то, что W-версия делает бесплатно', 'Возможный источник ошибок локали — место для бага/обхода'],
        ] },
        { type: 'sub', text: 'Файлы' },
        { type: 'code', title: 'Прототипы: файлы', lang: 'c', code: `HANDLE WINAPI CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess,
    DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);

BOOL WINAPI ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped);

BOOL WINAPI MoveFileExW(LPCWSTR lpExisting, LPCWSTR lpNew, DWORD dwFlags);
BOOL WINAPI DeleteFileW(LPCWSTR lpFileName);
// перечисление: маска -> имена
HANDLE h = FindFirstFileW(L"C:\\\\Users\\\\*\\\\Desktop\\\\*", &fd);   // fd: WIN_FIND_DATAW` },
        { type: 'table', head: ['Функция', 'Что делает', 'Подводные камни'], rows: [
          ['CreateFileW', 'Открывает/создаёт не только файлы: устройства (\\\\.\\\\PhysicalDrive0), пайпы, консоль — всё через одно место', 'Возврат при отказе — INVALID_HANDLE_VALUE (-1), а не NULL! Сравнение с 0 в декомпиле — классическая бага; dwShareMode 0 = монопольный захват (злые лочеры файлов)'],
          ['ReadFile / WriteFile', 'Чтение/запись по хэндлу', 'lpNumberOfBytesRead обязателен (NULL только для overlapped); при overlapped-режиме отказ с ERROR_IO_PENDING (997) — не ошибка, а «результат придёт»'],
          ['FindFirstFileW / FindNextW', 'Перечисление по маске', 'Тоже INVALID_HANDLE_VALUE при неудаче; конец перечисления — FindNextFile вернёт 0 с GetLastError = ERROR_NO_MORE_FILES (18); цикл без проверки h == INVALID_HANDLE_VALUE читает мусорную структуру fd'],
          ['MoveFileExW', 'Переименование/перемещение с флагами', 'MOVEFILE_DELAY_UNTIL_REBOOT откладывает замену до перезагрузки — персистентность через PendingFileRenameOperations; артефакт виден в реестре до перезагрузки'],
          ['DeleteFileW', 'Удаление', 'Отказ на readonly/открытых файлах (5, 32); зловреды сначала снимают атрибуты SetFileAttributesW(FILE_ATTRIBUTE_NORMAL), потом удаляют — смотри пару вызовов, а не один'],
        ] },
        { type: 'p', text: 'MAX_PATH = 260символов — второй классический подвох: длинные пути требуют префикса \\\\?\\ и W-версий; зловреды используют длинные пути, чтобы спрятаться от утилит, которые обрезают по MAX_PATH.Для форензики след учтён: Sysmonпишет полные пути независимо от API-ограничений.' },
        { type: 'sub', text: 'Реестр', },
        { type: 'code', title: 'Прототипы: реестр', lang: 'c', code: `LSTATUS RegOpenKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions,
                      REGSAM samDesired, PHKEY phkResult);
LSTATUS RegQueryValueExW(HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved,
                         LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
LSTATUS RegEnumKeyExW(HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName, ...);
LSTATUS RegSetValueExW(HKEY hKey, LPCWSTR lpName, DWORD Reserved,
                       DWORD dwType, const BYTE *lpData, DWORD cbData);` },
        { type: 'table', head: ['Функция', 'Что делает', 'Подводные камни'], rows: [
          ['RegOpenKeyExW', 'Открывает ключ, возвращает хэндл в phkResult', 'WOW64-редирект: 32-битный процесс на x64 молча попадает в WOW6432Node. Флаги KEY_WOW64_64KEY / KEY_WOW64_32KEY в samDesired управляют видом — без них сравнение веток на 32- и 64-битном коде даёт разные ключи. Классика: RUN-ключ в Wow6432Node, которого «нет» в логе 64-битного монитора'],
          ['RegQueryValueExW', 'Читает значение по имени', 'lpcbData — in/out: на входе размер буфера в байтах, на выходе — реально занято. Приём «двух вызовов»: первый с NULL/0 получает ERROR_MORE_DATA (234) и реальный размер, второй читает. Если в декомпиле один вызов с маленьким буфером — обрезанная строка'],
          ['RegEnumKeyExW', 'Перечисление подключей по индексу', 'Цикл по dwIndex до ERROR_NO_MORE_ITEMS (259). Размер имени — в символах (lpcchName), в отличие от данных в байтах — частая путаница'],
          ['RegSetValueExW', 'Пишет значение', 'cbData — байты; для REG_SZ нужно включить нуль-терминатор. A-версия с REG_SZ пишет конвертированный UTF-16 — но длина должна считаться до конвертации: классический источник обрезанных значений'],
          ['RegDeleteKeyW / RegDeleteTreeW', 'Удаление ключа / ветки', 'RegDeleteKey не удаляет подключи; зловреды чистят следы RegDeleteTree — в логах Sysmon EID 26'],
        ] },
        { type: 'sub', text: 'Процессы' },
        { type: 'code', title: 'Прототипы: процессы', lang: 'c', code: `HANDLE WINAPI OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId);
BOOL WINAPI CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta, BOOL bInheritHandles,
    DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDir,
    LPSTARTUPINFOW lpSI, LPPROCESS_INFORMATION lpPI);
HANDLE WINAPI CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);
BOOL WINAPI Process32FirstW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
BOOL WINAPI TerminateProcess(HANDLE hProcess, UINT uExitCode);
DWORD WINAPI WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);` },
        { type: 'table', head: ['Функция', 'Что делает', 'Подводные камни'], rows: [
          ['OpenProcess', 'Открывает чужой процесс, возвращает хендл', 'Маска доступа = минимум прав: PROCESS_VM_READ (0x0010) вместо ALL_ACCESS (0x1FFFFF). К lsass при PPL — отказ 5 (ERROR_ACCESS_DENIED); зловреды запрашивают ровно нужные биты, чтобы не светиться в Sysmon EID 10 полным ALL_ACCESS'],
          ['CreateProcessW', 'Создаёт процесс; lpApplicationName и lpCommandLine — разные вещи', 'lpCommandLine ДОЛЖЕН быть изменяемым буфером: передача литерала из .rdata даёт ACCESS_VIOLATION при запуске (Windows пишет терминатор в строку). CREATE_SUSPENDED (0x4) — маркер инъекции: процесс создаётся замороженным. lpApplicationName vs lpCommandLine путаница меняет разбор пути и кавычек'],
          ['CreateToolhelp32Snapshot + Process32FirstW', 'Снимок процессов/потоков/модулей; перечисление через Process32FirstW/NextW', 'Перед первым вызовом ОБЯЗАТЕЛЬНО заполнить dwSize = sizeof(PROCESSENTRY32W), иначе ERROR_INVALID_PARAMETER (87) — классическая ошибка в crackme и учебном коде. Снимок моментальный: новые процессы в него не попадают'],
          ['TerminateProcess', 'Убить процесс', 'Асинхронный: хэндл остаётся валидным до реального завершения; не освобождает ресурсы (нет cleanup). WaitForSingleObject на хэндле после — стандартная пара'],
          ['WaitForSingleObject', 'Ждать объект (процесс, поток, событие)', 'WAIT_OBJECT_0 (0) = дождались, WAIT_TIMEOUT (0x102) — таймаут. В декомпиле сравнение с 0x102 — «не дождались» ветка'],
        ] },
        { type: 'sub', text: 'Сеть: Winsockи WinHTTP' },
        { type: 'code', title: 'Прототипы: сеть', lang: 'c', code: `int WSAStartup(WORD wVersionRequested, LPWSADATA lpWSAData);
SOCKET socket(int af, int type, int protocol);
int connect(SOCKET s, const struct sockaddr *name, int namelen);
int send(SOCKET s, const char *buf, int len, int flags);
int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, PADDRINFOA *res);   // W: GetAddrInfoW
// WinHTTP: строгая цепочка
HINTERNET WinHttpOpen(LPCWSTR agent, DWORD access, LPCWSTR proxy, LPCWSTR bypass, DWORD flags);
HINTERNET WinHttpConnect(HINTERNET session, LPCWSTR host, INTERNET_PORT port, DWORD reserved);
HINTERNET WinHttpOpenRequest(HINTERNET conn, LPCWSTR verb, LPCWSTR object, ...);
BOOL WinHttpSendRequest(...); BOOL WinHttpReceiveResponse(...); BOOL WinHttpReadData(...);` },
        { type: 'table', head: ['Функция', 'Что делает', 'Подводные камни'], rows: [
          ['WSAStartup', 'Инициализация Winsock; без неё socket() вернёт отказ', 'Ошибка WSANOTINITIALISED (10093) в динамике = инициализацию пропустили. Ошибки winsock читают через WSAGetLastError, а не GetLastError'],
          ['socket / connect / send / recv', 'TCP/UDP: сокет, соединение, отправка, приём; A/W нет — работают с байтами, не со строками', 'На неблокирующем сокете WSAEWOULDBLOCK (10035) значит «позже», это не отказ; порты в сетевом порядке байт: htons(4444) в коде — это 0x114B в байтах'],
          ['getaddrinfo / GetAddrInfoW', 'Резолв имени в адрес', 'ANSI-версия принимает char*, W-версия — wchar_t; после использования обязателен freeaddrinfo. Резолв C2-домена через API виден в DNS-логах (Sysmon EID 22)'],
          ['WinHttpOpen / Connect / OpenRequest / SendRequest / ReceiveResponse / ReadData', 'Полный цикл HTTP(S)-запроса; порядок вызовов обязательный', 'Строка agent в WinHttpOpen — это User-Agent: аномальный UA у системного процесса — IOC; WINHTTP_FLAG_SECURE — https; чтение ответа без WinHttpReceiveResponse даёт отказ'],
        ] },
        { type: 'p', text: 'Как этим пользоваться при разборе: список импортов =план поведения (мост к m03-ch2).Пара RegSetValueExW + MoveFileExWс MOVEFILE_DELAY_UNTIL_REBOOT— персистентный механизм; URLDownloadToFileAили WinHttpOpen + ReadData— дозагрузка второй стадии; CreateProcessWс CREATE_SUSPENDEDв паре с WriteProcessMemory— инъекция. Прототипы нужны, чтобы в декомпиляторе мгновенно отличать «читает конфиг» от «шифрует файл»: одна и та же RegQueryValueExWв разных контекстах — разные действия, и различает их именно знание семантики параметров.' },
        { type: 'list', items: [
          '**Суффикс A/W** определяет кодировку строк: A — конвертация через CP_ACP, W — UTF-16. В декомпиле суффикс = метка компиляции проекта.',
          '**INVALID_HANDLE_VALUE (-1)** возвращают CreateFile/FindFirstFile; большинство остальных — NULL. Проверка возврата в декомпиле: сравнение с -1 или с 0 — подсказка о том, какая функция была.',
          '**WOW64-редирект** в реестре: 32-битный процесс молча пишет в WOW6432Node без KEY_WOW64_64KEY.',
          '**Размеры в байтах или символах**: RegQueryValueExW/lpcbData — байты, RegEnumKeyExW/lpcchName — символы. Общая ошибка обрезки.',
          '**Ошибки winsock** — через WSAGetLastError, и «ошибка» может значить «позже» (WSAEWOULDBLOCK, ERROR_IO_PENDING).',
          '**lpCommandLine в CreateProcessW** должен быть записываемым буфером: литерал из .rdata = ACCESS_VIOLATION при запуске.',
        ] },
        { type: 'callout', variant: 'tip', title: 'INVALID_HANDLE_VALUE против NULL — мини-таблица', text: 'CreateFile, FindFirstFile:отказ = INVALID_HANDLE_VALUE (-1). OpenProcess, LoadLibrary, WinHttpOpenи большинство остальных: отказ = NULL.В декомпиле сравнение результата с -1или с 0сразу подсказывает, с какой функцией работаешь, даже без символов: cmp rax, -1рядом с call— почти наверняка CreateFile.' },
      ],
    },
    {
      id: 'm02-ch6',
      title: 'Ошибки: GetLastError, NTSTATUS и как их читать',
      summary: 'Как устроены коды ошибок Windows: TEB и GetLastError, связь NTSTATUS и Win32-кодов, быстрая расшифровка любого кода, разбор частых кодов глазами реверсера.',
      blocks: [
        { type: 'p', text: 'Каждый вызов APIзаканчивается либо результатом, либо ошибкой, и ветка обработки ошибки в декомпиле — часто самое информативное место: там видно, что программа считала нормальным и что проверяла. В Windowsдва «языка» ошибок: Win32-коды (то, что отдаёт GetLastError)и NTSTATUS(возврат NT-функций). Они связаны: NT-вызов возвращает NTSTATUSнапрямую, а обёртки kernel32после него конвертируют его и кладут Win32-код в структуру потока — поэтому одна и та же неудача выглядит как 0xC0000034в NTSTATUSи как ERROR_FILE_NOT_FOUND (2)в Win32.Реверсеру нужны оба языка: в декомпиле рядом встречаются и сравнения с Win32-кодами, и проверки NTSTATUSпосле прямых вызовов ntdll.'},
        { type: 'sub', text: 'GetLastError:механика и когда читать' },
        { type: 'p', text: 'Последний код ошибки хранится в TEBтекущего потока (поле LastErrorValue, m01-ch4); GetLastErrorпросто читает его оттуда, SetLastErrorпишет туда произвольное значение. Отсюда два правила. Первое: код нужно читать сразу после неудавшегося вызова — любой промежуточный вызов перезаписывает LastError,и «почему-то неверный» код при трассировке почти всегда означает, что между отказом и чтением что-то вызывалось. Второе: существуют успехи с кодом ошибки: CreateMutexWна уже существующем мьютексе возвращает валидный хэндл и ставит ERROR_ALREADY_EXISTS (183)— так программы проверяют «второй запуск»; при overlapped I/O ERROR_IO_PENDING (997)означает «работа ещё идёт», а не отказ. В декомпиле сравнение результата CreateMutexс кодом 183— это ровно проверка single-instance.'},
        { type: 'code', title: 'Быстрая расшифровка кода без документации', lang: 'bash', code: `PS> [ComponentModel.Win32Exception]::new(2).Message
The system cannot find the file specified.

PS> [ComponentModel.Win32Exception]::new(5).Message
Access is denied.

C:\\> net helpmsg 126
The specified module could not be found.`},
        { type: 'p', text: 'Оба способа работают офлайн на любой Windows: PowerShellоборачивает код в Win32-исключение и печатает локализованное сообщение (на русской системе — по-русски), net helpmsgчитает ту же таблицу системных сообщений. В Cтот же результат даёт FormatMessageс флагом FORMAT_MESSAGE_FROM_SYSTEM.Для разового вопроса «что значит 122?»это быстрее любой документации.'},
        { type: 'table', head: ['Код (Win32)', 'Смысл', 'Что этот код говорит реверсеру'], rows: [
          ['2 ERROR_FILE_NOT_FOUND / 3 PATH_NOT_FOUND', 'Файл или путь не найден', 'Сравнение GetLastError()==2 после CreateFile — проверка существования: поиск ключа-файла, артефактов песочницы или анти-VM проверка'],
          ['5 ERROR_ACCESS_DENIED', 'Отказ в доступе', 'После OpenProcess к lsass — ожидаемая реакция на PPL; после DeleteFile — readonly или файл занят; после RegOpenKey — не хватает прав'],
          ['6 ERROR_INVALID_HANDLE', 'Неверный хендл', 'Работа с закрытым/невалидным хендлом; двойной CloseHandle — классический баг и место краха'],
          ['32 ERROR_SHARING_VIOLATION', 'Файл занят другим процессом', 'Файл залочен: антивирус или второй экземпляр; зловреды проверяют «уже запущен ли я» монопольным открытием собственного файла-метки'],
          ['87 ERROR_INVALID_PARAMETER', 'Неверный параметр', 'Сравнение с 87 после CreateToolhelp32Snapshot = забытый dwSize в PROCESSENTRY32; NT-эквивалент — 0xC000000D'],
          ['122 ERROR_INSUFFICIENT_BUFFER', 'Буфер мал', 'Метка паттерна «двух вызовов»: первый вызов с NULL-буфером возвращает нужный размер, второй читает данные (EnumProcesses, GetTokenInformation, RegQueryValueExW)'],
          ['126 / 127 ERROR_MOD_NOT_FOUND / PROC_NOT_FOUND', 'Нет DLL / нет экспорта', 'После LoadLibrary и GetProcAddress: программа тянет функции динамически; у зловреда — признак ручного разрешения API (m02-ch3)'],
          ['183 ERROR_ALREADY_EXISTS', 'Объект уже существует', 'После CreateMutex — проверка второго запуска; после CreateFile — логика open-if-exists'],
          ['997 ERROR_IO_PENDING', 'Асинхронная операция выполняется', 'Не ошибка: нормальный статус overlapped I/O; ветка, трактующая 997 как отказ, — баг разбора'],
        ]},
        { type: 'callout', variant: 'warn', title: 'GetLastError только сразу после вызова', text: 'Любая функция между отказом и GetLastErrorможет перезаписать LastError— в отладчике ставь брейк сразу после неудавшегося call.И наоборот: код при успешном возврате (ERROR_ALREADY_EXISTS, ERROR_IO_PENDING)— это информация, а не сбой.'},
        { type: 'sub', text: 'NTSTATUS:язык NT-функций'},
        { type: 'p', text: 'NTSTATUS— 32-битное значение с чёткой разметкой: старшие 2бита — severity (00 success, 01 information, 10 warning, 11 error),бит 29— customer bit(код стороннего разработчика), биты 16-27— facility(подсистема-источник), младшие 16бит — сам код. Отсюда полевая расшифровка «на глаз»: 0xC0000034— severity 11(ошибка), facility 0,код 0x34.Две ловушки. Первая: severity 00не всегда успех — STATUS_PENDING (0x000103...точнее 0x00000103)имеет severity 00,но означает «результат придёт позже», NT-аналог ERROR_IO_PENDING.Вторая: не смешивать числовые пространства — NTSTATUS 0xC0000005 (access violation)и Win32-код 5 (access denied)— разные вещи, хотя внешне похожи.'},
        { type: 'code', title: 'Декодер NTSTATUS: разбор по битам', lang: 'python', runnable: true, code: `SEV = {0: 'SUCCESS', 1: 'INFORMATIONAL', 2: 'WARNING', 3: 'ERROR'}
NT = {
    0x00000000: 'STATUS_SUCCESS',
    0x00000103: 'STATUS_PENDING (результат придёт позже)',
    0xC0000005: 'STATUS_ACCESS_VIOLATION',
    0xC000000D: 'STATUS_INVALID_PARAMETER',
    0xC0000022: 'STATUS_ACCESS_DENIED',
    0xC0000034: 'STATUS_OBJECT_NAME_NOT_FOUND',
    0xC0000135: 'STATUS_DLL_NOT_FOUND',
    0xC000007B: 'STATUS_INVALID_IMAGE_FORMAT (ошибка 0x7B: не та битость образа)',
}

def decode(x):
    sev = x >> 30            # биты 30-31
    customer = (x >> 29) & 1 # бит 29
    fac = (x >> 16) & 0xFFF  # биты 16-27
    code = x & 0xFFFF        # младшие 16 бит
    print('NTSTATUS 0x%08X' % x)
    print('  severity: %d (%s), customer=%d, facility=0x%03X, code=0x%04X'
          % (sev, SEV[sev], customer, fac, code))
    print('  значение: %s' % NT.get(x, 'смотри ntstatus.h / !error 0x%X' % x))
    if x != 0 and sev == 0:
        print('  -> severity 00, но это не SUCCESS: операция ещё не завершена')
    print()

for v in (0x00000000, 0x00000103, 0xC0000034, 0xC000007B):
    decode(v)`},
        { type: 'p', text: 'Вывод для каждого из четырёх примеров печатает разбор по битам: у 0xC0000034 severity 3(ошибка) и код 0x34— имя объекта не найдено; у 0xC000007Bкод совпадает с известным сообщением «0x7B»при запуске 32-битной DLLиз 64-битного процесса — частая находка в дроппере, смешивающем битности. Полный список кодов живёт в заголовке ntstatus.hиз SDKи в расширении отладчика (!error),а не в документации по Win32.'},
        { type: 'table', head: ['NTSTATUS', 'Имя и смысл', 'Что это говорит реверсеру'], rows: [
          ['0x00000000 STATUS_SUCCESS', 'Успех', 'Проверки вида cmp eax, 0 после Nt*-вызова — проверка успеха, а не «отсутствия ошибки»'],
          ['0x00000103 STATUS_PENDING', 'Выполняется асинхронно', 'За веткой «ждём позже» обычно стоит WaitForSingleObject или IOCTL completion'],
          ['0xC0000005 ACCESS_VIOLATION', 'Обращение к невалидной памяти', 'После NtReadVirtualMemory — проверка читаемости чужой памяти; как код исключения — сам краш'],
          ['0xC000000D STATUS_INVALID_PARAMETER', 'Неверный параметр', 'Валидация аргументов перед syscall; NT-эквивалент Win32 87'],
          ['0xC0000022 STATUS_ACCESS_DENIED', 'Отказ доступа на уровне ядра', 'Открытие защищённого (PPL) процесса или раздела реестра без прав'],
          ['0xC0000034 OBJECT_NAME_NOT_FOUND', 'Объект не найден', 'NT-эквивалент ERROR_FILE_NOT_FOUND (2): файла, ключа или раздела нет'],
          ['0xC000007B INVALID_IMAGE_FORMAT', 'Образ не той битости/архитектуры', 'Классическое «приложение не запускается» при подмешивании 32-битных DLL к 64-битному процессу'],
        ]},
        { type: 'sub', text: 'Как этим пользоваться при разборе'},
        { type: 'p', text: 'Константы ошибок в декомпиле — точки, где программа сообщает о своих намерениях. Паттерн «вызов с NULL-буфером → проверка на 122→ повторный вызов с полученным размером» — это чтение размера через API; «cmp eax, 5после OpenProcess»— реакция на защиту lsass; «cmp eax, 183после CreateMutexW»— проверка второго запуска. В обратную сторону: SetLastErrorс константой в декомпиле — либо заглушка, эмулирующая результат чужого вызова (частый приём в crackme),либо намеренное затирание LastError,чтобы сбить трассировку, — после такого кода LastErrorдоверять нельзя, NTSTATUSвозврата ntdllнадёжнее.'},
        { type: 'code', title: 'Ошибки в отладчиках', lang: 'windbg', code: `0:000> !gle
    LastErrorValue: (Win32) 0x2 (2) - The system cannot find the file specified.
    LastStatusValue: (NTSTATUS) 0xc0000034 - Object Name not found

0:000> !error 5
    Error code: (Win32) 5 - Access is denied.

// в x64dbg LastError показывается в статусной строке после остановки;
// то же поле читается и вручную: dt nt!_TEB @$teb LastErrorValue`},
        { type: 'callout', variant: 'danger', title: 'Ветка по коду ошибки — дешёвая точка патча', text: 'Ветвление по коду ошибки — такое же место для патча, как проверки анти-отладки в r06-ch4:замена условного перехода после сравнения с кодом выполняет «ветку успеха» при любом результате. Прежде чем патчить, пойми, что проверка охраняет: если за ней расшифровка данных, патч открывает путь к флагу.'},
        { type: 'list', items: [
          '**GetLastError** читает LastErrorValue из TEB; читать сразу после отказа, между вызовами код перезаписывается.',
          '**NTSTATUS** — 32 бита: 2 бита severity + customer bit + 12 бит facility + 16 бит кода; 0xC-начало — ошибка, 0x0-начало — успех или «в процессе».',
          '**Связь миров**: обёртки kernel32 конвертируют NTSTATUS в Win32-код; STATUS_OBJECT_NAME_NOT_FOUND == ERROR_FILE_NOT_FOUND (2).',
          '**Быстрая расшифровка офлайн**: [ComponentModel.Win32Exception]::new(N).Message, net helpmsg N, FormatMessage в C.',
          '**Успех с кодом**: ERROR_ALREADY_EXISTS (183) и ERROR_IO_PENDING (997) — информация, а не отказ.',
          '**В декомпиле** сравнения с кодами ошибок показывают намерения программы и дают дешёвые точки патча.',
        ]},
      ],
    },
  ],
};