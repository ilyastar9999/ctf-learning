import type { Module } from '@/data/types';

export const m02: Module = {
  id: 'm02',
  title: 'WinAPI и NT API: слои вызовов',
  tagline: 'kernel32 → ntdll → syscall: что откуда вызывается и как это видно в анализе.',
  icon: 'Terminal',
  chapters: [
    {
      id: 'm02-ch1',
      title: 'Слои вызовов: Win32 → Native → Syscall',
      summary: 'Путь вызова от kernel32 через ntdll к syscall: слои, апиксеты, syscall-стаб и нестабильность номеров SSN.',
      blocks: [
        {
          type: 'p',
          text: 'Слои вызовов существуют ради совместимости: приложения линкуются с Win32-экспортами, а Windows при этом свободно меняет ядро. Вызов проходит цепочку: `kernel32.dll` (совместимый слой; реализация живёт в `kernelbase.dll`) → `ntdll.dll` (native API и рантайм) → `syscall` → ntoskrnl.exe. Апиксеты (API sets, имена `api-ms-win-*` или прямые имена вроде `api-ms-win-core-file-l1-1.dll`) — виртуальные модули, которые загрузчик резолвит в физические DLL: они скрывают реорганизацию кода между сборками.',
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
          text: 'kernel32.dll, advapi32.dll и user32.dll — тонкие обёртки: почти каждая функция заканчивается вызовом Nt*-экспорта ntdll.dll (`CreateFileW` → `NtCreateFile`; `RegOpenKeyExW` → `NtOpenKey`; `ShowWindow` → `NtUserShowWindow` через win32u.dll). Поэтому хук на kernel32 перехватывает лишь часть трафика: зловред вызывает NtCreateFile напрямую, минуя верхний слой. Таблица выше — карта слоёв, по которой удобно читать стек вызовов в отладчике.',
        },
        { type: 'sub', text: 'Syscall-стаб и SSN' },
        {
          type: 'p',
          text: 'Каждый Nt*-экспорт ntdll.dll — короткий стаб: `mov r10, rcx` (syscall требует адрес блока аргументов в r10), `mov eax, SSN`, `syscall`, `ret`. Системный номер (SSN, system service number) назначается при сборке ядра и меняется от сборки к сборке — таблицы вида «Win10 1909: NtCreateFile = 0x55» ломаются на Windows 11 вместе с переносом реализации. Поэтому статические шеллкоды с захардкоженным SSN непереносимы между сборками, а определение SSN в рантайме — отдельная задача (HellsGate, см. m02-ch3).',
        },
        {
          type: 'code',
          title: 'Стаб Nt-вызова (x64, SSN условный)',
          lang: 'asm',
          code: '; ntdll!NtCreateFile, x64 (SSN условный — зависит от сборки)\nmov r10, rcx          ; syscall берёт аргументы из r10\nmov eax, 0x55         ; системный номер (SSN)\nsyscall               ; KiSystemCallDispatcher -> nt!NtCreateFile\nret',
        },
        {
          type: 'p',
          text: '32-битный процесс на x64 Windows живёт в WOW64: 32-битная ntdll (`C:\\Windows\\SysWOW64\\ntdll.dll`) переходит в 64-битное ядро через `wow64.dll`/`wow64cpu.dll`. Heaven\'s gate (переход 32→64 внутри WOW64 через far jump в селектор 0x33) — приём эпохи Windows 7: в современных сборках он ненадёжен и бессмыслен при эмуляции x86/x64 на ARM64 (Windows 11 подгружает эмуляцию). Опциональная `wow64log.dll` логирует переходы WOW64 — полезный артефакт при анализе 32-битного зловреда на 64-битной системе.',
        },
        {
          type: 'p',
          text: 'Windows 11 продолжает пересборку нумерации: часть функций переезжает между ntoskrnl.exe и win32kbase.sys, а win32k-сисколлы имеют своё пространство номеров через win32u.dll, которое тоже меняется. Рабочие практики: снимать SSN с работающей сборки (отладка ntdll, скрипты по паттерну стаба) или генерировать код под конкретную сборку (SysWhispers, шеллкод Metasploit).',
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
            { title: 'Win32 слой', text: 'kernel32/kernelbase/advapi32: совместимость и документированный API.' },
            { title: 'Native слой', text: 'ntdll.dll: стабы Nt*/Zw*, рантайм Rtl*, загрузчик. Мишень хуков.' },
            { title: 'Syscall', text: 'Инструкция syscall + SSN. Номера меняются от сборки к сборке.' },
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
          text: 'Каталог API (apis.ts) сгруппирован по задачам аналитика: процессы, потоки, память, файлы, реестр, сеть, токены, криптография, службы, сбор информации, инъекции, антианализ. Одна задача обычно имеет и Win32-обёртку, и NT-эквивалент, а иногда несколько путей через разные DLL (ShellExecuteExW против CreateProcessW). Сопоставление групп с техниками ATT&CK ускоряет выбор сигнатур.',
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
          text: 'Страница функции в документации даёт четыре обязательных блока: Signature (SAL-аннотации `_In_`/`_Out_` показывают направление данных), Parameters (валидные комбинации флагов), Remarks (подводные камни: выравнивание, NTSTATUS, ограничения буферов) и RequiredPrivileges (например, CreateProcessWithTokenW требует SeImpersonatePrivilege). Заголовочные прототипы NT удобнее всего брать из phnt (поддерживаемая коллекция заголовков ntdll), для Win32 — Windows SDK. Из Remarks часто можно вытащить и логику детекта: какие флаги меняют поведение и что возвращает функция при отказе.',
        },
        {
          type: 'p',
          text: 'Найти NT-вызов за Win32-функцией можно тремя путями. Первый — дизасм: открыть kernelbase.dll, найти функцию, увидеть ntdll-вызов. Второй — API Monitor с фильтром Native API. Третий — отладчик с брейкпоинтом на `ntdll!NtCreateFile` и чтение стека вызовов. Таблица ниже — готовый маппинг для самых частых пар и то, что из этого попадает в телеметрию.',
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
          text: 'Sysmon и ETW логируют на уровне ядра: зловред может обойти kernel32, но не может обойти NtCreateFile. Цепочка поиска детекта: Win32-поверхность → NT-вызов → kernel-источник (ETW, minifilter, PsNotify* callbacks).',
        },
        {
          type: 'p',
          text: 'В каталоге apis.ts поля структурированы: dll — где экспортирована функция, native — NT-вызов (если есть), abuse — реальный паттерн злоупотребления с привязкой к инструментам (Mimikatz, Cobalt Strike, Metasploit) и событиям. Используйте каталог как индекс: при разборе вызова в отладчике сверяйте группу и поле abuse с гипотезой.',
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
          text: 'Вредонос почти не нуждается в «злых» API: зло — в последовательности легитимных вызовов. Аналитику важны цепочки (alloc → write → execute), а не отдельные функции: детект на CreateRemoteThread без контекста даёт ложные срабатывания, а детект на цепочке `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` — минимальный шум.',
        },
        { type: 'sub', text: 'Инъекция кода' },
        {
          type: 'p',
          text: 'Классика: `VirtualAllocEx` (RWX в жертве) → `WriteProcessMemory` (копия шеллкода или пути DLL) → `CreateRemoteThread` (старт на `LoadLibraryW` или на буфер). Альтернативы: `NtMapViewOfSection` (mapping injection — секция с кодом проецируется без WriteProcessMemory), `QueueUserAPC` (код исполняет suspended-поток при alertable), `SetWindowsHookExW` (DLL загружается в GUI-процессы при обработке сообщений), thread hijacking (`GetThreadContext` → `SetThreadContext` RIP → `ResumeThread`). Process hollowing: `NtUnmapViewOfSection` снимает оригинальный образ suspended-процесса, новый образ пишется в PEB->ImageBaseAddress, `SetThreadContext` указывает RIP на новую точку входа.',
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
          text: 'Импорты выдают план атаки, поэтому пейлоады резолвят функции в рантайме: `GetProcAddress`/`LdrGetProcedureAddress` или ручной обход EAT — парсинг PE-экспортов прямо в памяти (PEB->Ldr → DllBase → Export Directory). API hashing заменяет строки числами: классический ROR13 (block_api из Metasploit) или циклические хэши (CRC32, djb2) — по хэшу имени находится адрес функции. Статический анализ без таблицы хэшей бессилен, а в динамике вызовы не содержат имён.',
        },
        {
          type: 'code',
          title: 'Классический ROR13-хэш (block_api, Metasploit)',
          lang: 'c',
          code: 'DWORD ror13_hash(const char *name) {\n    DWORD h = 0;\n    while (*name) {\n        h = _rotr(h, 13);\n        h += (BYTE)*name++;\n    }\n    return h;\n}\n\n// kernel32!LoadLibraryA = 0x0726774C — значение, зашитое в шеллкоде',
        },
        {
          type: 'p',
          text: 'HellsGate/HalosGate — рантайм-поиск SSN: сканирование стабов ntdll в памяти процесса. У хукнутого стаба в прологе мусор (переход), у чистого — `mov eax, <SSN>`; если целевой стаб хукнут, у соседних (HalosGate: +2/-2/+4/-4) читают SSN и интерполируют номер. Результат — прямой syscall со своим стабом: ни один хук ntdll не задействован, а SSN корректен для текущей сборки.',
        },
        { type: 'sub', text: 'Прямые syscall и call stack spoofing' },
        {
          type: 'p',
          text: 'Прямые syscall (собственный стаб с SSN) обходят хуки в ntdll — user-mode слой EDR слепнет. Но не ETW-TI: провайдер Microsoft-Windows-Threat-Intelligence работает в ядре, видит syscall независимо от пролога ntdll и отдаёт события с call stack только PPL-антивирусам. Ответ атакующих — call stack spoofing: подделка цепочки возвратов (ROP-gadgets, синтетические фреймы), чтобы стек выглядел как вызов из легитимной DLL; детект сместился в анализ аномалий фреймов и несоответствий стека.',
        },
        {
          type: 'callout',
          variant: 'danger',
          title: 'Прямые syscall ломают user-mode хуки, но не ETW-TI',
          text: 'События AllocVMRemoteCall, WriteVMRemoteCall, SetThreadContextRemoteCall, QueueUserApcRemoteCall генерируются в ядре и не зависят от пролога ntdll. Инструменты вроде SysWhispers генерируют стабы под конкретную сборку; валидация SSN (HellsGate) обязательна, иначе syscall уйдёт в мусор.',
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
          text: 'Hooking — подмена пролога функции: код-детур перепрыгивает на хук, а trampoline сохраняет оригинальные байты для честного вызова. Detours (Microsoft Research) — каноническая реализация: `DetourAttach` ставит детур, trampoline-функция позволяет вызвать оригинал; альтернативы — IAT-hooking (замена адреса в таблице импорта) и inline-патчинг. Все методы живут в user mode и видны в памяти процесса.',
        },
        {
          type: 'code',
          title: 'Перехват CreateProcessW через Detours',
          lang: 'c',
          code: 'static BOOL (WINAPI *Real_CreateProcessW)(\n    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,\n    BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);\n\nBOOL WINAPI Hooked_CreateProcessW(\n    LPCWSTR appName, LPWSTR cmdLine, LPSECURITY_ATTRIBUTES pa,\n    LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags,\n    LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {\n    Log(L"CreateProcessW: %ls", cmdLine);\n    return Real_CreateProcessW(appName, cmdLine, pa, ta, inherit, flags, env, dir, si, pi);\n}\n\n// Установка детура:\nDetourTransactionBegin();\nDetourUpdateThread(GetCurrentThread());\nDetourAttach(&(PVOID&)Real_CreateProcessW, Hooked_CreateProcessW);\nDetourTransactionCommit();',
        },
        {
          type: 'p',
          text: 'API Monitor (rohitab) — GUI-инструмент: фильтры по категориям (Process and Thread, Memory, Registry), декодирование параметров в структуры (STARTUPINFOW, SECURITY_ATTRIBUTES), hex-вид буферов, стек вызовов. Ограничения: только user mode; зловред с прямыми syscall проходит мимо; нагрузка высокая — фильтруйте узко. Полезен для точного понимания, какие поля структур заполняет код.',
        },
        { type: 'sub', text: 'Frida' },
        {
          type: 'p',
          text: 'Frida — динамическая инструментация: agent на JavaScript вживляется в процесс, `Interceptor.attach` вешает хуки на экспорты, Stalker трассирует блоки кода. Скрипты пишутся быстро, память читается и пишется на лету — идеален для расшифровки конфига или перехвата буферов `send`/`recv`. Анти-фрида-приёмы (сканирование потоков, поиск строк frida-agent) встречаются в пэкерах и EDR.',
        },
        {
          type: 'code',
          title: 'Перехват CreateProcessW через Frida',
          lang: 'js',
          code: 'const target = Module.getExportByName("kernel32.dll", "CreateProcessW");\nInterceptor.attach(target, {\n  onEnter(args) {\n    const cmd = args[1].readUtf16String();\n    console.log("[+] CreateProcessW: " + cmd);\n  },\n  onLeave(retval) {\n    console.log("    ret=" + retval);\n  }\n});',
        },
        {
          type: 'p',
          text: 'Procmon — «strace для Windows»: kernel-драйвер логирует file/registry/process/network-операции с путями, результатом и стеком вызовов (колонка Stack показывает NT-вызов: `NtCreateFile` под `CreateFileW`). Фильтры по пути, операции и процессу превращают шум в цепочку; экспорт в PML годится для офлайн-разбора. Аналог strace по системным вызовам — ETW (провайдеры Microsoft-Windows-Kernel-*) и API Monitor.',
        },
        { type: 'sub', text: 'ETW-TI' },
        {
          type: 'p',
          text: 'ETW-TI (Microsoft-Windows-Threat-Intelligence) — kernel-side провайдер: события AllocVMRemoteCall, WriteVMRemoteCall, SetThreadContextRemoteCall, QueueUserApcRemoteCall, SuspendResumeThreadRemoteCall с call stack; подписка доступна только процессам с PPL Antimalware. Это телеметрия, на которой стоят современные EDR: подделка user-mode данных ничего не даёт. Для ручного анализа доступны читаемые версии через Sysmon (конфигурация) и через разбор потоков ETW.',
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
          text: 'В лабе комбинируй: Procmon — что случилось (файлы/реестр/процессы с NT-стеком), API Monitor — как именно (параметры и буферы), Frida — точечно (скрипты на конкретных вызовах, расшифровка буферов). Порядок: базовая Procmon-сессия → фильтр по подозрительному процессу → API Monitor по категории → Frida-скрипт на найденный вызов.',
        },
      ],
    },
  ],
};
