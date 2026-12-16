import type { Module } from '@/data/types';

export const m11: Module = {
  id: 'm11',
  title: 'Инцидент-триаж и таймлайн',
  tagline: 'DFIR-методология: порядок сбора, 10-минутный триаж и супер-таймлайн.',
  icon: 'ClipboardList',
  category: 'forensics',
  chapters: [
    {
      id: 'm11-ch1',
      title: 'Методология DFIR',
      summary: 'Фазы IR, scoping, целостность доказательств и order of volatility.',
      blocks: [
        {
          type: 'p',
          text: 'DFIR (Digital Forensics and Incident Response)— дисциплина, где побеждает не «самый умный», а **самый дисциплинированный**. Инцидент — это гонка со временем и собственными ошибками: каждое лишнее действие на живом хосте уничтожает улики, каждое недокументированное — обесценивает доказательства в суде или во внутреннем разборе. Методология существует именно для того, чтобы работать по протоколу, а не по интуиции.',
        },
        { type: 'sub', text: 'Фазы Incident Response (PICERL)' },
        {
          type: 'list',
          ordered: true,
          items: [
            '**Preparation** — до инцидента: плейбуки, контактные списки, права на доступ, заранее собранные triage-инструменты (KAPE, winpmem) и подготовленные полевые наборы.',
            '**Identification** — детект и первичная классификация: что, где, насколько серьёзно. Результат — scoping-решение и назначение владельца инцидента.',
            '**Containment** — локализация: изоляция хоста (отключение NIC, VLAN), блокировка учёток и доменов, но без сноса машины — сначала собираем данные.',
            '**Eradication** — удаление: закрытие входной точки, вычистка персистентности, сброс паролей (включая `krbtgt` при компрометации домена — дважды).',
            '**Recovery** — возврат в работу: восстановление из проверенных бэкапов, мониторинг возврата, поэтапное снятие ограничений.',
            '**Lessons Learned** — разбор без поиска виновных: что сработало, где промахнулись детекты, какие правила и плейбуки обновить.',
          ],
        },
        {
          type: 'p',
          text: 'Scoping(определение масштаба) — первая и самая ценная задача триажа: сколько хостов затронуто, какие учётки скомпрометированы, какой вектор входа. Ошибка scoping вниз — недооценка инцидента, ошибка вверх — ненужный простой бизнеса. Ищите баланс через быстрый сбор **дешёвых** данных (evtx, Prefetch, Amcache) до тяжёлых операций (образ диска целиком).',
        },
        { type: 'sub', text: 'Целостность доказательств (evidence integrity)' },
        {
          type: 'list',
          items: [
            '**Chain of custody** (цепочка владения): каждое доказательство помечается — кто, когда, откуда забрал, куда положил. Без неё данные — просто файлы, а не улики.',
            '**Write blockers** (аппаратные или `dc3dd` в read-only режиме) — при съёме образа диска, чтобы не менять источник.',
            '**Хэш на всё**: считайте SHA256 каждого артефакта сразу при сборе и повторно при передаче — совпадение доказывает неизменность.',
            '**Оригинал — только для чтения**: анализ ведётся на копии; рабочие копии тоже хэшируются.',
          ],
        },
        {
          type: 'code',
          title: 'Фиксация хэшей и образа',
          lang: 'bash',
          code: 'Get-FileHash -Algorithm SHA256 C:\\triage\\mem.raw | Format-List\nsha256sum disk.img disk.E01\newfinfo disk.E01\ndc3dd if=\\\\.\\PhysicalDrive0 of=Z:\\evidence\\disk.img hash=sha256 log=dc3dd.log',
        },
        { type: 'sub', text: 'Order of volatility(порядок изменчивости)' },
        {
          type: 'list',
          ordered: true,
          items: [
            'Регистры CPU, кэш и **RAM** — исчезают при выключении в секунды. Снимок памяти — всегда первый шаг.',
            'Сетевое состояние: активные соединения, ARP-кэш, слушающие порты — меняются каждые миллисекунды.',
            'Состояние процессов и Kerberos-билеты — живут до logoff/reboot.',
            'Диск: файлы, реестр, `C:\\Windows\\Prefetch`, evtx — устойчивы, но продолжают меняться при работе.',
            'Резервные копии и снапшоты (включая `VSS`) — самые устойчивые, собираются последними.',
          ],
        },
        {
          type: 'table',
          head: ['Тип данных', 'Время жизни', 'Инструмент сбора'],
          rows: [
            ['RAM', 'Секунды после потери питания', 'winpmem, DumpIt, Magnet RAM Capture'],
            ['Сетевое состояние', 'Минуты, пока хост работает', '`netstat -anob`, `arp -a`, TCPView'],
            ['Процессы и билеты', 'До logoff / reboot', '`tasklist /svc`, `klist`'],
            ['Файлы, реестр, Prefetch', 'До перезаписи блоков', 'KAPE (target `!SANS_Triage`), FTK Imager'],
            ['Event logs (evtx)', 'Недели — месяцы', '`wevtutil epl`, EvtxECmd'],
            ['VSS и бэкапы', 'Месяцы', '`vssadmin list shadows`, diskshadow'],
          ],
        },
        {
          type: 'p',
          text: '**Live response vs offline imaging.** Live response( сбор с работающей машины) сохраняет память и запущенное малварь-состояние, но сам изменяет систему: загруженный драйвер, `Start-Transcript`, даже чтение файла обновляет `LastAccessTime`. Offline imaging( снятие полного образа с write blocker) даёт максимум полноты, но теряет RAM и требует простоя. Практика: сначала быстрый live-сбор volatile-данных и triage-набора, затем ( если инцидент серьёзный) — offline-образ. Для большинства enterprise-случаев KAPE-триаж покрывает 90% вопросов без полного образа.',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Documentation',
          text: 'Каждое действие на инциденте логируется: время (в UTC!),команда, результат, обоснование. На живом хосте ведите командную запись `Start-Transcript -PathC:\\triage\\transcript.txt`, в блокноте — журнал с таймстампами. Через месяц разбора вы не вспомните, зачем запускали ту команду; следователь — тем более спросит.',
        },
      ],
    },
    {
      id: 'm11-ch2',
      title: '10-минутный триаж Windows',
      summary: 'Фиксированный чеклист: от снимка памяти до EDR-событий за 10 минут.',
      blocks: [
        {
          type: 'p',
          text: '10-минутный триаж — дисциплина «сначала быстро и главное»: за фиксированное окно собрать максимум volatile-данных и первичных индикаторов, чтобы принять решение о scoping.Это не полная форензика — это ответ на вопросы: есть ли компрометация, откуда, что делать дальше. Тренируйте чеклист до автоматизма: на реальном инциденте некогда вспоминать, что где лежит.',
        },
        { type: 'sub', text: 'Чеклист' },
        {
          type: 'list',
          ordered: true,
          items: [
            'Снимок памяти: `winpmem-mini-x64.exe C:\\triage\\mem.raw` — всегда первым, RAM не ждёт.',
            'Процессы: `tasklist /svc` — аномалии svchost и неизвестные сервисы.',
            'Сеть: `netstat -anob` — активные соединения и их владельцы.',
            'Автозапуск: Run keys через `reg query /s`, `wmic startup get caption,command` (или `Get-CimInstance Win32_StartupCommand`).',
            'Recent Prefetch: `dir C:\\Windows\\Prefetch /o-d` — что запускалось последним.',
            'Логоны: 4624/4625 за 24 часа через `Get-WinEvent` — брутфорс и чужие станции.',
            'PowerShell history: файл ConsoleHost_history.txt из PSReadLine.',
            'ADS-проверка: `dir /r` — альтернативные потоки данных.',
            'Планировщик: `Get-ScheduledTask` — задачи с подозрительными действиями.',
            'EDR/Defender: журнал Microsoft-Windows-Windows Defender/Operational — детекты и отключения.',
          ],
        },
        {
          type: 'code',
          title: 'Шаг 1-2: память и логи',
          lang: 'powershell',
          code: 'winpmem-mini-x64.exe C:\\triage\\mem.raw\nwevtutil epl Security C:\\triage\\Security.evtx\nwevtutil epl System C:\\triage\\System.evtx\nwevtutil epl "Microsoft-Windows-PowerShell/Operational" C:\\triage\\PowerShell.evtx',
        },
        {
          type: 'code',
          title: 'Шаг 2-4: процессы, сеть, билеты, автозапуск',
          lang: 'powershell',
          code: 'tasklist /svc /fo csv\nnetstat -anob\nklist\nreg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /s\nwmic startup get caption,command',
        },
        {
          type: 'code',
          title: 'Шаг 5, 9: Prefetch и планировщик',
          lang: 'powershell',
          code: 'dir C:\\Windows\\Prefetch /o-d\nGet-ScheduledTask | Where-Object State -ne Disabled | Format-Table TaskName, TaskPath\nschtasks /query /fo LIST /v > C:\\triage\\tasks.txt',
        },
        {
          type: 'code',
          title: 'Шаг 6: логоны за 24 часа',
          lang: 'powershell',
          code: 'Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 500\n# Свёртка: LogonType у 4624 — свойство с индексом 8, IpAddress — индекс 18',
        },
        {
          type: 'code',
          title: 'Шаг 7-8: PowerShell history и ADS',
          lang: 'powershell',
          code: 'type C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt\ndir /r C:\\Users\\Public\nGet-ChildItem -Path C:\\Users -Recurse -Stream * -ErrorAction SilentlyContinue',
        },
        { type: 'sub', text: 'Красные флаги по шагам' },
        {
          type: 'table',
          head: ['Шаг', 'Красные флаги'],
          rows: [
            ['Снимок памяти', 'Ошибки снятия; позднее Volatility покажет malfind-хиты'],
            ['`tasklist /svc`', 'svchost.exe не из `C:\\Windows\\System32`, неподписанные сервисы, дубли имён'],
            ['`netstat -anob`', 'Соединения с нераспознанными доменами, LISTENING из %TEMP%, нестандартные порты'],
            ['Autoruns', 'ImagePath из AppData/Temp, неподписанные DLL у сервисов, задачи вне стандартных папок'],
            ['Recent Prefetch', 'EXE из пользовательских каталогов, запуски в нерабочее время'],
            ['4624/4625 за 24 ч', 'LogonType 3 с незнакомых станций, серии 4625 (brute force), svc-аккаунт логонится интерактивно'],
            ['PSReadLine history', '`Invoke-WebRequest`, `DownloadString`, `-enc`, base64-пейлоады'],
            ['ADS', 'Streams больше 0 байт вне Zone.Identifier на пользовательских файлах'],
            ['Scheduled tasks', 'Actions из %TEMP%/%APPDATA%, триггер на logon любого пользователя'],
            ['EDR/Defender', 'События 5001 (защита выключена), 1121 (блок), 1116-1119 (детекты), свежие exclusions'],
          ],
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Дисциплина окна',
          text: '10 минут — это фильтр, а не таймер рекордов. Если пункт съедает больше пары минут — экспортируйте данные (`wevtutil epl`, schtasks в файл) и разбирайте офлайн. Задача триажа — собрать, а не понять всё сразу.',
        },
      ],
    },
    {
      id: 'm11-ch3',
      title: 'Супер-таймлайн',
      summary: 'plaso, KAPE, Timeline Explorer, Chainsaw/Hayabusa и слои корреляции.',
      blocks: [
        {
          type: 'p',
          text: 'Супер-таймлайн (super timeline)— единая временная шкала из всех артефактов хоста: evtx,реестр, файловые таймстампы, Prefetch, Amcache,браузер. Инструмент стандарта — **plaso** (log2timeline/psort):он парсит сотни форматов в одно хранилище. Работать нужно не «смотреть всё», а слоями: сначала общая картина, затем сужение фильтрами и pivot по сущностям.',
        },
        {
          type: 'code',
          title: 'log2timeline + psort',
          lang: 'bash',
          code: 'log2timeline.py --storage-file C:\\case\\timeline.plaso C:\\evidence\\triage\npsort.py --analysis tagging --tagging-file tag_windows.txt C:\\case\\timeline.plaso\npsort.py -o l2tcsv -w C:\\case\\timeline.csv --filter "date >= DATETIME 2024-06-01" C:\\case\\timeline.plaso',
        },
        {
          type: 'p',
          text: '**KAPE-интеграция.** KAPE умеет собирать и сразу строить таймлайн: модуль `!Plaso` после таргета запускает log2timeline над собранным каталогом. Типичная связка: сначала таргет `!SANS_Triage` ( самый полный набор артефактов), затем модуль `!Plaso` — на выходе timeline.plaso,готовый к psort.Команда: `kape.exe --tsource C: --target "!SANS_Triage" --tdestE:\\case\\triage --module"!Plaso"`.',
        },
        { type: 'sub', text: 'Timeline Explorer' },
        {
          type: 'list',
          items: [
            'Экспортируйте plaso в CSV (см. psort выше) или используйте готовые CSV от EvtxECmd — TE открывает оба.',
            'Фильтры по колонкам: `tag contains "logon"`, поиск по имени файла, Event ID, пользователю.',
            'Сортировка по времени — базовый режим; учитывайте, что колонка Time — UTC из plaso.',
            'Тэги из tag_windows.txt после psort видны в колонке Tag — фильтруйте по ним, чтобы отделить системный шум.',
            'Комбинируйте CSV: Timeline Explorer открывает несколько файлов вкладками — артефакты и события рядом.',
          ],
        },
        {
          type: 'p',
          text: 'Chainsaw гоняет Sigma-правила и встроенные детекты Rust-движком за секунды; Hayabusa строит готовый таймлайн с уровнями критичности и полем Alert.Оба — идеальный первый проход по evtx до супер-таймлайна: их вывод показывает, куда копать.',
        },
        {
          type: 'code',
          title: 'Chainsaw и Hayabusa: быстрый triage evtx',
          lang: 'bash',
          code: 'chainsaw hunt C:\\evidence\\Security.evtx -s C:\\sigma\\rules --mapping mapping-files/sigma/windows.yml --output findings.csv\nhayabusa.exe csv-timeline -d C:\\evidence\\logs -o C:\\case\\hayabusa.csv',
        },
        { type: 'sub', text: 'Слои и pivot' },
        {
          type: 'list',
          ordered: true,
          items: [
            '**Слой 1 — артефакты**: LNK, Prefetch, Amcache, Shellbags — «что существовало и запускалось».',
            '**Слой 2 — события**: Security, Sysmon, PowerShell — «когда, кем, с какими параметрами».',
            '**Слой 3 — корреляция**: связывание артефактов и событий в цепочку действий атакующего.',
            '**Pivot-стратегия**: LNK-файл указывает на имя exe → время запуска ищем в Prefetch → процесс находим в Sysmon 1 → сетевое соединение в Sysmon 3 / 4624 LogonType 3. Каждая находка — новая точка входа для запроса.',
            'Не верьте одному источнику: файловые таймстампы тривиально подделываются (timestomping) — сверяйте время файла с `$StandardInformation` vs `$FileReference` USN-записей, Prefetch и Amcache; расхождение — самостоятельный IOC.',
          ],
        },
        { type: 'sub', text: 'Часовые пояса' },
        {
          type: 'p',
          text: '**Классическая ошибка**: смешивать UTC и локальное время. Внутри evtx,реестра и NTFS таймстампы хранятся в UTC; plaso экспортирует UTC;но логи приложений и старые текстовые логи часто в локальном. Сравнение «время из Prefetch»с «время из веб-лога» без нормализации сдвигает хронологию на величину TZ( для Москвы — 3 часа). На живом хосте снимите `tzutil /g`; в psort-фильтрах DATETIME— всегда UTC.Правило: весь анализ в UTC,локальное время конвертируется только для отчёта.',
        },
        {
          type: 'table',
          head: ['Источник', 'Парсер', 'Тэги'],
          rows: [
            ['Security.evtx', 'EvtxECmd / plaso (winevtx)', 'logon, service, task, acl'],
            ['Sysmon.evtx', 'EvtxECmd / plaso', 'proc, net, dns, file'],
            ['Prefetch', 'PECmd', 'exec'],
            ['Amcache.hve', 'AmcacheParser', 'exec, install'],
            ['LNK-файлы', 'LECmd', 'user-activity'],
            ['PowerShell/Operational', 'EvtxECmd', 'scriptblock'],
            ['Chrome/Edge History', 'Hindsight / KAPE', 'browser'],
          ],
        },
      ],
    },
    {
      id: 'm11-ch4',
      title: 'Охота: персистентность и латеральное',
      summary: 'Hunt-матрица, латеральное движение, pivot-точки, IOC sweep и hunt-заметка.',
      blocks: [
        {
          type: 'p',
          text: 'Threat hunting— проактивный поиск угроз, на которые не сработали алерты. Две зоны максимального риска: **персистентность** (атакующий закрепился) и **латеральное движение** (расширяется по сети). Охота строится от гипотезы, а не от случайного просмотра логов: «если бы атакующий закрепился через WMI-подписку, я бы увидел это там-то».',
        },
        { type: 'sub', text: 'Hunt-матрица персистентности' },
        {
          type: 'table',
          head: ['Механизм', 'Где смотреть', 'Что искать'],
          rows: [
            ['Run/RunOnce keys', 'HKLM\\...\\CurrentVersion\\Run, HKCU\\...\\Run, Wow6432Node', 'Пути из %TEMP%/%APPDATA%, `powershell -enc`, rundll32-вызовы'],
            ['Services', 'HKLM\\SYSTEM\\CurrentControlSet\\Services; события 7045/7040', 'ImagePath с cmd/powershell, DLL-сервисы из пользовательских путей'],
            ['Scheduled tasks', 'C:\\Windows\\System32\\Tasks; события 4698/4699', 'Actions из пользовательских каталогов, скрытые задачи, триггеры на logon'],
            ['WMI subscriptions', 'Пространство root\\subscription', '__FilterToConsumerBinding, CommandLineEventConsumer, ActiveScriptEventConsumer'],
            ['IFEO', 'HKLM\\...\\Image File Execution Options', 'Значение `Debugger=` на легитимных exe, GlobalFlag + silent process exit'],
          ],
        },
        {
          type: 'code',
          title: 'Запросы по матрице',
          lang: 'powershell',
          code: 'reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /s\nreg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options" /s\nGet-CimInstance -Namespace root\\subscription -ClassName __FilterToConsumerBinding\nschtasks /query /fo LIST /v > tasks.txt\nGet-WinEvent -FilterHashtable @{LogName="System"; Id=7045} -MaxEvents 50',
        },
        { type: 'sub', text: 'Латеральное движение' },
        {
          type: 'list',
          items: [
            '**4624 LogonType 3**: сетевые логоны — стройте матрицу «кто откуда»: Source IP → TargetUserName. Доменный админ с рабочей станции — красный флаг.',
            '**5145 (Detailed File Share)**: доступ к шарам `ADMIN$`/`C$` — классический канал PTH и копирования инструментов; требует включённого Detailed File Share аудита.',
            '**4688 parent-child аномалии**: `word.exe → powershell.exe`, `excel.exe → cmd.exe`, `wscript.exe → regsvr32.exe` — рождение шелла из офисного приложения почти всегда malicious.',
          ],
        },
        {
          type: 'code',
          title: 'Запросы по латеральному движению',
          lang: 'powershell',
          code: 'Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624} |\n  Where-Object { $_.Properties[8].Value -eq 3 } |\n  Group-Object { $_.Properties[18].Value } -NoElement\nGet-WinEvent -FilterHashtable @{LogName="Security"; Id=5145} -MaxEvents 1000 |\n  Where-Object { $_.Message -like "*ADMIN$*" }\nGet-WinEvent -FilterHashtable @{LogName="Security"; Id=4688} -MaxEvents 1000 |\n  Where-Object { $_.Message -match "powershell.exe" }',
        },
        {
          type: 'p',
          text: '**Pivot-точки** — сущности, через которые связывается активность: учётки ( кто аутентифицировался на аномально многих хостах — инструмент движения), хосты ( с одной станции ходили на половину сети — вероятный foothold),время ( окно атаки стягивает разрозненные события). Инструменты: запросы из блоков выше, BloodHound для путей, `netexec smb` для проверки живости списка хостов. Правило: найдя аномалию — не останавливайтесь, расширяйте по pivot-точке ( аккаунт → все его логоны; хост → всё, что с него было). IOC-sweep автоматизируйте: один скрипт со списком IOC на весь парк хостов; найденный хит разворачивается в полноценную триаж-сессию (m11-ch2),а не «разбирается на месте».',
        },
        { type: 'sub', text: 'IOC sweep' },
        {
          type: 'code',
          title: 'Sweep: хэши (sigcheck), файлы (YARA), домены (Sysmon 22)',
          lang: 'powershell',
          code: 'sigcheck64.exe -a -h -i C:\\suspicious\\\nyara64.exe -r C:\\rules\\ioc.yar C:\\suspicious\\\nGet-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-Sysmon/Operational"; Id=22} -MaxEvents 200',
        },
        {
          type: 'table',
          head: ['TTP', 'Логи', 'Правило'],
          rows: [
            ['Kerberoasting (T1558.003)', 'Security 4769 (etype 0x17)', 'Больше N уникальных SPN от одного пользователя за 10 мин'],
            ['DCSync (T1003.006)', 'Security 4662 (GUID e3514235-4b06-11d1-ab04-00c04fc2dcd2)', 'Репликация DS от учётки, не являющейся DC'],
            ['New service (T1543.003)', 'Security 7045', 'ImagePath с powershell/cmd вне whitelist'],
            ['LSASS dump (T1003.001)', 'Sysmon 10', 'GrantedAccess 0x1010/0x1fffff к lsass.exe'],
            ['Task creation (T1053.005)', 'Security 4698, Sysmon 1', 'Создание задачи вне окна обслуживания или из %TEMP%'],
            ['Pass-the-hash (T1550.002)', 'Security 4624 (LogonType 3, NTLM)', 'NTLM-логон с привилегированной учёткой с неизвестной станции'],
          ],
        },
        {
          type: 'code',
          title: 'Шаблон hunt-заметки',
          lang: 'text',
          code: '== Hunt Note ==\nDate/Analyst: 2024-06-07 / a.ivanov\nHypothesis: DCSync через svc-учётки не детектится текущими правилами\nSources: Security.evtx (DC01), Sysmon (WS01-WS03), окно 2024-06-01..07 UTC\nQueries: (точные запросы копируются сюда)\nFindings: 4662 GUID e351... от lab\\svc_sql — не от DC-аккаунта; легитимных событий репликации в окне — 3\nVerdict: TP (confidence: high)\nFollow-up: изоляция svc_sql, сброс пароля, ретроспектива 30 дней\nIOCs: user svc_sql, GUID e3514235-4b06-11d1-ab04-00c04fc2dcd2',
        },
      ],
    },
    {
      id: 'm11-ch5',
      title: 'Триаж за 30 минут: чеклист',
      summary: 'Расширение 10-минутного чеклиста до решения о scoping: три фазы по 10 минут, полный сбор диска (KAPE, evtx, кусты реестра), первый проход аналитикой и таблица «симптом -> действие».',
      blocks: [
        {
          type: 'p',
          text: '10-минутный триаж (ch2)снимает volatile-состояние и отвечает «есть ли признаки компрометации». 30-минутный — расширяет до решения о scoping:три фазы по десять минут, каждая с фиксированным набором действий и критерием завершения. Дисциплина та же: собирать шире, копать не глубже.',
        },
        {
          type: 'table',
          head: ['Фаза', 'Цель', 'Результат фазы'],
          rows: [
            ['0-10 мин', 'volatile + быстрые индикаторы (ch2)', 'память снята, сетевые соединения, логоны за 24 ч'],
            ['10-20 мин', 'полный сбор с диска (все evtx, реестр, файловые артефакты)', 'рабочий набор артефактов на отдельном носителе, хэши посчитаны'],
            ['20-30 мин', 'первый проход аналитики + решение о scoping', 'вердикт FP / локальный TP / TP с движением + план'],
          ],
        },
        { type: 'sub', text: 'Минуты 0-10: volatile(база — ch2)' },
        {
          type: 'p',
          text: 'Порядок ch2 не меняется: снимок памяти (winpmem),затем tasklist /svc, netstat -anob, klist,ключи автозапуска. Единственное дополнение на этой фазе — начать журнал реагирования, если ещё не начат: время (UTC),команда, обоснование. Всё, что делается на живом хосте дальше, должно быть воспроизводимо по этому журналу.',
        },
        { type: 'sub', text: 'Минуты 10-20:полный сбор с диска' },
        {
          type: 'list',
          items: [
            'KAPE с таргетом !SANS_Triage: evtx, реестр, Prefetch, Amcache, SRUM, LNK, tasks — одним запуском в целевой каталог.',
            'Все ключевые каналы evtx отдельно (если KAPE недоступен) — командой-циклом ниже.',
            'Реестр: reg save для SYSTEM, SOFTWARE, SAM и NTUSER.DAT активных пользователей.',
            'Дерево процессов в файл: tasklist /svc /fo csv > processes.csv (для сравнения с Volatility по дампу).',
            'Планировщик в текст: schtasks /query /fo LIST /v > tasks.txt.',
            'Проверка VSS: vssadmin list shadows — старые снапшоты дают снимок состояния до атаки.',
            'Хэши на всё: sha256sum/Get-FileHash по каталогу сбора — до первой передачи файлов.',
          ],
        },
        {
          type: 'code',
          title: 'Экспорт ключевых каналов одним циклом + KAPE',
          lang: 'powershell',
          code: `$channels = @(
  "Security", "System", "Application",
  "Microsoft-Windows-Sysmon/Operational",
  "Microsoft-Windows-PowerShell/Operational",
  "Microsoft-Windows-Windows Defender/Operational",
  "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
  "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
  "Microsoft-Windows-TaskScheduler/Operational"
)
New-Item -ItemType Directory -Force C:\\\\triage\\\\logs | Out-Null
foreach ($c in $channels) {
  $f = $c -replace "[\\\\\\\\/]","_"
  wevtutil epl $c ("C:\\\\triage\\\\logs\\\\" + $f + ".evtx") /ow:true
}
Get-ChildItem C:\\\\triage\\\\logs | Select-Object Name, Length

# Архивные каналы тоже (главные улики часто там - m17-ch5):
Copy-Item C:\\\\Windows\\\\System32\\\\winevt\\\\Logs\\\\Archive-*.evtx C:\\\\triage\\\\logs\\\\ -ErrorAction SilentlyContinue

# KAPE: полный triage-набор одной командой (с флешки E:):
E:\\\\kape\\\\kape.exe --tsource C: --target "!SANS_Triage" --tdest E:\\\\case\\\\triage`,
        },
        {
          type: 'code',
          title: 'Реестр: сохранение кустов на живом хосте',
          lang: 'cmd',
          code: `reg save HKLM\\\\SYSTEM   C:\\\\triage\\\\SYSTEM.hiv /y
reg save HKLM\\\\SOFTWARE C:\\\\triage\\\\SOFTWARE.hiv /y
reg save HKLM\\\\SAM      C:\\\\triage\\\\SAM.hiv /y
reg save HKU            C:\\\\triage\\\\HKU-users.hiv /y
:: NTUSER.DAT каждого пользователя копируется прямо из профиля:
copy C:\\\\Users\\\\*\\\\NTUSER.DAT C:\\\\triage\\\\ /y`,
        },
        { type: 'sub', text: 'Минуты 20-30:первый проход и решение' },
        {
          type: 'list',
          ordered: true,
          items: [
            'Прогнать собранные evtx через Hayabusa/Chainsaw: alerts с высоким уровнем — стартовые точки (команды в m11-ch3).',
            'Построить окно алерта ±2 часа из EvtxECmd-CSV: всё, что происходило вокруг первого подозрительного события.',
            'Ответить на четыре вопроса: вектор входа (4624/4625, 4648), что запускалось (4688, Sysmon 1), есть ли закрепление (Run, службы 7045, задачи 4698, WMI), есть ли сетевые соседи по времени/источнику.',
            'Pivot по сущности алерта: учётка → её входы за 24 ч; IP → его подключения; файл → его хэш и создание.',
            'Записать решение в журнал реагирования с обоснованием.',
          ],
        },
        {
          type: 'code',
          title: 'Быстрый первый проход по собранному',
          lang: 'bash',
          code: `# 1) Sigma-движки по всей выгрузке:
hayabusa.exe csv-timeline -d C:\\triage\\logs -o C:\\case\\hayabusa.csv
chainsaw hunt C:\\triage\\logs -s C:\\sigma\\rules --mapping mapping-files/sigma/windows.yml -o C:\\case\\findings.csv

# 2) Профиль каналов: где идёт активность
for f in C:\\triage\\logs\\*.evtx; do echo "== $f"; evtx_dump -o json "$f" | jq -r ".Event.System.EventID.\\"#text\\"" | sort | uniq -c | sort -rn | head -5; done`,
        },
        {
          type: 'table',
          head: ['Симптом', 'Действие в окне триажа'],
          rows: [
            ['Серия 4625 от одного источника', 'проверить 4624 той же пары (учётка, IP) в окне — был ли переход к успеху (m17-ch9)'],
            ['Sysmon 1: офис -> shell', 'поднять всю сессию по LogonId + дамп памяти процесса (он ещё жив — дампить до изоляции)'],
            ['1102 / 104 (очистка журнала)', 'фиксировать время, карвинг evtx (m17-ch3), искать 4688 вокруг времени очистки'],
            ['4624 LogonType 3 svc-аккаунта с одной станции', 'матрица «учётка-IP» по всем 4624 за 24 ч — масштаб латерального движения'],
            ['Defender 5001 (защита выключена)', '4688 в окне ±5 мин: чем отключали; проверить GroupPolicy-изменения (4719)'],
            ['Новая служба 7045 / задача 4698', 'забрать бинарник с диска до изоляции хоста, хэш в IOC-список'],
            ['Пауза в потоке Sysmon с хоста', 'проверить ID 4/16/255; связаться с владельцем — хост молчит = кандидат в scoping'],
          ],
        },
        { type: 'sub', text: 'Решение после 30 минут' },
        {
          type: 'p',
          text: 'Три исхода. Ложное срабатывание: зафиксировать причину, закрыть, обновить правило ( чтобы не стреляло снова). Локальная компрометация: изолировать хост ( не выключать!), продолжить сбор по m11-ch1,назначить владельца. Компрометация с движением: изоляция немедленно, scoping на весь парк по IOC (m11-ch4),эскалация на полную IR-команду. Граница между вторым и третьим — признаки движения: внешние 4624,ADMIN$/C$ (5140/5145),новые службы на чужих хостах.',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Правило 30 минут',
          text: 'Триаж не заменяет расследование. Если на 20-й минуте вы «копнули» в интересный процесс глубже пары команд — вы уже в расследовании, а scoping не сделан. Возвращайтесь к чеклисту: соберите остальное, потом копайте. Половина скомпрометированных парков о том, что их масштаб оценили по одному хосту.',
        },
      ],
    },
    {
      id: 'm11-ch6',
      title: 'Таймлайн: построение и чтение',
      summary: 'MFT и UsnJrnl плюс evtx в единую хронологию: источники, MFTECmd, runnable-слияние, метод чтения ( якоря, кластеры, дыры) и распознавание timestomping по `$SI`/`$FN`.',
      blocks: [
        {
          type: 'p',
          text: 'Таймлайн — хребет расследования: единая хронология из файловой системы (MFT,USN-журнал) и журналов (evtx) превращает «что-то было» в датированные факты и позволяет отвечать на вопрос «что атакующий сделал и когда». Здесь — как строить шкалу из MFT и evtx и как её читать, включая распознавание подделки меток.',
        },
        { type: 'sub', text: 'Источники и их природа' },
        {
          type: 'table',
          head: ['Источник', 'Что фиксирует', 'Сильная сторона', 'Слабое место'],
          rows: [
            ['`$MFT`', 'все файлы тома, по 8 меток времени (`$SI` и `$FN`)', 'полный инвентарь файлов, даже удалённых', 'метки подделываются (timestomping)'],
            ['`$UsnJrnl:$J`', 'поток изменений ФС: create/delete/rename с причинами', 'упорядоченный журнал изменений, трудно подделать задним числом', 'кольцевой буфер: старое перезаписывается'],
            ['Security/Sysmon evtx', 'действия процессов, входов, объектов', 'контекст: кто и с какими правами', 'чистится (1102), ротация Archive-*'],
            ['Prefetch', 'исполнение программ', 'устойчив к подделке меток MFT', 'только EXE, лимит записей'],
            ['Amcache.hve', 'исполнение и установка, хэши SHA1', 'хэши бинарей даже после удаления', 'задержка записи'],
          ],
        },
        { type: 'sub', text: 'Съём и парсинг MFT' },
        {
          type: 'code',
          title: 'MFTECmd: MFT и UsnJrnl в CSV',
          lang: 'cmd',
          code: `:: Сбор (с образа/KAPE-выгрузки):
MFTECmd.exe -f "E:\\case\\C\\$MFT" --csv C:\\case\\ --csvf mft.csv
MFTECmd.exe -f "E:\\case\\C\\$Extend\\$UsnJrnl:$J" --csv C:\\case\\ --csvf usn.csv

:: В CSV: колонки FileName, CreationTime0x10 ($SI), CreationTime0x30 ($FN),
:: LastWrite, LastAccess и для USN - Reason (Create|Delete|Rename и т.п.)`,
        },
        {
          type: 'p',
          text: 'Ключ к MFT— пары меток: `$SI` (Standard Information) и `$FN` (File Name).Системные операции меняют их по-разному, а утилиты подделки меток правят только `$SI`. Отсюда простой тест: если `$SI` создания датируется годом ранее, чем `$FN` того же поля, файл либо переносили, либо метки подделаны — в обоих случаях это аномалия, требующая объяснения.',
        },
        { type: 'sub', text: 'Сборка единой шкалы' },
        {
          type: 'p',
          text: 'Два пути. Автоматический: plaso поверх каталога триажа (log2timeline + psort, m11-ch3)— парсит MFT и evtx сам, тегирует события, экспортирует в CSV для Timeline Explorer.Ручной: свои скрипты, когда нужен контроль — ниже рабочая модель слияния MFT-записей (`$FN` — достоверная метка) и evtx-событий окна инцидента.',
        },
        {
          type: 'code',
          title: 'Слияние MFT + EVTX и проверка timestomping (runnable)',
          lang: 'python',
          runnable: true,
          code: `import json

# Слияние MFT-записей и EVTX-событий в единую хронологию + проверка timestomping.
# MFT-фрагмент (упрощённые поля $SI и $FN в UTC):
MFT = [
    {"path": "C:\\\\Windows\\\\Temp\\\\svch0st.exe", "si": "2021-03-01T12:00:00", "fn": "2024-06-07T08:40:55",
     "size": 284672},
    {"path": "C:\\\\Windows\\\\Temp\\\\dump.bin", "si": "2024-06-07T08:42:55", "fn": "2024-06-07T08:42:55",
     "size": 45912064},
    {"path": "C:\\\\Users\\\\a.petrov\\\\Documents\\\\report_q2.xlsx", "si": "2024-06-07T09:02:11", "fn": "2024-06-07T09:02:11",
     "size": 38912},
]

# EVTX (после EvtxECmd): только события окна инцидента
EVTX = [
    {"t": "2024-06-07T08:41:12", "src": "Security", "eid": 4624, "desc": "вход svc_backup type 3 от 10.10.14.23"},
    {"t": "2024-06-07T08:42:04", "src": "Sysmon", "eid": 1, "desc": "powershell -nop -w hidden -enc (cmd.exe родитель)"},
    {"t": "2024-06-07T08:42:39", "src": "Sysmon", "eid": 1, "desc": "rundll32 comsvcs.dll MiniDump -> dump.bin"},
    {"t": "2024-06-07T08:42:55", "src": "Sysmon", "eid": 11, "desc": "создан файл C:\\\\Windows\\\\Temp\\\\dump.bin"},
    {"t": "2024-06-07T08:46:20", "src": "Security", "eid": 4720, "desc": "создана учётка svc_helpdesk"},
]

def parse_t(s):
    # ISO-строки в UTC сравниваются лексикографически - этого достаточно
    return s

print("=== проверка $SI vs $FN (timestomping) ===")
for m in MFT:
    si, fn = m["si"], m["fn"]
    if si[:4] != fn[:4]:
        verdict = "ПОДОЗРИТЕЛЬНО: $SI и $FN в разных годах - метки подделаны"
    elif abs(int(si[11:13]) - int(fn[11:13])) > 3:
        verdict = "ПОДОЗРИТЕЛЬНО: расхождение $SI/$FN больше 3 часов"
    else:
        verdict = "ok"
    print("  %-48s $SI=%s  $FN=%s  -> %s" % (m["path"], si, fn, verdict))

print()
print("=== единый timeline (MFT + EVTX), окно инцидента ===")
merged = [{"t": m["fn"], "src": "MFT($FN)", "desc": "%s (%d байт)" % (m["path"], m["size"])} for m in MFT]
merged += [{"t": e["t"], "src": e["src"] + " " + str(e["eid"]), "desc": e["desc"]} for e in EVTX]
merged.sort(key=lambda r: r["t"])
for r in merged:
    print("  %s | %-16s | %s" % (r["t"], r["src"], r["desc"]))`,
        },
        {
          type: 'p',
          text: 'Как читать вывод. Секция timestomping: svch0st.exe помечен подозрительным — `$SI` создания 2021 год при `$FN` 2024:типичная подделка «файл лежал здесь давно». Единая шкала показывает порядок действий: файл появился (08:40:55) ещё ДО сетевого входа (08:41:12)— значит, загрузили заранее, возможно через другой канал; дамп dump.bin (MFT + Sysmon 11 совпадают до секунды) — источники подтверждают друг друга.',
        },
        { type: 'sub', text: 'Чтение таймлайна: метод' },
        {
          type: 'list',
          ordered: true,
          items: [
            'Якоря: события с высокой семантикой — 1102 (очистка), внешние 4624, 4720 (новые учётки), 7045 (службы), Sysmon 1 от офисных приложений. От якорей — расходятся чтения в обе стороны.',
            'Кластеры: атаки сжаты во времени; плотный всплеск разнородных событий за минуты — рабочий окно анализа.',
            'Тишина до и после: нормальная работа имеет фоновую плотность; затишье перед всплеском = подготовка, пауза после = очистка.',
            'Перекрёстное подтверждение: событие считается твёрдым, когда его видят минимум два независимых источника (Sysmon 11 + MFT `$FN`; 4688 + Prefetch).',
            'Дыры: гэпы в RecordId evtx и в USN-последовательности — места, где чего-то нет; дыра на границе окна атаки — признак очистки, не пустоты.',
          ],
        },
        { type: 'sub', text: 'Timestomping:сигнатуры подделки' },
        {
          type: 'table',
          head: ['Манипуляция', 'Сигнатура в `$MFT`', 'Что делать'],
          rows: [
            ['timestomp ( установка произвольных меток)', '`$SI` сдвинут, `$FN` реален: `$SI` «старше» на месяцы/годы', 'доверять `$FN` и `$UsnJrnl`; файл - в карантин и на анализ'],
            ['нули в метках (1601-01-01)', 'все `$SI`-метки = начало эпохи', 'однозначный IOC: файл прошёл через антифорензику'],
            ['копирование с сохранением меток', '`$FN` создания = момент копирования, `$SI` - исходный', 'сверять с USN Reason (rename/copy)'],
            ['подмена только LastAccess', 'Access в `$SI` будущим/прошлым относительно Write', 'само по себе не приговор: обращение к файлу, не подделка'],
          ],
        },
        {
          type: 'p',
          text: 'Связка источников — главный фильтр против подделок: MFT-метки можно подделать, но USN-журнал, Prefetch и Sysmon заполняются независимо. В примере выше svch0st.exe виден в MFT с подделанной `$SI`, и его появление в 08:40:55 по `$FN` ничего не маскирует — потому что `$FN` правится системно, а не утилитами подделки.',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Таймлайн — гипотезы, не истина',
          text: 'Отсутствие события в таймлайне не означает «этого не было»: ротация Archive-*,очистка 1102 и кольцевой USN-буфер вырезают историю. Помечайте в отчёте покрытие шкалы (с какого момента какие источники доступны) — читатель должен видеть, где таймлайн сплошной, а где дырявый.',
        },
      ],
    },
  ],
};