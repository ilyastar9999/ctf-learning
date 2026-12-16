import type { Module } from '@/data/types';

// Windows Dojo — модуль m17: EVTX и логи Windows — формат, каналы, карвинг, парсеры.
export const m17: Module = {
  id: 'm17',
  title: 'EVTX и логи Windows',
  icon: 'FileStack',
  category: 'forensics',
  tagline: 'Формат .evtx изнутри, карта каналов, wevtutil и Get-WinEvent как профи, карвинг удалённых записей, EvtxECmd и текстовые логи.',
  chapters: [
    {
      id: 'm17-ch1',
      title: 'Как Windows пишет о себе: провайдеры и каналы',
      summary: 'Служба журнала, провайдеры и манифесты, каналы Operational/Admin/Analytic/Debug, свойства события.',
      blocks: [
        {
          type: 'p',
          text: 'Windows Event Log— служба (`wevtsvc`) с центральным сбором: приложения и компоненты системы **публикуют** события, служба их маршрутизирует в **каналы** — конкретные .evtx-файлы на диске. m05 разбирала архитектуру ETW;здесь фокус на том, что остаётся на диске: как события устроены, где лежат и как их разбирать.',
        },
        { type: 'sub', text: 'Провайдер и канал — разные вещи' },
        {
          type: 'p',
          text: '**Провайдер** — источник событий (одна DLL-библиотека может публиковать в несколько каналов; канал принимает от нескольких провайдеров). Классические провайдеры пишут текстовые шаблоны прямо в событие; современные (manifest-based, Sysmon среди них) хранят шаблоны в манифесте, а в событии — бинарный XML.Отсюда следствие: на машине, где нет манифеста (например, ты парсишь evtx с другого билда Windows),сообщение отрендерится как «the description for event ID X cannot be found»— данные при этом целы, не хватает только оформления.',
        },
        {
          type: 'table',
          head: ['Тип канала', 'Что туда пишут', 'Где оказывается'],
          rows: [
            ['Operational', 'рабочие события — то, что админ должен видеть', 'основные evtx-файлы в winevt\\Logs'],
            ['Admin', 'ошибки и предупреждения для администратора', 'туда же'],
            ['Analytic / Debug', 'громкая трассировка, выключена по умолчанию', 'файл существует, события не пишутся'],
            ['Direct ETW (Trace)', 'не попадает в evtx вообще', 'только через ETW-коллекторы (m06)'],
          ],
        },
        { type: 'sub', text: 'Свойства события' },
        {
          type: 'p',
          text: 'Каждая запись — это: **RecordId** ( монотонный счётчик внутри канала — по нему видно «дыры» от очистки), **TimeCreated** (UTC внутри формата), **Provider**, **EventID** ( с Qualifiers— старший бит источника), **Level** (0–5: LogAlways/Critical/Error/Warning/Information/Verbose),**Keywords** ( битовая маска классификации), **Task Category** и полезная нагрузка **EventData/UserData** — именованные поля конкретного провайдера. В XPath-запросах ( глава 4) ты фильтруешь именно системную часть `System[...]`, а данные берёшь из `EventData`.',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Время — всегда UTC',
          text: 'Внутри evtx TimeCreated хранится в UTC. Event Viewer и Get-WinEvent показывают локальное время по настройке машины. Анализ ведётся в UTC(правило m11-ch6):смешение TZ— классическая ошибка сопоставления таймлайнов.',
        },
      ],
    },
    {
      id: 'm17-ch2',
      title: 'Карта каналов: что и где читать',
      summary: 'Критичные для IR каналы с путями и ключевыми EventID: Security, Sysmon, PowerShell, RDP, TaskScheduler, WMI, Defender.',
      blocks: [
        {
          type: 'p',
          text: 'Каналов сотни (`wevtutil el` покажет список), но в расследовании постоянно используются два десятка. Файлы лежат в `C:\\Windows\\System32\\winevt\\Logs\\` — имя файла =имя канала с заменой `/` на `%4`. Таблица ниже — рабочий минимум для триажа; детальные разборы событий — в каталоге «События» (Explorer)и в m05/m06/m10.',
        },
        {
          type: 'table',
          head: ['Канал', 'Ключевые ID', 'Что искать'],
          rows: [
            ['Security', '4624/4625, 4688, 4662, 4657, 4698, 4697, 4720, 4740, 1102', 'логоны, процессы, объекты, службы, учётки, очистка'],
            ['System', '7045, 104, 6005/6006, 7031', 'новые службы, очистка канала, рестарты, падения'],
            ['Sysmon/Operational', '1, 3, 6/7, 8, 10, 11, 13, 22, 23', 'весь процесс-стек: сеть, образы, инъекции, DNS (m06)'],
            ['PowerShell/Operational', '4103, 4104, 4105/4106, 400/403, 800', 'скрипт-блоки, расшифровка команд, ремоутинг'],
            ['TerminalServices-LocalSessionManager/Operational', '21, 22, 23, 24, 25', 'RDP-подключения, отключения, реконнекты'],
            ['TerminalServices-RemoteConnectionManager/Operational', '1149', 'успешный RDP-коннект с адресом источника'],
            ['Microsoft-Windows-TaskScheduler/Operational', '106, 108, 129, 141, 200/201', 'создание задач, запуск, ошибки'],
            ['WMI-Activity/Operational', '5857, 5858, 5860/5861', 'WMI-активность: perf и ошибки, временные подписки'],
            ['WinRM/Operational', '161, 162', 'удалённое управление — источник lateral movement'],
            ['Windows Defender/Operational', '1116, 1117, 5001, 5007, 1150', 'детекты, отключение защиты, смена конфигурации'],
            ['NTLM/Operational', '8001–8004', 'кто аутентифицируется по NTLM и к кому (m10)'],
            ['Windows Firewall With Advanced Security', '5152–5157', 'блокировки/разрешения пакетов с процессами'],
          ],
        },
        {
          type: 'code',
          title: 'Полный список и включение «молчащих» каналов',
          lang: 'powershell',
          code: '# Все каналы с путями и статусом:\nwevtutil el | more\nGet-WinEvent -ListLog * | Where-Object IsEnabled -eq $true | Select LogName, RecordCount, LastAccessTime\n\n# Analytic/Debug каналы включаются через wevtutil (по умолчанию молчат):\nwevtutil sl "Microsoft-Windows-PowerShell/Verbose" /e:true\n\n# Узнать, кто пишет в канал:\nwevtutil gp "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Аудит канала = включённая политика',
          text: 'Пустой Security-канал — это не «ничего не произошло», а выключенный аудит (`auditpol`, m05-ch2).Первым делом при разборе чужого образа смотри `wevtutil glSecurity`: включён ли аудит, какой размер, что с retention.Конфигурация канала — часть улик.',
        },
      ],
    },
    {
      id: 'm17-ch3',
      title: 'Формат .evtx изнутри: ElfFile, чанки и карвинг',
      summary: 'Бинарная структура EVTX: заголовок, чанки с CRC, бинарный XML и шаблоны; удалённые записи в свободном пространстве чанков.',
      blocks: [
        {
          type: 'p',
          text: 'EVTX— бинарный контейнер, а не текст: обычные grep/findstr по нему бессмысленны. Файл начинается с заголовка `ElfFile\\0`, затем — **чанки** по 64 КБ (`ElfChnk\\0`), каждый содержит записи `ElfRec\\0`, свою таблицу офсетов, контрольные суммы и финальный RecordId.Внутри записи — бинарный XML:шаблон с подстановкой значений EventData,где имена полей хранятся один раз на чанк. Это делает формат компактным, но непрозрачным — и потому парсеры обязательны.',
        },
        {
          type: 'code',
          title: 'Магия формата (проверка файла в один взгляд)',
          lang: 'bash',
          code: 'xxd -l 64 Security.evtx | head -4\n# 00000000: 456c 6646 696c 6500 0000...   ElfFile\\0 — валидный заголовок\n\n# Быстрые проверки:\n#  - кол-во чанков и последний RecordId в заголовке\n#  - CRC чанка ловит повреждение (перенос флешкой не в удвоении)',
        },
        { type: 'sub', text: 'Удалённые записи живут в чанке' },
        {
          type: 'p',
          text: 'При очистке журнала (1102/104) или «порче» записи служба помечает записи невалидными и затирает ссылки, но **сами байты остаются в чанке** до перезаписи новыми событиями. Карвинг evtx— чтение чанков в поисках записей, не упомянутых в таблице офсетов: парсер восстанавливает бинарный XML из найденных `ElfRec`. Вывод m05(«после очистки файл не обнуляется физически») имеет конкретную механику именно здесь.',
        },
        {
          type: 'code',
          title: 'Карвинг удалённых записей',
          lang: 'bash',
          code: '# EvtxECmd: помечает восстановленные записи (column RecoveredRecord = TRUE):\nEvtxECmd.exe -f Security.evtx --recover-records --csv out\\ --csvf sec_recovered.csv\n\n# python-evtx: дамп всех записей, включая orphan:\ndump-evtx.py Security.evtx > all_records.xml\n\n# Hayabusa/Chainsaw тоже выдают recovered-записи в своих таймлайнах.',
        },
        {
          type: 'table',
          head: ['Сценарий', 'Что даст карвинг'],
          rows: [
            ['Очистка журнала атакующим (1102)', 'фрагменты записей до очистки: логоны, службы, учётки'],
            ['Быстрое вращение логов (мало места)', 'старые записи, ещё не перезаписанные'],
            ['Оборванный/повреждённый evtx', 'записи из целых чанков повреждённого файла'],
            ['Проверка «удаляли ли логи»', 'несоответствие RecordId и восстановленных записей'],
          ],
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Карвинг — вероятностный',
          text: 'Восстановленная запись может быть неполной (обрезана перезаписью), с битыми полями или старым временем. В отчёте recovered-записи помечают отдельно и не смешивают с основными: они доказывают «факт наличия», но у них своя степень достоверности.',
        },
      ],
    },
    {
      id: 'm17-ch4',
      title: 'wevtutil: управление и экспорт каналов',
      summary: 'enum-logs, get-log, set-log, XPath-запросы qe, экспорт epl — и clear-log как след атакующего.',
      blocks: [
        {
          type: 'p',
          text: '**wevtutil** — штатный CLI-инструмент управления каналами: список, конфигурация, запросы, экспорт, очистка. m05 показывала основы; здесь — полный набор для триажа: сначала экспортировать, потом разбирать (правило m11:сбор — отдельная задача от анализа).',
        },
        {
          type: 'code',
          title: 'Управление каналами',
          lang: 'cmd',
          code: ':: Список всех каналов\nwevtutil el\n\n:: Конфигурация канала: размер, retention, включён ли\nwevtutil gl Security\n\n:: Увеличить размер и включить retention (не перезаписывать старые события)\nwevtutil sl Security /ms:1073741824 /rt:true\n\n:: Экспорт канала в evtx (сбор на живом хосте)\nwevtutil epl Security C:\\triage\\Security.evtx\nwevtutil epl System C:\\triage\\System.evtx /lf:true\n\n:: Экспорт с фильтром XPath прямо на сборе\nwevtutil epl Security C:\\triage\\logons.evtx "/q:*[System[(EventID=4624 or EventID=4625)]]"',
        },
        {
          type: 'p',
          text: 'Запросы `qe` идут по **XPath** — той же грамматике, что и фильтры в Event Viewer.Системная часть запроса — `System[...]`: EventID, Level, TimeCreated, Provider;данные EventData фильтруются вложенно: `*[EventData[Data[@Name="TargetUserName"]="svc_sql"]]`. Практический минимум:',
        },
        {
          type: 'code',
          title: 'qe: XPath-запросы',
          lang: 'cmd',
          code: ':: Последние 20 событий Security (rd = reverse)\nwevtutil qe Security /c:20 /rd:true /f:text\n\n:: Все 4625 за сутки (брутфорс-кандидаты)\nwevtutil qe Security "/q:*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:text\n\n:: Только XML-структура для парсинга\nwevtutil qe Security "/q:*[System[(EventID=4624)]]" /f:xml /c:5\n\n:: RenderedXml: XML + отрендеренное сообщение (нужен манифест)\nwevtutil qe Security /f:renderedxml /c:3',
        },
        {
          type: 'callout',
          variant: 'danger',
          title: 'clear-log — зеркало антифорензики',
          text: '`wevtutil clSecurity` требует привилегий и оставляет двойной след: событие 1102 (Security) и 104 (System).При разборе чужого хоста проверь 1102/104 в первую очередь: их наличие вне регламента меняет статус инцидента на «активный противодействующий». На своей станции зафиксируй чистку в регламенте, чтобы легитимные очистки не шумели.',
        },
      ],
    },
    {
      id: 'm17-ch5',
      title: 'Get-WinEvent: серверные фильтры и XML',
      summary: 'FilterHashtable против Where-Object, ToXml и индексы Properties, чтение оффлайн-файлов, пакетный разбор каналов.',
      blocks: [
        {
          type: 'p',
          text: '**Get-WinEvent** — единственный штатный PowerShell-инструмент, читающий evtx(включая оффлайн-файлы через `-Path`). Главная привычка — **фильтровать на стороне провайдера**: `-FilterHashtable` отдаётся движку до чтения записей, тогда как `Where-Object` сначала читает весь канал в память. На Security в 500k записей разница — секунды против минут.',
        },
        {
          type: 'code',
          title: 'FilterHashtable: правильная форма',
          lang: 'powershell',
          code: '# Серверный фильтр: канал, ID, окно времени, уровень\nGet-WinEvent -FilterHashtable @{\n  LogName   = "Security"\n  Id        = 4624, 4625\n  StartTime = (Get-Date).AddHours(-24)\n  ProviderName = "Microsoft-Windows-Security-Auditing"\n} -MaxEvents 500 | Select TimeCreated, Id, @{n="User";e={$_.Properties[5].Value}}\n\n# Оффлайн-файл (evtx, снятый с другого хоста):\nGet-WinEvent -Path C:\\evidence\\Security.evtx -Oldest -MaxEvents 100\n\n# XPath напрямую:\nGet-WinEvent -LogName Security -FilterXml "*[System[(EventID=4625)]]" -MaxEvents 50',
        },
        {
          type: 'p',
          text: 'Полезная нагрузка события в объекте PowerShell— **Properties**: индексированный массив без имён. Порядок индексов у каждого EventID свой ( у 4624: 0=SubjectUserSid, 5=TargetUserName, 8=LogonType, 18=IpAddress— рецепты m11-ch3).Надёжнее всего расшифровывать через XML:',
        },
        {
          type: 'code',
          title: 'XML: именованные поля вместо индексов',
          lang: 'powershell',
          code: '$ev = Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624} -MaxEvents 1\n[xml]$xml = $ev.ToXml()\n$xml.Event.EventData.Data | ForEach-Object { "{0,-30} {1}" -f $_.Name, $_."#text" }\n\n# Пакетно: именованные поля всех 4624 за сутки в CSV\nGet-WinEvent -FilterHashtable @{LogName="Security"; Id=4624; StartTime=(Get-Date).AddDays(-1)} |\n  ForEach-Object {\n    $d = ([xml]$_.ToXml()).Event.EventData.Data\n    [PSCustomObject]@{\n      Time  = $_.TimeCreated\n      User  = ($d | Where-Object Name -eq "TargetUserName")."#text"\n      Type  = ($d | Where-Object Name -eq "LogonType")."#text"\n      Ip    = ($d | Where-Object Name -eq "IpAddress")."#text"\n    }\n  } | Export-Csv logons.csv -NoTypeInformation',
        },
        {
          type: 'table',
          head: ['Приём', 'Зачем'],
          rows: [
            ['-Oldest', 'каскадные evtx-архивы (Archive-*.evtx) читаются от старых к новым'],
            ['Get-WinEvent -ListLog *', 'обзор каналов с RecordCount — виден, какой канал пуст'],
            ['-FilterXml', 'готовый XPath из Event Viewer «Copy Query» вставляется сюда'],
            ['Export-Clixml', 'сериализация событий для сравнения двух прогонов'],
            ['[System.Diagnostics.Eventing.Reader...]', 'не нужен: всё делается через командлеты + ToXml()'],
          ],
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Каскадные архивы',
          text: 'Когда канал достигает лимита, Windows переименовывает его в `Archive-Security-2024-06-07-12-00-00-123.evtx` и начинает новый. Триаж обязан забирать **все** Archive-*рядом с основным файлом: обычно главная улика — как раз в архиве за день до инцидента.',
        },
      ],
    },
    {
      id: 'm17-ch6',
      title: 'Массовый разбор: EvtxECmd и Sigma-движки',
      summary: 'EvtxECmd с маппингами и recovered-записями, Chainsaw/Hayabusa связка, Sigma по evtx, выбор инструмента под задачу.',
      blocks: [
        {
          type: 'p',
          text: 'Ручные запросы масштабируются плохо: триаж требует «прогнать весь набор evtx через пайплайн и посмотреть находки». Рабочая связка: **EvtxECmd** (EZ Tools) конвертирует evtx в CSV/JSON с плоскими именованными колонками; **Chainsaw/Hayabusa** (m11-ch4) прогоняют Sigma-правила и встроенные детекты. Инструменты не конкурируют: EvtxECmd даёт данные для Timeline Explorer,движки — быстрые алерты.',
        },
        {
          type: 'code',
          title: 'EvtxECmd: конверсия и карвинг',
          lang: 'bash',
          code: ':: Один канал в CSV (маппинг Security встроен):\nEvtxECmd.exe -f Security.evtx --csv C:\\case\\ --csvf security.csv\n\n:: Все evtx из папки одним вызовом:\nEvtxECmd.exe -d C:\\evidence\\winevt\\ --csv C:\\case\\ --csvf all_logs.csv\n\n:: С карвингом удалённых записей (глава 3):\nEvtxECmd.exe -f Security.evtx --recover-records --csv C:\\case\\ --csvf security_rec.csv\n\n:: Кастомный канал: свой маппинг-файл\nEvtxECmd.exe -f Microsoft-Windows-TaskScheduler%4Operational.evtx -m task_scheduler.json --csv C:\\case\\',
        },
        {
          type: 'p',
          text: 'В CSV каждая строка — событие с колонками: Time, Provider, EventId, Channel, EventRecordId,MITRE-теги ( из маппинга), Payload (JSON данных) и RecoveredRecord. Timeline Explorer (m07) открывает это с фильтрами: `EventId ==4625`, `Payload contains"svc_"`, MITRE-колонка T1059. RecordId и RecoveredRecord сохраняются — карвинговые находки легко отделять.',
        },
        {
          type: 'code',
          title: 'Sigma-движки поверх evtx',
          lang: 'bash',
          code: '# Chainsaw: Sigma + встроенные правила, вывод CSV\nchainsaw hunt C:\\evidence\\ -s C:\\sigma\\rules --mapping mapping-files/sigma/windows.yml -o findings.csv\n\n# Hayabusa: таймлайн с уровнями критичности\nhayabusa.exe csv-timeline -d C:\\evidence\\ -o hayabusa.csv -L critical,high',
        },
        {
          type: 'table',
          head: ['Инструмент', 'Сила', 'Слепая зона'],
          rows: [
            ['EvtxECmd', 'полные данные всех каналов, карвинг, MITRE-маппинг', 'не ранжирует: сам не скажет, что важно'],
            ['Chainsaw', 'Sigma-правила сообщества за секунды', 'видит только то, что покрыто правилами'],
            ['Hayabusa', 'готовый таймлайн с критичностью и статистикой', 'та же зависимость от базы правил'],
            ['Get-WinEvent', 'живые запросы с любыми фильтрами', 'медленно на больших каналах, не для пакетов'],
          ],
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Правило триажа логов',
          text: 'Порядок всегда один: **EvtxECmd→ всё в CSV** ( данные сохранены, включая recovered)→ **Hayabusa/Chainsaw** ( алерты и критичность) → **TimelineExplorer/фильтры** ( разбор находок). Двухэтапность спасает, когда правило пропустило редкую технику: данные уже лежат в CSV и доступны фильтрам.',
        },
      ],
    },
    {
      id: 'm17-ch7',
      title: 'Текстовые логи, которые все забывают',
      summary: 'IIS, setupapi.dev.log, WindowsUpdate.log, MPLog Defender, PowerShell transcripts, WER — где лежат и что доказывают.',
      blocks: [
        {
          type: 'p',
          text: 'Кроме evtx, Windows и приложения пишут десятки **текстовых** логов. Атакующие чистят evtx,но забывают про них — поэтому триаж обязан проходить и их. Все пути ниже — на диске и читаются без спец-парсеров.',
        },
        {
          type: 'table',
          head: ['Лог', 'Путь', 'Что доказывает'],
          rows: [
            ['IIS-логи', 'C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex*.log', 'HTTP-запросы к веб-серверу: эксплойты, webshells, сканы'],
            ['setupapi.dev.log', 'C:\\Windows\\INF\\setupapi.dev.log', 'установка драйверов и устройств: USB-история, кривые драйверы'],
            ['WindowsUpdate.log', 'C:\\Windows\\Logs\\WindowsUpdate\\ (ETL → Get-WindowsUpdateLog)', 'что и когда патчилось: окно отсутствия заплаток'],
            ['MPLog Defender', 'C:\\ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*.log', 'что Defender сканировал и пропускал, пути исключений'],
            ['PowerShell transcripts', 'каталог из GPO (по умолчанию Documents), *.transcript', 'полный ввод-вывод сессий PowerShell — золото при rem-логах'],
            ['WER-отчёты', 'C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\', 'краши процессов: падение малвари = след её существования'],
            ['BITS-канал', 'Microsoft-Windows-Bits-Client/Operational', 'скрытые закачки через BITS (T1197)'],
            ['MsiInstaller', 'Application-канал, источник MsiInstaller', 'установка ПО: время и продукт, вне инвентаря — аномалия'],
          ],
        },
        {
          type: 'code',
          title: 'IIS: типовой разбор u_exYYMM.log',
          lang: 'bash',
          code: '# W3C-поля: date time s-ip cs-method cs-uri-stem cs-uri-query sc-status ... c-ip cs(User-Agent)\n# Webshell: POST на редкий путь + 200:\ngrep -E "POST" u_ex240607.log | awk \'$4==200 && $7 ~ /\\.(aspx|asp|php|ashx)$/\' | sort | uniq -c\n\n# Один IP с аномальной активностью:\nawk \'{print $14}\' u_ex240607.log | sort | uniq -c | sort -rn | head\n\n# UA-аномалии (сканеры, python-клиенты):\nawk -F\'"\' \'{print $6}\' u_ex240607.log | sort | uniq -c | sort -rn | head',
        },
        {
          type: 'p',
          text: 'PowerShell**transcripts** заслуживают отдельного слова: если GPO-транскрипция включена (m12-лаба настраивает её), каждый запуск powershell.exe пишет ввод и вывод целиком — в отличие от 4104,где видны только скрипт-блоки. Поиск по всем транскрипциям: `Get-ChildItem -Recurse -Filter *.transcript | Select-String -Pattern"Invoke-Mimikatz|FromBase64String|IEX"`. WER-отчёты аналогично помогают, когда EDR не было: упавший и перезапущенный бинарь оставит Report.wer со своим путём и хэшем стека.',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Текстовые логи не защищены',
          text: 'В отличие от evtx,текстовые логи не имеют сервисного владельца и целостности — их может править кто угодно. Поэтому в отчёте они служат **указателем** (куда копать), а доказательную силу формирует только копия с хэшем и контекст evtx вокруг.',
        },
      ],
    },
    {
      id: 'm17-ch8',
      title: 'EVTX и evtx_dump: практика',
      summary: 'Офлайн-разбор evtx без Windows: evtx_dump (XML/JSONL, фильтры по времени, jq), python-evtx, фрагмент записи с разбором системных полей, фильтрация на stdlib-python.',
      blocks: [
        {
          type: 'p',
          text: 'Разбор evtx не обязан происходить на Windows:канал снимается на флешку и парсится на любом ноутбуке Linux/macOS.Два штатных офлайн-инструмента — evtx_dump (Rust,быстрый) и python-evtx(гибкий скриптовый). Здесь — практика: команды, реальные фрагменты вывода, фильтрация и нормализация в рабочие списки.',
        },
        { type: 'sub', text: 'evtx_dump: XML и JSONL' },
        {
          type: 'p',
          text: 'evtx_dump(репозиторий olliwang/evtx,ставится cargo install evtx или готовым бинарём) печатает каждую запись целиком. По умолчанию — XML;с флагом -o json— JSONL(одна запись — одна строка), с которым удобно работать jq и python.Флаг --dont-resolve отключает рендер сообщений: на машине анализа нет манифестов Windows,а рендер — лишние секунды; данные EventData при этом не трогаются.',
        },
        {
          type: 'code',
          title: 'evtx_dump: базовые команды',
          lang: 'bash',
          code: `# Первые записи канала (XML):
evtx_dump Security.evtx | head -30

# JSONL - формат для jq/python:
evtx_dump -o json Security.evtx > security.jsonl

# Без рендера сообщений (быстрее, не нужен манифест):
evtx_dump --dont-resolve Security.evtx > security_raw.xml

# Фильтр по времени прямо в дампе:
evtx_dump --start "2024-06-07T08:00:00Z" --end "2024-06-07T10:00:00Z" Security.evtx`,
        },
        {
          type: 'code',
          title: 'jq поверх JSONL: сетевые входы и processes',
          lang: 'bash',
          code: `# Все 4624 с разбором полей:
evtx_dump -o json Security.evtx | jq -c "
  select(.Event.System.EventID.\\"#text\\" == \\"4624\\") |
  {t: .Event.System.TimeCreated.\\"#attributes\\".SystemTime,
   user: .Event.EventData.Data[] | select(.\\"#attributes\\".Name == \\"TargetUserName\\") | .\\"#text\\"}"

# Число событий по EventID - профиль канала:
evtx_dump -o json Security.evtx | jq -r ".Event.System.EventID.\\"#text\\"" | sort | uniq -c | sort -rn | head`,
        },
        { type: 'sub', text: 'python-evtx:когда нужен свой скрипт' },
        {
          type: 'code',
          title: 'python-evtx: установка и дамп',
          lang: 'bash',
          code: `pip install python-evtx

# Дамп всего канала в XML (утилита из пакета):
dump-evtx.py Security.evtx > security_all.xml

# Пакетная обработка папки выгрузки:
for f in *.evtx; do dump-evtx.py "$f" > "$f.xml"; done

# Замечание: python-evtx медленнее evtx_dump на порядок; берите его,
# когда нужна кастомная логика на уровне записи (Python API FileHeader/ChunkHeader).`,
        },
        { type: 'sub', text: 'Фрагмент записи с разбором' },
        {
          type: 'code',
          title: 'Фрагмент вывода evtx_dump (XML): 4624',
          lang: 'xml',
          code: `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
    <EventID Qualifiers="16384">4624</EventID>
    <Level>0</Level>
    <Task>12544</Task>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2024-06-07T08:41:12.348721Z"/>
    <EventRecordID>187438</EventRecordID>
    <Channel>Security</Channel>
    <Computer>SRV-FS-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">svc_backup</Data>
    <Data Name="TargetLogonId">0x8A7B2F1</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="AuthenticationPackageName">NTLM</Data>
    <Data Name="IpAddress">10.10.14.23</Data>
  </EventData>
</Event>`,
        },
        {
          type: 'p',
          text: 'Разбор системной части. EventID с Qualifiers:старшие биты источника (16384 = Security)— при запросах учитывайте только сам номер. Level 0 у событий аудита — не «ошибка 0»,а особый уровень аудита. Keywords— битовая маска классификации (0x8020000000000000 у 4624 =успех аудита). EventRecordID— монотонный счётчик канала: дыры в последовательности означают либо ротацию, либо удаление записей (m17-ch3)— это диагностический признак сам по себе. Computer привязывает запись к хосту — важно при сборе из нескольких источников.',
        },
        { type: 'sub', text: 'Фильтрация и нормализация на python (stdlib)' },
        {
          type: 'code',
          title: 'Разбор JSONL evtx_dump: дыры RecordId и фильтр сетевых входов',
          lang: 'python',
          runnable: true,
          code: `import json

# Формат вывода evtx_dump (Rust, olliwang/evtx) -o json: JSONL, одна запись - одна строка.
# Пять записей Security.evtx; RecordId подлинный порядок файла.
LINES = [
'{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":{"#text":"4624"},"TimeCreated":{"#attributes":{"SystemTime":"2024-06-07T08:41:12.348721Z"}},"EventRecordID":"187438"},"EventData":{"Data":[{"#attributes":{"Name":"TargetUserName"},"#text":"svc_backup"},{"#attributes":{"Name":"TargetLogonId"},"#text":"0x8A7B2F1"},{"#attributes":{"Name":"LogonType"},"#text":"3"},{"#attributes":{"Name":"IpAddress"},"#text":"10.10.14.23"}]}}}',
'{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":{"#text":"4624"},"TimeCreated":{"#attributes":{"SystemTime":"2024-06-07T08:41:13.101000Z"}},"EventRecordID":"187439"},"EventData":{"Data":[{"#attributes":{"Name":"TargetUserName"},"#text":"a.petrov"},{"#attributes":{"Name":"TargetLogonId"},"#text":"0x8A7B301"},{"#attributes":{"Name":"LogonType"},"#text":"2"},{"#attributes":{"Name":"IpAddress"},"#text":"-"}]}}}',
'{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":{"#text":"4688"},"TimeCreated":{"#attributes":{"SystemTime":"2024-06-07T08:42:04.871002Z"}},"EventRecordID":"187443"},"EventData":{"Data":[{"#attributes":{"Name":"SubjectLogonId"},"#text":"0x8A7B2F1"},{"#attributes":{"Name":"NewProcessName"},"#text":"C:\\\\\\\\Windows\\\\\\\\System32\\\\\\\\WindowsPowerShell\\\\\\\\v1.0\\\\\\\\powershell.exe"},{"#attributes":{"Name":"CommandLine"},"#text":"powershell -nop -w hidden -enc SQBFAFgA..."}]}}}',
'{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":{"#text":"4624"},"TimeCreated":{"#attributes":{"SystemTime":"2024-06-07T08:43:55.004Z"}},"EventRecordID":"187490"},"EventData":{"Data":[{"#attributes":{"Name":"TargetUserName"},"#text":"svc_sql"},{"#attributes":{"Name":"TargetLogonId"},"#text":"0x8A7C911"},{"#attributes":{"Name":"LogonType"},"#text":"3"},{"#attributes":{"Name":"IpAddress"},"#text":"10.10.14.23"}]}}}',
'{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":{"#text":"4720"},"TimeCreated":{"#attributes":{"SystemTime":"2024-06-07T08:46:20.318Z"}},"EventRecordID":"187502"},"EventData":{"Data":[{"#attributes":{"Name":"SubjectUserName"},"#text":"svc_backup"},{"#attributes":{"Name":"TargetUserName"},"#text":"svc_helpdesk"}]}}}',
]

def fields(rec):
    sys_ = rec["Event"]["System"]
    eid = int(sys_["EventID"]["#text"])
    t = sys_["TimeCreated"]["#attributes"]["SystemTime"][:19]
    rid = int(sys_["EventRecordID"])
    data = {d["#attributes"]["Name"]: d.get("#text", "") for d in rec["Event"]["EventData"]["Data"]}
    return rid, t, eid, data

records = [fields(json.loads(l)) for l in LINES]
records.sort(key=lambda r: r[0])

print("=== записи Security.evtx по RecordId ===")
prev = None
for rid, t, eid, d in records:
    gap = "" if prev is None else ("   <-- дыра: %d записей отсутствует" % (rid - prev - 1) if rid - prev > 1 else "")
    who = d.get("TargetUserName") or d.get("SubjectUserName") or "-"
    extra = ""
    if eid == 4624:
        extra = "type=%s from=%s" % (d.get("LogonType"), d.get("IpAddress"))
    if eid == 4688:
        extra = "cmd=%s" % d.get("CommandLine", "")[:55]
    print("rid=%-7d %s id=%-5d %-14s %s%s" % (rid, t, eid, who, extra, gap))
    prev = rid

print()
print("=== фильтр: сетевые входы (4624, LogonType 3) ===")
for rid, t, eid, d in records:
    if eid == 4624 and d.get("LogonType") == "3":
        print("%s %s (logonId=%s) от %s" % (t, d["TargetUserName"], d["TargetLogonId"], d["IpAddress"]))`,
        },
        {
          type: 'p',
          text: 'Чтение вывода: записи отсортированы по RecordId(истинный порядок файла), дыры подсвечены — в примере между rid 187439 и 187443 отсутствуют три записи, между 187443 и 187490— 46:либо другая активность не попала в выборку, либо канал ротировался. Фильтр LogonType 3 сразу даёт список сетевых входов с источниками — вход svc_backup и через минуту svc_sql с одного и того же 10.10.14.23:одна станция ходит под двумя сервисными учётками.',
        },
        {
          type: 'table',
          head: ['Задача', 'Инструмент', 'Команда'],
          rows: [
            ['Просмотр записей канала', 'evtx_dump', 'evtx_dump Security.evtx | less'],
            ['JSONL для скриптов', 'evtx_dump', 'evtx_dump -o json Security.evtx > out.jsonl'],
            ['Кастомная логика на записи', 'python-evtx', 'import Evtx.Evtx; см. API FileHeader/ChunkHeader'],
            ['Профиль канала (топ ID)', 'evtx_dump + jq', 'jq -r EventID | sort | uniq -c | sort -rn'],
            ['Восстановление удалённых записей', 'EvtxECmd --recover-records', 'm17-ch3'],
            ['Пакет по всему набору каналов', 'EvtxECmd -d', 'm17-ch6'],
          ],
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Часовой пояс и порядок записей',
          text: 'evtx_dump печатает SystemTime в UTC— сверяйте его, а не локальное время Event Viewer.И помните: сортировка по TimeCreated может меняться местами события одной секунды; порядок записи в файле определяется RecordId.Для хронологии внутри секунды доверяйте RecordId.',
        },
      ],
    },
    {
      id: 'm17-ch9',
      title: 'Цепочки событий: пример расследования',
      summary: 'Инцидент от 4625 до 4720: серия отказов RDP, SubStatus-паттерн, успешный вход, разведка, создание учётки; скрипт восстанавливает timeline и вердикты.',
      blocks: [
        {
          type: 'p',
          text: 'Сценарий: SRV-FS-01( файловый сервер, RDP смотрит наружу по недосмотру) получает серию отказов входа с внешнего IP,затем успешный вход, разведку и создание новой учётки. Разберём инцидент запись за записью — от 4625 до 4720— в реальной форме renderedxml.',
        },
        { type: 'sub', text: 'Шаг 1. 4625:серия отказов' },
        {
          type: 'code',
          title: '4625: отказ входа — фрагмент с ключом SubStatus',
          lang: 'xml',
          code: `<EventData>
  <Data Name="TargetUserName">helpdesk</Data>
  <Data Name="TargetDomainName">SRV-FS-01</Data>
  <Data Name="Status">0xC0000064</Data>
  <Data Name="SubStatus">0xC0000064</Data>       <- пользователя не существует
  <Data Name="LogonType">10</Data>               <- RDP (RemoteInteractive)
  <Data Name="IpAddress">185.203.116.11</Data>   <- ВНЕШНИЙ IP
  <Data Name="WorkstationName">-</Data>          <- имя станции не названо - скрипт
  <Data Name="ProcessName">C:\\\\Windows\\\\System32\\\\svchost.exe</Data>  <- приёмник RDP
</EventData>`,
        },
        {
          type: 'p',
          text: 'Разбор: LogonType 10— вход по RDP; IpAddress 185.203.116.11— адрес из внешнего интернета, которого в сети быть не должно; WorkstationName пустой — типично для скриптов перебора; ProcessName svchost.exe— процесс приёма RDP-подключений. SubStatus— главный диагност: он различает «нет такого пользователя» и «неверный пароль», превращая лог отказов в карту прогресса атакующего.',
        },
        {
          type: 'table',
          head: ['SubStatus 4625', 'Смысл', 'Что это значит в серии'],
          rows: [
            ['0xC0000064', 'пользователь не существует', 'перечисление имён: атакующий подбирает словарь учёток'],
            ['0xC000006A', 'неверный пароль', 'имя найдено/известно: идёт подбор пароля'],
            ['0xC0000072', 'учётка отключена', 'атакующий наткнулся на мёртвую учётку - обновляет цель'],
            ['0xC0000071', 'пароль истёк', 'учётка существует, пароль старый'],
            ['0xC0000234', 'учётка заблокирована', 'сработал lockout - атака стала видна и защите'],
          ],
        },
        {
          type: 'p',
          text: 'Серия из примера: три отказа 0xC0000064 (administrator, admin, helpdesk— перебор имён), затем два 0xC000006A по helpdesk( пароль подобран неверно, имя верное), затем попытка с паролем-сезоном HelpDesk2024!и — успех. Паттерн «перечисление → перебор → успех» виден только в связке; одиночный 4625 на это не укажет.',
        },
        { type: 'sub', text: 'Шаг 2. 4624 + 4672:вход состоялся' },
        {
          type: 'code',
          title: '4624: успешный RDP-вход с внешнего IP',
          lang: 'xml',
          code: `<EventData>
  <Data Name="TargetUserName">helpdesk</Data>
  <Data Name="TargetLogonId">0x9C1D404</Data>          <- ключ сессии (m05-ch8)
  <Data Name="LogonType">10</Data>                     <- RemoteInteractive (RDP)
  <Data Name="AuthenticationPackageName">Negotiate</Data>
  <Data Name="IpAddress">185.203.116.11</Data>         <- тот же внешний IP
  <Data Name="ElevatedToken">%%1843</Data>             <- ограниченный токен (не повышен)
</EventData>`,
        },
        {
          type: 'p',
          text: 'Проверка перехода: тот же TargetUserName и IpAddress,что в серии 4625,время — через секунду после последнего отказа. Это и есть момент компрометации. 4672 рядом подтверждает локальные привилегии (helpdesk— член Administrators на сервере). Правило детекта: 4625-серия от одного IP→ 4624 той же пары (пользователь, IP) в окне минут — критичный алерт, не требующий ничего, кроме группировки.',
        },
        { type: 'sub', text: 'Шаг 3. 4688:что делали внутри' },
        {
          type: 'code',
          title: '4688: разведка и закрепление',
          lang: 'xml',
          code: `<!-- 08:13:20: разведка -->
<Data Name="SubjectLogonId">0x9C1D404</Data>          <- та же сессия входа
<Data Name="NewProcessName">C:\\\\Windows\\\\System32\\\\whoami.exe</Data>
<Data Name="CommandLine">whoami /all</Data>

<!-- 08:14:02: создание учётки -->
<Data Name="SubjectLogonId">0x9C1D404</Data>
<Data Name="NewProcessName">C:\\\\Windows\\\\System32\\\\net1.exe</Data>
<Data Name="CommandLine">net пользователя backup_svc P@ss!2024 /add</Data>

<!-- 08:15:44: включение в администраторы -->
<Data Name="NewProcessName">C:\\\\Windows\\\\System32\\\\net1.exe</Data>
<Data Name="CommandLine">net localgroup Administrators backup_svc /add</Data>`,
        },
        {
          type: 'p',
          text: 'Нюанс полей: net.exe мгновенно передаёт работу net1.exe— в 4688 виден и тот и другой, и CommandLine у net1 содержит полный синтаксис с паролем открытым текстом (поэтому командную строку в 4688 стоит защищать как секрет и включать выборочно). SubjectLogonId 0x9C1D404 связывает оба процесса с RDP-сессией из 4624— вся активность одного входа вытягивается одним ключом (m05-ch8).',
        },
        { type: 'sub', text: 'Шаг 4. 4720:закрепление учёткой' },
        {
          type: 'code',
          title: '4720: создана учётка пользователя',
          lang: 'xml',
          code: `<EventData>
  <Data Name="SubjectUserSid">S-1-5-21-...-1123</Data>
  <Data Name="SubjectUserName">helpdesk</Data>          <- кто создал: та же compromised-сессия
  <Data Name="TargetUserName">backup_svc</Data>         <- что создал
  <Data Name="SamAccountName">backup_svc</Data>
  <Data Name="DisplayName">-</Data>
  <Data Name="UserAccountControl">%%512</Data>          <- 0x200: NORMAL_ACCOUNT
  <Data Name="HomeDirectory">&lt;value not set&gt;</Data>
  <Data Name="PasswordLastSet">2024-06-07T08:14:02.000Z</Data>
</EventData>`,
        },
        {
          type: 'p',
          text: '4720 дополняет картину: SubjectUserName— автор действия (helpdesk), TargetUserName— новая учётка (backup_svc), UserAccountControl%%512 — обычная учётная запись. Соседние события закрывают круг: 4724(сброс пароля), 4732(добавление в группу — здесь localgroup,поэтому в локальном Security), 4726— удаление. Создание учётки с именем, похожим на сервисное (svc_, backup_),— излюбленное закрепление: смешивается с легитимными сервисными учётками.',
        },
        { type: 'sub', text: 'Автоматизация: восстановление инцидента скриптом' },
        {
          type: 'code',
          title: 'Разбор эпизода: всплеск 4625, переход к 4624, timeline сессии',
          lang: 'python',
          runnable: true,
          code: `import json

# evtx_dump-выдача эпизода: внешний брутфорс RDP и закрепление созданием учётки.
EVENTS = [
    {"t": "08:12:01", "eid": 4625, "ip": "185.203.116.11", "user": "administrator", "sub": "0xC0000064"},
    {"t": "08:12:03", "eid": 4625, "ip": "185.203.116.11", "user": "admin", "sub": "0xC0000064"},
    {"t": "08:12:05", "eid": 4625, "ip": "185.203.116.11", "user": "helpdesk", "sub": "0xC0000064"},
    {"t": "08:12:07", "eid": 4625, "ip": "185.203.116.11", "user": "helpdesk", "sub": "0xC000006A"},
    {"t": "08:12:09", "eid": 4625, "ip": "185.203.116.11", "user": "helpdesk", "sub": "0xC000006A"},
    {"t": "08:12:11", "eid": 4625, "ip": "185.203.116.11", "user": "HelpDesk2024!", "sub": "0xC000006A"},
    {"t": "08:12:12", "eid": 4624, "ip": "185.203.116.11", "user": "helpdesk", "logon": "10", "logonId": "0x9C1D404"},
    {"t": "08:12:12", "eid": 4672, "ip": "-", "user": "helpdesk", "logonId": "0x9C1D404"},
    {"t": "08:13:20", "eid": 4688, "ip": "-", "user": "helpdesk", "cmd": "whoami /all", "logonId": "0x9C1D404"},
    {"t": "08:14:02", "eid": 4688, "ip": "-", "user": "helpdesk", "cmd": "net \\"пользователя\\" backup_svc P@ss!2024 /add", "logonId": "0x9C1D404"},
    {"t": "08:14:02", "eid": 4720, "ip": "-", "user": "backup_svc", "subject": "helpdesk"},
    {"t": "08:15:44", "eid": 4688, "ip": "-", "user": "helpdesk", "cmd": "net localgroup Administrators backup_svc /add", "logonId": "0x9C1D404"},
]

events = sorted(EVENTS, key=lambda e: e["t"])

# Шаг 1: собрать всплески 4625 по паре (ip, пользователь)
from collections import Counter
fails = Counter((e["ip"], e["user"]) for e in events if e["eid"] == 4625)
print("=== всплески отказов 4625 ===")
for (ip, user), n in fails.most_common():
    print("  %s -> %-14s отказов: %d" % (ip, user, n))

# Шаг 2: найти переход 4625 -> 4624 той же пары (брут увенчался успехом)
ips_4625 = {ip for (ip, u) in fails}
success = [e for e in events if e["eid"] == 4624 and e["ip"] in ips_4625]
print()
print("=== переход брут -> успех ===")
for e in success:
    print("  %s: вход %s (LogonType %s) С ТОГО ЖЕ IP %s  ==> пароль подобран" % (
        e["t"], e["user"], e["logon"], e["ip"]))

# Шаг 3: привязать всё по LogonId сессии входа
lids = {e["logonId"] for e in success}
session = [e for e in events if e.get("logonId") in lids]
print()
print("=== полный timeline сессии %s ===" % sorted(lids))
SUB = {"0xC0000064": "нет такого пользователя (enumeration)", "0xC000006A": "неверный пароль"}
for e in events:
    if e["eid"] == 4625:
        note = "%s / %s = %s" % (e["user"], e["sub"], SUB.get(e["sub"], "?"))
        verdict = "brut"
    elif e["eid"] == 4624:
        note = "вход %s type %s от %s" % (e["user"], e["logon"], e["ip"])
        verdict = "КРИТИЧНО" if e["ip"] in ips_4625 else "ok"
    elif e["eid"] == 4672:
        note = "привилегии выданы %s" % e["user"]
        verdict = "ok"
    elif e["eid"] == 4688:
        note = "процесс: %s" % e["cmd"]
        verdict = "TP"
    else:
        note = "создана учётка %s (кем: %s)" % (e["user"], e["subject"])
        verdict = "TP"
    print("  %s | %-5s | %s | %s" % (e["t"], e["eid"], note, verdict))

print()
print("IOCs: ip 185.203.116.11; учётка helpdesk; создана учётка backup_svc + админ-группа")`,
        },
        {
          type: 'p',
          text: 'Как читать вывод. Первый блок — всплески отказов по парам IP-учётка: видно и перечисление (administrator, admin— по одному отказу «нет такого пользователя»), и целевой аккаунт (helpdesk— серия неверных паролей). Второй блок — переход: вход helpdesk LogonType 10 с того же внешнего IP— пароль подобран. Третий — полный timeline сессии по LogonId с вердиктами. Итоговая сводка инцидента:',
        },
        {
          type: 'table',
          head: ['Время (UTC)', 'EventID', 'Суть', 'Вердикт'],
          rows: [
            ['08:12:01-08:12:11', '4625 x6', 'перебор имён и паролей с 185.203.116.11 по RDP', 'подготовка'],
            ['08:12:12', '4624', 'успешный вход helpdesk (LogonType 10) с внешнего IP', 'компрометация'],
            ['08:12:12', '4672', 'локальные привилегии (helpdesk в Administrators)', 'эскалация готова'],
            ['08:13:20', '4688', 'whoami /all - разведка окружения', 'discovery (T1033)'],
            ['08:14:02', '4688 + 4720', 'создание учётки backup_svc', 'персистентность (T1136.001)'],
            ['08:15:44', '4688', 'включение backup_svc в Administrators', 'эскалация (T1078)'],
          ],
        },
        { type: 'sub', text: 'Итог инцидента и антикризисные действия' },
        {
          type: 'list',
          items: [
            'IOCs: IP 185.203.116.11; учётка helpdesk с внешним RDP-входом; учётка backup_svc; пароль-сезон в CommandLine (ротировать helpdesk!).',
            'Немедленно: блок IP на периметре, отключение backup_svc, аудит localgroup Administrators на всех серверах.',
            'Ретроспектива: hunt по 4720/4732 за 30 дней - не созданы ли другие учётки; hunt по 4624 LogonType 10 с внешних IP.',
            'Устранение причины: RDP не должен смотреть наружу; lockout-политика; аудит LogonType 10 как алерт по умолчанию.',
            'Вопрос «где должен был сработать детект?» - закрывает цикл Lessons Learned (m11-ch1): серия 4625 без алерта = дыра.',
          ],
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Скелет любого инцидента тот же',
          text: 'Перебор (4625/4771) -вход (4624) -привилегии (4672) -действия (4688/5140/5145) -закрепление (4720/4698/7045).Разница между инцидентами -в деталях полей. Прогоните этот скелет по любому журналу, и расследование перестанет быть «листать и смотреть».',
        },
      ],
    },
  ],
};