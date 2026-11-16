import type { Module } from '@/data/types';

// Windows Dojo — модуль m17: EVTX и логи Windows — формат, каналы, карвинг, парсеры.
export const m17: Module = {
  id: 'm17',
  title: 'EVTX и логи Windows',
  icon: 'FileStack',
  tagline: 'Формат .evtx изнутри, карта каналов, wevtutil и Get-WinEvent как профи, карвинг удалённых записей, EvtxECmd и текстовые логи.',
  chapters: [
    {
      id: 'm17-ch1',
      title: 'Как Windows пишет о себе: провайдеры и каналы',
      summary: 'Служба журнала, провайдеры и манифесты, каналы Operational/Admin/Analytic/Debug, свойства события.',
      blocks: [
        {
          type: 'p',
          text: 'Windows Event Log — служба (`wevtsvc`) с центральным сбором: приложения и компоненты системы **публикуют** события, служба их маршрутизирует в **каналы** — конкретные .evtx-файлы на диске. m05 разбирала архитектуру ETW; здесь фокус на том, что остаётся на диске: как события устроены, где лежат и как их разбирать.',
        },
        { type: 'sub', text: 'Провайдер и канал — разные вещи' },
        {
          type: 'p',
          text: '**Провайдер** — источник событий (одна DLL-библиотека может публиковать в несколько каналов; канал принимает от нескольких провайдеров). Классические провайдеры пишут текстовые шаблоны прямо в событие; современные (manifest-based, Sysmon среди них) хранят шаблоны в манифесте, а в событии — бинарный XML. Отсюда следствие: на машине, где нет манифеста (например, ты парсишь evtx с другого билда Windows), сообщение отрендерится как «the description for event ID X cannot be found» — данные при этом целы, не хватает только оформления.',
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
          text: 'Каждая запись — это: **RecordId** (монотонный счётчик внутри канала — по нему видно «дыры» от очистки), **TimeCreated** (UTC внутри формата), **Provider**, **EventID** (с Qualifiers — старший бит источника), **Level** (0–5: LogAlways/Critical/Error/Warning/Information/Verbose), **Keywords** (битовая маска классификации), **Task Category** и полезная нагрузка **EventData/UserData** — именованные поля конкретного провайдера. В XPath-запросах (глава 4) ты фильтруешь именно системную часть `System[...]`, а данные берёшь из `EventData`.',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'Время — всегда UTC',
          text: 'Внутри evtx TimeCreated хранится в UTC. Event Viewer и Get-WinEvent показывают локальное время по настройке машины. Анализ ведётся в UTC (правило m11-ch6): смешение TZ — классическая ошибка сопоставления таймлайнов.',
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
          text: 'Каналов сотни (`wevtutil el` покажет список), но в расследовании постоянно используются два десятка. Файлы лежат в `C:\\Windows\\System32\\winevt\\Logs\\` — имя файла = имя канала с заменой `/` на `%4`. Таблица ниже — рабочий минимум для триажа; детальные разборы событий — в каталоге «События» (Explorer) и в m05/m06/m10.',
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
          text: 'Пустой Security-канал — это не «ничего не произошло», а выключенный аудит (`auditpol`, m05-ch2). Первым делом при разборе чужого образа смотри `wevtutil gl Security`: включён ли аудит, какой размер, что с retention. Конфигурация канала — часть улик.',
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
          text: 'EVTX — бинарный контейнер, а не текст: обычные grep/findstr по нему бессмысленны. Файл начинается с заголовка `ElfFile\\0`, затем — **чанки** по 64 КБ (`ElfChnk\\0`), каждый содержит записи `ElfRec\\0`, свою таблицу офсетов, контрольные суммы и финальный RecordId. Внутри записи — бинарный XML: шаблон с подстановкой значений EventData, где имена полей хранятся один раз на чанк. Это делает формат компактным, но непрозрачным — и потому парсеры обязательны.',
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
          text: 'При очистке журнала (1102/104) или «порче» записи служба помечает записи невалидными и затирает ссылки, но **сами байты остаются в чанке** до перезаписи новыми событиями. Карвинг evtx — чтение чанков в поисках записей, не упомянутых в таблице офсетов: парсер восстанавливает бинарный XML из найденных `ElfRec`. Вывод m05 («после очистки файл не обнуляется физически») имеет конкретную механику именно здесь.',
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
          text: '**wevtutil** — штатный CLI-инструмент управления каналами: список, конфигурация, запросы, экспорт, очистка. m05 показывала основы; здесь — полный набор для триажа: сначала экспортировать, потом разбирать (правило m11: сбор — отдельная задача от анализа).',
        },
        {
          type: 'code',
          title: 'Управление каналами',
          lang: 'cmd',
          code: ':: Список всех каналов\nwevtutil el\n\n:: Конфигурация канала: размер, retention, включён ли\nwevtutil gl Security\n\n:: Увеличить размер и включить retention (не перезаписывать старые события)\nwevtutil sl Security /ms:1073741824 /rt:true\n\n:: Экспорт канала в evtx (сбор на живом хосте)\nwevtutil epl Security C:\\triage\\Security.evtx\nwevtutil epl System C:\\triage\\System.evtx /lf:true\n\n:: Экспорт с фильтром XPath прямо на сборе\nwevtutil epl Security C:\\triage\\logons.evtx "/q:*[System[(EventID=4624 or EventID=4625)]]"',
        },
        {
          type: 'p',
          text: 'Запросы `qe` идут по **XPath** — той же грамматике, что и фильтры в Event Viewer. Системная часть запроса — `System[...]`: EventID, Level, TimeCreated, Provider; данные EventData фильтруются вложенно: `*[EventData[Data[@Name="TargetUserName"]="svc_sql"]]`. Практический минимум:',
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
          text: '`wevtutil cl Security` требует привилегий и оставляет двойной след: событие 1102 (Security) и 104 (System). При разборе чужого хоста проверь 1102/104 в первую очередь: их наличие вне регламента меняет статус инцидента на «активный противодействующий». На своей станции зафиксируй чистку в регламенте, чтобы легитимные очистки не шумели.',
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
          text: '**Get-WinEvent** — единственный штатный PowerShell-инструмент, читающий evtx (включая оффлайн-файлы через `-Path`). Главная привычка — **фильтровать на стороне провайдера**: `-FilterHashtable` отдаётся движку до чтения записей, тогда как `Where-Object` сначала читает весь канал в память. На Security в 500k записей разница — секунды против минут.',
        },
        {
          type: 'code',
          title: 'FilterHashtable: правильная форма',
          lang: 'powershell',
          code: '# Серверный фильтр: канал, ID, окно времени, уровень\nGet-WinEvent -FilterHashtable @{\n  LogName   = "Security"\n  Id        = 4624, 4625\n  StartTime = (Get-Date).AddHours(-24)\n  ProviderName = "Microsoft-Windows-Security-Auditing"\n} -MaxEvents 500 | Select TimeCreated, Id, @{n="User";e={$_.Properties[5].Value}}\n\n# Оффлайн-файл (evtx, снятый с другого хоста):\nGet-WinEvent -Path C:\\evidence\\Security.evtx -Oldest -MaxEvents 100\n\n# XPath напрямую:\nGet-WinEvent -LogName Security -FilterXml "*[System[(EventID=4625)]]" -MaxEvents 50',
        },
        {
          type: 'p',
          text: 'Полезная нагрузка события в объекте PowerShell — **Properties**: индексированный массив без имён. Порядок индексов у каждого EventID свой (у 4624: 0=SubjectUserSid, 5=TargetUserName, 8=LogonType, 18=IpAddress — рецепты m11-ch3). Надёжнее всего расшифровывать через XML:',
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
          text: 'Когда канал достигает лимита, Windows переименовывает его в `Archive-Security-2024-06-07-12-00-00-123.evtx` и начинает новый. Триаж обязан забирать **все** Archive-* рядом с основным файлом: обычно главная улика — как раз в архиве за день до инцидента.',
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
          text: 'Ручные запросы масштабируются плохо: триаж требует «прогнать весь набор evtx через пайплайн и посмотреть находки». Рабочая связка: **EvtxECmd** (EZ Tools) конвертирует evtx в CSV/JSON с плоскими именованными колонками; **Chainsaw/Hayabusa** (m11-ch4) прогоняют Sigma-правила и встроенные детекты. Инструменты не конкурируют: EvtxECmd даёт данные для Timeline Explorer, движки — быстрые алерты.',
        },
        {
          type: 'code',
          title: 'EvtxECmd: конверсия и карвинг',
          lang: 'bash',
          code: ':: Один канал в CSV (маппинг Security встроен):\nEvtxECmd.exe -f Security.evtx --csv C:\\case\\ --csvf security.csv\n\n:: Все evtx из папки одним вызовом:\nEvtxECmd.exe -d C:\\evidence\\winevt\\ --csv C:\\case\\ --csvf all_logs.csv\n\n:: С карвингом удалённых записей (глава 3):\nEvtxECmd.exe -f Security.evtx --recover-records --csv C:\\case\\ --csvf security_rec.csv\n\n:: Кастомный канал: свой маппинг-файл\nEvtxECmd.exe -f Microsoft-Windows-TaskScheduler%4Operational.evtx -m task_scheduler.json --csv C:\\case\\',
        },
        {
          type: 'p',
          text: 'В CSV каждая строка — событие с колонками: Time, Provider, EventId, Channel, EventRecordId, MITRE-теги (из маппинга), Payload (JSON данных) и RecoveredRecord. Timeline Explorer (m07) открывает это с фильтрами: `EventId == 4625`, `Payload contains "svc_"`, MITRE-колонка T1059. RecordId и RecoveredRecord сохраняются — карвинговые находки легко отделять.',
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
          text: 'Порядок всегда один: **EvtxECmd → всё в CSV** (данные сохранены, включая recovered) → **Hayabusa/Chainsaw** (алерты и критичность) → **Timeline Explorer/фильтры** (разбор находок). Двухэтапность спасает, когда правило пропустило редкую технику: данные уже лежат в CSV и доступны фильтрам.',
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
          text: 'Кроме evtx, Windows и приложения пишут десятки **текстовых** логов. Атакующие чистят evtx, но забывают про них — поэтому триаж обязан проходить и их. Все пути ниже — на диске и читаются без спец-парсеров.',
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
          text: 'PowerShell **transcripts** заслуживают отдельного слова: если GPO-транскрипция включена (m12-лаба настраивает её), каждый запуск powershell.exe пишет ввод и вывод целиком — в отличие от 4104, где видны только скрипт-блоки. Поиск по всем транскрипциям: `Get-ChildItem -Recurse -Filter *.transcript | Select-String -Pattern "Invoke-Mimikatz|FromBase64String|IEX"`. WER-отчёты аналогично помогают, когда EDR не было: упавший и перезапущенный бинарь оставит Report.wer со своим путём и хэшем стека.',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Текстовые логи не защищены',
          text: 'В отличие от evtx, текстовые логи не имеют сервисного владельца и целостности — их может править кто угодно. Поэтому в отчёте они служат **указателем** (куда копать), а доказательную силу формирует только копия с хэшем и контекст evtx вокруг.',
        },
      ],
    },
  ],
};
