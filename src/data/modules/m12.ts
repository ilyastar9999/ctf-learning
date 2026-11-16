import type { Module } from '@/data/types';

export const m12: Module = {
  id: 'm12',
  title: 'Полигон: сборка лабы',
  tagline: 'Своя AD-лаба с Sysmon и SIEM: сборка, сценарии атак и дриллы детекта.',
  icon: 'Hammer',
  chapters: [
    {
      id: 'm12-ch1',
      title: 'План и топология лабы',
      summary: 'Hypervisor, изолированная сеть, набор ВМ, снапшоты и ресурсы хоста.',
      blocks: [
        {
          type: 'p',
          text: 'Лаба — главный ускоритель обучения: без неё детект остаётся теорией, а атака — чужими скриншотами. Соберите её один раз правильно, и каждая последующая техника будет отрабатываться за минуты: revert снапшота → дрилл → разбор логов. Правило номер один: **лаба полностью изолирована** и не содержит ни одного реального пароля.',
        },
        { type: 'sub', text: 'Hypervisor' },
        {
          type: 'list',
          items: [
            '**VMware Workstation Pro** (бесплатна для личного использования) — лучший баланс: LAN Segments, снапшоты-деревья, стабильная работа Windows-гостей.',
            '**VirtualBox** — бесплатно и кроссплатформенно; Internal Network вместо LAN Segment, снапшоты попроще.',
            '**Hyper-V** — встроен в Windows Pro; хороши для клиентов Windows, но сеть (виртуальные свитчи) и снапшоты менее удобны для лабы.',
          ],
        },
        { type: 'sub', text: 'Сеть' },
        {
          type: 'p',
          text: 'Вся лабовая сеть — один изолированный сегмент (VMware **LAN Segment** / VirtualBox **Internal Network**): ВМ не видят ни интернет, ни вашу реальную сеть. Для скачивания пакетов на Kali добавьте второй NAT-адаптер — и отключайте его после установки. Диапазон адресов выберите заранее (например, 10.0.2.0/24), DC01 — `.10`, атак-бокс — `.100`. DHCP раздаёт DC (DNS-сервер домена), у клиентов — статика или DHCP от домена.',
        },
        { type: 'sub', text: 'Атак-бокс: два честных варианта' },
        {
          type: 'cards',
          items: [
            {
              title: 'Kali Linux',
              text: 'Готовый набор: impacket (secretsdump.py), NetExec, Responder, bloodhound-python. Минус честно: Windows-инструменты (Rubeus, SharpHound, Seatbelt) — это .NET; под Mono/Wine они работают нестабильно. Kali хорош как главный атак-бокс для сетевых техник.',
            },
            {
              title: 'Windows attack box',
              text: 'Чистая Win 10/11 Pro (в идеале — с FlareVM для RE-инструментов). Rubeus.exe, SharpHound.exe, Seatbelt.exe запускаются нативно — без гимнастики с Wine. Минус: нужна лицензия/ISO и дисциплина, чтобы не смешивать «боевой» инструмент с лабовой телеметрией. Честный максимум — собрать оба: Kali для сетевых сценариев, Windows-бокс для AD-инструментов.',
            },
          ],
        },
        {
          type: 'table',
          head: ['ВМ', 'Роль', 'Ресурсы'],
          rows: [
            ['DC01', 'Windows Server 2022 Standard: ADDS, DNS, файловая шара', '4 GB RAM, 2 vCPU, 60 GB disk'],
            ['WS01', 'Windows 11 Pro: рабочая станция с Sysmon', '4 GB RAM, 2 vCPU, 60 GB disk'],
            ['WS02', 'Windows 10 Pro: вторая станция для латеральных дриллов', '2-4 GB RAM, 2 vCPU, 60 GB disk'],
            ['KALI', 'Атак-бокс Linux: impacket, NetExec, Responder', '4 GB RAM, 2 vCPU, 40 GB disk'],
            ['ATTACK-WIN', 'Атак-бокс Windows: Rubeus, SharpHound, mimikatz', '4 GB RAM, 2 vCPU, 60 GB disk'],
          ],
        },
        { type: 'sub', text: 'Снапшоты' },
        {
          type: 'list',
          items: [
            'Базовые снапшоты после каждой стадии сборки: `base-os` → `domain-ready` → `telemetry-ready`.',
            'Перед каждой дрилл-сессией — свежий снапшот ветки (`drill-kerberoast-pre`); после сессии — revert.',
            'Ветвление снапшотов: от `telemetry-ready` держите ветки под разные сценарии, не пачкайте базовую.',
            'Логи и артефакты перед revert экспортируйте на хост (общая папка или `scp`) — иначе потеряете доказательства дрилла.',
          ],
        },
        {
          type: 'p',
          text: '**Ресурсы хоста**: 16 GB RAM — минимум для лабы из четырёх ВМ с динамической памятью, 32 GB — комфорт (все ВМ одновременно). Диск — только SSD/NVMe: образы Windows и plaso-таймлайны на HDD убивают мотивацию. CPU — 6+ физических ядер. Дисковое пространство — 300-400 GB на ВМ с запасом под снапшоты.',
        },
        {
          type: 'callout',
          variant: 'danger',
          title: 'Изоляция — не опция',
          text: 'Не используйте в лабе пароли, которые есть где-то ещё, не подключайте её к рабочей сети и не переиспользуйте реальные доменные имена. Лаба содержит заведомо уязвимые учётки — это магнит для любого распространения за её границы.',
        },
      ],
    },
    {
      id: 'm12-ch2',
      title: 'Домен: сборка и данные',
      summary: 'Install-ADDSForest, OUs, пользователи, заделы, GPO, LAPS и tiering.',
      blocks: [
        {
          type: 'p',
          text: 'Домен собирается на DC01 за один вечер. Важно не просто «поднять ADDS», а наполнить его правдоподобными данными: юниты, пользователи, сервисные учётки, GPO. Именно данные делают дриллы реалистичными — детект на пустом домене ничего не учит.',
        },
        {
          type: 'code',
          title: 'Сборка леса',
          lang: 'powershell',
          code: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools\nInstall-ADDSForest -DomainName lab.local -DomainNetbiosName LAB -DomainMode WinThreshold -ForestMode WinThreshold -InstallDns -Force\n# DSRM-пароль будет запрошен интерактивно; после перезагрузки войдите как LAB\\Administrator',
        },
        { type: 'sub', text: 'OUs и пользователи' },
        {
          type: 'p',
          text: 'Сценарий: компания с юнитами **hr** (JS + DODS), **it** (админы), **svc** (сервисные учётки). Пользователи: jsmith и kdoe в hr, alice и bob в it (alice — будущий владелец ACL-задела), svc_sql и svc_web в svc. Такой набор покрывает все дриллы: керберастинг по сервисным, латеральное через it, фишинг через hr.',
        },
        {
          type: 'code',
          title: 'Пользователи и SPN',
          lang: 'powershell',
          code: 'Import-Module ActiveDirectory\n$dom = "DC=lab,DC=local"\n"hr","it","svc" | ForEach-Object { New-ADOrganizationalUnit -Name $_ -Path $dom -ProtectedFromAccidentalDeletion $false }\n$users = @(\n  @{ n="jsmith"; ou="hr" }, @{ n="kdoe"; ou="hr" },\n  @{ n="alice"; ou="it" }, @{ n="bob"; ou="it" },\n  @{ n="svc_sql"; ou="svc" }, @{ n="svc_web"; ou="svc" }\n)\nforeach ($u in $users) {\n  New-ADUser -Name $u.n -Path ("OU=" + $u.ou + "," + $dom) -AccountPassword (ConvertTo-SecureString "Passw0rd!1" -AsPlainText -Force) -Enabled $true\n}\nsetspn -S "MSSQLSvc/dc01.lab.local:1433" "lab\\svc_sql"',
        },
        { type: 'sub', text: 'Намеренные заделы (deliberately vulnerable)' },
        {
          type: 'list',
          items: [
            '**Kerberoastable**: svc_sql со SPN и слабым паролем (`Passw0rd!1` уйдёт из словаря) — цель для дрилла T1558.003.',
            '**AS-REP-roastable**: у svc_web включаем `DoesNotRequirePreAuth` — цель для AS-REP Roasting (T1558.004).',
            '**ACL-цепочка**: alice получает WriteDacl на OU=it — классический путь эскалации через ACL-абьюз.',
            '**GPP-пароль**: в SYSVOL оставьте старый GPP (cpassword) через GPO Preferences — задел T1552.006, пароль расшифровывается публичным ключом MS.',
          ],
        },
        {
          type: 'code',
          title: 'Заделы: AS-REP, ACL, GPP-ссылка',
          lang: 'powershell',
          code: 'Set-ADAccountControl -Identity svc_web -DoesNotRequirePreAuth $true\ndsacls "OU=it,DC=lab,DC=local" /G "lab\\alice:WD"\n# Проверка заделов:\nsetspn -T lab.local -Q */*\nGet-ADUser -Filter { DoesNotRequirePreAuth -eq $true }',
        },
        { type: 'sub', text: 'GPO, LAPS и tiering' },
        {
          type: 'list',
          items: [
            '**Baseline GPO**: audit policy (см. m12-ch3), 4688 с командной строкой, ScriptBlock Logging 4104, удаление реликтовых настроек. Прогоните `gpupdate /force` на клиентах и сверьте `gpresult /r`.',
            '**Специальные GPO**: отдельные политики для OU=it (доступ к server-шарам), OU=svc (logon restrictions) — чтобы домен был живым, а не плоским.',
            '**LAPS**: Windows LAPS встроен в актуальные сборки; на DC выполните `Update-LapsADSchema` и `Set-LapsADComputerSelfPermission`, затем GPO-политику — у каждого хоста свой локальный админ-пароль.',
            '**Tiering**: T0 (DC, krbtgt, админы домена), T1 (серверы), T2 (рабочие станции). Админ-учётки не логонятся ниже своего тира — иначе любой дрилл с клиентской ВМ мгновенно даёт домен.',
          ],
        },
        {
          type: 'table',
          head: ['Задел', 'Техника', 'Модуль додзё'],
          rows: [
            ['svc_sql: SPN + слабый пароль', 'Kerberoasting (T1558.003)', 'm10'],
            ['svc_web: DoesNotRequirePreAuth', 'AS-REP Roasting (T1558.004)', 'm10'],
            ['alice: WriteDacl на OU=it', 'ACL-абьюз / эскалация', 'm09'],
            ['GPP cpassword в SYSVOL', 'Credentials in GPP (T1552.006)', 'm10'],
            ['Одинаковый локальный админ на WS01/WS02 (до LAPS)', 'Pass-the-hash (T1550.002)', 'm10'],
          ],
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Документируйте заделы',
          text: 'Ведите файл `lab-planted-flaws.md` с точным описанием каждого задела (кто, где, какой пароль). Через месяц вы не вспомните, зачем у svc_web выключена pre-auth, а BloodHound покажет неожиданные пути — сверяйте с журналом.',
        },
      ],
    },
    {
      id: 'm12-ch3',
      title: 'Телеметрия: Sysmon и SIEM',
      summary: 'SwiftOnSecurity config, audit policy через GPO, WEF и выбор SIEM.',
      blocks: [
        {
          type: 'p',
          text: 'Без телеметрии дриллы бессмысленны: атака есть — событий нет. Три канала аудита обязательны: **Sysmon** (детальные процессные/сетевые/файловые события), **Security** (логоны, сервисы, репликация) и **PowerShell/Operational** (ScriptBlock). Всё это должно попадать в SIEM, а не смотреться по одному хосту в Event Viewer.',
        },
        { type: 'sub', text: 'Sysmon + конфиг SwiftOnSecurity' },
        {
          type: 'p',
          text: 'Конфиг SwiftOnSecurity (`sysmonconfig-export.xml`) — индустриальный стартовый стандарт: обширные включения Event ID 1/3/7/10/11/13/15/22 с разумными исключениями шума. Он документирован и комментирован — читайте его как учебник по телеметрии.',
        },
        {
          type: 'code',
          title: 'Установка Sysmon',
          lang: 'powershell',
          code: 'Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile sysmonconfig-export.xml\nSysmon64.exe -accepteula -i sysmonconfig-export.xml\nGet-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational',
        },
        { type: 'sub', text: 'Audit policy через GPO' },
        {
          type: 'code',
          title: 'Базовый аудит (то же продублировать в GPO)',
          lang: 'powershell',
          code: 'auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable\nauditpol /set /subcategory:"Logon" /success:enable /failure:enable\nauditpol /set /subcategory:"Sensitive Privilege Use" /success:enable\nreg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f',
        },
        { type: 'sub', text: 'WEF (Windows Event Forwarding)' },
        {
          type: 'list',
          items: [
            'На сборщике (можно DC01 в лабе): `wecutil qc` — быстрая настройка службы Event Collector.',
            'Подписка Source-Initiated: клиенты сами отправляют события по GPO-настройке «Configure target Subscription Manager».',
            'В подписку включите каналы Security, Sysmon/Operational, PowerShell/Operational; режим — both normal and critical (quick).',
            'Все форварднутые события оказываются в канале **ForwardedEvents** на сборщике — его и отдаём в SIEM.',
          ],
        },
        { type: 'sub', text: 'Выбор SIEM' },
        {
          type: 'table',
          head: ['SIEM', 'Сильные стороны', 'Ограничения'],
          rows: [
            ['Splunk Free', 'Простейший старт, SPL, мгновенные поиски по WinEventLog', 'Лимит 500 MB/день, нет алертов и аутентификации в Free'],
            ['Elastic Security', 'Бесплатные detection rules, богатый UI, есть агенты Elastic', 'Требует больше ресурсов (JVM), сложнее настройка'],
            ['Graylog', 'Лёгкий, быстрые дашборды, alerting в open source', 'Меньше готовых Windows-детектов, чем у Elastic'],
          ],
        },
        {
          type: 'code',
          title: 'Splunk UF: inputs.conf',
          lang: 'ini',
          code: '[WinEventLog://Security]\ndisabled = 0\nindex = win\n[WinEventLog://Microsoft-Windows-Sysmon/Operational]\ndisabled = 0\nindex = win\n[WinEventLog://ForwardedEvents]\ndisabled = 0\nindex = win\n# Проверка в SIEM: index=win EventCode=4662 — после дрилла m12-ch2 (dsacls) события\n# видны с обоих источников: напрямую с DC01 и через ForwardedEvents.\n# Для Elastic: Winlogbeat с тем же набором каналов.',
        },
        {
          type: 'table',
          head: ['Канал', 'Как попадает в SIEM'],
          rows: [
            ['Security', 'Локально: UF/Winlogbeat с каждого хоста; на DC01 — также через WEF'],
            ['Sysmon/Operational', 'UF/Winlogbeat с WS01/WS02 (Sysmon пишет локально)'],
            ['PowerShell/Operational', 'WEF-подписка → ForwardedEvents → UF со сборщика'],
            ['ForwardedEvents', 'UF на сборщике читает канал и отправляет всё в SIEM'],
            ['Windows Defender/Operational', 'Опционально: WEF или локальный UF'],
          ],
        },
      ],
    },
    {
      id: 'm12-ch4',
      title: 'Атака и детект: дриллы',
      summary: 'Atomic Red Team, таблица дриллов и полный purple-цикл.',
      blocks: [
        {
          type: 'p',
          text: 'Дрилл — управляемый повтор техники атаки с фиксацией: что случилось, какие события, какое правило поймало. Фундамент — **Atomic Red Team**: библиотека «atomics» (Red Canary) с готовыми тестами по MITRE ATT&CK, запускаемых PowerShell-модулем. К каждому дриллу добавьте специализированный инструмент (Rubeus, secretsdump), если atomic слишком абстрактен.',
        },
        {
          type: 'code',
          title: 'Установка Atomic Red Team',
          lang: 'powershell',
          code: 'IEX (Invoke-WebRequest "https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1")\nInstall-AtomicRedTeam -getAtomics -Force\nImport-Module "C:\\Program Files\\AtomicRedTeam\\invoke-atomicredteam\\Invoke-AtomicRedTeam.psd1" -Force\nInvoke-AtomicTest T1558.003 -ShowDetails',
        },
        {
          type: 'p',
          text: '`Invoke-AtomicTest TXXXX.XXX` исполняет тест; флаги `-Prereqs` проверяют зависимости, `-PathToAtomicsFolder` указывает на каталог atomics. Смотрите на каком хосте запускаете: тесты с elev-правами — только на целевой ВМ дрилла, не на атак-боксе.',
        },
        {
          type: 'table',
          head: ['Дрилл', 'Атака', 'Ожидаемые события', 'Правило'],
          rows: [
            ['Kerberoasting', 'Rubeus.exe kerberoast /format:hashcat', 'Security 4769 (etype 0x17), Sysmon 1 на Rubeus', 'Больше N SPN-запросов 0x17 от одного пользователя за 10 мин'],
            ['DCSync', 'secretsdump.py -just-dc-ntlm', 'Security 4662 (GUID e351...)', 'Репликация DS от не-DC учётки'],
            ['Task persistence', 'schtasks /create (или T1053.005)', 'Security 4698 + Sysmon 1 (schtasks.exe)', 'Создание задачи вне окна обслуживания'],
            ['LSASS dump', 'comsvcs.dll MiniDump / procdump64', 'Sysmon 10 (GrantedAccess 0x1010), Sysmon 1', 'Доступ к lsass.exe с PROCESS_VM_READ'],
            ['Golden ticket', 'mimikatz kerberos::golden /ptt', 'Аномалии 4624/4769', 'Логоны несуществующих/аномальных аккаунтов, долгий TGT'],
          ],
        },
        { type: 'sub', text: 'Purple-цикл' },
        {
          type: 'list',
          ordered: true,
          items: [
            '**Attack**: исполнить технику (atomic или спец-инструмент), зафиксировать точное время в UTC.',
            '**Log**: найти события в исходных каналах (Event Viewer / EvtxECmd), убедиться, что телеметрия поймала всё.',
            '**Detect**: построить правило в SIEM (SPL/EQL/фильтр), довести до работающего алерта.',
            '**Tune**: убрать шум — легитимные 0x17, свои тестовые хосты; задокументировать каждое подавление.',
            '**Retest**: revert снапшота, повторить атаку — алерт должен сработать с нуля, без ручных шагов.',
          ],
        },
        {
          type: 'code',
          title: 'Дриллы через ART',
          lang: 'powershell',
          code: 'Invoke-AtomicTest T1558.003      # Kerberoasting\nInvoke-AtomicTest T1053.005      # Scheduled Task\nInvoke-AtomicTest T1003.001      # LSASS Memory (нужен procdump в prereqs)',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Один дрилл за сессию',
          text: 'Не запускайте несколько техник подряд без разбора: события смешаются, вы не отличите след первой атаки от второй, а tune-фаза станет невозможной. Снапшот → одна техника → разбор → tune → retest → revert.',
        },
        {
          type: 'p',
          text: '**Tuning — половина работы.** Первое правило почти всегда либо шумное (легитимный 0x17 от сервисных учёток), либо слепое (исключения съедают и атаку). Подавляйте узко: по имени пользователя И процессу И хосту, а не «исключить 4769 целиком». Ведите журнал тюнинга: дата, причина подавления, что это изменит в случае настоящей атаки.',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Журнал дриллов',
          text: 'Каждый дрилл — запись в журнале: техника, команда, время (UTC), найденные события, итоговое правило, время до детекта. Через месяц журнал превращается в личный плейбук детекта — лучшую самопрезентацию на интервью.',
        },
      ],
    },
    {
      id: 'm12-ch5',
      title: 'Программа тренировок и ресурсы',
      summary: 'Недельный ритм, CTF-ресурсы, сообщества, версионирование и бэкапы.',
      blocks: [
        {
          type: 'p',
          text: 'Лаба работает, дриллы идут — остаётся превратить это в систему. Без регулярности лаба превращается в музей: собрана, стоит, забыта. Расписание ниже — минимальный каркас, который выдерживает неделю за неделей.',
        },
        { type: 'sub', text: 'Недельный ритм' },
        {
          type: 'list',
          ordered: true,
          items: [
            '**Понедельник — теория**: один модуль додзё (квизы, флеш-карты), конспект в 10 пунктах, план дрилла на среду.',
            '**Среда — дрилл**: сессия в лабе (снапшот → атака → лог → детект), одна техника, журнал дриллов.',
            '**Пятница — review**: разбор логов среды, tune правил, обновление YARA/Sigma, чтение одной публикации (13Cubed, SANS, plaso docs).',
          ],
        },
        { type: 'sub', text: 'CTF-ресурсы' },
        {
          type: 'table',
          head: ['Ресурс', 'Тип', 'Зачем'],
          rows: [
            ['CyberDefenders', 'DFIR-челленджи', 'Реальные кейсы: evtx, pcap, memory — тренировка именно вашего профиля'],
            ['Huntress CTF', 'Ежегодный CTF', 'Вводный и дружелюбный; форензика, реверс, стеганография'],
            ['TryHackMe', 'Обучающая платформа', 'Структурированные пути SOC/DFIR с тренажёром'],
            ['HackTheBox', 'Платформа', 'Pro Labs — AD-сценарии, близкие к лабовой практике'],
            ['13Cubed', 'Видео/вебинары', 'Детект и форензика Windows на практике (Richard Davis)'],
            ['SANS DFIR posters', 'Шпаргалки', 'Windows Forensic Analysis, Hunt Evil — распечатать на стену'],
            ['Malware-Traffic-Analysis.net', 'Учебные образцы/pcap', 'Реальные кампании для сессий анализа (легальные для обучения)'],
          ],
        },
        {
          type: 'p',
          text: '**Книги и сообщества**: Blue Team Field Manual (шпаргалка по командам и артефактам), Practical Malware Analysis (лабы книги — легальный учебный малварь-набор), документация plaso и KAPE (лучше любого туториала). Из сообществ полезны SANS Internet Storm Center (ежедневные разборы) и русскоязычные каналы по DFIR — но проверяйте команды по первоисточникам.',
        },
        { type: 'sub', text: 'Версионирование и бэкапы' },
        {
          type: 'list',
          items: [
            'Все конфиги лабы — в git: Sysmon-конфиги, экспортированные GPO, SIEM-правила, скрипты сборки домена.',
            'GPO бэкапится командлетом `Backup-GPO -All -Path` — иначе одна правка может необратимо потерять неделю телеметрии.',
            'Снапшот-ритуал: перед дриллом — снапшот, после — revert; экспорт логов на хост — до revert.',
            'Раз в месяц — полная проверка: лаба поднимается «с нуля» из конфигов, снапшоты чистятся от мусора.',
          ],
        },
        {
          type: 'code',
          title: 'Git для конфигов лабы',
          lang: 'bash',
          code: 'git init C:\\lab\\configs\ncd C:\\lab\\configs\ngit add sysmonconfig-export.xml sysmonconfig-drill.xml\ngit commit -m "sysmon baseline v1"\nBackup-GPO -All -Path C:\\lab\\configs\\gpo',
        },
        {
          type: 'p',
          text: '**Трекинг прогресса в додзё**: проходите модули по порядку, закрывайте квизы и практические задания (вкладка Tasks) — они построены на вашей лабе. Личная метрика прогресса: **время до детекта** (от команды атакующего до сработавшего алерта) — снижайте её от дрилла к дриллу; это самый честный показатель роста.',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Постоянство важнее объёма',
          text: 'Три часа раз в неделю дают больше, чем марафон раз в квартал. Зафиксируйте ритм в календаре и защищайте эти слоты как встречи. Лаба, которая живёт — учит; лаба, которая стоит — просто занимает диск.',
        },
      ],
    },
  ],
};
