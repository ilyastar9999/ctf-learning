import type { EventEntry } from '@/data/types';

/**
 * Каталог журналов событий Windows для Windows Forensics & RE.
 * 150 записей: Security 70, Sysmon 29, PowerShell 8, System 10, AD DS 6,
 * WMI 3, RDS 4, Defender 6, AppLocker 6, CodeIntegrity 2, Firewall 2, BITS 3, PrintService 1.
 */

export const events: EventEntry[] = [

// --- Security (70) ---

{ id: 1102, channel: 'Security', name: 'Очистка журнала аудита', meaning: 'Журнал Security очищен вручную. Фиксирует, кто и из какого процесса вызвал очистку.', attack: 'Классическое затирание следов после основных действий атаки. Законная очистка встречается только в регламенте обслуживания.', detection: 'Любое появление вне планового обслуживания — инцидент. Корреляция с System 104 и предшествующей активностью атакующего.', mitre: ['T1070.001'], severity: 'high' },

{ id: 4611, channel: 'Security', name: 'Регистрация доверенного процесса входа в LSA', meaning: 'В LSA зарегистрирован новый trusted logon process. Легитимно при установке провайдеров аутентификации.', attack: 'Внедрение подложного пакета аутентификации для перехвата паролей в открытом виде.', detection: 'Сопоставлять с 4614 (загрузка notification package) и защитой LSASS (RunAsPPL, Credential Guard).', mitre: ['T1556'], severity: 'medium' },

{ id: 4616, channel: 'Security', name: 'Изменение системного времени', meaning: 'Системное время изменено: видны старое и новое значение, процесс и пользователь.', attack: 'Сдвиг часов ломает корреляцию по времени и сроки Kerberos-билетов.', detection: 'Сдвиги больше минуты, источник не w32time/NTP; массовые 4616 на хостах.', mitre: ['T1070'], severity: 'medium' },

{ id: 4624, channel: 'Security', name: 'Успешный вход в систему', meaning: 'Ключевое событие входа. Важны Logon Type, TargetUserName, IpAddress, ProcessName, Authentication Package, ElevatedToken.', attack: 'Подтверждает использование захваченной учётки: Type 3 — lateral movement, Type 9 с NewCredentials — `runas /netonly`, Type 10 — RDP.', detection: 'Новые IP, нестандартные часы, Type 3 на серверы вне списка, расхождение Hostname и рабочей станции пользователя.', mitre: ['T1078'], severity: 'low' },

{ id: 4625, channel: 'Security', name: 'Неудачная попытка входа', meaning: 'Отказ входа. SubStatus раскрывает причину: 0xC0000064 — пользователя нет, 0xC000006A — неверный пароль, 0xC0000072 — отключён, 0xC0000234 — заблокирован.', attack: 'Брут-форс и password spraying: серии отказов с одного IP по многим учёткам.', detection: 'Порог отказов на аккаунт и IP, распределение по SubStatus, паттерн 4625 → 4624 после успеха.', mitre: ['T1110'], severity: 'medium' },

{ id: 4634, channel: 'Security', name: 'Завершение сеанса', meaning: 'Сеанс завершён; вместе с 4624 по Session ID даёт длительность сессии и её тип.', detection: 'Аномальная длительность сессий, выходы из сессий, которых не было в 4624.', severity: 'low' },

{ id: 4647, channel: 'Security', name: 'Инициированный пользователем выход', meaning: 'Пользователь сам завершил сеанс (Logoff). Отражает осознанное действие, а не таймаут.', detection: 'Циклы вход-выход за секунды на серверах; выходы без парного входа.', severity: 'low' },

{ id: 4648, channel: 'Security', name: 'Вход с явными учётными данными', meaning: 'Процесс запросил вход под другой учёткой (runas, PsExec с учёткой, подключение дисков). Видны TargetUserName и исходный процесс.', attack: 'Атакующий запускает процессы от захваченных привилегированных учёток; видно, откуда админ-креды выходят из своей среды.', detection: 'TargetUserName — привилегированные учётки из сессий обычных пользователей; новый источник для admin-аккаунта.', mitre: ['T1078'], severity: 'medium' },

{ id: 4657, channel: 'Security', name: 'Изменение значения реестра', meaning: 'Изменено значение ключа реестра (требует аудита Registry SACL). Показывает старое и новое значение.', attack: 'Включение WDigest, правка автозапуска, отключение защиты через политики.', detection: 'Изменения в Run-ключах, в `HKLM\\SYSTEM\\CurrentControlSet\\Control\\LSA`, в политиках Defender вне изменений ПО.', mitre: ['T1112'], severity: 'medium' },

{ id: 4662, channel: 'Security', name: 'Операция со службой каталогов', meaning: 'Доступ к объекту AD. Важны ObjectName, Operation и GUID свойств: GUID репликации {1131f6aa-...} и {1131f6ad-...} означает запрос репликации.', attack: 'DCSync запрашивает репликацию хэшей под учёткой, получившей право DS-Replication-Get-Changes-All.', detection: '4662 с GUID репликации от пользователей, не являющихся контроллерами домена; массовые 4662 на объекты пользователей (сбор BloodHound).', mitre: ['T1003.006'], severity: 'high' },

{ id: 4663, channel: 'Security', name: 'Доступ к объекту файловой системы', meaning: 'Срабатывает при обращении к файлу с настроенным SACL. Поля AccessList, AccessMask, ObjectName, ProcessName.', attack: 'Чтение чувствительных файлов: кусты реестра SAM/SYSTEM, базы данных, каталоги с секретами.', detection: 'Доступ к `%SystemRoot%\\System32\\config` и файлам с секретами из нетипичных процессов; массовое чтение каталогов.', mitre: ['T1005'], severity: 'medium' },

{ id: 4664, channel: 'Security', name: 'Создание жёсткой ссылки', meaning: 'Попытка создать жёсткую ссылку на файл. Редкое событие в пользовательской среде.', attack: 'Обход фильтров доступа и закрепление через ссылки на защищённые файлы.', detection: '4664 вне установщиков ПО; ссылки на системные каталоги и файлы защиты.', mitre: ['T1222'], severity: 'medium' },

{ id: 4670, channel: 'Security', name: 'Изменение разрешений на объект', meaning: 'Смена DACL файла, ключа реестра или объекта AD. В теле старый и новый SDDL.', attack: 'Назначение себе полного доступа к данным или скрытие следов правкой SACL.', detection: 'Изменения DACL на критичных путях и объектах из нетехнических процессов.', mitre: ['T1222'], severity: 'medium' },

{ id: 4672, channel: 'Security', name: 'Назначение специальных привилегий при входе', meaning: 'При входе назначены чувствительные привилегии; список в поле PrivilegeList (SeDebug, SeBackup, SeLoadDriver и др.).', attack: 'Подтверждает работу под привилегированной учёткой; SeDebugPrivilege — предвестник дампа LSASS.', detection: 'Входы с SeDebugPrivilege и SeLoadDriverPrivilege от учёток вне списка администраторов инфраструктуры.', mitre: ['T1078'], severity: 'medium' },

{ id: 4673, channel: 'Security', name: 'Вызов чувствительной привилегии', meaning: 'Процесс использовал чувствительную привилегию (например, SeDebugPrivilege). Аудит Sensitive Privilege Use шумный, включать адресно.', detection: 'Связка с Sysmon 10: открытие LSASS процессом, у которого только что была использована привилегия.', mitre: ['T1548'], severity: 'medium' },

{ id: 4674, channel: 'Security', name: 'Попытка установки чувствительной привилегии службе', meaning: 'Служба попыталась получить чувствительную привилегию. Редкое событие, всегда значимое.', detection: 'Появление SeDebugPrivilege или SeTcbPrivilege у служб вне ожидаемого ПО.', mitre: ['T1548'], severity: 'medium' },

{ id: 4688, channel: 'Security', name: 'Создание нового процесса', meaning: 'Основная телеметрия процессов. При включённом аудите командной строки содержит CommandLine и Creator Process Name.', attack: 'Атакующего выдают цепочки процессов: office → wscript/powershell → net.exe; запуск из temp и AppData.', detection: 'Аномальные связи родитель-потомок, команды с -enc, запуск двоичных файлов из пользовательских каталогов.', mitre: ['T1059'], severity: 'high' },

{ id: 4689, channel: 'Security', name: 'Завершение процесса', meaning: 'Процесс завершён; поле ProcessId и ProcessName. Нужен для восстановления времени жизни процесса.', detection: 'Завершение сразу после создания файла или сетевого подключения — одноразовые стейджеры.', severity: 'low' },

{ id: 4692, channel: 'Security', name: 'Резервное копирование ключа DPAPI', meaning: 'Попытка резервного копирования мастер-ключа защиты данных. Нормально при первом использовании DPAPI, иначе подозрительно.', attack: 'Для расшифровки сохранённых паролей браузеров и Credential Manager нужен мастер-ключ DPAPI.', detection: '4692 вне входа пользователя и первого запуска приложений; связка с 5379 и 5058.', mitre: ['T1555'], severity: 'medium' },

{ id: 4697, channel: 'Security', name: 'Установка системной службы', meaning: 'В системе установлена служба: ServiceName, FileName, AccountName.', attack: 'PsExec и почти все инструменты lateral movement создают службу на целевом хосте.', detection: 'Службы с путями в temp, случайными именами, запуском от SYSTEM; пары 4697 → 7045.', mitre: ['T1543.003'], severity: 'high' },

{ id: 4698, channel: 'Security', name: 'Создание запланированной задачи', meaning: 'Создана задача планировщика; XML определения пишется в поле Content.', attack: 'Классика закрепления: задача с правами SYSTEM или HighestAvailable на перезапуск стейджера.', detection: 'Действия из temp, аргументы с -enc, создание вне рабочих часов и процессов IT.', mitre: ['T1053.005'], severity: 'high' },

{ id: 4699, channel: 'Security', name: 'Удаление запланированной задачи', meaning: 'Задача удалена; имя в поле Task Name.', attack: 'Одноразовые задачи удаляются сразу после выполнения для сокрытия.', detection: 'Удаление задач, созданных незадолго до этого; серии удалений одним субъектом.', mitre: ['T1053.006'], severity: 'medium' },

{ id: 4700, channel: 'Security', name: 'Запланированная задача включена', meaning: 'Задача планировщика включена (Enabled). Показывает активацию ранее отключённого механизма.', detection: 'Включение задач, отключённых администраторами; включение вне процессов сопровождения.', mitre: ['T1053.005'], severity: 'medium' },

{ id: 4702, channel: 'Security', name: 'Запланированная задача обновлена', meaning: 'Изменено определение задачи; новый XML в поле Content.', attack: 'Тихая подмена действия у существующей легитимной задачи — обход детекта на 4698.', detection: 'Сравнение XML: новые Action и Trigger, смена пользователя, запуск от SYSTEM.', mitre: ['T1053.005'], severity: 'high' },

{ id: 4704, channel: 'Security', name: 'Назначение права пользователя', meaning: 'Учётной записи назначено право (SeDebugPrivilege, SeRemoteInteractiveLogonRight и др.).', attack: 'Выдача себе прав отладки или удалённого входа для развития атаки.', detection: 'Назначение прав нетехническим учёткам; изменения вне change-window.', mitre: ['T1098'], severity: 'medium' },

{ id: 4706, channel: 'Security', name: 'Создано доверие с доменом', meaning: 'Создано доверие к другому домену или лесу; видны имя домена и его SID.', attack: 'Закрепление в AD через создание доверия для тихого доступа между лесами.', detection: 'Любое создание доверия вне проектов миграции — немедленное расследование.', mitre: ['T1484.002'], severity: 'high' },

{ id: 4717, channel: 'Security', name: 'Предоставление права входа учётной записи', meaning: 'Аккаунту выдано право входа в систему (Logon Rights).', detection: 'Выдача прав входа нетипичным учёткам; изменения вне согласованных процессов.', mitre: ['T1098'], severity: 'medium' },

{ id: 4719, channel: 'Security', name: 'Изменение политики аудита', meaning: 'Изменены настройки аудита: категории включены или выключены. Видны новые значения.', attack: 'Отключение аудита Process Creation или Logon перед основными действиями.', detection: 'Изменения вне согласованных изменений GPO; связка с 1102 и 104.', mitre: ['T1562.002'], severity: 'high' },

{ id: 4720, channel: 'Security', name: 'Создание учётной записи пользователя', meaning: 'Создан пользователь (TargetUserName, SID). Базовый артефакт закрепления.', attack: 'Создание скрытых учёток, в том числе со знаком доллара в имени, с добавлением в группы.', detection: 'Создание вне IT-процессов; имена с $; немедленное добавление в Administrators.', mitre: ['T1136.001'], severity: 'high' },

{ id: 4722, channel: 'Security', name: 'Включение учётной записи', meaning: 'Отключённая учётная запись снова активирована.', attack: 'Реактивация забытых учёток под легитимным SID, не вызывая подозрений новых записей.', detection: 'Включение давно отключённых учёток, особенно сервисных.', mitre: ['T1136'], severity: 'medium' },

{ id: 4724, channel: 'Security', name: 'Сброс пароля учётной записи', meaning: 'Пароль сброшен; Subject — кто сбросил, TargetUserName — чей пароль.', attack: 'Захват учёток сервисов и администраторов через сброс после эскалации.', detection: 'Сброс привилегированных и сервисных учёток вне IT-процесса; серии сбросов одним субъектом.', mitre: ['T1098'], severity: 'medium' },

{ id: 4726, channel: 'Security', name: 'Удаление учётной записи', meaning: 'Пользователь удалён; фиксируются имя и SID. Удаление ломает видимость учётных действий.', attack: 'Удаление созданной злоумышленником учётки или следа активности легитимного пользователя.', detection: 'Массовые удаления, удаление админ-аккаунтов, пары 4720 → 4726 за короткое время.', mitre: ['T1531'], severity: 'high' },

{ id: 4728, channel: 'Security', name: 'Добавление в глобальную группу безопасности', meaning: 'Учётка добавлена в глобальную группу; критично для Domain Admins и доменных групп.', attack: 'Добавление в Domain Admins — мгновенная эскалация в домене.', detection: 'Изменения привилегированных групп вне процесса согласования; проверять Subject.', mitre: ['T1078.002'], severity: 'high' },

{ id: 4732, channel: 'Security', name: 'Добавление в локальную группу', meaning: 'Член добавлен в локальную группу: Administrators, Remote Desktop Users и другие.', attack: 'Добавление в локальные Администраторы или группы RDP-доступа на серверах.', detection: 'Изменения групп на серверах вне скриптов сопровождения; неожиданные хосты.', mitre: ['T1078.003'], severity: 'high' },

{ id: 4735, channel: 'Security', name: 'Изменение локальной группы безопасности', meaning: 'Изменена сама группа: переименование, описание, изменение состава.', detection: 'Изменения групп вне процессов управления доступом.', mitre: ['T1078.003'], severity: 'medium' },

{ id: 4738, channel: 'Security', name: 'Изменение учётной записи пользователя', meaning: 'Изменены атрибуты пользователя; перечислены изменённые поля, включая UserAccountControl, SPN и Sid History.', attack: 'Присвоение SPN для Kerberoasting, смена UAC, внедрение Sid History.', detection: 'Изменения SPN, UAC и Sid History вне процессов управления; таргетинг на админ-аккаунты.', mitre: ['T1098'], severity: 'medium' },

{ id: 4740, channel: 'Security', name: 'Блокировка учётной записи', meaning: 'Аккаунт заблокирован политикой из-за превышения числа отказов входа.', attack: 'Побочный эффект брут-форса и спрея; возможен намеренный DoS блокировкой учёток.', detection: 'Массовые 4740 по разным учёткам с одного источника; искать первопричину в 4625 и 4771.', mitre: ['T1110'], severity: 'medium' },

{ id: 4741, channel: 'Security', name: 'Создание учётного объекта компьютера', meaning: 'В AD создан компьютер. Норма при вводе машин в домен.', attack: 'Злоупотребление Machine Account Quota и DCShadow создают компьютерные учётки для атак.', detection: 'Создание компьютеров вне процесса provisioning; массовое создание одним пользователем.', mitre: ['T1136.002'], severity: 'high' },

{ id: 4742, channel: 'Security', name: 'Изменение учётного объекта компьютера', meaning: 'Изменён атрибут компьютерной учётки: SPN, DNS-имя, UserAccountControl, пароль.', attack: 'Смена SPN компьютера для Kerberoasting; подготовка к DCShadow.', detection: 'Изменения SPN и UAC компьютерных объектов вне процессов замены машин.', mitre: ['T1136.002'], severity: 'medium' },

{ id: 4756, channel: 'Security', name: 'Добавление в универсальную группу', meaning: 'Член добавлен в универсальную группу, включая Enterprise Admins.', attack: 'Добавление в Enterprise Admins даёт максимальные права во всём лесу.', detection: 'Любые изменения Enterprise Admins; изменения вне процесса согласования.', mitre: ['T1078.002'], severity: 'high' },

{ id: 4765, channel: 'Security', name: 'Добавление Sid History', meaning: 'В учётную запись добавлен SID History. В чистой среде бывает только при миграции.', attack: 'Инъекция SID администратора даёт его права без знания пароля (Golden SID).', detection: 'Любой 4765 при отсутствии миграций — инцидент; регулярная проверка атрибута sIDHistory.', mitre: ['T1134.005'], severity: 'critical' },

{ id: 4766, channel: 'Security', name: 'Ошибка добавления Sid History', meaning: 'Попытка добавить SID History не удалась. Указывает на саму попытку.', detection: 'Попытки вне миграций сигнализируют о работе с привилегиями в AD.', mitre: ['T1134.005'], severity: 'high' },

{ id: 4768, channel: 'Security', name: 'Запрос билета Kerberos (TGT)', meaning: 'Аутентификация Kerberos на DC. Важно Encryption Type: 0x12 (AES) норма, 0x17 (RC4) — старый клиент или атака. Status 0x18 — pre-auth failed.', attack: 'Password spraying и AS-REP Roasting видны как серии 4768 с RC4 и статусами отказа.', detection: 'Много 4768 с разными именами и Status 0x18 с одного IP; RC4 у новых учёток.', mitre: ['T1110.003', 'T1558.004'], severity: 'medium' },

{ id: 4769, channel: 'Security', name: 'Запрос сервисного билета Kerberos (TGS)', meaning: 'Запрос TGS к сервису: ServiceName, Ticket Encryption Type, Status. RC4 (0x17) на SPN с доступным AES — признак Kerberoasting.', attack: 'Kerberoasting: массовые TGS-запросы к SPN сервисных учёток с последующим офлайн-брутфорсом.', detection: 'Много 4769 с 0x17 от одного пользователя за короткое время; запросы к нестандартным SPN.', mitre: ['T1558.003'], severity: 'high' },

{ id: 4770, channel: 'Security', name: 'Запрос сервисного билета Kerberos (вариант)', meaning: 'Вариант события запроса TGS, фиксируемый при определённых типах запросов. Поля аналогичны 4769.', detection: 'Анализировать вместе с 4769; серии и аномальные шифры оцениваются той же логикой.', mitre: ['T1558.003'], severity: 'medium' },

{ id: 4771, channel: 'Security', name: 'Ошибка предварительной аутентификации Kerberos', meaning: 'Kerberos pre-authentication failed. Status 0x18 — неверный пароль, 0x17 — ключ истёк, 0x25 — рассинхрон времени.', attack: 'Password spraying: один IP, много разных TargetUserName со статусом 0x18.', detection: 'Серии 4771 с 0x18 по многим учёткам; всплески вслед за 4768 с RC4.', mitre: ['T1110.003'], severity: 'high' },

{ id: 4776, channel: 'Security', name: 'Проверка учётных данных NTLM', meaning: 'DC проверил учётные данные через NTLM. Позволяет видеть использование NTLM в домене и его источники.', attack: 'Pass-the-Hash и брут-форс через NTLM дают аномалии в 4776.', detection: 'Всплески отказов с одного источника; NTLM там, где должен быть Kerberos.', mitre: ['T1110'], severity: 'medium' },

{ id: 4778, channel: 'Security', name: 'Переподключение сеанса', meaning: 'Сеанс восстановлен после отключения; видны Source IP и имя учётной записи.', attack: 'Атакующий, работая через RDP, даёт переподключения из новых подсетей.', detection: 'Переподключения из новых сетей и в нестандартные часы.', mitre: ['T1021.001'], severity: 'medium' },

{ id: 4779, channel: 'Security', name: 'Отключение сеанса', meaning: 'Сеанс отключён; фиксирует инициатора и IP. Дополняет картину RDP-активности.', detection: 'Отключения сразу после подключений из внешних сетей; короткие сессии.', mitre: ['T1021.001'], severity: 'low' },

{ id: 4781, channel: 'Security', name: 'Переименование учётной записи', meaning: 'Аккаунт переименован: Old Name и New Name. Без заявки — редкое событие.', attack: 'Маскировка учётки под сервисную (суффикс $, имитация svc-имён).', detection: 'Переименования с появлением $ и имитацией сервисных имён; сразу после создания учётки.', mitre: ['T1036'], severity: 'medium' },

{ id: 4793, channel: 'Security', name: 'Вызов API брандмауэра', meaning: 'Процесс вызвал API Windows Firewall для запроса или модификации настроек.', attack: 'Программное открытие портов для бэкдора через `netsh advfirewall` или прямые вызовы API.', detection: 'Вызовы из скриптовых интерпретаторов; связка с 4946.', severity: 'low' },

{ id: 4820, channel: 'Security', name: 'Блокирование рабочей станции', meaning: 'Событие категории Logon/Logoff, связанное с состоянием сеанса рабочей станции (блокировка). Используется для хронологии активности пользователя.', detection: 'Корреляция с 4778/4779; активность в сеансах вне рабочего графика.', severity: 'low' },

{ id: 4826, channel: 'Security', name: 'Загрузка конфигурации загрузки (BCD)', meaning: 'При загрузке считаны данные Boot Configuration Data. Отражает загрузочные параметры системы.', attack: 'Изменение BCD для отключения проверок целостности и установки bootkit.', detection: 'Расхождение с эталоном; параметры testsigning и bootstatuspolicy вне изменений поддержки.', mitre: ['T1542'], severity: 'medium' },

{ id: 4904, channel: 'Security', name: 'Регистрация источника событий безопасности', meaning: 'Попытка зарегистрировать источник событий безопасности. В чистой среде почти не встречается.', attack: 'Инструменты обхода журналов регистрируют собственные источники для скрытой записи и подмены телеметрии.', detection: 'Любое 4904 вне установки ПО; смотреть процесс-инициатор.', mitre: ['T1562.002'], severity: 'high' },

{ id: 4907, channel: 'Security', name: 'Изменение параметров аудита объекта', meaning: 'Изменены настройки аудита (SACL) конкретного объекта.', attack: 'Снятие SACL с объекта перед доступом к нему, чтобы не оставить 4663.', detection: 'Изменения аудита на чувствительных объектах; паттерн 4907 → доступ → возврат SACL.', mitre: ['T1562.002'], severity: 'high' },

{ id: 4946, channel: 'Security', name: 'Добавление правила брандмауэра', meaning: 'Создано новое правило Windows Firewall: RuleName, Action, Directions, Protocols.', attack: 'Открытие портов для C2 или отключение блокировки через собственное правило.', detection: 'Правила Any-Any, добавление из скриптовых процессов, изменения вне change-window.', mitre: ['T1562.004'], severity: 'high' },

{ id: 4964, channel: 'Security', name: 'Вход члена специальной группы', meaning: 'При входе назначены группы из списка Special Groups; фиксируется членство на момент входа.', detection: 'Требует настройки списка Special Groups в аудите; полезен для мониторинга админ-аккаунтов.', severity: 'low' },

{ id: 4985, channel: 'Security', name: 'Изменение состояния транзакции', meaning: 'Изменено состояние NTFS-транзакции. Шумное событие, включать адресно на целевых объектах.', detection: 'Транзакции в среде, где их не должно быть; привязка к чувствительным файлам.', severity: 'low' },

{ id: 5058, channel: 'Security', name: 'Файловая операция с ключом', meaning: 'Операция с файлом ключа шифрования: KeyName, KeyFilePath, Operation, Return Code.', attack: 'Экспорт ключей сертификатов и машинных ключей для расшифровки трафика или подписи кода.', detection: 'Экспорт ключей вне процессов PKI; успешный возврат из нетехнических процессов.', mitre: ['T1555'], severity: 'medium' },

{ id: 5059, channel: 'Security', name: 'Миграция ключа', meaning: 'Ключ перенесён между контейнерами или экспортирован из хранилища.', detection: 'Миграции вне замены машин и процедур PKI.', mitre: ['T1555'], severity: 'medium' },

{ id: 5136, channel: 'Security', name: 'Изменение объекта службы каталогов', meaning: 'Изменён атрибут объекта AD: ObjectDN, AttributeName, старое и новое значение. Для ACL — nTSecurityDescriptor.', attack: 'Правки member, nTSecurityDescriptor и gPCFileSysPath дают эскалацию и закрепление в домене.', detection: 'Изменения ACL и членства на критичных объектах вне процессов; новое значение с SID админ-групп.', mitre: ['T1484.001'], severity: 'high' },

{ id: 5137, channel: 'Security', name: 'Создание объекта службы каталогов', meaning: 'Создан объект в AD: ObjectDN и ObjectClass. Требует включённого аудита Directory Service Changes.', detection: 'Создание пользователей, групп и GPO вне процессов provisioning.', mitre: ['T1136.002'], severity: 'medium' },

{ id: 5140, channel: 'Security', name: 'Доступ к сетевому ресурсу', meaning: 'Клиент получил доступ к share: ShareName, SourceAddress, ShareLocalPath.', attack: 'Lateral movement через SMB: копирование файлов в ADMIN$, чтение SYSVOL за паролями GPP.', detection: 'Доступ к ADMIN$ и C$ с неадмин-хостов; чтение SYSVOL пользователями с рабочих станций.', mitre: ['T1021.002'], severity: 'medium' },

{ id: 5141, channel: 'Security', name: 'Проверка доступа к сетевому ресурсу', meaning: 'Предварительная проверка, может ли клиент получить требуемый доступ к share. Дополняет 5140 и 5145.', detection: 'Массовые проверки шаров с одного хоста — перечисление сетевых ресурсов.', mitre: ['T1021.002'], severity: 'medium' },

{ id: 5144, channel: 'Security', name: 'Удаление сетевого ресурса', meaning: 'Сетевой ресурс удалён. В норме только при обслуживании сервера.', attack: 'Удаление временных и admin-шаров после эксфильтрации данных.', detection: 'Удаления ресурсов вне процессов сопровождения; пары 5142/5143 → 5144.', severity: 'medium' },

{ id: 5145, channel: 'Security', name: 'Детальная проверка доступа к share', meaning: 'Проверка доступа к сетевому ресурсу с AccessList и Relative Target Name; срабатывает даже при отказе. Главный источник для SMB-лаза.', attack: 'Перечисление шаров и выкачивание файлов через ADMIN$, SYSVOL и файловые ресурсы.', detection: 'Массовые запросы с одного хоста, доступ к ADMIN$ из неадмин-процессов, редкие Relative Target Name.', mitre: ['T1021.002'], severity: 'medium' },

{ id: 5379, channel: 'Security', name: 'Чтение учётных данных из Credential Manager', meaning: 'Учётные данные прочитаны из Credential Manager, в том числе через DPAPI браузерами. Поля TargetName и Count.', attack: 'Кража сохранённых паролей из профилей браузеров и Credential Manager.', detection: 'Массовые 5379 из нетипичных процессов (PowerShell, COM-хосты); связка с 4692 и 5058.', mitre: ['T1555.004'], severity: 'high' },

{ id: 5447, channel: 'Security', name: 'Изменение фильтра Windows Filtering Platform', meaning: 'Фильтр WFP добавлен или изменён — влияет на сетевую фильтрацию ниже правил Firewall.', attack: 'Модификация WFP для скрытия трафика или перенаправления соединений.', detection: 'Изменения вне сетевых решений (EDR, VPN, DLP); смотреть процесс-инициатор.', mitre: ['T1562.004'], severity: 'medium' },

{ id: 5478, channel: 'Security', name: 'IPsec: успешное согласование', meaning: 'Успешное согласование IPsec Main Mode и Quick Mode. Значимо для контроля защищённых каналов между узлами.', detection: 'Новые согласования с неизвестных узлов.', severity: 'low' },

{ id: 5479, channel: 'Security', name: 'Событие подсистемы IPsec', meaning: 'Событие службы IPsec: состояние и результат согласований. Полезно при расследовании защищённых каналов.', detection: 'Остановки службы или массовые отказы согласования вне сетевых работ.', severity: 'low' },

// --- Sysmon (29) ---

{ id: 1, channel: 'Sysmon', name: 'Создание процесса', meaning: 'Запуск процесса с полным набором полей: Image, CommandLine, ParentImage, User, Hashes, IntegrityLevel, LogonId. База для анализа цепочек исполнения.', attack: 'Здесь первым видны стейджеры, lolbins, инлайн-команды и запуск из сетевых путей.', detection: 'Родители, не характерные для потомка (word → cmd), пути из temp, аргументы с -enc, хэши вне каталога ПО.', mitre: ['T1059'], severity: 'high' },

{ id: 2, channel: 'Sysmon', name: 'Изменение времени создания файла', meaning: 'Процесс изменил timestamp файла (timestomp); Image указывает виновника.', attack: 'Маскировка бинаря под старый системный файл, ломает timeline-форензику.', detection: 'Изменения времени вне установщиков и антивирусных сканов; Image из пользовательских путей.', mitre: ['T1070.006'], severity: 'high' },

{ id: 3, channel: 'Sysmon', name: 'Сетевое подключение', meaning: 'TCP/UDP-соединение процесса: SourceIp/Port, DestinationIp/Port, Initiated. DNS-имён здесь нет — для этого есть ID 22.', attack: 'C2-каналы, эксфильтрация, внутреннее сканирование сети.', detection: 'Новые ASN и гео, соединения из процессов temp, скан-паттерны по портам.', mitre: ['T1071'], severity: 'medium' },

{ id: 4, channel: 'Sysmon', name: 'Изменение состояния службы Sysmon', meaning: 'Служба Sysmon запущена, остановлена или изменена. Остановка означает потерю телеметрии.', attack: 'Отключение Sysmon перед разрушительными действиями; требует прав администратора.', detection: 'Событие со State Stopped вне обслуживания; пары с 16 (смена конфига).', mitre: ['T1562.002'], severity: 'high' },

{ id: 5, channel: 'Sysmon', name: 'Завершение процесса', meaning: 'Процесс завершён. Вместе с 1 даёт точное время жизни процесса.', detection: 'Быстрое завершение после подозрительного запуска или сетевого соединения.', severity: 'low' },

{ id: 6, channel: 'Sysmon', name: 'Загрузка драйвера', meaning: 'В ядро загружен драйвер: ImageLoaded, Hashes, Signature, Signed.', attack: 'BYOVD: подгрузка уязвимого подписанного драйвера для выгрузки или слепки EDR.', detection: 'Драйверы из temp и Downloads, известные уязвимые хэши, отсутствие WHQL-подписи.', mitre: ['T1014'], severity: 'high' },

{ id: 7, channel: 'Sysmon', name: 'Загрузка образа (DLL)', meaning: 'Загружена DLL в процесс: ImageLoaded, Hashes, Signature, Company.', attack: 'DLL side-loading через легитимные подписанные приложения; подмена системных имён.', detection: 'DLL из пользовательских путей в системных процессах; совпадение имени с системными DLL не из System32.', mitre: ['T1574.002'], severity: 'high' },

{ id: 8, channel: 'Sysmon', name: 'CreateRemoteThread', meaning: 'Процесс создал поток в чужом процессе: StartModule, StartAddress, SourceImage, TargetImage.', attack: 'Инъекция в LSASS или explorer.exe для кражи токенов и обхода контроля.', detection: 'Инъекции в lsass.exe и csrss.exe; StartAddress вне известных модулей; SourceImage из temp.', mitre: ['T1055'], severity: 'high' },

{ id: 9, channel: 'Sysmon', name: 'RawAccessRead', meaning: 'Процесс читал устройство напрямую в обход файловой системы (например, `\\.\C:`).', attack: 'Прямое чтение диска для снятия SAM и NTDS без обращения к файлам.', detection: 'Raw-доступ к системным томам вне утилит резервного копирования.', mitre: ['T1003'], severity: 'high' },

{ id: 10, channel: 'Sysmon', name: 'Доступ к процессу (ProcessAccess)', meaning: 'Процесс открыл другой процесс: GrantedAccess, CallTrace, SourceImage, TargetImage.', attack: 'Открытие lsass.exe с правами 0x1010 — типовой дамп паролей (mimikatz-паттерн).', detection: 'GrantedAccess 0x1010 и 0x1FFFFF к LSASS из посторонних процессов; CallTrace с модулями вне KnownDLLs.', mitre: ['T1055', 'T1003'], severity: 'high' },

{ id: 11, channel: 'Sysmon', name: 'Создание файла', meaning: 'Файл создан или перезаписан: TargetFilename, CreationUtcTime, Image.', attack: 'Дропперы и стейджеры создают скрипты, библиотеки и исполняемые файлы.', detection: 'Создание .exe, .ps1, .hta в temp, AppData и ProgramData скриптовыми процессами.', mitre: ['T1105'], severity: 'medium' },

{ id: 12, channel: 'Sysmon', name: 'Реестр: создание и удаление объекта', meaning: 'Создан или удалён ключ либо значение реестра: EventType, TargetObject.', attack: 'Создание ключей автозапуска, удаление следов присутствия.', detection: 'Операции в Run, Services, Winlogon и shell-расширениях из нетехнических процессов.', mitre: ['T1112'], severity: 'medium' },

{ id: 13, channel: 'Sysmon', name: 'Реестр: установка значения', meaning: 'Задано значение реестра; Details содержит данные. Самый информативный из RegistryEvent.', attack: 'Включение WDigest, DisableAntiSpyware, правка ключей закрепления.', detection: 'Запись в autorun-ключи, политики Defender, настройки LSA; данные с URL и путями.', mitre: ['T1112'], severity: 'high' },

{ id: 14, channel: 'Sysmon', name: 'Реестр: переименование', meaning: 'Переименован ключ или значение реестра.', detection: 'Переименования в чувствительных ветках реестра.', mitre: ['T1112'], severity: 'medium' },

{ id: 15, channel: 'Sysmon', name: 'Создание файла с альтернативным потоком', meaning: 'Создан файл с ADS; Sysmon считает хэши потоков. Типовой маркер — Zone.Identifier (Mark of the Web).', attack: 'Сокрытие стейджеров в альтернативных потоках.', detection: 'ADS вне Zone.Identifier; исполняемые данные в потоках текстовых файлов.', mitre: ['T1564.004'], severity: 'medium' },

{ id: 16, channel: 'Sysmon', name: 'Изменение конфигурации Sysmon', meaning: 'Загружена новая конфигурация Sysmon. Позволяет проверить, не сузил ли кто-то покрытие телеметрии.', attack: 'Замена конфига на урезанный снижает видимость атак; требует прав администратора.', detection: 'Изменения вне согласованных работ; сверка хэша конфига с эталоном.', mitre: ['T1562.002'], severity: 'high' },

{ id: 17, channel: 'Sysmon', name: 'Создание именованного канала', meaning: 'Процесс создал named pipe: PipeName, Image. Каналы — частый механизм C2 и IPC.', attack: 'Cobalt Strike SMB Beacon и инструменты lateral movement создают каналы со случайными именами.', detection: 'Каналы со случайными именами; создание из офисных и скриптовых процессов.', mitre: ['T1071'], severity: 'medium' },

{ id: 18, channel: 'Sysmon', name: 'Подключение к именованному каналу', meaning: 'Процесс подключился к named pipe; сетевой вариант означает межмашинное взаимодействие.', attack: 'Подключение к пайпу бэкдора; передача задач через каналы.', detection: 'Подключения к нестандартным каналам, в том числе с удалённых хостов; пары с 17.', mitre: ['T1071'], severity: 'medium' },

{ id: 19, channel: 'Sysmon', name: 'WMI: регистрация фильтра событий', meaning: 'Зарегистрирован WMI event filter: EventNamespace, Query. Основа WMI-закрепления.', attack: 'Персистентность через связку __EventFilter и Consumer переживает перезагрузку.', detection: 'Фильтры с нестандартными namespace и запросами; автор вне администраторов инфраструктуры.', mitre: ['T1546.003'], severity: 'high' },

{ id: 20, channel: 'Sysmon', name: 'WMI: активность фильтра', meaning: 'Сработал WMI event filter: видно, что триггер выполнился.', detection: 'Активация фильтров вне известных задач мониторинга.', mitre: ['T1546.003'], severity: 'medium' },

{ id: 21, channel: 'Sysmon', name: 'WMI: запись потребителя', meaning: 'Создан или изменён WMI event consumer, включая CommandLine и Name.', attack: 'CommandLineEventConsumer с полезной нагрузкой — классическая реализация T1546.003.', detection: 'Новые consumers с командами и скриптами; сопоставление с 19 и 20.', mitre: ['T1546.003'], severity: 'high' },

{ id: 22, channel: 'Sysmon', name: 'DNS-запрос', meaning: 'Процесс выполнил DNS-запрос: QueryName, QueryResults. Результаты не гарантируют факт связи домена с IP (кэш).', attack: 'C2 через DNS и DNS-tunneling, разведка инфраструктуры.', detection: 'Длинные случайные домены, высокая частота запросов, серии NXDOMAIN, TXT-запросы из системных процессов.', mitre: ['T1071.004'], severity: 'medium' },

{ id: 23, channel: 'Sysmon', name: 'Удаление файла (с архивом)', meaning: 'Файл удалён, и Sysmon сохранил его копию с хэшем в каталог архива. Главный шанс восстановить удалённое.', attack: 'Затирание стейджеров и артефактов после действий.', detection: 'Удаление исполняемых и скриптовых файлов из temp; удаление журналов и конфигов средств защиты.', mitre: ['T1070.004'], severity: 'high' },

{ id: 25, channel: 'Sysmon', name: 'Подмена процесса (ProcessTampering)', meaning: 'Образ процесса изменён в памяти или удалён — прямая телеметрия hollowing и инъекций.', attack: 'Process hollowing: подмена образа у svchost-подобного процесса для маскировки.', detection: 'Любое событие 25 — высокий приоритет; корреляция с 8 и 10.', mitre: ['T1055.012'], severity: 'high' },

{ id: 26, channel: 'Sysmon', name: 'Обнаружено удаление файла', meaning: 'Файл помечен к удалению, но без сохранения копии (детект без архива). Дополняет 23.', detection: 'Аналогично 23; использовать, где архивация отключена.', mitre: ['T1070.004'], severity: 'medium' },

{ id: 27, channel: 'Sysmon', name: 'Блокировка исполняемого файла', meaning: 'Sysmon с правилами FileBlocking запретил создание исполняемого файла (с версии 15.0).', attack: 'Попытка дропа бинаря прервана — атакующий ищет обход.', detection: 'Срабатывания показывают активный дроп: процесс, путь, хэш.', mitre: ['T1105'], severity: 'medium' },

{ id: 28, channel: 'Sysmon', name: 'Блокировка шреддинга файла', meaning: 'Sysmon запретил многократную перезапись файла (анти-форензика).', attack: 'Wipe-инструменты затирают файлы перед уходом с хоста.', detection: 'Любое срабатывание — анти-форензика в действии.', mitre: ['T1070.004'], severity: 'medium' },

{ id: 29, channel: 'Sysmon', name: 'Обнаружен исполняемый файл', meaning: 'Создан файл, распознанный как исполняемый по содержимому, даже с подменённым расширением.', attack: 'Дроп бинаря с расширением .txt или .log под видом данных.', detection: 'Пути вне зоны установки ПО; связка с 11 и 1.', mitre: ['T1105'], severity: 'medium' },

{ id: 255, channel: 'Sysmon', name: 'Ошибка Sysmon', meaning: 'Внутренняя ошибка Sysmon: нехватка ресурсов, проблемы драйвера или конфигурации.', detection: 'Всплеск 255 при резком росте активности или попытках тампера; риск потери телеметрии.', severity: 'low' },

// --- PowerShell (8) ---

{ id: 400, channel: 'PowerShell', name: 'Запуск движка PowerShell (старый журнал)', meaning: 'В канале Windows PowerShell движок перешёл в состояние Available; видны версия и хост.', attack: 'Downgrade до v2 отключает 4104; версия видна в теле события.', detection: 'EngineVersion 2.0 на современных хостах; запуски powershell.exe вне рабочих сценариев.', mitre: ['T1059.001'], severity: 'medium' },

{ id: 600, channel: 'PowerShell', name: 'Смена состояния движка и провайдера', meaning: 'Запуск или остановка движка и провайдеров PowerShell. Дополняет 400.', detection: 'Остановки вне задач; провайдеры из нетипичных модулей.', mitre: ['T1059.001'], severity: 'low' },

{ id: 800, channel: 'PowerShell', name: 'Выполнение конвейера (старый формат)', meaning: 'Подробности выполнения в legacy-формате; для полноты требует включённого Module Logging.', detection: 'Команды Invoke-Expression и encoded-запуски при отсутствии 4104.', mitre: ['T1059.001'], severity: 'medium' },

{ id: 4100, channel: 'PowerShell', name: 'Ошибка выполнения PowerShell', meaning: 'Ошибка движка со стеком вызовов и текстом скрипта. Полезна для разбора сбойных скриптов атакующего.', detection: 'Ошибки из путей `C:\\Users\\Public` и temp; стек с именами известных инструментов.', mitre: ['T1059.001'], severity: 'medium' },

{ id: 4103, channel: 'PowerShell', name: 'Логирование модулей', meaning: 'Детали вызовов модулей (требует Module Logging в политике). Пишет параметры вызовов команд.', detection: 'Вызовы в стиле Invoke-Obfuscation, аномальные аргументы к штатным модулям.', mitre: ['T1059.001'], severity: 'medium' },

{ id: 4104, channel: 'PowerShell', name: 'Логирование скрипт-блоков', meaning: 'Запись компилируемых скрипт-блоков: код пишется как есть, включая расшифрованный после обфускации; длинные блоки дробятся (MessageNumber, MessageTotal).', attack: 'Обфускация не спасает: после компиляции блок логируется в чистом виде.', detection: 'Фрагменты base64, IEX, DownloadString; MessageTotal больше 1; стоп-слова bypass и FromBase64String.', mitre: ['T1059.001'], severity: 'high' },

{ id: 4105, channel: 'PowerShell', name: 'Начата запись Transcription', meaning: 'Transcription запущена; указан путь к файлу транскрипта. Сессия записывается построчно.', detection: 'Запуски transcription вне политики; пути к файлам в temp.', mitre: ['T1059.001'], severity: 'low' },

{ id: 4106, channel: 'PowerShell', name: 'Остановка или сбой Transcription', meaning: 'Transcription остановлена или запись не удалась (место, права).', detection: 'Внезапные остановки — возможная попытка скрыть дальнейшие команды.', mitre: ['T1059.001'], severity: 'low' },

// --- System (10) ---

{ id: 104, channel: 'System', name: 'Очистка системного журнала', meaning: 'Канал System очищен; фиксируется источник очистки.', attack: 'Стирание системной истории при затирании следов.', detection: 'Очистка вне регламента; связка с Security 1102.', mitre: ['T1070.001'], severity: 'high' },

{ id: 1074, channel: 'System', name: 'Инициировано выключение или перезагрузка', meaning: 'Видно, какой процесс и пользователь инициировал shutdown или restart и по какой причине.', attack: 'Перезагрузка для выгрузки из памяти средств защиты или применения изменений в системе.', detection: 'Выключения из нетипичных процессов и вне окон патчинга.', severity: 'low' },

{ id: 6005, channel: 'System', name: 'Служба журнала событий запущена', meaning: 'EventLog service стартовала, обычно при загрузке системы.', detection: 'Частые рестарты службы вне обслуживания.', severity: 'low' },

{ id: 6006, channel: 'System', name: 'Служба журнала событий остановлена', meaning: 'EventLog service корректно остановлена; в норме только при выключении машины.', attack: 'Заморозка логирования без очистки журналов.', detection: 'Остановка при живой системе — тампер телеметрии.', mitre: ['T1562.002'], severity: 'high' },

{ id: 6008, channel: 'System', name: 'Некорректное завершение работы', meaning: 'Предыдущее выключение было неожиданным: сбой питания или жёсткое прерывание. Маркер потери логов.', detection: 'Частые 6008 на узлах со средствами защиты — возможный hard-kill для обхода контроля.', severity: 'medium' },

{ id: 7031, channel: 'System', name: 'Аварийное завершение службы', meaning: 'Служба упала с ошибкой; указано действие восстановления.', detection: 'Падение служб антивируса и EDR — тампер или проблемы стабильности.', severity: 'medium' },

{ id: 7034, channel: 'System', name: 'Служба завершилась неожиданно', meaning: 'Служба завершилась неожиданно несколько раз; виден счётчик попыток перезапуска.', detection: 'Серии падений защитных служб на одном хосте.', severity: 'medium' },

{ id: 7036, channel: 'System', name: 'Служба запущена или остановлена', meaning: 'Служба вошла в состояние Running или Stopped (ServiceName). Массовое событие, полезно для хронологии.', detection: 'Остановки служб защитного стека вне патч-окон.', severity: 'low' },

{ id: 7040, channel: 'System', name: 'Изменён тип запуска службы', meaning: 'Смена режима старта службы: Auto, Demand, Disabled. В теле старый и новый режим.', attack: 'Перевод служб антивируса и EDR в Disabled для отключения защиты.', detection: 'Изменения защитных служб вне change-window.', mitre: ['T1562.001'], severity: 'high' },

{ id: 7045, channel: 'System', name: 'Установлена новая служба', meaning: 'Новая служба установлена: имя, путь, тип, учётная запись. Классический канал закрепления.', attack: 'PsExec и инструменты закрепления устанавливают службы со случайными именами и путями в temp.', detection: 'Пути из temp и пользовательских каталогов, имя вне каталога ПО, запуск от SYSTEM из %TEMP%.', mitre: ['T1543.003', 'T1569.002'], severity: 'critical' },

// --- AD DS (6) ---

{ id: 5136, channel: 'AD DS', name: 'Изменение объекта AD (атрибут)', meaning: 'Изменён атрибут объекта каталога: ObjectDN, AttributeLDAPDisplayName, старое и новое значение.', attack: 'Правки member и nTSecurityDescriptor на критичных объектах дают эскалацию и закрепление.', detection: 'Изменения ACL и членства вне процессов; новое значение с SID админ-групп.', mitre: ['T1484.001'], severity: 'high' },

{ id: 5137, channel: 'AD DS', name: 'Создание объекта AD', meaning: 'Создан объект каталога: ObjectDN и ObjectClass. Требует аудита Directory Service Changes.', attack: 'Создание пользователей, групп и GPO для закрепления.', detection: 'Создание объектов вне provisioning-процессов.', mitre: ['T1136.002'], severity: 'medium' },

{ id: 5141, channel: 'AD DS', name: 'Удаление объекта AD', meaning: 'Объект каталога удалён: ObjectDN и ObjectClass.', attack: 'Сокрытие следов: удаление созданных атакующим объектов или критичных групп.', detection: 'Удаления вне процессов; удаление GPO и защитных групп.', mitre: ['T1531'], severity: 'medium' },

{ id: 4662, channel: 'AD DS', name: 'Операция со службой каталогов (AD)', meaning: 'Доступ к AD-объекту; для DCSync ищут в Properties GUID репликации DS-Replication-Get-Changes-All.', attack: 'DCSync имитирует репликацию и выкачивает хэши через DRSUAPI.', detection: '4662 с GUID {1131f6aa-...} и {1131f6ad-...} от учёток, не являющихся DC.', mitre: ['T1003.006'], severity: 'critical' },

{ id: 4928, channel: 'AD DS', name: 'Установлен источник репликации AD', meaning: 'Для партиции каталога установлен источник репликации. В норме — только между контроллерами домена.', attack: 'DCShadow регистрирует поддельный DC и «реплицирует» изменённые объекты.', detection: 'Новые источники репликации вне массива DC; синхронно с подозрительными изменениями объектов.', mitre: ['T1207'], severity: 'critical' },

{ id: 4929, channel: 'AD DS', name: 'Удалён источник репликации AD', meaning: 'Источник репликации для партиции удалён. Часто завершает атаку DCShadow.', detection: 'Удаления репликаций вне работ с топологией.', mitre: ['T1207'], severity: 'critical' },

// --- WMI (3) ---

{ id: 5857, channel: 'WMI', name: 'Запуск WMI-провайдера в хост-процессе', meaning: 'Провайдер WMI активирован внутри WmiPrvSE.exe; виден CLSID и хост-процесс.', attack: 'Исполнение команд через WMI (wmiexec) оставляет активации провайдеров.', detection: 'Активации провайдеров вне задач управления; инициаторы вне админ-станций.', mitre: ['T1047'], severity: 'medium' },

{ id: 5860, channel: 'WMI', name: 'Активация и остановка WMI-провайдера', meaning: 'Провайдер WMI стартовал или остановлен; указано имя провайдера.', detection: 'Нестандартные провайдеры, серийные активации в ночные часы.', mitre: ['T1047'], severity: 'low' },

{ id: 5861, channel: 'WMI', name: 'Операция WMI (запрос и подписка)', meaning: 'Выполнена WMI-операция: NamespaceName, Query, ClientProcessId. Видны временные подписки на события.', attack: 'WMI-закрепление создаёт подписки с запросами — это видно в поле Query.', detection: 'Запросы к __InstanceModificationEvent и подобным вне стандартов; клиентские процессы из temp.', mitre: ['T1047', 'T1546.003'], severity: 'medium' },

// --- RDS (4) ---

{ id: 1149, channel: 'RDS', name: 'Инициировано RDP-подключение', meaning: 'Пользователь запросил подключение к удалённому сеансу: Source IP, User, Domain. Самый ранний маркер RDP-входа.', attack: 'Атакующие идут по RDP с компрометированных хостов; исходный IP виден даже за NAT.', detection: 'Новые источники IP, входы сервисных учёток, время вне смены.', mitre: ['T1021.001'], severity: 'high' },

{ id: 21, channel: 'RDS', name: 'Успешный вход в сеанс RDP', meaning: 'Выполнен вход в удалённый сеанс (Session logon succeeded). Дополняет 1149 фактом входа.', detection: 'Входы без 1149 от того же аккаунта — локальное применение учётных данных.', mitre: ['T1021.001'], severity: 'high' },

{ id: 24, channel: 'RDS', name: 'Отключение от сеанса RDP', meaning: 'Сеанс отключён: кто и по какому адресу.', detection: 'Короткие сессии и множественные отключения — разведка терминальных серверов.', mitre: ['T1021.001'], severity: 'low' },

{ id: 25, channel: 'RDS', name: 'Переподключение к сеансу RDP', meaning: 'Повторное подключение к существующему сеансу. Может быть легитимным reconnect или перехватом сессии.', attack: 'Перехват чужой RDP-сессии выглядит как переподключение другим пользователем.', detection: 'Reconnect другим пользователем к чужому Session ID.', mitre: ['T1021.001'], severity: 'medium' },

// --- Defender (6) ---

{ id: 1116, channel: 'Defender', name: 'Обнаружение вредоносного ПО', meaning: 'Defender обнаружил угрозу: имя детекта, путь, PID, хэш. Первичный сигнал защиты.', attack: 'Срабатывания указывают на активный дроп или исполнение вредоноса.', detection: 'Группировка по хосту и пути; повторные срабатывания одного файла — успешные обходы.', severity: 'high' },

{ id: 1117, channel: 'Defender', name: 'Выполнено действие по угрозе', meaning: 'Remediation выполнено: карантин или удаление; виден результат и статус.', attack: 'Циклы обнаружение-удаление-возврат файла показывают настойчивый дроп.', detection: 'Повторяющиеся пары 1116 → 1117 на одном хосте и файле.', severity: 'high' },

{ id: 1121, channel: 'Defender', name: 'Exploit Guard: блокировка эксплойта', meaning: 'Правило ASR или Exploit Protection заблокировало попытку эксплойта: правило, процесс, цель.', attack: 'Попытки техник, покрытых ASR-правилами (Office → дочерний процесс, LSASS-доступ).', detection: 'Частые срабатывания одного процесса; пары процесс-правило.', severity: 'high' },

{ id: 1150, channel: 'Defender', name: 'Действие Defender (статус)', meaning: 'Служба Defender зафиксировала выполнение защитного действия; дополняет 1117.', detection: 'Сопоставлять с 1116, 1117 и телеметрией EDR.', severity: 'medium' },

{ id: 5001, channel: 'Defender', name: 'Защита в реальном времени отключена', meaning: 'Real-time protection выключена. Критическое ослабление защиты хоста.', attack: 'Отключение RTP перед дропом полезной нагрузки.', detection: 'Любое отключение вне обслуживания — инцидент; искать процесс-инициатор.', mitre: ['T1562.001'], severity: 'critical' },

{ id: 5007, channel: 'Defender', name: 'Изменение конфигурации Defender', meaning: 'Изменены настройки защиты: RTP, исключения, политики. Видны старое и новое значение.', attack: 'Добавление exclusions для папок с инструментами атакующего.', detection: 'Новые exclusions и отключение модулей вне change-window.', mitre: ['T1562.001'], severity: 'high' },

// --- AppLocker (6) ---

{ id: 8001, channel: 'AppLocker', name: 'EXE и DLL: заблокировано', meaning: 'Исполнение EXE или DLL заблокировано политикой: путь, хэш, PID, пользователь.', attack: 'Видны попытки запуска несанкционированного инструмента.', detection: 'Пути из temp и почты; повторные попытки с переименованиями файлов.', severity: 'medium' },

{ id: 8002, channel: 'AppLocker', name: 'EXE и DLL: разрешено', meaning: 'Исполнение разрешено политикой. Основа baseline белых списков.', detection: 'Разрешённые исполняемые из неожиданных путей — дыра в правилах.', severity: 'low' },

{ id: 8003, channel: 'AppLocker', name: 'EXE и DLL: режим аудита', meaning: 'Audit mode: политика заблокировала бы запуск, но режим аудита разрешил. Основа тюнинга перед enforce.', detection: 'Собирать статистику путей перед переходом в enforce; смотреть аномальные источники.', severity: 'low' },

{ id: 8004, channel: 'AppLocker', name: 'MSI и Script: заблокировано', meaning: 'Установка MSI или запуск скрипта заблокирован политикой (коллекция MSI and Script).', attack: 'Скрипты — базовая техника стейджинга; блокировки показывают попытки.', detection: 'Заблокированные .ps1, .js, .vbs из temp и почтовых вложений.', severity: 'medium' },

{ id: 8006, channel: 'AppLocker', name: 'MSI и Script: режим аудита', meaning: 'Audit mode для MSI и скриптов: разрешено, но было бы заблокировано в enforce.', detection: 'Оценивать объём срабатываний перед включением enforce.', severity: 'low' },

{ id: 8007, channel: 'AppLocker', name: 'Packaged app: событие политики', meaning: 'Событие коллекции Packaged app (Deployment и Execution) о применении политики к UWP-приложению.', detection: 'Блокировки упакованных приложений вне списка разрешённых.', severity: 'low' },

// --- CodeIntegrity (2) ---

{ id: 3076, channel: 'CodeIntegrity', name: 'Код не прошёл проверку (audit)', meaning: 'Code Integrity в режиме аудита: бинарник или драйвер не прошёл проверку подписи, но был разрешён.', attack: 'Пробы обхода WDAC: тестирование неподписанных инструментов до основной атаки.', detection: 'Появления вне dev-процессов; фиксировать хэши файлов.', severity: 'medium' },

{ id: 3077, channel: 'CodeIntegrity', name: 'Код заблокирован (enforce)', meaning: 'Загрузка или исполнение кода заблокировано Code Integrity: файл не подписан или не в политике.', attack: 'Попытка загрузить неподписанный драйвер или бинарник прерывается (BYOVD-путь).', detection: 'Имя файла и хэш; связка с Sysmon 6 и 7; частые попытки означают подбор обхода.', severity: 'high' },

// --- Firewall (2) ---

{ id: 5156, channel: 'Firewall', name: 'Разрешённое сетевое подключение', meaning: 'Файрвол разрешил соединение: локальные и удалённые адреса и порты, PID, приложение, направление.', attack: 'Каналы C2 при разрешённых по умолчанию исходящих правилах.', detection: 'Фильтровать по RemotePort и ProcessId; новые приложения на 443 и 8080.', severity: 'medium' },

{ id: 5157, channel: 'Firewall', name: 'Заблокированное подключение', meaning: 'Файрвол заблокировал соединение согласно политике.', attack: 'Атакующий пробует порты и пути, запрещённые политикой.', detection: 'Массовые блокировки от одного PID — сканирование внутри сети.', severity: 'medium' },

// --- BITS (3) ---

{ id: 3, channel: 'BITS', name: 'Создана задача BITS', meaning: 'Клиент BITS создал задачу передачи: DisplayName и RemoteName. BITS умеет фоновую загрузку и выгрузку.', attack: 'Скачивание стейджеров через BITS в обход прокси-контроля; задачи переживают перезагрузку.', detection: 'Задачи, созданные из powershell и bitsadmin, с неизвестными URL.', mitre: ['T1197'], severity: 'medium' },

{ id: 4, channel: 'BITS', name: 'Задача BITS запущена', meaning: 'BITS-задача перешла в активное состояние: передача данных начата или изменена.', detection: 'Активация задач вне известных механизмов обновления.', mitre: ['T1197'], severity: 'medium' },

{ id: 59, channel: 'BITS', name: 'Завершение загрузки BITS', meaning: 'Файл, запрошенный BITS-задачей, загружен на диск. Финальная точка цепочки abusing BITS.', detection: 'Путь сохранения в temp; цепочка 3 → 4 → 59 → запуск файла.', mitre: ['T1197'], severity: 'medium' },

// --- PrintService (1) ---

{ id: 808, channel: 'PrintService', name: 'Установлен драйвер принтера', meaning: 'Служба печати установила драйвер принтера: имя драйвера и файлы. Спулер исполняет код драйвера с правами SYSTEM.', attack: 'PrintNightmare и злоупотребление Point and Print: установка драйвера равна исполнению кода от SYSTEM.', detection: 'Установки драйверов вне патч-циклов; файлы драйверов вне DriverStore; связка с Sysmon 1 от spoolsv.exe.', mitre: ['T1547.012', 'T1068'], severity: 'high' },
];
