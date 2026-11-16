import type { Module } from '@/data/types';

// Windows Dojo — модуль m16: The Sleuth Kit — CLI-форензика диска (fls, icat и всё семейство).
export const m16: Module = {
  id: 'm16',
  title: 'The Sleuth Kit: fls и CLI-форензика',
  icon: 'SquareTerminal',
  tagline: 'Всё семейство TSK в руках: mmls, fsstat, fls, istat, icat, tsk_recover, blkls и таймлайн через mactime.',
  chapters: [
    {
      id: 'm16-ch1',
      title: 'Семейство The Sleuth Kit',
      summary: 'Что такое TSK, слои инструментов, отношения с Autopsy, установка и полный состав утилит.',
      blocks: [
        {
          type: 'p',
          text: '**The Sleuth Kit (TSK)** — открытая библиотека и набор CLI-утилит от Brian Carrier для разбора дисков и файловых систем без монтирования. Это движок, на котором работает Autopsy (m15-ch2): каждый ingest-модуль Autopsy в конечном счёте вызывает код TSK. Умение работать с TSK напрямую — это умение делать то же, что делает Autopsy, но быстрее, скриптуемо и без GUI.',
        },
        { type: 'sub', text: 'Когда CLI вместо Autopsy' },
        {
          type: 'list',
          items: [
            '**Автоматизация**: TSK вызывается из скрипта по десятку образов за ночь; GUI-кейсы так не строятся',
            '**Скорость**: fls + icat по трём файлам быстрее, чем кейс Autopsy с полным ingest',
            '**Сервер без графики**: анализ на головной Linux-станции или в SSH-сессии',
            '**Повторяемость**: одна и та же команда с одинаковыми аргументами — воспроизводимый результат для отчёта',
            '**Точечная проверка**: сверить один MFT-запись или вытащить один удалённый файл',
          ],
        },
        { type: 'sub', text: 'Слои инструментов' },
        {
          type: 'p',
          text: 'TSK построен слоями, и у каждого слоя свои утилиты. Слой образов (img_*) читает файл-образ. Слой томов (mm*) разбирает партиции MBR/GPT. Слой файловых систем (fs-тулзы: fls, istat, icat и другие) работает внутри одного тома. Слой содержимого (blk*) работает с блоками данных. Утилиты сообщаются через `-o` (offset тома) — так вывод mmls становится входом для fls.',
        },
        {
          type: 'table',
          head: ['Слой', 'Утилиты', 'Что делают'],
          rows: [
            ['Образ', 'img_stat, img_cat', 'информация об образе; выгрузка сырых байтов'],
            ['Том', 'mmls, mmstat, mmcat', 'таблица партиций, размер, выгрузка одной партиции'],
            ['ФС', 'fsstat, fls, istat, ifind, ffind, ils', 'метаданные ФС, листинг, разбор MFT-записей'],
            ['Содержимое', 'icat, blkcat, blkls, blkcalc', 'выгрузка файла по inode, блока, unallocated-пространства'],
            ['NTFS-журналы', 'jls, jcat', 'листинг и выгрузка записей $UsnJrnl'],
            ['Готовые обёртки', 'tsk_recover, sorter, mactime', 'массовое восстановление файлов, классификация, таймлайн'],
          ],
        },
        { type: 'sub', text: 'Установка' },
        {
          type: 'code',
          title: 'Где взять TSK',
          lang: 'bash',
          code: '# Windows: бинарники с sleuthkit.org (или в составе FLARE-VM)\n# Linux:\nsudo apt install sleuthkit\n# macOS:\nbrew install sleuthkit\n# Проверка:\nfls -V',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'Читай man по каждой утилите',
          text: 'Утилиты TSK строго консистентны: почти все принимают одинаковые флаги `-i` (тип образа), `-o` (offset сектора), `-b` (размер сектора), `-f` (тип ФС). Освоив общую грамматику один раз, ты умеешь читать справку любой утилиты: `fls -h`, `man fls`.',
        },
      ],
    },
    {
      id: 'm16-ch2',
      title: 'mmls: партиции и офсеты',
      summary: 'Чтение таблицы партиций через mmls, вычисление offset и передача его в файловые утилиты, mmcat.',
      blocks: [
        {
          type: 'p',
          text: 'Диск редко состоит из одного тома: там таблица партиций (MBR или GPT), служебные разделы и неаллоцированные зазоры. Первый вопрос при разборе образа: «с какого сектора начинается том с Windows?» Отвечает **mmls** — TSK-аналог `fdisk -l` и `diskpart list partition`, работающий прямо по образу, без монтирования.',
        },
        {
          type: 'code',
          title: 'mmls на образе диска',
          lang: 'bash',
          code: '$ mmls disk.img\nDOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n      Slot      Start        End          Length       Description\n000: Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n001: -------   0000000000   0000002047   0000002048   Unallocated\n002: Meta      0000002048   0000004111   0000002064  Partition Table (#0)\n003: 000       0000041152   0000153823   0000119672   NTFS / exFAT (0x07)\n004: Meta      0000153824   0000153863   0000000040   Unallocated\n005: 001       0000153864   0000614414   0000460551   NTFS / exFAT (0x07)',
        },
        {
          type: 'p',
          text: 'Читаем вывод: строка `000:` — сама таблица; `Unallocated` — зазоры, которые тоже бывают уликой (данные прошлых партиций); интересуют строки с типом `NTFS (0x07)`. Колонка **Start** — офсет в секторах (512 байт). Утилиты слоя ФС ждут офсет **в секторах**, поэтому дальше всюду передаём `-o 41152`.',
        },
        {
          type: 'table',
          head: ['Флаг mmls', 'Что даёт'],
          rows: [
            ['-t dos | gpt', 'какой тип таблицы парсить (автоопределение обычно работает)'],
            ['-B', 'показать размеры в байтах, а не секторах'],
            ['-a', 'только алоцированные партиции'],
            ['-i raw|aff|ewf', 'тип образа: raw, E01 (ewf) и другие'],
          ],
        },
        {
          type: 'p',
          text: 'Стандартный проход: `mmls image.E01 -i ewf` — посмотрели партиции → взяли Start нужного тома → дальше каждая утилита слоя ФС получает `-i ewf -o <Start>`. Если в образе несколько дисков или расширенные разделы, mmls покажет и их. Аномалии в таблице (пересекающиеся партиции, партиция за пределами диска) — признак скрытых томов или повреждения.',
        },
        {
          type: 'code',
          title: 'Связка слоёв: от партиции к файловой системе',
          lang: 'bash',
          code: '# 1. Информация об образе:\nimg_stat disk.img\n\n# 2. Таблица партиций, офсет NTFS-тома = 41152:\nmmls disk.img\n\n# 3. Метаданные ФС по этому офсету:\nfsstat -o 41152 disk.img\n\n# 4. Выгрузка одной партиции целиком (карвинг тома):\nmmcat -o 0 disk.img > partition_backup.img',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Офсет обязателен',
          text: 'Забыл `-o` — fls и соседя смотрят в начало диска, где таблица партиций, а не файловая система: получишь ошибку «Cannot determine file system type». Ошибка в единицах (сектора vs байты) — самая частая ошибка новичка; проверь строку `Units are in 512-byte sectors` в выводе mmls.',
        },
      ],
    },
    {
      id: 'm16-ch3',
      title: 'fsstat: файловая система целиком',
      summary: 'Метаданные NTFS через fsstat: размеры кластеров, $MFT, виртуальные файлы; на что смотреть в выводе.',
      blocks: [
        {
          type: 'p',
          text: '**fsstat** печатает сводку о файловой системе: тип, размеры блока/кластера, объём, свободное место и — для NTFS — параметры MFT. Это «визитная карточка» тома: с неё начинается и ею заканчивается проверка, что ты смотришь на тот том, что думал.',
        },
        {
          type: 'code',
          title: 'fsstat -o 41152 disk.img (фрагмент вывода)',
          lang: 'text',
          code: 'FILE SYSTEM INFORMATION\n--------------------------------------------\nFile System Type: NTFS\nVolume Serial Number: 8C3A-1F42\nOEM Name: NTFS\nVolume Name: System\nVersion: 3.1\n\nMETADATA INFORMATION\n--------------------------------------------\nInodes Total: 398762\nMFT Information:\n  Root Directory: 5\n  First Cluster of MFT: 786432\n  Size of MFT Records: 1024\n  Number of MFT Records: 398762\n\nCONTENT INFORMATION\n--------------------------------------------\nSector Size: 512\nCluster Size: 4096\nTotal Sector Range: 0 - 119671\nTotal Cluster Range: 2 - 14958',
        },
        {
          type: 'table',
          head: ['Строка вывода', 'Зачем тебе это'],
          rows: [
            ['Volume Serial Number', 'сверка серийника с LNK/Prefetch-артефактами (m07): тот ли диск вообще'],
            ['Size of MFT Records', 'размер записи MFT — база для istat/icat-расчётов'],
            ['Cluster Size', 'перевод runlist-кластеров istat в байты'],
            ['Total Cluster Range', 'границы валидных кластеров: адреса вне диапазона — признак подделки'],
          ],
        },
        {
          type: 'p',
          text: 'Для NTFS fsstat также перечисляет **виртуальные файлы** — служебные метаданные, видимые как файлы с inode 0–15: `$MFT` (0), `$MFTMirr` (1), `$LogFile` (2), `$Volume` (3), `$AttrDef` (4), корень `.` (5), `$Bitmap` (6), `$Boot` (7), `$BadClus` (8), `$Secure` (9), `$UpCase` (10), `$Extend` (11) и в `$Extend` — `$UsnJrnl`, `$RrMetadata`. На них ссылаются все инструменты TSK, и их можно выгружать как обычные файлы через icat — в m07 их парсили Zimmerman-тулзами; TSK даёт способ достать их сырьё из образа напрямую.',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'fsstat работает и для ext4',
          text: 'TSK мультиплатформенный по ФС: NTFS, FAT/exFAT, ext2/3/4, YAFFS2, ISO9660. Образ Linux-сервера или SD-карты разбирается тем же набором команд — слои и флаги не меняются, отличается только содержимое fsstat.',
        },
      ],
    },
    {
      id: 'm16-ch4',
      title: 'fls: полный листинг, включая удалённое',
      summary: 'Формат вывода fls, удалённые и переаллоцированные записи, виртуальные файлы, фильтрация grep-ом, типовые рецепты.',
      blocks: [
        {
          type: 'p',
          text: '**fls** — сердце TSK: рекурсивный листинг файловой системы по метаданным, включая **удалённые** файлы. В отличие от `ls` или Explorer, fls читает MFT напрямую: удалённая запись лежит в MFT, пока не переиспользована, и fls её покажет. Это главная причина, почему CLI-листинг сильнее любого «проводника по образу».',
        },
        {
          type: 'code',
          title: 'Базовые вызовы',
          lang: 'bash',
          code: '# Полный рекурсивный листинг с путями и деталями:\nfls -r -p -l -o 41152 disk.img > fls_full.txt\n\n# Только удалённые записи:\nfls -r -p -d -o 41152 disk.img > fls_deleted.txt\n\n# Листинг одной директории (по MFT-записи):\nfls -o 41152 disk.img 5       # корень\nfls -r -p -o 41152 disk.img 10578   # начиная с конкретной записи',
        },
        {
          type: 'p',
          text: 'Формат строки: `(MFT-запись) флаги имя`. Буква перед именем — тип: `r` regular, `d` directory, `l` link, `v` virtual. Признак **удаления** — звёздочка `*` перед типом. Записи в скобках — переаллоцированные (`(realloc)`), их содержимое частично занято другими файлами. Виртуальные файлы `$MFT` и прочие стоят там же, где лежат в MFT: fls показывает ФС «как есть», вместе со швами.',
        },
        {
          type: 'code',
          title: 'Что видно в выводе fls',
          lang: 'text',
          code: 'r/r 402:  Users/analyst/Documents/report.docx\nr/r * 405: Users/analyst/Desktop/payload.exe   <- удалённый файл\nr/r 406(realloc): Users/analyst/Temp/~DF3A.tmp  <- запись частично занята новым файлом\n+/r 0:     $MFT                                  <- виртуальный файл-метаданные\n-/r * 399: $OrphanFiles/OrphanFile-4043          <- файл без родительской записи',
        },
        {
          type: 'table',
          head: ['Флаг', 'Действие'],
          rows: [
            ['-r', 'рекурсивно по директориям'],
            ['-p', 'печатать полный путь, а не только имя'],
            ['-l', 'long: размеры, ACL, категории, время'],
            ['-d / -u', 'только удалённые / только алоцированные'],
            ['-m mnt', 'выгрузка в body file для mactime (глава 7)'],
            ['-f ntfs', 'явный тип ФС (обычно авто)'],
            ['-F / -D', 'только файлы / только директории'],
          ],
        },
        {
          type: 'p',
          text: 'Поскольку вывод — плоский текст, он идеален для grep: ищем расширения, пути и признаки. Типовые приёмы:',
        },
        {
          type: 'code',
          title: 'Рецепты grep по fls-выводу',
          lang: 'bash',
          code: '# Удалённые исполняемые:\ngrep -E "^[rv]/r \\*" fls_full.txt | grep -iE "\\.(exe|dll|ps1|scr|bat|vbs)"\n\n# Всё в подозрительных путях:\ngrep -iE "appdata|programdata|public|\\\\temp\\\\|perflogs" fls_full.txt\n\n# Двойные расширения (привет от червей и лоадеров):\ngrep -E "\\.(jpg|pdf|docx?|png)\\.(exe|scr|lnk)" fls_full.txt\n\n# Директория $OrphanFiles: файлы, потерявшие родителя\ngrep OrphanFiles fls_full.txt',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'fls-вывод — это документ',
          text: 'Сохраняй fls-листинг в материалы дела: это снимок состояния ФС, который не зависит от парсера. Через год можно ответить на вопрос «был ли файл X в образе» одним grep-ом, не пересчитывая MFT.',
        },
      ],
    },
    {
      id: 'm16-ch5',
      title: 'istat: анатомия MFT-записи и CRIME-времена',
      summary: 'Разбор записи через istat: атрибуты, $STANDARD_INFORMATION против $FILE_NAME, детект теймпстомпинга, runlist.',
      blocks: [
        {
          type: 'p',
          text: 'Каждый файл в NTFS — запись в $MFT. **istat** печатает запись целиком: все атрибуты, времена, размеры и карту кластеров (runlist). Взяв MFT-номер из fls, istat отвечает на вопрос «что мы знаем об этом файле физически».',
        },
        {
          type: 'code',
          title: 'istat -o 41152 disk.img 405',
          lang: 'text',
          code: 'MFT Entry Header Values:\n  Entry: 405        Sequence Number: 3\n  Allocated Entry Size: 1024\n  File Usage: In Use, Unlinked\n\n$STANDARD_INFORMATION (0x10)\n  Created:    2024-06-07 09:12:44 (UTC)\n  File Modified:  2024-06-07 09:14:02 (UTC)\n  MFT Modified:   2024-06-07 09:14:02 (UTC)\n  Accessed:   2024-06-07 09:14:55 (UTC)\n\n$FILE_NAME (0x30)\n  Parent MFT Entry: 89  Sequence: 2  Type: File\n  Created:    2024-06-05 18:44:31 (UTC)\n  File Modified:  2024-06-05 18:44:31 (UTC)\n  MFT Modified:   2024-06-05 18:44:31 (UTC)\n  Accessed:   2024-06-05 18:44:31 (UTC)\n  Name (Win32): payload.exe\n\n$DATA (0x80)\n  Resident: False\n  Size: 145920\n  Start Cluster: 88234, Size: 36',
        },
        {
          type: 'p',
          text: 'Главное в выводе — **два набора времён**. `$STANDARD_INFORMATION` (SI) обновляется API-вызовами и именно его видит Explorer; `$FILE_NAME` (FN) обновляется ядром при операциях с именем и **не трогается обычными API**. Теймпстомпинг через WinAPI меняет SI, но не FN: расхождение «Created в SI на 2024, а в FN на 2016» — почти вердикт. TSK показывает оба набора рядом — детект за один вызов (приёмы теймпстомпинга и артефакты m07-ch1).',
        },
        {
          type: 'table',
          head: ['SI-время', 'Что значит', 'Что его двигает'],
          rows: [
            ['Created', 'создан записью в ФС', 'копирование файла ставит время «сейчас»'],
            ['File Modified', 'содержимое изменено', 'запись в файл'],
            ['MFT Modified', 'изменены метаданные записи', 'переименование, смена прав'],
            ['Accessed', 'последнее чтение', 'антivirus/индексатор тоже читает — шумно'],
          ],
        },
        {
          type: 'p',
          text: 'Атрибут `$DATA` отвечает на вопрос «где содержимое»: **Resident: True** значит данные маленькие и лежат прямо в MFT-записи (icat достанет их оттуда же); **Resident: False** — runlist из пар «стартовый кластер + длина». По runlist istat подскажет и статус переаллокации: если часть кластеров уже занята другим файлом, хвост выгрузки будет мусором.',
        },
        {
          type: 'callout',
          variant: 'warn',
          title: 'Соседние утилиты-навигаторы',
          text: '**ifind** ищет MFT-номер по имени (`ifind -n "payload.exe" image.img`), **ffind** — наоборот, имя по номеру записи (полезно для orphan-файлов), **ils** листит записи MFT по флагам (`ils -e image.img` — все, включая неиспользуемые). Тройка fls→istat→icat закрывает 90% задач, ifind/ffind ускоряют навигацию по большим выводам.',
        },
      ],
    },
    {
      id: 'm16-ch6',
      title: 'icat, tsk_recover, blkls: достаём содержимое',
      summary: 'Выгрузка файла по MFT-записи, восстановление удалённых, массовое recover, выгрузка $MFT/$J/$LogFile и unallocated-пространства.',
      blocks: [
        {
          type: 'p',
          text: '**icat** выгружает содержимое файла по MFT-номеру — работает для алоцированных, удалённых и виртуальных файлов. Пара fls→icat заменяет «найди в Autopsy → Extract File» и работает из скрипта.',
        },
        {
          type: 'code',
          title: 'icat: три классических сценария',
          lang: 'bash',
          code: '# 1. Вытащить удалённый файл (номер из fls):\nistat -o 41152 disk.img 405      # сначала смотрим размер и runlist\nicat -o 41152 disk.img 405 > payload_recovered.exe\nfile payload_recovered.exe && sha256sum payload_recovered.exe\n\n# 2. Выгрузить служебные метаданные для Zimmerman-парсеров:\nicat -o 41152 disk.img 0 > mft.bin                 # $MFT\nifind -n "/$Extend/$UsnJrnl" -o 41152 disk.img     # ищем номер $J\nicat -o 41152 disk.img <номер> > usnjrnl_j.bin     # поток $J целиком\n\n# 3. Прочитать resident-данные прямо из записи:\nicat -o 41152 disk.img 405 | xxd | head',
        },
        {
          type: 'p',
          text: 'Выгруженный payload нужно проверить на целостность: `file` подтверждает PE-сигнатуру, хэш уходит в отчёт, размер сверяется с istat. Если в fls запись была с `(realloc)` — часть кластеров занята другими данными, и хвост файла будет мусором: это честная граница метода, а не ошибка инструмента.',
        },
        { type: 'sub', text: 'Массовое восстановление: tsk_recover' },
        {
          type: 'code',
          title: 'tsk_recover: все файлы или только удалённые',
          lang: 'bash',
          code: '# Только удалённое (с путями):\ntsk_recover -e -o 41152 disk.img out_recovered/\n\n# Всё алоцированное + удалённое (полное дерево):\ntsk_recover -a -o 41152 disk.img out_all/',
        },
        {
          type: 'p',
          text: '`-e` восстанавливает **удалённые файлы**, сохраняя структуру директорий — это самый быстрый способ получить «всё удалённое» одним вызовом. Результат всегда проверяй: часть файлов вернётся битыми (переаллокация), часть — с нулевым размером. Для кейсов, где нужно всё дерево в исходном виде, `-a` даёт полную копию тома без монтирования.',
        },
        { type: 'sub', text: 'Слой блоков: blkls и blkcat' },
        {
          type: 'code',
          title: 'Выгрузка неаллоцированного пространства',
          lang: 'bash',
          code: '# Unallocated-кластеры тома одним файлом (для strings/PhotoRec):\nblkls -o 41152 disk.img > unallocated.bin\n\n# Прочитать конкретный кластер (номер из istat runlist):\nblkcat -o 41152 disk.img 88234 36 > cluster_dump.bin\n\n# Поиск строк прямо в unallocated:\nstrings -e l unallocated.bin | grep -iE "password|http|\\\\\\\\|@.*\\.(com|net|ru)" | sort -u',
        },
        {
          type: 'p',
          text: 'Unallocated-пространство — хранилище удалённого содержимого, которое MFT уже потерял. Комбинация «blkls → strings/PhotoRec» добывает то, чего нет ни в fls, ни в tsk_recover. `blkcalc` связывает адреса blkls с оригинальными кластерами — удобно для указания точного места находки в отчёте.',
        },
        {
          type: 'callout',
          variant: 'tip',
          title: 'NTFS-журналы через jls/jcat',
          text: 'Для `$UsnJrnl` у TSK есть спец-утилиты: `jls` печатает список записей журнала, `jcat` выгружает конкретную по номеру. Сырьё `$J` через icat + парсер MFTECmd (m07) даёт полную хронологию файловых операций — TSK закрывает «добычу», EZ-тулзы — «разбор».',
        },
      ],
    },
    {
      id: 'm16-ch7',
      title: 'Таймлайн и сквозной разбор: fls -m + mactime',
      summary: 'Body file, mactime, сборка хронологии из fls-вывода и полный workflow: образ → партиция → fls → istat → icat → отчёт.',
      blocks: [
        {
          type: 'p',
          text: '**Body file** — плоский формат таймлайна TSK: одна строка = один файл с четырьмя временами. fls генерирует его флагом `-m`, а **mactime** (идёт в комплекте, на Perl) превращает body file в сортированную хронологию по датам. Это тот же принцип, что plaso в m07-ch8, только на голом TSK — быстрее и без зависимостей.',
        },
        {
          type: 'code',
          title: 'От образа до хронологии',
          lang: 'bash',
          code: '# 1. Body file из всей ФС (время монтирования в имени пути):\nfls -r -p -m "/" -o 41152 disk.img > body.fls\n\n# 2. Хронология в CSV за окно инцидента:\nmactime -b body.fls -z UTC -d "2024/06/01" -e "2024/06/08" > timeline.csv\n\n# 3. Открыть в Timeline Explorer / LibreOffice / просто grep:\ngrep -iE "payload|run|startup" timeline.csv',
        },
        {
          type: 'table',
          head: ['Колонка body file', 'Содержимое'],
          rows: [
            ['MD5', 'заполняется при прогоне через hasher (обычно 0)'],
            ['name', 'полный путь с префиксом монтирования из -m'],
            ['inode', 'MFT-номер — готовый вход для istat/icat'],
            ['mode', 'права и тип'],
            ['size', 'размер в байтах'],
            ['atime/mtime/ctime/crtime', 'четыре времени; crtime — создание записи'],
          ],
        },
        {
          type: 'p',
          text: 'Хронология из fls даёт одну сторону — ФС. В серьёзном деле она смешивается с evtx, реестром и Prefetch в супер-таймлайн (plaso, m07-ch8 и m11-ch5): mactime-вывод — это быстрый первый проход, когда нужен ответ «когда появились и исчезли файлы» за минуты.',
        },
        { type: 'sub', text: 'Сквозной workflow: полный проход по образу' },
        {
          type: 'code',
          title: 'Рабочая последовательность (сохрани как шпаргалку)',
          lang: 'bash',
          code: 'IMG=image.E01; OFF=$(mmls -i ewf $IMG | awk "/NTFS/ {print \\$3; exit}")\n\nimg_stat -i ewf $IMG                    # 0. паспорт образа\nfsstat -i ewf -o $OFF $IMG              # 1. паспорт ФС\nfls -r -p -l -i ewf -o $OFF $IMG > fls_full.txt   # 2. полный листинг\nfls -r -p -d -i ewf -o $OFF $IMG > fls_deleted.txt # 3. удалённое\nfls -r -p -m \"/\" -i ewf -o $OFF $IMG > body.fls   # 4. body file\nmactime -b body.fls -z UTC > timeline.csv         # 5. хронология\n\n# 6. Точечная работа с находкой:\nistat -i ewf -o $OFF $IMG <MFT#>        # анатомия записи\nicat -i ewf -o $OFF $IMG <MFT#> > file.bin        # содержимое\nblkls -i ewf -o $OFF $IMG > unalloc.bin           # неаллоцированное',
        },
        {
          type: 'p',
          text: 'Заметь: офсет и тип образа вычисляются один раз и дальше живут в переменных — все шесть шагов прогоняются одной пачкой. Для E01 нужен флаг `-i ewf` и пакет `ewf-tools`; raw-образы работают без него. Результаты (fls-листинг, body file, timeline, выгрузки) складываются в папку дела с хэшами.',
        },
        {
          type: 'callout',
          variant: 'info',
          title: 'TSK и Autopsy — один движок',
          text: 'Всё, что ты сделал руками, Autopsy покажет графически: кейс из m15-ch2 — это fls-листинг в дереве Data Sources, istat в окне атрибутов, keyword-поиск по blkls-выгрузке и timeline из body file. CLI — для скорости и автоматизации, GUI — для наглядности и отчёта; выбирай по задаче, а не по вкусу.',
        },
      ],
    },
  ],
};
