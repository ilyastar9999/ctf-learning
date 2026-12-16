/**
 * Crypto/RE Dojo r07 — «Мониторинг, MITM, hooking» (расширенная версия).
 * Наблюдение за процессом (strace/ltrace//proc), свой TCP-прокси и replay,
 * WebSocket/socket.io-клиенты, WinAPI-hooking под Wine + чеклист «когда что».
 * Источник: ico-prep/duckerz/methodichka-reverse.md + лабы laby-1-2-3.md + solves/223,166,193,128.
 */
import type { Module } from '@/data/types';

export const r07: Module = {
  id: 'r07',
  title: 'Мониторинг, MITM, hooking',
  tagline: 'strace/ltrace и /proc, полный TCP-прокси с логом и replay, WebSocket/socket.io-клиенты, WinAPI-hooking под Wine — с рабочим кодом на каждый приём.',
  icon: 'Cable',
  category: 'reverse',
  chapters: [
    {
      id: 'r07-ch1',
      title: 'Наблюдение за процессом: strace, ltrace, /proc',
      summary: 'Лестница подглядывания от syscalls до чтения памяти: что даёт каждая ступень, какие фильтры использовать и как читать /proc/<pid>.',
      blocks: [
        { type: 'callout', variant: 'info', text: '**Пошаговая лаба (готовый код прокси, strace/ltrace, socket.io, 3 способа hooking под Wine):`laby-1-2-3.md` → ЛАБА 3.**' },
        { type: 'p', text: 'Прежде чем открывать декомпил, дёшево подсмотри, что программа ДЕЛАЕТ: какие файлы читает, куда коннектится, какие строки сравнивает. Это лестница от дешёвого к дорогому: strace (syscalls)→ ltrace(библиотечные вызовы) → /proc(состояние и память) → свой прокси и хуки (следующие главы). Каждая ступень отвечает на свой класс вопросов, и порядок важен: часто уже strace-вывод указывает точку входа для декомпила.' },
        { type: 'sub', text: 'strace: syscalls как дневник программы' },
        { type: 'p', text: '**Что это.** strace— обёртка над ptrace:каждое системное обращение процесса (файлы, сеть, сигналы, память) печатается в stdout с аргументами и кодом возврата. **Зачем реверсеру.** Программа не может солгать системным вызовам: если она читает файл `flag.enc` или коннектится на порт — ты это увидишь, даже если декомпил запутан. **Фильтры**, которые нужны на практике: `-f` — с детьми (обязательно для wine и всего, что форкается); `-e trace=openat,connect,write,read` — только файлы и сеть (иначе утонешь в mmap-шуме); `-s 200` — не обрезать строки (по умолчанию 32 символа — на строках-подсказках это теряется всё); `-w` — не сокращать большие read/write;`-o file` — писать в файл. Под Wine strace не работает — системные вызовы делает сам wine,а не PE-процесс; там ступени ниже или gdb-attach (r06-ch2).' },
        { type: 'code', title: 'Рабочие вызовы strace и что читать в выводе', lang: 'bash', code: `strace -f -e trace=openat,connect,write,read -s 200 ./binary 2>&1 | grep -v ENOENT

# фрагмент типичного вывода и что из него вычитывать:
# openat(AT_FDCWD, "flag.enc", O_RDONLY) = 3          <- читает файл с ключом/данными
# connect(3, {sa_family=AF_INET, sin_port=htons(21052), ...} <- куда и на какой порт
# read(0, "AAAA...\\n", 256) = 5                       <- как читает ввод (терминал/pipe)
# write(1, "wrong\\n", 6) = 6                          <- реакция на ввод (маркер для брейка)` },
        { type: 'sub', text: 'ltrace:библиотечные функции, включая strcmp' },
        { type: 'p', text: '**Что это.** ltraceперехватывает вызовы БИБЛИОТЕК (glibcи других .so): malloc, strlen, memcmp, strcmp.Для реверса это часто джекпот: `memcmp` покажет ОБА аргумента — то, что ты ввёл, и то, с чем сравнивают (секрет). Работает через LD_PRELOAD-магию или брейкпоинты на PLT— то есть только на динамически слинкованных ELF.**Когда полезно:** первые 30секунд анализа любого локально запускаемого бинаря; также когда ты видишь в декомпиле обфускацию, но подозреваешь, что внизу обычные libc-функции.' },
        { type: 'code', title: 'ltrace: фильтр по функциям', lang: 'bash', code: `ltrace -e 'memcmp+strcmp+strlen+malloc' ./binary
# пример вывода:
# memcmp("AAAA\\0", "SECRET\\0", 5) = -83      <- вот он, секрет, прямо в аргументе
# (если ltrace пуст — бинарь статический: у него нет libc-импортов, только strace)` },
        { type: 'sub', text: '/proc/<pid>: карты памяти, файловые дескрипторы, сама память' },
        { type: 'p', text: '**Что это.** Виртуальная файловая система, где ядро публикует всё состояние процесса текстовыми файлами. Три файла, которые ты будешь открывать постоянно:' },
        { type: 'table', head: ['Файл', 'Что внутри', 'Зачем реверсеру'], rows: [
            ['/proc/<pid>/maps', 'раскладка памяти: сегменты, права rwx, какие .so замаплены', 'искать JIT-области (r-x анонимные — признак #223), базу образа для перевода адресов'],
            ['/proc/<pid>/fd', 'символ-линки открытых файлов/сокетов: 0,1,2 — stdin/out/err', 'видеть, куда пишутся логи, какие конфиги открыты, куда ведёт сокет'],
            ['/proc/<pid>/mem', 'сырая память процесса (нужны права и точный offset)', 'поиск строк/ключей в памяти: seek на адрес из maps, read'],
            ['/proc/<pid>/cmdline, environ', 'аргументы и окружение', 'как программа была запущена; ключи иногда передают через env'],
          ] },
        { type: 'p', text: 'Чтение `/proc/<pid>/mem` — самый «дорогой» пункт лестницы, но и самый честный: данные в памяти процесса не может скрыть ни обфускация, ни анти-дебаг (нужны только права: то же ядро, тот же пользователь или CAP_SYS_PTRACE).Приём ниже читает память ребёнка по известному адресу — после forkадресные пространства совпадают, поэтому родитель знает, ГДЕ искать. В реальной задаче адрес ищут сканом: перебирают r/wрегионы из mapsи ищут сигнатуру (как это делалось в #223 — скрипт сканировал компараторные блоки по всем x-регионам).' },
        { type: 'code', title: 'Чтение памяти чужого процесса через /proc', lang: 'python', runnable: true, code: `import os, time, ctypes

SECRET = bytearray(b"X" * 64)          # ребёнок перезапишет это флагом

def find_in_pid_mem(pid, addr, size, pattern):
    """Читает size байт памяти процесса pid с адреса addr и ищет pattern."""
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        mem.seek(addr)
        blob = mem.read(size)
    off = blob.find(pattern)
    return off, blob

child = os.fork()
if child == 0:
    # ребёнок: кладём секрет в свою (копию) память и замираем
    SECRET[:32] = b"DUCKERZ{pr0c_mem_1s_4_r34d0nlY_0r4cl3}"[:32]
    time.sleep(3)
    os._exit(0)

addr = ctypes.addressof(ctypes.c_char.from_buffer(SECRET))  # один и тот же адрес в обоих
time.sleep(0.5)  # даём ребёнку записать секрет

# 1) где живёт память процесса: /proc/pid/maps
print("maps ребёнка (первые строки):")
for line in open(f"/proc/{child}/maps").read().splitlines()[:4]:
    print("   ", line)

# 2) читаем по известному адресу
off, blob = find_in_pid_mem(child, addr, 64, b"DUCKERZ{")
print("поиск паттерна в памяти ребёнка:", blob[off:off+32].decode())
os.kill(child, 9); os.waitpid(child, 0)` },
        { type: 'p', text: 'Прогони: mapsпоказывают раскладку (пути к .so,права r-xp/rw-p— именно так в #223 искали r-xанонимные JIT-регионы), а /proc/pid/memотдал секрет ребёнка, который тот даже в stdoutне печатал. Перенос на реальную задачу: вместо fork— аттач к живому процессу, вместо известного адреса — скан регионов из mapsпо паттерну (`DUCKERZ{`, структура кадра, размер буфера).' },
        { type: 'callout', variant: 'tip', title: 'Что делать дальше', text: 'Когда syscallsи память подсмотрены, но протокол не виден (данные идут по сети или расшифровываются на лету) — переходи к следующей главе: TCP-прокси. Правило середины лестницы: straceотвечает «куда программа ходит», прокси — «что она там говорит».' },
      ],
    },
    {
      id: 'r07-ch2',
      title: 'Сетевой MITM: свой TCP-прокси',
      summary: 'Полный рабочий прокси на 40 строк: слушаешь локально, логируешь в hex, пересылаешь на сервер. Разбор лога, replay-режим, когда TLS не мешает.',
      blocks: [
        { type: 'p', text: 'Главный инструмент сетевых тасок. Идея: слушаешь локальный порт → клиент ходит на тебя → ты пересылаешь на реальный сервер и всё пишешь в лог (hex +направление). Клиент думает, что говорит с сервером, сервер — что с клиентом, а у тебя полный протокол. Никакой декомпиляции для этого не нужно — на #223 весь протокол (кадр `u32 len | u32 kind |payload`, kind=0/1— x86-64блоки кода, kind=0x300— init,после каждого блока клиент шлёт proof-хеш) был расшифрован именно так, из лога в 1424кадра.' },
        { type: 'code', title: 'TCP-прокси: полный код (проверен запуском)', lang: 'python', runnable: false, code: `#!/usr/bin/env python3
# proxy.py LISTEN_PORT HOST DST_PORT — MITM-прокси: клиент -> ты -> сервер, всё пишем в лог
import socket, threading, sys

def pump(src, dst, tag, log):
    while True:
        try:
            data = src.recv(65536)
        except OSError:
            break
        if not data:
            break
        log.write(f"[{tag}] {len(data)}B: {data.hex()}\\n"); log.flush()
        try:
            dst.sendall(data)
        except OSError:
            break

def handle(client, host, port):
    log = open("mitm.log", "a")
    try:
        remote = socket.create_connection((host, port))
    except OSError:
        client.close(); log.close(); return
    t1 = threading.Thread(target=pump, args=(client, remote, "C->S", log)); t1.daemon = True
    t2 = threading.Thread(target=pump, args=(remote, client, "S->C", log)); t2.daemon = True
    t1.start(); t2.start()
    t1.join(); t2.join()
    client.close(); remote.close(); log.close()

ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", int(sys.argv[1]))); ls.listen()
print(f"proxy listening on 127.0.0.1:{sys.argv[1]} -> {sys.argv[2]}:{sys.argv[3]}")
while True:
    c, _ = ls.accept()
    threading.Thread(target=handle, args=(c, sys.argv[2], int(sys.argv[3])), daemon=True).start()` },
        { type: 'p', text: 'Как это работает по строкам: `pump` — насос одного направления: читает из одного сокета, пишет hex-строку в лог, пересылает в другой. `handle` — одно соединение: открывает лог, соединяется с сервером, запускает ДВА насоса в разных потоках (C→S и S→C). `ls.accept()` — вечный цикл приёма клиентов: каждая новая сессия получает свою пару насосов, лог пишется в режиме append— все сессии в одном файле. Прогон против заглушки сервера покажет всё сразу: баннер, запрос, ответ — каждый кадр с направлением и в hex.' },
        { type: 'code', title: 'Запуск на #223: прокси + wine-клиент', lang: 'bash', code: `python3 proxy.py 21079 task.duckerz.ru 21079
printf 'AAAA\\n' | wine cff-client.exe 127.0.0.1:21079   # клиент ходит на ТЕБЯ
# в mitm.log — весь протокол. Разбор: кадр = u32 total_len | u32 kind | payload;
# после каждого блока клиент шлёт proof (hash блока).
# Вариант в одну строку (когда нужен только туннель, а не подглядывание):
socat TCP-LISTEN:21079,fork,reuseaddr TCP:task.duckerz.ru:21079` },
        { type: 'sub', text: 'Replay:отладка без сети' },
        { type: 'p', text: 'Записанный `mitm.log` — это записанная сессия, которую можно переигрывать бесконечно: парсер читает кадры из лога и скармливает твоему коду (в #223 — `223_replay.py`). Зачем: отладка детерминирована (сервер не меняет данные между прогонами), не зависит от сети и таймаутов, работает офлайн. Схема: парсить лог → питать свою реализацию протокола → сравнивать с поведением клиента. Это же основа hold-proxyиз r06-ch3— той же техники, но с удержанием кадров ради окна для аттача отладчика.' },
        { type: 'sub', text: 'TLSи когда он не мешает' },
        { type: 'p', text: '«А если шифрование?» — вопрос правильный, но в CTF-задачах ответ чаще всего приятный: **шифрование внутри приложения**, а канал — голый TCP/HTTP.Свой XOR/RC4/LCGповерх TCPпрокси видит насквозь — как в #223 (VM-код шифровался AFTERпередачи, кадры в логе читались). Если канал действительно TLS— два пути: (1) mitmproxyсо своим CA— клиент должен ему повернуть (свой трафик под контролем — добавить CA прокси в trust store), (2)логировать ДО шифрования: хук в приложении на функцию, которая получает уже готовый plaintext (fridaна sendв Python-сервере, хук WriteFileу wine-клиента) — это надёжнее ломать TLS.' },
        { type: 'callout', variant: 'info', title: 'Пример #128 «Почти TCP»', text: 'Сервер на 21052: «SYN:<random16>» → ты шлёшь «ACK:<encode(random16)>» → флаг. encode— длинная цепочка вызовов bitwise(s[i], pos, k),где операция выбирается по (c + 3*pos)% 3 (AND/XOR/OR),потом c = c% 94 + 33.Клиент пишется на python-сокетах, сверяется в gdb,и ВСЁ — в одном соединении. Урок: перед реверсом клиента подёргай сервер руками — половина протокола часто описана в баннере.' },
        { type: 'callout', variant: 'warn', title: 'Правило одной сессии', text: 'Сервер почти всегда генерирует сессионный материал на КАЖДОЕ соединение (в #179 — ключ сессии через secrets.token_bytes,в #172 — seedигры). Закрыл сокет — всё протухло. Отсюда железное правило: весь интерактив — в одном скрипте с одним сокетом (connect→ read banner→ compute→ send→ ... → flag).Переподключился =проиграл.' },
      ],
    },
    {
      id: 'r07-ch3',
      title: 'socket.io и WebSocket: подцепиться к живому протоколу',
      summary: 'Чем socket.io отличается от голого WebSocket, как читать формат событий из JS-бандла, и рукопожатие с фреймами на голых сокетах — прогоняемый разбор.',
      blocks: [
        { type: 'p', text: 'Много duckerz-задач — это веб-приложение с живым сервером: события летят по **socket.io** (кейс #166 «Гран-при»: сервер держит игру с NPC-утками, ты дисквалифицируешь их подделанными подписями). socket.io— это WebSocketплюс собственная обвязка engine.io:поверх WS-фреймов летают пакеты `2` (ping),`3` (pong),`42["event", data]` (событие с JSON).Чтобы писать бота, тебе нужен не взлом, а клиент — но формат событий ты не узнаешь, пока не прочитаешь JS-клиент или не подсмотришь трафик.' },
        { type: 'sub', text: 'Как узнать формат: два пути' },
        { type: 'list', items: [
          '**Читать бандл.** В JS-клиенте (`/static/js/...` или инлайн в html) ищи `socket.emit(...)` и `socket.on(...)` — имена событий и форму payload-данных ты получишь напрямую. В #166 так же нашлось, что sig = sha256(K || msg), а пары (msg, sig) выдаёт оракул /logs при дисквалификациях NPC.',
          '**Подсмотреть трафик.** mitmproxy с ws-поддержкой показывает WS-фреймы как текст; для голого TCP — свой прокси из ch2. Направление и порядок событий восстанавливаются за минуты.',
        ] },
        { type: 'code', title: 'Клиент на python-socketio (#166-стиль, не runnable)', lang: 'python', code: `# pip install python-socketio
import socketio, hashlib

sio = socketio.Client()

@sio.on("log")                        # имя события — из JS-бандла
def on_log(data):
    print("пара:", data["msg"], data["sig"])   # (msg, sig) от дисквалификации NPC

sio.connect("http://task.duckerz.ru:21060", transports=["websocket"])
sio.emit("action", {"login": "hacker228", "action": "disqual_duck", "duck": "Duckonelli"})
# дальше: length extension от полученной пары (см. крипто-модуль) и дисквалификация остальных` },
        { type: 'sub', text: 'Механика под обвязкой: рукопожатие и фреймы руками' },
        { type: 'p', text: 'Чтобы не зависеть от библиотек и понимать, ЧТО именно mitmproxyпоказывает в логах, разберём сам протокол WebSocketна голых сокетах — и сервер, и клиент в одном прогоне. Рукопожатие — обычный HTTP GETс заголовками Upgrade: websocketи Sec-WebSocket-Key;сервер возвращает 101и хеш ключа (GUID-магию — стандартный алгоритм, не секрет). Дальше канал переключается на фреймы: минимальный заголовок 2байта (FIN+opcode,длина+бит маски). Важно: **клиент обязан маскировать payloadXOR-ом с 4-байтовым ключом**, сервер — никогда. Это то, по чему в mitmproxy-логе отличают направление.' },
        { type: 'code', title: 'WebSocket сервер+клиент на stdlib (проверен запуском)', lang: 'python', runnable: true, code: `import socket, threading, hashlib, base64, struct, json

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def ws_recv(conn):
    """Читает ОДИН websocket-фрейм; возвращает (opcode, payload)."""
    hdr = conn.recv(2)
    opcode = hdr[0] & 0x0F
    ln = hdr[1] & 0x7F
    if ln == 126:
        ln = struct.unpack(">H", conn.recv(2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", conn.recv(8))[0]
    mask = conn.recv(4) if hdr[1] & 0x80 else None
    payload = b""
    while len(payload) < ln:
        payload += conn.recv(ln - len(payload))
    if mask:  # клиент ОБЯЗАН маскировать — размаскировываем
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload

def ws_send(conn, data, opcode=0x1):
    if isinstance(data, str):
        data = data.encode()
    hdr = bytes([0x80 | opcode])  # FIN + text/binary
    n = len(data)
    if n < 126:
        hdr += bytes([n])            # сервер шлёт БЕЗ маски (бит 0x80 снят)
    else:
        hdr += bytes([126]) + struct.pack(">H", n)
    conn.sendall(hdr + data)

def server(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen()
    conn, _ = srv.accept()
    req = conn.recv(4096).decode()               # HTTP-запрос Upgrade: websocket
    key = next(l.split(": ", 1)[1].strip() for l in req.splitlines() if l.lower().startswith("sec-websocket-key"))
    accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    conn.sendall((f"HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\n"
                  f"Connection: Upgrade\\r\\nSec-WebSocket-Accept: {accept}\\r\\n\\r\\n").encode())
    for i in range(3):
        ws_send(conn, json.dumps({"event": "tick", "n": i}))
    op, data = ws_recv(conn)                     # читаем событие от клиента
    print("server got:", data.decode())
    conn.close()

def client(port):
    c = socket.create_connection(("127.0.0.1", port))
    key = base64.b64encode(bytes(range(16))).decode()   # любой nonce 16 байт
    c.sendall((f"GET /socket.io/ HTTP/1.1\\r\\nHost: localhost:{port}\\r\\n"
               f"Upgrade: websocket\\r\\nConnection: Upgrade\\r\\n"
               f"Sec-WebSocket-Key: {key}\\r\\nSec-WebSocket-Version: 13\\r\\n\\r\\n").encode())
    resp = b""
    while b"\\r\\n\\r\\n" not in resp:
        resp += c.recv(4096)
    head, _, rest = resp.partition(b"\\r\\n\\r\\n")
    assert b"101" in head.splitlines()[0], head
    for _ in range(3):
        op, data = ws_recv(c)                    # три события tick от сервера
        print("client got:", data.decode())
    # клиент шлёт событие — ОБЯЗАТЕЛЬНО замаскированное
    payload = json.dumps({"event": "answer", "data": 42}).encode()
    mask = b"\\x11\\x22\\x33\\x44"
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    c.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
    print("client sent: answer")

threading.Thread(target=server, args=(9095,), daemon=True).start()
import time; time.sleep(0.3)
client(9095)` },
        { type: 'p', text: 'Прогони и заметь три вещи: (1)рукопожатие — просто HTTP,его виден весь в логе прокси; (2)фрейм — два байта заголовка: opcode 0x1 =текст, бит 0x80 =маска; (3)события — это JSONв текстовых фреймах, и поверх этого socket.ioдобавляет только префикс `42` и свой ping/pong.Когда mitmproxyпоказывает тебе `42["tick", ...]` — теперь ты точно знаешь, сколько там байт и кто их маскирует.' },
        { type: 'callout', variant: 'tip', title: 'Чеклист socket.io-задачи', text: '1)Прочитай бандл: имена событий (emit/on),форму payload. 2)Подними mitmproxy --mode reverse(или WS-скрипт) и зафиксируй порядок событий при честной игре. 3)Пиши бота на python-socketioс transports=[websocket]— движок чётче в логах. 4)Помни про сессию: идентификатор игрока жив в cookie/токене одного соединения — переподключение теряет состояние. 5) Length extensionи другие «математические» атаки применяй к событиям уже ПОСЛЕ того, как бот умеет играть честно.' },
      ],
    },
    {
      id: 'r07-ch4',
      title: 'WinAPI-hooking под Wine («винопинапия»)',
      summary: 'Три способа хука API под Wine: прокси-DLL, winedbg, gdb-attach. Кейс #193: программа хукает сама, импорты врут — смотрим фактический возврат.',
      blocks: [
        { type: 'p', text: 'Хук — перехват вызова функции с возможностью посмотреть (или изменить) аргументы и возврат. Под WinePE-программы живут в обычных Linux-процессах, поэтому у тебя три уровня вмешательства, от простого к сложному. Но начнём с правила, которое важнее способов: **программа может хукать сама себя** (#193: MinHookставит jmp-thunkв пролог GetProcAddress).Тогда таблица импортов показывает одно, а реально вызывается другое — и единственная правда это фактический возврат: брейк ПОСЛЕ вызова, `finish`, смотри `$rax`.' },
        { type: 'sub', text: 'Способ 1:прокси-DLL — своя kernel32.dll' },
        { type: 'p', text: 'Собираешь (mingw-w64)свою DLLс теми же экспортами: логируешь вызов и форвардишь в настоящую wine-версию. Меняешь search path(кладёшь рядом с exe /правишь PATH)— программа грузит твою. Работает, когда нужно тихо писать в лог ВСЕ вызовы API(например, посмотреть, какие функции вообще используются и с какими строками). Дорогой в поддержке способ: нужны все экспортируемые имена (инструменты: pexports/dlltool,а можно и просто форвардинг-директивы `exported=real.exported` в .def).' },
        { type: 'code', title: 'Скелет прокси-DLL (для понимания, полный каркас — в лабе)', lang: 'c', code: `// gcc -shared proxy_k32.c -o kernel32.dll -lkernel32  (mingw-w64)
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) { return TRUE; }

HANDLE WINAPI My_GetStdHandle(DWORD nStdHandle) {
    fprintf(stderr, "[hook] GetStdHandle(%u)\\n", nStdHandle);   // лог
    return real_GetStdHandle(nStdHandle);                       // форвардинг в настоящую
}
// в .def: GetStdHandle=My_GetStdHandle  — экспорт с тем же именем,
// адрес настоящей функции берётся из оригинальной DLL один раз при инициализации.` },
        { type: 'sub', text: 'Способ 2: winedbg— нативный отладчик Wine' },
        { type: 'p', text: 'У Wineесть свой отладчик, который понимает имена API:`winedbg cff-client.exe`, там — `break kernel32.dll.GetProcAddress` и `continue`. Быстрый способ посмотреть, как программа резолвит функции. Минусы: интерфейс неудобнее gdb,условия на брейки беднее, JIT-код из #223 им неудобно трейсить. Но как «быстрый крючок на API»— незаменим.' },
        { type: 'code', title: 'winedbg: брейк на API по имени', lang: 'bash', code: `winedbg cff-client.exe
# в prompt:
break kernel32.dll.GetProcAddress
continue
# смотришь аргументы на каждом вызове; quit — выход` },
        { type: 'sub', text: 'Способ 3: gdb attach + hbreak— универсальный' },
        { type: 'p', text: 'PEпод Wine— обычный Linux-процесс: `gdb -p$(pgrep cff-client)` (после ptrace_scope=0,см. r06-ch2),`hbreak *addr` на адрес вызова (адрес из Ghidra +база модуля), `finish`, `x/s $rax`. Универсально: работает и на JIT-код, и на статические вызовы, и на то, что Wineне реализует (в #193 SystemFunction033— Wineеё не имеет, и АВТОР инжектировал свой RC4в code cave;лови данные по адресу, а не по имени API).' },
        { type: 'sub', text: 'Кейс #193: почему это всё важно' },
        { type: 'p', text: 'Программа хукает GetProcAddress (MinHook),зовёт отсутствующую в Wine SystemFunction033 (RC4с инжектом в code cave),а «криптоданные» флага строятся не из кода, а из ТАБЛИЦЫ ЭКСПОРТОВ поставляемой с таской kernel32.dll: Mersenne Twisterс сидом 0x1337выбирает 16имён экспортов, последние 4символа каждого — буфер, потом dword-трансформация и RC4, memcmpс эталоном. Без понимания хуков задача выглядит безумной («почему импорты ведут не туда?»); с ними — механической: (1)не верь импортам, смотри возвраты; (2)«стандартная» библиотека в папке таски — НЕ стандартная; (3)данные могут жить в таблицах (экспорты, ресурсы), а не в коде.' },
        { type: 'sub', text: 'Чеклист: когда что применять' },
        { type: 'table', head: ['Ситуация', 'Инструмент', 'Почему'], rows: [
            ['локальный ELF: какие файлы/сеть', 'strace -f -e trace=openat,connect,...', 'syscalls — честный дневник, три секунды на запуск'],
            ['ELF, интересуют strcmp/memcmp', 'ltrace -e memcmp+strcmp', 'аргументы сравнения видны прямо'],
            ['нужна память процесса (ключ, строка)', '/proc/pid/mem + maps', 'обходит любую обфускацию, нужны только права'],
            ['голый TCP-протокол', 'свой proxy.py из ch2', 'полный лог кадрами, replay бесплатно'],
            ['HTTP/WebSocket/socket.io', 'mitmproxy --mode reverse / python-socketio', 'WS-фреймы как текст, события как JSON'],
            ['PE под Wine: как резолвит функции', 'winedbg break по имени API', 'нативный отладчик Wine, понимает имена'],
            ['PE под Wine: точный срез данных', 'gdb attach + hbreak + finish', 'работает на JIT и статике, смотри фактический возврат'],
            ['PE: лог всех вызовов API', 'прокси-DLL с форвардингом', 'тихий, полный лог; дорого в поддержке'],
            ['Android: перехват на живом объекте', 'frida (за рамками модуля)', 'Java/Native хуки без пересборки — Глава 11 методички'],
          ] },
        { type: 'callout', variant: 'warn', title: 'Главное правило после любого хука', text: 'Смотри ФАКТИЧЕСКИЙ ВОЗВРАТ, а не таблицу импортов и не имя функции. Программа может быть захукана сама (#193), APIможет отсутствовать в Wineи подменяться (#193, SystemFunction033),данные могут прийти из таблиц экспортов. Всё, что хочешь утверждать — подтверди значением в регистре/памяти в момент возврата.' },
      ],
    },
  ],
};