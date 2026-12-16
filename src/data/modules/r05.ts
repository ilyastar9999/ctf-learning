/**
 * Crypto/RE Dojo r05 — «JNI: Android-нативки» (расширенная версия).
 * Анатомия JNIEnv и vtable-вызовов, два способа регистрации нативок,
 * полные разборы #116 (Андрей Андреевич) и #226 (Нейропитомец) + чеклист.
 * Источник: ico-prep/duckerz/methodichka-reverse.md + лабы laby-1-2-3.md + solves/116,226.
 */
import type { Module } from '@/data/types';

export const r05: Module = {
  id: 'r05',
  title: 'JNI: Android-нативки',
  tagline: 'Анатомия JNIEnv, vtable-вызовы по офсетам, Java_com-экспорты vs RegisterNatives, разборы #116 и #226, чеклист для .so из APK.',
  icon: 'Smartphone',
  category: 'reverse',
  chapters: [
    {
      id: 'r05-ch1',
      title: 'Анатомия JNI: как Java вызывает натив',
      summary: 'Мост Java→C, служебная шапка из двух аргументов, таблица функций JNIEnv и главный навык — расшифровка vtable-вызовов по смещению.',
      blocks: [
        { type: 'callout', variant: 'info', text: '**Пошаговая лаба по этой главе (команды, адреса, контрольные точки): `laby-1-2-3.md` → ЛАБА 1.** Таски главы: #116 (libnative-lib.so, hard)и #226 (libneurocore.so).Материал: распакованные lib/arm64-v8a/*.so.' },
        { type: 'p', text: 'Открываешь APK-таску, в jadx видишь `public native String processInput(Stringinput)` — и тела метода нет. Реализация лежит в нативной библиотеке `libnative-lib.so`, которую Java загрузила командой `System.loadLibrary("native-lib")`. Мост между Java и C называется **JNI** (Java Native Interface),и вся глава про то, как этот мост читать: что происходит при вызове, как узнавать функции, которые нативка дёргает «в сторону Java»,и где искать сам алгоритм.' },
        { type: 'sub', text: 'Мост по шагам: откуда берётся «каша» аргументов' },
        { type: 'list', ordered: true, items: [
          'Java-код объявляет метод словом `native` — тела у него нет, оно в .so.',
          '`System.loadLibrary("native-lib")` маппит `libnative-lib.so` в процесс приложения.',
          'Виртуальная машина находит функцию в .so и вызывает её. **Но вызывающая сторона — C-совместимая**, поэтому к аргументам Java добавляется служебная шапка из двух параметров.',
        ] },
        { type: 'code', title: 'Служебная шапка JNI-функции', lang: 'c', code: `jstring Java_com_example_app_hard_MainActivity_processInput(
        JNIEnv *env,      // arg0 — мост в Java: указатель на ТАБЛИЦУ УКАЗАТЕЛЕЙ (двойной!)
        jobject thiz,     // arg1 — this (сам MainActivity; для static-методов — jclass)
        jstring input)    // arg2 — вот только тут начинается твой String из Java` },
        { type: 'p', text: 'В декомпиле Ghidraвсё это `undefined8`, и кажется, что функция принимает «какую-то кашу», которую нельзя разобрать. Разбор: **arg0— это JNIEnv\\* (двойной указатель), arg1— jobject,всё остальное — реальные аргументы.** Это не догадка по количеству параметров, а ABI JNI:виртуальная машина физически передаёт их в регистрах x0/x1 (arm64)или по стеку (x86).Всё, что ты видел в Java-сигнатуре, начинается с третьего аргумента. Первое действие после нахождения нативки — поправить сигнатуру руками: ПКМ по функции → Edit Function Signature→ пропиши `JNIEnv *env, jobject thiz, jstringinput`, и декомпил станет читаемым.' },
        { type: 'sub', text: 'JNIEnv— двойной указатель и таблица функций' },
        { type: 'p', text: 'Почему `env` — двойной указатель: `JNIEnv` — это указатель на структуру `JNINativeInterface`, внутри которой лежит **~233указателя на функции**. Каждое действие над Java-объектом (прочитать строку, создать объект, вызвать метод) — это вызов через эту таблицу. Двойной указатель нужен, чтобы VMмогла подменять реализацию таблицы (например, у Zygoteи у приложения), а код оставался одинаковым.' },
        { type: 'code', title: 'Фрагмент структуры JNINativeInterface_ (jni.h)', lang: 'c', code: `struct JNINativeInterface_ {
    void *reserved0; ... void *reserved3;                            // индексы 0–3: резерв
    jint        (*GetVersion)(JNIEnv *);                             // 4
    jclass      (*DefineClass)(...);                                 // 5
    jclass      (*FindClass)(JNIEnv*, const char*);                  // 6 — найти класс по имени
    ...
    jmethodID   (*GetMethodID)(JNIEnv*, jclass, const char*, const char*);  // 33
    ...
    jstring     (*NewStringUTF)(JNIEnv*, const char*);               // 167 — C-строка -> jstring
    const char* (*GetStringUTFChars)(JNIEnv*, jstring, jboolean*);   // 169 — jstring -> C-строка
    void        (*ReleaseStringUTFChars)(JNIEnv*, jstring, const char*);    // 170
    ...
    jint        (*RegisterNatives)(JNIEnv*, jclass, const JNINativeMethod*, jint); // 215
};` },
        { type: 'p', text: 'Порядок функций в этой структуре **закреплён ABI** — Androidможет менять внутренности VMсколько угодно, но индексы не сдвигаются. Поэтому offset,который ты видишь в дизасме, однозначно переводится в имя функции на любом устройстве и любой версии Android— это и делает vtable-чтение надёжным навыком, а не гаданием.' },
        { type: 'code', title: 'Как vtable-вызов выглядит в дизасме (arm64 и x86-64)', lang: 'asm', code: `; arm64: вызов GetStringUTFChars(env, input, 0)
ldr x8, [x0]          ; x8 = *env — загрузили адрес ТАБЛИЦЫ (первое разыменование)
ldr x8, [x8, #0x548]  ; x8 = таблица[0x548/8] = таблица[169] — указатель функции
blr x8                ; вызвали: GetStringUTFChars(env, input, 0)

; то же самое на x86-64, чтобы не теряться в двух архитектурах:
mov rax, [rdi]        ; rax = *env
call [rax+0x548]      ; таблица[0x548/8] = 169 -> GetStringUTFChars` },
        { type: 'p', text: '**Метод чтения: смещение делишь на 8(размер указателя) → получаешь индекс → сверяешь с jni.h.** `0x548 / 8 = 169→ GetStringUTFChars`. Видишь такой вызов — значит, переданный туда jstringможно читать как обычную C-строку, и дальше функция — чистый Cбез всякой Java.Проверка руками в Python— декодер ниже прогоняет строки дизасма через таблицу якорей:' },
        { type: 'code', title: 'Декодер vtable-вызовов', lang: 'python', runnable: true, code: `# Порядок функций в JNINativeInterface_ закреплён ABI — таблица верна на любом Android.
ANCHORS = {
    6:   "FindClass",             # jclass FindClass(env, const char*)
    31:  "GetObjectClass",        # jclass GetObjectClass(env, jobject)
    33:  "GetMethodID",           # jmethodID GetMethodID(env, jclass, name, sig)
    167: "NewStringUTF",          # jstring NewStringUTF(env, const char*) — ВОЗВРАТ
    169: "GetStringUTFChars",     # const char* GetStringUTFChars(env, jstring, 0) — ВХОД
    170: "ReleaseStringUTFChars",
    184: "GetByteArrayElements",
    200: "GetByteArrayRegion",
    215: "RegisterNatives",       # jint RegisterNatives(env, jclass, methods, n)
}

def decode(line):
    """Из строки дизасма вида ldr x8, [x8, #0x548] вытащить имя функции."""
    import re
    m = re.search(r"#(0x[0-9A-Fa-f]+)", line)
    if not m:
        return f"{line!r}: не vtable-вызов (нет #offset)"
    idx = int(m.group(1), 16) // 8
    name = ANCHORS.get(idx, f"неизвестный индекс {idx} (сверь с jni.h)")
    return f"{line!r}: 0x{idx * 8:x}/8 = индекс {idx} -> {name}"

for l in ["ldr x8, [x0]", "ldr x8, [x8, #0x548]", "blr x8",
          "ldr x9, [x9, #0x6B8]", "ldr x9, [x9, #0x30]", "ldr x9, [x9, #0x538]"]:
    print(decode(l))` },
        { type: 'p', text: 'Прогони: 0x548распознался как **GetStringUTFChars (169)** — это ВХОД, нативка читает твой ввод; 0x6B8— **RegisterNatives (215)** — нативка регистрирует себя динамически (про это отдельная глава); 0x30— FindClass, 0x538— NewStringUTF,то есть **ВОЗВРАТ** результата в Java.По паре «вход/выход» сразу видно, где функция берёт данные и где отдаёт результат — а всё, что между ними, твой алгоритм.' },
        { type: 'table', head: ['Индекс', 'Смещение (×8)', 'Функция', 'Что она говорит реверсеру'], rows: [
            ['6', '0x30', 'FindClass', 'нативке нужен класс — рядом лежит его имя в .rodata'],
            ['31', '0xF8', 'GetObjectClass', 'класс переданного объекта (thiz)'],
            ['33', '0x108', 'GetMethodID', 'сейчас будет вызов Java-метода — ищи рядом имя метода и CallVoidMethod'],
            ['167', '0x538', 'NewStringUTF', 'ВОЗВРАТ: C-строка уезжает в Java — часто это и есть флаг'],
            ['169', '0x548', 'GetStringUTFChars', 'ВХОД: jstring → C-строка, твой ввод стал обычным char*'],
            ['170', '0x550', 'ReleaseStringUTFChars', 'конец работы со строкой — после неё буфер невалиден'],
            ['184', '0x5C0', 'GetByteArrayElements', 'byte[] → C-массив'],
            ['200', '0x640', 'GetByteArrayRegion', 'копия байтов массива — то же самое, но в твой буфер'],
            ['215', '0x6B8', 'RegisterNatives', 'динамическая регистрация нативок — см. ch2'],
          ] },
        { type: 'p', text: '**Правило определения аргументов:** не считай аргументы — смотри, какие env-вызовы их употребляют. Видишь `[x8, #0x548]` (GetStringUTFChars)с arg2→ значит arg2и есть твой `String` из Java.Видишь `[x8, #0x5C0]` → argбыл `byte[]`. Это решает и обратную задачу: перепутать порядок веток в декомпиле сложно, когда каждая ветка привязана к известной функции таблицы.' },
        { type: 'callout', variant: 'tip', title: 'Как быстро отличить JNI-функцию от обычной C-функции', text: 'Первый аргумент разыменовывается и по нему идёт дальний косвенный вызов (`ldr x8,[x0]; ldrx8,[x8,#off]; blrx8`) — это vtable JNIEnv,значит функция JNI.Внутри обычной C-функции такого паттерна нет: там либо прямые call,либо вызовы через PLT(импорты, у них имя видно в .rela.plt).' },
      ],
    },
    {
      id: 'r05-ch2',
      title: 'Два способа регистрации нативок',
      summary: 'Экспорт Java_com_... по имени vs RegisterNatives (индекс 215): как найти реализацию каждым путём, что смотреть в .rodata и как читать сигнатуры.',
      blocks: [
        { type: 'p', text: 'Цель первого получаса любой JNI-таски — найти адрес функции-реализации в .so.Есть ровно два способа, которыми она может быть привязана к Java-методу, и оба узнаваемы на глаз. Способ определяется не вкусом автора, а тем, вызывается ли где-то RegisterNatives(индекс 215из таблицы якорей).' },
        { type: 'sub', text: 'Способ 1:экспорт с именем Java_com_...' },
        { type: 'p', text: 'При статической регистрации VMсама собирает имя функции из полного имени Java-метода: `Java_` +пакет +класс +метод, где точки заменяются подчёркиваниями. Функция просто экспортируется из .soпод этим именем — и всё. Следствие для реверсера: имя экспорта сразу говорит, какой Java-метод она реализует, а underscore-хитрости (`_` в имени пакета экранируется как `_1`, перегруженные методы получают `__` и сигнатуру) встречаются редко. Ищется одной командой:' },
        { type: 'code', title: 'Разведка экспортов', lang: 'bash', code: `unzip andrew_andrewich.apk -d unpacked/
cd unpacked/lib/arm64-v8a/
readelf --dyn-syms libnative-lib.so | grep -i java

# вывод:
# ... FUNC  GLOBAL DEFAULT   12 Java_com_example_app_hard_MainActivity_processInput
# символ на месте -> регистрация "статическая" (по имени).` },
        { type: 'p', text: 'Если grepчто-то вернул — маршрут прямой: открываешь .soв Ghidra(архитектура `AARCH64:LE:64:v8A`), в Symbol Treeфильтруешь `Java_`, двойной клик, декомпил, чинишь сигнатуру (см. ch1).Если grepвернул пустоту — символы спрятаны, и это осознанное решение автора: имена функций не попадут в `strings` и в таблицу экспортов. Тогда — способ 2.' },
        { type: 'sub', text: 'Способ 2: RegisterNatives(индекс 215)' },
        { type: 'p', text: 'При динамической регистрации нативка сама сообщает VM:«метод с таким именем и сигнатурой — вот эта C-функция». Происходит это обычно в `JNI_OnLoad` (функция, которую VMвызывает при загрузке библиотеки) или в static-инициализаторах. Почему авторы так делают: имена реализации перестают быть экспортами, `strings` и `readelf` их не показывают, а вместо читаемого `Java_com_..._processInput` в бинарнике лежит обезличенный `sub_12340`. Взамен появляется след, который не спрятать: **вызов `[x0, #0x6B8]`** и структура данных, которую он принимает.' },
        { type: 'code', title: 'Структура JNINativeMethod — разбор по полям', lang: 'c', code: `static JNINativeMethod methods[] = {
    // поле 1: const char* name       — имя JAVA-метода ("processInput"), лежит строкой в .rodata
    // поле 2: const char* signature  — дескриптор "(Ljava/lang/String;)Ljava/lang/String;"
    // поле 3: void* fnPtr            — адрес РЕАЛИЗАЦИИ в .so (то, что ты ищешь)
    { "processInput", "(Ljava/lang/String;)Ljava/lang/String;", (void*)my_real_fn }
};
(*env)->RegisterNatives(env, clazz, methods, 1);
//                              ^clazz получен FindClass'ом (индекс 6) — рядом строка "com/example/..."
//                              ^последний аргумент — число записей в массиве` },
        { type: 'p', text: 'Каждая запись — три указателя: имя, сигнатура, реализация. В дизасме это массив из троек quadword-ов в .data.rel.roили на стеке. Имена и сигнатуры — строки в .rodata,и они **не прячутся**: сигнатуры узнаваемы мгновенно, потому что начинаются со скобки `(...)` — таких строк в обычном бинаре не бывает. Поэтому маршрут такой: в Ghidra`Window → Strings` → ищи строки со скобкой-дескриптором и короткие идентификаторы рядом (это имена методов) → посмотри, кто на них ссылается → рядом окажется массив троек → третий указатель каждой тройки (`fnPtr`) ведёт на реализацию (ПКМ → Follow→ Reference).' },
        { type: 'sub', text: 'Чтение сигнатур: дескрипторная грамматика' },
        { type: 'table', head: ['Символ', 'Java-тип', 'Пример в контексте'], rows: [
            ['Z', 'boolean', '(Z)V — принимает boolean, возвращает void'],
            ['B / C / S', 'byte / char / short', '([BI)I — byte[] и int, возвращает int'],
            ['I / J', 'int / long', 'J — это long (I занято intом, не перепутай)'],
            ['F / D', 'float / double', '(D)D — double в double'],
            ['V', 'void', 'всегда на позиции возврата'],
            ['L<класс>;', 'объект', 'Ljava/lang/String; — обязательно с ; на конце'],
            ['[', 'массив', '[B — byte[], [[I — int[][]'],
          ] },
        { type: 'p', text: 'Читается слева направо: `(Ljava/lang/String;[BI)V` =принимает String, byte[]и int,возвращает void.`(Ljava/lang/String;)Ljava/lang/String;` =String→String. Сигнатура нужна VMдля маппинга типов, а тебе — чтобы понять, какие env-функции ожидать внутри (String→ GetStringUTFChars; byte[]→ GetByteArrayElements/Region)и чинить сигнатуру в Ghidraбез гаданий.' },
        { type: 'callout', variant: 'warn', title: 'Какой ABI брать', text: 'В APKобычно лежат несколько lib/<abi>/ директорий: arm64-v8a, armeabi-v7a,иногда x86_64(для эмуляторов). Адреса и опкоды в них РАЗНЫЕ. Для Ghidraбери arm64-v8a(стандарт современных устройств) — но если файл x86_64,не пугайся: это тот же код, собранный под эмулятор, и его даже удобнее трассировать локально без qemu.' },
      ],
    },
    {
      id: 'r05-ch3',
      title: 'Разбор #116 «Андрей Андреевич»: полный маршрут',
      summary: 'От unzip до known-plaintext-атаки: vtable-вызовы, хеш ah(), bionic rand как прикол среды, XOR-конвейер dwl() и восстановление ключа.',
      blocks: [
        { type: 'p', text: 'Таска: APK«Андрей Андреевич» (hard).В jadx— `com.example.app_hard.MainActivity`: EditText,кнопка, `public native StringprocessInput(String)` из `libnative-lib.so`, плюс обвязка с `Debug.isDebuggerConnected()` и лимитом 3попыток (анти-отладка — её разбор в модуле r06,здесь она не мешает: мы работаем статикой и программу не запускаем). Ввод пользователя превращается в ключ, ключом расшифровывается шифртекст — при совпадении печатается флаг. Разберём весь путь.' },
        { type: 'list', ordered: true, items: [
          '**unzip APK** → `lib/arm64-v8a/libnative-lib.so`.',
          '**readelf --dyn-syms | grep Java_** — символ `Java_com_example_app_hard_MainActivity_processInput` на месте, способ 1.',
          '**Ghidra** (AARCH64:LE:64:v8A) → Symbol Tree → `Java_` → декомпил. Сигнатуру чиним руками: `(JNIEnv*, jobject, jstring)`, возврат `char*`.',
          '**Первый vtable-вызов** — `[x8, #0x548]` = GetStringUTFChars(env, input, 0): твой ввод стал обычной C-строкой. Дальше функция — чистый C, Java больше не появляется.',
          '**Читаем алгоритм** (ниже по шагам), выписываем константы: charset в .rodata на 0x15965, шифртекст 37 байт на 0x15e66.',
          '**Обнаруживаем прикол среды** — `rand()` здесь не glibc (см. ниже).',
          '**Атака known-plaintext** — ключ восстанавливается перебором + словарным скорингом.',
          '**Верификация** — ре-шифрование флага воспроизводит шифртекст побайтово.',
        ] },
        { type: 'code', title: 'Скелет processInput по дизасму (arm64, упрощено)', lang: 'asm', code: `Java_..._processInput:
  ldr  x8, [x0]           ; x8 = *env (таблица)
  ldr  x8, [x8, #0x548]   ; таблица[169] = GetStringUTFChars
  blr  x8                 ; input -> char* (arg2 — твой String из Java)
  bl   coel               ; валидация: длина 5, каждый (c & 0xDF) в [A-Z]
  bl   ah                 ; хеш ключа: h=0x5d3d; x=h^c; x=(x<<3)^(x>>2); h=x*0x45d9f3b
  bl   srand48             ; хеш -> сид генератора
  ; цикл x16: key += "abcdef0123456789"[rand() & 0xF]   (charset @0x15965)
  ; dwl(blob37 @0x15e66, 37, key) = XOR с ключом (i%16) -> reverse -> XOR 0x5A
  ; 100 вызовов rand() в vector<int> — декой, на флаг не влияют` },
        { type: 'sub', text: 'Прикол среды: $bionic rand() \\neq glibc rand()$' },
        { type: 'p', text: 'Самая важная строка разбора. В декомпиле видишь `srand48` и `rand` — на десктопе ты бы сказал «понятно, glibc».Но библиотека собрана под Android,а там libc— **bionic**, и в нём `rand()` — это алиас **`lrand48()`**: 48-битный LCG (x = x·0x5DEECE66D + 0xB,возврат старших 31бита). У glibc`rand()` — аддитивный генератор с фибоначчи-памятью, совсем другая последовательность. **Считать ключ десктопным rand()— никогда не сойдётся.** Это тот класс ловушек, где алгоритм прочитан верно, а ответ не сходится из-за среды, и лечится только знанием платформы. Вторая такая мелочь — `srand48(s)` не просто запоминает сид, а досыпает константу: `seed = (s<< 16) |0x330E`.' },
        { type: 'code', title: 'Полный конвейер: хеш → bionic-рандом → ключ → расшифровка', lang: 'python', runnable: true, code: `A, C = 0x5DEECE66D, 0xB
MASK = (1 << 48) - 1
seed48 = 0

def srand48(s):
    global seed48
    seed48 = ((s << 16) | 0x330E) & MASK   # srand48 досыпает 16 бит-константу!

def lrand48():
    global seed48
    seed48 = (A * seed48 + C) & MASK
    return seed48 >> 17                     # старшие 31 бит — это и есть bionic rand()

def ah(chars):
    """Хеш из .so: h=0x5d3d; x=h^c; x=(x<<3)^(x>>2); h=x*0x45d9f3b (32 бита)."""
    h = 0x5d3d
    for c in chars.encode():
        x = h ^ c
        x = ((x << 3) ^ (x >> 2)) & 0xFFFFFFFF
        h = (x * 0x45d9f3b) & 0xFFFFFFFF
    return h

def derive_key(word):
    """16-символьный hex-ключ: srand48(hash(word)) + 16 раз charset[rand() & 0xF]."""
    srand48(ah(word))
    charset = "abcdef0123456789"
    return "".join(charset[lrand48() & 0xF] for _ in range(16))

def decrypt(ct, key):
    """dwl(): XOR с ключом (i % 16) -> reverse -> XOR 0x5A."""
    ks = key.encode()
    step1 = bytes(c ^ ks[i % 16] for i, c in enumerate(ct))
    return bytes(b ^ 0x5A for b in step1[::-1])

ct = bytes.fromhex(
    "100e0a0209330e4d0c4d0b1e5d3a3d4d24330b07082f3d0b1c0e4c5d0311386c28277b367c")  # 37 байт @0x15e66

print("пример derive_key('hello') =", derive_key("hello"))

# ключ из райтапа (найден known-plaintext атакой ниже):
flag = decrypt(ct, "76b9b68b0eb3708d")
print("флаг:", flag.decode())

# верификация: ре-шифрование воспроизводит ciphertext побайтово
K = "76b9b68b0eb3708d"
enc = bytes(b ^ 0x5A for b in flag)[::-1]
enc = bytes(b ^ ord(K[i % 16]) for i, b in enumerate(enc))
print("ре-шифрование совпало:", enc == ct)` },
        { type: 'p', text: 'Прогони: флаг `DUCKERZ{n4t1v3_C0d3_Is_P0w3rful_1a2b}` расшифровывается, и ре-шифрование совпадает с шифртекстом из .soпобайтово — это и есть пункт «верификация» из чек-листа методички. Обрати внимание, как мало здесь осталось от «Java»:после GetStringUTFCharsзадача — обычная стата с константами из .rodata.' },
        { type: 'sub', text: 'Атака known-plaintext:как ключ был найден' },
        { type: 'p', text: 'Сам ввод (5букв) в райтапе засвечен не был — и это не важно, потому что **флаг не зависит от знания слова**. Ключ — 16hex-символов, порождённых сидом `srand48(hash(слово))`, а проверка расшифровывает известный нам префикс `DUCKERZ{`. Отсюда лестница: (1)перебираем все $52^{5}$слов из [A-Za-z]— для каждого собираем ключ bionic-рандомом; (2)зашифровываем `DUCKERZ{` каждым кандидатом и сравниваем с первыми байтами шифртекста — фильтр отсеивает почти всё, у выживших байты ключа 1–4 фиксированы (`6,b,9,b`) и доворачиваются по позициям (`key[0]=7 → p4=E`, угаданные `RZ{` фиксируют key[15,14,13]валидными hex-символами); (3)остаётся 8hex-байтов ключа $= 16^{8}$вариантов — перебор в Cс charset-фильтром даёт 5.2Mкандидатов, их прогоняет словарный скоринг (leet-нормализация +cracklib-словарь) → единственный полный матч `76b9b68b0eb3708d`. Никакой криптографии здесь нет — есть структура и известный префикс; это тот самый «known-plaintext»,которым решается большинство самодельных шифров в нативках.' },
        { type: 'callout', variant: 'info', title: 'Итог', text: 'Флаг: DUCKERZ{n4t1v3_C0d3_Is_P0w3rful_1a2b}.Навыки: чтение vtableпо офсетам, распознавание «рандома не той libc», known-plaintextпо известному префиксу флага, верификация ре-шифровкой.' },
      ],
    },
    {
      id: 'r05-ch4',
      title: 'Разбор #226 «Нейропетомец»: VM внутри .so + чеклист JNI',
      summary: 'Android Backup → APK → libneurocore.so со стековой VM на 18 опкодов; контейнер NRBC и LCG-XOR расшифровка скриптов; чеклист «видишь .so из APK».',
      blocks: [
        { type: 'p', text: 'Таска #226 — не «нативка-обёртка», а **виртуальная машина внутри .so**, и заодно упражнение в распаковке нестандартных контейнеров. Файл задачи — `neuropet.ab`: это **Android Backup**. Формат простой: 24байта текстового заголовка (ANDROID BACKUP,версия, пароль), дальше — zlib-поток, внутри которого tar-архив с данными приложения, включая сам APK.Распаковывается тремя командами:' },
        { type: 'code', title: 'neuropet.ab → APK', lang: 'bash', code: `head -c 24 neuropet.ab                 # заголовок ANDROID BACKUP (не часть zlib!)
tail -c +25 neuropet.ab | python3 -c "import sys,zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))" > data.tar
mkdir data && tar -xf data.tar -C data
# внутри: apps/com.duckerzlabs.neuropet/a/base.apk` },
        { type: 'list', items: [
          '**lib/*/libneurocore.so** — JNI-библиотека с виртуальной машиной (наш главный объект).',
          '**assets/neuro/brain.bin** — контейнер NRBC со скриптами для VM (2 скрипта: mood 81 байт, devroom 1711 байт).',
          '**assets/neuro/skin.dat** — зашифрованный DEX (LCG-XOR: сид в первых 2 байтах, x = x·0x41C64E6D + 0x3039, байт = (x>>16) & 0xff) — грузится через InMemoryDexClassLoader как скрытый LabActivity (открывается 5 тапами по бренд-слову в AboutActivity в окне 1500 мс).',
          '**assets/neuro/weights.bin** — высокий энтропия, нигде не используется — декой.',
        ] },
        { type: 'p', text: 'В jadx MainActivity— обычный тамагочи: корми, играй, `nMoodTick`. Скрытая LabActivityвызывает `io.run("devroom")` → `io.query(0..3)` → интерфейс рисует «4/4»— четыре сегмента флага. Реализация — в libneurocore.so:JNI-функции `nInit/nRun/nQuery/nMoodTick`, где `nInit` парсит brain.bin.Контейнер и расшифровка — целиком воспроизводимы в Python:' },
        { type: 'code', title: 'Контейнер NRBC и LCG-XOR расшифровка скриптов', lang: 'python', runnable: true, code: `import struct

# первые байты assets/neuro/brain.bin (mood-скрипт целиком, 81 байт шифротекста)
BRAIN = bytes.fromhex(
    "4e52424301000200046d6f6f64ada6db86510000003e9313ad00ba1f230fd57f7b89bd3de"
    "b555577e2a515bd4de7a5c1714661b92996a2eaa613a4b03c6350dd0211bd8126ad44a9db"
    "be215c07a1d45ea254f22fb1cff47552b5e0e185a439b9170d94c73fa4"
)
# (в реальном brain.bin за mood лежит второй скрипт devroom: seed 0xd2020289, 1711 байт)

def lcg_stream(seed, n):
    """Keystream VM: x = x*0x41C64E6D + 0x3039; байт = (x >> 16) & 0xff."""
    x, ks = seed, bytearray()
    for _ in range(n):
        x = (x * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
        ks.append((x >> 16) & 0xFF)
    return ks

def handler_index(op):
    """Формула диспетчера из libneurocore.so."""
    return ((op * 0xB7) & 0xFF) - 75

off = 4
ver, cnt = struct.unpack_from("<HH", BRAIN, off); off += 4
print(f"магия NRBC, v{ver}, скриптов: {cnt}")
for i in range(min(cnt, 1)):   # в сниппет вшит только первый скрипт; второй ('devroom') парсится так же
    nl = BRAIN[off]; off += 1
    name = BRAIN[off:off+nl].decode(); off += nl
    seed, ln = struct.unpack_from("<II", BRAIN, off); off += 8
    code = bytes(a ^ k for a, k in zip(BRAIN[off:off+ln], lcg_stream(seed, ln))); off += ln
    print(f"скрипт {name!r}: seed={seed:#010x}, длина={ln}, расшифровано, первые опкоды: {code[:16].hex()}")
    print("  опкод 0x14 -> handler", handler_index(0x14), "(PUSH imm32)")` },
        { type: 'p', text: 'Прогони: контейнер — магия `NRBC`, версия, число скриптов, и на каждый скрипт: длина имени, имя, seed,длина, шифротекст. Keystream— тот же LCG,что шифровал skin.dat(коэффициенты 0x41C64E6D/0x3039— это знаменитый константный генератор из glibc-рандомов и старых игр; узнав его один раз, ты узнаешь его везде). Сид devroom-скрипта (0xd2020289)лежит прямо в .so— не надо брутфорсить.' },
        { type: 'sub', text: 'VM:как её опознать и декодировать' },
        { type: 'p', text: '`nInit` — не обёртка, а **интерпретатор**: в теле ищи главный цикл-диспетчер. Признак, по которому он узнаётся в декомпиле — арифметика над номером опкода перед переходом: `handler = ((op * 0xB7)& 0xFF) -75`, после чего — jump tableна смещении 0xb10 (18записей). Умножение-по-модулю-вычитание над индексом свитча — почти всегда VMили обфускация, в обоих случаях лечение одно: таблица → хендлеры → программа (маршрут из модуля r01про VM).У этой VMопкодов немного:' },
        { type: 'table', head: ['Опкод', 'Мнемоника', 'Что делает'], rows: [
            ['—', 'PUSH imm32', 'положить 4-байтовую константу на стек'],
            ['—', 'POP / DUP', 'снять / продублировать вершину'],
            ['—', 'ADD / SUB / MUL', 'арифметика над двумя верхними'],
            ['—', 'XOR / SHL / SHR', 'битовые операции'],
            ['—', 'ROL8 imm', 'циклический сдвиг байта на imm'],
            ['—', 'LCG', 'top = top * 0x41C64E6D + 0x3039 — генератор прямо как опкод'],
            ['—', 'EQ', 'сравнение вершин (0/1)'],
            ['—', 'JZ rel32 / JMP rel32', 'условный и безусловный переходы'],
            ['—', 'OUT seg, cnt', 'выдать сегмент: 4-байтовая инструкция — id сегмента и счётчик, байты берутся с вершины стека'],
            ['—', 'HALT', 'останов'],
          ] },
        { type: 'p', text: 'Хендлеры декодируются по jump table,после чего расшифрованный devroom-скрипт дизассемблируется и исполняется (в райтапе — собственная Python-VM +Unicorn-эмуляция .so,результаты совпали — двойная верификация). Скрипт содержит ровно **4инструкции OUT** — по одной на сегмент флага: seg1`DUCKERZ{FR`, seg2`1d0Mp_Sc4n` (в out[2]хранится XOR 2), seg3`_p4G3s_in` (хранится перевёрнутым), seg4`_GamEEE}` (в outstackкак UTF-16 dwordsпо ctx+0x400c).Конкатенация =`DUCKERZ{FR1d0Mp_Sc4n_p4G3s_in_GamEEE}`. Возня с представлениями (XOR-маска, реверс, UTF-16)— типичный финал VM-тасок: флаг доставается из памяти машины, а не из её «логики».' },
        { type: 'callout', variant: 'warn', title: 'Анти-отладка в .so — декой', text: 'В libneurocore.soесть clock()==-1проверки и guard-поток, сканирующий frida/xposed/proc/self/maps.Для статики это пустой шум: мы не запускаем программу, а читаем и эмулируем. Не бойся чекеров в .so— проверь только, не обвязаны ли они вокруг РЕАЛЬНОЙ логики (тогда это r06),и двигайся дальше.' },
        { type: 'sub', text: 'Чеклист: видишь .soиз APK' },
        { type: 'list', ordered: true, items: [
          'Распакуй контейнер: APK — это zip; .ab — заголовок 24 байта → zlib → tar; бывают и XZ/PKCS-обёртки — `file` на каждом слое.',
          'jadx: найди `native`-методы и `System.loadLibrary` — это список функций, реализацию которых ты ищешь.',
          'Возьми `lib/arm64-v8a/*.so`, открой в Ghidra (AARCH64:LE:64:v8A).',
          '`readelf --dyn-syms | grep Java_`: символы есть — способ 1 (по имени); нет — ищи RegisterNatives `[x0, #0x6B8]` и массив JNINativeMethod (способ 2).',
          'Почини сигнатуру (`JNIEnv*, jobject, ...`) и распознай vtable-вызовы: offset/8 → индекс → jni.h. 169 = вход, 167 = возврат.',
          'Дальше — чистый C: выписывай константы из .rodata (charset, шифртекст, сиды) и проверь рандом на «bionic vs glibc».',
          'Увидел switch с арифметикой над опкодом — это VM: таблица → хендлеры → программа. Скрипты VM обычно лежат рядом в assets и зашифрованы LCG-XOR.',
          'Декой-файлы (высокая энтропия, нигде не читаются) и декой-потоки (guard-сканеры) помечай в бумажке и не трогай.',
          'Верифицируй флаг ре-шифровкой или эмуляцией — не по «похоже на флаг».',
        ] },
        { type: 'callout', variant: 'tip', title: 'Куда дальше', text: 'Если нативка не читается статикой (самодекрипция, целостность, сложная VM)— пора в android-динамику: frida-хуки на JNI-функции, эмуляция на Unicornкак в #226. Но в duckerzстатикой закрылись обе JNI-таски — начинай с неё всегда.' },
      ],
    },
  ],
};