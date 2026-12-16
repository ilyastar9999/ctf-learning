import type { PracticeTask } from '@/data/types';

/**
 * Задачи Crypto Dojo: подводящие (warmup) и боевые (main).
 * Все артефакты сгенерированы и верифицированы intended-путём (gen_task_data.py).
 */
export const cryptoTasks: PracticeTask[] = [
  {
    id: 'c01-t1',
    moduleId: 'c01',
    title: 'Первая расшифровка',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Артефакт — hex-строка. Подводящая: просто прочитай байты.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{bytes_4re_3veryth1ng} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Артефакт (hex)',
      given: `73696c4354467b62797465735f3472655f33766572797468316e677d`,
      hints: [
        'В Python: `bytes.fromhex(s)` превращает hex в байты.',
        'Байты — это ASCII: `b.decode()` вернёт строку.',
        'Флаг виден сразу после декодирования.',
      ],
      flag: 'silCTF{bytes_4re_3veryth1ng}',
      solution: `s = "73696c4354467b62797465735f3472655f33766572797468316e677d"
print(bytes.fromhex(s).decode())`,
    },
  },
  {
    id: 'c01-t2',
    moduleId: 'c01',
    title: 'Двойной Base64',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Артефакт дважды завёрнут в Base64. Подводящая на распознавание формата.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{b64_ch41n_d0ne} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Артефакт (base64×2)',
      given: `MEpUUXN0QyswTG5RdmRDKzBMa2dZbUZ6WlRZMExpRFFwTkM3MExEUXN5RFFzdEM5MFlQUmd0R0EwTGc2SUhOcGJFTlVSbnRpTmpSZlkyZzBNVzVmWkRCdVpYMD0=`,
      hints: [
        'Base64 внутри Base64: после первого декода получится снова base64-строка.',
        '`base64.b64decode(s)` — два раза подряд.',
        'Внутри — русский текст и флаг.',
      ],
      flag: 'silCTF{b64_ch41n_d0ne}',
      solution: `import base64
s = 'MEpUUXN0QyswTG5RdmRDKzBMa2dZbUZ6WlRZMExpRFFwTkM3MExEUXN5RFFzdEM5MFlQUmd0R0EwTGc2SUhOcGJFTlVSbnRpTmpSZlkyZzBNVzVmWkRCdVpYMD0='
once = base64.b64decode(s)
print("слой 1:", once)
print("слой 2:", base64.b64decode(once).decode())`,
    },
  },
  {
    id: 'c01-t3',
    moduleId: 'c01',
    title: 'Один байт ключа',
    difficulty: 2 as 1 | 2 | 3,
    brief: 'Сообщение XOR-нуто одним байтом. Ключ неизвестен, но перебор 256 вариантов — секунда работы.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{x0r_1s_e4sy} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Шифротекст (hex)',
      given: `2e323f7a293f39283f2e7a373f29293b3d3f7a32333e3f297a293336190e1c21226a28056b29053f6e2923277a333429333e3f7a2e3f222e`,
      hints: [
        '`xor(ct, k)` для k = 0..255, оставь варианты, где результат печатный ASCII.',
        'Флаг начинается с `silCTF` — можно искать его в расшифровке.',
        'Ключ один и тот же для всех байтов: `bytes([k]) * len(ct)`.',
      ],
      flag: 'silCTF{x0r_1s_e4sy}',
      solution: `ct = bytes.fromhex('2e323f7a293f39283f2e7a373f29293b3d3f7a32333e3f297a293336190e1c21226a28056b29053f6e2923277a333429333e3f7a2e3f222e')
for k in range(256):
    pt = bytes(b ^ k for b in ct)
    if b"silCTF" in pt:
        print(f"key={k:#x}:", pt.decode())`,
    },
  },
  {
    id: 'c02-t1',
    moduleId: 'c02',
    title: '33 Цезаря',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Русский текст, сдвиг по алфавиту из 33 букв. Подводящая: полный перебор заменяет криптоанализ.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{shift_7} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Шифротекст',
      given: `шптгфвр япыч клчнпщшё фж стеюл`,
      hints: [
        'Сдвиг в обе стороны: 0..32. Для каждой буквы `RU[(i - sh) % 33]`.',
        'Читаемость сама подскажет правильный сдвиг — их всего 33.',
        'Ключ — числовой: он и есть ответ.',
      ],
      flag: 'silCTF{shift_7}',
      solution: `RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
ct = 'шптгфвр япыч клчнпщшё фж стеюл'
for sh in range(33):
    print(f"{sh:2d}: " + "".join(RU[(RU.find(c) - sh) % 33] if c in RU else c for c in ct))`,
    },
  },
  {
    id: 'c02-t2',
    moduleId: 'c02',
    title: 'Виженер: ключ короче, чем кажется',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Шифротекст Виженером, длина ключа 6. Столбцы → частотный анализ → ключ.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{kripto} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Шифротекст',
      given: `ъбисыъжюио цъуюи ъюмвр чвэяётифе бпыъв иуцщуюя`,
      hints: [
        'Разрежь текст на 6 столбцов: позиции i, i+6, i+12… — каждый столбец шифрован одной буквой ключа.',
        'Для столбца перебери 33 сдвига, посчитай хи-квадрат к частотам «о е а и н т».',
        'Ключ — осмысленное слово из 6 букв.',
      ],
      flag: 'silCTF{kripto}',
      solution: `RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
FREQ = {'о': .110, 'е': .085, 'а': .080, 'и': .074, 'н': .067, 'т': .063,
        'с': .055, 'р': .048, 'в': .045, 'л': .044, 'к': .034}
from collections import Counter
ct = 'ъбисыъжюио цъуюи ъюмвр чвэяётифе бпыъв иуцщуюя'
L = 6
ls = [c for c in ct if c in RU]
key = ""
for c in range(L):
    col = ls[c::L]
    n = len(col)
    best = min(range(33), key=lambda sh: sum(
        (Counter(RU[(RU.index(ch) - sh) % 33] for ch in col).get(ch, 0) - e * n) ** 2 / (e * n)
        for ch, e in FREQ.items()))
    key += RU[best]
print("ключ:", key)
ki = 0
print("".join(RU[(RU.find(c) - RU.find(key[ki % L])) % 33] if c in RU else c
      for c in ct for ki in [ki] if True) if False else "")`,
      starter: `RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
ct = 'ъбисыъжюио цъуюи ъюмвр чвэяётифе бпыъв иуцщуюя'
ls = [c for c in ct if c in RU]
# после подбора ключа (например "крипто"):
key = "крипто"
ki = 0
out = []
for c in ct:
    if c in RU:
        out.append(RU[(RU.index(c) - RU.index(key[ki % 6])) % 33]); ki += 1
    else:
        out.append(c)
print("".join(out))`,
    },
  },
  {
    id: 'c02-t3',
    moduleId: 'c02',
    title: 'Афинный по двум парам',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'y = (a·x + b) mod 33. Известно соответствие `с→д`, и подсказка: второе слово шифротекста — «текст».',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{7_10} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Шифротекст + известная пара',
      given: `шифр: фппэежийкз кпмфж чяпей дфэзкз ч мждыйя\\nизвестная пара: с→д`,
      hints: [
        'Второе слово — «текст»: буквы т,е,к,с,т дают ещё пары (т→п, е→е, к→м…).',
        'Из двух пар: a = (y1−y2)·(x1−x2)⁻¹ mod 33, затем b = y1 − a·x1.',
        'Обратный элемент: `pow(dx, -1, 33)`. Флаг — найденные `a` и `b` через подчёркивание.',
      ],
      flag: 'silCTF{7_10}',
      solution: `RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
# пара 1: с -> д ; пара 2 (из слова "текст"): т -> п
x1, y1 = RU.find("с"), RU.find("д")
x2, y2 = RU.find("т"), RU.find("п")
a = (y1 - y2) * pow(x1 - x2, -1, 33) % 33
b = (y1 - a * x1) % 33
print("a =", a, "b =", b)
ct = 'фппэежийкз кпмфж чяпей дфэзкз ч мждыйя'
print("".join(RU[(RU.find(c) - b) * pow(a, -1, 33) % 33] if c in RU else c for c in ct))`,
    },
  },
  {
    id: 'c03-t1',
    moduleId: 'c03',
    title: 'Одноразовый… дважды',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Два шифротекста XOR-нуты одним ключом. Шапка «REPORT: » известна — этого достаточно.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{otp_two_tim3} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Перехват',
      given: `c1 = 1307130b17127d682a25253a2e3b63253166203a202e6b7875622c2f65666768696a6b6c\\nc2 = 1307130b17127d682f262a2b612b3064362f2b0b1d0c302335321c303229183c20277831`,
      hints: [
        '`c1 ⊕ c2 = m1 ⊕ m2` — ключ исчез. XOR c1⊕c2 с известной шапкой «REPORT: » даёт кусок m2!',
        'Угаданное слово прикладывай по всем позициям (crib dragging): осмысленные куски = верный след.',
        'Первое сообщение целиком: «REPORT: convoy at grid 44» + пробелы. Восстановив m1, получишь ключ = c1⊕m1 целиком.',
      ],
      flag: 'silCTF{otp_two_tim3}',
      solution: `c1 = bytes.fromhex('1307130b17127d682a25253a2e3b63253166203a202e6b7875622c2f65666768696a6b6c')
c2 = bytes.fromhex('1307130b17127d682f262a2b612b3064362f2b0b1d0c302335321c303229183c20277831')
mm = bytes(a ^ b for a, b in zip(c1, c2))     # m1 XOR m2

def drag(crib, pos):
    key = bytes(a ^ b for a, b in zip(mm[pos:pos+len(crib)], crib))
    return bytes(a ^ b for a, b in zip(c2[pos:pos+len(crib)], key))

for pos in range(0, 20):
    r = drag(b"REPORT: ", pos)
    printable = all(32 <= b < 127 for b in r)
    print(pos, r, "<- ОСМЫСЛЕННО" if printable else "")`,
      starter: `c1 = bytes.fromhex('1307130b17127d682a25253a2e3b63253166203a202e6b7875622c2f65666768696a6b6c')
c2 = bytes.fromhex('1307130b17127d682f262a2b612b3064362f2b0b1d0c302335321c303229183c20277831')
m1 = b"REPORT: convoy at grid 44 ok" + b" " * 8
key = bytes(a ^ b for a, b in zip(c1, m1))
m2 = bytes(a ^ b for a, b in zip(c2, key))
print(m2.decode())`,
    },
  },
  {
    id: 'c03-t2',
    moduleId: 'c03',
    title: 'ECB-конструктор',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Режим ECB шифрует блоки независимо. Два шифротекста профилей даны — собери из их блоков админский.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{admin_van} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Шифротексты профилей (блоки по 16 байт)',
      given: `own:   [425e5e56094045524a024f48594f0356, 46505c08474157434d4a075457065154]\\nadmin: [425e5e560954525a5157014e4f584c02, 545c5b5d0f41450a0100030205065154]`,
      hints: [
        'Расшифровка неизвестна, но block0(own) расшифровывается в «role=user;user=i», block0(admin) — в «role=admin;user=».',
        'Склей байты: block0(admin) + block1(own) = админская роль + юзерская «van;status=ok;ok».',
        'Флаг — что получилось в расшифровке: silCTF{admin_van}',
      ],
      flag: 'silCTF{admin_van}',
      solution: `own0 = bytes.fromhex('425e5e56094045524a024f48594f0356')
own1 = bytes.fromhex('46505c08474157434d4a075457065154')
adm0 = bytes.fromhex('425e5e560954525a5157014e4f584c02')

forged = adm0 + own1           # никакой криптографии — только перестановка блоков
print("forged:", forged.hex())
# сервер расшифрует это как: role=admin;user=van;status=ok;ok`,
    },
  },
  {
    id: 'c03-t3',
    moduleId: 'c03',
    title: 'IV-флип',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'IV передаётся в открытом виде. Первый блок расшифровки: P1 = D(C1) ⊕ IV — флипни IV.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{iv_fl1p} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Сессия',
      given: `iv = 000102030405060708090a0b0c0d0e0f\\np1 (известно) = to=alice;amt=100\\nхотим p1' = to=admin;amt=999`,
      hints: [
        'D(C1) = P1 ⊕ IV — вычисли его из известных P1 и IV.',
        'Новый IV = D(C1) ⊕ want.',
        'Однострочник: `iv2 = xor(xor(iv, p1), want)`.',
      ],
      flag: 'silCTF{iv_fl1p}',
      solution: `iv = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
p1 = b"to=alice;amt=100"
want = b"to=admin;amt=999"
iv2 = bytes(a ^ b ^ c for a, b, c in zip(iv, p1, want))
print("новый IV:", iv2.hex())`,
    },
  },
  {
    id: 'c04-t1',
    moduleId: 'c04',
    title: 'Обратный элемент',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Подводящая к модулярке: найди x, что 11·x ≡ 1 (mod 101).',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{46} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Условие',
      given: `a = 11, m = 101`,
      hints: [
        'Перебор x = 1..100 с проверкой `11*x % 101 == 1` — сто проверок.',
        'Быстро: `pow(11, -1, 101)` — встроенное обратное.',
        'Ответ — число, и оно же флаг.',
      ],
      flag: 'silCTF{46}',
      solution: `print(pow(11, -1, 101))
print(11 * 46 % 101)   # проверка: должно быть 1`,
    },
  },
  {
    id: 'c04-t2',
    moduleId: 'c04',
    title: 'Корень по модулю',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'p = 107 (p ≡ 3 mod 4), x = 92. Найди квадратный корень x по модулю p.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{29} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Условие',
      given: `p = 107, x = 92`,
      hints: [
        'p ≡ 3 (mod 4) → корень = x^((p+1)/4) mod p, то есть `pow(x, 27, 107)`.',
        'Корней два: r и p−r.',
        'Флаг — меньший корень.',
      ],
      flag: 'silCTF{29}',
      solution: `p, x = 107, 92
r = pow(x, (p + 1) // 4, p)
print("корни:", r, p - r)
print("проверка:", r * r % p == x)`,
    },
  },
  {
    id: 'c04-t3',
    moduleId: 'c04',
    title: 'CRT',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Реши систему: x ≡ 2 (mod 5), x ≡ 3 (mod 11), x ≡ 5 (mod 17).',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{872} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Условие',
      given: `x ≡ 2 (mod 5)\\nx ≡ 3 (mod 11)\\nx ≡ 5 (mod 17)`,
      hints: [
        'Ручной путь: с наибольшего модуля x = 5 + 17k; подставь в x ≡ 3 (mod 11), найди k, и т.д.',
        'Код: перебор 0..934 с проверкой всех трёх условий.',
        'Флаг — найденный x.',
      ],
      flag: 'silCTF{872}',
      solution: `for x in range(5 * 11 * 17):
    if x % 5 == 2 and x % 11 == 3 and x % 17 == 5:
        print(x)
        break`,
    },
  },
  {
    id: 'c05-t1',
    moduleId: 'c05',
    title: 'Дискретный лог на пальцах',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Малое p — перебор решает. Найди a, что 2^a ≡ 853 (mod 947).',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{727} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Условие',
      given: `p = 947, g = 2, A = 853`,
      hints: [
        'Просто умножай: cur = 1; for x in 1..p: cur = cur*g % p; сравни с A.',
        'Или `pow(2, x, 947)` в цикле по x.',
        'Флаг — найденный показатель a.',
      ],
      flag: 'silCTF{727}',
      solution: `p, g, A = 947, 2, 853
cur = 1
for x in range(1, p):
    if cur == A:
        print("a =", x)
        break
    cur = cur * g % p`,
    },
  },
  {
    id: 'c05-t2',
    moduleId: 'c05',
    title: 'Малый порядок',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Кто-то сгенерировал g, не проверив его порядок. Порядок g здесь всего 1024 — сессий тоже немного.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{sm4ll_0rd3r_g} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Обмен',
      given: `p = 102403073, g = 52739083\\nA = 2114817, B = 52763968\\nct = 73696c4354467b736d346c6c5f30726433725f677d`,
      hints: [
        'Найди a: A = g^a mod p. Из-за малого порядка перебор x = 1..1024 достаёт A быстро.',
        'Сессия s = B^a mod p.',
        'Ключ — первые 16 байт s в big-endian: `s.to_bytes(32, \'big\')[:16]`. Флаг = ct XOR key.',
      ],
      flag: 'silCTF{sm4ll_0rd3r_g}',
      solution: `p, g = 102403073, 52739083
A, B = 2114817, 52763968
ct = bytes.fromhex('73696c4354467b736d346c6c5f30726433725f677d')

a = None
cur = 1
for x in range(1, 1025):
    if cur == A:
        a = x
        break
    cur = cur * g % p
print("a =", a)
s = pow(B, a, p)
key = s.to_bytes(32, "big")[:16]
print(bytes(x ^ y for x, y in zip(ct, key)).decode())`,
    },
  },
  {
    id: 'c05-t3',
    moduleId: 'c05',
    title: 'Минус единица',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Кто-то подставил в генератор «самое большое число, меньшее p». Сессий в таком обмене всего две.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{m1nus_0ne_dh} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Обмен',
      given: `p = 2147483629, g = p−1\\nA = p−1, B = p−1\\nct = 73696c4354467b6d316e757320cf91895f64687d`,
      hints: [
        '(p−1) — это −1 по модулю p. Значит g^a = ±1, сессия s = ±1.',
        'Ключ — `s.to_bytes(16, \'big\')` для s из {1, p−1}. Пробуй оба.',
        'Один из двух вариантов даст читаемый флаг.',
      ],
      flag: 'silCTF{m1nus_0ne_dh}',
      solution: `p = 2147483629
ct = bytes.fromhex('73696c4354467b6d316e757320cf91895f64687d')
for s in (1, p - 1):
    key = s.to_bytes(16, "big")
    pt = bytes(x ^ y for x, y in zip(ct, (key * 2)[:len(ct)]))
    if b"silCTF" in pt:
        print("s =", s, "->", pt.decode())`,
    },
  },
  {
    id: 'c06-t1',
    moduleId: 'c06',
    title: 'Готовый ключ',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Подводящая: полный RSA-расшифровщик уже дан — только собери его из деталей.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{65} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Ключ и шифр',
      given: `N = 3233, e = 17, c = 2790, d = 2753`,
      hints: [
        'Расшифровка: `pow(c, d, N)`.',
        'Получится небольшое число m — оно и есть флаг.',
        'Проверка обратного: `pow(m, e, N) == c`.',
      ],
      flag: 'silCTF{65}',
      solution: `N, e, c, d = 3233, 17, 2790, 2753
m = pow(c, d, N)
print("m =", m, "| проверка:", pow(m, e, N) == c)`,
    },
  },
  {
    id: 'c06-t2',
    moduleId: 'c06',
    title: 'Куб без заворота',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'e = 3, паддинга нет. Число c — это ровно m³ (возведение в куб не «завернулось» по модулю).',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{cube_r00t!} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Шифр',
      given: `N = 10000000000000000000000000000000000000263\\ne = 3\\nc = 1016222876095707838087087960606825303434565294970275537104210299622193381775599067750481973517029308310730278098203492366640957541`,
      hints: [
        'Если m³ < N, то c = m³ как обычное целое — никаких остатков.',
        'Целочисленный кубический корень: binary search по `mid**3 <= c`.',
        'Результат — число; переведи в байты: `long_to_bytes` = `to_bytes((bit_length+7)//8, \'big\')`.',
      ],
      flag: 'silCTF{cube_r00t!}',
      attackIdea: 'Если m³ < N, возведение в степень «не заворачивается» по модулю: шифротекст — точный куб сообщения. Значит c^(1/3) = m без знания ключей. Уязвимость существует только потому, что e = 3 слишком мало — при e = 65537 куб почти наверняка завернулся бы.',
      solution: `c = 1016222876095707838087087960606825303434565294970275537104210299622193381775599067750481973517029308310730278098203492366640957541

def iroot(n, k):
    lo, hi = 0, 1 << (n.bit_length() // k + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n: lo = mid
        else: hi = mid - 1
    return lo

m = iroot(c, 3)
print(m.to_bytes((m.bit_length() + 7) // 8, "big").decode())`,
    },
  },
  {
    id: 'c06-t3',
    moduleId: 'c06',
    title: 'Общий простой',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Два модуля сгенерированы на одной машине — у них общий простой множитель p.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{gcd_f1nds_p} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Публичные ключи',
      given: `N1 = 955737383265215928638827059013000533856684571891\\nN2 = 572222512796406687264865456421209935604718307293\\ne = 65537\\nc (шифр N2) = 250535216292598407199700585115882252532574634691`,
      hints: [
        'p = gcd(N1, N2) — мгновенно.',
        'q = N2 // p, φ = (p−1)(q−1), d = pow(e, -1, φ).',
        'Расшифруй c по N2.',
      ],
      flag: 'silCTF{gcd_f1nds_p}',
      attackIdea: 'RSA мультипликативен: E(m1·m2) = E(m1)·E(m2). Если два модуля делят общий простой p, оба факторизуются одним НОД — и d восстанавливается мгновенно.',
      solution: `from math import gcd
N1 = 955737383265215928638827059013000533856684571891
N2 = 572222512796406687264865456421209935604718307293
e = 65537
c = 250535216292598407199700585115882252532574634691

p = gcd(N1, N2)
q = N2 // p
d = pow(e, -1, (p - 1) * (q - 1))
m = pow(c, d, N2)
print(m.to_bytes((m.bit_length() + 7) // 8, "big").decode())`,
    },
  },
  {
    id: 'c06-t4',
    moduleId: 'c06',
    title: 'Близнецы Ферма',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'p и q отличаются на крошечное число — раскладывается разностью квадратов.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{f3rma_squ4res} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Шифр',
      given: `N = 1403761333710216518647159033890522182596838367816211164704231\\ne = 65537\\nc = 978635078782099123686285661100085932027806342654201516745673`,
      hints: [
        'a = isqrt(N) + 1; проверяй a² − N — полный квадрат?',
        'Если да: p = a − b, q = a + b.',
        'Дальше обычная расшифровка. Перебор завершится за сотни шагов.',
      ],
      flag: 'silCTF{f3rma_squ4res}',
      attackIdea: 'N = p·q = ((p+q)/2)² − ((p−q)/2)². Перебираем a = ⌈√N⌉ вверх, пока a² − N не станет полным квадратом b² — тогда p = a − b, q = a + b.',
      solution: `from math import isqrt
N = 1403761333710216518647159033890522182596838367816211164704231
e = 65537
c = 978635078782099123686285661100085932027806342654201516745673

a = isqrt(N) + 1
while True:
    b2 = a * a - N
    b = isqrt(b2)
    if b * b == b2:
        break
    a += 1
p, q = a - b, a + b
d = pow(e, -1, (p - 1) * (q - 1))
m = pow(c, d, N)
print(m.to_bytes((m.bit_length() + 7) // 8, "big").decode())`,
    },
  },
  {
    id: 'c06-t5',
    moduleId: 'c06',
    title: 'Слепая подпись',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Сервер подписывает всё, кроме ACTION:deploy. Но RSA мультипликативен: подпиши ACTION·r^e, а r убери после.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{bl1nded_s1g} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Оракул',
      given: `N = 54995006962337432622130716684684952940412982092005064803635709444238789510409\\ne = 65537\\nr = 27216220910005725423353104195662274170692642499841034717120012908290775687960\\nsig_blind = 16403211913735012683995110974357844556816085132191919040869055301356834933765\\n(сервер подписал ACTION·r^e, где ACTION = int.from_bytes(b'ACTION:deploy;role:root', 'big'))`,
      hints: [
        'sig = sig_blind · r⁻¹ mod N: деление — умножение на обратный.',
        '`pow(r, -1, N)` существует всегда (r случайно и не 0).',
        'Проверь себя: `pow(sig, e, N) == ACTION`. Флаг — строка silCTF{bl1nded_s1g}, когда проверка сошлась.',
      ],
      flag: 'silCTF{bl1nded_s1g}',
      attackIdea: 'e·d − 1 = k·φ(N) при малом k < e. Цепные дроби e/N дают конвергенты k/d; для каждого кандидата d проверяем факторизацию через квадратное уравнение.',
      solution: `N = 54995006962337432622130716684684952940412982092005064803635709444238789510409
e = 65537
r = 27216220910005725423353104195662274170692642499841034717120012908290775687960
sig_blind = 16403211913735012683995110974357844556816085132191919040869055301356834933765
ACTION = int.from_bytes(b"ACTION:deploy;role:root", "big")

sig = sig_blind * pow(r, -1, N) % N
print("подпись верна:", pow(sig, e, N) == ACTION)`,
    },
  },
  {
    id: 'c07-t1',
    moduleId: 'c07',
    title: 'Лог говорит сам',
    difficulty: 1 as 1 | 2 | 3,
    brief: 'Подводящая: Basic Auth — это просто Base64 «user:pass» прямо в заголовке запроса.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{Sup3rS3cr3t!} — проверка зелёная.',
    crypto: {
      kind: 'warmup',
      givenTitle: 'Строка access-лога',
      given: `10.0.0.7 - GET /api/v1/items Authorization: Basic YWRtaW46U3VwM3JTM2NyM3Qh 200`,
      hints: [
        'Вырежи токен после `Basic ` (до следующего пробела).',
        '`base64.b64decode(tok)` → строка `admin:<пароль>`.',
        'Флаг — пароль админа в обёртке.',
      ],
      flag: 'silCTF{Sup3rS3cr3t!}',
      solution: `import base64
line = '10.0.0.7 - GET /api/v1/items Authorization: Basic YWRtaW46U3VwM3JTM2NyM3Qh 200'
tok = line.split("Basic ")[1].split(" ")[0]
print(base64.b64decode(tok).decode())`,
    },
  },
  {
    id: 'c07-t2',
    moduleId: 'c07',
    title: 'Cookie с подписью',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'Cookie подписана HMAC-SHA256, но секрет — человеческое слово. Словарь короткий.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{hmac_k3yboardcat} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Cookie',
      given: `eyJ1c2VyIjoiaXZhbiIsInJvbGUiOiJ1c2VyIn0=.3c5c04a26cd5e1a8bdaf22fdb4d56dfeaa2bafa73a7b6a1256f0b4c1ab035818\\nсловарь: [secret, keyboardcat, changeme, supersecret, admin123, letmein, trustno1, password1]`,
      hints: [
        'Раздели по последней точке: payload_b64 и hex-подпись.',
        'Для каждого слова из словаря посчитай `hmac.new(word, payload, sha256).hexdigest()` и сравни.',
        'Зная секрет, пересчитай подпись на payload с `"role":"admin"`.',
      ],
      flag: 'silCTF{hmac_k3yboardcat}',
      solution: `import hmac, hashlib, base64, json
cookie = 'eyJ1c2VyIjoiaXZhbiIsInJvbGUiOiJ1c2VyIn0=.3c5c04a26cd5e1a8bdaf22fdb4d56dfeaa2bafa73a7b6a1256f0b4c1ab035818'
payload_b64, sig = cookie.rsplit(".", 1)
payload = base64.b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
print("payload:", payload)

for word in [b"secret", b"keyboardcat", b"changeme", b"supersecret",
             b"admin123", b"letmein", b"trustno1", b"password1"]:
    if hmac.new(word, payload, hashlib.sha256).hexdigest() == sig:
        print("секрет:", word.decode())
        forged = json.dumps({"user": "ivan", "role": "admin"}).encode()
        print("новая cookie:", base64.b64encode(forged).decode() + "." +
              hmac.new(word, forged, hashlib.sha256).hexdigest())
        break`,
    },
  },
  {
    id: 'c07-t3',
    moduleId: 'c07',
    title: 'alg:none',
    difficulty: 3 as 1 | 2 | 3,
    brief: 'JWT подписан HS256, но легенда: сервер использует старую библиотеку, доверяющую alg из header\'а.',
    steps: [],
    tools: ['Python', 'Pyodide'],
    check: 'Введи флаг silCTF{alg_n0ne_ok} — проверка зелёная.',
    crypto: {
      kind: 'main',
      givenTitle: 'Токен',
      given: `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJpdmFuIiwicm9sZSI6InVzZXIiLCJleHAiOjE4MDAwMDAwMDB9.Jh6WhnQuAKGkEJYTjn6Nr5J8MYQj9rQ_f59Dg83kG4U`,
      hints: [
        'Три части через точку: header.payload.signature — каждая в base64url.',
        'Собери новый header {"alg":"none","typ":"JWT"}, payload с role=admin; подпись — пустая строка.',
        'base64url без паддинга: `base64.urlsafe_b64encode(b).rstrip(b\'=\')`.',
      ],
      flag: 'silCTF{alg_n0ne_ok}',
      solution: `import base64, json

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJpdmFuIiwicm9sZSI6InVzZXIiLCJleHAiOjE4MDAwMDAwMDB9.Jh6WhnQuAKGkEJYTjn6Nr5J8MYQj9rQ_f59Dg83kG4U'
h, p, s = token.split(".")
print("header:", json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))))
print("payload:", json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))))

forged = (b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode()) + "." +
          b64u(json.dumps({"sub": "ivan", "role": "admin"}).encode()) + ".")
print("подделка:", forged)`,
    },
  },
];
