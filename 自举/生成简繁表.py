# 环境矩阵见 docs/生成器环境.md（仅开发期运行；自举构建链不依赖本脚本）。
# 简繁库表生成器（2026-12-20 简繁批）：CLDR 46 Simplified-Traditional.xml → 库/简繁.tsnow 数据区。
# 数据源（官方原文，仓内夹具、SHA-256 钉在本脚本 PINS；不符即停）：
#   https://unicode.org/Public/cldr/46/core.zip（34,181,233 B；
#   SHA-256 fbce9c2275862ad26668fb34783fe6c339f3d92ddfeb5a10a1775fb58181a15d）
#   内 common/transforms/Simplified-Traditional.xml 原样入库；许可 UNICODE LICENSE V3
#   （tests/fixtures/cldr-46/LICENSE.txt）。
# 取值规则：只取无变量、无字符类、无上下文的直接规则（↔ 双向／→ 仅简转繁／← 仅繁转简）：
#   单一字→单一字 入字符表（简→繁 2,789、繁→简 3,080）；
#   其余（多字词或一对多）入短语表（简→繁 857、繁→简 878），最长匹配优先；
#   9 条上下文/变量规则不静默改写，清单固定在本脚本 COMPLEX_RULES，记债于库头与创新路线。
# 表形（39 进制字母表＝ASCII 标点与数字共 39 字、不含字母，见库内常量 _表母——码点升序＝数值升序，
#        故定长记录可直接按文字比较做二分；无反斜杠／花括号／壳符，字面量零转义；
#        不含字母＝数据区不会与任何词形巧合，避开卫生闸机器词表）：
#   _表转繁／_表转简  定长 8 字符记录（源码点 4 字符＋目标码点 4 字符），按源码点升序。
#   _词转繁／_词转简  变长记录（词长 1 字符＋词码点 4×词长＋值长 1 字符＋值码点 4×值长），
#                     按键码点序排列；库加载时解码为字典，转换时按最长词匹配。
# 无 unicodedata 钉：本脚本只读 CLDR 原文，不依赖 Python Unicode 数据库版本。
# 用法：python 自举/生成简繁表.py           # 重写 库/简繁.tsnow 数据区
#       python 自举/生成简繁表.py --check   # 只校验数据区与固定来源一致（不写盘）
import argparse
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'tests' / 'fixtures'
FIXTURE = 'cldr-46/Simplified-Traditional.xml'
PINS = {
    FIXTURE: 'cae65b712ce0acdc568a453f24570f6a5a646acbbfc7521c8e73faf112239aa6',
    'cldr-46/LICENSE.txt': '743308f92225393665b0722b73418b4d4061fd2163e8e9c38b3368904acf19d6',
}
ALPHABET = ''.join(chr(c) for c in range(0x21, 0x7F)
                   if not chr(c).isalpha() and chr(c) not in '\\{}')
assert (len(ALPHABET) == 39 and list(ALPHABET) == sorted(ALPHABET)
        and not any(c.isalpha() for c in ALPHABET)), '字母表须 39 字、码点升序、不含字母'
BASE = len(ALPHABET)
CP_DIGITS = 4                        # 码点 4 位：39^4 ＞ 0x10FFFF
CHAR_REC = CP_DIGITS * 2             # 字符表定长记录：源码点 4＋目标码点 4
FROZEN_SIMPLE = 4212
FROZEN_CHARS = {'fwd': 2789, 'rev': 3080}
FROZEN_PHRASES = {'fwd': 857, 'rev': 878}
COMPLEX_RULES = [
    '$SCDigit = [零一二三四五六七八九十百千万亿两]',
    '$TCDigit = [零一二三四五六七八九十百千萬億兩]',
    '$SCDigit { 余 → 餘',
    '$SCDigit { 海里 → 海里',
    '$SCDigit { 斗 → 斗',
    '周 } $SCDigit → 週',
    '$SCDigit { 只 → 隻',
    '$SCDigit { 出 } 戏 → 齣',
    '丰}[度情茸姿神采]→丰',
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(rel):
    path = DATA / rel
    if not path.is_file():
        raise SystemExit('夹具缺失：%s' % path)
    if sha256(path) != PINS[rel]:
        raise SystemExit('夹具 SHA-256 不符：%s' % rel)
    return path.read_text(encoding='utf-8')


def enc(value, width):
    chars = [ALPHABET[0]] * width
    for k in range(width - 1, -1, -1):
        chars[k] = ALPHABET[value % BASE]
        value //= BASE
    if value:
        raise SystemExit('编码越界')
    return ''.join(chars)


def dec(text):
    value = 0
    for ch in text:
        value = value * BASE + ALPHABET.index(ch)
    return value


def encode_chars(table):
    rows = []
    for ch in sorted(table, key=ord):
        target = table[ch]
        if len(ch) != 1 or len(target) != 1:
            raise SystemExit('字符表含非单字项：%r→%r' % (ch, target))
        rows.append(enc(ord(ch), CP_DIGITS) + enc(ord(target), CP_DIGITS))
    body = ''.join(rows)
    if len(body) != CHAR_REC * len(table):
        raise SystemExit('字符表记录长度不符')
    return body


def encode_phrases(table):
    rows = []
    for key in sorted(table):
        val = table[key]
        if not (1 <= len(key) <= BASE and 1 <= len(val) <= BASE):
            raise SystemExit('短语长度越界：%r→%r' % (key, val))
        rows.append(enc(len(key), 1)
                    + ''.join(enc(ord(c), CP_DIGITS) for c in key)
                    + enc(len(val), 1)
                    + ''.join(enc(ord(c), CP_DIGITS) for c in val))
    body = ''.join(rows)
    if len(body) < len(table) * 2:
        raise SystemExit('短语表编码异常')
    return body


def decode_chars(body):
    if len(body) % CHAR_REC:
        raise SystemExit('字符表长度不是 8 的倍数')
    out = {}
    prev = -1
    for k in range(0, len(body), CHAR_REC):
        src = dec(body[k:k + CP_DIGITS])
        dst = dec(body[k + CP_DIGITS:k + CHAR_REC])
        if src <= prev:
            raise SystemExit('字符表源码点未严格升序')
        prev = src
        if src == dst:
            raise SystemExit('字符表含自映射')
        ch, target = chr(src), chr(dst)
        if ch in out:
            raise SystemExit('字符表重复：%r' % ch)
        out[ch] = target
    return out


def decode_phrases(body):
    out = {}
    i = 0
    n = len(body)
    while i < n:
        klen = dec(body[i:i + 1])
        i += 1
        if not (1 <= klen <= BASE):
            raise SystemExit('短语表词长非法：%d' % klen)
        seg = body[i:i + CP_DIGITS * klen]
        if len(seg) != CP_DIGITS * klen:
            raise SystemExit('短语表截断（词）')
        key = ''.join(chr(dec(seg[t:t + CP_DIGITS])) for t in range(0, len(seg), CP_DIGITS))
        i += len(seg)
        vlen = dec(body[i:i + 1])
        i += 1
        if not (1 <= vlen <= BASE):
            raise SystemExit('短语表值长非法：%d' % vlen)
        seg = body[i:i + CP_DIGITS * vlen]
        if len(seg) != CP_DIGITS * vlen:
            raise SystemExit('短语表截断（值）')
        val = ''.join(chr(dec(seg[t:t + CP_DIGITS])) for t in range(0, len(seg), CP_DIGITS))
        i += len(seg)
        if key in out:
            raise SystemExit('短语表重复：%r' % key)
        if key == val:
            raise SystemExit('短语表含恒等项：%r' % key)
        out[key] = val
    return out


def parse_rules():
    text = load(FIXTURE)
    if 'source="Hans" target="Hant"' not in text or '<tRule>' not in text:
        raise SystemExit('CLDR 简繁规则夹具头形不符')
    rules = text.split('<tRule>', 1)[1].split('</tRule>', 1)[0]
    simple = []
    complex_rules = []
    for line in rules.splitlines():
        ln = line.split('#', 1)[0].strip()
        if not ln:
            continue
        for part in (x.strip() for x in ln.split(';') if x.strip()):
            if re.search(r'[$\[\]{}<>"\\&|]', part):
                complex_rules.append(part)
                continue
            m = re.match(r'^([^↔→←]+)([↔→←])([^↔→←]+)$', part)
            if not m:
                raise SystemExit('未识别的 CLDR 规则：%r' % part)
            simple.append((m.group(1), m.group(2), m.group(3)))
    if complex_rules != COMPLEX_RULES:
        raise SystemExit('上下文规则清单变动，须同批复核：%r' % complex_rules)
    if len(simple) != FROZEN_SIMPLE:
        raise SystemExit('直接规则数变动：%d' % len(simple))
    return simple


def build_maps(simple):
    fwd_c, fwd_p, rev_c, rev_p = {}, {}, {}, {}

    def put(table, key, val, label):
        if key == val:
            return
        if key in table and table[key] != val:
            raise SystemExit('%s 冲突：%r 已有 %r，又来 %r' % (label, key, table[key], val))
        table[key] = val

    for a, arrow, b in simple:
        if arrow in '↔→':
            table = fwd_c if len(a) == 1 and len(b) == 1 else fwd_p
            put(table, a, b, '简→繁')
        if arrow in '↔←':
            table = rev_c if len(a) == 1 and len(b) == 1 else rev_p
            put(table, b, a, '繁→简')
    for label, table, want in (('简→繁字', fwd_c, FROZEN_CHARS['fwd']),
                               ('繁→简字', rev_c, FROZEN_CHARS['rev']),
                               ('简→繁词', fwd_p, FROZEN_PHRASES['fwd']),
                               ('繁→简词', rev_p, FROZEN_PHRASES['rev'])):
        if len(table) != want:
            raise SystemExit('%s 表项数变动：%d（期望 %d）' % (label, len(table), want))
    # 关键地标（防规则方向读反／源文件语义漂移）
    for k, v in {'万': '萬', '发': '發', '汉': '漢', '钟': '鐘', '干': '乾'}.items():
        if fwd_c.get(k) != v:
            raise SystemExit('简→繁地标不符：%r 期望 %r 实得 %r' % (k, v, fwd_c.get(k)))
    for k, v in {'萬': '万', '發': '发', '漢': '汉', '鍾': '钟', '乾': '干', '後': '后'}.items():
        if rev_c.get(k) != v:
            raise SystemExit('繁→简地标不符：%r 期望 %r 实得 %r' % (k, v, rev_c.get(k)))
    for k, v in {'头发': '頭髮', '船只': '船隻', '里面': '裡面', '台风': '颱風'}.items():
        if fwd_p.get(k) != v:
            raise SystemExit('简→繁词地标不符：%r 期望 %r 实得 %r' % (k, v, fwd_p.get(k)))
    if '只' in fwd_c or '台' in fwd_c or '里' in fwd_c:
        raise SystemExit('简→繁默认不应强改歧义字（只／台／里），应由短语与调用方词表决定')
    return fwd_c, fwd_p, rev_c, rev_p


def generate():
    simple = parse_rules()
    fwd_c, fwd_p, rev_c, rev_p = build_maps(simple)
    lib = (ROOT / '库' / '简繁.tsnow').read_bytes().decode('utf-8')
    m = re.search(r'^名 _表母 = 【(.+?)】$', lib, re.M)
    if not m or m.group(1) != ALPHABET:
        raise SystemExit('库内字母表 _表母 与生成器字母表不符')
    bodies = {
        '_表转繁': encode_chars(fwd_c),
        '_表转简': encode_chars(rev_c),
        '_词转繁': encode_phrases(fwd_p),
        '_词转简': encode_phrases(rev_p),
    }
    if any(c.isalpha() for body in bodies.values() for c in body):
        raise SystemExit('数据区出现字母——字母表被破坏')
    # 自检：编码→解码 回读＝原表
    if decode_chars(bodies['_表转繁']) != fwd_c or decode_chars(bodies['_表转简']) != rev_c:
        raise SystemExit('字符表编码回读与原表不符')
    if decode_phrases(bodies['_词转繁']) != fwd_p or decode_phrases(bodies['_词转简']) != rev_p:
        raise SystemExit('短语表编码回读与原表不符')
    fwd_max = max(map(len, fwd_p))
    rev_max = max(map(len, rev_p))

    def wrapped(body, width=2000):
        return [body[i:i + width] for i in range(0, len(body), width)]

    rows = ['注释：简繁数据开始',
            '注释：CLDR 46 Simplified-Traditional.xml；许可 UNICODE LICENSE V3；来源及哈希由 自举/生成简繁表.py 固定。',
            '名 _词繁长 = %d' % fwd_max,
            '名 _词简长 = %d' % rev_max]
    for name in ('_表转繁', '_表转简', '_词转繁', '_词转简'):
        parts = wrapped(bodies[name])
        rows.append('名 %s = 连接([' % name)
        rows.extend('    【%s】%s' % (p, ',' if k + 1 < len(parts) else '')
                    for k, p in enumerate(parts))
        rows.append('  ], 【】)')
    rows.append('注释：简繁数据结束')
    stats = (len(fwd_c), len(rev_c), len(fwd_p), len(rev_p),
             sum(len(x) for x in bodies.values()), fwd_max, rev_max)
    return '\n'.join(rows), stats


def main():
    parser = argparse.ArgumentParser(description='离线生成或校验 CLDR 46 简繁数据表')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    block, stats = generate()
    path = ROOT / '库' / '简繁.tsnow'
    text = path.read_bytes().decode('utf-8')
    start = text.index('注释：简繁数据开始')
    end = text.index('注释：简繁数据结束', start) + len('注释：简繁数据结束')
    result = text[:start] + block + text[end:]
    if args.check:
        if result != text:
            raise SystemExit('简繁数据与固定来源不符')
    else:
        path.write_bytes(result.encode('utf-8'))
    print('简繁数据：字表 简→繁 %d／繁→简 %d；词表 简→繁 %d／繁→简 %d；最长词 %d／%d；'
          '表文 %d 字符；直接规则 %d 条；上下文规则 %d 条记债；哈希校验通过'
          % (stats[0], stats[1], stats[2], stats[3], stats[5], stats[6], stats[4],
             FROZEN_SIMPLE, len(COMPLEX_RULES)))


if __name__ == '__main__':
    main()