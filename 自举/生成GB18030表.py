# 环境矩阵见 docs/生成器环境.md（仅开发期运行；自举构建链不依赖本脚本）。
# GB18030 库表生成器（2026-12-20 GB18030批）：WHATWG Encoding Standard 的
#   index-gb18030.txt＋index-gb18030-ranges.txt → 库/GB18030.tsnow 数据区。
# 数据源（官方原文，仓内夹具、SHA-256 钉在本脚本 PINS；不符即停）：
#   https://encoding.spec.whatwg.org/index-gb18030.txt（843,967 B；
#   SHA-256 746b3c55f1a8ec4b90b451f384437a17fd37cd51cd668456a28071a758d10784）
#   https://encoding.spec.whatwg.org/index-gb18030-ranges.txt（3,110 B；
#   SHA-256 874c6b6f6f74cf7d427ad228d5b41ddd9354fffd92a2259bf429f86e6baa7a1e）
#   许可 CC BY 4.0／BSD-3-Clause（tests/fixtures/whatwg-gb18030/LICENSE.txt）。
# 语义取舍：WHATWG gb18030 解码器／编码器算法；index-gb18030 与 GB18030-2022
#   双字节表一致（唯 A3A0→U+3000 兼容既有网页内容）；四字节表沿用 207 段范围
#   算法；18 个旧 PUA 侧表按 WHATWG 规范编码兼容旧双字节；U+E5E5 编码报错。
# 表形（39 进制字母表＝ASCII 标点与数字共 39 字、不含字母，见库内常量 _表母——
#        码点升序＝数值升序，故定长记录可直接按文字比较做二分；无反斜杠／花括号／壳符，
#        字面量零转义；不含字母＝数据区不会与任何词形巧合，避开卫生闸机器词表）：
#   _双码  4 字符定长 × 23,940：按指针 0..23939 直接索引 → 码点。
#   _双反  8 字符定长 × 23,957：码点升序（码点 4＋指针 4），二分精确查；含 18 个旧 PUA 侧表。
#   _域码  8 字符定长 × 207：指针升序（指针 4＋码点 4），查最后一个 ≤ 指针 的段首。
#   _域反  8 字符定长 × 207：码点升序（码点 4＋指针 4），查最后一个 ≤ 码点 的段首。
# 无 unicodedata 钉：本脚本只读 WHATWG 原文，不依赖 Python Unicode 数据库版本。
# 用法：python 自举/生成GB18030表.py           # 重写 库/GB18030.tsnow 数据区
#       python 自举/生成GB18030表.py --check   # 只校验数据区与固定来源一致（不写盘）
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'tests' / 'fixtures'
FIXTURE = 'whatwg-gb18030/index-gb18030.txt'
RANGES_FIXTURE = 'whatwg-gb18030/index-gb18030-ranges.txt'
LICENSE_FIXTURE = 'whatwg-gb18030/LICENSE.txt'
PINS = {
    FIXTURE: '746b3c55f1a8ec4b90b451f384437a17fd37cd51cd668456a28071a758d10784',
    RANGES_FIXTURE: '874c6b6f6f74cf7d427ad228d5b41ddd9354fffd92a2259bf429f86e6baa7a1e',
    LICENSE_FIXTURE: '882d5c1434464e23747bb68207fe9b46ab1403cf37e18ce3bb993ce4e5115825',
}
ALPHABET = ''.join(chr(c) for c in range(0x21, 0x7F)
                   if not chr(c).isalpha() and chr(c) not in '\\{}')
assert (len(ALPHABET) == 39 and list(ALPHABET) == sorted(ALPHABET)
        and not any(c.isalpha() for c in ALPHABET)), '字母表须 39 字、码点升序、不含字母'
BASE = len(ALPHABET)
DIGITS = 4                           # 39^4 = 2,313,441 ＞ 0x10FFFF／最大指针 189000
REC = DIGITS * 2
FROZEN_TWO = 23940
FROZEN_UNIQUE = 23939
FROZEN_ENC = 23957
FROZEN_RANGES = 207
# WHATWG 兼容侧表（2026-12-20 规范原样）：旧 PUA 码点 → 旧双字节（保留 2005 编码兼容）。
SIDE_TABLE = [
    (0xE78D, 0xA6, 0xD9), (0xE78E, 0xA6, 0xDA), (0xE78F, 0xA6, 0xDB),
    (0xE790, 0xA6, 0xDC), (0xE791, 0xA6, 0xDD), (0xE792, 0xA6, 0xDE),
    (0xE793, 0xA6, 0xDF), (0xE794, 0xA6, 0xEC), (0xE795, 0xA6, 0xED),
    (0xE796, 0xA6, 0xF3), (0xE81E, 0xFE, 0x59), (0xE826, 0xFE, 0x61),
    (0xE82B, 0xFE, 0x66), (0xE82C, 0xFE, 0x67), (0xE832, 0xFE, 0x6D),
    (0xE843, 0xFE, 0x7E), (0xE854, 0xFE, 0x90), (0xE864, 0xFE, 0xA0),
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


def enc(value, width=DIGITS):
    chars = [ALPHABET[0]] * width
    for k in range(width - 1, -1, -1):
        chars[k] = ALPHABET[value % BASE]
        value //= BASE
    if value:
        raise SystemExit('编码越界：%d' % value)
    return ''.join(chars)


def dec(text):
    value = 0
    for ch in text:
        if ch not in ALPHABET:
            raise SystemExit('数据区出现字母表外字符：%r' % ch)
        value = value * BASE + ALPHABET.index(ch)
    return value


def ptr_of(b1, b2):
    return (b1 - 0x81) * 190 + (b2 - (0x40 if b2 < 0x7F else 0x41))


def bytes_of_ptr(ptr):
    lead = ptr // 190 + 0x81
    trail = ptr % 190
    return lead, trail + (0x40 if trail < 63 else 0x41)


def parse_index():
    text = load(FIXTURE)
    if 'Identifier: ff1c9a923b5d24f9761b3a2de2c0f07b395f9f6f36519508944de4f0415be81c' not in text:
        raise SystemExit('index-gb18030 标识头不符')
    index = {}
    bycp = {}
    for raw in text.splitlines():
        if not raw.strip() or raw.startswith('#'):
            continue
        parts = raw.strip().split('\t')
        if len(parts) < 2:
            raise SystemExit('索引行形不符：%r' % raw[:80])
        ptr = int(parts[0])
        cp = int(parts[1], 16)
        if ptr in index:
            raise SystemExit('索引指针重复：%d' % ptr)
        index[ptr] = cp
        bycp.setdefault(cp, []).append(ptr)
    if len(index) != FROZEN_TWO or set(index) != set(range(FROZEN_TWO)):
        raise SystemExit('双字节索引条数或指针不连续：%d' % len(index))
    dups = {cp: ps for cp, ps in bycp.items() if len(ps) > 1}
    if len(bycp) != FROZEN_UNIQUE or dups != {0x3000: [6176, 6555]}:
        raise SystemExit('双字节索引唯一码点／重复异常：%r' % dups)
    return index, bycp


def parse_ranges():
    text = load(RANGES_FIXTURE)
    if 'Identifier: f963aaa1653f630c523e7b04729fb4e4458f35806c45eb5c179445623138f0c0' not in text:
        raise SystemExit('index-gb18030-ranges 标识头不符')
    ranges = []
    for raw in text.splitlines():
        if not raw.strip() or raw.startswith('#'):
            continue
        a, b = raw.strip().split('\t')
        ranges.append((int(a), int(b, 16)))
    if len(ranges) != FROZEN_RANGES:
        raise SystemExit('四字节范围段数变动：%d' % len(ranges))
    if ranges[0] != (0, 0x80) or ranges[-1] != (189000, 0x10000):
        raise SystemExit('四字节范围端点不符')
    ptrs = [p for p, _ in ranges]
    cps = [c for _, c in ranges]
    if ptrs != sorted(set(ptrs)) or cps != sorted(set(cps)):
        raise SystemExit('四字节范围非严格升序')
    return ranges


def range_cp(ptr, ranges):
    if ptr > 39419 and ptr < 189000:
        return None
    if ptr > 1237575:
        return None
    if ptr == 7457:
        return 0xE7C7
    base_ptr, base_cp = max((p, c) for p, c in ranges if p <= ptr)
    return base_cp + (ptr - base_ptr)


def build():
    index, bycp = parse_index()
    ranges = parse_ranges()
    two_map = [index[p] for p in range(FROZEN_TWO)]
    enc_map = {cp: ps[0] for cp, ps in bycp.items()}
    for cp, b1, b2 in SIDE_TABLE:
        if cp in enc_map:
            raise SystemExit('侧表码点与双字节表冲突：U+%04X' % cp)
        ptr = ptr_of(b1, b2)
        if index.get(ptr) == cp:
            raise SystemExit('侧表未形成 2022 变更：U+%04X' % cp)
        enc_map[cp] = ptr
    if len(enc_map) != FROZEN_ENC:
        raise SystemExit('编码表条数变动：%d' % len(enc_map))
    if 0xE5E5 in enc_map or 0xE7C7 in enc_map:
        raise SystemExit('E5E5／E7C7 不应在双字节编码表')
    # 关键地标（防索引读错列／端序漂移）
    landmarks = {
        0x3000: 6176, 0x20AC: 6432, 0x4E2D: 16293, 0x6587: 14761,
        0xFE10: 7182, 0x9FB4: 23775, 0x1E3F: ptr_of(0xA8, 0xBC),
    }
    for cp, ptr in landmarks.items():
        if enc_map.get(cp) != ptr:
            raise SystemExit('编码地标不符：U+%04X 期望 %d 实得 %r' % (cp, ptr, enc_map.get(cp)))
    if bytes_of_ptr(enc_map[0x20AC]) != (0xA2, 0xE3):
        raise SystemExit('U+20AC 期望 A2E3')
    for cp, ptr in [(0xFE10, 7182), (0x9FB4, 23775), (0xE78D, 7182)]:
        if enc_map.get(cp) != ptr:
            raise SystemExit('2022 变更地标不符：U+%04X' % cp)
    if range_cp(39419, ranges) != 0xFFFF or range_cp(39420, ranges) is not None:
        raise SystemExit('四字节空洞左界不符')
    if range_cp(189000, ranges) != 0x10000 or range_cp(1237575, ranges) != 0x10FFFF:
        raise SystemExit('四字节右界不符')
    if range_cp(7457, ranges) != 0xE7C7 or range_cp(7458, ranges) == 0xE7C7:
        raise SystemExit('四字节 7457 特判不符')
    for i, (p, c) in enumerate(ranges):
        next_p = ranges[i + 1][0] if i + 1 < len(ranges) else 1237576
        if c <= 0xE5E5 < c + (next_p - p):
            raise SystemExit('E5E5 不应被解码到')
    return index, ranges, two_map, enc_map


def encode_body():
    index, ranges, two_map, enc_map = build()
    two_body = ''.join(enc(cp) for cp in two_map)
    enc_sorted = sorted(enc_map.items())
    enc_body = ''.join(enc(cp) + enc(ptr) for cp, ptr in enc_sorted)
    range_ptr_body = ''.join(enc(p) + enc(c) for p, c in ranges)
    range_cp_body = ''.join(enc(c) + enc(p) for p, c in ranges)
    bodies = {
        '_双码': two_body,
        '_双反': enc_body,
        '_域码': range_ptr_body,
        '_域反': range_cp_body,
    }
    expected_lens = {
        '_双码': FROZEN_TWO * DIGITS,
        '_双反': FROZEN_ENC * REC,
        '_域码': FROZEN_RANGES * REC,
        '_域反': FROZEN_RANGES * REC,
    }
    for name, body in bodies.items():
        if len(body) != expected_lens[name]:
            raise SystemExit('%s 表长不符：%d' % (name, len(body)))
        if any(c.isalpha() or c not in ALPHABET for c in body):
            raise SystemExit('%s 数据区出现字母或字母表外字符' % name)
    # 自检：编码→解码 回读＝原表
    for p in range(FROZEN_TWO):
        if dec(two_body[p * DIGITS:(p + 1) * DIGITS]) != two_map[p]:
            raise SystemExit('_双码 回读不符：%d' % p)
    for i, (cp, ptr) in enumerate(enc_sorted):
        rec = enc_body[i * REC:(i + 1) * REC]
        if dec(rec[:DIGITS]) != cp or dec(rec[DIGITS:]) != ptr:
            raise SystemExit('_双反 回读不符：U+%04X' % cp)
    for i, (p, c) in enumerate(ranges):
        rec = range_ptr_body[i * REC:(i + 1) * REC]
        if dec(rec[:DIGITS]) != p or dec(rec[DIGITS:]) != c:
            raise SystemExit('_域码 回读不符：%d' % p)
        rec = range_cp_body[i * REC:(i + 1) * REC]
        if dec(rec[:DIGITS]) != c or dec(rec[DIGITS:]) != p:
            raise SystemExit('_域反 回读不符：U+%04X' % c)

    def wrapped(body, width=2000):
        return [body[i:i + width] for i in range(0, len(body), width)]

    rows = ['注释：GB18030数据开始',
            '注释：WHATWG Encoding Standard gb18030；许可 CC BY 4.0／BSD-3-Clause；来源及哈希由 自举/生成GB18030表.py 固定。']
    for name in ('_双码', '_双反', '_域码', '_域反'):
        parts = wrapped(bodies[name])
        rows.append('名 %s = 连接([' % name)
        rows.extend('    【%s】%s' % (p, ',' if k + 1 < len(parts) else '')
                    for k, p in enumerate(parts))
        rows.append('  ], 【】)')
    rows.append('注释：GB18030数据结束')
    stats = (FROZEN_TWO, FROZEN_UNIQUE, len(SIDE_TABLE), FROZEN_ENC,
             FROZEN_RANGES, sum(len(x) for x in bodies.values()))
    return '\n'.join(rows), stats


def main():
    parser = argparse.ArgumentParser(description='离线生成或校验 WHATWG gb18030 数据表')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    block, stats = encode_body()
    path = ROOT / '库' / 'GB18030.tsnow'
    text = path.read_bytes().decode('utf-8')
    start = text.index('注释：GB18030数据开始')
    end = text.index('注释：GB18030数据结束', start) + len('注释：GB18030数据结束')
    result = text[:start] + block + text[end:]
    if args.check:
        if result != text:
            raise SystemExit('GB18030 数据与固定来源不符')
    else:
        path.write_bytes(result.encode('utf-8'))
    print('GB18030 数据：双字节正表 %d（唯一码点 %d＋侧表 %d）；编码表 %d；'
          '四字节范围 %d 段；表文 %d 字符；哈希校验通过'
          % (stats[0], stats[1], stats[2], stats[3], stats[4], stats[5]))


if __name__ == '__main__':
    main()