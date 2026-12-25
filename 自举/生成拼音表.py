# 环境矩阵见 docs/生成器环境.md（仅开发期运行；构建链不依赖本脚本）。
# 拼音库表生成器（2026-12-19 之三）：Unihan 16.0.0 kMandarin → 库/拼音.tsnow 数据区。
# 数据源（官方原文，仓内夹具、SHA-256 钉在本脚本 PINS；不符即停）：
#   https://www.unicode.org/Public/16.0.0/ucd/Unihan.zip（8,382,485 B；
#   SHA-256 b8f000df69de7828d21326a2ffea462b04bc7560022989f7cc704f10521ef3e0）
#   内 Unihan_Readings.txt 原样入库；许可 https://www.unicode.org/license.txt（UNICODE LICENSE V3）。
# 排序序旁证：CLDR release-46 的 common/collation/zh.xml（拼音排序整理表）——
#   生成时自检「音节按排序键单元排列＝CLDR 音节序逐对不逆」；只是校验，不入表。
# 取值规则（UAX #38 kMandarin 定义）：最常用读音；双值时首值为 zh-Hans（CN）首选——本表取首值。
# 表形（39 进制字母表＝ASCII 标点与数字共 39 字、不含字母，见库内常量 _表母——码点升序＝数值升序，
#        故定长记录可直接按文字比较做二分；无反斜杠／花括号／壳符，字面量零转义。
#        不含字母＝数据区不会与任何词形巧合：卫生闸只扫已跟踪文本，数据区一旦入库即受
#        机器词表约束——首版 64 字母表入库后即因巧合子串命中，故重铸）：
#   _表音  带调音节表，下标 0 留作「无音」；其余按排序键单元（CLDR 拼音序）排列。
#   _表密  扩展 A（U+3400–4DBF）与基本区（U+4E00–9FFF）逐码点 2 字符（大端，码点序；39²＞音节数）。
#   _表疏  其余码点（> U+9FFF）定长 6 字符记录（码点 4 字符＋音节下标 2 字符），码点升序。
#   _疏段  _表疏 覆盖的码点段 [起, 止, …]（相邻码点差 > 1024 即另起一段）——查表前先判段。
# 本机 Python 的 unicodedata 须为 16.0.0（与 Unihan 同版，用于核对「表内码点皆已赋码」；不符即停）。
# 用法：python 自举/生成拼音表.py           # 重写 库/拼音.tsnow 数据区
#       python 自举/生成拼音表.py --check   # 只校验数据区与固定来源一致（不写盘）
import argparse
import hashlib
import re
import sys
import unicodedata as _ud
from pathlib import Path

EXPECTED_UNIDATA = '16.0.0'
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'tests' / 'fixtures'
PINS = {
    'unihan-16.0.0/Unihan_Readings.txt': 'c307b7358c73ca9d17c75c6b75a462f1797067b0ab5eccf0d7bed724bcd86ce6',
    'unihan-16.0.0/LICENSE.txt': 'e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96',
    'cldr-46/zh.xml': '71a2753393ad6d3ac3066532afcd57389ba2635a994f3de54844431d42a7b7b5',
    'cldr-46/LICENSE.txt': '743308f92225393665b0722b73418b4d4061fd2163e8e9c38b3368904acf19d6',
}
ALPHABET = ''.join(chr(c) for c in range(0x21, 0x7F)
                   if not chr(c).isalpha() and chr(c) not in '\\{}')
assert (len(ALPHABET) == 39 and list(ALPHABET) == sorted(ALPHABET)
        and not any(c.isalpha() for c in ALPHABET)), '字母表须 39 字、码点升序、不含字母'
BASE = len(ALPHABET)
KEY_DIGITS = 4                       # 稀疏记录码点位数：39^4 ＞ 0x10FFFF
REC_DIGITS = KEY_DIGITS + 2          # 稀疏记录全长：码点 4 字符＋音节下标 2 字符
# 密区两段（起止皆含）与其在 _表密 中的起点
DENSE = [(0x3400, 0x4DBF, 0), (0x4E00, 0x9FFF, 0x4DC0 - 0x3400)]
SPARSE_GAP = 1024
# 库内手写声调字母表的排列约定：一声 6／二声 8／三声 7／四声 7（下标区间 → 调号）
TONE_SPAN = [(0, 6, 1), (6, 14, 2), (14, 21, 3), (21, 28, 4)]
# 声调字母 →（去调后的字母，调号，是否 ü 族）
MARK = {}
for _base in 'aeiou':
    for _t, _comb in ((1, '\u0304'), (2, '\u0301'), (3, '\u030C'), (4, '\u0300')):
        MARK[_ud.normalize('NFC', _base + _comb)] = (_base, _t, False)
for _t, _comb in ((1, '\u0304'), (2, '\u0301'), (3, '\u030C'), (4, '\u0300')):
    MARK[_ud.normalize('NFC', 'u\u0308' + _comb)] = ('ü', _t, True)
for _t, _comb in ((2, '\u0301'), (3, '\u030C'), (4, '\u0300')):
    for _base in 'nm':
        MARK[_ud.normalize('NFC', _base + _comb)] = (_base, _t, False)
MARK['ü'] = ('ü', 0, True)
# UAX #38 kMandarin Syntax（子项按 NFD 后匹配）
SYNTAX = re.compile(r'^[a-z\u0300-\u0302\u0304\u0308\u030C]+$')


def load(name):
    data = (DATA / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise SystemExit(f'数据哈希不符：{name}')
    return data.decode('utf-8')


def unit(syl):
    """排序键单元：基字母序（ü 作 u）＋ü 记号「:」＋调号（无调号＝轻声 5）。"""
    out, tone, uml = [], '0', ''
    for ch in syl:
        if ch in MARK:
            base, t, is_u = MARK[ch]
            out.append('u' if is_u else base)
            tone, uml = str(t), (':' if is_u else uml)
        else:
            out.append(ch)
    return ''.join(out) + uml + (tone if tone != '0' else '5')


def dense_offset(cp):
    for lo, hi, base in DENSE:
        if lo <= cp <= hi:
            return base + cp - lo
    return None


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


def readings():
    text = load('unihan-16.0.0/Unihan_Readings.txt')
    head = '\n'.join(text.splitlines()[:10])
    if 'Unicode Version 16.0.0' not in head:
        raise SystemExit('数据版本不符：unihan-16.0.0/Unihan_Readings.txt')
    table, dual = {}, 0
    for line in text.split('\n'):
        if not line or line.startswith('#'):
            continue
        cp, field, value = line.split('\t')
        if field != 'kMandarin':
            continue
        parts = value.split(' ')
        for part in parts:
            if not SYNTAX.match(_ud.normalize('NFD', part)):
                raise SystemExit(f'kMandarin 值不合 UAX #38 语法：U+{cp}')
        cp = int(cp[2:], 16)
        if cp in table:
            raise SystemExit(f'kMandarin 重复：U+{cp:04X}')
        if len(parts) > 1:
            dual += 1
        table[cp] = parts[0]          # 双值取首＝zh-Hans 首选
    return table, dual


def cldr_order():
    text = load('cldr-46/zh.xml')
    start = text.index("<collation type='pinyin'>")
    order, seen = [], set()
    for line in text[start:text.index('</collation>', start)].split('\n'):
        m = re.match(r"\s*<\*[^#]+#\s*(\S+)", line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            order.append(m.group(1))
    return order


def check_mark_table(lib, syllables):
    """自检①：库内手写声调字母表覆盖数据里的一切非 ASCII 字母，且位置与调号一致。"""
    marks = re.search(r'^名 _表调符 = 【(.+?)】$', lib, re.M).group(1)
    bases = re.search(r'^名 _表调基 = 【(.+?)】$', lib, re.M).group(1)
    if len(marks) != 28 or len(bases) != len(marks) or len(set(marks)) != len(marks):
        raise SystemExit('库内声调字母表须 28 个互异的字母且与基字母表等长')
    # 数据里一切「带调号的」非 ASCII 字母都须在表内；无调号的 ü 由设计不入表
    used = {c for s in syllables for c in s if ord(c) > 127 and MARK.get(c, ('', 0))[1] != 0}
    missing = sorted(used - set(marks))
    if missing:
        raise SystemExit('库内声调字母表不覆盖：%s' % ' '.join(missing))
    for pos, (m, b) in enumerate(zip(marks, bases)):
        if m not in MARK or MARK[m][0] != b:
            raise SystemExit(f'库内声调字母表基字母不符：{m}→{b}（应为 {MARK.get(m, ("?",))[0]}）')
        want = [t for lo, hi, t in TONE_SPAN if lo <= pos < hi]
        if want != [MARK[m][1]]:
            raise SystemExit(f'库内声调字母表位置与调号不符：{m} 在下标 {pos}')
    for s in syllables:
        for c in s:
            if ord(c) > 127 and c not in MARK:
                raise SystemExit(f'音节含未知非 ASCII 字母：{s}')


def generate():
    if _ud.unidata_version != EXPECTED_UNIDATA:
        sys.exit('生成拼音表：Python unicodedata 版本 %s ≠ 钉定 %s——须按 docs/生成器环境.md 换解释器'
                 % (_ud.unidata_version, EXPECTED_UNIDATA))
    table, dual = readings()
    syllables = sorted(set(table.values()), key=unit)
    index = {s: i for i, s in enumerate(syllables, 1)}
    lib = (ROOT / '库' / '拼音.tsnow').read_bytes().decode('utf-8')
    if re.search(r'^名 _表母 = 【(.+?)】$', lib, re.M).group(1) != ALPHABET:
        raise SystemExit('库内字母表 _表母 与生成器字母表不符')
    check_mark_table(lib, syllables)
    # 自检②：音节按排序键单元排列＝CLDR 拼音音节序逐对不逆
    order = cldr_order()
    present = [s for s in order if s in index]
    inversions = [(a, b) for a, b in zip(present, present[1:]) if unit(a) >= unit(b)]
    if inversions:
        raise SystemExit('排序键单元与 CLDR 音节序相逆：%s' % inversions[:5])
    # 自检③：表内码点在 16.0.0 皆已赋码
    unassigned = [cp for cp in table if _ud.category(chr(cp)) == 'Cn']
    if unassigned:
        raise SystemExit('表内含未赋码码点：U+%04X' % unassigned[0])
    if len(syllables) >= BASE * BASE:
        raise SystemExit('音节数越出 2 字符')
    # 编码
    dense = [0] * sum(hi - lo + 1 for lo, hi, _ in DENSE)
    sparse = sorted((cp, index[s]) for cp, s in table.items() if dense_offset(cp) is None)
    for cp, s in table.items():
        off = dense_offset(cp)
        if off is not None:
            dense[off] = index[s]
    flat = ''.join(enc(v, 2) for v in dense)
    recs = ''.join(enc(cp, KEY_DIGITS) + enc(i, 2) for cp, i in sparse)
    if any(c.isalpha() for c in flat + recs):
        raise SystemExit('数据区出现字母——字母表被破坏')
    spans = []
    for cp, _ in sparse:
        if spans and cp - spans[-1] <= SPARSE_GAP:
            spans[-1] = cp
        else:
            spans += [cp, cp]
    # 自检④：编码→解码 回读＝原表；稀疏记录码点皆 > U+9FFF 且升序
    back = {}
    for lo, hi, base in DENSE:
        for cp in range(lo, hi + 1):
            i = dec(flat[2 * (base + cp - lo):2 * (base + cp - lo) + 2])
            if i:
                back[cp] = syllables[i - 1]
    prev = 0
    for k in range(len(sparse)):
        r = recs[REC_DIGITS * k:REC_DIGITS * k + REC_DIGITS]
        cp = dec(r[:KEY_DIGITS])
        if cp <= 0x9FFF or cp <= prev:
            raise SystemExit('稀疏记录码点未升序或落入基本平面汉字区')
        prev = cp
        back[cp] = syllables[dec(r[KEY_DIGITS:]) - 1]
    if back != table:
        raise SystemExit('编码回读与原表不符')

    def wrapped(body, width=2000):
        return [body[i:i + width] for i in range(0, len(body), width)]

    rows = ['注释：拼音数据开始',
            '注释：Unicode 16.0.0；数据许可见 UNICODE-LICENSE.txt；来源及哈希由 自举/生成拼音表.py 固定。',
            '名 _表音 = [']
    syl = ['【】'] + ['【%s】' % s for s in syllables]
    rows.extend('  ' + ', '.join(syl[i:i + 8]) + (',' if i + 8 < len(syl) else '')
                for i in range(0, len(syl), 8))
    rows.append(']')
    rows.append('名 _疏段 = [' + ', '.join(map(str, spans)) + ']')
    for name, body in (('_表密', flat), ('_表疏', recs)):
        parts = wrapped(body)
        rows.append('名 %s = 连接([' % name)
        rows.extend('    【%s】%s' % (p, ',' if k + 1 < len(parts) else '') for k, p in enumerate(parts))
        rows.append('  ], 【】)')
    rows.append('注释：拼音数据结束')
    cldr_groups = len(set(order))
    stats = (len(table), dual, len(syllables), len(dense), len(sparse), len(flat) + len(recs),
             len(spans) // 2, len(present), cldr_groups)
    return '\n'.join(rows), stats


def main():
    parser = argparse.ArgumentParser(description='离线生成或校验 Unicode 16.0.0 拼音数据表（Unihan kMandarin）')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    block, stats = generate()
    path = ROOT / '库' / '拼音.tsnow'
    text = path.read_bytes().decode('utf-8')
    start = text.index('注释：拼音数据开始')
    end = text.index('注释：拼音数据结束', start) + len('注释：拼音数据结束')
    result = text[:start] + block + text[end:]
    if args.check:
        if result != text:
            raise SystemExit('拼音数据与固定来源不符')
    else:
        path.write_bytes(result.encode('utf-8'))
    print('拼音数据：读音 %d（双值取首 %d）；音节 %d；密区 %d 位；稀疏 %d 条／%d 段；表文 %d 字符；'
          'CLDR %d 组中 %d 组受检逐对不逆；哈希及版本校验通过'
          % (stats[0], stats[1], stats[2] + 1, stats[3], stats[4], stats[6], stats[5], stats[8], stats[7]))


if __name__ == '__main__':
    main()
