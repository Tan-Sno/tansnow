# 生成规范表.py —— D183 规范化库表生成器（仅开发期运行；生成词法表.py/生成大小写表.py 同惯例）。
# 环境矩阵见 docs/生成器环境.md：本脚本须 unicodedata 16.0.0（与词法表的 15.1.0 钉互斥）。
#
# 职责三件：
#   1. 自 自举/词法器.tsnow 生成表标记区**原样提取** 表分解/表组合类/表组合对
#      （Unicode 15.1.0——库与语言自身标识符 NFC 归一同表同版零漂移）；
#   2. 以本机 Python unicodedata 逐项校验提取表（正确性＋完备性——规范化稳定性
#      政策保证旧字符映射永不变，故 16.0.0 真值必与 15.1.0 提取表逐项相符）；
#   3. 注入库/规范化.tsnow 标记区（幂等）＋生成全表对拍驱动 自举/测设/规范化全表.tsnow
#      （Python 真值向量全表覆盖＋Hangul 全扫——驱动内嵌向量，三验共用）。
#
# 数据源版本钉（D176 房规——版本不符即停，防静默缩表）：
#   本机 Python unicodedata 必须 = 16.0.0。

import re
import sys
import unicodedata
from pathlib import Path

EXPECTED_UNIDATA = '16.0.0'
if unicodedata.unidata_version != EXPECTED_UNIDATA:
    sys.exit(
        '生成规范表.py：unicodedata 版本不符——期望 %s，实得 %s（Python %s）。'
        '升表＝行为变更，须按 D173 规程全量对拍后改钉。'
        % (EXPECTED_UNIDATA, unicodedata.unidata_version, sys.version.split()[0])
    )

ROOT = Path(__file__).resolve().parents[1]
HANGUL_S_BASE, HANGUL_S_MAX = 0xAC00, 0xD7A3

# 预期缺席集（Unicode 16.0.0 新增字符——词法器表钉 15.1.0，无此项＝与语言自身
# 标识符归一一致地原样直通；宿主 XID 表同拒，U+0897 探针实证）。校验律＝
# 提取表⊆真值逐项相符（正确性）＋真值−表恰为本集（完备性）——2026-11-12
# 机器枚举定影（组合类缺 12／分解缺 20，块＝Garay·Tulu-Tigalari·Gurung Khema·
# Todhri·Ol Onal·Arabic PEPET——皆 16.0 新增；升表须全量对拍后改钉，D173 规程）。
EXPECTED_ABSENT_CCC = {
    0x0897,                      # ARABIC PEPET
    0x10D69, 0x10D6A, 0x10D6B, 0x10D6C, 0x10D6D,  # GARAY
    0x113CE, 0x113CF, 0x113D0,   # TULU-TIGALARI
    0x1612F,                     # GURUNG KHEMA
    0x1E5EE, 0x1E5EF,            # OL ONAL
}
EXPECTED_ABSENT_DEC = {
    0x105C9, 0x105E4,            # TODHRI
    0x11383, 0x11385, 0x1138E, 0x11391,              # TULU-TIGALARI
    0x113C5, 0x113C7, 0x113C8,                       # TULU-TIGALARI
    0x16121, 0x16122, 0x16123, 0x16124,              # GURUNG KHEMA
    0x16125, 0x16126, 0x16127, 0x16128,              # GURUNG KHEMA
    0x16D68, 0x16D69, 0x16D6A,                       # GARAY
}

# 确定性 LCG（独立常数实例——fuzz_gen 同族做法；LCG[a=6364136223846793005,c=1442695040888963407]）
_LCG = [0x5DEECE66D ^ 0x9E3779B97F4A7C15]
def _next():
    _LCG[0] = (_LCG[0] * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
    return _LCG[0] >> 33


def _read(path):
    with open(path, 'r', encoding='utf-8', newline='') as f:
        return f.read()


def _write(path, text):
    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def _extract_lexer_tables():
    src = _read(ROOT / '自举/词法器.tsnow')
    begin = src.index('生成表开始')
    end = src.index('生成表结束')
    region = src[begin:end]
    tables = {}
    for name in ('分解', '组合类', '组合对'):
        m = re.search(r'名 表%s = \[([0-9,]*)\]' % name, region)
        if not m:
            sys.exit('提取失败：词法器标记区缺 表%s' % name)
        vals = [int(x) for x in m.group(1).split(',') if x]
        tables[name] = vals
    # D072 实测规模（分解 2,061 条／组合类 922／组合对 941）——提取完整性硬哨
    assert len(tables['分解']) == 2061 * 3, len(tables['分解'])
    assert len(tables['组合类']) == 922 * 2, len(tables['组合类'])
    assert len(tables['组合对']) == 941 * 3, len(tables['组合对'])
    return tables


def _validate(tables):
    dec = {}
    it = iter(tables['分解'])
    for cp, d1, d2 in zip(it, it, it):
        assert cp not in dec, '分解表键重复：%X' % cp
        assert not (HANGUL_S_BASE <= cp <= HANGUL_S_MAX), 'Hangul 音节不得入表：%X' % cp
        assert 0 < d1 <= 0x10FFFF and 0 <= d2 <= 0x10FFFF and not (0xD800 <= d1 <= 0xDFFF) \
            and not (0xD800 <= d2 <= 0xDFFF), '分解表值域：%X' % cp
        dec[cp] = (d1, d2)
    ccc = {}
    it = iter(tables['组合类'])
    for cp, k in zip(it, it):
        assert cp not in ccc, '组合类键重复：%X' % cp
        ccc[cp] = k
    pairs = {}
    it = iter(tables['组合对'])
    for a, b, r in zip(it, it, it):
        assert (a, b) not in pairs, '组合对重复：%X %X' % (a, b)
        pairs[(a, b)] = r
    # 二分前置：三表键序非降（组合对按 (a,b) 字典序）
    assert list(dec) == sorted(dec), '分解表键须升序'
    assert list(ccc) == sorted(ccc), '组合类键须升序'
    assert list(pairs) == sorted(pairs), '组合对须按 (a,b) 字典序'

    # 逐项正确性＋完备性（一遍扫全域）。完备性律＝真值−表恰为 16.0 预期缺席集
    # （提取表钉 15.1.0——见文件头EXPECTED_ABSENT_*注）。
    n_canon = 0
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        k = unicodedata.combining(ch)
        if k != 0:
            if cp in ccc:
                assert ccc[cp] == k, '组合类错值：%X 表=%r 真值=%r' % (cp, ccc[cp], k)
            else:
                assert cp in EXPECTED_ABSENT_CCC, '组合类缺项（非 16.0 新字符）：%X ccc=%d %s' % (
                    cp, k, unicodedata.name(ch, '?'))
        else:
            assert cp not in ccc, '组合类多项：%X' % cp
        if HANGUL_S_BASE <= cp <= HANGUL_S_MAX:
            continue  # 算法化——表无此项
        raw = unicodedata.decomposition(ch)
        if raw and not raw.startswith('<'):
            parts = [int(x, 16) for x in raw.split()]
            assert 1 <= len(parts) <= 2, '正典分解超两元：%X' % cp
            want = (parts[0], parts[1] if len(parts) > 1 else 0)
            if cp in dec:
                assert dec[cp] == want, '分解错值：%X 表=%r 真值=%r' % (cp, dec[cp], want)
                n_canon += 1
            else:
                assert cp in EXPECTED_ABSENT_DEC, '分解缺项（非 16.0 新字符）：%X 真值=%r %s' % (
                    cp, want, unicodedata.name(ch, '?'))
            if len(parts) == 2 and cp not in EXPECTED_ABSENT_DEC:
                # 主组合形判定（NFC(A+B)==C）——组合对完备性
                if unicodedata.normalize('NFC', chr(parts[0]) + chr(parts[1])) == ch:
                    assert (parts[0], parts[1]) in pairs, '组合对缺：%X %X → %X' % (parts[0], parts[1], cp)
    assert n_canon == len(dec), '分解表覆盖：表 %d vs 15.1 域真值 %d' % (len(dec), n_canon)
    # 组合对逐项：NFC(A+B)==R 且 R 的正典分解恰为 A B
    for (a, b), r in pairs.items():
        assert unicodedata.normalize('NFC', chr(a) + chr(b)) == chr(r), \
            '组合对失符：%X %X → %X' % (a, b, r)
        assert not (HANGUL_S_BASE <= r <= HANGUL_S_MAX), 'Hangul 不得入组合对：%X' % r
    return dec, ccc, pairs


def _esc(s):
    out = []
    for c in s:
        if c == '\n':
            out.append('\\n')
        elif c == '\t':
            out.append('\\t')
        elif c == '\\':
            out.append('\\\\')
        elif c == '】':
            out.append('\\】')
        elif c == '{':
            out.append('\\{')
        elif c == '}':
            out.append('\\}')
        else:
            out.append(c)
    return ''.join(out)


# 曲线字母表（全 15.1.0 域：ASCII／预组合拉丁·希腊·西里尔／组合记号各族 ccc／
# Hangul 声母·韵母·韵尾与音节／组合排除代表／单例分解／纯兼容形／CJK／emoji）
_ALPHABET = (
    'aA zZ09é éÀÅåİıßﬁǅẛΩ'
    'ᾈᾀΐ΄΃άλ'
    '͕͖͌̂̃̏̀̓̈́'
    '가한힣한ᆨᆰㅎㅏᆨ'
    'क़क ड़'
    'ⲉⲀʣ'
    '你好世界，。！'
    '😀🌵'
    '　ｆｶﾞ'
)
_EXTRA_SINGLETONS = ['Å', 'Ω', 'ΐ', 'क़', '঴', 'ⲉ']

_CURATED = [
    '',
    'a',
    'hello, 世界',
    'é',
    'é',
    'éééé',
    'é',
    'Å',
    'Å',
    'Ω',
    'Ω',
    'ﬁ',
    'ǅ',
    'ẛ',
    'İ',
    'ı',
    'ß',
    '΋',
    '΁',
    'ᾀ',
    'ᾈ',
    'ΐ',
    ' ά',
    '͂',
    '̈́',
    'क़',
    'क ड़',
    '남',
    '한국어',
    '한',
    '한국',
    '가',
    'ㅎㅏᆫ',
    'ㄱ',
    '你好，世界！',
    '漢字テスト',
    '😀🌵',
    '　ｆｶﾞ',
    'a̒̕͢a',
    'ﬨ',
    'ﬦ',
    'q̣̇',
    'ӕӕ̄',
]


def _build_vectors(dec, ccc, pairs):
    singles = set(dec) | {r for r in pairs.values()} | set(ccc)
    singles |= {ord(c) for c in ''.join(_CURATED)}
    singles |= {ord(c) for c in _ALPHABET}
    vectors = []
    # 全表覆盖：每个表键与组合结果的单字符端到端（Python 真值）
    for cp in sorted(singles):
        ch = chr(cp)
        vectors.append((ch, unicodedata.normalize('NFC', ch), unicodedata.normalize('NFD', ch)))
    for s in _CURATED:
        vectors.append((s, unicodedata.normalize('NFC', s), unicodedata.normalize('NFD', s)))
    for _ in range(60):
        n = 1 + _next() % 14
        s = ''.join(_ALPHABET[_next() % len(_ALPHABET)] for _ in range(n))
        vectors.append((s, unicodedata.normalize('NFC', s), unicodedata.normalize('NFD', s)))
    return vectors


def _inject_library(tables):
    path = ROOT / '库/规范化.tsnow'
    src = _read(path)
    # 整行替换锚（D184 房规：子串锚会在重注入时叠加行首「注释：」前缀——
    # 首轮即实锤；块边界一律按行定位，标记行连同其任意前缀整行替换）
    lines = src.split('\n')
    bi = next(i for i, l in enumerate(lines) if '生成表开始' in l)
    ei = next(i for i, l in enumerate(lines) if '生成表结束' in l)
    block = (
        '注释：── 生成表开始（自举/生成规范表.py 自 词法器.tsnow 提取——勿手改；Unicode 15.1.0）──\n'
        '名 表分解 = [%s]\n'
        '名 表组合类 = [%s]\n'
        '名 表组合对 = [%s]\n'
        '注释：── 生成表结束 ──'
    ) % (
        ','.join(str(x) for x in tables['分解']),
        ','.join(str(x) for x in tables['组合类']),
        ','.join(str(x) for x in tables['组合对']),
    )
    new = '\n'.join(lines[:bi] + block.split('\n') + lines[ei + 1:])
    if new != src:
        _write(path, new)
        print('库/规范化.tsnow：表已注入（分解 %d／组合类 %d／组合对 %d）'
              % (len(tables['分解']) // 3, len(tables['组合类']) // 2, len(tables['组合对']) // 3))
    else:
        print('库/规范化.tsnow：表已是最新（幂等跳过）')


def _gen_driver(vectors):
    total = 2 * len(vectors) + 11172 + 399 + 10773
    lines = []
    a = lines.append
    a('注释：D183 规范化全表对拍驱动（自举/生成规范表.py 生成——勿手改）。')
    a('注释：向量＝Python unicodedata %s 真值（全表覆盖：分解表键∪组合对值∪组合类键' % EXPECTED_UNIDATA)
    a('注释：∪曲线字母表单字符＋曲线串＋LCG 随机串）＋Hangul 全扫（音节 11172＝组合形∘分解形')
    a('注释：恒等；LV 399；LV+T 11172）。输出恰两行——计 N 与 败 M（M 恒 0；败 行含原文）。')
    a('注释：确定性：向量与扫描数皆由表与真值定影——计 数即围栏精确锚（D176 兜底过宽之训）。')
    a('库 规范化 = 【规范化.tsnow】')
    a('名 败 = 0')
    a('名 计 = 0')
    a('名 向量 = [')
    for s, nfc, nfd in vectors:
        a('  [【%s】, 【%s】, 【%s】],' % (_esc(s), _esc(nfc), _esc(nfd)))
    a(']')
    a('循环 v 于 向量 {')
    a('  如果 规范化.组合形(v【0】) != v【1】 {')
    a('    败 += 1')
    a('    文本：【NFC败 】 + v【0】 + 【→】 + 规范化.组合形(v【0】)')
    a('  }')
    a('  如果 规范化.分解形(v【0】) != v【2】 {')
    a('    败 += 1')
    a('    文本：【NFD败 】 + v【0】 + 【→】 + 规范化.分解形(v【0】)')
    a('  }')
    a('  计 += 2')
    a('}')
    a('注释：Hangul 全扫——音节恒等式 组合形(分解形(S)) == S 与长度律（2 或 3 码点）')
    a('循环 s 从 0 到 11171 {')
    a('  名 原 = 字符(44032 + s)')
    a('  名 分 = 规范化.分解形(原)')
    a('  名 长 = 2')
    a('  如果 s % 28 != 0 { 长 = 3 }')
    a('  如果 规范化.组合形(分) != 原 或 长度(分) != 长 {')
    a('    败 += 1')
    a('    文本：【音节败 】 + 原 + 【→】 + 分')
    a('  }')
    a('  计 += 1')
    a('}')
    a('注释：LV 399——组合形(L+V) == 音节')
    a('循环 l 从 0 到 18 {')
    a('  循环 v 从 0 到 20 {')
    a('    名 音 = 字符(44032 + l * 588 + v * 28)')
    a('    如果 规范化.组合形(字符(4352 + l) + 字符(4449 + v)) != 音 {')
    a('      败 += 1')
    a('      文本：【LV败 】 + 音')
    a('    }')
    a('    计 += 1')
    a('  }')
    a('}')
    a('注释：LV+T 10773——组合形(LV+T) == 音节（s%28==0 之 LV 已由上扫覆盖）')
    a('循环 s 从 0 到 11171 {')
    a('  如果 s % 28 == 0 { 继续 }')
    a('  名 基 = 44032 + s - s % 28')
    a('  名 音 = 字符(44032 + s)')
    a('  如果 规范化.组合形(字符(基) + 字符(4519 + s % 28)) != 音 {')
    a('    败 += 1')
    a('    文本：【LVT败 】 + 音')
    a('  }')
    a('  计 += 1')
    a('}')
    a('文本：【计 】 + 转字(计)')
    a('文本：【败 】 + 转字(败)')
    text = '\n'.join(lines) + '\n'
    _write(ROOT / '自举/测设/规范化全表.tsnow', text)
    print('自举/测设/规范化全表.tsnow：向量 %d 组，计锚 = %d' % (len(vectors), total))
    return total


def main():
    tables = _extract_lexer_tables()
    dec, ccc, pairs = _validate(tables)
    print('提取表校验全绿（Python unicodedata %s 逐项）' % unicodedata.unidata_version)
    _inject_library(tables)
    vectors = _build_vectors(dec, ccc, pairs)
    total = _gen_driver(vectors)
    print('向量 %d 组；驱动计锚 %d（2×%d＋音节 11172＋LV 399＋LVT 11172）'
          % (len(vectors), total, len(vectors)))


if __name__ == '__main__':
    main()
