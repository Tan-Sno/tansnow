# S5-2b 词法表生成器（单一事实源——同一份生成物喂「昙雪」链与 Rust 宿主，parity 靠构造保证）
# 环境矩阵见 docs/生成器环境.md：本脚本须 unicodedata 15.1.0（与大小写/规范表的 16.0.0 钉互斥）。
# 用法：python 自举/生成词法表.py
#   ① 在 自举/词法器.tsnow 的「S5-2b 生成表」标记区之间重写七张表（幂等）
#   ② 重写 src/lexer_xid.rs（XID 两表＋隐形两表 + 二分查找）
# 表源：XID_Start/XID_Continue ← str.isidentifier（UAX #31 XID profile）；
#       NFC ← unicodedata（Hangul 音节 AC00–D7A3 算法化，不入表）；
#       Bidi_Control / Default_Ignorable_Code_Point ← 仓内 UCD 15.1.0 夹具（D329）。
# 本脚本依赖 Python ≥3.8 且 Unicode 数据必须为 15.1.0，仅开发期运行；
# 生成物已入库，构建链路不依赖本脚本。Unicode 升级须作为独立语义批次执行。
import sys
import unicodedata
from pathlib import Path

EXPECTED_UNICODE = '15.1.0'
if unicodedata.unidata_version != EXPECTED_UNICODE:
    raise SystemExit(
        '需要 Unicode %s 数据；当前 Python %s 提供 %s'
        % (EXPECTED_UNICODE, sys.version.split()[0], unicodedata.unidata_version)
    )

HANGUL_S_BASE, HANGUL_S_COUNT = 0xAC00, 11172
ROOT = Path(__file__).resolve().parents[1]

# ── XID 两表 ────────────────────────────────────────────────────────────
start, cont = [], []
for cp in range(0x110000):
    if cp == 0x5F:  # '_' 走词法器专判，不入表（UAX31 profile 同）
        continue
    c = chr(cp)
    if c.isidentifier():
        start.append(cp)
    if ('x' + c).isidentifier():
        cont.append(cp)

def ranges(cps):
    out, begin, last = [], None, None
    for cp in cps:
        if last is not None and cp == last + 1:
            last = cp
            continue
        if begin is not None:
            out.append((begin, last))
        begin = last = cp
    if begin is not None:
        out.append((begin, last))
    return out

rs, rc = ranges(start), ranges(cont)

# ── 隐形字符两表（D329）─────────────────────────────────────────────────
# 双向控制＝Unicode 15.1.0 PropList.txt「Bidi_Control」全集（12 码点，自 6.3 起稳定）；
# 以仓内夹具 idna-15.1.0/DerivedBidiClass.txt 交叉校验（九种显式格式类＋三个方向记号）。
BIDI = [(0x061C, 0x061C), (0x200E, 0x200F), (0x202A, 0x202E), (0x2066, 0x2069)]
EXPLICIT = {'LRE', 'LRO', 'RLE', 'RLO', 'PDF', 'LRI', 'RLI', 'FSI', 'PDI'}
MARKS = {0x061C, 0x200E, 0x200F}
bidi_from_fixture = set(MARKS)
bidi_text = (ROOT / 'tests/fixtures/idna-15.1.0/DerivedBidiClass.txt').read_text(encoding='utf-8')
for line in bidi_text.splitlines():
    if line.startswith('#') or ';' not in line:
        continue
    field, rest = line.split(';', 1)
    if rest.split('#')[0].strip() in EXPLICIT:
        lo, _, hi = field.strip().partition('..')
        bidi_from_fixture.update(range(int(lo, 16), int(hi or lo, 16) + 1))
bidi_expected = set()
for lo, hi in BIDI:
    bidi_expected.update(range(lo, hi + 1))
assert bidi_from_fixture == bidi_expected, 'Bidi_Control 表与夹具不一致：%s' % (
    sorted(bidi_from_fixture ^ bidi_expected))

# 默认可忽略＝UCD 15.1.0 DerivedCoreProperties.txt「Default_Ignorable_Code_Point」全集
# （仓内夹具为唯一机器来源；双向控制 12 码点必在其内——两表关系由断言钉死）
DI_SRC = ROOT / 'tests/fixtures/grapheme-15.1.0/DerivedCoreProperties.txt'
di_text = DI_SRC.read_text(encoding='utf-8')
di_head = di_text.splitlines()[0]
assert '15.1.0' in di_head, '夹具版本非 15.1.0：%s' % di_head.strip()
di = []
for line in di_text.splitlines():
    if line.startswith('#') or ';' not in line:
        continue
    field, rest = line.split(';', 1)
    if rest.split('#')[0].strip() != 'Default_Ignorable_Code_Point':
        continue
    lo, _, hi = field.strip().partition('..')
    di.append((int(lo, 16), int(hi or lo, 16)))
assert bidi_expected <= {cp for lo, hi in di for cp in range(lo, hi + 1)}, 'Bidi_Control ⊄ Default_Ignorable'
# 夹具按属性注释分段给出（180B..180D / 180E / 180F 相邻）——重排为规范化区段
rdi = ranges([cp for lo, hi in di for cp in range(lo, hi + 1)])

# ── NFC 三表（Hangul 排除）─────────────────────────────────────────────
dec, ccc = {}, {}
for cp in range(0x110000):
    if HANGUL_S_BASE <= cp < HANGUL_S_BASE + HANGUL_S_COUNT:
        continue
    c = chr(cp)
    d = unicodedata.decomposition(c)
    if d and not d.startswith('<'):
        dec[cp] = [int(x, 16) for x in d.split()]
    k = unicodedata.combining(c)
    if k:
        ccc[cp] = k

comp = {}
for cp, parts in dec.items():
    if len(parts) == 2:
        a, b = parts
        # 组合排除以「NFC(a+b) 是否真回 cp」为准——语义即定义， exclusions 自动正确
        if unicodedata.normalize('NFC', chr(a) + chr(b)) == chr(cp):
            comp[(a, b)] = cp

assert all(len(p) in (1, 2) for p in dec.values()), '规范分解至多两分量'

# ── 拼行 ───────────────────────────────────────────────────────────────
def flat_pairs(rs):
    xs = []
    for lo, hi in rs:
        xs += [lo, hi]
    return xs

def flat_triples(d):
    # 单例以 b=0 标记（U+0000 不可能是分解第二分量）——免去负常量
    xs = []
    for cp in sorted(d):
        p = d[cp]
        xs += [cp, p[0], p[1] if len(p) == 2 else 0]
    return xs

def flat_pairs_cc(ccc):
    xs = []
    for cp in sorted(ccc):
        xs += [cp, ccc[cp]]
    return xs

def flat_comp(comp):
    xs = []
    for (a, b) in sorted(comp):
        xs += [a, b, comp[(a, b)]]
    return xs

def fmt_ints(xs):
    return ','.join(str(x) for x in xs)

VER = unicodedata.unidata_version

block = []
block.append('注释：── S5-2b 生成表开始（自举/生成词法表.py 生成——勿手改；Unicode %s）──' % VER)
block.append('注释：表XID起/续＝[lo,hi,...] 区段对；表双向控制＝Bidi_Control（D329）；')
block.append('注释：表默认可忽略＝Default_Ignorable_Code_Point（D329）；表分解＝[cp,a,b]（b=0 单例——D098 勘误，曾误书 b=-1）；')
block.append('注释：表组合类＝[cp,ccc]；表组合对＝[a,b,r]（按 a,b 字典序；Hangul 走算法）')
block.append('名 表XID起 = [%s]' % fmt_ints(flat_pairs(rs)))
block.append('名 表XID续 = [%s]' % fmt_ints(flat_pairs(rc)))
block.append('名 表双向控制 = [%s]' % fmt_ints(flat_pairs(BIDI)))
block.append('名 表默认可忽略 = [%s]' % fmt_ints(flat_pairs(rdi)))
block.append('名 表分解 = [%s]' % fmt_ints(flat_triples(dec)))
block.append('名 表组合类 = [%s]' % fmt_ints(flat_pairs_cc(ccc)))
block.append('名 表组合对 = [%s]' % fmt_ints(flat_comp(comp)))
block.append('注释：── S5-2b 生成表结束 ──')

MARK_A = '注释：── S5-2b 生成表开始'
MARK_B = '注释：── S5-2b 生成表结束 ──'

p = ROOT / '自举/词法器.tsnow'
with open(p, encoding='utf-8', newline='\n') as _f:
    src = _f.read()
lines = src.split('\n')
ia = ib = None
for i, l in enumerate(lines):
    if l.startswith(MARK_A):
        ia = i
    if l == MARK_B:
        ib = i
if ia is not None:
    assert ib is not None and ib > ia, '标记区不完整'
    lines[ia:ib + 1] = block
else:
    # 首次生成：插在「名 全角数表」行之后
    k = next(i for i, l in enumerate(lines) if l.startswith('名 全角数表'))
    lines[k + 1:k + 1] = [''] + block
with open(p, 'w', encoding='utf-8', newline='\n') as _f:
    _f.write('\n'.join(lines))

# ── Rust 侧（宿主只缺 XID——NFC 继续用 unicode-normalization crate）────
def rust_ranges(rs):
    return '\n'.join('    (0x%04X, 0x%04X),' % (lo, hi) for lo, hi in rs)

rust = '''// 自举/生成词法表.py 自动生成——勿手改；Unicode %s
// S5-2b：标识符字符集＝UAX #31 XID_Start/XID_Continue（D072）。
// 宿主与「昙雪」链共用同一生成物——字符集 parity 靠构造保证。

pub static XID_START: [(u32, u32); %d] = [
%s
];

pub static XID_CONTINUE: [(u32, u32); %d] = [
%s
];

/// D329：Bidi_Control（PropList.txt 15.1.0）——12 码点，代码位置剥离、壳/注释内保留＋警告
pub static BIDI_CONTROL: [(u32, u32); %d] = [
%s
];

/// D329：Default_Ignorable_Code_Point（DerivedCoreProperties.txt 15.1.0）——
/// 代码位置拒绝、标识符内保留＋警告、壳/注释内静默保留
pub static DEFAULT_IGNORABLE: [(u32, u32); %d] = [
%s
];

fn in_ranges(t: &[(u32, u32)], c: u32) -> bool {
    let mut lo = 0usize;
    let mut hi = t.len();
    while lo < hi {
        let m = (lo + hi) / 2;
        let (a, b) = t[m];
        if c < a {
            hi = m;
        } else if c > b {
            lo = m + 1;
        } else {
            return true;
        }
    }
    false
}

/// 词首：XID_Start（`_` 由调用方先行判）
pub fn xid_start(c: char) -> bool {
    in_ranges(&XID_START, c as u32)
}

/// 词续：XID_Continue（`_` 由调用方先行判）
pub fn xid_continue(c: char) -> bool {
    in_ranges(&XID_CONTINUE, c as u32)
}

/// 双向控制字符（U+061C、U+200E–200F、U+202A–202E、U+2066–2069）
pub fn bidi_control(c: char) -> bool {
    in_ranges(&BIDI_CONTROL, c as u32)
}

/// 默认可忽略码点（含双向控制）
pub fn default_ignorable(c: char) -> bool {
    in_ranges(&DEFAULT_IGNORABLE, c as u32)
}
''' % (VER, len(rs), rust_ranges(rs), len(rc), rust_ranges(rc),
       len(BIDI), rust_ranges(BIDI), len(rdi), rust_ranges(rdi))
with open(ROOT / 'src/lexer_xid.rs', 'w', encoding='utf-8', newline='\n') as _f:
    _f.write(rust)

print('Unicode %s' % VER)
print('XID_Start   %7d 字符 %5d 区段' % (len(start), len(rs)))
print('XID_Continue %6d 字符 %5d 区段' % (len(cont), len(rc)))
print('NFC 分解 %4d（单例 %d）| 组合类 %d | 组合对 %d' % (
    len(dec), sum(1 for p in dec.values() if len(p) == 1), len(ccc), len(comp)))
print('Bidi_Control %d 码点 %d 区段 | Default_Ignorable %d 区段' % (
    len(bidi_expected), len(BIDI), len(rdi)))
print('词法器.tsnow 现为 %d 行' % (len(p.read_text(encoding='utf-8').split('\n'))))
