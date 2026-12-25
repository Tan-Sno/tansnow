# 环境矩阵见 docs/生成器环境.md（仅开发期运行；构建链不依赖本脚本）。
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'tests' / 'fixtures' / 'grapheme-15.1.0'
PINS = {
    'GraphemeBreakProperty.txt': 'a7e52eee647e52dc210b8719b4d7037276f4b353810293d69377fc46374cec3f',
    'GraphemeBreakTest.txt': 'ed9c5e92fd0911ccbeeb63c97cb19c519ea272ff1112ce843abd991582dd848f',
    'emoji-data.txt': 'd7aef489c8fe4c14f09ea5695200277c6b93ac82ac60845cdd2161b0d6835cc1',
    'DerivedCoreProperties.txt': 'f55d0db69123431a7317868725b1fcbf1eab6b265d756d1bd7f0f6d9f9ee108b',
}
GCB = {'Other': 0, 'CR': 1, 'LF': 2, 'Control': 3, 'Extend': 4, 'ZWJ': 5, 'SpacingMark': 6,
       'Prepend': 7, 'L': 8, 'V': 9, 'T': 10, 'LV': 11, 'LVT': 12, 'Regional_Indicator': 13}
INCB = {'None': 0, 'Consonant': 1, 'Linker': 2, 'Extend': 3}


def load(name):
    data = (DATA / name).read_bytes()
    if PINS[name] and hashlib.sha256(data).hexdigest() != PINS[name]:
        raise SystemExit(f'数据哈希不符：{name}')
    return data.decode('utf-8')


def span(text):
    ends = text.strip().split('..')
    return int(ends[0], 16), int(ends[-1], 16)


def ranges(text, want=None):
    for line in text.splitlines():
        body = line.split('#', 1)[0].strip()
        if not body:
            continue
        parts = [v.strip() for v in body.split(';')]
        if want is not None and parts[1] != want:
            continue
        lo, hi = span(parts[0])
        yield lo, hi, parts[1]


def generate():
    gcb = bytearray(0x110000)
    for lo, hi, val in ranges(load('GraphemeBreakProperty.txt')):
        gcb[lo:hi + 1] = bytes([GCB[val]]) * (hi - lo + 1)
    ext = bytearray(0x110000)
    for lo, hi, _ in ranges(load('emoji-data.txt'), 'Extended_Pictographic'):
        ext[lo:hi + 1] = b'\x01' * (hi - lo + 1)
    incb = bytearray(0x110000)
    for line in load('DerivedCoreProperties.txt').splitlines():
        body = line.split('#', 1)[0].strip()
        if not body:
            continue
        parts = [v.strip() for v in body.split(';')]
        if len(parts) >= 3 and parts[1] == 'InCB':
            lo, hi = span(parts[0])
            incb[lo:hi + 1] = bytes([INCB[parts[2]]]) * (hi - lo + 1)
    records = []
    for cp in range(0x110000):
        payload = [int(gcb[cp]), int(ext[cp]), int(incb[cp])]
        if records and records[-1][1] + 1 == cp and records[-1][2:] == payload:
            records[-1][1] = cp
        else:
            records.append([cp, cp, *payload])
    rows = ['注释：字素数据开始', '注释：Unicode 15.1.0 UAX29；GCB/ExtPict/InCB；来源哈希由 自举/生成字素表.py 固定。',
            '名 _字素表 = [']
    rows.extend('  ' + ','.join(map(str, r)) + ',' for r in records)
    rows.extend([']', '注释：字素数据结束'])
    return '\n'.join(rows), len(records)


def main():
    parser = argparse.ArgumentParser(description='离线生成或校验 UAX29 字素数据表')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--lib', default='字素')
    parser.add_argument('--out', default=None)
    args = parser.parse_args()
    block, n = generate()
    path = Path(args.out) if args.out else ROOT / '库' / f'{args.lib}.tsnow'
    text = path.read_bytes().decode('utf-8')
    start = text.index('注释：字素数据开始')
    end = text.index('注释：字素数据结束', start) + len('注释：字素数据结束')
    result = text[:start] + block + text[end:]
    if args.check:
        if result != text:
            raise SystemExit('字素数据与固定来源不符')
    else:
        path.write_bytes(result.encode('utf-8'))
    print(f'字素数据：{n} 区间，哈希及版本校验通过')


if __name__ == '__main__':
    main()
