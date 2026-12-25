# 环境矩阵见 docs/生成器环境.md（仅开发期运行；构建链不依赖本脚本）。
import argparse
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'tests' / 'fixtures' / 'idna-15.1.0'
PINS = {
    'IdnaMappingTable.txt': '402cbd285f1f952fcd0834b63541d54f69d3d8f1b8f8599bf71a1a14935f82c4',
    'IdnaTestV2.txt': 'd668c4ea58d60fe04e6c011df98e0b317da6abaa1273d58f42b581eb0dd7adda',
    'UnicodeData.txt': '2fc713e6a31a87c4850a37fe2caffa4218180fadb5de86b43a143ddb4581fb86',
    'DerivedBidiClass.txt': 'b57884c59a3a5348d86faed39965bbddb4e4493d3c16c1ec378ec26bfb5821be',
    'DerivedJoiningType.txt': '2e0ed3733272299007cf0b76e84a8a653192d99a4429d2232fffcabccfd2d462',
    'LICENSE.txt': 'e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96',
}
BIDI = {v: i for i, v in enumerate(['L', 'R', 'AL', 'AN', 'EN', 'ES', 'CS', 'ET', 'ON', 'BN', 'NSM'])}
LONG_BIDI = {'Left_To_Right': 'L', 'Right_To_Left': 'R', 'Arabic_Letter': 'AL', 'European_Terminator': 'ET'}
JOIN = {'U': 0, 'T': 1, 'L': 2, 'D': 3, 'R': 4, 'C': 5}
STATUS = {'valid': 0, 'ignored': 1, 'mapped': 2, 'deviation': 3, 'disallowed': 4,
          'disallowed_STD3_valid': 4, 'disallowed_STD3_mapped': 4}


def load(name):
    data = (DATA / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise SystemExit(f'数据哈希不符：{name}')
    return data.decode('utf-8')


def span(text):
    ends = text.strip().split('..')
    return int(ends[0], 16), int(ends[-1], 16)


def fields(text):
    for line in text.splitlines():
        body = line.split('#', 1)[0].strip()
        if body:
            yield [v.strip() for v in body.split(';')]


def generate():
    files = {name: load(name) for name in PINS}
    for name in ['IdnaMappingTable.txt', 'IdnaTestV2.txt', 'DerivedBidiClass.txt', 'DerivedJoiningType.txt']:
        if '15.1.0' not in '\n'.join(files[name].splitlines()[:10]):
            raise SystemExit(f'数据版本不符：{name}')
    bidi = bytearray(0x110000)
    for value, cls in re.findall(r'@missing:\s*([0-9A-F.]+);\s*(\w+)', files['DerivedBidiClass.txt']):
        lo, hi = span(value)
        bidi[lo:hi + 1] = bytes([BIDI[LONG_BIDI[cls]]]) * (hi - lo + 1)
    for row in fields(files['DerivedBidiClass.txt']):
        lo, hi = span(row[0])
        bidi[lo:hi + 1] = bytes([BIDI.get(row[1], 11)]) * (hi - lo + 1)
    joining = bytearray(0x110000)
    for row in fields(files['DerivedJoiningType.txt']):
        lo, hi = span(row[0])
        joining[lo:hi + 1] = bytes([JOIN[row[1]]]) * (hi - lo + 1)
    marks = bytearray(0x110000)
    virama = bytearray(0x110000)
    range_start = None
    for row in fields(files['UnicodeData.txt']):
        cp = int(row[0], 16)
        if row[1].endswith(', First>'):
            range_start = cp
            continue
        lo = range_start if row[1].endswith(', Last>') else cp
        assert lo is not None
        marks[lo:cp + 1] = bytes([row[2].startswith('M')]) * (cp - lo + 1)
        virama[lo:cp + 1] = bytes([row[3] == '9']) * (cp - lo + 1)
        range_start = None
    records = []
    mapped = []
    offsets = {}
    expected = 0
    for row in fields(files['IdnaMappingTable.txt']):
        lo, hi = span(row[0])
        assert lo == expected and hi < 0x110000
        expected = hi + 1
        status = STATUS[row[1]]
        mapping = tuple(int(x, 16) for x in row[2].split()) if status == 2 else ()
        if mapping not in offsets:
            offsets[mapping] = len(mapped)
            mapped.extend(mapping)
        for cp in range(lo, hi + 1):
            prop = bidi[cp] + 16 * joining[cp] + 128 * marks[cp] + 256 * virama[cp] if status in (0, 3) else 0
            payload = [status, offsets[mapping], len(mapping), prop]
            if records and records[-1][1] + 1 == cp and records[-1][2:] == payload:
                records[-1][1] = cp
            else:
                records.append([cp, cp, *payload])
    assert expected == 0x110000
    rows = ['注释：域名数据开始', '注释：Unicode 15.1.0；数据许可见 UNICODE-LICENSE.txt；来源及哈希由 自举/生成域名表.py 固定。',
            '名 _域名表 = [']
    rows.extend('  ' + ','.join(map(str, row)) + ',' for row in records)
    rows.extend([']', '名 _域名映射码 = ['])
    rows.extend('  ' + ','.join(map(str, mapped[i:i + 48])) + ',' for i in range(0, len(mapped), 48))
    rows.extend([']', '注释：域名数据结束'])
    return '\n'.join(rows), files['LICENSE.txt'], len(records), len(mapped)


def main():
    parser = argparse.ArgumentParser(description='离线生成或校验 Unicode 15.1.0 域名数据表')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    block, license_text, records, mapped = generate()
    path = ROOT / '库' / '域名.tsnow'
    text = path.read_bytes().decode('utf-8')
    start = text.index('注释：域名数据开始')
    end = text.index('注释：域名数据结束', start) + len('注释：域名数据结束')
    result = text[:start] + block + text[end:]
    notice = ROOT / '库' / 'UNICODE-LICENSE.txt'
    if args.check:
        if result != text or notice.read_bytes().decode('utf-8') != license_text:
            raise SystemExit('域名数据或许可与固定来源不符')
    else:
        path.write_bytes(result.encode('utf-8'))
        notice.write_bytes(license_text.encode('utf-8'))
    print(f'域名数据：{records} 区间，{mapped} 映射码点，哈希及版本校验通过')


if __name__ == '__main__':
    main()
