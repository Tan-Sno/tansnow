# D173 大小写库表生成器（仅开发期运行；数据源＝Python str.upper/lower 的 1 码点形
# 环境矩阵见 docs/生成器环境.md：本脚本须 unicodedata 16.0.0（与词法表的 15.1.0 钉互斥）。
# ＝Unicode 简映射的 Python 可达子集——len>1 扩充形（ß→SS 等）不入表＝自身，
# 与 UnicodeData 简映射域空同判）。产出：扁平区间表 [lo,hi,delta]（均匀 delta
# 连续段）＋点表 [cp,target]（例外），写入 build/case_tables.txt。
# 用法：python 自举/生成大小写表.py
import sys
from pathlib import Path

# D176 数据源版本钉：表内已含 Unicode 16.0 新字符（如 U+10D50 Garay 大写形）；
# 本机 Python 的 unicodedata 若低于钉定版会**静默缩表**（d173 围栏只断言
# 计>1500/败=0，不会红）。版本不符即停——升表属行为变更，须按 D173 规程
# 重算并全量对拍后改此钉。取证：《设计决策.md》D176（unicodedata 版本不符
# 应 halt 的 SQLite 案；「pin code+data+env」的数据版本纪律）。
EXPECTED_UNIDATA = "16.0.0"
ROOT = Path(__file__).resolve().parents[1]
import unicodedata as _ud
if _ud.unidata_version != EXPECTED_UNIDATA:
    sys.exit('生成大小写表：Python unicodedata 版本 %s ≠ 钉定 %s——重生成会静默缩表，'
             '升表须按 D173 规程全量对拍后改钉' % (_ud.unidata_version, EXPECTED_UNIDATA))

MAX = 0x110000

def build():
    ups_r, ups_p, lows_r, lows_p = [], [], [], []
    # 逐码点收集 1:1 映射
    up_map, low_map = {}, {}
    for cp in range(MAX):
        if 0xD800 <= cp <= 0xDFFF:
            continue  # 代理区不入文字
        c = chr(cp)
        u = c.upper()
        if len(u) == 1 and ord(u) != cp:
            up_map[cp] = ord(u)
        l = c.lower()
        if len(l) == 1 and ord(l) != cp:
            low_map[cp] = ord(l)

    def runs(m):
        out_r, out_p = [], []
        cps = sorted(m)
        i = 0
        n = len(cps)
        while i < n:
            cp = cps[i]
            d = m[cp] - cp
            j = i
            while j + 1 < n and cps[j + 1] == cps[j] + 1 and m[cps[j + 1]] - cps[j + 1] == d:
                j += 1
            if j > i:
                out_r.append((cp, cps[j], d))  # 均匀 delta 连续段
            else:
                out_p.append((cp, m[cp]))      # 例外点
            i = j + 1
        return out_r, out_p

    ups_r, ups_p = runs(up_map)
    lows_r, lows_p = runs(low_map)

    def flat_r(rs):
        out = []
        for lo, hi, d in rs:
            out += [lo, hi, d]
        return out

    def flat_p(ps):
        out = []
        for cp, t in ps:
            out += [cp, t]
        return out

    lines = []
    lines.append('名 表大区 = [%s]' % ', '.join(str(x) for x in flat_r(ups_r)))
    lines.append('名 表大点 = [%s]' % ', '.join(str(x) for x in flat_p(ups_p)))
    lines.append('名 表小区 = [%s]' % ', '.join(str(x) for x in flat_r(lows_r)))
    lines.append('名 表小点 = [%s]' % ', '.join(str(x) for x in flat_p(lows_p)))
    (ROOT / 'build').mkdir(exist_ok=True)
    with open(ROOT / 'build/case_tables.txt', 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')

    # 注入库/大小写.tsnow 的生成表标记区（幂等——生成词法表.py 同款）
    lib_path = ROOT / '库/大小写.tsnow'
    with open(lib_path, 'r', encoding='utf-8') as f:
        lib = f.read()
    beg = lib.index('名 表大区 = ')
    end = lib.index('注释：── 生成表结束 ──')
    lib = lib[:beg] + '\n'.join(lines) + '\n' + lib[end:]
    with open(lib_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(lib)
    print('库/大小写.tsnow 表区已注入')

    # 生成全表对拍驱动 自举/测设/大小写全表.tsnow（程序内自检——败 行含失败码点）
    import unicodedata
    drv = []
    drv.append('注释：D173 大小写全表对拍驱动（自举/生成大小写表.py 生成——勿手改；数据源')
    drv.append('注释：Python str.upper/lower 1 码点形，unidata_version=%s）。查上/查下' % unicodedata.unidata_version)
    drv.append('注释：逐表项：点表全量＋区间表三锚（lo/中/hi）＋未映射自检（CJK/扩充形）。')
    drv.append('注释：输出恰两行——计 N 与 败 M（M 恒 0；非 0 行内含失败码点与实际值）。')
    drv.append('库 大小写 = 【大小写.tsnow】')
    drv.append('名 败 = 0')
    drv.append('名 计 = 0')
    drv.append('函数 查上(c, 期) {')
    drv.append('  名 出 = 大小写.大写(c)')
    drv.append('  如果 转码(出) != 期 或 长度(出) != 1 {')
    drv.append('    败 += 1')
    drv.append('    文本：【上败 】 + 转字(转码(c)) + 【→】 + 转字(转码(出))')
    drv.append('  }')
    drv.append('  计 += 1')
    drv.append('}')
    drv.append('函数 查下(c, 期) {')
    drv.append('  名 出 = 大小写.小写(c)')
    drv.append('  如果 转码(出) != 期 或 长度(出) != 1 {')
    drv.append('    败 += 1')
    drv.append('    文本：【下败 】 + 转字(转码(c)) + 【→】 + 转字(转码(出))')
    drv.append('  }')
    drv.append('  计 += 1')
    drv.append('}')
    total = 0
    for lo, hi, d in ups_r:
        mid = (lo + hi) // 2
        drv.append('查上(字符(%d), %d)' % (lo, lo + d))
        drv.append('查上(字符(%d), %d)' % (mid, mid + d))
        drv.append('查上(字符(%d), %d)' % (hi, hi + d))
        total += 3
    for cp, t in ups_p:
        drv.append('查上(字符(%d), %d)' % (cp, t))
        total += 1
    for lo, hi, d in lows_r:
        mid = (lo + hi) // 2
        drv.append('查下(字符(%d), %d)' % (lo, lo + d))
        drv.append('查下(字符(%d), %d)' % (mid, mid + d))
        drv.append('查下(字符(%d), %d)' % (hi, hi + d))
        total += 3
    for cp, t in lows_p:
        drv.append('查下(字符(%d), %d)' % (cp, t))
        total += 1
    for cp in [0x4E2D, 0xDF, 0xFB01, 0x130, 0x1F600, 0x30]:
        drv.append('查上(字符(%d), %d)' % (cp, cp))
        drv.append('查下(字符(%d), %d)' % (cp, cp))
        total += 2
    drv.append('文本：【计 】 + 转字(计)')
    drv.append('文本：【败 】 + 转字(败)')
    with open(ROOT / '自举/测设/大小写全表.tsnow', 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(drv) + '\n')
    print('自举/测设/大小写全表.tsnow 驱动已生成（%d 查）' % total)

    print('upper: %d runs %d points; lower: %d runs %d points' %
          (len(ups_r), len(ups_p), len(lows_r), len(lows_p)))
    # 黄金对照抽样（Python 侧真值——围栏期望三算的第一算）
    samples = [0x61, 0x41, 0xDF, 0xE9, 0x3C2, 0x3A3, 0x410, 0x430, 0x61FF,
               0x130, 0x131, 0x4E2D, 0x1E9E, 0x24D0, 0xFF24, 0x2C00]
    for cp in samples:
        c = chr(cp)
        u = c.upper()
        l = c.lower()
        label = c if 32 <= cp < 127 else '\\u%04X' % cp
        print('U+%04X %s up=%s low=%s' % (cp, label,
              ' '.join('%04X' % ord(x) for x in u) if len(u) <= 3 else 'EXPAND',
              ' '.join('%04X' % ord(x) for x in l) if len(l) <= 3 else 'EXPAND'))

if __name__ == '__main__':
    build()
