# 环境矩阵见 docs/生成器环境.md（仅开发期运行；构建链不依赖本脚本）。
# 生成 D336 Cox unrounded-scaling 的 10^p 表（宿主 + cgen 镜像片段）。
# pm = ceil(10^p / 2^pe)，pe = floor(log2(10^p)) - 127，pm ∈ [2^127, 2^128)；
# p ∈ [-343, 341]（685 项 × 2 u64 = 10,960 B）。精确算术（Fraction），零浮点。
#
# 用法（仓库根或任意 cwd 均可）：
#   python 自举/gen_tntab.py
# 产出：
#   src/native/tntab.rs       宿主表（编译源）
#   build/d336_cgen_table.txt cgen 镜像片段（已插入 自举/cgen.tsnow；重生成后 diff 对账）
from fractions import Fraction
from pathlib import Path

P_MIN, P_MAX = -343, 341
ROOT = Path(__file__).resolve().parents[1]


def pm_of(p):
    v = Fraction(10) ** p
    k = 0
    while (Fraction(2) ** k) > v:
        k -= 1
    while (Fraction(2) ** (k + 1)) <= v:
        k += 1
    pe = k - 127
    q = v / (Fraction(2) ** pe)
    pm = -((-q.numerator) // q.denominator)
    assert (1 << 127) <= pm < (1 << 128), (p, pm)
    return pm


rows = []
for p in range(P_MIN, P_MAX + 1):
    pm = pm_of(p)
    rows.append((p, pm >> 64, pm & ((1 << 64) - 1)))

out = []
out.append("//! D336：`文转数` 浮点臂的 10^p 表（Russ Cox「unrounded scaling」Parse）。")
out.append("//!")
out.append("//! pm = ceil(10^p / 2^pe)，pe = floor(log2(10^p)) − 127，pm ∈ [2^127, 2^128)。")
out.append("//! p ∈ [−343, 341] 共 685 项 × 2 u64 = 10,960 B。生成器：自举/gen_tntab.py")
out.append("//! （Fraction 精确算术，零浮点）。**勿手改**——镜像 `自举/cgen.tsnow` 同表，")
out.append("//! 由 `d257_sel_mirror_parity` 逐字节对账。")
out.append("")
out.append("/// 表下界：p 的最小可用值（p < P_MIN ⇒ 值 < 5e-324 ⇒ 0）。")
out.append("pub const P_MIN: i64 = %d;" % P_MIN)
out.append("/// 表上界：p 的最大可用值（p > P_MAX ⇒ 值 > 1.8e308 ⇒ 溢出）。")
out.append("pub const P_MAX: i64 = %d;" % P_MAX)
out.append("")
out.append("/// [hi, lo] 序列，下标 = p − P_MIN。")
out.append("pub static POW10: [[u64; 2]; %d] = [" % len(rows))
for p, hi, lo in rows:
    out.append("    [0x%016X, 0x%016X]," % (hi, lo))
out.append("];")
out.append("")

(ROOT / "src/native/tntab.rs").write_text("\n".join(out), encoding="utf-8", newline="\n")

# cgen 镜像片段：每项 16 B（hi LE + lo LE），每 8 项一条 hex解码，保持行长可控。
cgen = ["名 组t = []"]
chunk = []
for _, hi, lo in rows:
    chunk.extend(hi.to_bytes(8, "little") + lo.to_bytes(8, "little"))
    if len(chunk) == 8 * 16:
        cgen.append("hex解码(【%s】, 组t)" % bytes(chunk).hex().upper())
        chunk = []
if chunk:
    cgen.append("hex解码(【%s】, 组t)" % bytes(chunk).hex().upper())
cgen.append("a64静字【转字(299)】 = 组t 注释：SY299＝D336 10^p 表（685×16 B）")
(ROOT / "build").mkdir(exist_ok=True)
(ROOT / "build/d336_cgen_table.txt").write_text("\n".join(cgen) + "\n", encoding="utf-8", newline="\n")

print("写入 %d 项（宿主 src/native/tntab.rs + build/d336_cgen_table.txt）" % len(rows))
