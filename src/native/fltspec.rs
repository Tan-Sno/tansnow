//! 浮点打印规格（M1）：与 value::fmt_float 逐字一致的「原生实现之孪生体」。
//!
//! 算法（域内精确，无 bignum）：f = m0 × 2^(-k0)（IEEE 尾数整数），
//! 剥离尾随零得 m × 2^(-k)。若 k>0，则 f = m×5^k / 10^k —— 分子是精确整数 E（u384）。
//! 对 d = 1..17 生成「正确舍入到 d 位有效数字」的候选 N×10^j，
//! 用解析边界（最短往返判定）检验，取第一个能往返的 d —— 与 Rust Display 同义。
//!
//! 域：有限值全域（M8 收官——u384 快通道覆盖 |k|≤127／k≤142 常观域；超窗走 BigObj
//! 通道（fmt_big_channel），与 fmt_float（Rust Display 定点展开）逐字一致。
//! 旧域外诊断 FltErr::TooSmall/TooLarge 随机器码通道收官退役——全域无 Err 产出点
//!（FltErr 仅余 Internal 防御变体）。
//!
//! 本模块同时是 x86-64 手写运行时（runtime.rs）的规格：孪生体与机器码
//! 逐步同构，由 tests/phase4_native.rs 模拟执行差分裁决。

/// 内部错误——d=17 仍未往返（数学上不可达：17 位有效数字必可分辨双精度），防御性诊断
#[derive(Debug, PartialEq)]
pub enum FltErr {
    Internal,
}

/// 6×u64 小端字（word0 最低位）——与机器码运行时的栈上布局一一对应
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct U384(pub [u64; 6]);

impl U384 {
    pub const fn from_u64(v: u64) -> Self {
        U384([v, 0, 0, 0, 0, 0])
    }
    pub const ZERO: U384 = U384([0; 6]);
    /// 无符号比较
    pub fn compare(&self, o: &U384) -> core::cmp::Ordering {
        for i in (0..6).rev() {
            match self.0[i].cmp(&o.0[i]) {
                core::cmp::Ordering::Equal => continue,
                ne => return ne,
            }
        }
        core::cmp::Ordering::Equal
    }
    /// 左移 n 位（n ≤ 320；域内不溢出）
    pub fn shl(&self, n: u32) -> U384 {
        if n == 0 {
            return *self;
        }
        let mut r = [0u64; 6];
        let words = (n / 64) as usize;
        let bits = n % 64;
        assert!(words < 6, "移位越界");
        for i in (words..6).rev() {
            let src = self.0[i - words];
            r[i] = if bits == 0 {
                src
            } else {
                let low = src << bits;
                let high = if i > words {
                    self.0[i - words - 1] >> (64 - bits)
                } else {
                    0
                };
                low | high
            };
        }
        U384(r)
    }
    pub fn shr1(&self) -> U384 {
        let mut r = [0u64; 6];
        for (i, out) in r.iter_mut().enumerate() {
            *out = self.0[i] >> 1;
            if i + 1 < 6 {
                *out |= self.0[i + 1] << 63;
            }
        }
        U384(r)
    }
    /// × u64（低 384 位；域内不溢出）
    pub const fn mul_u64(&self, m: u64) -> U384 {
        let mut r = [0u64; 6];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 6 {
            let prod = (self.0[i] as u128) * (m as u128) + carry;
            r[i] = prod as u64;
            carry = prod >> 64;
            i += 1;
        }
        U384(r)
    }
    /// ÷ u64（除数非零）→ (商, 余数)——除 10^9 提取十进制肢用
    pub fn divmod_u64(&self, d: u64) -> (U384, u64) {
        let mut q = [0u64; 6];
        let mut rem = 0u128;
        for i in (0..6).rev() {
            let cur = (rem << 64) | self.0[i] as u128;
            q[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        (U384(q), rem as u64)
    }
}

const fn pow5(k: usize) -> U384 {
    let mut r = U384([1u64, 0, 0, 0, 0, 0]);
    let mut i = 0;
    while i < k {
        let mut c = 0u128;
        let mut w = 0;
        while w < 6 {
            let p = (r.0[w] as u128) * 5 + c;
            r.0[w] = p as u64;
            c = p >> 64;
            w += 1;
        }
        i += 1;
    }
    r
}

const fn pow10(q: usize) -> U384 {
    let mut r = U384([1u64, 0, 0, 0, 0, 0]);
    let mut i = 0;
    while i < q {
        r = r.mul_u64(10);
        i += 1;
    }
    r
}

/// 5^k 表（k = 0..=142）：E = m×5^k 的因子与往返比较的十进制侧
/// （容量：5^142 ≈ 2^330，× 奇化后的 m < 2^53 → < 2^384）
pub static P5: [U384; 143] = {
    let mut t = [U384::ZERO; 143];
    let mut k = 0;
    while k < 143 {
        t[k] = pow5(k);
        k += 1;
    }
    t
};

/// 10^q 表（q = 0..=115）：位数判定用（E < 2^384 → ≤ 116 位）
pub static P10: [U384; 116] = {
    let mut t = [U384::ZERO; 116];
    let mut q = 0;
    while q < 116 {
        t[q] = pow10(q);
        q += 1;
    }
    t
};

/// E 的十进制位数 t：P10[t-1] ≤ E < P10[t]
fn decimal_digits(e: &U384) -> usize {
    let mut t = 116usize;
    while t > 1 && e.compare(&P10[t - 1]) == core::cmp::Ordering::Less {
        t -= 1;
    }
    t
}

const MAX_DIGITS: usize = 120;

/// E 的完整十进制数字数组（低位在前），配合位数 t 使用
fn digit_array(e: &U384, t: usize) -> [u8; MAX_DIGITS] {
    let mut digits = [0u8; MAX_DIGITS];
    let mut cur = *e;
    let mut pos = 0;
    while pos < t {
        let (q, r) = cur.divmod_u64(1_000_000_000);
        for pow in TEN_POW9 {
            if pos < t {
                digits[pos] = ((r / pow) % 10) as u8;
                pos += 1;
            }
        }
        cur = q;
    }
    digits
}
const TEN_POW9: [u64; 9] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
];

/// 候选归一：N 的尾零在 j < 0 时折入 j（值不变、形最短——与 Display 输出一致）。
fn norm_cand(mut n: u64, mut j: i32) -> (u64, i32) {
    while j < 0 && n.is_multiple_of(10) && n != 0 {
        n /= 10;
        j += 1;
    }
    (n, j)
}

/// 舍入到 d 位有效数字（最近；精确半途按半偶）。(N, j) = 候选 N×10^j。
fn round_d(digits: &[u8; MAX_DIGITS], t: usize, k: i32, d: usize) -> (u64, i32) {
    let (n, j) = if t <= d {
        let mut n = 0u64;
        for i in (0..t).rev() {
            n = n * 10 + digits[i] as u64;
        }
        (n, -k)
    } else {
        let cut = t - d;
        let mut kept = 0u64;
        for i in (cut..t).rev() {
            kept = kept * 10 + digits[i] as u64;
        }
        let dropped = digits[cut - 1];
        // 生成侧舍入：≥5 即上（含精确半途——Rust Display 实测同形；
        // 如 810553441865041.25 → .3、218616238853215.625 → .63）。
        let round_up = dropped >= 5;
        (if round_up { kept + 1 } else { kept }, cut as i32 - k)
    };
    norm_cand(n, j)
}

/// 双候选：d 位有效数字的截断侧与进位侧（值可能相同）。
/// 最短往返必须两侧都试——2 的幂下界窄，最近侧可能落在区间外而另一侧在内。
fn floor_ceil_d(digits: &[u8; MAX_DIGITS], t: usize, k: i32, d: usize) -> ((u64, i32), (u64, i32)) {
    if t <= d {
        let mut n = 0u64;
        for i in (0..t).rev() {
            n = n * 10 + digits[i] as u64;
        }
        let c = norm_cand(n, -k);
        return (c, c);
    }
    let cut = t - d;
    let mut kept = 0u64;
    for i in (cut..t).rev() {
        kept = kept * 10 + digits[i] as u64;
    }
    let j = cut as i32 - k;
    (norm_cand(kept, j), norm_cand(kept + 1, j))
}

/// 双候选选择：最近侧（半途向上）能往返即取；失败才试另一侧。
/// 2 的幂窄下界下，最近侧可能落在区间外而另一侧在内。
fn pick_d(
    near: (u64, i32),
    f: (u64, i32),
    c: (u64, i32),
    m0: u64,
    k0: i32,
    even_mant: bool,
) -> Option<(u64, i32)> {
    // 最近侧（半途向上）一旦能往返，就是最短且最接近的候选；失败才试另一侧。
    if round_trips(near.0, near.1, m0, k0, even_mant) {
        Some(near)
    } else if f != near && round_trips(f.0, f.1, m0, k0, even_mant) {
        Some(f)
    } else if c != near && round_trips(c.0, c.1, m0, k0, even_mant) {
        Some(c)
    } else {
        None
    }
}

/// 双候选选择（BigObj 通道——与 pick_d 同律同序；中点走 BigInt）
fn pick_d_big(
    near: (u64, i32),
    f: (u64, i32),
    c: (u64, i32),
    m0: u64,
    k0: i32,
    even_mant: bool,
) -> Option<(u64, i32)> {
    // 与 pick_d 同律：最近侧能往返即取；失败才试另一侧。
    if round_trips_big(near.0, near.1, m0, k0, even_mant) {
        Some(near)
    } else if f != near && round_trips_big(f.0, f.1, m0, k0, even_mant) {
        Some(f)
    } else if c != near && round_trips_big(c.0, c.1, m0, k0, even_mant) {
        Some(c)
    } else {
        None
    }
}

/// 2 的幂下边界判定（Schubfach 式不规则间距）：值是大于最小正规数的
/// 2 的幂——前驱在低一阶 binade，间距减半，下边界为 c−1/4 而非 c−1/2。
fn lower_boundary(m0: u64, k0: i32) -> bool {
    m0 == (1u64 << 52) && k0 < 1074
}

/// 最短往返判定：N×10^j 解析（就近舍入）是否回到 f = m0 × 2^(-k0)。
/// 边界 (2·m0 ± 1) × 2^(-k0-1)；2 的幂下界改 (4·m0 − 1) × 2^(-k0-2)；
/// 恰在边界时当且仅当 m0 为偶（ties-to-even 落回 f）。
/// 比较式 N×10^j×2^s vs 2m0±1（s = k0+1 可负）。拆 10 的幂到 5^k 表：
///   j>0：L = N×5^j，R = 2m0±1，e = s+j
///   j<0：L = N，R = (2m0±1)×5^q，e = s−q（q = −j）
/// e ≥ 0 左移 L，否则右乘 R（域内量级：q ≤ ~44，|e| ≤ ~191，u384 不溢出）
fn round_trips(n: u64, j: i32, m0: u64, k0: i32, even_mant: bool) -> bool {
    let lower = lower_boundary(m0, k0);
    let (lo, hi, s) = if lower {
        (4 * m0 - 1, 4 * m0 + 2, k0 + 2)
    } else {
        (2 * m0 - 1, 2 * m0 + 1, k0 + 1)
    };
    let (l, rlo, rhi, e) = if j > 0 {
        (
            P5[j as usize].mul_u64(n),
            U384::from_u64(lo),
            U384::from_u64(hi),
            s + j,
        )
    } else if j < 0 {
        let q = (-j) as usize;
        (
            U384::from_u64(n),
            P5[q].mul_u64(lo),
            P5[q].mul_u64(hi),
            s + j,
        )
    } else {
        (U384::from_u64(n), U384::from_u64(lo), U384::from_u64(hi), s)
    };
    let (l, rlo, rhi) = if e >= 0 {
        (l.shl(e as u32), rlo, rhi)
    } else {
        (l, rlo.shl(-e as u32), rhi.shl(-e as u32))
    };
    use core::cmp::Ordering::*;
    let gt_lo = l.compare(&rlo) == Greater || (l.compare(&rlo) == Equal && even_mant);
    let lt_hi = l.compare(&rhi) == Less || (l.compare(&rhi) == Equal && even_mant);
    gt_lo && lt_hi
}

/// 定点摆位：数字串 S 与指数 j → 定点十进制（无科学计数法，与 Rust Display 同形）
fn place_point(s: &str, j: i32) -> String {
    if j >= 0 {
        format!("{}{}", s, "0".repeat(j as usize))
    } else {
        let p = s.len() as i64 + j as i64;
        if p > 0 {
            let p = p as usize;
            format!("{}.{}", &s[..p], &s[p..])
        } else if p == 0 {
            format!("0.{}", s)
        } else {
            format!("0.{}{}", "0".repeat((-p) as usize), s)
        }
    }
}

// ── M8：BigObj 通道（超 u384 窗的全域路径；机器码侧同构走 BigObj emitter 族）──

/// BigObj 通道十进制数字容量：E = m×5^k 最大 5^1074 ≈ 749 位（次正规最深）
const MAX_DIGITS_BIG: usize = 800;

/// 舍入到 d 位有效数字（BigObj 通道切片版——与 round_d 同律同序）
fn round_d_big(digits: &[u8], t: usize, k: i32, d: usize) -> (u64, i32) {
    let (n, j) = if t <= d {
        let mut n = 0u64;
        for i in (0..t).rev() {
            n = n * 10 + digits[i] as u64;
        }
        (n, -k)
    } else {
        let cut = t - d;
        let mut kept = 0u64;
        for i in (cut..t).rev() {
            kept = kept * 10 + digits[i] as u64;
        }
        let dropped = digits[cut - 1];
        let round_up = dropped >= 5;
        (if round_up { kept + 1 } else { kept }, cut as i32 - k)
    };
    norm_cand(n, j)
}

/// 双候选（BigObj 通道——与 floor_ceil_d 同律同序）
fn floor_ceil_d_big(digits: &[u8], t: usize, k: i32, d: usize) -> ((u64, i32), (u64, i32)) {
    if t <= d {
        let mut n = 0u64;
        for i in (0..t).rev() {
            n = n * 10 + digits[i] as u64;
        }
        let c = norm_cand(n, -k);
        return (c, c);
    }
    let cut = t - d;
    let mut kept = 0u64;
    for i in (cut..t).rev() {
        kept = kept * 10 + digits[i] as u64;
    }
    let j = cut as i32 - k;
    (norm_cand(kept, j), norm_cand(kept + 1, j))
}

/// 最短往返判定（BigObj 通道——与 round_trips 同构：同一比较式，L/R 全 BigInt）
fn round_trips_big(n: u64, j: i32, m0: u64, k0: i32, even_mant: bool) -> bool {
    use num_bigint::BigInt;
    use num_traits::One;
    let pow5_big = |k: i32| {
        let mut p = BigInt::one();
        for _ in 0..k {
            p *= 5u32;
        }
        p
    };
    let lower = lower_boundary(m0, k0);
    let (lo, hi, s) = if lower {
        (
            BigInt::from(4 * m0 - 1),
            BigInt::from(4 * m0 + 2),
            k0 + 2,
        )
    } else {
        (
            BigInt::from(2 * m0 - 1),
            BigInt::from(2 * m0 + 1),
            k0 + 1,
        )
    };
    let (mut l, mut rlo, mut rhi, e) = if j > 0 {
        (pow5_big(j) * n, lo, hi, s + j)
    } else if j < 0 {
        let p5 = pow5_big(-j);
        (BigInt::from(n), &lo * &p5, &hi * &p5, s + j)
    } else {
        (BigInt::from(n), lo, hi, s)
    };
    if e >= 0 {
        l <<= e as usize;
    } else {
        rlo <<= (-e) as usize;
        rhi <<= (-e) as usize;
    }
    let gt_lo = l > rlo || (l == rlo && even_mant);
    let lt_hi = l < rhi || (l == rhi && even_mant);
    gt_lo && lt_hi
}

/// BigObj 通道主体：E = m×5^k（k>142）或 m<<|k|（|k|>127）→ 十进制数字 →
/// d=1..17 舍入候选 × 最短往返判定 → 首个往返者定点摆位（17 位数学上必往返）
fn fmt_big_channel(m: u64, mut k: i32, sign: u64, m0: u64, k0: i32) -> Result<String, FltErr> {
    use num_bigint::BigInt;
    use num_traits::One;
    let e: BigInt = if k < 0 {
        let e = BigInt::from(m) << (-k) as usize;
        k = 0;
        e
    } else {
        let mut p5 = BigInt::one();
        for _ in 0..k {
            p5 *= 5u32;
        }
        BigInt::from(m) * p5
    };
    let s10 = e.to_string();
    let t = s10.len();
    let mut digits = [0u8; MAX_DIGITS_BIG];
    for (i, b) in s10.bytes().enumerate() {
        digits[t - 1 - i] = b - b'0'; // 低位在前（与 digit_array 同向）
    }
    let even_mant = m0 & 1 == 0;
    for d in 1..=17usize {
        let near = round_d_big(&digits[..t], t, k, d);
        let (f, c) = floor_ceil_d_big(&digits[..t], t, k, d);
        if let Some((n, j)) = pick_d_big(near, f, c, m0, k0, even_mant) {
            let s = n.to_string();
            return Ok(format!(
                "{}{}",
                if sign == 1 { "-" } else { "" },
                place_point(&s, j)
            ));
        }
    }
    Err(FltErr::Internal)
}

/// 孪生主体：与 value::fmt_float 域内逐字一致
pub fn fmt_float_spec(f: f64) -> Result<String, FltErr> {
    let bits = f.to_bits();
    let sign = bits >> 63;
    let rest = bits & 0x7FFF_FFFF_FFFF_FFFF;
    let exp = (rest >> 52) as u32;
    let frac = rest & ((1u64 << 52) - 1);
    if exp == 0x7FF {
        return Ok(if frac == 0 {
            if sign == 1 {
                "-inf".into()
            } else {
                "inf".into()
            }
        } else {
            "NaN".into()
        });
    }
    if rest == 0 {
        return Ok("0".into()); // ±0.0 → "0"（fmt_float 走 trunc-as-i64 同形）
    }
    let (m0, k0) = if exp == 0 {
        (frac, 1074i32)
    } else {
        (frac | (1u64 << 52), 1075 - exp as i32)
    };
    // 剥离尾随零；k < 0（大整值 ≥ 2^52）：不折叠进 u64——E = m<<|k| 直接入 u384
    // 通道（M5b-31，机器码 fB 段同构；域界 |k| ≤ 127 = flt_shl 字移位窗）
    let (mut m, mut k) = (m0, k0);
    while k > 0 && m & 1 == 0 {
        m >>= 1;
        k -= 1;
    }
    let e = if k < 0 {
        let s = (-k) as u32;
        if s > 127 {
            // M8 大端超窗（整值巨数）：E = m<<s 超 u384 → BigObj 通道
            return fmt_big_channel(m, k, sign, m0, k0);
        }
        let e = U384::from_u64(m).shl(s);
        k = 0;
        e
    } else {
        if k == 0 {
            // 整值（m ≤ 2^53）：trunc-as-i64 快路径（与 fmt_float 完全一致）
            return Ok(format!("{}{}", if sign == 1 { "-" } else { "" }, m));
        }
        if k > 142 {
            // M8 小端超窗（极小数/次正规）：E = m×5^k 超 u384 → BigObj 通道
            return fmt_big_channel(m, k, sign, m0, k0);
        }
        P5[k as usize].mul_u64(m)
    };
    let t = decimal_digits(&e);
    let digits = digit_array(&e, t);
    let even_mant = m0 & 1 == 0;
    for d in 1..=17usize {
        let near = round_d(&digits, t, k, d);
        let (f, c) = floor_ceil_d(&digits, t, k, d);
        if let Some((n, j)) = pick_d(near, f, c, m0, k0, even_mant) {
            let s = n.to_string();
            return Ok(format!(
                "{}{}",
                if sign == 1 { "-" } else { "" },
                place_point(&s, j)
            ));
        }
    }
    Err(FltErr::Internal)
}

// —— M9a：fmod 尾数分解主机孪生（rt_fmod 机器码的逐行蓝本）——
// 契约＝ops::floor_op 取余臂逐位：先 IEEE fmod（fmod 的数学结果必可精确表示 ⇒
// 任何正确实现逐位一致——musl/Hacker's Delight 尾数分解同族：两数尾数当整数、
// 对齐指数后整数取模；指数差 <0 直接得 x），后 r≠±0 且与 y 异号 → r+y（floored）。
// 特形序与机器码一致：y=±0→NaN（cgen div0 已拦，防御一致）；x=±0→返 x；
// x=inf/NaN→NaN；y=NaN→NaN；y=±inf→fmod=x（异号 +y 的 floor 奇性由公共调整臂
// 与 VM floor_op 同构保留）。NaN 载荷不可跨后端观测（== 恒假、打印归一「NaN」）
// ——孪生与机器码取安静正形 0x7FF8…，与宿主 libm 的载荷位差由对拍的 NaN
// 感知相等豁免。

/// 位形 →（尾数 [2^52,2^53)，无偏真指数）——次正规左移规范化
fn decomp(bits: u64) -> (u64, i32) {
    let exp = ((bits >> 52) & 0x7FF) as i32;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    if exp > 0 {
        (frac | (1 << 52), exp - 1023)
    } else {
        let clz = frac.leading_zeros() as i32; // frac≠0（x=±0 已拦）
        (frac << (clz - 11), -1011 - clz)
    }
}

/// 纯 fmod 位形（不含符号调整臂）——机器码 rt_fmod 主路径逐行同构
pub fn fmod_bits_spec(x: f64, y: f64) -> u64 {
    const MAN: u64 = 0x000F_FFFF_FFFF_FFFF;
    const NAN_POS: u64 = 0x7FF8_0000_0000_0000;
    let xb = x.to_bits();
    let yb = y.to_bits();
    if yb & 0x7FFF_FFFF_FFFF_FFFF == 0 {
        return NAN_POS; // y=±0：NaN（cgen div0 已拦——防御一致）
    }
    if xb & 0x7FFF_FFFF_FFFF_FFFF == 0 {
        return xb; // x=±0：fmod=x（保号）
    }
    if (xb >> 52) & 0x7FF == 0x7FF {
        return NAN_POS; // x=inf/NaN
    }
    if (yb >> 52) & 0x7FF == 0x7FF {
        if yb & MAN != 0 {
            return NAN_POS; // y=NaN
        }
        return xb; // y=±inf：fmod=x（有限 x）
    }
    let sx = xb >> 63;
    let (mut hx, ex) = decomp(xb);
    let (hy, ey) = decomp(yb);
    let s = ex - ey;
    if s < 0 {
        return xb; // |x|<|y|：fmod=x（保号）
    }
    // R=(hx·2^s) mod hy：先 hx mod hy，再 s 次「倍增-回减」（R<hy<2^53 ⇒ 单回减足矣）
    if hx >= hy {
        hx -= hy;
    }
    let mut r = hx;
    for _ in 0..s {
        r <<= 1;
        if r >= hy {
            r -= hy;
        }
    }
    if r == 0 {
        return sx << 63; // ±0（x 号）
    }
    // 重规范化（R∈[1,2^53)）：左移入 [2^52,2^53)；指数低于 −1022 → 次正规
    //（fmod 结果恰可表示 ⇒ 移位无失）
    let k = r.leading_zeros() as i32 - 11;
    let e = ey - k;
    if e >= -1022 {
        (sx << 63) | (((e + 1023) as u64) << 52) | ((r << k) & MAN)
    } else {
        let shift = ey + 1022;
        let m = if shift >= 0 {
            r << shift
        } else {
            r >> (-shift)
        };
        (sx << 63) | m
    }
}

/// rt_fmod 全契约＝ops::floor_op 取余臂：fmod 位形＋公共调整臂（机器码同序）。
/// D396：结果为 ±0 时取**除数**符号位（机器码＝清结果符号位、或上 y 的符号位；蓝本 CPython
/// `float_rem` 的 `copysign(0, wx)`）。非零分支不变。
pub fn fmod_floor_spec(x: f64, y: f64) -> u64 {
    let rb = fmod_bits_spec(x, y);
    if rb & 0x7FFF_FFFF_FFFF_FFFF != 0 {
        if (rb >> 63) != (y.to_bits() >> 63) {
            (f64::from_bits(rb) + y).to_bits()
        } else {
            rb
        }
    } else {
        (rb & 0x7FFF_FFFF_FFFF_FFFF) | (y.to_bits() & 0x8000_0000_0000_0000)
    }
}

/// rt_floordiv 全契约＝ops::float_floor_div（D394；蓝本 CPython `_float_div_mod`）：
/// 原始 fmod 位形 → 商 `(x−m)/y` → 异号 `−1.0` → 非零则 floor＋半格吸附、
/// 零则取 `x/y` 的符号（机器码同序）。域＝x 有限、y 有限非零（选择器 div0 前置查）。
pub fn floordiv_spec(x: f64, y: f64) -> u64 {
    let mb = fmod_bits_spec(x, y);
    let m = f64::from_bits(mb);
    let mut div = (x - m) / y;
    if mb & 0x7FFF_FFFF_FFFF_FFFF != 0 && (mb >> 63) != (y.to_bits() >> 63) {
        div -= 1.0;
    }
    if div.to_bits() & 0x7FFF_FFFF_FFFF_FFFF == 0 {
        return ((x.to_bits() >> 63) ^ (y.to_bits() >> 63)) << 63;
    }
    let fd = div.floor();
    if div - fd > 0.5 {
        (fd + 1.0).to_bits()
    } else {
        fd.to_bits()
    }
}

// —— M9b-3：文转数浮点主机孪生（rt_dec_f64 机器码的逐行蓝本）——
// 值＝M·10^e（M＝合位十进制尾数，e＝exp−frac）的正确舍入 f64 位形。参照＝
// Rust parse::<f64>（正确舍入——词法器同式）。算法：e≥0 → N=M·10^e 走 to_f64
// 语义（bitlen>1024 → 溢出；D385：bitlen＝1024 且 N ≥ 2^1024−2^970 → 溢出）；
// e<0 → P=10^d，正规路径 s=55+blP−blM、
// Q,R=divmod(M·2^s,P)、guard/round/sticky（sticky 含 R≠0；半途对偶→Qh 奇偶）、
// 位形 ((e+1023)<<52)|(Qh−2^52)；e<−1022 → 次正规 divmod(M·2^1074,P) 后 2R vs P
// 舍入（半途对偶→Q2 奇偶），m=0 → ±0、m=2^52 → 最小正规。溢出 → None（die）。

/// 10^k（BigInt；k≥0）
fn pow10_big(k: u64) -> num_bigint::BigInt {
    let mut v = num_bigint::BigInt::from(1);
    for _ in 0..k {
        v *= 10;
    }
    v
}

/// 孪生主体：Ok(位形) / Err(())＝溢出（调用方 die「浮点超出范围」）
#[allow(clippy::result_unit_err)]
pub fn dec_f64_spec(digits: &[u8], e: i64, neg: bool) -> Result<u64, ()> {
    use num_bigint::BigInt;
    use num_traits::{ToPrimitive, Zero};
    const NAN_POS: u64 = 0; // 占位（不用）
    let _ = NAN_POS;
    // 剥前导零（值不变——bitlen/捷径皆按值计）
    let mut k = 0usize;
    while k < digits.len() && digits[k] == b'0' {
        k += 1;
    }
    let md = &digits[k..];
    let sign: u64 = if neg { 1 << 63 } else { 0 };
    if md.is_empty() {
        return Ok(sign); // 值为零 → ±0
    }
    let m = BigInt::parse_bytes(md, 10).unwrap();
    if e >= 0 {
        if e >= 309 {
            return Err(()); // v ≥ 10^309 > DBL_MAX
        }
        let n = &m * pow10_big(e as u64);
        if n.bits() > 1024 {
            return Err(()); // ≥ 2^1024 → inf
        }
        // D385：位数恰 1024 的舍入溢出（N ≥ 2^1024−2^970）——与位数 >1024 同判 die
        if n >= (BigInt::from(1) << 1024) - (BigInt::from(1) << 970) {
            return Err(());
        }
        let f = n.to_f64().unwrap();
        debug_assert!(f.is_finite(), "位数 ≤1024 且低于舍入中点却得非有限值");
        return Ok(if neg { (-f).to_bits() } else { f.to_bits() });
    }
    let d = (-e) as u64;
    // 前置快出：v < 10^(L−d) ≤ 10^−325 < 2^−1075 → 必舍零
    if (md.len() as i64) - (d as i64) <= -325 {
        return Ok(sign); // ±0
    }
    let p = pow10_big(d);
    let blp = p.bits() as i64;
    let blm = m.bits() as i64;
    let s = (55 + blp - blm).max(0);
    let a = &m * (BigInt::from(1) << s as u64);
    let q = &a / &p;
    let r = &a % &p;
    let blq = q.bits() as i64;
    let kk = blq - 53;
    let (qh0, low) = if kk > 0 {
        let half_mask = (BigInt::from(1) << kk as u64) - 1u32;
        ((&q >> kk as u64), &q & half_mask)
    } else {
        (q.clone(), BigInt::zero())
    };
    let half = if kk > 0 {
        BigInt::from(1) << (kk - 1) as u64
    } else {
        BigInt::zero()
    };
    let mut qh = qh0;
    let up = if low > half {
        true
    } else if low == half {
        !r.is_zero() || qh.bit(0)
    } else {
        false
    };
    if up {
        qh += 1;
    }
    let mut e_exp = blq - 1 - s;
    if qh.bits() == 54 {
        qh >>= 1;
        e_exp += 1;
    }
    if e_exp > 1023 {
        return Err(()); // 溢出
    }
    if e_exp < -1022 {
        // 次正规：m = round(M·2^1074 / P)
        let a2 = &m * (BigInt::from(1) << 1074u64);
        let q2 = &a2 / &p;
        let r2 = &a2 % &p;
        let two_r = &r2 * 2u32;
        let mut mm = q2.clone();
        if two_r > p || (two_r == p && mm.bit(0)) {
            mm += 1;
        }
        if mm.is_zero() {
            return Ok(sign); // ±0
        }
        if mm.bits() == 53 {
            return Ok(sign | (1u64 << 52)); // 舍入至最小正规
        }
        let mv = mm.to_u64().unwrap();
        return Ok(sign | mv); // 次正规
    }
    // 正规：位形
    let field = &qh - (BigInt::from(1) << 52u64);
    let fv = field.to_u64().unwrap();
    Ok(sign | (((e_exp + 1023) as u64) << 52) | fv)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 value::fmt_float 域内逐字一致
    fn agree(f: f64) {
        let want = crate::value::fmt_float(f).to_string();
        match fmt_float_spec(f) {
            Ok(got) => assert_eq!(got, want, "f = {} ({:x})", f, f.to_bits()),
            Err(e) => panic!("域内值却报 Err({:?})：f = {}", e, f),
        }
    }

    // 任意格式化样本，不是圆周率近似常量。
    #[allow(clippy::approx_constant)]
    #[test]
    fn spec_matches_fmt_float() {
        // 题集与常观数字
        for f in [
            3.14f64,
            -3.14,
            1e6,
            42.0,
            -7.0,
            0.1,
            0.2,
            0.30000000000000004,
            2.5,
            1.5,
            2.675,
            0.5,
            1e-7,
            1e-10,
            1.23e-15,
            123.456,
            99999.99999,
            1e15 - 1.0,
            123456789.123456,
            3.14159265358979,
            2.220446049250313e-16,
            9.2e18,
            1152921504606846976.0, /* 2^60 */
            1e15,
            1e16,
            -0.0,
            0.0,
            1.0,
            -1.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            1e-20,
            1e-26,
            // M8：全域样本（旧域外点全部收编）
            1e-200,
            1e-300,
            1.5e-200,
            6e-28,
            5e-324,
            1e-310,
            1e300,
            1e60,
            1.7976931348623157e308,
            f64::MAX,
            f64::MIN_POSITIVE,
        ] {
            agree(f);
        }
        // 随机差分（确定性 LCG，无需外部依赖）——M8 起全域不跳过
        let mut s = 0x243F_6A88_85A3_08D3u64;
        for _ in 0..5000 {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let f = f64::from_bits(s);
            if !f.is_finite() {
                continue;
            }
            agree(f);
        }
    }

    #[test]
    fn domain_edges() {
        // M8 全域化：旧域外点全部收编为域内
        agree(6e-28); // 旧小端域外界（< 2^-90）
        agree(f64::MIN_POSITIVE); // 极小正规
        agree(5e-324); // 最小次正规
        agree(1e60); // 旧大端域外界（|k|>127）
        agree(9e-28);
        agree(1e18);
        agree(9.3e18);
        agree(2.0e-26);
    }

    #[test]
    fn u384_ops() {
        let a = U384::from_u64(0xFFFF_FFFF_FFFF_FFFF).mul_u64(0xFFFF_FFFF_FFFF_FFFF);
        assert_eq!(a.0[0], 1);
        assert_eq!(a.0[1], 0xFFFF_FFFF_FFFF_FFFE); // (2^64-1)^2 低二字
        let (q, r) = U384::from_u64(1_000_000_007).divmod_u64(10);
        assert_eq!(q.0[0], 100_000_000);
        assert_eq!(r, 7);
        let s = U384::from_u64(1).shl(64);
        assert_eq!(s.0[1], 1);
        assert_eq!(s.compare(&U384::from_u64(1)), core::cmp::Ordering::Greater);
        // 溢出可见性：乘法高位截断在域内断言由构造保证，这里验证shr1
        let h = U384::from_u64(2).shr1();
        assert_eq!(h.0[0], 1);
    }

    /// num-bigint 全量对照：P5/P10 表与 mul/divmod 链逐值裁决
    #[test]
    fn tables_adjudicated_by_bigint() {
        use num_bigint::BigInt;
        use num_traits::{One, Zero};
        let mut five = BigInt::one();
        for (k, words) in P5.iter().enumerate().take(140) {
            let got: BigInt = {
                let mut acc = BigInt::zero();
                for (i, w) in words.0.iter().enumerate() {
                    acc += BigInt::from(*w) << (64 * i);
                }
                acc
            };
            assert_eq!(got, five, "P5[{}]", k);
            five *= 5;
        }
        let mut ten = BigInt::one();
        for (q, words) in P10.iter().enumerate().take(114) {
            let got: BigInt = {
                let mut acc = BigInt::zero();
                for (i, w) in words.0.iter().enumerate() {
                    acc += BigInt::from(*w) << (64 * i);
                }
                acc
            };
            assert_eq!(got, ten, "P10[{}]", q);
            ten *= 10;
        }
    }

    /// M9b-3：dec_f64 孪生 vs Rust parse（正确舍入参照）——靶点 + 随机差分 +
    /// 恰半途对偶靶（二进制中点值的精确十进制——舍入到偶的钉子）
    #[test]
    fn dec_f64_twin_matches_parse() {
        use num_bigint::BigInt;
        let agree = |digits: &str, e: i64, neg: bool| {
            let got = dec_f64_spec(digits.as_bytes(), e, neg);
            let full = format!("{}{}e{}", if neg { "-" } else { "" }, digits, e);
            let want = full.parse::<f64>();
            match (got, want) {
                (Err(()), Ok(f)) => assert!(!f.is_finite(), "{full} 应溢出"),
                (Ok(g), Ok(f)) => {
                    let wb = if f.is_finite() {
                        f.to_bits()
                    } else {
                        0x7FF8_0000_0000_0000
                    };
                    assert!(
                        g == wb,
                        "dec_f64({digits}, {e}, {neg})：孪生 {g:016x} != parse {wb:016x}（{full}）"
                    );
                }
                other => panic!("不匹配：{other:?}（{full}）"),
            }
        };
        // —— 靶点：S11/S13 题面值 / 边界 / 下溢 / 溢出 ——
        for (d, e) in [
            ("5", -1),               // 0.5
            ("25", -2),              // 0.25
            ("15", 1),               // 1.5
            ("15", 0),               // 1.5
            ("1", 2),                // 100
            ("1", -400),             // 下溢 → 0
            ("1", 400),              // 溢出
            ("1", 308),              // 1e308 有限
            ("1", 309),              // 溢出
            ("5", 324),              // 5e324 溢出
            ("5", -324),             // 最小次正规 5e-324
            ("25", -325),            // 2.5e-324 → 舍入 5e-324??（半途之下 → 0?? 参照裁定）
            ("1", -323),             // 1e-323 = 2 单位
            ("3", -324),             // 3e-324 → 舍入 5e-324
            ("9007199254740993", 0), // 2^53+1（53 位界）
            ("9007199254740995", 0), // 2^53+3
            ("111111111111111111111", -20),
            ("99999999999999999999", -10),
            ("3141592653589793", -15),
        ] {
            agree(d, e, false);
            agree(d, e, true);
        }
        // —— 恰半途对偶靶：(2m+1)·2^(ee) 的精确十进制——舍入到偶的钉子 ——
        // 取随机奇尾数 m∈[2^51,2^52)，mid = (2m+1)·2^(e52−53)；十进制：
        // digits = (2m+1)·5^(53−e52)，e′ = −(53−e52)（e52 ≤ 53 时为整）
        let mut st = 0x243F_6A88_85A3_08D3u64;
        let mut nx = || {
            st = st
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            st
        };
        for _ in 0..60 {
            let mm = 0x8000_0000_0000u64 | (nx() & 0x7FFF_FFFF_FFFF); // [2^51,2^52) 内取
            let odd = 2 * mm + 1; // 奇数尾数（对偶点在 m±0.5 之间——mid 的有效整数）
            let e52 = (nx() % 40) as i64 + 10; // 10..49（≤53）
            let sh = 53 - e52;
            let digits_big = BigInt::from(odd) * pow10_big(sh as u64);
            let ds = digits_big.to_string();
            let e = -sh;
            agree(&ds, e, false);
            // 邻位（±1 ulp 的十进制）也须逐位对拍
            let up = BigInt::from(odd + 2) * pow10_big(sh as u64);
            agree(&up.to_string(), e, false);
        }
        // —— D385：位数恰 1024 的舍入中点 2^1024−2^970——恰为中点（向偶＝2^1024＝inf）
        // → 溢出；少 1 → DBL_MAX；DBL_MAX 的三个十进制邻值与 parse 逐位对拍 ——
        {
            let one = BigInt::from(1u8);
            let mid = (one.clone() << 1024u32) - (one.clone() << 970u32);
            assert_eq!(mid.bits(), 1024, "中点位数应恰为 1024");
            agree(&mid.to_string(), 0, false);
            agree(&mid.to_string(), 0, true);
            agree(&(mid.clone() - &one).to_string(), 0, false);
            assert_eq!(
                dec_f64_spec(&(mid - &one).to_string().into_bytes(), 0, false),
                Ok(f64::MAX.to_bits()),
                "中点 −1 应为 DBL_MAX"
            );
            for (d, e) in [
                ("17976931348623157", 292), // 1.7976931348623157e308＝DBL_MAX 最短形
                ("17976931348623158", 292), // 中点之下（仍舍回 DBL_MAX）
                ("17976931348623159", 292), // 中点之上（舍入溢出）
            ] {
                agree(d, e, false);
                agree(d, e, true);
            }
        }
        // —— 随机差分：位数 1..32 × 指数 −330..310 ——
        for _ in 0..200_000 {
            let len = 1 + (nx() % 32) as usize;
            let mut ds = String::new();
            for _ in 0..len {
                ds.push((b'0' + (nx() % 10) as u8) as char);
            }
            let e = (nx() % 641) as i64 - 330;
            agree(&ds, e, nx() & 1 == 1);
        }
    }

    /// M9a：fmod 孪生 vs ops::floor_op 取余臂——靶点 + 位形全域随机差分
    ///（NaN 载荷豁免：== 恒假、打印归一，载荷不可观测）
    #[test]
    fn fmod_twin_matches_ops() {
        fn nan_bits(b: u64) -> bool {
            (b >> 52) & 0x7FF == 0x7FF && b & 0x000F_FFFF_FFFF_FFFF != 0
        }
        let agree = |x: f64, y: f64| {
            let got = fmod_floor_spec(x, y);
            let want = crate::ops::floor_op(crate::ast::BinOp::Mod, x, y).to_bits();
            assert!(
                (nan_bits(got) && nan_bits(want)) || got == want,
                "fmod({:?}, {:x?})：孪生 {:016x} != ops {:016x}",
                x,
                y,
                got,
                want
            );
        };
        // —— 靶点：符号矩阵 / 精确倍数与对消零 / 邻差 / 巨指数差 / 次正规 / 特形 ——
        let edges = [
            (7.0, 2.0),
            (-7.0, 2.0),
            (7.0, -2.0),
            (-7.0, -2.0),
            (5.0, 5.0),
            (-5.0, 5.0),
            (5.0, -5.0),
            (-5.0, -5.0),
            (1.0, 3.0),
            (3.0, 1.0),
            (2.5, 1.25),
            (0.1, 0.03),
            (1e308, 3.0),
            (1e308, 1e300),
            (1e-300, 1e-303),
            (1e-300, 1e300),
            (1e300, 1e-300),
            (1152921504606846976.0, 7.0), // 2^60
            (5e-324, 1e-323),
            (1e-323, 5e-324),
            (2.5e-323, 5e-324),
            (5e-324, 5e-324),
            (f64::MIN_POSITIVE, 3.0),
            (f64::MIN_POSITIVE, f64::MIN_POSITIVE),
            (f64::MAX, 2.0),
            (f64::MAX, f64::MAX),
            (-f64::MAX, 7.0),
            (f64::INFINITY, 3.0),
            (-f64::INFINITY, 3.0),
            (3.0, f64::INFINITY),
            (-3.0, f64::INFINITY),
            (3.0, f64::NEG_INFINITY),
            (f64::INFINITY, f64::INFINITY),
            (f64::NAN, 3.0),
            (3.0, f64::NAN),
            (f64::NAN, f64::NAN),
            (0.0, 3.0),
            (-0.0, 3.0),
            (0.0, -3.0),
            (-0.0, f64::INFINITY),
            (3.0, 0.0),
            (3.0, -0.0),
            (-3.0, 0.0),
        ];
        for (x, y) in edges {
            agree(x, y);
        }
        // —— 随机差分（确定性 LCG）：全位形采样 + 指数邻域采样（制造巨差/邻差）——
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };
        for _ in 0..300_000 {
            let xb = next();
            let yb = match next() % 3 {
                0 => next(),                                                   // 全随机位形
                1 => (xb & !0x7FF0_0000_0000_0000) | ((next() & 0x7FF) << 52), // x 尾形×随机指数
                _ => {
                    // x 指数 ± 小偏移（邻差为主，间或巨差）
                    let d = (next() % 2200) as i64 - 1100;
                    let e = (((xb >> 52) & 0x7FF) as i64) + d;
                    let e = e.clamp(0, 0x7FE) as u64;
                    (xb & !(0x7FF0_0000_0000_0000 | 0x000F_FFFF_FFFF_FFFF))
                        | (e << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
            };
            agree(f64::from_bits(xb), f64::from_bits(yb));
        }
    }

    /// D396：fmod 孪生的零号＝**除数**符号（CPython `float_rem` 的 `copysign(0, wx)`；
    /// `ops::d396_tests` 另以 332 对 CPython 位形表钉 VM 侧）。靶点＋系统矩阵（k·m 的四种
    /// 符号组合，含次正规与巨数）；证红＝去掉 fmod_floor_spec 的零分支即异号半数红。
    #[test]
    fn fmod_zero_sign_twin_matches_python() {
        const MASK: u64 = 0x7FFF_FFFF_FFFF_FFFF;
        let pins: [(f64, f64, bool); 11] = [
            (4.0, -2.0, true),
            (-4.0, 2.0, false),
            (0.0, -3.0, true),
            (-0.0, 3.0, false),
            (-0.0, -3.0, true),
            (5.0, -5.0, true),
            (-5.0, 5.0, false),
            (-0.0, f64::INFINITY, false),
            (-0.0, f64::NEG_INFINITY, true),
            (2.5, -1.25, true),
            (-2.5, 1.25, false),
        ];
        for (x, y, neg) in pins {
            let got = fmod_floor_spec(x, y);
            assert_eq!(got & MASK, 0, "{x} % {y} 须为零");
            assert_eq!(got >> 63, neg as u64, "{x} % {y} 零号须随除数（CPython）");
        }
        for m in [0.5, 2.0, 3.0, 2.5, 1e-3, 1e300, 5e-324] {
            for k in [1.0, 2.0, 10.0] {
                for sx in [1.0, -1.0] {
                    for sy in [1.0, -1.0] {
                        let (x, y) = (sx * k * m, sy * m);
                        let got = fmod_floor_spec(x, y);
                        assert_eq!(got & MASK, 0, "{x} % {y} 须为零");
                        assert_eq!(got >> 63, (y < 0.0) as u64, "{x} % {y} 零号须随除数（CPython）");
                    }
                }
            }
        }
    }

    /// D394：floordiv 孪生 vs ops::float_floor_div——靶点＋位形全域随机差分
    ///（域＝x 有限、y 有限非零；商上溢时两端同为 ±inf 位形）
    #[test]
    fn floordiv_twin_matches_ops() {
        let agree = |x: f64, y: f64| {
            let got = floordiv_spec(x, y);
            let want = crate::ops::float_floor_div(x, y).to_bits();
            assert_eq!(
                got, want,
                "floordiv({x:e}, {y:e})：孪生 {got:016x} != ops {want:016x}"
            );
        };
        let edges = [
            (1.0, 0.1),
            (-1.0, 0.1),
            (1.0, -0.1),
            (-1.0, -0.1),
            (4.2, 0.1),
            (7.5, 2.0),
            (-7.5, 2.0),
            (7.5, -2.0),
            (-7.5, -2.0),
            (0.0, -5.0),
            (-0.0, 5.0),
            (5e-324, 5e-324),
            (1e-323, 5e-324),
            (-1e-300, 1e-308),
            (1e308, 1e300),
            (f64::MAX, 2.0),
            (f64::MAX, f64::MIN_POSITIVE), // 商上溢
            (-f64::MAX, f64::MIN_POSITIVE),
            (f64::MIN_POSITIVE, f64::MAX), // 商下溢 → 零（符号随 x/y）
            (-f64::MIN_POSITIVE, f64::MAX),
            (1e-323, 1e-310),
        ];
        for (x, y) in edges {
            agree(x, y);
        }
        // —— 随机差分（确定性 LCG；只取有限位形，y 剔 ±0）——
        let mut s = 0xD394_2026_1226_0001u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };
        let finite = |b: u64| b & 0x7FF0_0000_0000_0000 != 0x7FF0_0000_0000_0000;
        let mut n = 0;
        while n < 300_000 {
            let xb = next();
            let yb = match next() % 3 {
                0 => next(),
                1 => (xb & !0x7FF0_0000_0000_0000) | ((next() & 0x7FF) << 52),
                _ => {
                    let d = (next() % 2200) as i64 - 1100;
                    let e = ((((xb >> 52) & 0x7FF) as i64) + d).clamp(0, 0x7FE) as u64;
                    (xb & !(0x7FF0_0000_0000_0000 | 0x000F_FFFF_FFFF_FFFF))
                        | (e << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
            };
            if !finite(xb) || !finite(yb) || yb & 0x7FFF_FFFF_FFFF_FFFF == 0 {
                continue;
            }
            agree(f64::from_bits(xb), f64::from_bits(yb));
            n += 1;
        }
    }
}

// ==================== D109：定点格式化与半偶取整（甲案——全语言半偶） ====================
// 蓝（spec）先行：BigInt 通路与未来机器码同构（m·2^e → m·5^N·2^(e+N) →
// t≥0 直乘 / t<0 divmod 2^(-t) 半偶）——差分基准＝Rust format!("{:.n$}")（fmt
// 精度=半偶，文档明文）与 f64::round_ties_even；机器码落成后逐位对拍。

/// D109：f64 半偶取整（roundTiesToEven）——手写与原生机器码同构同序
///（自举后无 libm；|x|<1 处理次正规边界）。
pub fn round_te_spec(x: f64) -> f64 {
    let bits = x.to_bits();
    let neg = (bits >> 63) == 1;
    let eb = ((bits >> 52) & 0x7FF) as i32;
    if eb == 0x7FF {
        return x; // inf/NaN——语言不可达（D042），防御原样
    }
    if eb >= 1023 + 52 {
        return x; // |x| ≥ 2^52：已整
    }
    let ax = x.abs();
    let i = ax.trunc(); // 可精确表示（< 2^52）
    let frac = ax - i; // Sterbenz 精确（|x| ≥ 1）；|x| < 1 时 i=0、frac=ax
    let r = if frac > 0.5 {
        i + 1.0
    } else if frac < 0.5 {
        i
    } else {
        // tie：向偶
        if (i as u64).is_multiple_of(2) {
            i
        } else {
            i + 1.0
        }
    };
    if neg {
        -r
    } else {
        r
    }
}

/// D109：定点 N 位十进制（半偶）——m·2^e → m·5^N·2^(e+N)，t = e+N：
/// t ≥ 0 直乘（精确）；t < 0 对 2^(-t) 半偶除（guard/sticky 位级精确——
/// m·5^N 是精确 BIG，tie 判定无舍入误差）。
/// 符号：负数与负零（sign 位）都带 "-"。INT/BIG 的定点由调用方走整数通路
///（值×10^N 精确）——本函数只受理 f64。
pub fn fixed_spec(x: f64, n: usize) -> String {
    use num_bigint::BigInt;
    use num_traits::Zero;
    let bits = x.to_bits();
    let neg = (bits >> 63) == 1;
    let eb = ((bits >> 52) & 0x7FF) as i32;
    let (m, e): (BigInt, i64) = if eb == 0 {
        (BigInt::from(bits & 0x000F_FFFF_FFFF_FFFF), -1074) // 次正规/零
    } else {
        (
            BigInt::from((bits & 0x000F_FFFF_FFFF_FFFF) | (1u64 << 52)),
            (eb - 1075) as i64,
        )
    };
    let five_n = BigInt::from(5).pow(n as u32);
    let m5 = m * five_n;
    let t = e + n as i64;
    let i: BigInt = if t >= 0 {
        m5 << (t as usize)
    } else {
        let s = (-t) as u64;
        let two_s = BigInt::from(1) << (s as usize);
        let half = &two_s >> 1;
        // m5 ≥ 0、two_s > 0——同号截断除＝floor（无修正）
        let q = &m5 / &two_s;
        let r = &m5 % &two_s;
        if r > half {
            q + 1
        } else if r == half {
            if (&q % 2u32).is_zero() {
                q
            } else {
                q + 1
            }
        } else {
            q
        }
    };
    let digits = i.to_string();
    let body = if n == 0 {
        digits
    } else if digits.len() <= n {
        let pad = "0".repeat(n - digits.len());
        format!("0.{}{}", pad, digits)
    } else {
        let cut = digits.len() - n;
        format!("{}.{}", &digits[..cut], &digits[cut..])
    };
    if neg {
        format!("-{}", body)
    } else {
        body
    }
}

#[cfg(test)]
mod d109_tests {
    use super::{fixed_spec, round_te_spec};

    #[test]
    fn round_te_matches_rust() {
        // tie 构造（半偶的可见面）＋界
        for (x, want) in [
            (0.5, 0.0),
            (1.5, 2.0),
            (2.5, 2.0),
            (3.5, 4.0),
            (-0.5, -0.0),
            (-2.5, -2.0),
            (-3.5, -4.0),
            (0.4, 0.0),
            (0.6, 1.0),
            (4.5, 4.0),
            (1e20, 1e20),
            (2f64.powi(52), 2f64.powi(52)),
            (2f64.powi(52) - 0.5, 2f64.powi(52) - 0.0),
        ] {
            let got = round_te_spec(x);
            assert_eq!(got.to_bits(), want.to_bits(), "tie/界案 {}", x);
            assert_eq!(got, x.round_ties_even(), "Rust 内建 {}", x);
        }
        // 随机差分（确定性 LCG；全位形＋指数邻域）
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };
        for _ in 0..200_000 {
            let bits = match next() % 3 {
                0 => next(),
                1 => {
                    (next() & 1) << 63 | ((next() % 1085) << 52) | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
                _ => {
                    let b = next();
                    let e = (((b >> 52) & 0x7FF) as i64) + ((next() % 60) as i64 - 30);
                    let e = e.clamp(0, 0x7FE) as u64;
                    (b & !(0x7FF0_0000_0000_0000 | 0x000F_FFFF_FFFF_FFFF))
                        | (e << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
            };
            let x = f64::from_bits(bits);
            if x.is_nan() {
                continue;
            }
            assert_eq!(round_te_spec(x), x.round_ties_even(), "round_te 差分 {}", x);
        }
    }

    #[test]
    fn fixed_matches_rust_fmt() {
        // tie/边界案（2.675 存储即 2.67499…——半偶也得 2.67）
        for (x, n, want) in [
            (0.0, 2, "0.00"),
            (-0.0, 2, "-0.00"),
            (1.0, 0, "1"),
            (2.5, 0, "2"),
            (3.5, 0, "4"),
            (-2.5, 0, "-2"),
            (2.675, 2, "2.67"),
            (1.005, 2, "1.00"),
            (0.5, 1, "0.5"),
            (0.25, 1, "0.2"),
            (0.125, 2, "0.12"),
            (1.5, 4, "1.5000"),
            (0.05, 1, "0.1"),
            (-1.25, 1, "-1.2"),
            (123.456, 1, "123.5"),
            (1e-7, 8, "0.00000010"),
            (5e-324, 2, "0.00"),
            (1e300, 2, "1000…"),
        ] {
            if want.contains("…") {
                continue; // 巨数案走差分
            }
            assert_eq!(fixed_spec(x, n), want, "tie/界案 {} n={}", x, n);
            assert_eq!(
                fixed_spec(x, n),
                format!("{:.n$}", x, n = n),
                "Rust fmt {} n={}",
                x,
                n
            );
        }
        assert_eq!(fixed_spec(1e300, 2), format!("{:.2}", 1e300));
        // 随机差分（确定性 LCG；n ∈ 0..=30）
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };
        for _ in 0..100_000 {
            let bits = match next() % 3 {
                0 => next(),
                1 => {
                    ((next() & 1) << 63)
                        | ((next() % 1085) << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
                _ => {
                    let b = next();
                    let e = (((b >> 52) & 0x7FF) as i64) + ((next() % 60) as i64 - 30);
                    let e = e.clamp(0, 0x7FE) as u64;
                    (b & !(0x7FF0_0000_0000_0000 | 0x000F_FFFF_FFFF_FFFF))
                        | (e << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
            };
            let x = f64::from_bits(bits);
            if x.is_nan() || x.is_infinite() {
                continue;
            }
            let n = (next() % 31) as usize;
            assert_eq!(
                fixed_spec(x, n),
                format!("{:.n$}", x, n = n),
                "fixed 差分 {} n={}",
                x,
                n
            );
        }
    }
}

/// D303：最短往返全域边界——以 Rust Display 为 oracle，专钉 2 的幂非对称下界
/// 与 u384 大位移窗（2^-140 类）。
#[cfg(test)]
mod d303_tests {
    use super::fmt_float_spec;

    fn check(x: f64, tag: &str) {
        if x.is_nan() || x.is_infinite() {
            return;
        }
        let want = format!("{}", x);
        let got = fmt_float_spec(x).unwrap_or_else(|e| panic!("{tag} {} {:?}", x, e));
        assert_eq!(got, want, "{tag} bits={:016x}", x.to_bits());
    }

    #[test]
    fn pow2_and_binade_edges() {
        // 全部正规 2 的幂（biased exp 1..=2046）＋次正规两端
        for e in 1u64..=0x7FE {
            check(f64::from_bits(e << 52), "pow2");
        }
        check(f64::from_bits(1), "subnormal_min");
        check(f64::from_bits((1u64 << 52) - 1), "subnormal_max");
        // 每个 binade 的首/次/末（含 2 的幂两侧邻域）
        for e in 1u64..=0x7FE {
            let base = e << 52;
            for frac in [0u64, 1, (1u64 << 52) - 1] {
                check(f64::from_bits(base | frac), "binade");
            }
            check(f64::from_bits((e - 1) << 52 | ((1u64 << 52) - 1)), "binade_pred");
        }
    }

    #[test]
    fn targeted_extremes() {
        for (x, tag) in [
            (2f64.powi(63), "2^63"),
            (2f64.powi(64), "2^64"),
            (2f64.powi(70), "2^70"),
            (2f64.powi(-140), "2^-140"),
            (2f64.powi(-70), "2^-70"),
            (1e-300, "1e-300"),
            (5e-324, "5e-324"),
            (f64::MAX, "dbl_max"),
        ] {
            check(x, tag);
        }
    }

    #[test]
    fn random_diff_rust_display() {
        let mut s = 0xD303_3030_D303_3030u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };
        for _ in 0..100_000 {
            let bits = match next() % 4 {
                0 => next(),
                1 => {
                    (next() & 1) << 63
                        | ((next() % 1085) << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
                2 => (next() & 0x800F_FFFF_FFFF_FFFF) | ((next() % 3) << 52),
                _ => {
                    let b = next();
                    let e = (((b >> 52) & 0x7FF) as i64) + ((next() % 80) as i64 - 40);
                    let e = e.clamp(0, 0x7FE) as u64;
                    (b & !(0x7FF0_0000_0000_0000 | 0x000F_FFFF_FFFF_FFFF))
                        | (e << 52)
                        | (next() & 0x000F_FFFF_FFFF_FFFF)
                }
            };
            check(f64::from_bits(bits), "random");
        }
    }
}
