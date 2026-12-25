//! A64（aarch64）编码器——aarch64 后端骨架（D234 首站；M-A0 尖刺白名单制）。
//!
//! 与 x86 encode.rs 同纪律：只编码本后端实际发出的指令形；每加一种形，
//! tests/phase4_a64.rs 的 keystone 黄金表与 A64 迷你模拟器必须同步认得
//! （新增未裁决的形＝破坏纪律）。黄金＝keystone 独立汇编器开发期生成后固化的
//! 静态表（tests/phase4_a64.rs；原生成脚本不入库——表即事实源；本仓测试零外部依赖）。
//!
//! A64 语义要点（与 x86-64 分歧处，防移植惯性——全部有黄金钉）：
//! - **寄存器域 31 的双重身份**：ADD/SUB 立即值与 load/store 基址域里 31＝SP，
//!   逻辑运算/比较结果域里 31＝XZR。本模块按形收窄：加立即值收 `Sp`，
//!   比较结果位恒发 31，逻辑形收 `Zr`——错配在编译期不可表达。
//! - **条件码编号与 x86 不同**：A64 EQ=0 NE=1 CS=2 CC=3 MI=4 PL=5 VS=6
//!   VC=7 HI=8 LS=9 GE=10 LT=11 GT=12 LE=13（x86 是 Lt=0xC/Ge=0xD 一族——
//!   两表同名不同号，移植时逐表对，不沿用）。
//! - **绝对地址装载＝MOVZ/MOVK 序列**（x86 房规「imm 装寄存器再间接访问」
//!   同律；ADRP/ADR 属 PC 相对——A64 侧同禁，与「RIP 相对全禁」对仗）。
//! - `mov xd, sp` 别名＝`ADD xd, sp, #0`（keystone 同判——黄金 mov_from_sp）；
//!   逻辑 ORR 的 Rm=31 是 XZR（清零），不是 SP——「mov from sp」必须走 ADD 形。
//!
//! 指令字恒 32 位定长（A64 与 x86 变长指令的根本分歧——分支偏移以指令字
//! 为单位：imm26/imm19×4；本模块接口收**字节**偏移并断言 4 对齐）。

/// 64 位通用寄存器（A64 编码号 0..=30；31 由形内解释为 SP 或 XZR）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum R64 {
    X0 = 0,
    X1,
    X2,
    X3,
    X4,
    X5,
    X6,
    X7,
    X8,
    X9,
    X10,
    X11,
    X12,
    X13,
    X14,
    X15,
    X16,
    X17,
    X18,
    X19,
    X20,
    X21,
    X22,
    X23,
    X24,
    X25,
    X26,
    X27,
    X28,
    X29,
    X30,
    /// 零寄存器（读得 0、写丢弃）——仅逻辑形/比较结果位
    Zr,
    /// 栈指针——仅加/减立即值与 load/store 基址
    Sp,
}

impl R64 {
    /// 5 位编码号（Zr/Sp 同映 31——语义按形定；枚举判别值不可重复故在映射层归一）
    const fn no(self) -> u32 {
        match self {
            R64::Zr | R64::Sp => 31,
            other => other as u32,
        }
    }
}

/// 条件码（A64 编号——与 x86 Cc 同名不同号，见模块头注）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum C64 {
    Eq = 0,
    Ne = 1,
    Cs = 2,
    Cc = 3,
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
}

impl C64 {
    /// 取反（远条件跳松弛：b.!c 跳过一字＋b 目标——LLVM AArch64BranchRelaxation 同法）
    pub const fn inv(self) -> C64 {
        match self {
            C64::Eq => C64::Ne,
            C64::Ne => C64::Eq,
            C64::Cs => C64::Cc,
            C64::Cc => C64::Cs,
            C64::Mi => C64::Pl,
            C64::Pl => C64::Mi,
            C64::Vs => C64::Vc,
            C64::Vc => C64::Vs,
            C64::Hi => C64::Ls,
            C64::Ls => C64::Hi,
            C64::Ge => C64::Lt,
            C64::Lt => C64::Ge,
            C64::Gt => C64::Le,
            C64::Le => C64::Gt,
        }
    }
}

/// STP/LDP 寻址形态
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairMode {
    /// 基址先减后存（[sp, -16]! 形）
    Pre,
    /// 存取后加（[sp], 16 形）
    Post,
    /// 带符号偏移不回写（[sp, 8] 形）
    Off,
}

// ---- 数据传送：MOV 宽立即（MOVZ 清场／MOVK 原位替换 16 位域）----

/// `movz xd, #imm16, lsl #hw*16`（MOVZ——64 位；写 0 域之外全清零）
///
/// **D245 实证**：移位作用于 **16 位立即域**，不是值——`imm16 == 0` 时 `hw` 全无
/// 效果。装 `0x10000` 须 `movz64(r, 1, 1)`；写成 `movz64(r, 0, 1)` 静默得 0
/// （曾致 `O_DIRECTORY` 丢失、列目录当场 die）。超 0xFFFF 的值一律走 `load_addr`。
pub fn movz64(rd: R64, imm16: u16, hw: u32) -> u32 {
    assert!(hw <= 3, "movz64 hw 越域");
    0xD2800000 | hw << 21 | (imm16 as u32) << 5 | rd.no()
}

/// `movk xd, #imm16, lsl #hw*16`（MOVK——64 位；原位替换，余位不动）
pub fn movk64(rd: R64, imm16: u16, hw: u32) -> u32 {
    assert!(hw <= 3, "movk64 hw 越域");
    0xF2800000 | hw << 21 | (imm16 as u32) << 5 | rd.no()
}

/// `mov xd, xm`（＝ORR 移位寄存器别名：Rn=XZR、shift=00——黄金 mov_reg）
pub fn mov_reg64(rd: R64, rm: R64) -> u32 {
    debug_assert!(
        !matches!(rm, R64::Sp),
        "逻辑形 Rm=31 是 XZR——mov from sp 必须走 mov_sp64"
    );
    0xAA000000 | rm.no() << 16 | R64::Zr.no() << 5 | rd.no()
}

/// `mov xd, sp` 的正形＝`add xd, sp, #0`（A64 语义恒等——黄金 mov_from_sp）
pub const fn mov_sp64(rd: R64) -> u32 {
    0x91000000 | R64::Sp.no() << 5 | rd.no()
}

// ---- 算术：立即值（12 位，可 LSL #12；Rn/Rd 域 31＝SP）----

/// `add xd, xn, #imm12[, lsl #12]`——xn 允许 SP（`mov xd, sp` 即 imm=0 形）
pub fn add_imm64(rd: R64, rn: R64, imm12: u16, sh12: bool) -> u32 {
    assert!(imm12 < 0x1000, "add_imm64 imm 越域（>12 位）");
    0x91000000 | (sh12 as u32) << 22 | (imm12 as u32) << 10 | rn.no() << 5 | rd.no()
}

/// `sub xd, xn, #imm12[, lsl #12]`——不置旗标（要旗标用 cmp 族）
pub fn sub_imm64(rd: R64, rn: R64, imm12: u16, sh12: bool) -> u32 {
    assert!(imm12 < 0x1000, "sub_imm64 imm 越域（>12 位）");
    0xD1000000 | (sh12 as u32) << 22 | (imm12 as u32) << 10 | rn.no() << 5 | rd.no()
}

/// `cmp xn, #imm12`（＝SUBS xzr, xn, #imm——置旗标；结果位 31＝XZR）
pub fn cmp_imm64(rn: R64, imm12: u16) -> u32 {
    assert!(imm12 < 0x1000, "cmp_imm64 imm 越域（>12 位）");
    0xF1000000 | (imm12 as u32) << 10 | rn.no() << 5 | R64::Zr.no()
}

// ---- 算术：寄存器（可选移位量 imm6；批内只发 LSL 0）----

/// `add xd, xn, xm`（shift=00 imm6=0）
pub fn add_reg64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x8B000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `cmp xn, xm`（＝SUBS xzr, xn, xm——置旗标）
pub fn cmp_reg64(rn: R64, rm: R64) -> u32 {
    0xEB000000 | rm.no() << 16 | rn.no() << 5 | R64::Zr.no()
}

// ---- 分支（偏移收字节，4 对齐断言；imm26/imm19 以指令字计）----

/// `b 目标`（±128MB 域）
pub fn b(off: i64) -> u32 {
    let w = branch_word(off, 26);
    0x14000000 | w
}

/// `bl 目标`（写 x30＝返回址）
pub fn bl(off: i64) -> u32 {
    let w = branch_word(off, 26);
    0x94000000 | w
}

/// `blr xn`（寄存器间接调用——D289 rt_call 派发；BLR x11＝0xD63F0160 形）
pub fn blr64(rn: R64) -> u32 {
    0xD63F0000 | rn.no() << 5
}

/// `b.cond 目标`（±1MB 域；cond 编号见 C64——与 x86 不同序）
pub fn bcond(c: C64, off: i64) -> u32 {
    let w = branch_word(off, 19);
    assert!(w <= 0x7FFFF, "bcond 偏移越域（>imm19）");
    0x54000000 | w << 5 | (c as u32)
}

/// `cbz xt, 目标`（64 位——寄存器为零即跳）
pub fn cbz64(rt: R64, off: i64) -> u32 {
    let w = branch_word(off, 19);
    assert!(w <= 0x7FFFF, "cbz64 偏移越域（>imm19）");
    0xB4000000 | w << 5 | rt.no()
}

/// `cbnz xt, 目标`（64 位——非零即跳；读寄存器本身，不吃旗标）
pub fn cbnz64(rt: R64, off: i64) -> u32 {
    let w = branch_word(off, 19);
    assert!(w <= 0x7FFFF, "cbnz64 偏移越域（>imm19）");
    0xB5000000 | w << 5 | rt.no()
}

/// `tbz xt, #bit, 目标`（位零即跳；x86 test+jz 同位语义单指令化。
/// b5:b40 六位＝位号全序——位 0-31 走 0x36 基座、32-63 走 0xB6（keystone 核验：
/// tbz x9,#63＝0xB6F80049；tbz x9,#0＝0x36000109 形））
pub fn tbz64(rt: R64, bit: u32, off: i64) -> u32 {
    assert!(bit < 64, "tbz64 位号越域");
    let w = branch_word(off, 14);
    let base = if bit < 32 { 0x36000000 } else { 0xB6000000 };
    base | (bit & 31) << 19 | w << 5 | rt.no()
}

/// `tbnz xt, #bit, 目标`（位一即跳；x86 test+js/jnz 同位语义——位 0-31 走
/// 0x37 基座（keystone：tbnz x10,#0＝0x3700004A）、32-63 走 0xB7）
pub fn tbnz64(rt: R64, bit: u32, off: i64) -> u32 {
    assert!(bit < 64, "tbnz64 位号越域");
    let w = branch_word(off, 14);
    let base = if bit < 32 { 0x37000000 } else { 0xB7000000 };
    base | (bit & 31) << 19 | w << 5 | rt.no()
}

fn branch_word(off: i64, bits: u32) -> u32 {
    assert!(off % 4 == 0, "分支偏移须 4 对齐（指令字）");
    let units = off / 4;
    let span = 1i64 << bits;
    assert!(
        units >= -span / 2 && units < span / 2,
        "分支偏移越域（imm{}）",
        bits
    );
    ((units as u64) & (span as u64 - 1)) as u32
}

// ---- 除法与三源（幕二一 runtime 十进制打印——A64 无立即除，除数寄存器装载）----

/// `udiv xd, xn, xm`（无符号除——A64 无立即形；除数先 MOVZ 装寄存器。
/// 黄金：udiv x1, x2, x3 ＝ 0x9AC30841——基址 0x9AC00800）
pub fn udiv64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9AC00800 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `clz xd, xn`（前导零计数——mag_divmod bits(a) 提取；X 形 64 位计数。
/// 黄金（规格推演＋emu 实证）：clz x1, x2 ＝ 0xDAC01041）
pub fn clz64(rd: R64, rn: R64) -> u32 {
    0xDAC01000 | rn.no() << 5 | rd.no()
}

/// `lslv xd, xn, xm`（可变左移——mod 64）。
/// 基址钉（D257-4 真机裁决）：移位寄存器族 bits15:10＝op2（LSL=00/LSR=01/ASR=10/
/// ROR=11）→ **0x9AC02000**；曾写 0x9AC04000（op2=010000＝未分配），qemu 判非法指令——
/// 同错波及 BIG 除/模与浮点十进制转换（真机 SIGILL）。黄金：lslv x1, x2, x3 ＝ 0x9AC32041
pub fn lslv64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9AC02000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `ands xd, xzr, xm`（移位寄存器 LSL 0 置旗标 AND——test 同位；DIVMOD 位判。
/// 黄金（python 推演）：ands x13, xzr, x10 ＝ 0xEA0A03ED）
pub fn ands_lsl0(rd: R64, rm: R64) -> u32 {
    0xEA000000 | rm.no() << 16 | R64::Zr.no() << 5 | rd.no()
}

/// `lsrv xd, xn, xm`（可变右移——mod 64；bits 提取面）。
/// 基址同钉：op2=01 → **0x9AC02400**（曾 0x9AC04400 非法）。
/// 黄金：lsrv x1, x2, x3 ＝ 0x9AC32441
pub fn lsrv64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9AC02400 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `asrv xd, xn, xm`（算术右移可变——符号位复制；mod 64）。op2=10 →
/// **0x9AC02800**（ARM DDI 0602 C6.2.21 位域 sf 0011010110 Rm 001010 Rn Rd；
/// 别名 ASR 寄存器形）。D257-4 纪律：新编码形须黄金＋真机矩阵双钉。
/// 黄金：asrv x1, x2, x3 ＝ 0x9AC32841
pub fn asrv64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9AC02800 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `lsr xd, xn, #shift`（UBFM 提取形——imms=63、immr=shift；inf 哨位形高半
/// 提取。黄金（规格推演＋实证一致）：lsr x1, x2, #32 ＝ 0xD360FC41）
pub fn lsr64(rd: R64, rn: R64, shift: u32) -> u32 {
    assert!((1..=63).contains(&shift), "lsr64 位移越域");
    0xD3400000 | shift << 16 | 0x3F << 10 | rn.no() << 5 | rd.no()
}

/// `sdiv xd, xn, xm`（有符号除——A64 不陷：MIN÷−1 回绕 MIN、÷0 得 0——
/// 调用面自护〔div0 die／MIN÷−1 升格〕；黄金：sdiv x1, x2, x3 ＝ 0x9AC30C41
/// ——基址 0x9AC00C00，<15:10>＝3）
pub fn sdiv64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9AC00C00 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `eor xd, xn, xm`（移位寄存器 LSL 0——Guido 符号判：余^除数 <0 ⇔ 异号。
/// 黄金：eor x1, x2, x3 ＝ 0xCA030041——基址 0xCA000000，N 位＝1）
pub fn eor_reg64(rd: R64, rn: R64, rm: R64) -> u32 {
    0xCA000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `orr xd, xn, xm`（移位寄存器 LSL 0——u384 双精度移位合成／m0|2^52。
/// 黄金（keystone）：orr x1, x2, x3 ＝ 0xAA030041——sf=1 opc=01 基址 0xAA000000
/// 〔曾误 0x8A200000＝BIC——keystone 当场擒获〕）
pub fn orr_reg64(rd: R64, rn: R64, rm: R64) -> u32 {
    0xAA000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `and xd, xn, xm`（移位寄存器 LSL 0 三源——掩码真与（≠ands_lsl0 死形的
/// XZR 基恒零——D255-3 恒零陷阱的寄存器正形；emu 0x8A000000 臂已有）
pub fn and_reg64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x8A000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `msub xd, xn, xm, xa`（xd = xa − xn×xm——除法取余正形：rem = n − q×d。
/// 黄金：msub x15, x14, x13, x0 ＝ 0x9B0D81CF——基址 0x9B000000，ra 位 10）
pub fn msub64(rd: R64, rn: R64, rm: R64, ra: R64) -> u32 {
    0x9B008000 | rm.no() << 16 | ra.no() << 10 | rn.no() << 5 | rd.no()
}

/// `madd xd, xn, xm, xa`（xd = xa + xn×xm——u384 fold ×10+d／×48 索引合成）
pub fn madd64(rd: R64, rn: R64, rm: R64, ra: R64) -> u32 {
    0x9B000000 | rm.no() << 16 | ra.no() << 10 | rn.no() << 5 | rd.no()
}

/// `mul xd, xn, xm`（＝MADD xzr 别名——黄金 mul x1, x2, x3 ＝ 0x9B037C41）
pub fn mul64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9B000000 | rm.no() << 16 | R64::Zr.no() << 10 | rn.no() << 5 | rd.no()
}

// ---- 字节存取（打印缓冲逐位——rt 寄存器为 W 形低字节）----

/// `strb wt, [xn{, #off}]`（STRB——写 rt 低字节；rt 收 64 位枚举号作 W 号。
/// 黄金：strb w13, [x11] ＝ 0x3900016D——基址 0x39000000）
pub fn strb32(rt: R64, base: R64, off: i64) -> u32 {
    0x39000000 | uimm_scaled(off, 1) << 10 | base.no() << 5 | rt.no()
}

/// `ldrb wt, [xn{, #off}]`（LDRB 无符号偏移——幕二续字符串地基。
/// 黄金：ldrb w9,[x0]＝0x39400009；ldrb w10,[x1,#3]＝0x39400C2A；ldrb w11,[x0,#4095]＝0x397FFC0B）
pub fn ldrb32(rt: R64, base: R64, off: i64) -> u32 {
    0x39400000 | uimm_scaled(off, 1) << 10 | base.no() << 5 | rt.no()
}

/// `ubfx xd, xn, #lsb, #width`（UBFM 无符号位域提取——UTF-8 续字节判定）。
/// 编码：0xD3400000 | immr<<16 | imms<<10；ubfx 形 immr=lsb、imms=lsb+width−1。
/// 黄金：ubfx x9,x9,#6,#2＝0xD3461D29；ubfx x10,x11,#6,#2＝0xD3461D6A）
pub fn ubfx64(rd: R64, rn: R64, lsb: u32, width: u32) -> u32 {
    assert!(width >= 1 && lsb + width <= 64, "ubfx 位域越域");
    0xD3400000 | lsb << 16 | (lsb + width - 1) << 10 | rn.no() << 5 | rd.no()
}

/// `asr xd, xn, #shift`（SBFM 全宽别名——imms=63：符号右移，r8>>63 式符号检测
/// 与 x86 锚 shr 63 同位。SBFM 64 位基址 0x93400000（N 位 22＝1——UBFM 0xD3400000
/// 同位）——基址曾错记 0x93000000，keystone 黄金当场擒获）。
/// 黄金：asr x4, x0, #63 ＝ 0x937FFC04（keystone 幕二续 B）
pub fn asr64(rd: R64, rn: R64, shift: u32) -> u32 {
    assert!((1..=63).contains(&shift), "asr64 位移越域");
    0x93400000 | shift << 16 | 0x3F << 10 | rn.no() << 5 | rd.no()
}

/// `lsl xd, xn, #shift`（UBFM 别名——D254 幕二（BIG limb 面：×4 槽距／
/// rem<<32 组汇）。官方别名（ARM ARM DDI 0487 C6.2 LSL immediate——本批
/// web 第一手复核）：**immr=(64−s)&63、imms=(63−s)&63**，别名条件 imms+1==immr。
/// 曾误写 imms=63 恒定式——那是 **LSR(64−s)／UBFX 右移提取**（装 2^63 得
/// (x>>1)&mask63＝0——emu 逐值对拍擒获的幕二连环红总根因；形状黄金只钉字面
/// 未钉值，故幕一直接过闸）。基座 opc 10＝0xD3400000 同前。
/// 黄金：lsl x9, x10, #32 ＝ 0xD3607D49（immr=32 imms=31）；
///       lsl x9, x10, #2  ＝ 0xD37EF549（immr=62 imms=61）
pub fn lsl64(rd: R64, rn: R64, shift: u32) -> u32 {
    assert!((1..=63).contains(&shift), "lsl64 位移越域");
    0xD3400000 | ((64 - shift) & 63) << 16 | ((63 - shift) & 63) << 10 | rn.no() << 5 | rd.no()
}

/// `and xd, xn, #0xFFFFFFFFFFFFFFF0`（16 对齐掩码——专用形；逻辑立即固定
/// N=1/immr=60/imms=59。黄金：and x0,x0,#-16＝0x927CEC00）
pub fn and_align16(rd: R64, rn: R64) -> u32 {
    0x927CEC00 | rn.no() << 5 | rd.no()
}


// ---- 浮点标量（D255-1——Val pay＝f64 位形整数槽；算术经 V 栈 d 寄存器）----

/// `fmov dd, xn`（通用→双浮点，位形直搬）。
/// 方向钉（D257-4 真机裁决）：**0x9E67＝GPR→FP，0x9E66＝FP→GPR**——两常量曾互换，
/// 模拟器同向解码致「互证为真」；真机判别：`fmov x1,d0` 链式探针输出 '1'（FP→GPR）。
/// 黄金：fmov d0, x1 ＝ 0x9E670020（qemu 7.2 真机实跑核验）
pub fn fmov_d_gpr(dd: u32, xn: R64) -> u32 {
    0x9E670000 | xn.no() << 5 | dd
}

/// `fmov xd, dn`（双浮点→通用，位形直搬——黄金：fmov x0, d1 ＝ 0x9E660020）
pub fn fmov_gpr_d(xd: R64, dn: u32) -> u32 {
    0x9E660000 | dn << 5 | xd.no()
}

/// `fadd dd, dn, dm`（双精度标量——黄金：fadd d2, d0, d1 ＝ 0x1E612802）
pub fn fadd_d(dd: u32, dn: u32, dm: u32) -> u32 {
    0x1E602800 | dm << 16 | dn << 5 | dd
}

/// `fsub dd, dn, dm`（黄金：fsub d2, d0, d1 ＝ 0x1E613802）
pub fn fsub_d(dd: u32, dn: u32, dm: u32) -> u32 {
    0x1E603800 | dm << 16 | dn << 5 | dd
}

/// `fmul dd, dn, dm`（黄金：fmul d2, d0, d1 ＝ 0x1E610802）
pub fn fmul_d(dd: u32, dn: u32, dm: u32) -> u32 {
    0x1E600800 | dm << 16 | dn << 5 | dd
}

/// `fdiv dd, dn, dm`（黄金：fdiv d2, d0, d1 ＝ 0x1E611802）
pub fn fdiv_d(dd: u32, dn: u32, dm: u32) -> u32 {
    0x1E601800 | dm << 16 | dn << 5 | dd
}

/// `fneg dd, dn`（符号位翻转——黄金：fneg d1, d0 ＝ 0x1E614001）
pub fn fneg_d(dd: u32, dn: u32) -> u32 {
    0x1E614000 | dn << 5 | dd
}

/// `fcmp dd, dn`（有序/无序旗标——无序 Z=C=V=1；Rd 域恒 0。
/// 黄金：fcmp d0, d1 ＝ 0x1E612000）
pub fn fcmp_d(dn: u32, dm: u32) -> u32 {
    0x1E602000 | dm << 16 | dn << 5
}

/// `scvtf dd, xn`（有符号整→双浮点——黄金：scvtf d1, x0 ＝ 0x9E620001）
pub fn scvtf_d(dd: u32, xn: R64) -> u32 {
    0x9E620000 | xn.no() << 5 | dd
}

/// `fcvtzs xd, dn`（双浮点→有符号整，向零截断，越界饱和——D257-6 精确比较：
/// 截断取整往返＋小数部分定序，ops::cmp_i64_float 同判）。
/// 0x9E780000＝sf=1/type=01(double)/opcode=FCVTZS；真机裁决（2.75→2）非推导。
pub fn fcvtzs64(xd: R64, dn: u32) -> u32 {
    0x9E780000 | dn << 5 | xd.no()
}


/// `sub xd, xn, xm`（移位寄存器 LSL 0——黄金 sub x7, x8, x9 ＝ 0xCB090107）
pub fn sub_reg64(rd: R64, rn: R64, rm: R64) -> u32 {
    0xCB000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `cset xd, cond`（CSINC 别名 Xd,XZR,XZR,inv(cond)——D254 幕三·甲比较→真假值
/// 构造面。CSINC 基址 0x9A800400（<11:10>＝01——曾误 0x9A800000＝CSEL 基，
/// Eq 案 inv=1 碰巧补位掩盖、Lt/Ge 案模拟器白名单当场擒获＝值级围栏律再次兑现）。
/// 条件反转＝cond^1（A64 条件码 0..15 奇偶互逆律）。
/// 黄金（实证打印——手算金两度错，机器裁决律再钉）：eq＝0x9A9F17EA、lt＝0x9A9FA7EA
pub fn cset64(rd: R64, c: C64) -> u32 {
    0x9A800400 | 31 << 16 | ((c as u32) ^ 1) << 12 | 31 << 5 | rd.no()
}

// ---- 无条件跳转寄存器／系统 ----

/// `ret`（跳 x30——正典编码 D65F03C0）
pub fn ret() -> u32 {
    0xD65F0000 | R64::X30.no() << 5
}

/// `svc #imm16`（系统调用；Linux arm64 号见 x8——write=64/exit=93 等，
/// 与 x86-64 号表完全不同——取证档 verbatim）
pub fn svc(imm16: u16) -> u32 {
    0xD4000001 | (imm16 as u32) << 5
}

// ---- load/store（基址域 31＝SP；64 位 uimm 以 8 缩放——本模块收字节并断言）----

/// `str xt, [xn{, #off}]`（64 位；off 0..=32760 且 8 对齐）
pub fn str64(rt: R64, base: R64, off: i64) -> u32 {
    0xF9000000 | uimm_scaled(off, 8) << 10 | base.no() << 5 | rt.no()
}

/// `ldr xt, [xn{, #off}]`（64 位）
pub fn ldr64(rt: R64, base: R64, off: i64) -> u32 {
    0xF9400000 | uimm_scaled(off, 8) << 10 | base.no() << 5 | rt.no()
}

/// `str wt, [xn{, #off}]`（32 位无偏移存——存 rt 低 32 位；imm12 以 4 缩放，
/// 域 0..16380 字节）。
/// 基址钉（D257-5 真机裁决）：**0xB9000000＝STR 无符号偏移**；曾 0xB8000000
/// （STUR 非缩放——simm9 是字节偏移）——off=4 被编成 +1 字节且写 4 字节，
/// BIG 多肢对象的高肢错位；模拟器按 imm12 解码致「互证为真」。
/// 黄金：str w1, [x2, #4] ＝ 0xB9000441
pub fn strw32(rt: R64, base: R64, off: i64) -> u32 {
    0xB9000000 | uimm_scaled(off, 4) << 10 | base.no() << 5 | rt.no()
}

/// `ldr wt, [xn{, #off}]`（32 位无偏移取——零扩展入 X 寄存器；位差推导同上）
pub fn ldrw32(rt: R64, base: R64, off: i64) -> u32 {
    0xB9400000 | uimm_scaled(off, 4) << 10 | base.no() << 5 | rt.no()
}

/// `umulh xd, xn, xm`（128 位无符号高积——三源形 opcode=110，Ra 域 Z＝11111；
/// 官方布局「sf 0011011110 Rm 0 11111 Rn Rd」verbatim（Stanford umulh 图核对）：
/// sf=1 基座 0x9BC00000，与 madd 家族（0x9B000000，opcode=000）同位布局仅
/// opcode 域异——溢出升格面（Mul 高半积）。Ra 域恒 Zr（11111——mul64 同位）
pub fn umulh64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9BC00000 | rm.no() << 16 | R64::Zr.no() << 10 | rn.no() << 5 | rd.no()
}

/// `smulh xd, xn, xm`（128 位有符号高积）。
/// 基址钉（D257-4 真机裁决）：三源族 op31（bits23:21）＝MADD 000／MSUB 001／
/// SMULH **010**／UMULH **110**——曾按「SMULH=111」推演成 0x9BE00000（未分配，
/// 真机非法指令；INT 乘法溢出判每乘必炸）。黄金：smulh x1, x2, x3 ＝ 0x9B437C41
pub fn smulh64(rd: R64, rn: R64, rm: R64) -> u32 {
    0x9B400000 | rm.no() << 16 | R64::Zr.no() << 10 | rn.no() << 5 | rd.no()
}

/// `adds xd, xn, xm`（寄存器加＋置旗标——溢出升格面；ADD 0x8B000000 的 S 位
/// （29）置 1。shift 域须 0（白名单形）。寄存器形域 31＝Zr 非 SP——SP 加走
/// add_imm64（基址域 31＝SP））
pub fn adds64(rd: R64, rn: R64, rm: R64) -> u32 {
    debug_assert!(!matches!(rn, R64::Sp) && !matches!(rm, R64::Sp), "adds 寄存器形 31＝Zr 非 SP");
    0xAB000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `subs xd, xn, xm`（寄存器减＋置旗标——SUB 0xCB000000 的 S 位（29）置 1；
/// shift 域须 0）
pub fn subs64(rd: R64, rn: R64, rm: R64) -> u32 {
    debug_assert!(!matches!(rn, R64::Sp) && !matches!(rm, R64::Sp), "subs 寄存器形 31＝Zr 非 SP");
    0xEB000000 | rm.no() << 16 | rn.no() << 5 | rd.no()
}

/// `adcs xd, xn, xm`（带进位加＋置旗标——ADDS 基座＋opcode 010〔ADD/S=000/
/// ADCS=010 布局推演＋值级围栏核验〕；u384 加链高位 adc：adcs xd, xd, xzr）
pub fn adcs64(rd: R64, xn: R64, rm: R64) -> u32 {
    debug_assert!(!matches!(xn, R64::Sp) && !matches!(rm, R64::Sp), "adcs 寄存器形 31＝Zr 非 SP");
    0xBA000000 | rm.no() << 16 | xn.no() << 5 | rd.no()
}

/// `stp xt, xt2, [base, #simm]`（64 位对存——imm7 以 8 缩放，域 ±504 字节）
pub fn stp64(rt: R64, rt2: R64, base: R64, simm: i64, mode: PairMode) -> u32 {
    pair(PAIR_STP[mode as usize], rt, rt2, base, simm)
}

/// `ldp xt, xt2, [base, #simm]`（64 位对取）
pub fn ldp64(rt: R64, rt2: R64, base: R64, simm: i64, mode: PairMode) -> u32 {
    pair(PAIR_LDP[mode as usize], rt, rt2, base, simm)
}

/// 对存/对取三形基址（黄金反推钉死，序＝PairMode Pre/Post/Off）：
/// stp_pre A9BF7BFD／ldp_post A8C17BFD／stp_off A90087E0／ldp_off A9408FE2——
/// Pre 位 24 置 1／Post 落 0xA8x 域／Off 为 0xA90 与 0xA94（L 位）。
const PAIR_STP: [u32; 3] = [0xA9800000, 0xA8800000, 0xA9000000]; // Pre/Post/Off
const PAIR_LDP: [u32; 3] = [0xA9C00000, 0xA8C00000, 0xA9400000];

fn pair(base: u32, rt: R64, rt2: R64, rn: R64, simm: i64) -> u32 {
    assert!(
        simm % 8 == 0 && (-512..=504).contains(&simm),
        "对存取 imm 越域"
    );
    let imm7 = ((simm / 8) as u32) & 0x7F;
    base | imm7 << 15 | rt2.no() << 10 | rn.no() << 5 | rt.no()
}

fn uimm_scaled(off: i64, scale: u64) -> u32 {
    assert!(off >= 0 && off % (scale as i64) == 0, "uimm 须正且对齐");
    let v = off / (scale as i64);
    assert!(v < 0x1000, "uimm 越域（12 位缩放）");
    v as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// keystone 黄金抽钉（全表在 tests/phase4_a64.rs——此处只钉三枚正典防手滑）
    #[test]
    fn canonical_shapes() {
        assert_eq!(movz64(R64::X0, 1, 0), 0xD2800020);
        assert_eq!(ret(), 0xD65F03C0);
        assert_eq!(svc(0), 0xD4000001);
    }

    /// D254 幕一 新形正典（位差推导＋官方布局双核对——全表在 phase4_a64）
    #[test]
    fn d254_shapes() {
        // str w9, [x10]（D257-5 基址钉：0xB9＝STR 无符号偏移；曾 0xB8＝STUR）
        assert_eq!(strw32(R64::X9, R64::X10, 0), 0xB9000149);
        assert_eq!(ldrw32(R64::X9, R64::X10, 8), 0xB9400949);
        // umulh x9, x10, x11（Rm=11 位 16..20、Rn=10 位 5..9、Rd=9）
        assert_eq!(umulh64(R64::X9, R64::X10, R64::X11), 0x9BCB7D49);
        assert_eq!(lsl64(R64::X9, R64::X10, 32), 0xD3607D49); // immr=32 imms=31（LSL 别名——曾误 0xD360FD49＝UBFX(32,32) 右移提取）
        assert_eq!(lsl64(R64::X9, R64::X10, 2), 0xD37EF549); // immr=62 imms=61
        assert_eq!(adds64(R64::X11, R64::X9, R64::X10), 0xAB0A012B);
        assert_eq!(subs64(R64::X11, R64::X9, R64::X10), 0xEB0A012B);
        // 浮点标量九形（DDI0487 C7.2＋Stanford 臂页第一手；值级围栏在 emu）
        // D257-4 方向钉：0x9E67＝GPR→FP、0x9E66＝FP→GPR（曾互换）
        assert_eq!(fmov_d_gpr(0, R64::X1), 0x9E670020);
        assert_eq!(fmov_gpr_d(R64::X0, 1), 0x9E660020);
        assert_eq!(fadd_d(2, 0, 1), 0x1E612802);
        assert_eq!(fsub_d(2, 0, 1), 0x1E613802);
        assert_eq!(fmul_d(2, 0, 1), 0x1E610802);
        assert_eq!(fdiv_d(2, 0, 1), 0x1E611802);
        assert_eq!(fcmp_d(0, 1), 0x1E612000);
        assert_eq!(fneg_d(1, 0), 0x1E614001);
        assert_eq!(scvtf_d(1, R64::X0), 0x9E620001);
        // D257-4 基址钉：三源 op31=010 → 0x9B400000（曾 0x9BE00000＝未分配，真机 SIGILL）
        assert_eq!(smulh64(R64::X1, R64::X2, R64::X3), 0x9B437C41);
        assert_eq!(ands_lsl0(R64::X13, R64::X10), 0xEA0A03ED);
        assert_eq!(clz64(R64::X1, R64::X2), 0xDAC01041);
        // D257-4 基址钉：bits15:10＝op2（LSL=00/LSR=01）→ 0x9AC02000/0x9AC02400
        assert_eq!(lslv64(R64::X1, R64::X2, R64::X3), 0x9AC32041);
        assert_eq!(lsrv64(R64::X1, R64::X2, R64::X3), 0x9AC32441);
        assert_eq!(lsr64(R64::X1, R64::X2, 32), 0xD360FC41); // immr=32 imms=63——金曾手算错，规格推演＋实证一致
        assert_eq!(sdiv64(R64::X1, R64::X2, R64::X3), 0x9AC30C41);
        assert_eq!(eor_reg64(R64::X1, R64::X2, R64::X3), 0xCA030041);
        // cset x10, eq／lt（CSINC X10,XZR,XZR,inv——0x400 基贡献并入低位）
        assert_eq!(cset64(R64::X10, C64::Eq), 0x9A9F17EA); // inv=ne=1
        assert_eq!(cset64(R64::X10, C64::Lt), 0x9A9FA7EA); // inv=ge=10
    }
}
