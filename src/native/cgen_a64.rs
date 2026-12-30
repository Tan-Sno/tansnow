//! Ins → A64 选择器（幕三·c 甲——D254；x86 cgen.rs 的 A64 同构面）。
//!
//! 帧式：`stp x29,x30,[sp,#-16]!`（Pre 建帧）→ `mov x29,sp` → `sub sp,#F`
//! （D257-1 两段：`#F>>12, lsl #12`＋`#F & 0xFFF`；F 保持 16 对齐＝AAPCS64 SP 对齐律）。
//! 槽位（对齐 x86 cgen.rs 语义位）：语言寄存器 r 的 Val 在 `[sp + F − 16×(r+1)]`：
//! tag@+0、payload@+8——x86 位＝`[rbp − 16×(r+1)]`，A64 无负偏移（无符号 imm12），
//! 故以 sp 为基正向寻址；x29＝帧顶，只作 epilogue 锚（rt 全程保 x29/x30——
//! stp/ldp 帧式）。
//! Ret 约定：`(x0, x1)＝(tag, payload)`——rt 双返回先例（cp_step/arr_pop）；
//! x86 为 (rax, rdx) 同位。
//!
//! 子集（幕二）：LoadConst（Int 的 i64 域）、Move、Add/Sub/Mul/Neg、PrintTop、
//! Ret、Line（零成本跳过）。白名单外 Ins → **编译期显式诊断（Err）**——x86 M3
//! 同律，绝不静默错译。
//! 算术（幕二·通用路）：操作数 tag ∈ {INT, BIG}——INT 经 bg_from_i64 升格、
//! BIG 直用 pay——bg_big_add/sub/mul → **TAG_BIG 结果**（小结果暂非规范 INT 形
//! ——值等价、stdout 逐字同；INT 规范快路＝幕三与转录同批）。Float 操作数 →
//! die_flt（浮点形＝幕三批）。PrintTop：tag==BIG → bg_big_to_str＋write＋NL；
//! 其余 → rt printval。
//! 幕一护栏（nregs ≤ 2047／PrintTop 槽址 ≤ 4095）随 D257-1 退役：槽访存 off > 32,760 走
//! IP0 两段慢路径（`Sel::ldr_sp/str_sp`）、槽址 > 4,095 走两段 ADD（`Sel::lea_sp`）——
//! 小偏移发射逐位不变；不设人为帧帽（u16 槽号下帧 ≤ ≈2 MiB ≪ 编码域 16 MiB——
//! `SLOW_FRAME_MAX` 显式闸不可达，x86 无帽同律）。
//!
//! **big 例程区**（幕二核心——架构创新位）：十三件（from_i64/norm/mag_cmp/
//! mag_add/mag_sub/big_add/big_sub/mag_mul/big_mul/big_neg/to_i64/div_small/
//! to_str）**放选择器侧代码区**（用户区之后、rodata 之前）——`runtime_a64::
//! emit_tabs` 字节恒等不破（D250/D252 镜像 65,536 B 对拍面）；幕三转录时随
//! 用户区一并入 cgen.tsnow。x86 模板（runtime.rs rt_big_* 族）逐条转录，A64
//! 等价改写三处：①limb 32×32 积 <2^64——mul64 单形精确，免 128 位 mul 形；
//! ②mag_mul 累加「先拆 prod 双肢（ubfx64）再合并」——M5b-17（丢高半）与
//! M5b-18（64 位直读连肢）两坑结构性消灭，且免 adc 形；③位移族 lsl64（UBFM
//! 别名——官方式 immr=(64−s)&63、imms=(63−s)&63〔幕二排障⑤纠偏——imms=63 恒定式实为 LSR/UBFX 右移提取〕）。
//! 链接序：`emit_tabs`（rt 代码＋静态区，MAIN＝静态区尾）→ 用户代码（MAIN 即
//! pid 0 首字）→ big 例程区 → rodata（[0]=die 消息、[1]=NL，4 对齐）。

use super::encode_a64::{self as e, C64, PairMode, R64};
use super::elf::{
    A64_CURINFO_OFF, A64_CURLINE_OFF, A64_DEPTH_MAX_OFF, A64_GLOBALS_OFF, A64_STACK_LIMIT_OFF, BASE, HDR_A64,
};
use crate::errcode;
use super::runtime::{
    MSG_ARR_CMP, MSG_BOOLEQ, MSG_COND_A, MSG_COND_B, MSG_DICT_CMP, MSG_FLTOVF, MSG_NEG_T,
    MSG_NOT_T, MSG_NULLEQ, MSG_POW_EST, MSG_POW_EXP, MSG_POW_FEXP, MSG_STACK, MSG_TOOF64,
    PAIR_ADD_A, PAIR_ADD_B,
    PAIR_CMP_A, PAIR_CMP_B, PAIR_DIV_A, PAIR_IDIV_A, PAIR_MUL_A, PAIR_POW_A, PAIR_SUB_A, S_AND,
    S_FALSE,
    S_NULL,
    S_T_ARR, S_T_BOOL,
    S_T_DICT, S_T_FN, S_T_NUM, S_T_STR, S_TRUE, TAG_ARR, TAG_BIG, TAG_BOOL, TAG_DICT, TAG_FLT,
    TAG_FN, TAG_INT, TAG_NULL, TAG_STR,
};
use super::runtime_a64::{
    self as rt, A64Layout, RtTabs, A64_INF_ANCH_CNT, A64_INF_ANCH_PTR, A64_INF_CODE_END,
    A64_INF_DISPATCH_BG, A64_INF_DISPATCH_RC, A64_INF_NPROTOS, A64_INF_PID,
};
use crate::bytecode::{Const, FnProto, Ins};
use crate::native::Translatable;
use num_traits::ToPrimitive;

/// 选择器 die 消息（浮点算术——显式可接住，幕三浮点形接管）
pub const MSG_BIG_UPG: &str = "原生运行时：浮点算术未入幕二（浮点形——幕三）";

/// A64 堆帽（D257-1：1.85 GiB＝x86 `HEAP` 同值——自举链大源自编译需求；1 MiB
/// 设备域退役。emu 面 brk 仍限 1 MiB——大帽只影响 heap_end 槽值/memsz 结构面）
const HEAP_A64: u64 = 1_985_442_560;

/// 选择器固定 RW 偏移——单一事实源在 elf（D385 起直接取用，两处「必须一致」
/// 由构造保证）。D257-1：0x20_0000→0x100_0000；D385：→0x400_0000（64 MiB——
/// cgen.tsnow 选择器体 17.7 MiB 已越 16 MiB 体帽）
const RW_OFF_FIXED: u64 = super::elf::RW_OFF_FIXED;

/// 槽访存快路径阈（ldr/str imm12×8 上限——逾此走 IP0 两段慢路径；D257-1）
const FAST_LDR_MAX: i64 = 0x7FF8;

/// 帧的两段 ADD 编码域上界（imm12<<12＋imm12＝4095×4096＋4095——D257-1）。u16 槽号下
/// 帧 ≤ ≈2 MiB，本闸不可达；留作显式闸（越域＝编译期 Err，不静默错译）。不设人为帧帽
/// ——x86 32 位位移无帽，A64 同律（曾拟 1 MiB 帽：人为不对称，撤）。
const SLOW_FRAME_MAX: i64 = 0xFFF_FFF;

/// 语言寄存器 r 槽的 tag 偏移（相对 sp；F＝帧长）
fn tag_off(r: u16, frame: i64) -> i64 {
    frame - 16 * (r as i64 + 1)
}

/// 绝对地址装载＝MOVZ/MOVK 序列（房规——ADRP/ADR 禁；零半字跳发＝紧凑形）
fn load_addr(words: &mut Vec<u32>, rd: R64, addr: u64) {
    words.push(e::movz64(rd, (addr & 0xFFFF) as u16, 0));
    for hw in 1..4u32 {
        let half = (addr >> (hw * 16)) & 0xFFFF;
        if half != 0 {
            words.push(e::movk64(rd, half as u16, hw));
        }
    }
}

/// 子集内算术种
#[derive(Clone, Copy)]
enum Arith {
    Add,
    Sub,
    Mul,
    Div,
}

/// 内部回填种（B/Bl——环与尾跳；Cond——条件；Cbz/Cbnz——寄存器零判）
#[derive(Clone, Copy)]
enum FixK {
    Cond(C64),
    B,
    Bl,
    Cbz(R64),
    Cbnz(R64),
    Tbz(R64, u32),
    Tbnz(R64, u32),
}

/// **D309 A64 产码账本**：符号化立即数站点的可译性分类。
///
/// A64 的长度/地址立即数不是独立字节，而是嵌在 `MOVZ`/`MOVK` 的 imm16 位域
/// （bit5..20）——故账本按**字下标＋位域**归一，与 x86 的「8 字节清零」不同形。
///
/// 可译性判据与 x86 `RefKind::translatable()` 同源（D308）：
/// - `RawLen`（标识符名：变量名/函数名/重定义诊断）——**可译**，两形态长度不同；
/// - `LitLen`（字面量）——题集第 11 条「双语字面量序列逐项相同」⇒ 长度必然相同；
/// - `StaticLen`（静态诊断文案）——两形态共用同一 runtime 常量 ⇒ 长度必然相同；
/// - `SlugLen`（错误码 slug）——封闭码表，两形态同 ⇒ 必然相同。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum A64RefKind {
    /// `cg.raws` 族的名字长度（可译）
    RawLen,
    /// 字面量长度（不可译）
    LitLen,
    /// 静态诊断文案长度（不可译）
    StaticLen,
    /// 错误码 slug 长度（不可译——封闭码表）
    SlugLen,
    /// **混合站点**：静态文案里内联了标识符名（`原生运行时：{gname} 已定义…`）
    /// ——A64 无独立 raw 表，名字被 `format!` 拼进文案后整体发长度，故总长
    /// 随译名而变（**可译**）。x86 走 `die_raw_len` 独立站点，无此形。
    MixedLen,
}

/// **可译性（D309/D310）**：判据单一事实源在 [`crate::native::Translatable`]——
/// 此处只实现。`RawLen`/`MixedLen` 为真——与 x86 `RefKind` 同判
/// （A64 多一类「名字内联进文案」的混合形）。
impl crate::native::Translatable for A64RefKind {
    fn translatable(&self) -> bool {
        matches!(self, A64RefKind::RawLen | A64RefKind::MixedLen)
    }
}

/// 账本站点：`at`＝字下标（`Sel.words` 内），`kind`＝可译性分类。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct A64RefSite {
    pub at: usize,
    pub kind: A64RefKind,
}

/// **D309 rodata 项角色**：账本比角色而非内容——名字文字本就该译。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum A64RoKind {
    /// 字面量（不可译——题集第 11 条：双语字面量序列逐项相同）
    Lit,
    /// 静态诊断文案（不可译——两形态共用同一 runtime 常量）
    Static,
    /// 错误码 slug 裸字节（不可译——封闭码表）
    Slug,
    /// **标识符名**（可译——`ro_add(nm)`／含内联名字的文案）
    Name,
    /// 二进制块（INFO 表/幂表——不可译，结构固定）
    Bin,
    /// **D316 语句锚表**（proto 内 (字节偏移,行) 对——布局相关：双语代码长度
    /// 不同则偏移不同，账本不比较内容，只保留角色序位）
    Anchors,
}

/// **可译性（D309/D310）**：判据单一事实源在 [`crate::native::Translatable`]——
/// 此处只实现。rodata 项角色只有 `Name` 可译。
impl crate::native::Translatable for A64RoKind {
    fn translatable(&self) -> bool {
        matches!(self, A64RoKind::Name)
    }
}

/// **D309 项内可译字段**：rodata 项内随译名而变的 8 字节字段区间
/// （`lo..hi`，相对项首）。INFO 表 `name_len@40` 是唯一一处：
/// 其余字段（nparams/uptop/entry/ptr/toomany_len）两形态必然相同。
pub const RO_NAME_LEN_FIELD: (usize, usize) = (40, 48);

/// **归一动作（D310）**：清 `words[at]` 的 imm16 位域（bit5..20）——保留
/// opcode/Rd/shift。实现 [`Scrub`]——归一引擎只管遍历站点，清法由各后端自担。
impl crate::native::Scrub for [u32] {
    type Index = usize;
    fn scrub_at(&mut self, at: usize) {
        if at < self.len() {
            self[at] &= !(0xFFFF << 5);
        }
    }
}

/// 选择器发射器（用户/库代码字流＋内部分支即时回填＋rodata 地址补钉）。
/// 标签＝**即时解析**：place(name) 时补钉该名全部挂起分支——同名多置
/// （die_flt 每 proto 一份、操作数归一块每次内联一份）即自然成立。
struct Sel {
    words: Vec<u32>,
    /// 标签表（名, 字下标）——place 记录；已置名的分支即编即定
    labels: Vec<(String, usize)>,
    /// 挂起分支（字下标, 回填种, 标签名）——place 同名时即补钉
    pending: Vec<(usize, FixK, String)>,
    /// 定形块站点号（per-site 标签唯一化——同名跨站点＝急编跳旧位〔排障③〕）
    site: usize,
    /// rodata 地址装载补钉（字下标, hw, ro 项号）——finalize 补钉
    addr_fixes: Vec<(usize, u32, usize)>,
    /// 流基位＝MAIN（rt 代码＋静态区之后——静态区夹中间，rt_len 是错的基）
    base: usize,
    /// rodata 字节池（增量——幕三·甲起动态文案含名编译期拼装即入；4 对齐垫零）
    ro: Vec<u8>,
    /// rodata 项表（项号 → ro 内字节偏移——D277 起为**载荷**偏移，前置 16B 诊断头）
    ro_items: Vec<usize>,
    /// D277：每项的 slug 序（二进制 INFO 表等 None——诊断头恒零）
    ro_slugs: Vec<Option<usize>>,
    /// rodata 内字段补钉（项号, 字节偏移, 目标）——INFO 表 entry/ptr 面.finish 落笔
    ro_fixes: Vec<(usize, usize, RoTarget)>,
    /// 标签绝对址补钉（字下标, hw, 标签名）——try catch 位址面（D257-2b）；finish 落笔
    label_fixes: Vec<(usize, u32, String)>,
    /// 各 proto 用户流首字（INFO entry 补钉锚——compile_sel 收集）
    pub proto_words: Vec<usize>,
    /// **D316**：各 proto 收尾字（INFO code_end——返回址域判定上界）
    proto_end_words: Vec<usize>,
    /// **D316**：各 proto 语句锚（proto 内字节偏移, 行）——x86 metas.anchors 同构
    anchors: Vec<Vec<(u32, u32)>>,
    /// **D316**：当前发射 proto 号（Ins::Line 锚归属；emit_proto 前设）
    cur_pid: usize,
    /// **D316**：INFO 表项号（ro_items 索引，与 proto 同序——收束期写 D316 字段）
    info_items: Vec<usize>,
    /// **D316**：bg_call 的 `blr` 后一字（字下标）——走链分类「昙雪帧」主站点
    dispatch_bg: Option<usize>,
    /// INFO 表首项号（ro_items 索引）
    info_base: usize,
    /// **D309 账本**：符号化立即数站点（长度类——可译性见 `A64RefKind`）
    pub ref_sites: Vec<A64RefSite>,
    /// **D309 账本**：rodata 项角色（与 `ro_items` 同序）
    pub ro_kinds: Vec<A64RoKind>,
    /// **D309 账本**：项内可译字段（项号, lo, hi）——INFO 表 name_len@40
    pub ro_name_fields: Vec<(usize, usize, usize)>,
    /// x86 同源：每 proto 捕获链槽数（Closure descs.len()；透传 upvalue 不直用亦计数）
    nups_by_pid: Vec<i64>,
    /// 当前发射 proto 的权威 upvalue 槽数（emit_proto 入口设）
    cur_nups: i64,
}

/// rodata 字段补钉目标（INFO 表：entry＝代码地址；ptr＝他项址）
#[derive(Clone, Copy)]
enum RoTarget {
    Code(usize),
    /// 选择器字流下标（相对 `Sel.base`）——D316 code_end / bg_call 返回址
    Word(usize),
    /// 运行时字流下标（绝对——L_RTCALL 返回址；D316）
    AbsWord(usize),
    Item(usize),
}

impl Sel {
    fn new(base: usize) -> Self {
        Sel {
            words: Vec::new(),
            labels: Vec::new(),
            pending: Vec::new(),
            addr_fixes: Vec::new(),
            site: 0,
            base,
            ro: Vec::new(),
            ro_items: Vec::new(),
            ro_slugs: Vec::new(),
            ro_fixes: Vec::new(),
            label_fixes: Vec::new(),
            proto_words: Vec::new(),
            proto_end_words: Vec::new(),
            anchors: Vec::new(),
            cur_pid: 0,
            info_items: Vec::new(),
            dispatch_bg: None,
            info_base: 0,
            ref_sites: Vec::new(),
            ro_kinds: Vec::new(),
            ro_name_fields: Vec::new(),
            nups_by_pid: Vec::new(),
            cur_nups: 0,
        }
    }

    /// **D309 账本**：`movz rd, #len` 记站点（字节与旧形逐位同——只多记一笔）。
    pub fn movz_len(&mut self, rd: R64, kind: A64RefKind, len: usize) {
        self.words.push(e::movz64(rd, len as u16, 0));
        self.ref_sites.push(A64RefSite {
            at: self.words.len() - 1,
            kind,
        });
    }

    /// 已置名？→ 字下标
    fn placed(&self, name: &str) -> Option<usize> {
        self.labels.iter().rev().find(|(n, _)| n == name).map(|(_, w)| *w)
    }

    /// 站点唯一标签（bg_op19_big#3 形）
    fn site_label(&mut self, base: &str) -> String {
        self.site += 1;
        format!("{base}#{}", self.site)
    }

    /// 分支统一入口：已置即编；未置挂起（偏移一律**字流相对差×4**——
    /// labels/words 同一相对系；混入 rt_len 即得 −rt_len×4 的坏跳〔本批排障②〕）
    fn branch(&mut self, k: FixK, to: String) {
        if let Some(target) = self.placed(&to) {
            let at = self.words.len() as i64;
            let off = (target as i64 - at) * 4;
            let w = match k {
                FixK::Cond(c) => e::bcond(c, off),
                FixK::B => e::b(off),
                FixK::Bl => e::bl(off),
                FixK::Cbz(r) => e::cbz64(r, off),
                FixK::Cbnz(r) => e::cbnz64(r, off),
                FixK::Tbz(r, bit) => e::tbz64(r, bit, off),
                FixK::Tbnz(r, bit) => e::tbnz64(r, bit, off),
            };
            self.words.push(w);
        } else {
            self.pending.push((self.words.len(), k, to));
            self.words.push(0);
        }
    }

    fn place(&mut self, name: &str) {
        let at = self.words.len();
        self.labels.push((name.to_string(), at));
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].2 == name {
                let (w, k, _) = self.pending.remove(i);
                // w 与 at 同为字流相对下标——差值即偏移（×4 字节）
                let off = (at as i64 - w as i64) * 4;
                self.words[w] = match k {
                    FixK::Cond(c) => e::bcond(c, off),
                    FixK::B => e::b(off),
                    FixK::Bl => e::bl(off),
                    FixK::Cbz(r) => e::cbz64(r, off),
                    FixK::Cbnz(r) => e::cbnz64(r, off),
                    FixK::Tbz(r, bit) => e::tbz64(r, bit, off),
                    FixK::Tbnz(r, bit) => e::tbnz64(r, bit, off),
                };
            } else {
                i += 1;
            }
        }
    }

    fn bcond(&mut self, c: C64, to: &str) {
        self.branch(FixK::Cond(c), to.to_string());
    }

    /// 远条件跳（b.cond 仅 ±1 MiB）：反条件跳过下一字＋无条件 b 目标
    /// （imm26 ±128 MB）——尾 die 站与块级条件跳；LLVM AArch64BranchRelaxation 同法。
    fn bcond_far(&mut self, c: C64, to: &str) {
        self.words.push(e::bcond(c.inv(), 8));
        self.b(to);
    }

    /// 远「零即跳」：cbnz 跳过下一字＋b 目标（cbz 的反条件形）。
    fn cbz_far(&mut self, r: R64, to: &str) {
        self.words.push(e::cbnz64(r, 8));
        self.b(to);
    }

    /// 远「非零即跳」：cbz 跳过下一字＋b 目标（cbnz 的反条件形）。
    fn cbnz_far(&mut self, r: R64, to: &str) {
        self.words.push(e::cbz64(r, 8));
        self.b(to);
    }

    fn cbz(&mut self, r: R64, to: &str) {
        self.branch(FixK::Cbz(r), to.to_string());
    }

    fn cbnz(&mut self, r: R64, to: &str) {
        self.branch(FixK::Cbnz(r), to.to_string());
    }

    fn tbz(&mut self, r: R64, bit: u32, to: &str) {
        self.branch(FixK::Tbz(r, bit), to.to_string());
    }

    fn tbnz(&mut self, r: R64, bit: u32, to: &str) {
        self.branch(FixK::Tbnz(r, bit), to.to_string());
    }

    fn b(&mut self, to: &str) {
        self.branch(FixK::B, to.to_string());
    }

    fn bl(&mut self, to: &str) {
        self.branch(FixK::Bl, to.to_string());
    }

    /// rt 例程调用（tab＝绝对字下标——发射期已知，即编即定；偏移＝字差×4 字节）
    fn bl_rt(&mut self, tab: usize) {
        let at = (self.base + self.words.len()) as i64;
        self.words.push(e::bl((tab as i64 - at) * 4));
    }

    /// rodata 项地址装载（占位三字——finalize 补钉；恒三字＝槽值无关性同律）
    fn load_ro(&mut self, rd: R64, item: usize) {
        for hw in 0..3u32 {
            let at = self.words.len();
            self.addr_fixes.push((at, hw, item));
            self.words.push(match hw {
                0 => e::movz64(rd, 0, 0),
                h => e::movk64(rd, 0, h),
            });
        }
    }

    /// RW 表基址装载（movz＋movk 两字——rw＜2^32 定域；D257-2b try/err 槽面）
    fn load_rw(&mut self, rd: R64) {
        self.words.push(e::movz64(rd, 0, 0));
        self.words.push(e::movk64(rd, ((BASE + RW_OFF_FIXED) >> 16) as u16, 1));
    }

    /// D277：从静态串头取 slug 并装 ErrCode（[ptr−16]=址、[ptr−8]=长）
    fn slug_from_ptr(&mut self, ptr: R64) {
        self.words.push(e::sub_imm64(R64::X9, ptr, 16, false));
        self.words.push(e::ldr64(R64::X10, R64::X9, 0));
        self.words.push(e::ldr64(R64::X11, R64::X9, 8));
        self.load_rw(R64::X12);
        self.words.push(e::str64(R64::X10, R64::X12, 80));
        self.words.push(e::str64(R64::X11, R64::X12, 88));
    }

    /// 标签绝对址装载（占位三字——finalize 补钉；try catch 位址面。
    /// 房规 ADRP 禁——与 load_ro 同形三字 MOVZ/MOVK，target＝标签字绝对址）
    fn load_label_addr(&mut self, rd: R64, name: String) {
        for hw in 0..3u32 {
            let at = self.words.len();
            self.label_fixes.push((at, hw, name.clone()));
            self.words.push(match hw {
                0 => e::movz64(rd, 0, 0),
                h => e::movk64(rd, 0, h),
            });
        }
    }

    /// rodata 追加**单 Lit 静态 StrObj**（rc=1/len/data 16B 头＋bytes——BuildStr
    /// 单 Lit 零分配面；项址＝StrObj*，data＝址+16）
    fn ro_add_lit(&mut self, s: &str) -> usize {
        let mut buf = Vec::with_capacity(16 + s.len() + 3);
        buf.extend_from_slice(&1u64.to_le_bytes()); // rc=1
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes()); // len
        buf.extend_from_slice(s.as_bytes());
        self.ro_add_kind(&buf, A64RoKind::Lit)
    }

    /// INFO 表项号（proto → rodata 项——D316 起 INFO 表**连续同长**：
    /// too/name 两项先行全建，INFO 第二遍连续建；项号＝info_base＋pid）
    fn info_item(&self, pid: usize) -> usize {
        self.info_base + pid
    }

    /// rodata 增量追加（4 对齐垫零）→ 项号（幕三·甲：动态文案编译期拼装入池）。
    /// D277：普通项无诊断头（仅 die 文案经 ro_add_die 前置 16B 头）。
    fn ro_add(&mut self, bytes: &[u8]) -> usize {
        self.ro_add_kind(bytes, A64RoKind::Bin)
    }

    /// **D309**：带角色入池——账本据此判可译性。
    fn ro_add_kind(&mut self, bytes: &[u8], kind: A64RoKind) -> usize {
        while !self.ro.len().is_multiple_of(4) {
            self.ro.push(0);
        }
        self.ro_items.push(self.ro.len());
        self.ro_slugs.push(None);
        self.ro_kinds.push(kind);
        self.ro.extend_from_slice(bytes);
        while !self.ro.len().is_multiple_of(4) {
            self.ro.push(0);
        }
        self.ro_items.len() - 1
    }

    /// D277：die 文案项——前置 16B 诊断头（slug 址/长）；项号址为载荷（头在 −16）
    fn ro_add_die(&mut self, bytes: &[u8]) -> usize {
        self.ro_add_die_kind(bytes, A64RoKind::Static)
    }

    /// **D309**：带角色的 die 文案项（`Name`＝含内联标识符名）。
    fn ro_add_die_kind(&mut self, bytes: &[u8], kind: A64RoKind) -> usize {
        while !self.ro.len().is_multiple_of(4) {
            self.ro.push(0);
        }
        self.ro.extend_from_slice(&[0u8; 16]);
        self.ro_kinds.push(kind);
        self.ro_items.push(self.ro.len());
        let s = String::from_utf8_lossy(bytes);
        self.ro_slugs
            .push(errcode::slug_list().iter().position(|x| *x == errcode::classify(&s)));
        self.ro.extend_from_slice(bytes);
        while !self.ro.len().is_multiple_of(4) {
            self.ro.push(0);
        }
        self.ro_items.len() - 1
    }

    /// 静态文案 die（msg＋NL——x86 die_hard 全量尾在 A64 侧的落点：D315 已收行号尾
    /// 〔L_DIE_HARD 自 CurLine 槽读〕；调用栈块＝D316；文案本体单源＝runtime 常量，编译期入 rodata）
    fn die_msg(&mut self, tabs: &RtTabs, msg: &str) {
        self.die_msg_kind(tabs, msg, A64RefKind::StaticLen)
    }

    /// **D309**：`kind` 标可译性——含内联名字的文案传 `MixedLen`（总长随译名变）。
    fn die_msg_kind(&mut self, tabs: &RtTabs, msg: &str, kind: A64RefKind) {
        // D309：MixedLen 站点的文案含内联名字 → rodata 项角色亦为 Name
        let ro_kind = if kind == A64RefKind::MixedLen {
            A64RoKind::Name
        } else {
            A64RoKind::Static
        };
        let it = self.ro_add_die_kind(msg.as_bytes(), ro_kind);
        self.load_ro(R64::X0, it);
        self.movz_len(R64::X1, kind, msg.len());
        self.bl_rt(tabs.die);
    }

    fn die_flt(&mut self, tabs: &RtTabs) {
        self.load_ro(R64::X0, 0);
        self.movz_len(R64::X1, A64RefKind::StaticLen, MSG_BIG_UPG.len());
        self.bl_rt(tabs.die);
    }

    /// sp 基槽读（D257-1）：off ≤ 32,760 单条 `ldr`（逐位同旧形）；否则 IP0 两段——
    /// `add x16, sp, #(off >> 12), lsl #12`＋`ldr rt, [x16, #(off & 0xFFF)]`
    /// （LLVM isAArch64FrameOffsetLegal「prefer this split」；x16＝IP0 只在址构建→访存的
    /// 无调用窗口内使用——AAPCS64 §5.1.1）。帧帽 1 MiB ⇒ off < 16 MiB（两段 ADD 编码域内）。
    fn ldr_sp(&mut self, rt: R64, off: i64) {
        debug_assert!(off >= 0);
        if off <= FAST_LDR_MAX {
            self.words.push(e::ldr64(rt, R64::Sp, off));
        } else {
            debug_assert!(rt != R64::X16, "慢路径暂存 x16 与目的寄存器相撞");
            self.words
                .push(e::add_imm64(R64::X16, R64::Sp, (off >> 12) as u16, true));
            self.words.push(e::ldr64(rt, R64::X16, off & 0xFFF));
        }
    }

    /// sp 基槽写（D257-1——与 ldr_sp 同构；源寄存器不得为 x16）
    fn str_sp(&mut self, rt: R64, off: i64) {
        debug_assert!(off >= 0);
        if off <= FAST_LDR_MAX {
            self.words.push(e::str64(rt, R64::Sp, off));
        } else {
            debug_assert!(rt != R64::X16, "慢路径暂存 x16 与源寄存器相撞");
            self.words
                .push(e::add_imm64(R64::X16, R64::Sp, (off >> 12) as u16, true));
            self.words.push(e::str64(rt, R64::X16, off & 0xFFF));
        }
    }

    /// sp 基槽址（D257-1）：off ≤ 4,095 单条 `add`（逐位同旧形）；否则两段 ADD
    /// （高段 LSL #12＋低段——零暂存：GCC aarch64_add_offset_1_temporaries「< 0x1000000 → 0」）
    fn lea_sp(&mut self, rd: R64, off: i64) {
        debug_assert!(off >= 0);
        if off <= 0xFFF {
            self.words.push(e::add_imm64(rd, R64::Sp, off as u16, false));
        } else {
            debug_assert!(off < 0x100_0000, "槽址越两段 ADD 编码域 16 MiB（帧帽下不可达）");
            self.words
                .push(e::add_imm64(rd, R64::Sp, (off >> 12) as u16, true));
            let lo = off & 0xFFF;
            if lo > 0 {
                self.words.push(e::add_imm64(rd, rd, lo as u16, false));
            }
        }
    }

    /// 序言帧分配（D257-1）：`sub sp, sp, #F>>12, lsl #12`＋`sub sp, sp, #F & 0xFFF`
    /// （各段皆 16 倍数＝AAPCS64 SP 对齐律；两段同号单调——GCC「瞬态释放」约束不触发）
    fn sub_sp(&mut self, frame: i64) {
        let hi = frame >> 12;
        let lo = frame & 0xFFF;
        if hi > 0 {
            self.words
                .push(e::sub_imm64(R64::Sp, R64::Sp, hi as u16, true));
        }
        if lo > 0 {
            self.words
                .push(e::sub_imm64(R64::Sp, R64::Sp, lo as u16, false));
        }
    }

    /// 收束：rodata 地址补钉（项字址＝base＋用户流长＋ro 内字偏——ro 池随流尾
    /// 附加，故以**收束时**的流长为准）＋挂起分支断言。返回 (用户流, ro 字节池)
    fn finish(mut self, slug_addrs: &[u64], slug_lens: &[usize]) -> (Vec<u32>, Vec<u8>) {
        assert!(
            self.pending.is_empty(),
            "选择器挂起分支未解析：{:?}",
            self.pending.iter().map(|f| f.2.clone()).collect::<Vec<_>>()
        );
        let w = self.words.len() as u64;
        for (at, hw, item) in std::mem::take(&mut self.addr_fixes) {
            let addr =
                BASE + HDR_A64 + (self.base as u64 + w + (self.ro_items[item] / 4) as u64) * 4;
            let imm = ((addr >> (hw * 16)) & 0xFFFF) as u32;
            self.words[at] = (self.words[at] & !(0xFFFF << 5)) | imm << 5;
        }
        // INFO 表字段补钉（entry＝proto 代码址；ptr＝ro 项址）——8 字节 LE 双字
        let item_addr = |it: usize| BASE + HDR_A64 + (self.base as u64 + w + (self.ro_items[it] / 4) as u64) * 4;
        // D257-2b：标签绝对址补钉（try catch 位址——与 RoTarget::Code 同式，按标签名查字下标）
        for (at, hw, name) in std::mem::take(&mut self.label_fixes) {
            let widx = self
                .labels
                .iter()
                .rev()
                .find(|(n, _)| *n == name)
                .map(|(_, w)| *w)
                .unwrap_or_else(|| panic!("load_label_addr：标签未置 {name}"));
            let addr = BASE + HDR_A64 + (self.base as u64 + widx as u64) * 4;
            let imm = ((addr >> (hw * 16)) & 0xFFFF) as u32;
            self.words[at] = (self.words[at] & !(0xFFFF << 5)) | imm << 5;
        }
        for (it, boff, tgt) in std::mem::take(&mut self.ro_fixes) {
            let addr = match tgt {
                RoTarget::Code(pid) => BASE
                    + HDR_A64
                    + (self.base as u64 + self.proto_words[pid] as u64) * 4,
                RoTarget::Word(w) => BASE + HDR_A64 + (self.base as u64 + w as u64) * 4,
                RoTarget::AbsWord(w) => BASE + HDR_A64 + w as u64 * 4,
                RoTarget::Item(pit) => item_addr(pit),
            };
            let base = self.ro_items[it] + boff;
            self.ro[base..base + 8].copy_from_slice(&addr.to_le_bytes());
        }
        // D277：项头回填（slug 址/长——载荷前 16B）
        for i in 0..self.ro_items.len() {
            let Some(si) = self.ro_slugs[i] else { continue };
            let head = self.ro_items[i] - 16;
            self.ro[head..head + 8].copy_from_slice(&slug_addrs[si].to_le_bytes());
            self.ro[head + 8..head + 16].copy_from_slice(&(slug_lens[si] as u64).to_le_bytes());
        }
        (self.words, self.ro)
    }
}

/// big 例程标签字下标（绝对——emu 级围栏直接 bl 用）
#[derive(Clone, Copy)]
pub struct A64BigTabs {
    pub from_i64: usize,
    /// D255-1b：浮点打印三件（unit 围栏用——字下标绝对）
    pub big_cmp: usize,
    pub pow_bin: usize,
    pub flt_to_buf: usize,
    pub norm: usize,
    pub mag_cmp: usize,
    pub mag_add: usize,
    pub mag_sub: usize,
    pub big_add: usize,
    pub big_sub: usize,
    pub mag_mul: usize,
    pub big_mul: usize,
    pub big_neg: usize,
    pub to_i64: usize,
    pub div_small: usize,
    pub to_str: usize,
    pub big_divmod: usize,
    /// D255-3b：幅值长除本体（unit 探针/值面围栏直调——绕过包装看主回路）
    pub mag_divmod: usize,
}

/// 选择器映像＋big 例程表（emu 级围栏用）
pub struct A64SelImg {
    pub bytes: Vec<u8>,
    pub big: A64BigTabs,
    /// 用户区首字的**映像字下标**（44＋rt 流 MAIN 位——围栏探针基位）
    pub main_imgw: usize,
    /// **D309 账本**：符号化立即数站点（`Sel.words` 字下标——`sel_base` 相对）
    pub ref_sites: Vec<A64RefSite>,
    /// **D309 账本**：rodata 项址补钉（字下标, hw, 项号）——布局相关，账本清零
    pub addr_fixes: Vec<(usize, u32, usize)>,
    /// **D309 账本**：标签绝对址补钉（字下标, hw, 标签名）——布局相关，账本清零
    pub label_fixes: Vec<(usize, u32, String)>,
    /// `Sel.words` 首字的映像字下标（用户流基位——账本字下标换算用）
    pub sel_base: usize,
    /// **D309 账本**：rodata 项角色序列（与入池序同）
    pub ro_kinds: Vec<A64RoKind>,
    /// **D309 账本**：`Sel.words` 长度——指令区与 rodata 区的分界字下标
    pub sel_words_len: usize,
    /// **D316 诊断**：INFO 表各项的映像绝对址（与 proto 同序）——围栏与探针用
    pub info_addr: Vec<u64>,
    /// **D316 诊断**：INFO 表首项号（ro_items 索引）
    pub info_base: usize,
    /// **D309 账本**：rodata **不可译**项的内容（`Lit`/`Static`/`Slug`/`Bin`）——
    /// 题集第 11 条「双语字面量序列逐项相同」⇒ 不可译项内容必须逐字节同；
    /// `Name` 项不收（名字本就该译），`Bin` 项内的可译字段已清零。
    /// 与 `ro_kinds` 同序（`Name` 位为 `None`）。
    pub ro_invariant: Vec<Option<Vec<u8>>>,
}

/// FnProto → A64 映像（幕二子集；白名单外 Ins 编译期 Err）
pub fn compile_a64(fp: &FnProto) -> Result<Vec<u8>, String> {
    compile_sel(fp).map(|img| img.bytes)
}

/// FnProto → A64 映像＋big 表（用户面帽 HEAP_A64）
pub fn compile_sel(fp: &FnProto) -> Result<A64SelImg, String> {
    compile_sel_with_heap(fp, HEAP_A64)
}

/// D257-3a：帽参数化（对拍围栏传链面帽——自 cgen.tsnow 堆量 动态读，单一事实源；
/// 用户默认＝HEAP_A64 1.85GiB 零交换可跑。3.5 提帽已否决，见取证 D257-3a）
pub fn compile_sel_with_heap(fp: &FnProto, heap: u64) -> Result<A64SelImg, String> {
    // ---- RW 布局（固定基座；七槽＋Globals＋堆）----
    let rw = BASE + RW_OFF_FIXED;
    // 堆基＝Globals 区之后（曾 rw+48——与 Globals rw+64 重叠：rt bump 自 heap_base
    // 起步〔_start 实证〕，分配踩穿全局槽＝DefGlobal 写值被后续分配覆写——本批擒获）
    let globals_bytes = fp.globals.len() as u64 * 16;
    let heap_lo = rw + A64_GLOBALS_OFF + globals_bytes;
    let lay = A64Layout {
        rw_vaddr: rw,
        argc: rw,
        argv: rw + 8,
        envp: rw + 16,
        bump: rw + 24,
        heap_start: rw + 32,
        heap_end: rw + 40,
        depth: rw + 56,
        try_sp: rw + 48,
        err_ptr: rw + 64,
        err_len: rw + 72,
        err_code_a: rw + 80,
        err_code_l: rw + 88,
        try_base: rw + 96,
        stack_limit: rw + A64_STACK_LIMIT_OFF,
        cur_line: rw + A64_CURLINE_OFF,
        cur_info: rw + A64_CURINFO_OFF,
        depth_max: rw + A64_DEPTH_MAX_OFF,
        heap_base: heap_lo,
        heap_cap: heap_lo + heap,
        heap_limit: heap_lo + heap.max(HEAP_A64),
    };
    let (mut rt_words, tabs) = rt::emit_tabs(&lay);

    // ---- 逐 proto 发射（pid 0＝MAIN——恰落 rt MAIN 标签）----
    let mut sel = Sel::new(tabs.main);
    sel.nups_by_pid = crate::native::cgen::nups_by_pid(&fp.protos)
        .into_iter()
        .map(|n| n as i64)
        .collect();
    // rodata 首两项恒定（项 0＝浮点 die 消息、项 1＝NL——die_flt/PrintTop 直引号）
    let it_msg = sel.ro_add_die(MSG_BIG_UPG.as_bytes());
    let it_nl = sel.ro_add(&[0x0A]);
    assert_eq!((it_msg, it_nl), (0, 1), "rodata 首两项序错位");
    // ---- INFO 表（每 proto 112B rodata——调用面元信息。布局：entry@0
    //      nparams@8 toomany_ptr@16 toomany_len@24 name_ptr@32 name_len@40
    //      uptop@48 pid@56 nprotos@64 dispatch_bg@72 dispatch_rc@80
    //      anch_ptr@88 anch_cnt@96 code_end@104；entry/ptr/addr 经 ro_fixes
    //      收束补钉，值字段直写。
    //      **D316 连续性律**：INFO 项必须**连续同长**（走链以 `info−pid*112`
    //      求表基）——故 too/name 两项先行全建，INFO 表第二遍连续建）----
    let nprotos = fp.protos.len() as u64;
    let mut meta_pre: Vec<(usize, usize, usize, usize)> = Vec::new(); // too,name,too_len,nm_len
    for p in fp.protos.iter() {
        let too = format!("原生运行时：参数过多（需要 {} 个）", p.nparams);
        let it_too = sel.ro_add_die(too.as_bytes());
        // D268：匿名/主名置空——fn repr 以名长 0 判无名（与 x86 INF_NAME_PTR=0
        // 同判）；原先填「匿名」会让 A64 打印〈函数 匿名〉与 x86〈函数〉分裂。
        let nm = p.name.clone().unwrap_or_default();
        let it_name = sel.ro_add_kind(nm.as_bytes(), A64RoKind::Name);
        meta_pre.push((it_too, it_name, too.len(), nm.len()));
    }
    sel.info_base = sel.ro_items.len();
    for (pid, p) in fp.protos.iter().enumerate() {
        let (it_too, it_name, too_len, nm_len) = meta_pre[pid];
        // 前 56B＝D257 调用面既有字段（uptop@48＝16nregs＋8nlocals——bg_call
        // upvalue 预写槽基；nups=0 时预写环不读）；D316 扩到 112B。
        // 地址类四字段现为零（账本快照口径），收束期经 ro_fixes 落笔。
        let it = sel.ro_add(&[0u8; 112]);
        let b0 = sel.ro_items[it];
        sel.ro[b0 + 8..b0 + 16].copy_from_slice(&(p.nparams as u64).to_le_bytes());
        sel.ro[b0 + 24..b0 + 32].copy_from_slice(&(too_len as u64).to_le_bytes());
        sel.ro[b0 + 40..b0 + 48].copy_from_slice(&(nm_len as u64).to_le_bytes());
        // D309：name_len@40 随译名变 → 账本记为项内可译字段
        sel.ro_name_fields
            .push((it, RO_NAME_LEN_FIELD.0, RO_NAME_LEN_FIELD.1));
        let locals_bytes = if p.uses_cells { 8 * p.nlocals as i64 } else { 16 * p.nlocals as i64 };
        sel.ro[b0 + 48..b0 + 56].copy_from_slice(
            &((p.nregs as i64 * 16 + locals_bytes) as u64).to_le_bytes(),
        );
        // D316：pid/nprotos（结构面——双语同值；地址类留零待收束）
        sel.ro[b0 + A64_INF_PID..b0 + A64_INF_PID + 8]
            .copy_from_slice(&(pid as u64).to_le_bytes());
        sel.ro[b0 + A64_INF_NPROTOS..b0 + A64_INF_NPROTOS + 8]
            .copy_from_slice(&nprotos.to_le_bytes());
        sel.ro_fixes.push((it, 0, RoTarget::Code(pid)));
        sel.ro_fixes.push((it, 16, RoTarget::Item(it_too)));
        sel.ro_fixes.push((it, 32, RoTarget::Item(it_name)));
        sel.info_items.push(it);
    }


    // ---- 逐 proto 发射（pid 0＝MAIN——恰落 rt MAIN 标签）----
    // （INFO 表先行——Closure 臂发射期即需 info 项号；entry 值走 ro_fixes
    //  收束补钉，届时 proto_words 已齐〔本批排障⑨〕）
    for (pid, p) in fp.protos.iter().enumerate() {
        sel.proto_words.push(sel.words.len());
        sel.anchors.push(Vec::new());
        sel.cur_pid = pid;
        emit_proto(&mut sel, pid, p, &tabs, fp)?;
        sel.proto_end_words.push(sel.words.len());
        // D316：锚表项＋INFO 三字段（anchor 指针/条数/代码域上界）
        let it_info = sel.info_items[pid];
        let b0 = sel.ro_items[it_info];
        let n = sel.anchors[pid].len() as u64;
        sel.ro[b0 + A64_INF_ANCH_CNT..b0 + A64_INF_ANCH_CNT + 8]
            .copy_from_slice(&n.to_le_bytes());
        let mut ab = Vec::with_capacity(sel.anchors[pid].len() * 8);
        for (off, line) in &sel.anchors[pid] {
            ab.extend_from_slice(&off.to_le_bytes());
            ab.extend_from_slice(&line.to_le_bytes());
        }
        let it_anch = sel.ro_add_kind(&ab, A64RoKind::Anchors);
        sel.ro_fixes.push((
            it_info,
            A64_INF_ANCH_PTR,
            RoTarget::Item(it_anch),
        ));
        sel.ro_fixes.push((
            it_info,
            A64_INF_CODE_END,
            RoTarget::Word(sel.proto_end_words[pid]),
        ));
    }

    // ---- big 例程区（用户区之后——rodata 之前）----
    let mut big = emit_big_lib(&mut sel, &tabs);
    // D316：派发返回址落 INFO（bg_call 在 big 区发射后才有字下标；L_RTCALL 在
    // 运行时字流）。地址类字段收束期回填——账本快照口径仍为零。
    let bg_dispatch = sel
        .dispatch_bg
        .expect("D316：bg_call 未发射（dispatch_bg 缺）");
    for it in &sel.info_items {
        sel.ro_fixes
            .push((*it, A64_INF_DISPATCH_BG, RoTarget::Word(bg_dispatch)));
        sel.ro_fixes.push((
            *it,
            A64_INF_DISPATCH_RC,
            RoTarget::AbsWord(tabs.rtcall_ret),
        ));
    }
    // ---- 浮点打印区（bg_big_cmp/bg_pow_bin/bg_flt_to_buf——D255-1b）----
    let (fc, fw, ff) = emit_flt_lib(&mut sel, &tabs);
    big.big_cmp = sel.base + fc;
    big.pow_bin = sel.base + fw;
    big.flt_to_buf = sel.base + ff;

    // D304：浮点打印服务跳板改指选择器 bg_flt_to_buf（BigObj 全域单源）。
    // 运行时段字下标已知：rt_words 长＝tabs.main，big.flt_to_buf 为整像字下标。
    {
        let at = tabs.flt_svc_jump;
        let target = big.flt_to_buf as i64;
        rt_words[at] = e::b((target - at as i64) * 4);
    }

    // ---- rodata 池附加（增量项——动态文案已在发射期入池）----
    // D309：账本快照须在 finish 消费补钉表**之前**取（addr_fixes/label_fixes
    // 被 take；ref_sites 不消费但一并在此定格）。
    let a64_refs = sel.ref_sites.clone();
    let a64_addr_fixes = sel.addr_fixes.clone();
    let a64_label_fixes = sel.label_fixes.clone();
    let a64_base = sel.base;
    let a64_ro_kinds = sel.ro_kinds.clone();
    let a64_sel_words_len = sel.words.len();
    let a64_info_addr: Vec<u64> = sel
        .info_items
        .iter()
        .map(|it| {
            BASE + HDR_A64
                + (sel.base as u64 + sel.words.len() as u64 + (sel.ro_items[*it] / 4) as u64) * 4
        })
        .collect();
    // 不可译项内容快照（ro_items 给出各项字节起点；ro 池已含全部项）
    let a64_ro_invariant: Vec<Option<Vec<u8>>> = sel
        .ro_kinds
        .iter()
        .enumerate()
        .map(|(i, k)| {
            if k.translatable() || matches!(k, A64RoKind::Anchors) {
                None // Anchors 为布局相关（双语偏移不同），不比内容（D316）
            } else {
                let b0 = sel.ro_items[i];
                let b1 = sel
                    .ro_items
                    .get(i + 1)
                    .copied()
                    .unwrap_or(sel.ro.len());
                let mut v = sel.ro[b0..b1.min(sel.ro.len())].to_vec();
                // 项内可译字段清零（INFO 表 name_len@40——名字长度本就该译）
                for (it, lo, hi) in &sel.ro_name_fields {
                    if *it == i && *hi <= v.len() {
                        v[*lo..*hi].fill(0);
                    }
                }
                Some(v)
            }
        })
        .collect();
    let a64_info_base = sel.info_base;
    let (user_words, ro) = sel.finish(&tabs.slug_addrs, &tabs.slug_lens);
    let mut words = rt_words;
    words.extend_from_slice(&user_words);
    for c in ro.as_chunks::<4>().0 {
        words.push(u32::from_le_bytes(*c));
    }

    // ---- 映像（固定 RW 基座；Globals 长度＝fp.globals×16——幕三启用）----
    let globals = fp.globals.len() as u64 * 16;
    let mut body: Vec<u8> = Vec::with_capacity(words.len() * 4);
    for w in &words {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let img = super::elf::build_a64_rw_fixed(BASE + HDR_A64, &body, globals, heap);
    Ok(A64SelImg {
        bytes: img.bytes,
        big,
        main_imgw: 44 + tabs.main,
        ref_sites: a64_refs,
        addr_fixes: a64_addr_fixes,
        label_fixes: a64_label_fixes,
        sel_base: a64_base,
        ro_kinds: a64_ro_kinds,
        sel_words_len: a64_sel_words_len,
        info_addr: a64_info_addr,
        info_base: a64_info_base,
        ro_invariant: a64_ro_invariant,
    })
}

fn emit_proto(
    sel: &mut Sel,
    pid: usize,
    p: &crate::bytecode::Proto,
    tabs: &RtTabs,
    fp: &FnProto,
) -> Result<(), String> {
    let name = p.name.as_deref().unwrap_or("主").to_string();
    // ---- cell 帧／upvalue 面（D255-5——x86 M3 双形帧同构；拒译退役）----
    let cells = p.uses_cells;
    // 槽位总数以捕获链为准（x86 nups_by_pid 同源）——透传型 upvalue 本帧不直用仍须留槽；
    // 直用索引/条数不得超捕获链（x86 emit_fn 同款编译期一致性闸——曾只有 A64 缺失）
    let used = count_ups(&p.ins);
    let nups = *sel.nups_by_pid.get(pid).unwrap_or(&0);
    if (used as i64) > nups {
        return Err(format!(
            "proto {pid}（{name}）直用 upvalue {used} 个 > 捕获链 {nups} 个——编译器不一致"
        ));
    }
    sel.cur_nups = nups;
    let nregs = p.nregs as i64;
    let nlocals = p.nlocals as i64;
    // 帧双形：平铺＝regs＋locals＋scr×3＋argc/argsb（16 对齐自然成立）；
    // cell＝底部锚定 argc/argsb(16)＋scr×3(48)＋ups(8nups)＋cells(8nlocals)
    // ＋regs(16nregs)——padding 垫顶。CellObj＝tag@0 pay@8（strnew(16) 直用
    // ——A64 内部布局，x86 CELL_TAG=8 系 rc 头；零 rt 改动＝镜像黄金不动）
    // 扩展帧（cell 帧或带 upvalue——两形皆有 ups 区，x86 同律）：顶锚定
    // regs→locals（cells 8B／平铺 16B）→ups→scr×3→argc/argsb（padding 沉底）；
    // 预写槽址＝sp−16−UPTOP−8(u+1)（frame 消去，UPTOP＝16nregs＋locals_bytes）
    let locals_bytes = if cells { 8 * nlocals } else { 16 * nlocals };
    let frame = if cells || nups > 0 {
        (16 * nregs + locals_bytes + 8 * nups + 64 + 15) & !15
    } else {
        16 * (nregs + nlocals + 5)
    };
    let upbase = frame - 16 * nregs - locals_bytes; // ups 区顶
    let cellbase = upbase + locals_bytes; // cells 区顶（cells 形 8B 槽）
    let argsb_off = if cells || nups > 0 {
        upbase - 8 * nups - 64
    } else {
        frame - 16 * (nregs + nlocals + 5)
    };
    let argc_off = argsb_off + 8;
    if frame > SLOW_FRAME_MAX {
        return Err(format!(
            "{name}: 帧过大（{frame} 字节 > 16777215——越两段 ADD 编码域）"
        ));
    }
    // ---- 序言：stp x29,x30,[sp,#-16]! → mov x29,sp → sub sp,#F（两段 LSL#12——D257-1）----
    sel.words.push(e::stp64(
        R64::X29,
        R64::X30,
        R64::Sp,
        -16,
        PairMode::Pre,
    ));
    sel.words.push(e::mov_sp64(R64::X29));
    sel.sub_sp(frame);
    // ---- D291 栈字节护栏：帧分配后立即验界（sp < [rw+112] → 显式 die）----
    // 帧数护栏只管层数——大帧×浅递归曾绕过全部计数护栏直达 SIGSEGV；
    // 界＝初始 sp−4 MiB（_start 存）。x11/x12 为 caller-saved 且入口无活值
    // （x9/x10 载 argc/argsb，不得碰——守卫须在其落槽之前）。
    load_addr(&mut sel.words, R64::X11, BASE + RW_OFF_FIXED + A64_STACK_LIMIT_OFF);
    sel.words.push(e::ldr64(R64::X11, R64::X11, 0));
    sel.words.push(e::mov_sp64(R64::X12));
    sel.words.push(e::cmp_reg64(R64::X12, R64::X11));
    let sk_ok = sel.site_label("sk_ok");
    sel.bcond(C64::Cs, &sk_ok); // x12 ≥ 界 → 通过（unsigned）
    sel.die_msg(tabs, MSG_STACK);
    sel.place(&sk_ok);
    if pid == 0 {
        // D316：MAIN 入口装 CurInfo（_start 直 bl MAIN、不经 bg_call；其余语言
        // 函数由 bg_call 切换）。die 帧名/锚表基自此可用；栈护栏 die 早于此
        // 一步——无元数据不印栈，属诚实边界。
        sel.load_ro(R64::X9, sel.info_items[pid]);
        load_addr(&mut sel.words, R64::X10, BASE + RW_OFF_FIXED + A64_CURINFO_OFF);
        sel.words.push(e::str64(R64::X9, R64::X10, 0));
    }
    // ---- argc/argsb 落槽（bg_call 置 x9/x10——须先于一切 x9/x10 使用——
    //      曾居 locals Null 初始化之后＝x9 被踩成 TAG_NULL〔本批排障⑩〕）----
    if p.nparams > 0 {
        sel.str_sp(R64::X9, argc_off);
        sel.str_sp(R64::X10, argsb_off);
    }
    // ---- 局部槽 空 起步（D075——VM mk_frame 同构；块级提升槽在声明行前可读。
    //      cell 帧＝全 Null cell 起步——8B CellObj* 槽，VM 同构）----
    for l in 0..nlocals {
        if cells {
            let off = frame - 16 * nregs - 8 * (l + 1);
            sel.words.push(e::movz64(R64::X0, 16, 0));
            sel.bl_rt(tabs.strnew);
            sel.str_sp(R64::X0, off);
            sel.words.push(e::str64(R64::Zr, R64::X0, 0)); // tag=空
            sel.words.push(e::str64(R64::Zr, R64::X0, 8)); // pay=0
        } else {
            let off = loc_off(l, nregs, frame);
            sel.words.push(e::movz64(R64::X9, TAG_NULL as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.words.push(e::movz64(R64::X9, 0, 0));
            sel.str_sp(R64::X9, off + 8);
        }
    }
    // ---- 跳转目标全集（Jump/JumpIfFalse/JumpIfTrue——x86 targets 同构；
    //      须先于参数分派——缺省块重发射要在块内放跳转标签）----
    let mut targets = std::collections::HashSet::new();
    for ins in &p.ins {
        match ins {
            Ins::Jump(t) | Ins::JumpIfFalse(_, t) | Ins::JumpIfTrue(_, t) | Ins::TryPush(t) => {
                targets.insert(*t);
            }
            Ins::LoopStep { body, exit, .. } => {
                targets.insert(*body);
                targets.insert(*exit);
            }
            _ => {}
        }
    }

    // ---- 参数分派（x86 序言同构）：逐参 argc>i ? 拷 [argsb−16i]→局部槽 :
    //      缺省块就地重发射 / die 缺少参数（D255-4——VM fill_defaults 同构）----
    for i in 0..p.nparams as i64 {
        let have = sel.site_label("pa_have");
        let next = sel.site_label("pa_next");
        sel.ldr_sp(R64::X9, argc_off);
        sel.words.push(e::cmp_imm64(R64::X9, i as u16));
        sel.bcond(C64::Hi, &have); // argc > i（曾 cmp i+1＝末参恒缺〔本批排障⑪〕）
        match p.default_ips.get(i as usize).copied().flatten() {
            Some(dip) => {
                // 缺省块真实边界：下一个缺省入口或 body_ip（表达式内部 Jump
                // 目标在块内不能当块尾——x86 同律；D101 前参可见＝前参槽已装）
                let end = p
                    .default_ips
                    .iter()
                    .skip(i as usize + 1)
                    .filter_map(|x| *x)
                    .next()
                    .map(|x| x as usize)
                    .unwrap_or(p.body_ip as usize);
                let mut blk_ret = false;
                emit_default_block_a64(
                    &mut *sel,
                    pid,
                    p,
                    dip as usize,
                    end,
                    &name,
                    fp,
                    frame,
                    nregs,
                    cellbase,
                    upbase,
                    cells,
                    tabs,
                    &targets,
                    &mut blk_ret,
                )?;
                sel.b(&next);
            }
            None => {
                let pname = p
                    .param_names
                    .get(i as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("第 {} 个参数", i + 1));
                sel.die_msg_kind(
                    tabs,
                    &format!("原生运行时：缺少参数：{pname}"),
                    A64RefKind::MixedLen,
                );
            }
        }
        sel.place(&have);
        // [argsb − 16i] → 局部槽 i（实参槽随寄存器编号降址——x86 同律；
        // argc/argsb 走帧槽＝缺省块内 Call 踩 x9/x10 无碍）。
        // cell 帧＝实参装新 cell（VM 装参同构——strnew 先行，argsb 址后装免疫踩）
        if cells {
            let coff = frame - 16 * nregs - 8 * (i + 1);
            sel.words.push(e::movz64(R64::X0, 16, 0));
            sel.bl_rt(tabs.strnew);
            sel.words.push(e::mov_reg64(R64::X11, R64::X0)); // cell
            sel.ldr_sp(R64::X10, argsb_off);
            if i > 0 {
                sel.words
                    .push(e::sub_imm64(R64::X10, R64::X10, (16 * i) as u16, false));
            }
            sel.words.push(e::ldr64(R64::X9, R64::X10, 0));
            sel.words.push(e::str64(R64::X9, R64::X11, 0));
            sel.words.push(e::ldr64(R64::X9, R64::X10, 8));
            sel.words.push(e::str64(R64::X9, R64::X11, 8));
            sel.str_sp(R64::X11, coff);
        } else {
            let off = loc_off(i, nregs, frame);
            sel.ldr_sp(R64::X10, argsb_off);
            if i > 0 {
                sel.words
                    .push(e::sub_imm64(R64::X10, R64::X10, (16 * i) as u16, false));
            }
            sel.words.push(e::ldr64(R64::X9, R64::X10, 0));
            sel.str_sp(R64::X9, off);
            sel.words.push(e::ldr64(R64::X9, R64::X10, 8));
            sel.str_sp(R64::X9, off + 8);
        }
        sel.place(&next);
    }

    let mut have_ret = false;
    for (ip, ins) in p.ins.iter().enumerate().skip(p.body_ip as usize) {
        if targets.contains(&(ip as u32)) {
            sel.place(&format!("L{pid}_{ip}"));
        }
        emit_ins_a64(
            &mut *sel,
            pid,
            ins,
            p,
            &name,
            fp,
            frame,
            nregs,
            cellbase,
            upbase,
            cells,
            tabs,
            &mut have_ret,
        )?;
    }
    sel.place(&format!("L{pid}_{}", p.ins.len()));
    if !have_ret {
        // 隐式 Ret 空（顶栈空 Val——x86 fn_end 同位）
        sel.words.push(e::movz64(R64::X0, TAG_NULL as u16, 0));
        sel.words.push(e::movz64(R64::X1, 0, 0));
        sel.words.push(e::add_imm64(R64::Sp, R64::X29, 0, false));
        sel.words.push(e::ldp64(
            R64::X29,
            R64::X30,
            R64::Sp,
            16,
            PairMode::Post,
        ));
        sel.words.push(e::ret());
    }
    // die_flt 共享臂（每 proto 尾一份——条跳只落本 proto 内，即时回填）
    sel.place("die_flt");
    sel.die_flt(tabs);
    Ok(())
}

/// 逐指令发射（x86 emit_ins 同位——体环与缺省块重发射共用；D255-4 抽取
/// 自 emit_proto 体环——行号面零变更，仅物理搬家）
#[allow(clippy::too_many_arguments)]
fn emit_ins_a64(
    sel: &mut Sel,
    pid: usize,
    ins: &Ins,
    p: &crate::bytecode::Proto,
    name: &str,
    fp: &FnProto,
    frame: i64,
    nregs: i64,
    cellbase: i64,
    upbase: i64,
    cells: bool,
    tabs: &RtTabs,
    have_ret: &mut bool,
) -> Result<(), String> {
    match ins {
        // **D315（原 D312 尝试）：行号落 CurLine 槽**（rw+120——与 x86 `DataSym::CurLine`（D064）语义同构：
        // 只在此处更新，诊断硬死出口单点读取；接住路径不读此槽）。
        // 发射三字：装槽址 → 装行号 → 写槽（x86 `cgen.rs` 同序）。
        Ins::Line(l, _c) => {
            // D316：锚记录（proto 内字节偏移——发射前记＝锚覆盖自本语句起；
            // x86 `metas[pid].anchors` 同构。语句锚数≪指令数）
            let rel = ((sel.words.len() - sel.proto_words[sel.cur_pid]) * 4) as u32;
            sel.anchors[sel.cur_pid].push((rel, *l));
            load_addr(&mut sel.words, R64::X9, BASE + RW_OFF_FIXED + A64_CURLINE_OFF);
            // 行号是 u32——`movz64` 只装 16 位（>65535 行会**静默截断**），
            // 故走 `load_addr`（MOVZ+MOVK 序列，全 64 位域）。x86 用 `mov_r_imm32`
            // 无此域限；此处须显式用宽形（D030「错误全显式不静默」同源）。
            load_addr(&mut sel.words, R64::X10, *l as u64);
            sel.words.push(e::str64(R64::X10, R64::X9, 0));
        }
        Ins::LoadConst(r, c) => {
            match &p.consts[*c as usize] {
                Const::Float(f) => {
                    // 位形直存（pay＝f64 to_bits——D255-1 浮点形·一）
                    let off = tag_off(*r, frame);
                    sel.words.push(e::movz64(R64::X9, TAG_FLT as u16, 0));
                    sel.str_sp(R64::X9, off);
                    load_addr(&mut sel.words, R64::X10, f.to_bits());
                    sel.str_sp(R64::X10, off + 8);
                }
                Const::Int(n) => {
                    let off = tag_off(*r, frame);
                    match n.to_i64() {
                        Some(v) => {
                            sel.words.push(e::movz64(R64::X9, TAG_INT as u16, 0));
                            sel.str_sp(R64::X9, off);
                            load_addr(&mut sel.words, R64::X10, v as u64);
                            sel.str_sp(R64::X10, off + 8);
                        }
                        None => {
                            // BIG 字面量（D255-2）：十进制串→rodata→bg_big_from_dec
                            let s = n.to_string();
                            let it = sel.ro_add(s.as_bytes());
                            sel.load_ro(R64::X0, it);
                            sel.movz_len(R64::X1, A64RefKind::LitLen, s.len());
                            sel.bl("bg_big_from_dec"); // x0 = BigObj*（norm 形）
                            sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
                            sel.str_sp(R64::X10, off);
                            sel.str_sp(R64::X0, off + 8);
                        }
                    }
                }
            }
        }
        Ins::LoadNull(r) => {
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, TAG_NULL as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.words.push(e::movz64(R64::X9, 0, 0));
            sel.str_sp(R64::X9, off + 8);
        }
        Ins::LoadBool(r, v) => {
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, TAG_BOOL as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.words
                .push(e::movz64(R64::X9, *v as u16, 0));
            sel.str_sp(R64::X9, off + 8);
        }
        Ins::Move(d, s) => copy16(sel, tag_off(*d, frame), tag_off(*s, frame)),
        Ins::LoadLocal(r, l) => {
            load_local_slot(sel, cells, nregs, frame, cellbase, tag_off(*r, frame), *l as i64)
        }
        Ins::StoreLocal(l, r) => {
            store_local_slot(sel, cells, nregs, frame, cellbase, tag_off(*r, frame), *l as i64)
        }
        Ins::LoadUpval(r, u) => {
            // up 槽＝CellObj*（顶锚定 upbase−8(u+1)——预写公式 frame 消去同源）
            // ——穿解引读 tag/pay（x86 同构）
            let uoff = upbase - 8 * ((*u as i64) + 1);
            let roff = tag_off(*r, frame);
            sel.ldr_sp(R64::X9, uoff);
            sel.words.push(e::ldr64(R64::X10, R64::X9, 0));
            sel.str_sp(R64::X10, roff);
            sel.words.push(e::ldr64(R64::X10, R64::X9, 8));
            sel.str_sp(R64::X10, roff + 8);
        }
        Ins::StoreUpval(u, r) => {
            let uoff = upbase - 8 * ((*u as i64) + 1);
            let roff = tag_off(*r, frame);
            sel.ldr_sp(R64::X9, uoff);
            sel.ldr_sp(R64::X10, roff);
            sel.words.push(e::str64(R64::X10, R64::X9, 0));
            sel.ldr_sp(R64::X10, roff + 8);
            sel.words.push(e::str64(R64::X10, R64::X9, 8));
        }
        Ins::LoadGlobal(r, g) => {
            global_guard(sel, *g, fp, tabs);
            // [x9] 全局槽 → 寄存器槽（x9＝guard 留下的槽址）
            copy16_g(sel, tag_off(*r, frame), false);
        }
        Ins::StoreGlobal(g, r) => {
            global_guard(sel, *g, fp, tabs);
            copy16_g(sel, tag_off(*r, frame), true);
        }
        Ins::DefGlobal(g, r) => {
            let gaddr = BASE + RW_OFF_FIXED + A64_GLOBALS_OFF + *g as u64 * 16;
            load_addr(&mut sel.words, R64::X9, gaddr);
            sel.words.push(e::ldr64(R64::X10, R64::X9, 0));
            sel.words.push(e::cmp_imm64(R64::X10, 0));
            let ok = sel.site_label("dg_ok");
            sel.bcond(C64::Eq, &ok);
            let gname =
                fp.globals.get(*g as usize).cloned().unwrap_or_else(|| "?".into());
            sel.die_msg_kind(
                tabs,
                &format!("原生运行时：{gname} 已定义，改值请写 {gname} = …"),
                A64RefKind::MixedLen,
            );
            sel.place(&ok);
            copy16_g(sel, tag_off(*r, frame), true);
        }
        Ins::Div(d, a, b) => emit_arith(sel, Arith::Div, *d, *a, *b, frame, tabs)?,
        Ins::IntDiv(d, a, b) => emit_intdiv_mod(sel, false, *d, *a, *b, frame, tabs),
        Ins::Mod(d, a, b) => emit_intdiv_mod(sel, true, *d, *a, *b, frame, tabs),
        Ins::Add(d, a, b) => emit_arith(sel, Arith::Add, *d, *a, *b, frame, tabs)?,
        Ins::Sub(d, a, b) => emit_arith(sel, Arith::Sub, *d, *a, *b, frame, tabs)?,
        Ins::Mul(d, a, b) => emit_arith(sel, Arith::Mul, *d, *a, *b, frame, tabs)?,
        Ins::Pow(d, a, b) => {
            // D302：bg_pow(x0=tagA, x1=payA, x2=tagB, x3=payB) → (x0,x1)
            let (od, oa, ob) =
                (tag_off(*d, frame), tag_off(*a, frame), tag_off(*b, frame));
            sel.ldr_sp(R64::X0, oa);
            sel.ldr_sp(R64::X1, oa + 8);
            sel.ldr_sp(R64::X2, ob);
            sel.ldr_sp(R64::X3, ob + 8);
            sel.bl("bg_pow");
            sel.str_sp(R64::X0, od);
            sel.str_sp(R64::X1, od + 8);
        }
        Ins::CmpEq(r, a, b) => emit_cmp64(sel, CmpK::Eq, *r, *a, *b, frame, tabs),
        Ins::CmpNe(r, a, b) => emit_cmp64(sel, CmpK::Ne, *r, *a, *b, frame, tabs),
        Ins::CmpLt(r, a, b) => emit_cmp64(sel, CmpK::Lt, *r, *a, *b, frame, tabs),
        Ins::CmpLe(r, a, b) => emit_cmp64(sel, CmpK::Le, *r, *a, *b, frame, tabs),
        Ins::CmpGt(r, a, b) => emit_cmp64(sel, CmpK::Gt, *r, *a, *b, frame, tabs),
        Ins::CmpGe(r, a, b) => emit_cmp64(sel, CmpK::Ge, *r, *a, *b, frame, tabs),
        Ins::Not(r, s) => {
            // 严格布尔（D025）：非 Bool → die_typ（MSG_NOT_T＋名(tag)——rt_die_typ）
            let (od, os) = (tag_off(*r, frame), tag_off(*s, frame));
            let nd = sel.site_label("not_die");
            let ndn = sel.site_label("not_done");
            sel.ldr_sp(R64::X9, os);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_BOOL as u16));
            sel.bcond(C64::Ne, &nd);
            sel.ldr_sp(R64::X10, os + 8);
            sel.words.push(e::movz64(R64::X11, 1, 0));
            sel.words.push(e::sub_reg64(R64::X10, R64::X11, R64::X10)); // 1−pay
            sel.words.push(e::movz64(R64::X11, TAG_BOOL as u16, 0));
            sel.str_sp(R64::X11, od);
            sel.str_sp(R64::X10, od + 8);
            sel.b(&ndn);
            sel.place(&nd);
            let it_nt = sel.ro_add_die(MSG_NOT_T.as_bytes());
            sel.load_ro(R64::X0, it_nt);
            sel.movz_len(R64::X1, A64RefKind::StaticLen, MSG_NOT_T.len());
            sel.words.push(e::mov_reg64(R64::X2, R64::X9));
            sel.bl_rt(tabs.dietyp);
            sel.place(&ndn);
        }
        Ins::Jump(t) => {
            sel.b(&format!("L{pid}_{t}"));
        }
        Ins::JumpIfFalse(r, t) => {
            emit_cond_jump(sel, false, *r, &format!("L{pid}_{t}"), frame, tabs)
        }
        Ins::JumpIfTrue(r, t) => {
            emit_cond_jump(sel, true, *r, &format!("L{pid}_{t}"), frame, tabs)
        }
        Ins::RangeChk(r) => {
            // 循环起止整数护栏（D205 审计）：tag∈{INT,BIG} 否则 die
            let off = tag_off(*r, frame);
            let ok = sel.site_label("rg_ok");
            sel.ldr_sp(R64::X9, off);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
            sel.bcond(C64::Eq, &ok);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
            sel.bcond(C64::Eq, &ok);
            sel.die_msg(tabs, "原生运行时：循环的起止必须是整数");
            sel.place(&ok);
        }
        Ins::LoopBindVar(l, r) => {
            // 每轮新绑定（D032）——cell 帧换新 cell（先前闭包持旧绑定）；
            // 平铺帧直拷
            if cells {
                let coff = cellbase - 8 * ((*l as i64) + 1);
                sel.words.push(e::movz64(R64::X0, 16, 0));
                sel.bl_rt(tabs.strnew);
                sel.words.push(e::mov_reg64(R64::X11, R64::X0)); // cell
                sel.ldr_sp(R64::X9, tag_off(*r, frame));
                sel.words.push(e::str64(R64::X9, R64::X11, 0));
                sel.ldr_sp(R64::X9, tag_off(*r, frame) + 8);
                sel.words.push(e::str64(R64::X9, R64::X11, 8));
                sel.str_sp(R64::X11, coff);
            } else {
                copy16(sel, loc_off(*l as i64, nregs, frame), tag_off(*r, frame));
            }
        }
        Ins::LoopStep { i, limit, body, exit } => {
            emit_loop_step(sel, *i, *limit, &format!("L{pid}_{body}"), &format!("L{pid}_{exit}"), frame, tabs);
        }
        Ins::FuseBin { op, dst, a, b, grow: _ } => {
            // grow＝x86 热延伸旗（D202）——A64 走 strcat 值等价面（热环挂账）
            emit_fuse(sel, *op, dst, a, b, frame, tabs, fp, p)?
        }
        Ins::BuildStr(r, slots) => {
            emit_build_str(sel, *r, slots, frame, tabs, p)
        }
        Ins::BuildArr(r, start, count) => {
            lea_slot(sel, R64::X1, tag_off(*start, frame), name, "BuildArr 源")?;
            sel.words.push(e::movz64(R64::X0, *count, 0));
            sel.bl_rt(tabs.arrnew); // x0 = ArrObj*
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, TAG_ARR as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.str_sp(R64::X0, off + 8);
        }
        Ins::BuildDict(r, start, count) => {
            lea_slot(sel, R64::X1, tag_off(*start, frame), name, "BuildDict 源")?;
            sel.words.push(e::movz64(R64::X0, *count, 0));
            sel.bl_rt(tabs.dictnew); // x0 = DictObj*
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, TAG_DICT as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.str_sp(R64::X0, off + 8);
        }
        Ins::IndexGet(r, tt, ii) => {
            lea_slot(sel, R64::X0, tag_off(*r, frame), name, "IndexGet dst")?;
            lea_slot(sel, R64::X1, tag_off(*tt, frame), name, "IndexGet 目标")?;
            lea_slot(sel, R64::X2, tag_off(*ii, frame), name, "IndexGet 下标")?;
            sel.bl_rt(tabs.indexget); // 写 dst 槽（rt 内直写）
        }
        Ins::IndexSet(tt, ii, vv) => {
            lea_slot(sel, R64::X0, tag_off(*tt, frame), name, "IndexSet 目标")?;
            lea_slot(sel, R64::X1, tag_off(*ii, frame), name, "IndexSet 下标")?;
            lea_slot(sel, R64::X2, tag_off(*vv, frame), name, "IndexSet 值")?;
            sel.bl_rt(tabs.indexset);
        }
        Ins::IterNew(it, sr) => {
            lea_slot(sel, R64::X0, tag_off(*sr, frame), name, "IterNew 源")?;
            sel.bl_rt(tabs.iternew); // x0 = IterObj*
            let off = tag_off(*it, frame);
            // 迭代器槽 TAG_NULL 暂存（不参与打印/比较——x86 同律）
            sel.words.push(e::movz64(R64::X9, TAG_NULL as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.str_sp(R64::X0, off + 8);
        }
        Ins::IterNext(it, cur, ok) => {
            sel.ldr_sp(R64::X0, tag_off(*it, frame) + 8);
            lea_slot(sel, R64::X1, tag_off(*cur, frame), name, "IterNext cur")?;
            lea_slot(sel, R64::X2, tag_off(*ok, frame), name, "IterNext ok")?;
            sel.bl_rt(tabs.iternext);
        }
        Ins::LoadBuiltin(r, nm) => {
            // 内置值：TAG_BUILTIN＋规范 ID（x86 同构——builtin_id 单源）
            let id = crate::native::runtime::builtin_id(nm).ok_or_else(|| {
                format!("{name}: 未实现内置：{nm}（注册表有而选择器缺臂）")
            })?;
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, 9, 0)); // TAG_BUILTIN
            sel.str_sp(R64::X9, off);
            sel.words.push(e::movz64(R64::X9, id as u16, 0));
            sel.str_sp(R64::X9, off + 8);
        }
        Ins::Closure(r, cpid, descs) => {
            // TAG_FN＋ClosureObj{info@0 nups@8 ups@16..}（A64 内部布局）；
            // ups[i]＝from_parent_local ? 本帧 cell 槽 : 本帧 up 槽
            //（x86 rt_closure_new＋就地填 ups 同构——D206 捕获集律）
            let off = tag_off(*r, frame);
            sel.load_ro(R64::X0, sel.info_item(*cpid as usize));
            sel.words.push(e::movz64(R64::X1, descs.len() as u16, 0)); // nups
            sel.bl("bg_closure_new"); // x0 = ClosureObj*
            sel.words.push(e::mov_reg64(R64::X11, R64::X0)); // obj
            for (i, d) in descs.iter().enumerate() {
                let src = if d.from_parent_local {
                    cellbase - 8 * ((d.index as i64) + 1)
                } else {
                    upbase - 8 * ((d.index as i64) + 1)
                };
                sel.ldr_sp(R64::X10, src);
                sel.words
                    .push(e::str64(R64::X10, R64::X11, 16 + 8 * i as i64));
            }
            sel.words.push(e::movz64(R64::X10, TAG_FN as u16, 0));
            sel.str_sp(R64::X10, off);
            sel.str_sp(R64::X11, off + 8);
        }
        Ins::Call(dst, cr, start, argc) => {
            // bg_call(x0=callee Val*, x1=实参基址, x2=argc, x3=dst 槽址)
            let cr_off = tag_off(*cr, frame);
            let st_off = tag_off(*start, frame);
            let d_off = tag_off(*dst, frame);
            // D257-1：三址全偏移域（lea_sp 两段 ADD）——幕三·甲 4095 守卫退役
            sel.lea_sp(R64::X0, cr_off); // Val 槽址（bg_call 读 tag/pay——x86 lea rdi 同位）
            sel.lea_sp(R64::X1, st_off);
            sel.words.push(e::movz64(R64::X2, *argc, 0));
            sel.lea_sp(R64::X3, d_off);
            sel.bl("bg_call"); // x0/x1 = (tag, pay)
            let ddo = tag_off(*dst, frame);
            sel.str_sp(R64::X0, ddo);
            sel.str_sp(R64::X1, ddo + 8);
        }
        Ins::HotReset => {
            // D202 热环失效哨——A64 面无热环（全通用路），值语义零影响＝no-op
        }
        Ins::Neg(r, s) => {
            // INT 规范快路（x86 checked_neg 同构——曾全走通用路产 BIG＝
            // 负字面量全变 BIG、下游 IntDiv/Mod 挂账臂连环误伤〔本批排障③〕）：
            // INT→MIN 升格（from_i64(MIN)→big_neg＝+2^63）／余 INT 直反；
            // BIG→bg_big_neg；FLT→die_flt；余→die_typ（MSG_NEG_T）
            let (od, os) = (tag_off(*r, frame), tag_off(*s, frame));
            let ng_flt = sel.site_label("ng_flt");
            let ng_big = sel.site_label("ng_big");
            let ng_die = sel.site_label("ng_die");
            let ng_min = sel.site_label("ng_min");
            let ng_done = sel.site_label("ng_done");
            sel.ldr_sp(R64::X9, os);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
            sel.bcond(C64::Eq, &ng_flt);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
            sel.bcond(C64::Eq, &ng_big);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
            sel.bcond(C64::Ne, &ng_die);
            sel.ldr_sp(R64::X10, os + 8);
            sel.words.push(e::movz64(R64::X11, 0, 0));
            sel.words.push(e::movk64(R64::X11, 0x8000, 3)); // MIN
            sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
            sel.bcond(C64::Eq, &ng_min);
            sel.words.push(e::sub_reg64(R64::X10, R64::Zr, R64::X10)); // 0−pay
            sel.words.push(e::movz64(R64::X11, TAG_INT as u16, 0));
            sel.str_sp(R64::X11, od);
            sel.str_sp(R64::X10, od + 8);
            sel.b(&ng_done);
            sel.place(&ng_min);
            sel.words.push(e::mov_reg64(R64::X0, R64::X10)); // MIN
            sel.bl("bg_from_i64"); // x0 = BIG(−2^63)
            sel.words.push(e::mov_reg64(R64::X19, R64::X0));
            sel.words.push(e::mov_reg64(R64::X0, R64::X19));
            sel.bl("bg_big_neg"); // x0 = +2^63 obj
            sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
            sel.str_sp(R64::X10, od);
            sel.str_sp(R64::X0, od + 8);
            sel.b(&ng_done);
            sel.place(&ng_big);
            sel.ldr_sp(R64::X0, os + 8);
            sel.bl("bg_big_neg");
            sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
            sel.str_sp(R64::X10, od);
            sel.str_sp(R64::X0, od + 8);
            sel.b(&ng_done);
            sel.place(&ng_flt);
            // FLT：翻符号位（x86 xor 2^63 同构——D255-1b 补：一元负浮点
            // 曾 die_flt＝-2.5 字面量面死）
            sel.ldr_sp(R64::X9, os + 8);
            sel.words.push(e::movz64(R64::X10, 0x8000, 3)); // 2^63
            sel.words.push(e::eor_reg64(R64::X9, R64::X9, R64::X10));
            sel.words.push(e::movz64(R64::X10, TAG_FLT as u16, 0));
            sel.str_sp(R64::X10, od);
            sel.str_sp(R64::X9, od + 8);
            sel.b(&ng_done);
            sel.place(&ng_die);
            let it_ng = sel.ro_add_die(MSG_NEG_T.as_bytes());
            sel.load_ro(R64::X0, it_ng);
            sel.movz_len(R64::X1, A64RefKind::StaticLen, MSG_NEG_T.len());
            sel.words.push(e::mov_reg64(R64::X2, R64::X9));
            sel.bl_rt(tabs.dietyp);
            sel.place(&ng_done);
        }
        Ins::PrintTop(r) => {
            let off = tag_off(*r, frame);
            // D257-1：全偏移域（ldr_sp 慢路径）——幕三 PrintTop 4095 守卫退役
            // tag 分派：BIG → bg_big_to_str＋write＋NL；FLT → bg_flt_to_buf
            // ＋write＋NL（sp 下探 144 草稿）；其余 → rt printval
            let pt_big = sel.site_label("pt_big");
            let pt_flt = sel.site_label("pt_flt");
            let pt_done = sel.site_label("pt_done");
            sel.ldr_sp(R64::X9, off);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
            sel.bcond(C64::Eq, &pt_big);
            sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
            sel.bcond(C64::Eq, &pt_flt);
            sel.lea_sp(R64::X0, off);
            sel.bl_rt(tabs.printval);
            sel.b(&pt_done);
            sel.place(&pt_flt);
            sel.ldr_sp(R64::X0, off + 8); // bits
            sel.words.push(e::sub_imm64(R64::Sp, R64::Sp, 768, false));
            sel.words.push(e::mov_sp64(R64::X1));
            sel.bl("bg_flt_to_buf"); // x0 = len
            sel.words.push(e::mov_reg64(R64::X2, R64::X0));
            sel.words.push(e::mov_sp64(R64::X1));
            sel.words.push(e::movz64(R64::X0, 1, 0)); // fd=1
            sel.bl_rt(tabs.write);
            sel.lea_sp(R64::Sp, 768);
            sel.load_ro(R64::X1, 1); // NL
            sel.words.push(e::movz64(R64::X0, 1, 0));
            sel.words.push(e::movz64(R64::X2, 1, 0));
            sel.bl_rt(tabs.write);
            sel.b(&pt_done);
            sel.place(&pt_big);
            sel.ldr_sp(R64::X0, off + 8);
            sel.bl("bg_big_to_str"); // x0 = StrObj*
            sel.words.push(e::ldr64(R64::X2, R64::X0, 8)); // len
            sel.words.push(e::add_imm64(R64::X1, R64::X0, 16, false)); // bytes
            sel.words.push(e::movz64(R64::X0, 1, 0)); // fd=1
            sel.bl_rt(tabs.write);
            sel.load_ro(R64::X1, 1); // NL
            sel.words.push(e::movz64(R64::X0, 1, 0));
            sel.words.push(e::movz64(R64::X2, 1, 0));
            sel.bl_rt(tabs.write);
            sel.place(&pt_done);
        }
        Ins::Ret(r) => {
            if pid == 0 {
                // 审计对齐（x86 同律）：main 帧 Ret 曾静默 exit 0——三后端同形 die
                sel.die_msg(tabs, "原生运行时：结果 不在函数内");
            } else {
                let off = tag_off(*r, frame);
                sel.ldr_sp(R64::X0, off);
                sel.ldr_sp(R64::X1, off + 8);
                sel.words.push(e::add_imm64(R64::Sp, R64::X29, 0, false)); // sp＝帧顶
                sel.words.push(e::ldp64(
                    R64::X29,
                    R64::X30,
                    R64::Sp,
                    16,
                    PairMode::Post,
                ));
                sel.words.push(e::ret());
            }
            *have_ret = true;
        }
        // ---- D257-2b：尝试族六臂（x86 M4c/D107 同律）----
        Ins::TryPush(t) => {
            // x0＝catch 绝对址（三字补钉）→ rt_try_push；catch 标签＝跳转目标全集同名
            // （L{pid}_{t}——targets 已含 TryPush，位标在主环 place）
            sel.load_label_addr(R64::X0, format!("L{pid}_{t}"));
            sel.bl_rt(tabs.trypush);
        }
        Ins::TryPop => {
            sel.bl_rt(tabs.trypop);
        }
        Ins::ErrLoad(r) => {
            // pending_err（rw 槽）→ rt_str_new → rt_memcpy → Val{STR}（x86 ErrLoad 同构；
            // x1/x2 跨 strnew 存活——其体只踩 x0/x9/x19/x30）
            sel.load_rw(R64::X9);
            sel.words.push(e::ldr64(R64::X2, R64::X9, 72)); // len
            sel.words.push(e::ldr64(R64::X1, R64::X9, 64)); // src
            sel.words.push(e::mov_reg64(R64::X0, R64::X2));
            sel.bl_rt(tabs.strnew); // x0＝bytes
            sel.bl_rt(tabs.memcpy); // 返 dst
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, TAG_STR as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.words.push(e::sub_imm64(R64::X9, R64::X0, 16, false));
            sel.str_sp(R64::X9, off + 8);
        }
        Ins::ErrCodeLoad(r) => {
            // [ErrCodeA/L]（rw 槽，slug 静态字节）→ 新 StrObj → Val{STR}（D107 双形态码面）
            sel.load_rw(R64::X9);
            sel.words.push(e::ldr64(R64::X2, R64::X9, 88)); // len
            sel.words.push(e::ldr64(R64::X1, R64::X9, 80)); // slug bytes
            sel.words.push(e::mov_reg64(R64::X0, R64::X2));
            sel.bl_rt(tabs.strnew);
            sel.bl_rt(tabs.memcpy);
            let off = tag_off(*r, frame);
            sel.words.push(e::movz64(R64::X9, TAG_STR as u16, 0));
            sel.str_sp(R64::X9, off);
            sel.words.push(e::sub_imm64(R64::X9, R64::X0, 16, false));
            sel.str_sp(R64::X9, off + 8);
        }
        Ins::ThrowDiag(r, code) => {
            // D107：内部诊断重抛——码随指令（slug 静态）；Val 址经 lea_sp（全偏移域）
            emit_load_code(sel, code);
            sel.lea_sp(R64::X0, tag_off(*r, frame));
            sel.bl("bg_throw");
        }
        Ins::Throw(r) => {
            // 用户 错：——码＝自定（D107）；接住跳 catch、未接住 die（均不返回）
            emit_load_code(sel, errcode::USER);
            sel.lea_sp(R64::X0, tag_off(*r, frame));
            sel.bl("bg_throw");
        }
    }
    Ok(())
}

/// 缺省块就地重发射：[ip, end) 内全部指令；只把「跳出本块」的终止 Jump 当
/// 块尾（表达式内部短跳目标 < end 照常发射）——x86 emit_default_block 同构；
/// VM fill_defaults 直接执行到该终止 Jump，两者边界一致（D255-4）。
#[allow(clippy::too_many_arguments)]
fn emit_default_block_a64(
    sel: &mut Sel,
    pid: usize,
    p: &crate::bytecode::Proto,
    ip: usize,
    end: usize,
    name: &str,
    fp: &FnProto,
    frame: i64,
    nregs: i64,
    cellbase: i64,
    upbase: i64,
    cells: bool,
    tabs: &RtTabs,
    targets: &std::collections::HashSet<u32>,
    have_ret: &mut bool,
) -> Result<(), String> {
    let mut cur = ip;
    while cur < end {
        match p.ins.get(cur) {
            Some(Ins::Jump(t)) if *t as usize >= end => break,
            Some(other) => {
                if targets.contains(&(cur as u32)) {
                    sel.place(&format!("L{pid}_{cur}"));
                }
                emit_ins_a64(
                    sel, pid, other, p, name, fp, frame, nregs, cellbase, upbase, cells, tabs,
                    have_ret,
                )?;
            }
            None => break,
        }
        cur += 1;
    }
    Ok(())
}

/// 操作数归一（reg = BigObj*）：INT→bg_from_i64；BIG→pay 直用；余者 die_flt。
/// 定形块内联（每次调用一份；join 标签即时回填）。
/// die_flt 站居 proto 尾——大函数可越 b.cond ±1 MiB，故走 bcond_far。
fn emit_operand(sel: &mut Sel, reg: R64, off: i64) {
    let (big_base, join_base) = match reg {
        R64::X19 => ("bg_op19_big", "bg_op19_join"),
        _ => ("bg_op20_big", "bg_op20_join"),
    };
    let big = sel.site_label(big_base);
    let join = sel.site_label(join_base);
    sel.ldr_sp(reg, off);
    sel.words.push(e::cmp_imm64(reg, TAG_BIG as u16));
    sel.bcond(C64::Eq, &big);
    sel.words.push(e::cmp_imm64(reg, TAG_INT as u16));
    sel.bcond_far(C64::Ne, "die_flt");
    sel.ldr_sp(R64::X0, off + 8);
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(reg, R64::X0));
    sel.b(&join);
    sel.place(&big);
    sel.ldr_sp(reg, off + 8);
    sel.place(&join);
}

fn emit_arith(
    sel: &mut Sel,
    k: Arith,
    d: u16,
    a: u16,
    b: u16,
    frame: i64,
    tabs: &RtTabs,
) -> Result<(), String> {
    emit_arith_slots(sel, k, tag_off(d, frame), tag_off(a, frame), tag_off(b, frame), tabs);
    Ok(())
}


// ==================== 幕三·甲 辅助（比较/条件/全局/融合/拼串） ====================

/// 16B Val 槽拷贝（sp 基槽→槽——Move/LoadLocal/StoreLocal 共形＝x86 copy16 同位）
fn copy16(sel: &mut Sel, dst: i64, src: i64) {
    sel.ldr_sp(R64::X9, src);
    sel.str_sp(R64::X9, dst);
    sel.ldr_sp(R64::X9, src + 8);
    sel.str_sp(R64::X9, dst + 8);
}

/// 16B Val 拷贝：全局槽（x9＝已装槽址）↔ sp 基槽（to_global=false＝全局→槽）
fn copy16_g(sel: &mut Sel, slot: i64, to_global: bool) {
    if to_global {
        sel.ldr_sp(R64::X10, slot);
        sel.words.push(e::str64(R64::X10, R64::X9, 0));
        sel.ldr_sp(R64::X10, slot + 8);
        sel.words.push(e::str64(R64::X10, R64::X9, 8));
    } else {
        sel.words.push(e::ldr64(R64::X10, R64::X9, 0));
        sel.str_sp(R64::X10, slot);
        sel.words.push(e::ldr64(R64::X10, R64::X9, 8));
        sel.str_sp(R64::X10, slot + 8);
    }
}

/// 平铺帧局部槽 tag 偏移（x86 loc_tag 同式——A64 正向：F−16(nregs+l+1)）
fn loc_off(l: i64, nregs: i64, frame: i64) -> i64 {
    frame - 16 * (nregs + l + 1)
}

/// FuseBin/BuildStr 暂存槽 i（locals 区之后——scr×3 常备）
fn scr_off(i: i64, nregs: i64, nlocals: i64, frame: i64) -> i64 {
    frame - 16 * (nregs + nlocals + i + 1)
}

/// FuseBin/BuildStr 暂存槽 i（cell 帧＝底部锚定 16+16i——argc/argsb 之上；
/// 平铺＝locals 区之后 scr×3 常备）
fn scr_slot(
    cells: bool,
    nups: i64,
    upbase: i64,
    i: i64,
    nregs: i64,
    nlocals: i64,
    frame: i64,
) -> i64 {
    if cells || nups > 0 {
        // 扩展帧：scr 在 ups 之下（padding 沉槽底）
        upbase - 8 * nups - 16 * (i + 1)
    } else {
        scr_off(i, nregs, nlocals, frame)
    }
}

/// 局部槽值 → 槽 dst（cell 帧穿 cell 解引——x86 load_local_slot 同构；
/// CellObj＝tag@0 pay@8 A64 内部布局）
fn load_local_slot(sel: &mut Sel, cells: bool, nregs: i64, frame: i64, cellbase: i64, dst: i64, l: i64) {
    if !cells {
        copy16(sel, dst, loc_off(l, nregs, frame));
    } else {
        let coff = cellbase - 8 * (l + 1);
        sel.ldr_sp(R64::X9, coff);
        sel.words.push(e::ldr64(R64::X10, R64::X9, 0));
        sel.str_sp(R64::X10, dst);
        sel.words.push(e::ldr64(R64::X10, R64::X9, 8));
        sel.str_sp(R64::X10, dst + 8);
    }
}

/// 槽 src 值 → 局部槽（cell 帧写穿——捕获方立见——x86 store_local_slot 同构）
fn store_local_slot(sel: &mut Sel, cells: bool, nregs: i64, frame: i64, cellbase: i64, src: i64, l: i64) {
    if !cells {
        copy16(sel, loc_off(l, nregs, frame), src);
    } else {
        let coff = cellbase - 8 * (l + 1);
        sel.ldr_sp(R64::X9, coff);
        sel.ldr_sp(R64::X10, src);
        sel.words.push(e::str64(R64::X10, R64::X9, 0));
        sel.ldr_sp(R64::X10, src + 8);
        sel.words.push(e::str64(R64::X10, R64::X9, 8));
    }
}

/// guard_defined（x86 同律）：[x9]（全局槽 tag）==0 → die「未定义的变量：名＋后缀」；
/// 通过时 x9 留槽址（copy16_g 直用）
fn global_guard(sel: &mut Sel, g: u16, fp: &FnProto, tabs: &RtTabs) {
    let gaddr = BASE + RW_OFF_FIXED + A64_GLOBALS_OFF + g as u64 * 16;
    load_addr(&mut sel.words, R64::X9, gaddr);
    sel.words.push(e::ldr64(R64::X10, R64::X9, 0));
    sel.words.push(e::cmp_imm64(R64::X10, 0));
    let ok = sel.site_label("gu_ok");
    sel.bcond(C64::Ne, &ok);
    let gname = fp.globals.get(g as usize).cloned().unwrap_or_else(|| "?".into());
    sel.die_msg_kind(
        tabs,
        &format!(
            "原生运行时：未定义的变量：{}{}",
            gname,
            crate::builtins::suggest_suffix(&gname)
        ),
        A64RefKind::MixedLen,
    );
    sel.place(&ok);
}

/// 比较种（CmpEq..CmpGe——x86 CmpK 同集）
#[derive(Clone, Copy)]
enum CmpK {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpK {
    /// 判定条件码（INT 载荷比较与 mag_cmp(−1/0/1) vs 0 两用——有符号语义）
    fn cc(self) -> C64 {
        match self {
            CmpK::Eq => C64::Eq,
            CmpK::Ne => C64::Ne,
            CmpK::Lt => C64::Lt,
            CmpK::Le => C64::Le,
            CmpK::Gt => C64::Gt,
            CmpK::Ge => C64::Ge,
        }
    }
    fn eq_like(self) -> bool {
        matches!(self, CmpK::Eq | CmpK::Ne)
    }
}

/// emit_cmp（A64 通用路——x86 emit_cmp 类型矩阵的 A64 面，D257-6 重写）：
/// **相等**：INT×INT／BOOL×BOOL／FN×FN／BUILTIN×BUILTIN 同类载荷直比；STR×STR
/// streq；{INT,BIG}×{INT,BIG} 带符号 big_cmp；INT×FLT 精确（截断往返＋域界）；
/// FLT×FLT fcmp（无序＝不等）；ARR/DICT 同类＝deep_eq 挂账 die；跨类恒不等。
/// **序**：INT 直比；{INT,BIG} 数值域；INT×FLT 精确（bg_cmp_i64_f64）；FLT×FLT；
/// STR 码点序（rt_strcmp——曾挂账）；BOOL/ARR/DICT「只能判相等」；余者 pair 对名。
/// **显式 die 面（不静默）**：BIG×FLT（精确混合序未入）、FLT×非数量（序）、
/// 浮点比较遇 NaN（值域保证不可达——防御面）。
fn emit_cmp64(
    sel: &mut Sel,
    k: CmpK,
    d: u16,
    a: u16,
    b: u16,
    frame: i64,
    tabs: &RtTabs,
) {
    let od = tag_off(d, frame);
    let (oa, ob) = (tag_off(a, frame), tag_off(b, frame));
    let eq_like = k.eq_like();
    let nul = sel.site_label("cp_nul");
    let flt = sel.site_label("cp_flt");
    let big = sel.site_label("cp_big");
    let join = sel.site_label("cp_join");
    let not_int = sel.site_label("cp_ni");
    let b_bool = sel.site_label("cp_bool");
    let b_str = sel.site_label("cp_str");
    let b_fn = sel.site_label("cp_fn");
    let b_bi = sel.site_label("cp_bi");
    let b_arr = sel.site_label("cp_arr");
    let b_dict = sel.site_label("cp_dict");
    let cross = sel.site_label("cp_cross");
    sel.ldr_sp(R64::X9, oa); // tagA
    sel.ldr_sp(R64::X10, ob); // tagB
    // —— 空 首查（D037：空 参与比较一律 die——相等亦 die）——
    sel.words.push(e::cmp_imm64(R64::X9, TAG_NULL as u16));
    sel.bcond(C64::Eq, &nul);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_NULL as u16));
    sel.bcond(C64::Eq, &nul);
    // —— INT×INT 快路（载荷直比；余类落通用链）——
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Ne, &not_int);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Ne, &not_int);
    sel.ldr_sp(R64::X11, oa + 8);
    sel.ldr_sp(R64::X12, ob + 8);
    sel.words.push(e::cmp_reg64(R64::X11, R64::X12));
    sel.words.push(e::cset64(R64::X10, k.cc()));
    sel.b(&join);
    sel.place(&not_int);
    // —— BIG 组合（先于 FLT：BIG×FLT 属显式 die 面，不许落 FLT 臂）——
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &big);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Eq, &big);
    // —— FLT 组合 ——
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &flt);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
    sel.bcond(C64::Eq, &flt);
    // —— 同类链（FN/BUILTIN 与 INT 分离——曾混类：长度==1 判真）——
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BOOL as u16));
    sel.bcond(C64::Eq, &b_bool);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_STR as u16));
    sel.bcond(C64::Eq, &b_str);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FN as u16));
    sel.bcond(C64::Eq, &b_fn);
    sel.words.push(e::cmp_imm64(R64::X9, 9)); // TAG_BUILTIN
    sel.bcond(C64::Eq, &b_bi);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_ARR as u16));
    sel.bcond(C64::Eq, &b_arr);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_DICT as u16));
    sel.bcond(C64::Eq, &b_dict);
    sel.b(&cross);
    // —— BOOL×BOOL（Eq/Ne 载荷直比；序→「真假值只能判相等」）——
    sel.place(&b_bool);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BOOL as u16));
    sel.bcond(C64::Ne, &cross);
    if eq_like {
        sel.ldr_sp(R64::X11, oa + 8);
        sel.ldr_sp(R64::X12, ob + 8);
        sel.words.push(e::cmp_reg64(R64::X11, R64::X12));
        sel.words.push(e::cset64(R64::X10, k.cc()));
        sel.b(&join);
    } else {
        sel.die_msg(tabs, MSG_BOOLEQ);
    }
    // —— STR×STR（Eq/Ne→streq；序→rt_strcmp 码点序）——
    sel.place(&b_str);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_STR as u16));
    sel.bcond(C64::Ne, &cross);
    sel.ldr_sp(R64::X0, oa + 8);
    sel.ldr_sp(R64::X1, ob + 8);
    if eq_like {
        sel.bl_rt(tabs.streq); // x0＝1 等／0 不等（真值方向与 cset 相反）
        if matches!(k, CmpK::Ne) {
            sel.words.push(e::movz64(R64::X11, 1, 0));
            sel.words.push(e::sub_reg64(R64::X10, R64::X11, R64::X0));
        } else {
            sel.words.push(e::mov_reg64(R64::X10, R64::X0));
        }
    } else {
        sel.bl_rt(tabs.strcmp); // x0＝−1/0/1
        sel.words.push(e::cmp_imm64(R64::X0, 0));
        sel.words.push(e::cset64(R64::X10, k.cc()));
    }
    sel.b(&join);
    // —— FN×FN（Eq/Ne 同一性；序→对名 die——VM「函数 与 函数 不能比大小」）——
    sel.place(&b_fn);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FN as u16));
    sel.bcond(C64::Ne, &cross);
    if eq_like {
        sel.ldr_sp(R64::X11, oa + 8);
        sel.ldr_sp(R64::X12, ob + 8);
        sel.words.push(e::cmp_reg64(R64::X11, R64::X12));
        sel.words.push(e::cset64(R64::X10, k.cc()));
        sel.b(&join);
    } else {
        bg_die_pair_call(sel, PAIR_CMP_A, R64::X9, R64::X10, PAIR_CMP_B, "不可比");
    }
    // —— BUILTIN×BUILTIN（Eq/Ne 号同一性；序→对名 die）——
    sel.place(&b_bi);
    sel.words.push(e::cmp_imm64(R64::X10, 9));
    sel.bcond(C64::Ne, &cross);
    if eq_like {
        sel.ldr_sp(R64::X11, oa + 8);
        sel.ldr_sp(R64::X12, ob + 8);
        sel.words.push(e::cmp_reg64(R64::X11, R64::X12));
        sel.words.push(e::cset64(R64::X10, k.cc()));
        sel.b(&join);
    } else {
        bg_die_pair_call(sel, PAIR_CMP_A, R64::X9, R64::X10, PAIR_CMP_B, "不可比");
    }
    // —— ARR×ARR／DICT×DICT（eq＝deep_eq（D290 接 L_DEEQ，与断言等同源）；
    //    序＝「只能判相等」x86 同文）——
    sel.place(&b_arr);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_ARR as u16));
    sel.bcond(C64::Ne, &cross);
    if eq_like {
        // D290：容器判等接运行时深等（x86 rt_deep_eq 同判——同 tag 容器递归、
        // 已访对链防环、深度 1000）；曾 die「后续批」，致 A64 的 断言等 通过而
        // `==` 必死（手册「与 == 同语义」自相矛盾）
        sel.lea_sp(R64::X0, oa);
        sel.lea_sp(R64::X1, ob);
        sel.bl_rt(tabs.deeq); // x0=0/1
        sel.words.push(e::cmp_imm64(R64::X0, 1));
        sel.words.push(e::cset64(R64::X10, k.cc()));
        sel.b(&join);
    } else {
        sel.die_msg(tabs, MSG_ARR_CMP);
    }
    sel.place(&b_dict);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_DICT as u16));
    sel.bcond(C64::Ne, &cross);
    if eq_like {
        sel.lea_sp(R64::X0, oa);
        sel.lea_sp(R64::X1, ob);
        sel.bl_rt(tabs.deeq); // x0=0/1
        sel.words.push(e::cmp_imm64(R64::X0, 1));
        sel.words.push(e::cset64(R64::X10, k.cc()));
        sel.b(&join);
    } else {
        sel.die_msg(tabs, MSG_DICT_CMP);
    }
    // —— 跨类（Eq:0/Ne:1「与余类恒不等」；序→pair 对名 die）——
    sel.place(&cross);
    if eq_like {
        if matches!(k, CmpK::Eq) {
            sel.words.push(e::movz64(R64::X10, 0, 0));
        } else {
            sel.words.push(e::movz64(R64::X10, 1, 0));
        }
    } else {
        bg_die_pair_call(sel, PAIR_CMP_A, R64::X9, R64::X10, PAIR_CMP_B, "不可比");
    }
    sel.b(&join);
    // —— BIG 域：两侧须 ∈{INT,BIG}；FLT→精确混合面显式 die；余→跨类/对名 ——
    let b_gnum = sel.site_label("cp_gnum");
    let b_gok = sel.site_label("cp_gok");
    let b_gbad = sel.site_label("cp_gbad");
    sel.place(&big);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &b_gbad);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
    sel.bcond(C64::Eq, &b_gbad);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_gnum);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Ne, &cross);
    sel.place(&b_gnum);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_gok);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Ne, &cross);
    sel.place(&b_gok);
    emit_operand(sel, R64::X19, oa);
    emit_operand(sel, R64::X20, ob);
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_big_cmp"); // 带符号（异号直判＋同号幅值＋同负翻转）
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, k.cc()));
    sel.b(&join);
    sel.place(&b_gbad);
    // D301：BIG×FLT 精确混合面——接运行时 L_STC_BFF（与排序 L_STC 同一实现：
    // 整值且 |f| ≥ 2^52 经 L_RN_BF 构造后 big_cmp；|f| < 2^52 截断整数比较＋
    // 小数定序）。序语义＝VM partial_cmp().unwrap_or(Equal)（NaN→0）；
    // 相等面另按 ops::eq 的 int_eq_f64：非有限（NaN/±inf）恒不等——±inf 的
    // bff 序已非零，仅 NaN 的 0 需覆写为 1（否则 `==` 会假真）。
    let b_ga = sel.site_label("cp_ga");
    let b_gdone = sel.site_label("cp_gd");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &b_ga);
    // a=BIG、b=FLT：x0=BigObj*、x1=位形
    sel.ldr_sp(R64::X0, oa + 8);
    sel.ldr_sp(R64::X1, ob + 8);
    if eq_like {
        let chk = sel.site_label("cp_gc");
        let aft = sel.site_label("cp_ge");
        sel.words.push(e::ubfx64(R64::X11, R64::X1, 52, 11));
        sel.words.push(e::cmp_imm64(R64::X11, 0x7FF));
        sel.bcond(C64::Ne, &chk);
        sel.words.push(e::lsl64(R64::X11, R64::X1, 12));
        sel.cbz(R64::X11, &chk); // 尾数 0 → ±inf（序已非零）
        sel.words.push(e::movz64(R64::X0, 1, 0)); // NaN → 恒不等
        sel.b(&aft);
        sel.place(&chk);
        sel.bl_rt(tabs.bff);
        sel.place(&aft);
    } else {
        sel.bl_rt(tabs.bff);
    }
    sel.b(&b_gdone);
    // a=FLT、b=BIG：交换取序后取反
    sel.place(&b_ga);
    sel.ldr_sp(R64::X0, ob + 8);
    sel.ldr_sp(R64::X1, oa + 8);
    if eq_like {
        let chk = sel.site_label("cp_gc");
        let aft = sel.site_label("cp_ge");
        sel.words.push(e::ubfx64(R64::X11, R64::X1, 52, 11));
        sel.words.push(e::cmp_imm64(R64::X11, 0x7FF));
        sel.bcond(C64::Ne, &chk);
        sel.words.push(e::lsl64(R64::X11, R64::X1, 12));
        sel.cbz(R64::X11, &chk);
        sel.words.push(e::movz64(R64::X0, 1, 0));
        sel.b(&aft);
        sel.place(&chk);
        sel.bl_rt(tabs.bff);
        sel.place(&aft);
    } else {
        sel.bl_rt(tabs.bff);
    }
    sel.words.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    sel.place(&b_gdone);
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, k.cc()));
    sel.b(&join);
    // —— NULL（D037 实证：空 参与比较一律 die）——
    sel.place(&nul);
    sel.die_msg(tabs, MSG_NULLEQ);
    // —— FLT 域：{FLT,FLT} fcmp；FLT×INT 精确（bg_cmp_i64_f64）；余显式面 ——
    let f_ff = sel.site_label("cp_fff");
    let f_bad = sel.site_label("cp_fbad");
    let f_nan = sel.site_label("cp_fnan");
    sel.place(&flt);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &f_ff);
    // a≠FLT（则 b=FLT）：须 a=INT，否则非数量
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Ne, &f_bad);
    sel.ldr_sp(R64::X0, oa + 8); // 整值
    sel.ldr_sp(R64::X10, ob + 8); // 浮点侧位形
    sel.words.push(e::fmov_d_gpr(0, R64::X10));
    sel.bl("bg_cmp_i64_f64"); // x0=−1/0/1（精确）
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, k.cc()));
    sel.b(&join);
    sel.place(&f_ff);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
    let f_fi = sel.site_label("cp_ffi");
    sel.bcond(C64::Ne, &f_fi);
    // 双 FLT：fcmp（无序＝NaN：相等判假；序＝显式 die）
    sel.ldr_sp(R64::X9, oa + 8);
    sel.words.push(e::fmov_d_gpr(0, R64::X9));
    sel.ldr_sp(R64::X10, ob + 8);
    sel.words.push(e::fmov_d_gpr(1, R64::X10));
    sel.words.push(e::fcmp_d(0, 1));
    sel.bcond(C64::Vs, &f_nan); // 无序
    sel.words.push(e::cset64(R64::X10, k.cc()));
    sel.b(&join);
    sel.place(&f_fi);
    // a=FLT b=非 FLT：INT→精确（x86 cf_ai 同判：−cmp(b, a)）；余→显式面
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Ne, &f_bad);
    sel.ldr_sp(R64::X0, ob + 8); // 整值
    sel.ldr_sp(R64::X9, oa + 8);
    sel.words.push(e::fmov_d_gpr(0, R64::X9));
    sel.bl("bg_cmp_i64_f64");
    sel.words.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0)); // −cmp(b,a)
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, k.cc()));
    sel.b(&join);
    sel.place(&f_nan);
    if eq_like {
        // D290：Eq→0／Ne→1（VM Ne=!eq；x86 ce_ff 置 0 后尾部 Ne 翻转）——
        // 曾 Eq/Ne 一律 0，A64 的 `1.5 != NaN` 静默得假（NaN 可达时错值）
        sel.words.push(e::movz64(
            R64::X10,
            if matches!(k, CmpK::Ne) { 1 } else { 0 },
            0,
        ));
    } else {
        sel.die_msg(tabs, "原生运行时：浮点比较遇到非数（NaN）");
    }
    sel.b(&join);
    sel.place(&f_bad);
    if eq_like {
        // D290：Eq→0／Ne→1（与上方 cross 臂同律；曾一律 0——`1.5 != 【x】`
        // 在 A64 静默得假，VM/x86 得真）
        sel.words.push(e::movz64(
            R64::X10,
            if matches!(k, CmpK::Ne) { 1 } else { 0 },
            0,
        ));
        sel.b(&join);
    } else {
        bg_die_pair_call(sel, PAIR_CMP_A, R64::X9, R64::X10, PAIR_CMP_B, "不可比");
    }
    // —— 存 BOOL ——
    sel.place(&join);
    sel.words.push(e::movz64(R64::X11, TAG_BOOL as u16, 0));
    sel.str_sp(R64::X11, od);
    sel.str_sp(R64::X10, od + 8);
}

/// bg_die_pair 调用（x0=pre, x1=prelen, x2=tagA, x3=tagB, x4=suf, x5=suflen——
/// 「pre＋名(A)＋『 与 』＋名(B)＋suf」→ die；x86 rt_die_pair 同构选择器侧件）
fn bg_die_pair_call(sel: &mut Sel, pre: &str, tag_a: R64, tag_b: R64, suf: &str, slug: &str) {
    let it_pre = sel.ro_add(pre.as_bytes());
    let it_suf = sel.ro_add(suf.as_bytes());
    sel.load_ro(R64::X0, it_pre);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, pre.len());
    if tag_a != R64::X2 {
        sel.words.push(e::mov_reg64(R64::X2, tag_a));
    }
    if tag_b != R64::X3 {
        sel.words.push(e::mov_reg64(R64::X3, tag_b));
    }
    sel.load_ro(R64::X4, it_suf);
    sel.movz_len(R64::X5, A64RefKind::StaticLen, suf.len());
    emit_load_code(sel, slug);
    sel.bl("bg_die_pair");
}

/// 条件跳转（JumpIfFalse/JumpIfTrue——tag 非 BOOL → bg_die_suf「条件…（得到 X）——…」；
/// pay==0（False 形）/≠0（True 形）→ 跳目标）
fn emit_cond_jump(
    sel: &mut Sel,
    on_true: bool,
    r: u16,
    target: &str,
    frame: i64,
    _tabs: &RtTabs,
) {
    let off = tag_off(r, frame);
    let die = sel.site_label("jd");
    sel.ldr_sp(R64::X9, off);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BOOL as u16));
    sel.bcond(C64::Ne, &die);
    sel.ldr_sp(R64::X10, off + 8);
    // D297：块级条件跳目标（if/loop 尾）可跨 >1 MiB 体——恒走长形。
    if on_true {
        sel.cbnz_far(R64::X10, target);
    } else {
        sel.cbz_far(R64::X10, target);
    }
    let jdn = sel.site_label("jdn");
    sel.b(&jdn);
    sel.place(&die);
    let it_a = sel.ro_add_die(MSG_COND_A.as_bytes());
    let it_b = sel.ro_add(MSG_COND_B.as_bytes());
    sel.load_ro(R64::X0, it_a);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, MSG_COND_A.len());
    if R64::X9 != R64::X2 {
        sel.words.push(e::mov_reg64(R64::X2, R64::X9)); // tag
    }
    sel.load_ro(R64::X3, it_b);
    sel.movz_len(R64::X4, A64RefKind::StaticLen, MSG_COND_B.len());
    sel.bl("bg_die_suf");
    sel.place(&jdn);
}

/// FuseBin 源装载（Reg/Global〔守卫〕/Local→scr 槽）
#[allow(clippy::too_many_arguments)]
fn load_fuse_src(
    sel: &mut Sel,
    src: &crate::bytecode::FuseSrc,
    s: i64,
    fp: &FnProto,
    tabs: &RtTabs,
    nregs: i64,
    cellbase: i64,
    cells: bool,
    frame: i64,
) {
    match src {
        crate::bytecode::FuseSrc::Reg(r) => copy16(sel, s, tag_off(*r, frame)),
        crate::bytecode::FuseSrc::Global(g) => {
            global_guard(sel, *g, fp, tabs);
            copy16_g(sel, s, false);
        }
        crate::bytecode::FuseSrc::Local(l) => {
            load_local_slot(sel, cells, nregs, frame, cellbase, s, *l as i64)
        }
    }
    let _ = tabs;
}

/// FuseBin（v3a 超指令——x = x op y 脱糖同形）：装源→scr0/scr1→分派→写回。
/// 分派（x86 emit_bin 同域诚实子集）：Add 文字×文字→strcat〔grow 值等价——
/// 热延伸面挂账〕；FLT→die_flt；{INT,BIG}→通用路（BIG 归一——小结果非规范
/// INT 形＝值等价债）；余→pair 对名 die（Add「+ 不能连接 X 与 Y——…」、
/// Sub/Mul「… 只能用于数（X 与 Y）」）
#[allow(clippy::too_many_arguments)] // 转录形——参序＝x86 emit_bin 调用面同构
fn emit_fuse(
    sel: &mut Sel,
    op: crate::ast::BinOp,
    dst: &crate::bytecode::FuseDst,
    a: &crate::bytecode::FuseSrc,
    b: &crate::bytecode::FuseSrc,
    frame: i64,
    tabs: &RtTabs,
    fp: &FnProto,
    p: &crate::bytecode::Proto,
) -> Result<(), String> {
    let name = p.name.as_deref().unwrap_or("主");
    let k = match op {
        crate::ast::BinOp::Add => Some(Arith::Add),
        crate::ast::BinOp::Sub => Some(Arith::Sub),
        crate::ast::BinOp::Mul => Some(Arith::Mul),
        crate::ast::BinOp::Div => Some(Arith::Div),
        crate::ast::BinOp::IntDiv | crate::ast::BinOp::Mod | crate::ast::BinOp::Pow => None,
        _ => return Err(format!("{name}: A64 FuseBin {op:?} 未入幕三·甲（Pow——后续批）")),
    };
    let nregs = p.nregs as i64;
    let nlocals = p.nlocals as i64;
    let cells = p.uses_cells;
    let nups_l = sel.cur_nups;
    let lb = if cells { 8 * (p.nlocals as i64) } else { 16 * (p.nlocals as i64) };
    let ub = frame - 16 * nregs - lb;
    let s0 = scr_slot(cells, nups_l, ub, 0, nregs, nlocals, frame);
    let s1 = scr_slot(cells, nups_l, ub, 1, nregs, nlocals, frame);
    let cellbase_f = ub + lb;
    load_fuse_src(sel, a, s0, fp, tabs, nregs, cellbase_f, cells, frame);
    load_fuse_src(sel, b, s1, fp, tabs, nregs, cellbase_f, cells, frame);
    match k {
        Some(k) => emit_arith_slots(sel, k, s0, s0, s1, tabs),
        None if op == crate::ast::BinOp::Pow => {
            // D302：^= 与 Ins::Pow 同一 bg_pow 主体（两架构同源）
            sel.ldr_sp(R64::X0, s0);
            sel.ldr_sp(R64::X1, s0 + 8);
            sel.ldr_sp(R64::X2, s1);
            sel.ldr_sp(R64::X3, s1 + 8);
            sel.bl("bg_pow");
            sel.str_sp(R64::X0, s0);
            sel.str_sp(R64::X1, s0 + 8);
        }
        None => emit_intdiv_mod_slots(sel, op == crate::ast::BinOp::Mod, s0, s0, s1, tabs),
    }
    // —— 写回（全局守卫/局部——x86 同序）——
    match dst {
        crate::bytecode::FuseDst::Global(g) => {
            global_guard(sel, *g, fp, tabs);
            copy16_g(sel, s0, true);
        }
        crate::bytecode::FuseDst::Local(l) => {
            store_local_slot(sel, cells, nregs, frame, cellbase_f, s0, *l as i64)
        }
    }
    Ok(())
}

/// 数值槽 → f64（d 寄存器）：FLT 位形直搬／INT scvtf／BIG 走 bg_big_to_f64 升格
/// （x0=BigObj* → x0=f64 位形；域外 die MSG_TOOF64——VM ops::big_to_f64 同判同文）；
/// 非数 → 跳 bpair（对名 die——标签由调用方在 bpair 站点以栈槽重装）。
///
/// 标签恒以栈槽为唯一事实源：每次入本件先 `ldr x9,[off]`——bg_big_to_f64 踩
/// x9–x17（a 侧升格后 b 侧若沿用旧 x10 必读到残值 ⇒ 曾误落 pair；D259 同律）。
/// keep＝true：调用前把 d0 位形存 d3、调用后取回——bg_big_to_f64 踩 d0/d1/d2
/// （x86 num_to_xmm 的 xmm3 keep 同律）；x17 只作位形摆渡，不跨调用。
/// x9 在 INT/FLT 两臂兼作载荷暂存（bpair 站点重装标签，故无碍）。
fn emit_f64_slot(sel: &mut Sel, off: i64, d: u32, keep: bool, bpair: &str, base: &str) {
    let b_flt = sel.site_label(&format!("{base}f"));
    let b_int = sel.site_label(&format!("{base}i"));
    let b_end = sel.site_label(&format!("{base}e"));
    sel.ldr_sp(R64::X9, off); // tag
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &b_flt);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_int);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Ne, bpair);
    // —— BIG：升格 ——
    if keep {
        sel.words.push(e::fmov_gpr_d(R64::X17, 0));
        sel.words.push(e::fmov_d_gpr(3, R64::X17));
    }
    sel.ldr_sp(R64::X0, off + 8);
    sel.bl("bg_big_to_f64");
    sel.words.push(e::fmov_d_gpr(d, R64::X0));
    if keep {
        sel.words.push(e::fmov_gpr_d(R64::X17, 3));
        sel.words.push(e::fmov_d_gpr(0, R64::X17));
    }
    sel.b(&b_end);
    // —— INT：scvtf ——
    sel.place(&b_int);
    sel.ldr_sp(R64::X9, off + 8);
    sel.words.push(e::scvtf_d(d, R64::X9));
    sel.b(&b_end);
    // —— FLT：位形直搬 ——
    sel.place(&b_flt);
    sel.ldr_sp(R64::X9, off + 8);
    sel.words.push(e::fmov_d_gpr(d, R64::X9));
    sel.place(&b_end);
}

/// 通用路算术（槽位版——Add/Sub/Mul 归一 → bg_big_* → TAG_BIG）
fn emit_arith_slots(sel: &mut Sel, k: Arith, od: i64, oa: i64, ob: i64, tabs: &RtTabs) {
    // x86 emit_bin 同域完整分派：Add 文字×文字→strcat；FLT→die_flt（浮点批）；
    // INT×INT→checked 快路（溢出→BIG 通用路——INT 规范形）；BIG 域→通用路；
    // 余→pair 对名 die。tag 驻 x11／值驻 x10（曾单寄存器互踩——本批排障④）
    let bstr = sel.site_label("ar_str");
    let bint = sel.site_label("ar_int");
    let bbig = sel.site_label("ar_big");
    let bpair = sel.site_label("ar_pair");
    let done = sel.site_label("ar_done");
    let b_a2 = sel.site_label("ar_a2");
    let b_store = sel.site_label("ar_store");
    let b_fop = sel.site_label("ar_fop");
    sel.ldr_sp(R64::X9, oa); // tagA
    sel.ldr_sp(R64::X10, ob); // tagB
    let b_fchk = sel.site_label("ar_fchk");
    if matches!(k, Arith::Add) {
        // a=STR：b=STR→cat；b≠STR→pair（文字混排——含 FLT，x86 同判）；
        // a 非 STR：FLT 检查（曾误入 b-STR 分支＝INT 直落 die_flt〔本批排障⑤〕）
        sel.words.push(e::cmp_imm64(R64::X9, TAG_STR as u16));
        sel.bcond(C64::Eq, &bstr);
        sel.b(&b_fchk);
        sel.place(&bstr);
        sel.words.push(e::cmp_imm64(R64::X10, TAG_STR as u16));
        // b 非 STR → 对名（文字混排——含 FLT，x86 同判）；双 STR 直落 strcat。
        // 曾 bcond(Eq, &bstr)＝bstr 已 place（上一字）→等号回跳 cmp 自身＝
        // 「cmp x10,#3; b.eq .-4」死环〔D255-4 排障①——Q031 前缀+名字＝该路
        // 首个活体，既往拼串围栏全走 BuildStr/模板槽未及〕
        sel.bcond(C64::Ne, &bpair);
        sel.ldr_sp(R64::X0, oa + 8);
        sel.ldr_sp(R64::X1, ob + 8);
        sel.bl_rt(tabs.strcat);
        sel.words.push(e::movz64(R64::X11, TAG_STR as u16, 0));
        sel.words.push(e::mov_reg64(R64::X10, R64::X0));
        sel.b(&b_store);
    }
    sel.place(&b_fchk);
    // FLT 参与（D255-1 浮点形·一）：双方 ∈{INT,FLT} → FP 路（INT 侧 scvtf）；
    // BIG×FLT＝混合升格挂账 die_flt；Div 恒 FP 路（真除 PEP 238——INT×INT 亦浮点）
    let b_fp = sel.site_label("ar_fp");
    if matches!(k, Arith::Div) {
        // 除数零哨（x86 div0_chk_val 同律）：a 为数值（INT/FLT/BIG）才查 b 为零——
        // a 非数值则跳过（VM 走类型错，不得先死除零）。b 三形：INT 0／FLT ±0.0
        // （掩符号位后为零——曾只查 INT，1/0.0 落 fdiv 得 inf 再被「浮点结果溢出」误报）／
        // BIG n==0（D306 补——曾漏，BIG 除数零落 pair 误报类型不符）
        let b_dzgo = sel.site_label("ar_dzgo");
        let b_dzskip = sel.site_label("ar_dzskip");
        sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
        sel.bcond(C64::Eq, &b_dzgo);
        sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
        sel.bcond(C64::Eq, &b_dzgo);
        sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
        sel.bcond(C64::Ne, &b_dzskip);
        sel.place(&b_dzgo);
        let b_dz = sel.site_label("ar_div0");
        sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
        sel.bcond(C64::Ne, &b_dz);
        sel.ldr_sp(R64::X11, ob + 8);
        sel.words.push(e::cmp_imm64(R64::X11, 0));
        let b_dz2 = sel.site_label("ar_div0ok");
        sel.bcond(C64::Ne, &b_dz2);
        sel.die_msg(tabs, "原生运行时：除以零");
        sel.place(&b_dz2);
        sel.b(&b_dzskip);
        let b_dzf = sel.site_label("ar_div0f");
        sel.place(&b_dz);
        sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
        sel.bcond(C64::Ne, &b_dzf);
        sel.ldr_sp(R64::X11, ob + 8);
        sel.words.push(e::lsl64(R64::X11, R64::X11, 1)); // 丢符号位
        sel.cbnz(R64::X11, &b_dzskip);
        sel.die_msg(tabs, "原生运行时：除以零");
        sel.place(&b_dzf);
        sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
        sel.bcond(C64::Ne, &b_dzskip);
        sel.ldr_sp(R64::X11, ob + 8);
        sel.words.push(e::ldr64(R64::X11, R64::X11, 8)); // n（BIG_N=8）
        sel.cbnz(R64::X11, &b_dzskip);
        sel.die_msg(tabs, "原生运行时：除以零");
        sel.place(&b_dzskip);
        sel.b(&b_fp);
    } else {
        sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
        sel.bcond(C64::Eq, &b_fp);
        sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
        sel.bcond(C64::Eq, &b_fp);
    }
    // a 判别：INT→查 b；BIG→查 b 后入通用路；余→pair
    // （D306：a=BIG 曾直落 bbig 不查 b——BIG+文字/真假值 把 STR 载荷当 BigObj* 送
    //  bg_big_add ⇒ emit_operand 落 die_flt「浮点算术未入幕二」误导；VM 判对名）
    let b_abig = sel.site_label("ar_abig");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_a2);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &b_abig);
    sel.b(&bpair);
    sel.place(&b_a2);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Eq, &bint);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Eq, &bbig);
    sel.b(&bpair);
    sel.place(&b_abig);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Eq, &bbig);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Eq, &bbig);
    sel.b(&bpair);
    // —— INT×INT checked 快路（x86 bn_int 同构——溢出→BIG 升格汇流）——
    sel.place(&bint);
    sel.ldr_sp(R64::X11, oa + 8);
    sel.ldr_sp(R64::X12, ob + 8);
    match k {
        Arith::Add => {
            sel.words.push(e::adds64(R64::X10, R64::X11, R64::X12));
            sel.bcond(C64::Vs, &bbig);
        }
        Arith::Sub => {
            sel.words.push(e::subs64(R64::X10, R64::X11, R64::X12));
            sel.bcond(C64::Vs, &bbig);
        }
        Arith::Mul => {
            sel.words.push(e::mul64(R64::X10, R64::X11, R64::X12));
            sel.words.push(e::smulh64(R64::X16, R64::X11, R64::X12));
            sel.words.push(e::asr64(R64::X17, R64::X10, 63)); // 积符号复制
            sel.words.push(e::cmp_reg64(R64::X16, R64::X17));
            sel.bcond(C64::Ne, &bbig);
        }
        Arith::Div => {
            sel.b(&bbig) // 恒不至（Div 路由前置 FP 路）——防御性汇流
        }
    }
    sel.words.push(e::movz64(R64::X11, TAG_INT as u16, 0));
    sel.b(&b_store);
    // —— BIG 域（归一→通用路——INT 溢出亦汇此；store 前值驻 x10）——
    sel.place(&bbig);
    emit_operand(sel, R64::X19, oa);
    emit_operand(sel, R64::X20, ob);
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    match k {
        Arith::Add => sel.bl("bg_big_add"),
        Arith::Sub => sel.bl("bg_big_sub"),
        Arith::Mul => sel.bl("bg_big_mul"),
        Arith::Div => sel.bl("bg_big_mul"), // 恒不至（Div 路由 FP 路）——防御占位
    }
    sel.words.push(e::movz64(R64::X11, TAG_BIG as u16, 0));
    sel.words.push(e::mov_reg64(R64::X10, R64::X0));
    sel.place(&b_store);
    sel.str_sp(R64::X11, od);
    sel.str_sp(R64::X10, od + 8);
    sel.b(&done);
    // —— FP 路（位形→V 栈→算→位形回；INT 侧 scvtf；BIG 侧 bg_big_to_f64 升格
    //     （D306——VM (Int,Float)/(Float,Int) 臂 big_to_f64 同源，域外 die MSG_TOOF64）；
    //     inf 哨 die MSG_FLTOVF）——
    sel.place(&b_fp);
    let b_dv = if matches!(k, Arith::Div) {
        // D395：双方皆整数（INT/BIG）→ bg_div_exact（按精确商半偶舍入）；小整数快路——
        // 双方 INT 且 |值| ≤ 2^53 时走下方 FP 路（两端可被 f64 精确表示，IEEE 除法即
        // 正确舍入）。曾恒「先各自转 f64 再相除」（双舍入）：`9007199254740993 / 3`
        // 得 3002399751580330.5（应 …331）。任一 FLT 或非数走原路（混合整浮 Python
        // 亦先转浮点；非数由 bg_f64_slot 的 pair 诊断）。
        let dv_done = sel.site_label("ar_dv");
        let dv_flt = sel.site_label("ar_dvflt");
        let dv_ex = sel.site_label("ar_dvex");
        let a_small = sel.site_label("ar_dva");
        let a_pos = sel.site_label("ar_dvap");
        let b_pos = sel.site_label("ar_dvbp");
        sel.ldr_sp(R64::X9, oa); // a tag（栈槽为唯一事实源）
        sel.ldr_sp(R64::X10, ob); // b tag
        let chk_b = sel.site_label("ar_dvb");
        let b_small = sel.site_label("ar_dvi");
        sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
        sel.bcond(C64::Eq, &a_small);
        sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
        sel.bcond(C64::Ne, &dv_flt); // a 非整数 → 原路
        sel.b(&chk_b); // a=BIG → 再判 b
        sel.place(&a_small);
        sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
        sel.bcond(C64::Eq, &b_small); // 双方 INT → 小整数判定
        sel.place(&chk_b);
        sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
        sel.bcond(C64::Eq, &dv_ex); // b=INT → 精确路
        sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
        sel.bcond(C64::Ne, &dv_flt); // b 非整数 → 原路
        sel.b(&dv_ex); // b=BIG → 精确路
        sel.place(&b_small);
        sel.ldr_sp(R64::X11, oa + 8);
        sel.ldr_sp(R64::X12, ob + 8);
        sel.words.push(e::cmp_imm64(R64::X11, 0));
        sel.bcond(C64::Ge, &a_pos);
        sel.words.push(e::sub_reg64(R64::X11, R64::Zr, R64::X11)); // MIN 幅值回绕成 2^63——恒出快路
        sel.place(&a_pos);
        sel.words.push(e::cmp_imm64(R64::X12, 0));
        sel.bcond(C64::Ge, &b_pos);
        sel.words.push(e::sub_reg64(R64::X12, R64::Zr, R64::X12));
        sel.place(&b_pos);
        flt_cst(sel, R64::X13, (1u64 << 53) + 1);
        sel.words.push(e::cmp_reg64(R64::X11, R64::X13));
        sel.bcond(C64::Cs, &dv_ex);
        sel.words.push(e::cmp_reg64(R64::X12, R64::X13));
        sel.bcond(C64::Cs, &dv_ex);
        sel.b(&dv_flt);
        sel.place(&dv_ex);
        sel.ldr_sp(R64::X0, oa + 8);
        sel.words.push(e::mov_reg64(R64::X1, R64::X9));
        sel.ldr_sp(R64::X2, ob + 8);
        sel.words.push(e::mov_reg64(R64::X3, R64::X10));
        sel.bl("bg_div_exact");
        sel.words.push(e::mov_reg64(R64::X9, R64::X0)); // 位形回
        sel.b(&dv_done);
        sel.place(&dv_flt);
        Some(dv_done)
    } else {
        None
    };
    emit_f64_slot(sel, oa, 0, false, &bpair, "ar_fa");
    emit_f64_slot(sel, ob, 1, true, &bpair, "ar_fb");
    sel.place(&b_fop);
    match k {
        Arith::Add => sel.words.push(e::fadd_d(0, 0, 1)),
        Arith::Sub => sel.words.push(e::fsub_d(0, 0, 1)),
        Arith::Mul => sel.words.push(e::fmul_d(0, 0, 1)),
        Arith::Div => sel.words.push(e::fdiv_d(0, 0, 1)),
    }
    sel.words.push(e::fmov_gpr_d(R64::X9, 0)); // 位形回
    if let Some(dv) = b_dv {
        sel.place(&dv);
    }
    // 非有限哨（x86 flt_chk_inf 同律：shl 1＋shr 53 取指数场——±inf 与 NaN 全收；
    // 曾只比 +inf 高半，−inf 漏网）
    sel.words.push(e::lsl64(R64::X11, R64::X9, 1));
    sel.words.push(e::lsr64(R64::X11, R64::X11, 53));
    sel.words.push(e::movz64(R64::X10, 0x7FF, 0));
    sel.words.push(e::cmp_reg64(R64::X11, R64::X10));
    let b_fok = sel.site_label("ar_fok");
    sel.bcond(C64::Ne, &b_fok);
    sel.die_msg(tabs, "原生运行时：浮点结果溢出");
    sel.place(&b_fok);
    sel.words.push(e::movz64(R64::X11, TAG_FLT as u16, 0));
    sel.str_sp(R64::X11, od);
    sel.str_sp(R64::X9, od + 8);
    sel.b(&done);
    sel.place(&bpair);
    // 标签以栈槽为唯一事实源（FP 路曾把 x9/x10 踩成载荷位形 → 对名误报「函数/文字」；
    // D259 同律：跨调用/跨载荷装载后重装）
    sel.ldr_sp(R64::X9, oa);
    sel.ldr_sp(R64::X10, ob);
    let (pre, suf) = match k {
        Arith::Add => (PAIR_ADD_A, PAIR_ADD_B),
        Arith::Sub => (PAIR_SUB_A, "）"),
        Arith::Mul => (PAIR_MUL_A, "）"),
        Arith::Div => (PAIR_DIV_A, "）"),
    };
    bg_die_pair_call(sel, pre, R64::X9, R64::X10, suf, "类型不符");
    sel.place(&done);
}

/// BuildStr（拼串——x86 build_str 同构）：单 Lit → 静态 StrObj（rc/len/bytes
/// 16B 头入 rodata，零分配）；多段 → bg_val_to_str 现量 → strnew → 逐段 memcpy。
/// x28＝累计/游标（被调保存——跨 bl 同律；x86 r11 落槽的 A64 同位）
fn emit_build_str(
    sel: &mut Sel,
    r: u16,
    slots: &[crate::bytecode::StrSlot],
    frame: i64,
    tabs: &RtTabs,
    p: &crate::bytecode::Proto,
) {
    let nregs = p.nregs as i64;
    let nlocals = p.nlocals as i64;
    let od = tag_off(r, frame);
    if slots.len() == 1 {
        if let crate::bytecode::StrSlot::Lit(s) = &slots[0] {
            let it = sel.ro_add_lit(s);
            sel.load_ro(R64::X10, it);
            sel.words.push(e::movz64(R64::X9, TAG_STR as u16, 0));
            sel.str_sp(R64::X9, od);
            sel.str_sp(R64::X10, od + 8);
            return;
        }
    }
    let nu_b = sel.cur_nups;
    let lb_b = if p.uses_cells { 8 * (p.nlocals as i64) } else { 16 * (p.nlocals as i64) };
    let ub_b = frame - 16 * (p.nregs as i64) - lb_b;
    let keep = scr_slot(p.uses_cells, nu_b, ub_b, 2, nregs, nlocals, frame) + 8; // pay 半格（x86 keep 同位）
    sel.words.push(e::movz64(R64::X28, 0, 0)); // total
    for s in slots {
        match s {
            crate::bytecode::StrSlot::Lit(lit) => {
                sel.movz_len(R64::X9, A64RefKind::LitLen, lit.len());
                sel.words.push(e::add_reg64(R64::X28, R64::X28, R64::X9));
            }
            crate::bytecode::StrSlot::Reg(sr) => {
                sel.str_sp(R64::X28, keep);
                emit_val_to_str_call(sel, *sr, frame);
                sel.ldr_sp(R64::X28, keep);
                sel.words.push(e::ldr64(R64::X9, R64::X0, 8)); // len
                sel.words.push(e::add_reg64(R64::X28, R64::X28, R64::X9));
            }
        }
    }
    sel.words.push(e::mov_reg64(R64::X0, R64::X28));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::movz64(R64::X9, TAG_STR as u16, 0));
    sel.str_sp(R64::X9, od);
    sel.words.push(e::sub_imm64(R64::X9, R64::X0, 16, false));
    sel.str_sp(R64::X9, od + 8); // obj＝bytes−16
    sel.words.push(e::mov_reg64(R64::X28, R64::X0)); // 游标＝bytes（strnew 返 data
    // 起点——曾 +16〔x86 的 add 16 系从 obj 折回 bytes，A64 直用返回值〕）
    for s in slots {
        match s {
            crate::bytecode::StrSlot::Lit(lit) => {
                let it = sel.ro_add_lit(lit);
                sel.load_ro(R64::X1, it); // Lit 头址（data＝头＋16）
                sel.words.push(e::add_imm64(R64::X1, R64::X1, 16, false));
                sel.words.push(e::mov_reg64(R64::X0, R64::X28));
                sel.movz_len(R64::X2, A64RefKind::LitLen, lit.len());
                sel.bl_rt(tabs.memcpy);
                sel.words
                    .push(e::add_imm64(R64::X28, R64::X28, lit.len() as u16, false));
            }
            crate::bytecode::StrSlot::Reg(sr) => {
                emit_val_to_str_call(sel, *sr, frame); // x0=StrObj*
                sel.words.push(e::ldr64(R64::X2, R64::X0, 8)); // len
                sel.words.push(e::mov_reg64(R64::X26, R64::X2)); // len 驻 x26（memcpy 踩 x0/x1/x2/x9/x10——曾读回 x0＝dst 踩游标）
                sel.words.push(e::add_imm64(R64::X1, R64::X0, 16, false)); // src
                sel.words.push(e::mov_reg64(R64::X0, R64::X28)); // dst=游标
                sel.bl_rt(tabs.memcpy);
                sel.words.push(e::add_reg64(R64::X28, R64::X28, R64::X26));
            }
        }
    }
    let _ = tabs;
}

/// Val → StrObj* 调用（bg_val_to_str——槽址经 add x0,sp,#off 传参）
fn emit_val_to_str_call(sel: &mut Sel, r: u16, frame: i64) {
    let off = tag_off(r, frame);
    sel.lea_sp(R64::X0, off);
    sel.bl("bg_val_to_str");
}

/// D107 装码（发射器集中——[ErrCodeA/L] ← slug 静态字节址/长；x86 emit_code 同律：
/// 只碰 x9/x10/x11 草稿，Throw/ThrowDiag 站点即死或入 catch；slug 走 ro 裸字节项）
fn emit_load_code(sel: &mut Sel, slug: &str) {
    let it = sel.ro_add_kind(slug.as_bytes(), A64RoKind::Slug);
    sel.load_ro(R64::X10, it);
    sel.load_rw(R64::X9);
    sel.words.push(e::str64(R64::X10, R64::X9, 80)); // ErrCodeA
    sel.movz_len(R64::X11, A64RefKind::SlugLen, slug.len());
    sel.words.push(e::str64(R64::X11, R64::X9, 88)); // ErrCodeL
}

/// 整除/取余（x86 emit_bin BinK::IntDiv/Mod 的 INT×INT 域诚实子集）：
/// div0 → die MSG_DIV0；MIN÷−1 → 升格（//＝2^63 BIG——from_i64(MAX)+1 组装；
/// %＝0）；普通 → sdiv+msub＋Guido floor 调整（余非零且与除数异号 → // 减一、
/// % 加除数）。BIG 参与＝bg_big_divmod 真值调用（D255-3b 挂账清偿）；FLT＝die_flt。
fn emit_intdiv_mod(
    sel: &mut Sel,
    is_mod: bool,
    d: u16,
    a: u16,
    b: u16,
    frame: i64,
    tabs: &RtTabs,
) {
    emit_intdiv_mod_slots(sel, is_mod, tag_off(d, frame), tag_off(a, frame), tag_off(b, frame), tabs);
}

/// 槽位版整除/取余：普通指令与 FuseBin 共用同一发射主体，避免两条路径语义漂移。
/// FLT 参与（D306）走 FP 路：数值闸 → 除零三形 → 双方转 f64（BIG 升格）→
/// //＝真除取 floor（bg_flt_floor＋inf 哨）、%＝bg_fmod（floored fmod）。
fn emit_intdiv_mod_slots(sel: &mut Sel, is_mod: bool, od: i64, oa: i64, ob: i64, tabs: &RtTabs) {
    let bflt = sel.site_label("id_flt");
    let bpair = sel.site_label("id_pair");
    let bbig = sel.site_label("id_big");
    let bnum = sel.site_label("id_num");
    let done = sel.site_label("id_done");
    sel.ldr_sp(R64::X9, oa);
    sel.ldr_sp(R64::X10, ob);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &bflt);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
    sel.bcond(C64::Eq, &bflt);
    // 双侧 tag 判别（曾只查 b＝(BIG,INT) 溜进 INT 路把 obj 指针当被除数——本批排障②）
    let b_aint = sel.site_label("id_aint");
    let b_abig = sel.site_label("id_abig");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_aint);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &b_abig);
    sel.b(&bpair);
    sel.place(&b_aint);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Eq, &bnum);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Eq, &bbig);
    sel.b(&bpair);
    sel.place(&b_abig);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Eq, &bbig);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Eq, &bbig);
    sel.b(&bpair);
    sel.place(&bnum);
    // —— INT×INT ——
    sel.ldr_sp(R64::X11, oa + 8); // a pay
    sel.ldr_sp(R64::X12, ob + 8); // b pay
    sel.words.push(e::cmp_imm64(R64::X12, 0));
    let bguard = sel.site_label("id_guard");
    sel.bcond(C64::Ne, &bguard);
    sel.die_msg(tabs, "原生运行时：除以零");
    sel.place(&bguard);
    // MIN÷−1 → 升格（A64 sdiv 不陷但值错——x86 语义＝精确 2^63）
    // −1＝movz 0xFFFF（hw0——movz 全清零语义，曾 movz 1 残 hw0=0x0001）＋movk×3
    sel.words.push(e::movz64(R64::X13, 0xFFFF, 0));
    sel.words.push(e::movk64(R64::X13, 0xFFFF, 1));
    sel.words.push(e::movk64(R64::X13, 0xFFFF, 2));
    sel.words.push(e::movk64(R64::X13, 0xFFFF, 3)); // x13 = 0xFFFFFFFFFFFFFFFF = −1
    sel.words.push(e::cmp_reg64(R64::X12, R64::X13));
    let bnorm = sel.site_label("id_norm");
    let badj = sel.site_label("id_adj_in");
    sel.bcond(C64::Ne, &bnorm); // 非 ÷−1 → 正常路（曾误 &badj＝跳进 Guido 段——x14 残值减一印垃圾）
    sel.words.push(e::movz64(R64::X14, 0, 0));
    sel.words.push(e::movk64(R64::X14, 0x8000, 3)); // x14 = MIN
    sel.words.push(e::cmp_reg64(R64::X11, R64::X14));
    sel.bcond(C64::Ne, &bnorm);
    // MIN÷−1：//＝2^63（BIG：from_i64(MAX)+1）；%＝0（INT）
    if is_mod {
        sel.words.push(e::movz64(R64::X10, TAG_INT as u16, 0));
        sel.str_sp(R64::X10, od);
        sel.words.push(e::movz64(R64::X10, 0, 0));
        sel.str_sp(R64::X10, od + 8);
    } else {
        sel.words.push(e::movz64(R64::X0, 0xFFFF, 0)); // MAX hw0（movz 全清零——曾 0 残 0x0000）
        sel.words.push(e::movk64(R64::X0, 0xFFFF, 1));
        sel.words.push(e::movk64(R64::X0, 0xFFFF, 2));
        sel.words.push(e::movk64(R64::X0, 0x7FFF, 3)); // x0 = i64::MAX
        sel.bl("bg_from_i64"); // x0 = BIG(MAX)
        sel.words.push(e::mov_reg64(R64::X19, R64::X0));
        sel.words.push(e::movz64(R64::X0, 1, 0));
        sel.bl("bg_from_i64"); // x0 = BIG(1)
        sel.words.push(e::mov_reg64(R64::X1, R64::X0));
        sel.words.push(e::mov_reg64(R64::X0, R64::X19));
        sel.bl("bg_big_add"); // x0 = 2^63 obj
        sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
        sel.str_sp(R64::X10, od);
        sel.str_sp(R64::X0, od + 8);
    }
    sel.b(&done);
    // —— 普通：sdiv＋msub＋Guido floor 调整 ——
    sel.place(&bnorm);
    sel.words.push(e::sdiv64(R64::X14, R64::X11, R64::X12)); // 商
    sel.words.push(e::msub64(R64::X15, R64::X14, R64::X12, R64::X11)); // 余
    sel.words.push(e::cmp_imm64(R64::X15, 0));
    let badj_out = sel.site_label("id_adj_out");
    sel.bcond(C64::Eq, &badj_out);
    sel.words.push(e::eor_reg64(R64::X16, R64::X15, R64::X12)); // 余^除数——符号位同 1 即异号
    sel.words.push(e::cmp_imm64(R64::X16, 0));
    sel.bcond(C64::Lt, &badj); // 余^除数 <0 ⇔ 异号
    sel.b(&badj_out);
    sel.place(&badj);
    if is_mod {
        sel.words.push(e::add_reg64(R64::X15, R64::X15, R64::X12)); // % 加除数
    } else {
        sel.words.push(e::movz64(R64::X13, 1, 0));
        sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X13)); // // 减一
    }
    sel.place(&badj_out);
    sel.words.push(e::movz64(R64::X10, TAG_INT as u16, 0));
    sel.str_sp(R64::X10, od);
    if is_mod {
        sel.str_sp(R64::X15, od + 8);
    } else {
        sel.str_sp(R64::X14, od + 8);
    }
    sel.b(&done);
    // —— BIG 参与（bg_big_divmod 真值调用——D255-3b 挂账清偿：商/余双返，
    //     floor 已调；div0 die 内置——x86 rt_big_divmod 臂同构）／FLT／对名 ——
    sel.place(&bbig);
    // 归一：INT → from_i64（分派已保证双侧 ∈{INT,BIG}——非数走 bpair 不经此）
    let av_big = sel.site_label("idv_abig");
    let av_join = sel.site_label("idv_ajoin");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &av_big);
    sel.ldr_sp(R64::X0, oa + 8);
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.b(&av_join);
    sel.place(&av_big);
    sel.ldr_sp(R64::X19, oa + 8);
    sel.place(&av_join);
    // b 的 tag 原驻 x10；若 a 是 INT，上一段 bg_from_i64 会经 bump 把 x10 踩成
    // 堆地址（rt_bump_alloc 用 x9/x10/x11）——再拿它判 b 是否 BIG 必假，于是把
    // BIG 对象指针当整数二次升格。D259 后 qemu 活体：INT % BIG 得垃圾除数。
    // 标签以栈槽为唯一事实源，跨调用后重装（不另占被调保存寄存器）。
    sel.ldr_sp(R64::X10, ob);
    let bv_big = sel.site_label("idv_bbig");
    let bv_join = sel.site_label("idv_bjoin");
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Eq, &bv_big);
    sel.ldr_sp(R64::X0, ob + 8);
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X20, R64::X0));
    sel.b(&bv_join);
    sel.place(&bv_big);
    sel.ldr_sp(R64::X20, ob + 8);
    sel.place(&bv_join);
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_big_divmod"); // x0=商 obj x1=余 obj
    sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
    sel.str_sp(R64::X10, od);
    let res = if is_mod { R64::X1 } else { R64::X0 };
    sel.str_sp(res, od + 8);
    sel.b(&done);
    // —— FLT 参与（D306：VM IntDiv|Mod 的 (Float,Float)/(Int,Float)/(Float,Int) 三臂
    //     ——数值闸 → 除零三形 → 双方转 f64（BIG 走 bg_big_to_f64）→ // 取 floor、
    //     % 走 bg_fmod；非数 → 对名 die）——
    sel.place(&bflt);
    let b_fnum = sel.site_label("id_fnum");
    let b_fnum2 = sel.site_label("id_fnum2");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, &b_fnum);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_fnum);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Ne, &bpair);
    sel.place(&b_fnum);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
    sel.bcond(C64::Eq, &b_fnum2);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_fnum2);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Ne, &bpair);
    sel.place(&b_fnum2);
    // 除零哨（VM 各数值臂首查 y 为零——先于被除数转换）：INT 0／FLT ±0.0／BIG n==0
    let b_dz = sel.site_label("id_fdiv0");
    let b_dzskip = sel.site_label("id_fdzskip");
    sel.words.push(e::cmp_imm64(R64::X10, TAG_INT as u16));
    sel.bcond(C64::Ne, &b_dz);
    sel.ldr_sp(R64::X11, ob + 8);
    sel.words.push(e::cmp_imm64(R64::X11, 0));
    let b_dz2 = sel.site_label("id_fdiv0ok");
    sel.bcond(C64::Ne, &b_dz2);
    sel.die_msg(tabs, "原生运行时：除以零");
    sel.place(&b_dz2);
    sel.b(&b_dzskip);
    let b_dzf = sel.site_label("id_fdiv0f");
    sel.place(&b_dz);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_FLT as u16));
    sel.bcond(C64::Ne, &b_dzf);
    sel.ldr_sp(R64::X11, ob + 8);
    sel.words.push(e::lsl64(R64::X11, R64::X11, 1)); // 丢符号位
    sel.cbnz(R64::X11, &b_dzskip);
    sel.die_msg(tabs, "原生运行时：除以零");
    sel.place(&b_dzf);
    sel.words.push(e::cmp_imm64(R64::X10, TAG_BIG as u16));
    sel.bcond(C64::Ne, &b_dzskip);
    sel.ldr_sp(R64::X11, ob + 8);
    sel.words.push(e::ldr64(R64::X11, R64::X11, 8)); // n（BIG_N=8）
    sel.cbnz(R64::X11, &b_dzskip);
    sel.die_msg(tabs, "原生运行时：除以零");
    sel.place(&b_dzskip);
    // 双方转 f64（b 侧保 d0——bg_big_to_f64 踩 d0/d1/d2；标签逐件从栈槽重装）
    emit_f64_slot(sel, oa, 0, false, &bpair, "id_fa");
    emit_f64_slot(sel, ob, 1, true, &bpair, "id_fb");
    if is_mod {
        // % → bg_fmod（floored fmod 位形；数学有界恒不溢——x86 同判不设 inf 哨）
        sel.words.push(e::fmov_gpr_d(R64::X0, 0));
        sel.words.push(e::fmov_gpr_d(R64::X1, 1));
        sel.bl("bg_fmod");
        sel.words.push(e::fmov_d_gpr(0, R64::X0));
    } else {
        // // → bg_floordiv（D394：CPython _float_div_mod 同构——fmod→商→floor→半格
        // 吸附；曾「真除后取 floor」致 1.0 // 0.1 得 10）；inf 哨（VM chk——商上溢）
        sel.words.push(e::fmov_gpr_d(R64::X0, 0));
        sel.words.push(e::fmov_gpr_d(R64::X1, 1));
        sel.bl("bg_floordiv");
        sel.words.push(e::fmov_d_gpr(0, R64::X0));
        sel.words.push(e::fmov_gpr_d(R64::X9, 0));
        sel.words.push(e::lsl64(R64::X11, R64::X9, 1));
        sel.words.push(e::lsr64(R64::X11, R64::X11, 53));
        sel.words.push(e::movz64(R64::X10, 0x7FF, 0));
        sel.words.push(e::cmp_reg64(R64::X11, R64::X10));
        let b_finf = sel.site_label("id_finf");
        sel.bcond(C64::Ne, &b_finf);
        sel.die_msg(tabs, MSG_FLTOVF);
        sel.place(&b_finf);
    }
    sel.words.push(e::fmov_gpr_d(R64::X9, 0));
    sel.words.push(e::movz64(R64::X11, TAG_FLT as u16, 0));
    sel.str_sp(R64::X11, od);
    sel.str_sp(R64::X9, od + 8);
    sel.b(&done);
    sel.place(&bpair);
    // 标签以栈槽为唯一事实源（FP 路把 x9/x10 踩成载荷位形——D259 同律重装）
    sel.ldr_sp(R64::X9, oa);
    sel.ldr_sp(R64::X10, ob);
    bg_die_pair_call(sel, PAIR_IDIV_A, R64::X9, R64::X10, "）", "类型不符");
    sel.place(&done);
}

/// LoopStep（v3a 循环尾超指令——x86 Ins::LoopStep 同域诚实子集）：步进（INT
/// checked＋1〔溢出 → from_i64(MAX)+1 升格 BIG〕／BIG→from_i64(1)+big_add）→
/// 比界（INT×INT 直比 le；任一 BIG→归一 mag_cmp；FLT 界＝die_flt 浮点批挂账）
/// → body/exit。步进值驻 x19/x20（被调保存——bg 族保 x19-x28）。
fn emit_loop_step(
    sel: &mut Sel,
    i: u16,
    limit: u16,
    body: &str,
    exit: &str,
    frame: i64,
    tabs: &RtTabs,
) {
    let (io, lo) = (tag_off(i, frame), tag_off(limit, frame));
    let b_big = sel.site_label("ls_big");
    let b_lim = sel.site_label("ls_lim");
    let b_cmpbig = sel.site_label("ls_cmpbig");
    // 浮点界两分（i INT vs i BIG）——x86 rt_cmp_i64_f64／rt_cmp_big_f64 同判
    let b_flt_int = sel.site_label("ls_flti");
    let b_flt_big = sel.site_label("ls_fltb");
    let b_typ = sel.site_label("ls_typ");
    let b_prom = sel.site_label("ls_prom");
    let b_lim_int = sel.site_label("ls_limint");
    let b_lim_big = sel.site_label("ls_limbig");
    sel.ldr_sp(R64::X9, io); // tag_i
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Ne, &b_big);
    // —— INT 步进：+1 checked ——
    sel.ldr_sp(R64::X10, io + 8);
    sel.words.push(e::movz64(R64::X11, 1, 0));
    sel.words.push(e::adds64(R64::X10, R64::X10, R64::X11));
    sel.bcond(C64::Vs, &b_prom);
    sel.str_sp(R64::X10, io + 8); // i pay 更新（tag 恒 INT）
    sel.words.push(e::mov_reg64(R64::X20, R64::X10)); // 步进值（INT）
    let b_iint = sel.site_label("ls_iint");
    sel.b(&b_iint);
    // —— 溢出升格：x10＝回绕 MIN → 还原 MAX → from_i64 → +1 ——
    sel.place(&b_prom);
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X11)); // MAX
    sel.words.push(e::mov_reg64(R64::X0, R64::X10));
    sel.bl("bg_from_i64"); // x0 = BIG(MAX)
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.bl("bg_from_i64"); // x0 = BIG(1)
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.bl("bg_big_add"); // x0 = 2^63 obj
    sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
    sel.str_sp(R64::X10, io);
    sel.str_sp(R64::X0, io + 8);
    sel.words.push(e::mov_reg64(R64::X20, R64::X0)); // 步进值（BIG obj）
    sel.b(&b_cmpbig);
    // —— BIG 步进：from_i64(1) + big_add ——
    sel.place(&b_big);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Ne, &b_typ);
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.bl("bg_from_i64"); // x0 = BIG(1)
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.ldr_sp(R64::X0, io + 8); // i obj
    sel.bl("bg_big_add"); // x0 = 新 obj
    sel.words.push(e::movz64(R64::X10, TAG_BIG as u16, 0));
    sel.str_sp(R64::X10, io);
    sel.str_sp(R64::X0, io + 8);
    sel.words.push(e::mov_reg64(R64::X20, R64::X0));
    sel.b(&b_cmpbig);
    // —— 循环变量类型诊断（MSG_LOOPVAR_T＋名(tag) 动态）——
    sel.place(&b_typ);
    let it_lv = sel.ro_add_die("原生运行时：循环变量需要整数，得到 ".as_bytes());
    sel.load_ro(R64::X0, it_lv);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, "原生运行时：循环变量需要整数，得到 ".len());
    sel.words.push(e::mov_reg64(R64::X2, R64::X9));
    sel.bl_rt(tabs.dietyp);
    // —— 比界：INT i（x20＝INT pay）——
    sel.place(&b_lim);
    sel.place(&b_iint);
    sel.ldr_sp(R64::X9, lo); // tag_lim
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_lim_int);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &b_lim_big);
    sel.b(&b_flt_int);
    sel.place(&b_lim_int);
    sel.ldr_sp(R64::X10, lo + 8);
    sel.words.push(e::cmp_reg64(R64::X20, R64::X10));
    sel.words.push(e::cset64(R64::X10, C64::Le));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond_far(C64::Eq, body); // D297：回边可跨 >1 MiB 体
    sel.b(exit);
    // —— i INT × 界 BIG：from_i64(i) 归一 → mag_cmp（x20＝INT pay——
    //     曾与 i BIG 流共用此臂＝把 obj 指针当 i64 物化〔本批排障①〕）——
    sel.place(&b_lim_big);
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.bl("bg_from_i64"); // x0 = BIG(i)
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.ldr_sp(R64::X1, lo + 8); // lim obj
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.bl("bg_big_cmp"); // D257-5：带符号（曾 mag_cmp——负界循环零次）
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, C64::Le));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond_far(C64::Eq, body); // D297：回边可跨 >1 MiB 体
    sel.b(exit);
    // —— i BIG 比界（x20＝obj——界 INT→from_i64 归一；界 BIG→直 mag_cmp；
    //     曾与 i INT 流共用臂＝双语义冲突排障①的另一半）——
    sel.place(&b_cmpbig);
    let b_cmp_limint = sel.site_label("ls_cmplimint");
    sel.ldr_sp(R64::X9, lo);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, &b_cmp_limint);
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &b_cmp_limint); // BIG 界同形直 mag_cmp（pay 即 obj）
    sel.b(&b_flt_big);
    sel.place(&b_cmp_limint);
    // D257-5：界 tag 分流——BIG 界直取 obj（曾与 INT 共用 from_i64＝把
    // BigObj* 当 i64 物化：BIG 循环首检即 die 127 且 stderr 空）
    let b_cmp_limbig = sel.site_label("ls_cmplimbig");
    let b_cmp_go = sel.site_label("ls_cmpgo");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, &b_cmp_limbig);
    sel.ldr_sp(R64::X0, lo + 8);
    sel.bl("bg_from_i64"); // 界 INT → BIG 归一
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.b(&b_cmp_go);
    sel.place(&b_cmp_limbig);
    sel.ldr_sp(R64::X19, lo + 8); // 界 BIG：obj 直用
    sel.place(&b_cmp_go);
    sel.words.push(e::mov_reg64(R64::X0, R64::X20)); // i obj
    sel.words.push(e::mov_reg64(R64::X1, R64::X19));
    sel.bl("bg_big_cmp"); // D257-5：带符号（曾 mag_cmp）
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, C64::Le));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond_far(C64::Eq, body); // D297：回边可跨 >1 MiB 体
    sel.b(exit);
    // —— 浮点界（x86 精确混合 A5-B 同判）：i INT×FLT 走 bg_cmp_i64_f64；
    //     i BIG×FLT 走运行时 L_STC_BFF（x0=BigObj*, x1=f64 位形，NaN→0 续环）——
    //     曾经 die_flt 浮点挂账，A64 用户面数值缺口声称清零而实则循环界硬死 ——
    sel.place(&b_flt_int);
    sel.words.push(e::mov_reg64(R64::X0, R64::X20)); // i pay
    sel.ldr_sp(R64::X10, lo + 8); // f64 位形
    sel.words.push(e::fmov_d_gpr(0, R64::X10));
    sel.bl("bg_cmp_i64_f64"); // x0 = cmp(i, f)
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, C64::Le));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond_far(C64::Eq, body);
    sel.b(exit);
    sel.place(&b_flt_big);
    sel.words.push(e::mov_reg64(R64::X0, R64::X20)); // i obj
    sel.ldr_sp(R64::X1, lo + 8); // f64 位形
    sel.bl_rt(tabs.bff); // L_STC_BFF：x0 = cmp(Big, f)
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.words.push(e::cset64(R64::X10, C64::Le));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond_far(C64::Eq, body);
    sel.b(exit);
}

/// 槽址 lea（容器/迭代/调用臂共用——D257-1 起全偏移域：≤4,095 单条、否则两段 ADD；
/// 负偏移＝帧布局错，编译期 Err）
fn lea_slot(
    sel: &mut Sel,
    rd: R64,
    off: i64,
    name: &str,
    what: &str,
) -> Result<(), String> {
    if off < 0 {
        return Err(format!("{name}: {what} 槽址 {off} 为负（帧布局错）"));
    }
    sel.lea_sp(rd, off);
    Ok(())
}

/// `blr xn`（寄存器跳转并链接——bg_call 派发；BLR x11＝0xD63F0160）
fn blr_via_x11() -> u32 {
    0xD63F0000 | 11 << 5
}

/// 直用 upvalue 槽下界（x86 count_ups 同构：max 索引 + 1，非指令条数——同一槽多次读只计 1）。
/// 仅作编译期一致性闸下界；槽位总数以 nups_by_pid（捕获链 descs.len()）为准。
fn count_ups(ins: &[Ins]) -> i32 {
    let mut n = 0;
    for i in ins {
        match i {
            Ins::LoadUpval(_, u) | Ins::StoreUpval(u, _) => n = n.max(*u as i32 + 1),
            _ => {}
        }
    }
    n
}

// ==================== big 例程区（幕二——x86 rt_big_* 族逐条转录） ====================

/// big 例程统一帧序言（words＝帧字节，实际按 max(words,144) 分配：
/// pair 16＋x19–x28 80＋余量——**被调保存 x19–x28**：AAPCS64 全 callee-saved 面；
/// 选择器持有 objA/objB 于 x19/x20 跨调用，漏保即踩〔D259 排障实录〕）
fn lib_prologue(sel: &mut Sel, words: i64) {
    // AAPCS64：x19–x28 全为 callee-saved。旧序言只存 x19–x26 ⇒ x27/x28 被库内
    // 例程当临时寄存器踩掉；调用方（runtime 的文转数 BigObj 构造器）把目标指针
    // 留在 x28 跨 bg_val_to_str 调用 ⇒ 返回后 x28 成垃圾 ⇒ memcpy 写野地址。
    // 修＝补存 x27/x28。保存位取 [sp+120]/[sp+128]（全部库例程的局部槽占用 ≤112），
    // 帧大小取 max(words,144) ⇒ 无需重编号任何既有槽位。
    let n = words.max(144);
    sel.words
        .push(e::stp64(R64::X29, R64::X30, R64::Sp, -n, PairMode::Pre));
    sel.words.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    sel.words.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    sel.words.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    sel.words.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    sel.words.push(e::stp64(R64::X27, R64::X28, R64::Sp, 120, PairMode::Off));
    sel.words.push(e::mov_sp64(R64::X29));
}

fn lib_epilogue(sel: &mut Sel, words: i64) {
    let n = words.max(144);
    sel.words.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    sel.words.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    sel.words.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    sel.words.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    sel.words.push(e::ldp64(R64::X27, R64::X28, R64::Sp, 120, PairMode::Off));
    sel.words.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 0, PairMode::Off));
    sel.lea_sp(R64::Sp, n);
    sel.words.push(e::ret());
}

/// limb 位址：idx×4 入 $dst（肢区常量 16 由 ldrw32/strw32 的 off 承载）
macro_rules! limb_shift4 {
    ($sel:expr, $dst:expr, $idx:expr) => {
        $sel.words.push(e::lsl64($dst, $idx, 2));
    };
}

/// big 例程区（bl rt strnew／memcpy／inttobuf——tabs 面已备）。返回例程字
/// 下标表（绝对＝rt_len＋区相对）。
fn emit_big_lib(sel: &mut Sel, tabs: &RtTabs) -> A64BigTabs {
    // ---- bg_from_i64(x0=v) → x0=obj*（x86 emit_big_from_i64 逐条）----
    // x19=v/mag x20=sign x21=hi32 x22=n x23=bytes
    let tab_from_i64 = sel.words.len();
    sel.place("bg_from_i64");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // v
    sel.words.push(e::movz64(R64::X20, 0, 0)); // sign=0
    sel.words.push(e::cmp_reg64(R64::X19, R64::Zr));
    sel.bcond(C64::Ge, "bg_fi_pos");
    sel.words.push(e::movz64(R64::X20, 1, 0)); // sign=1
    sel.words.push(e::sub_reg64(R64::X19, R64::Zr, R64::X19)); // mag=0−v（MIN→2^63）
    sel.place("bg_fi_pos");
    sel.words.push(e::ubfx64(R64::X21, R64::X19, 32, 32)); // hi32（零扩展）
    sel.words.push(e::movz64(R64::X22, 1, 0)); // n=1 缺省
    sel.cbnz(R64::X21, "bg_fi_n2");
    sel.cbnz(R64::X19, "bg_fi_n1");
    sel.words.push(e::movz64(R64::X22, 0, 0)); // n=0
    sel.b("bg_fi_nd");
    sel.place("bg_fi_n2");
    sel.words.push(e::movz64(R64::X22, 2, 0));
    sel.b("bg_fi_nd");
    sel.place("bg_fi_n1");
    sel.words.push(e::movz64(R64::X22, 1, 0));
    sel.place("bg_fi_nd");
    sel.words.push(e::lsl64(R64::X0, R64::X22, 2)); // n×4
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X23, R64::X0)); // bytes
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 16, false));
    sel.words.push(e::str64(R64::X20, R64::X9, 0)); // sign
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    sel.words.push(e::str64(R64::X22, R64::X9, 0)); // n
    sel.cbz(R64::X22, "bg_fi_dn");
    sel.words.push(e::strw32(R64::X19, R64::X23, 0)); // limb0＝低 32
    sel.words.push(e::cmp_imm64(R64::X22, 2));
    sel.bcond(C64::Lt, "bg_fi_dn");
    sel.words.push(e::strw32(R64::X21, R64::X23, 4)); // limb1
    sel.place("bg_fi_dn");
    sel.words.push(e::sub_imm64(R64::X0, R64::X23, 16, false)); // obj＝bytes−16
    lib_epilogue(sel, 96);

    // ---- bg_norm(x0=obj) → x0=obj（**真叶**——只用 x9-x12 草稿，不占被调保存
    //      寄存器＝x86 模板 push rbp/rbx 自保的 A64 同构；剔高位零 limb；
    //      空→sign=0。曾双伤：①尾部 lib_epilogue(96) 无对应 prologue＝假尾声
    //      （读调用者栈槽＋还调用者帧＋ret 到调用者的调用者——div_small 的
    //      norm 后续语句被跳穿）；②sign/n 写位 obj−16/obj−8（把「bytes 相对」
    //      错搬进 obj 基——x86 模板 [rbx+BIG_N]＝obj+8 直偏移）----
    let tab_norm = sel.words.len();
    sel.place("bg_norm");
    sel.words.push(e::mov_reg64(R64::X9, R64::X0)); // obj
    sel.words.push(e::ldr64(R64::X10, R64::X9, 8)); // n
    sel.place("bg_nm_lp");
    sel.cbz(R64::X10, "bg_nm_z");
    sel.words.push(e::sub_imm64(R64::X11, R64::X10, 1, false)); // n−1
    limb_shift4!(sel, R64::X11, R64::X11);
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X9));
    sel.words.push(e::ldrw32(R64::X12, R64::X11, 16)); // limb[n−1]
    sel.cbnz(R64::X12, "bg_nm_d");
    sel.words.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    sel.b("bg_nm_lp");
    sel.place("bg_nm_z");
    sel.words.push(e::str64(R64::Zr, R64::X9, 8)); // n=0
    sel.words.push(e::str64(R64::Zr, R64::X9, 0)); // sign=0
    sel.b("bg_nm_q");
    sel.place("bg_nm_d");
    sel.words.push(e::str64(R64::X10, R64::X9, 8)); // n
    sel.place("bg_nm_q");
    sel.words.push(e::mov_reg64(R64::X0, R64::X9));
    sel.words.push(e::ret());

    // ---- bg_mag_cmp(x0=a, x1=b) → x0=−1/0/1（叶；x0/x1 常驻，x9 逆序计数）----
    let tab_mag_cmp = sel.words.len();
    sel.place("bg_mag_cmp");
    sel.words.push(e::ldr64(R64::X9, R64::X0, 8)); // na
    sel.words.push(e::ldr64(R64::X10, R64::X1, 8)); // nb
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    sel.bcond(C64::Eq, "bg_mc_eq");
    sel.bcond(C64::Gt, "bg_mc_gt");
    // na < nb → −1
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.words.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    sel.b("bg_mc_q");
    sel.place("bg_mc_gt");
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.b("bg_mc_q");
    sel.place("bg_mc_eq");
    // 同长：自高肢向低逐肢比较（x9 逆序计数；x0/x1 常驻 a/b）
    sel.place("bg_mc_lp");
    sel.cbz(R64::X9, "bg_mc_zero");
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X0));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // a[i]
    sel.words.push(e::add_reg64(R64::X14, R64::X11, R64::X1));
    sel.words.push(e::ldrw32(R64::X10, R64::X14, 16)); // b[i]
    sel.words.push(e::cmp_reg64(R64::X13, R64::X10));
    sel.bcond(C64::Eq, "bg_mc_lp");
    sel.bcond(C64::Hi, "bg_mc_gt"); // 无符号大 → 1
    // a 肢小 → −1
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.words.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    sel.b("bg_mc_q");
    sel.place("bg_mc_zero");
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.place("bg_mc_q");
    sel.words.push(e::ret());

    // ---- bg_mag_add(x0=a, x1=b) → x0=obj（尾跳 bg_norm；x86 65 行逐条）----
    // x19=a x20=b x21=na x22=nb x23=hi x24=hi+1(n) x25=bytes x26=carry
    let tab_mag_add = sel.words.len();
    sel.place("bg_mag_add");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // na
    sel.words.push(e::ldr64(R64::X22, R64::X20, 8)); // nb
    sel.words.push(e::mov_reg64(R64::X23, R64::X22)); // hi=nb（缺省）
    sel.words.push(e::cmp_reg64(R64::X21, R64::X22));
    sel.bcond(C64::Lt, "bg_ma_hi");
    sel.words.push(e::mov_reg64(R64::X23, R64::X21)); // na≥nb → hi=na
    sel.place("bg_ma_hi");
    sel.words.push(e::add_imm64(R64::X0, R64::X23, 1, false)); // hi+1
    sel.words.push(e::mov_reg64(R64::X24, R64::X0)); // n=hi+1
    limb_shift4!(sel, R64::X0, R64::X0);
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X25, R64::X0)); // bytes
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // a sign
    sel.words.push(e::sub_imm64(R64::X10, R64::X25, 16, false));
    sel.words.push(e::str64(R64::X9, R64::X10, 0)); // sign＝sa（同号即结果号）
    sel.words.push(e::movz64(R64::X26, 0, 0)); // carry=0
    sel.words.push(e::movz64(R64::X9, 0, 0)); // i=0
    sel.place("bg_ma_lp");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X23));
    sel.bcond(C64::Cs, "bg_ma_fin");
    sel.words.push(e::mov_reg64(R64::X10, R64::X26)); // sum=carry
    sel.words.push(e::cmp_reg64(R64::X9, R64::X21));
    sel.bcond(C64::Cs, "bg_ma_b");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // a[i]
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X13));
    sel.place("bg_ma_b");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X22));
    sel.bcond(C64::Cs, "bg_ma_st");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X20));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // b[i]
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X13));
    sel.place("bg_ma_st");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X14, R64::X11, R64::X25));
    sel.words.push(e::strw32(R64::X10, R64::X14, 0)); // res[i]＝低 32
    sel.words.push(e::asr64(R64::X26, R64::X10, 32)); // carry（sum<2^33 正——asr≡lsr）
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_ma_lp");
    sel.place("bg_ma_fin");
    limb_shift4!(sel, R64::X11, R64::X23);
    sel.words.push(e::add_reg64(R64::X14, R64::X11, R64::X25));
    sel.words.push(e::strw32(R64::X26, R64::X14, 0)); // 尾进位槽
    sel.words.push(e::sub_imm64(R64::X10, R64::X25, 8, false));
    sel.words.push(e::str64(R64::X24, R64::X10, 0)); // n=hi+1
    sel.words.push(e::sub_imm64(R64::X0, R64::X25, 16, false)); // obj
    sel.bl("bg_norm"); // x0＝normed（norm 真叶——bl 正常返回，本例程尾声自行还原）
    lib_epilogue(sel, 96);

    // ---- bg_mag_sub(x0=a, x1=b) → x0=obj（|a|≥|b| 调用方保证；尾跳 bg_norm）----
    // x19=a x20=b x21=n=na x22=bytes x23=nb x26=borrow
    let tab_mag_sub = sel.words.len();
    sel.place("bg_mag_sub");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // n=na
    sel.words.push(e::ldr64(R64::X23, R64::X20, 8)); // nb
    limb_shift4!(sel, R64::X0, R64::X21);
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X22, R64::X0)); // bytes
    sel.words.push(e::movz64(R64::X26, 0, 0)); // borrow=0
    sel.words.push(e::movz64(R64::X9, 0, 0)); // i=0
    sel.place("bg_ms_lp");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X21));
    sel.bcond(C64::Cs, "bg_ms_fin");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X10, R64::X12, 16)); // a[i]
    sel.words.push(e::cmp_reg64(R64::X9, R64::X23));
    sel.bcond(C64::Cs, "bg_ms_nob");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X20));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // b[i]
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X13));
    sel.place("bg_ms_nob");
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X26)); // −borrow
    sel.words.push(e::cmp_reg64(R64::X10, R64::Zr));
    sel.bcond(C64::Ge, "bg_ms_nb2");
    sel.words.push(e::movz64(R64::X26, 1, 0)); // borrow=1
    sel.words.push(e::movz64(R64::X13, 1, 0));
    sel.words.push(e::lsl64(R64::X13, R64::X13, 32)); // 2^32
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X13));
    sel.b("bg_ms_st");
    sel.place("bg_ms_nb2");
    sel.words.push(e::movz64(R64::X26, 0, 0)); // borrow=0
    sel.place("bg_ms_st");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X14, R64::X11, R64::X22));
    sel.words.push(e::strw32(R64::X10, R64::X14, 0)); // res[i]
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_ms_lp");
    sel.place("bg_ms_fin");
    sel.words.push(e::sub_imm64(R64::X10, R64::X22, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X10, 0)); // sign=0（调用方覆写）
    sel.words.push(e::sub_imm64(R64::X10, R64::X22, 8, false));
    sel.words.push(e::str64(R64::X21, R64::X10, 0)); // n=na
    sel.words.push(e::sub_imm64(R64::X0, R64::X22, 16, false)); // obj
    sel.bl("bg_norm"); // x0＝normed
    lib_epilogue(sel, 96);

    // ---- bg_big_add(x0=a, x1=b) → x0=obj（x86 66 行逐条）----
    // x19=a x20=b x21=sa x22=sb x23=result
    let tab_big_add = sel.words.len();
    sel.place("bg_big_add");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::ldr64(R64::X21, R64::X19, 0)); // sa
    sel.words.push(e::ldr64(R64::X22, R64::X20, 0)); // sb
    sel.words.push(e::cmp_reg64(R64::X21, R64::X22));
    sel.bcond(C64::Ne, "bg_ba_mix");
    // 同号：mag_add(a,b)，sign=sa
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_add"); // x0＝normed obj
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::str64(R64::X21, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.b("bg_ba_out");
    sel.place("bg_ba_mix");
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_cmp"); // x0=−1/0/1
    sel.words.push(e::cmp_reg64(R64::X0, R64::Zr));
    sel.bcond(C64::Lt, "bg_ba_bbig");
    sel.bcond(C64::Eq, "bg_ba_eqz");
    // |a|>|b|：mag_sub(a,b)，sign=sa
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_sub");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::str64(R64::X21, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.b("bg_ba_out");
    sel.place("bg_ba_bbig");
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.words.push(e::mov_reg64(R64::X1, R64::X19));
    sel.bl("bg_mag_sub");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::ldr64(R64::X9, R64::X20, 0)); // sb
    sel.words.push(e::str64(R64::X9, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.b("bg_ba_out");
    sel.place("bg_ba_eqz");
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0)); // sign=0
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0)); // n=0
    // D290：零结果须返 obj（bytes−16）——与 bg_bs_eqz 同律（曾直返 bytes，
    // 消费者按 obj 读 sign/n，打印一次即被下一次分配踩成 BIG −48）
    sel.words.push(e::sub_imm64(R64::X0, R64::X23, 16, false));
    sel.place("bg_ba_out");
    lib_epilogue(sel, 96);

    // ---- bg_big_sub(x0=a, x1=b) → x0=obj（x86 69 行逐条）----
    let tab_big_sub = sel.words.len();
    sel.place("bg_big_sub");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::ldr64(R64::X21, R64::X19, 0)); // sa
    sel.words.push(e::ldr64(R64::X22, R64::X20, 0)); // sb
    sel.words.push(e::cmp_reg64(R64::X21, R64::X22));
    sel.bcond(C64::Ne, "bg_bs_mix");
    // 同号：mag_cmp 定大小
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_cmp");
    sel.words.push(e::cmp_reg64(R64::X0, R64::Zr));
    sel.bcond(C64::Eq, "bg_bs_eqz");
    sel.bcond(C64::Ge, "bg_bs_abig");
    // |a|<|b|：mag_sub(b,a)，sign=1−sb
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.words.push(e::mov_reg64(R64::X1, R64::X19));
    sel.bl("bg_mag_sub");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::movz64(R64::X10, 1, 0));
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X22)); // 1−sb
    sel.words.push(e::str64(R64::X10, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.b("bg_bs_out");
    sel.place("bg_bs_abig");
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_sub");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::str64(R64::X21, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.b("bg_bs_out");
    sel.place("bg_bs_eqz");
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0));
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0));
    // D289：零结果须返 obj（bytes−16）——曾直返 bytes，消费者按 obj 读 sign/n
    //（bytes 处＝下一次分配的 rc/len）⇒ 打印一次后零对象被踩成 BIG −48
    sel.words.push(e::sub_imm64(R64::X0, R64::X23, 16, false));
    sel.b("bg_bs_out");
    sel.place("bg_bs_mix");
    // 异号：a−(−|b|)＝幅值加，sign=sa
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_add");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::str64(R64::X21, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.place("bg_bs_out");
    lib_epilogue(sel, 96);

    // ---- bg_mag_mul(x0=a, x1=b) → x0=obj（尾跳 bg_norm；x86 111 行逐条；
    //      A64 等价改写：u32×u32<2^64——mul64 精确；先拆 prod 双肢再合并——
    //      M5b-17/18 两坑结构性消灭、免 adc 形）----
    // x19=a x20=b x21=na x22=nb x23=n x24=bytes x25=carry；i=x9 j=x10 ai=x11
    let tab_mag_mul = sel.words.len();
    sel.place("bg_mag_mul");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // na
    sel.words.push(e::ldr64(R64::X22, R64::X20, 8)); // nb
    sel.words.push(e::add_reg64(R64::X23, R64::X21, R64::X22)); // n=na+nb
    sel.cbz(R64::X23, "bg_mm_zero");
    limb_shift4!(sel, R64::X0, R64::X23);
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X24, R64::X0)); // bytes
    // 清零 limbs（i: 0..n）
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.place("bg_mm_z");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X23));
    sel.bcond(C64::Cs, "bg_mm_zd");
    limb_shift4!(sel, R64::X10, R64::X9);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X24));
    sel.words.push(e::strw32(R64::Zr, R64::X10, 0)); // res[i]=0（Zr 低 32＝0）
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_mm_z");
    sel.place("bg_mm_zd");
    // i 环
    sel.words.push(e::movz64(R64::X9, 0, 0)); // i=0
    sel.place("bg_mm_i");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X21));
    sel.bcond(C64::Cs, "bg_mm_id");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X11, R64::X11, 16)); // ai（零扩展常驻）
    sel.words.push(e::movz64(R64::X25, 0, 0)); // carry=0
    sel.words.push(e::movz64(R64::X10, 0, 0)); // j=0
    sel.place("bg_mm_j");
    sel.words.push(e::cmp_reg64(R64::X10, R64::X22));
    sel.bcond(C64::Cs, "bg_mm_jd");
    // prod = ai × b[j]（u32×u32——mul64 低 64＝全积）
    limb_shift4!(sel, R64::X14, R64::X10);
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X20));
    sel.words.push(e::ldrw32(R64::X16, R64::X14, 16)); // b[j]（零扩展——M5b-18 结构性免疫）
    sel.words.push(e::mul64(R64::X17, R64::X11, R64::X16)); // prod<2^64
    // t = lo + res[i+j] + carry（各 <2^32×2 + 2^33——64 位内无溢出）
    sel.words.push(e::ubfx64(R64::X12, R64::X17, 0, 32)); // lo
    sel.words.push(e::ubfx64(R64::X13, R64::X17, 32, 32)); // hi（M5b-17 结构性免疫）
    sel.words.push(e::add_reg64(R64::X14, R64::X9, R64::X10)); // i+j
    limb_shift4!(sel, R64::X15, R64::X14);
    sel.words.push(e::add_reg64(R64::X15, R64::X15, R64::X24));
    sel.words.push(e::ldrw32(R64::X16, R64::X15, 0)); // res[i+j]
    sel.words.push(e::add_reg64(R64::X12, R64::X12, R64::X16));
    sel.words.push(e::add_reg64(R64::X12, R64::X12, R64::X25)); // t
    sel.words.push(e::strw32(R64::X12, R64::X15, 0)); // res[i+j]＝低 32
    sel.words.push(e::asr64(R64::X12, R64::X12, 32)); // t>>32（正）
    sel.words.push(e::add_reg64(R64::X25, R64::X13, R64::X12)); // carry=hi+(t>>32)
    sel.words.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    sel.b("bg_mm_j");
    sel.place("bg_mm_jd");
    // 轮末：res[i+nb] = carry（mulmnu 赋值形）
    sel.words.push(e::add_reg64(R64::X14, R64::X9, R64::X22)); // i+nb
    limb_shift4!(sel, R64::X14, R64::X14);
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X24));
    sel.words.push(e::strw32(R64::X25, R64::X14, 0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_mm_i");
    sel.place("bg_mm_id");
    sel.words.push(e::sub_imm64(R64::X9, R64::X24, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0)); // sign=0
    sel.words.push(e::sub_imm64(R64::X9, R64::X24, 8, false));
    sel.words.push(e::str64(R64::X23, R64::X9, 0)); // n=na+nb
    sel.words.push(e::sub_imm64(R64::X0, R64::X24, 16, false)); // obj
    sel.bl("bg_norm"); // x0＝normed
    lib_epilogue(sel, 96);
    sel.place("bg_mm_zero");
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0));
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    sel.words.push(e::str64(R64::Zr, R64::X9, 0));
    sel.words.push(e::sub_imm64(R64::X0, R64::X23, 16, false));
    // 零 obj 本已规范——直出
    lib_epilogue(sel, 96);

    // ---- bg_big_mul(x0=a, x1=b) → x0=obj（薄壳：sign=sa^sb；零规范）----
    let tab_big_mul = sel.words.len();
    sel.place("bg_big_mul");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_mul"); // x0＝normed（sign=0）
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::ldr64(R64::X9, R64::X23, 8)); // n
    sel.cbz(R64::X9, "bg_bm_z");
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // sa
    sel.words.push(e::ldr64(R64::X10, R64::X20, 0)); // sb
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    sel.bcond(C64::Eq, "bg_bm_pos");
    sel.words.push(e::movz64(R64::X9, 1, 0)); // 异号 → 1
    sel.b("bg_bm_sg");
    sel.place("bg_bm_pos");
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.place("bg_bm_sg");
    sel.words.push(e::str64(R64::X9, R64::X23, 0)); // sign（x23＝obj 基——x86 [rbx+BIG_SIGN] 同位；本批曾误 bytes 式 −16）
    sel.place("bg_bm_z");
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    lib_epilogue(sel, 96);

    // ---- bg_big_neg(x0=a) → x0=obj（x86 43 行逐条）----
    let tab_big_neg = sel.words.len();
    sel.place("bg_big_neg");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::ldr64(R64::X20, R64::X19, 8)); // n
    limb_shift4!(sel, R64::X0, R64::X20);
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // bytes
    sel.words.push(e::sub_imm64(R64::X9, R64::X21, 8, false));
    sel.words.push(e::str64(R64::X20, R64::X9, 0)); // n
    sel.words.push(e::ldr64(R64::X22, R64::X19, 0)); // sign
    sel.words.push(e::cmp_reg64(R64::X20, R64::Zr));
    sel.bcond(C64::Eq, "bg_ng_z");
    sel.words.push(e::movz64(R64::X23, 1, 0));
    sel.words.push(e::sub_reg64(R64::X23, R64::X23, R64::X22)); // 1−sign
    sel.b("bg_ng_sg");
    sel.place("bg_ng_z");
    sel.words.push(e::movz64(R64::X23, 0, 0));
    sel.place("bg_ng_sg");
    sel.words.push(e::sub_imm64(R64::X9, R64::X21, 16, false));
    sel.words.push(e::str64(R64::X23, R64::X9, 0)); // sign
    sel.words.push(e::movz64(R64::X9, 0, 0)); // i=0
    sel.place("bg_ng_cp");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X20));
    sel.bcond(C64::Cs, "bg_ng_dn");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // a[i]
    sel.words.push(e::add_reg64(R64::X14, R64::X11, R64::X21));
    sel.words.push(e::strw32(R64::X13, R64::X14, 0)); // 复制
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_ng_cp");
    sel.place("bg_ng_dn");
    sel.words.push(e::sub_imm64(R64::X0, R64::X21, 16, false)); // obj
    lib_epilogue(sel, 96);

    // ---- bg_to_i64(x0=obj) → x0=val, x1=ok（叶；x86 43 行逐条）----
    let tab_to_i64 = sel.words.len();
    sel.place("bg_to_i64");
    sel.words.push(e::ldr64(R64::X9, R64::X0, 0)); // sign
    sel.words.push(e::ldr64(R64::X10, R64::X0, 8)); // n
    sel.words.push(e::cmp_imm64(R64::X10, 2));
    sel.bcond(C64::Ls, "bg_t2_n");
    sel.b("bg_t2_bad");
    sel.place("bg_t2_n");
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond(C64::Ge, "bg_t2_nz");
    sel.words.push(e::movz64(R64::X11, 0, 0)); // n==0 → 0
    sel.b("bg_t2_one");
    sel.place("bg_t2_nz");
    sel.words.push(e::ldrw32(R64::X11, R64::X0, 16)); // limb0（零扩展）
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond(C64::Eq, "bg_t2_one");
    sel.words.push(e::ldrw32(R64::X12, R64::X0, 20)); // limb1
    sel.words.push(e::lsl64(R64::X12, R64::X12, 32));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X12)); // |mag| u64
    sel.place("bg_t2_one");
    sel.words.push(e::movz64(R64::X12, 1, 0));
    sel.words.push(e::lsl64(R64::X12, R64::X12, 63)); // 2^63
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Eq, "bg_t2_pos");
    // 负：|mag| ≤ 2^63（恰 2^63 收 MIN——neg 两补码直达）
    sel.words.push(e::cmp_reg64(R64::X11, R64::X12));
    sel.bcond(C64::Ls, "bg_t2_negok");
    sel.b("bg_t2_bad");
    sel.place("bg_t2_negok");
    sel.words.push(e::sub_reg64(R64::X11, R64::Zr, R64::X11));
    sel.words.push(e::movz64(R64::X1, 1, 0)); // ok=1
    sel.words.push(e::mov_reg64(R64::X0, R64::X11));
    sel.b("bg_t2_q");
    sel.place("bg_t2_pos");
    // 正：mag < 2^63
    sel.words.push(e::cmp_reg64(R64::X11, R64::X12));
    sel.bcond(C64::Cc, "bg_t2_okpos");
    sel.b("bg_t2_bad");
    sel.place("bg_t2_okpos");
    sel.words.push(e::movz64(R64::X1, 1, 0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X11));
    sel.b("bg_t2_q");
    sel.place("bg_t2_bad");
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.words.push(e::movz64(R64::X1, 0, 0));
    sel.place("bg_t2_q");
    sel.words.push(e::ret());

    // ---- bg_div_small(x0=obj, x1=v) → x0=商 obj, x1=余 i64（x86 58 行逐条）----
    // x19=obj x20=v x21=n x22=q bytes x26=rem；i 逆序=x23
    let tab_div_small = sel.words.len();
    sel.place("bg_div_small");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // 除数
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // n
    limb_shift4!(sel, R64::X0, R64::X21);
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X22, R64::X0)); // q bytes
    sel.words.push(e::movz64(R64::X26, 0, 0)); // rem=0
    sel.words.push(e::mov_reg64(R64::X23, R64::X21)); // i=n（高→低）
    sel.place("bg_ds_lp");
    sel.cbz(R64::X23, "bg_ds_fin");
    sel.words.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    limb_shift4!(sel, R64::X11, R64::X23);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // limb[i]
    sel.words.push(e::lsl64(R64::X10, R64::X26, 32)); // rem<<32（rem<v≤2^32 安全）
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X13)); // cur
    sel.words.push(e::udiv64(R64::X14, R64::X10, R64::X20)); // cur/v（A64 sdiv/udiv 不陷）
    sel.words.push(e::msub64(R64::X9, R64::X14, R64::X20, R64::X10)); // cur−q×v＝余
    // D290：商写 q bytes（X22＋i×4）——曾写 X12+16＝被除数 bytes+i×4（原地破坏
    // 输入且商缓冲未写；零调用方死码，同批修正）
    sel.words.push(e::add_reg64(R64::X12, R64::X22, R64::X11));
    sel.words.push(e::strw32(R64::X14, R64::X12, 0)); // q[i]
    sel.words.push(e::mov_reg64(R64::X26, R64::X9)); // rem
    sel.b("bg_ds_lp");
    sel.place("bg_ds_fin");
    sel.words.push(e::sub_imm64(R64::X9, R64::X22, 8, false));
    sel.words.push(e::str64(R64::X21, R64::X9, 0)); // n=na（等宽——norm 剔）
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0));
    sel.words.push(e::sub_imm64(R64::X10, R64::X22, 16, false));
    sel.words.push(e::str64(R64::X9, R64::X10, 0)); // sign 沿用
    sel.words.push(e::sub_imm64(R64::X0, R64::X22, 16, false)); // obj
    sel.bl("bg_norm"); // x0＝normed（norm 真叶不碰 x26——x1=rem 随后回装）
    sel.words.push(e::mov_reg64(R64::X1, R64::X26)); // 余数
    lib_epilogue(sel, 96);

    // ---- bg_big_to_str(x0=obj) → x0=StrObj*（十进制＋负号；x86 193 行逐条；
    //      工作缓冲 4×(2.5n+16)——D069 上界；短除 10^9 收组＋int_to_buf 拼装）----
    // x19=obj x20=buf x21=活动宽 x22=组游标 x23=组数 x24=10^9 x25=out x26=游标
    // x27=剩余组数 x28=首组位数；i/rem/乘积走速写（inttobuf 草稿＝[x29+110, x29+120)）
    let tab_to_str = sel.words.len();
    sel.place("bg_big_to_str");
    lib_prologue(sel, 128);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // obj（曾缺＝x86 mov r12,rdi 漏转——x19 残留调用方值，读他人肢体）
    sel.words.push(e::ldr64(R64::X9, R64::X19, 8)); // n
    sel.words.push(e::cmp_reg64(R64::X9, R64::Zr));
    sel.bcond(C64::Ne, "bg_ts_wb");
    // 零快速路："0"
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X25, R64::X0));
    sel.words.push(e::movz64(R64::X9, 0x30, 0)); // '0'
    sel.words.push(e::strb32(R64::X9, R64::X25, 0));
    sel.words.push(e::sub_imm64(R64::X0, R64::X25, 16, false)); // obj
    sel.b("bg_ts_out");
    sel.place("bg_ts_wb");
    // 工作缓冲：4×(2.5n+16)
    sel.words.push(e::ldr64(R64::X10, R64::X19, 8)); // n
    sel.words.push(e::lsl64(R64::X11, R64::X10, 1)); // 2n
    sel.words.push(e::asr64(R64::X12, R64::X10, 1)); // n/2
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X12)); // 2.5n
    sel.words.push(e::add_imm64(R64::X11, R64::X11, 16, false));
    limb_shift4!(sel, R64::X0, R64::X11);
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X20, R64::X0)); // buf
    // 拷 limbs 到缓冲前段
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // 活动宽
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.place("bg_ts_cp");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X21));
    sel.bcond(C64::Cs, "bg_ts_cpd");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 16)); // limb[i]
    sel.words.push(e::add_reg64(R64::X14, R64::X11, R64::X20));
    sel.words.push(e::strw32(R64::X13, R64::X14, 0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_ts_cp");
    sel.place("bg_ts_cpd");
    // 组写游标＝buf＋size（排他低；从尾往前收组）
    sel.words.push(e::ldr64(R64::X10, R64::X19, 8));
    sel.words.push(e::lsl64(R64::X11, R64::X10, 1));
    sel.words.push(e::asr64(R64::X12, R64::X10, 1));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X12));
    sel.words.push(e::add_imm64(R64::X11, R64::X11, 16, false));
    limb_shift4!(sel, R64::X11, R64::X11);
    sel.words.push(e::add_reg64(R64::X22, R64::X11, R64::X20)); // 组游标
    sel.words.push(e::movz64(R64::X23, 0, 0)); // 组数=0
    sel.words.push(e::movz64(R64::X24, 0xCA00, 0)); // 10^9 低
    sel.words.push(e::movk64(R64::X24, 0x3B9A, 1)); // 10^9
    sel.place("bg_ts_rd");
    // 全零检查（活动宽内）→ 全零＝收束
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.place("bg_ts_ck");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X21));
    sel.bcond(C64::Cs, "bg_ts_asm");
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X20));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 0)); // buf[i]
    sel.cbnz(R64::X13, "bg_ts_dv");
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bg_ts_ck");
    sel.place("bg_ts_dv");
    // 除环：rem=0；i 高→低（cur = rem<<32|limb ÷ 10^9）
    sel.words.push(e::movz64(R64::X10, 0, 0)); // rem
    sel.words.push(e::mov_reg64(R64::X9, R64::X21)); // i=width
    sel.place("bg_ts_dl");
    sel.cbz(R64::X9, "bg_ts_dd");
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    limb_shift4!(sel, R64::X11, R64::X9);
    sel.words.push(e::add_reg64(R64::X12, R64::X11, R64::X20));
    sel.words.push(e::ldrw32(R64::X13, R64::X12, 0)); // limb[i]
    sel.words.push(e::lsl64(R64::X10, R64::X10, 32)); // rem<10^9 安全
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X13)); // cur
    sel.words.push(e::udiv64(R64::X14, R64::X10, R64::X24)); // 商
    sel.words.push(e::msub64(R64::X13, R64::X14, R64::X24, R64::X10)); // 余
    sel.words.push(e::strw32(R64::X14, R64::X12, 0)); // 商回写
    sel.words.push(e::mov_reg64(R64::X10, R64::X13)); // rem
    sel.b("bg_ts_dl");
    sel.place("bg_ts_dd");
    // 存组（游标下移 4）
    sel.words.push(e::sub_imm64(R64::X22, R64::X22, 4, false));
    sel.words.push(e::strw32(R64::X10, R64::X22, 0));
    sel.words.push(e::add_imm64(R64::X23, R64::X23, 1, false)); // 组数++
    sel.b("bg_ts_rd");
    sel.place("bg_ts_asm");
    // 总长 = sign + 首组位数 + 9×(组数−1)——乘积驻 x27（被调保全——M5b-6/8 同律）
    sel.words.push(e::sub_imm64(R64::X9, R64::X23, 1, false));
    sel.words.push(e::movz64(R64::X10, 9, 0));
    sel.words.push(e::mul64(R64::X27, R64::X9, R64::X10)); // 9×(组数−1)
    sel.words.push(e::ldrw32(R64::X0, R64::X22, 0)); // 首组值（最高有效组）
    sel.words.push(e::add_imm64(R64::X1, R64::X29, 120, false)); // 草稿排他尾
    sel.bl_rt(tabs.inttobuf); // x0=首组位数（草稿 [尾−len, 尾)）
    sel.words.push(e::mov_reg64(R64::X28, R64::X0)); // 首组位数（x28 被调保存——x86 r15 同位；曾驻 x15 跨 bl strnew 被踩＝len 0x600028）
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // sign
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X28));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X27)); // 总长
    sel.words.push(e::mov_reg64(R64::X0, R64::X9));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X25, R64::X0)); // 输出 bytes
    sel.words.push(e::ldr64(R64::X26, R64::X19, 0)); // 游标 = sign
    // 负号
    sel.words.push(e::cmp_reg64(R64::X26, R64::Zr));
    sel.bcond(C64::Eq, "bg_ts_nsg");
    sel.words.push(e::movz64(R64::X9, 0x2D, 0)); // '-'
    sel.words.push(e::strb32(R64::X9, R64::X25, 0));
    sel.place("bg_ts_nsg");
    // 首组拷：dst=out+游标；src=草稿尾−len（int_to_buf 排他尾向下写——M5b-11）
    sel.words.push(e::add_reg64(R64::X0, R64::X25, R64::X26));
    sel.words.push(e::add_imm64(R64::X1, R64::X29, 120, false));
    sel.words.push(e::sub_reg64(R64::X1, R64::X1, R64::X28)); // 尾−len
    sel.words.push(e::mov_reg64(R64::X2, R64::X28));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::add_reg64(R64::X26, R64::X26, R64::X28)); // 游标 += 首组位
    // 后续组：v+10^9 → 10 位草稿 → 跳首字符拷 9 位
    sel.words.push(e::sub_imm64(R64::X27, R64::X23, 1, false)); // 剩余组数
    sel.place("bg_ts_g");
    sel.cbz(R64::X27, "bg_ts_gd");
    sel.words.push(e::add_imm64(R64::X22, R64::X22, 4, false)); // 跳首组（先步进再读——M5b-12）
    sel.words.push(e::ldrw32(R64::X0, R64::X22, 0));
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X24)); // +10^9
    sel.words.push(e::add_imm64(R64::X1, R64::X29, 120, false));
    sel.bl_rt(tabs.inttobuf); // x0=10
    sel.words.push(e::add_reg64(R64::X0, R64::X25, R64::X26)); // dst
    sel.words.push(e::add_imm64(R64::X1, R64::X29, 111, false)); // src＝尾−9（跳首'1'——M5b-11）
    sel.words.push(e::movz64(R64::X2, 9, 0));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::add_imm64(R64::X26, R64::X26, 9, false));
    sel.words.push(e::sub_imm64(R64::X27, R64::X27, 1, false));
    sel.b("bg_ts_g");
    sel.place("bg_ts_gd");
    sel.words.push(e::sub_imm64(R64::X0, R64::X25, 16, false)); // obj＝bytes−16
    sel.place("bg_ts_out");
    lib_epilogue(sel, 128);

    // ---- bg_typ_name(x0=tag) → x0=名 ptr, x1=名 len（叶——rodata 名表；
    //      选择链＝x86 typ_sel 同表：INT/FLT/BIG→数、STR→文字、BOOL→真假值、
    //      NULL→空、ARR→数组、DICT→字典、FN/BUILTIN/未知→函数）----
    sel.place("bg_typ_name");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_INT as u16));
    sel.bcond(C64::Eq, "bg_tn_num");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_FLT as u16));
    sel.bcond(C64::Eq, "bg_tn_num");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_BIG as u16));
    sel.bcond(C64::Eq, "bg_tn_num");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_STR as u16));
    sel.bcond(C64::Eq, "bg_tn_str");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_BOOL as u16));
    sel.bcond(C64::Eq, "bg_tn_bool");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_NULL as u16));
    sel.bcond(C64::Eq, "bg_tn_null");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_ARR as u16));
    sel.bcond(C64::Eq, "bg_tn_arr");
    sel.words.push(e::cmp_imm64(R64::X0, TAG_DICT as u16));
    sel.bcond(C64::Eq, "bg_tn_dict");
    // FN/BUILTIN/未知 → 函数
    let it_fn = sel.ro_add(S_T_FN.as_bytes());
    sel.load_ro(R64::X0, it_fn);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_T_FN.len());
    sel.words.push(e::ret());
    sel.place("bg_tn_num");
    let it_num = sel.ro_add(S_T_NUM.as_bytes());
    sel.load_ro(R64::X0, it_num);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_T_NUM.len());
    sel.words.push(e::ret());
    sel.place("bg_tn_str");
    let it_str = sel.ro_add(S_T_STR.as_bytes());
    sel.load_ro(R64::X0, it_str);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_T_STR.len());
    sel.words.push(e::ret());
    sel.place("bg_tn_bool");
    let it_bool = sel.ro_add(S_T_BOOL.as_bytes());
    sel.load_ro(R64::X0, it_bool);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_T_BOOL.len());
    sel.words.push(e::ret());
    sel.place("bg_tn_null");
    let it_nulln = sel.ro_add(S_NULL.as_bytes());
    sel.load_ro(R64::X0, it_nulln);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_NULL.len());
    sel.words.push(e::ret());
    sel.place("bg_tn_arr");
    let it_arrn = sel.ro_add(S_T_ARR.as_bytes());
    sel.load_ro(R64::X0, it_arrn);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_T_ARR.len());
    sel.words.push(e::ret());
    sel.place("bg_tn_dict");
    let it_dictn = sel.ro_add(S_T_DICT.as_bytes());
    sel.load_ro(R64::X0, it_dictn);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, S_T_DICT.len());
    sel.words.push(e::ret());

    // ---- bg_die_suf(x0=pre, x1=prelen, x2=tag, x3=suf, x4=suflen) → die
    //      （「pre＋名(tag)＋suf」——条件/非 族；x86 rt_die_suf 同构选择器侧件。
    //      帧槽纪律：参数全落槽（bl 踩 x0-x17——M5b 防御式房规同构））----
    sel.place("bg_die_suf");
    // D277：pre 静态头取 slug（x86 die_typ_suf＝classify(pre) 同点）
    sel.slug_from_ptr(R64::X0);
    lib_prologue(sel, 96);
    // 槽：pre@16 prelen@24 tag@32 suf@40 suflen@48 名@56/64 bytes@72 total@80
    for (sr, off) in [(R64::X0, 16i64), (R64::X1, 24), (R64::X2, 32), (R64::X3, 40), (R64::X4, 48)] {
        sel.str_sp(sr, off);
    }
    sel.ldr_sp(R64::X0, 32);
    sel.bl("bg_typ_name"); // x0=名 ptr x1=名 len
    sel.str_sp(R64::X0, 56);
    sel.str_sp(R64::X1, 64);
    sel.ldr_sp(R64::X0, 24);
    sel.ldr_sp(R64::X9, 64);
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X9));
    sel.ldr_sp(R64::X9, 48);
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X9)); // total
    sel.str_sp(R64::X0, 80);
    sel.bl_rt(tabs.strnew); // x0=bytes
    sel.str_sp(R64::X0, 72);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // 游标
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 16);
    sel.ldr_sp(R64::X2, 24);
    sel.bl_rt(tabs.memcpy); // pre
    sel.ldr_sp(R64::X9, 24);
    sel.words.push(e::add_reg64(R64::X19, R64::X19, R64::X9));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 56);
    sel.ldr_sp(R64::X2, 64);
    sel.bl_rt(tabs.memcpy); // 名(tag)
    sel.ldr_sp(R64::X9, 64);
    sel.words.push(e::add_reg64(R64::X19, R64::X19, R64::X9));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 40);
    sel.ldr_sp(R64::X2, 48);
    sel.bl_rt(tabs.memcpy); // suf
    sel.ldr_sp(R64::X0, 72);
    sel.ldr_sp(R64::X1, 80);
    sel.bl_rt(tabs.die_keep);
    lib_epilogue(sel, 96);

    // ---- bg_die_pair(x0=pre, x1=prelen, x2=tagA, x3=tagB, x4=suf, x5=suflen) → die
    //      （「pre＋名A＋『 与 』＋名B＋suf」——x86 rt_die_pair 同构选择器侧件；
    //      帧槽纪律同上）----
    sel.place("bg_die_pair");
    lib_prologue(sel, 128);
    // 槽：pre@16 prelen@24 tagA@32 tagB@40 suf@48 suflen@56 名A@64/72 名B@80/88
    //     bytes@96 total@104
    for (sr, off) in [(R64::X0, 16i64), (R64::X1, 24), (R64::X2, 32), (R64::X3, 40), (R64::X4, 48), (R64::X5, 56)] {
        sel.str_sp(sr, off);
    }
    sel.ldr_sp(R64::X0, 32);
    sel.bl("bg_typ_name");
    sel.str_sp(R64::X0, 64);
    sel.str_sp(R64::X1, 72);
    sel.ldr_sp(R64::X0, 40);
    sel.bl("bg_typ_name");
    sel.str_sp(R64::X0, 80);
    sel.str_sp(R64::X1, 88);
    let it_and = sel.ro_add(S_AND.as_bytes());
    sel.ldr_sp(R64::X0, 24);
    sel.ldr_sp(R64::X9, 72);
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X9));
    sel.movz_len(R64::X9, A64RefKind::StaticLen, S_AND.len());
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X9));
    sel.ldr_sp(R64::X9, 88);
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X9));
    sel.ldr_sp(R64::X9, 56);
    sel.words.push(e::add_reg64(R64::X0, R64::X0, R64::X9)); // total
    sel.str_sp(R64::X0, 104);
    sel.bl_rt(tabs.strnew);
    sel.str_sp(R64::X0, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // 游标
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 16);
    sel.ldr_sp(R64::X2, 24);
    sel.bl_rt(tabs.memcpy); // pre
    sel.ldr_sp(R64::X9, 24);
    sel.words.push(e::add_reg64(R64::X19, R64::X19, R64::X9));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 64);
    sel.ldr_sp(R64::X2, 72);
    sel.bl_rt(tabs.memcpy); // 名A
    sel.ldr_sp(R64::X9, 72);
    sel.words.push(e::add_reg64(R64::X19, R64::X19, R64::X9));
    sel.load_ro(R64::X1, it_and);
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.movz_len(R64::X2, A64RefKind::StaticLen, S_AND.len());
    sel.bl_rt(tabs.memcpy); // 与
    sel.words.push(e::add_imm64(R64::X19, R64::X19, S_AND.len() as u16, false));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 80);
    sel.ldr_sp(R64::X2, 88);
    sel.bl_rt(tabs.memcpy); // 名B
    sel.ldr_sp(R64::X9, 88);
    sel.words.push(e::add_reg64(R64::X19, R64::X19, R64::X9));
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.ldr_sp(R64::X1, 48);
    sel.ldr_sp(R64::X2, 56);
    sel.bl_rt(tabs.memcpy); // suf
    sel.ldr_sp(R64::X0, 96);
    sel.ldr_sp(R64::X1, 104);
    sel.bl_rt(tabs.die_keep);
    lib_epilogue(sel, 128);

    // ---- bg_val_to_str(x0=Val*) → x0=StrObj*（x86 rt_val_to_str 同域子集：
    //      INT→inttobuf 草稿；BIG→bg_big_to_str；STR→直还〔串不可变——值语义〕；
    //      BOOL→true/false 静串；NULL→空；FLT→die_flt；余→die 挂账）----
    // x19=Val* x20=buf 游标??——帧 128：草稿 [x29+110, x29+120)
    sel.place("bg_val_to_str");
    lib_prologue(sel, 128);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // Val*
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // tag
    sel.words.push(e::cmp_imm64(R64::X9, TAG_INT as u16));
    sel.bcond(C64::Eq, "bg_vs_int");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BIG as u16));
    sel.bcond(C64::Eq, "bg_vs_big");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_STR as u16));
    sel.bcond(C64::Eq, "bg_vs_str");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_BOOL as u16));
    sel.bcond(C64::Eq, "bg_vs_bool");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_NULL as u16));
    sel.bcond(C64::Eq, "bg_vs_null");
    sel.words.push(e::cmp_imm64(R64::X9, TAG_FLT as u16));
    sel.bcond(C64::Eq, "bg_vs_flt");
    // D293：ARR/DICT/FN/BUILTIN → 运行时 `转字` 内置臂（id 7，argc=1，args=Val*）——
    // 两段法 repr（x86 rt_val_to_str／D269 同源）；曾 die_flt「浮点算术未入幕二」误导。
    sel.words.push(e::movz64(R64::X0, 7, 0));
    sel.words.push(e::movz64(R64::X1, 1, 0));
    sel.words.push(e::mov_reg64(R64::X2, R64::X19));
    sel.bl_rt(tabs.builtin); // (x0,x1)＝(tag, StrObj*)
    sel.words.push(e::mov_reg64(R64::X0, R64::X1));
    sel.b("bg_vs_out");
    // FLT：bg_flt_to_buf 试写栈草稿（sp 下探 144——帧寻址 [x29+] 不受扰）
    sel.place("bg_vs_flt");
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8)); // bits
    sel.words.push(e::sub_imm64(R64::Sp, R64::Sp, 768, false));
    sel.words.push(e::mov_sp64(R64::X1));
    sel.bl("bg_flt_to_buf"); // x0 = len
    sel.words.push(e::mov_reg64(R64::X20, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.bl_rt(tabs.strnew); // bytes
    sel.words.push(e::mov_reg64(R64::X21, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.words.push(e::mov_sp64(R64::X1));
    sel.words.push(e::mov_reg64(R64::X2, R64::X20));
    sel.bl_rt(tabs.memcpy);
    sel.lea_sp(R64::Sp, 768);
    sel.words.push(e::sub_imm64(R64::X0, R64::X21, 16, false)); // obj
    sel.b("bg_vs_out");
    sel.place("bg_vs_int");
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8)); // pay
    sel.words.push(e::add_imm64(R64::X1, R64::X29, 120, false)); // 草稿排他尾
    sel.bl_rt(tabs.inttobuf); // x0=len
    sel.words.push(e::mov_reg64(R64::X20, R64::X0)); // len
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // bytes
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.words.push(e::add_imm64(R64::X1, R64::X29, 120, false));
    sel.words.push(e::sub_reg64(R64::X1, R64::X1, R64::X20)); // 尾−len
    sel.words.push(e::mov_reg64(R64::X2, R64::X20));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::sub_imm64(R64::X0, R64::X21, 16, false)); // obj
    sel.b("bg_vs_out");
    sel.place("bg_vs_big");
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8));
    sel.bl("bg_big_to_str");
    sel.b("bg_vs_out");
    sel.place("bg_vs_str");
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8)); // StrObj* 直还（不可变）
    sel.b("bg_vs_out");
    sel.place("bg_vs_bool");
    sel.words.push(e::ldr64(R64::X9, R64::X19, 8)); // pay 0/1
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Eq, "bg_vs_f");
    let it_true = sel.ro_add(S_TRUE.as_bytes());
    sel.load_ro(R64::X20, it_true);
    sel.movz_len(R64::X21, A64RefKind::StaticLen, S_TRUE.len());
    sel.b("bg_vs_bmk");
    sel.place("bg_vs_f");
    let it_false = sel.ro_add(S_FALSE.as_bytes());
    sel.load_ro(R64::X20, it_false);
    sel.movz_len(R64::X21, A64RefKind::StaticLen, S_FALSE.len());
    sel.place("bg_vs_bmk");
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X22, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.words.push(e::mov_reg64(R64::X2, R64::X21));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::sub_imm64(R64::X0, R64::X22, 16, false));
    sel.b("bg_vs_out");
    sel.place("bg_vs_null");
    let it_nullv = sel.ro_add(S_NULL.as_bytes());
    sel.load_ro(R64::X20, it_nullv);
    sel.movz_len(R64::X21, A64RefKind::StaticLen, S_NULL.len());
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X22, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.words.push(e::mov_reg64(R64::X2, R64::X21));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::sub_imm64(R64::X0, R64::X22, 16, false));
    sel.place("bg_vs_out");
    lib_epilogue(sel, 128);

    // ---- bg_throw(x0=Val*)：非 STR 现转（bg_val_to_str——STR 直还同域）→
    //      pending_err 装（ErrPtr/ErrLen）→ 弹记录还原 {sp,x29,catch,depth} → 跳 catch；
    //      栈空 → rt_die(bytes,len)（D257-2b——x86 rt_throw 同律，均不返回）----
    sel.place("bg_throw");
    sel.words.push(e::ldr64(R64::X4, R64::X0, 0)); // tag
    sel.words.push(e::cmp_imm64(R64::X4, TAG_STR as u16));
    sel.bcond(C64::Eq, "bg_th_str");
    sel.bl("bg_val_to_str"); // x0＝StrObj*
    sel.b("bg_th_have");
    sel.place("bg_th_str");
    sel.words.push(e::ldr64(R64::X0, R64::X0, 8));
    sel.place("bg_th_have");
    sel.words.push(e::ldr64(R64::X1, R64::X0, 8)); // len
    sel.words.push(e::add_imm64(R64::X2, R64::X0, 16, false)); // bytes
    sel.words.push(e::mov_reg64(R64::X0, R64::X2)); // die 形参位（bytes）
    sel.load_rw(R64::X9);
    sel.words.push(e::ldr64(R64::X3, R64::X9, 48)); // TrySp
    let no_try = sel.site_label("bg_th_notry");
    sel.cbz(R64::X3, &no_try);
    sel.words.push(e::str64(R64::X2, R64::X9, 64)); // ErrPtr
    sel.words.push(e::str64(R64::X1, R64::X9, 72)); // ErrLen
    sel.words.push(e::sub_imm64(
        R64::X3,
        R64::X3,
        rt::TRY_REC_A64 as u16,
        false,
    ));
    sel.words.push(e::str64(R64::X3, R64::X9, 48)); // 弹记录
    sel.words.push(e::ldr64(R64::X5, R64::X9, 96)); // TryBase
    sel.words.push(e::add_reg64(R64::X5, R64::X5, R64::X3)); // 记录基
    sel.words.push(e::ldr64(R64::X6, R64::X5, 0)); // sp
    sel.words.push(e::ldr64(R64::X7, R64::X5, 8)); // x29
    sel.words.push(e::ldr64(R64::X8, R64::X5, 16)); // catch
    sel.words.push(e::ldr64(R64::X10, R64::X5, 24)); // depth
    sel.words.push(e::ldr64(R64::X11, R64::X5, 32)); // curinfo（D316）
    sel.words.push(e::str64(R64::X10, R64::X9, 56)); // Depth 恢复
    load_addr(&mut sel.words, R64::X12, BASE + RW_OFF_FIXED + A64_CURINFO_OFF);
    sel.words.push(e::str64(R64::X11, R64::X12, 0)); // CurInfo 恢复（D316）
    sel.words.push(e::add_imm64(R64::Sp, R64::X6, 0, false)); // sp ← 记录
    sel.words.push(e::mov_reg64(R64::X29, R64::X7));
    sel.words.push(e::mov_reg64(R64::X30, R64::X8));
    sel.words.push(e::ret()); // → catch（x30 重装由 Ret 面自帧顶取）
    sel.place(&no_try);
    sel.bl_rt(tabs.die_keep); // 未接住：x0=bytes x1=len → rt_die（码已在 Throw/ThrowDiag 装）

    // ---- bg_closure_new(x0=info*, x1=nups) → x0=ClosureObj*
    //      （obj＝strnew 数据区直用：info@0 nups@8 ups@16..——A64 内部布局；
    //      x86 rt_closure_new 的 bump 直配同构。x86 布局 CLOS_INFO=8 系 rc 头——
    //      A64 strnew 头在 obj−16，data 即 ClosureObj）----
    sel.place("bg_closure_new");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // info*
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // nups
    sel.words.push(e::lsl64(R64::X0, R64::X20, 3)); // 8×nups
    sel.words.push(e::add_imm64(R64::X0, R64::X0, 16, false)); // info+nups
    sel.bl_rt(tabs.strnew); // x0 = bytes（data 起点）
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // obj
    sel.words.push(e::str64(R64::X19, R64::X21, 0)); // info@0
    sel.words.push(e::str64(R64::X20, R64::X21, 8)); // nups@8
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    lib_epilogue(sel, 96);

    // ---- bg_call(x0=callee Val*, x1=实参基址, x2=argc, x3=dst 槽址)
    //      （x86 rt_call 同构选择器侧件——帧链＝机器栈（D206 帧栈全帧遮蔽律）：
    //      被调以自身序言建帧、Ret 走 x29/x30 还帧，blr 返回本例程即回调用方。
    //      tag 分派 FN→递归护栏＋argc 守卫＋blr entry；BUILTIN→tabs.builtin；
    //      余→MSG_CALL_T die_typ。Depth 槽＝rw+56（七槽与 Globals 间 8B 空隙
    //      ——bss 零起步；曾无护栏＝坏递归真机栈溢）----
    sel.place("bg_call");
    lib_prologue(sel, 128);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // callee Val*
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // 实参基址
    sel.words.push(e::mov_reg64(R64::X21, R64::X2)); // argc
    sel.words.push(e::mov_reg64(R64::X22, R64::X3)); // dst 槽址
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // tag
    sel.words.push(e::cmp_imm64(R64::X9, 6)); // TAG_FN
    sel.bcond(C64::Eq, "bc_fn");
    sel.words.push(e::cmp_imm64(R64::X9, 9)); // TAG_BUILTIN
    sel.bcond(C64::Eq, "bc_builtin");
    // 非可调用 → die_typ（MSG_CALL_T＋名(tag)）
    let it_ct = sel.ro_add_die("原生运行时：只能调用函数，得到 ".as_bytes());
    sel.load_ro(R64::X0, it_ct);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, "原生运行时：只能调用函数，得到 ".len());
    sel.words.push(e::mov_reg64(R64::X2, R64::X9));
    sel.bl_rt(tabs.dietyp);
    // —— BUILTIN：tabs.builtin(id, argc, args) → (x0,x1) ——
    sel.place("bc_builtin");
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8)); // id
    sel.words.push(e::mov_reg64(R64::X1, R64::X21));
    sel.words.push(e::mov_reg64(R64::X2, R64::X20));
    sel.bl_rt(tabs.builtin);
    sel.b("bc_ret");
    // —— FN：递归护栏 → argc 守卫 → blr entry ——
    sel.place("bc_fn");
    sel.words.push(e::ldr64(R64::X9, R64::X19, 8)); // ClosureObj*
    sel.words.push(e::mov_reg64(R64::X23, R64::X9));
    // Depth++（[rw+56]）
    // rw 基＝BASE＋RW_OFF_FIXED（常量推导——D257-1 布局 v2 后＝0x1400000；曾漏 BASE＝0x200000 越域）
    sel.words.push(e::movz64(R64::X10, 0, 0));
    sel.words.push(e::movk64(R64::X10, ((BASE + RW_OFF_FIXED) >> 16) as u16, 1));
    sel.words.push(e::ldr64(R64::X11, R64::X10, 56));
    sel.words.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    sel.words.push(e::str64(R64::X11, R64::X10, 56));
    // D385：界＝[DepthMax]（rw+136 档位槽；0＝未设＝语言缺省 2000——x10 仍是 rw 基，
    // x9 此刻已无活值）。快路径指令数不变
    sel.words.push(e::ldr64(R64::X9, R64::X10, A64_DEPTH_MAX_OFF as i64));
    sel.words.push(e::cmp_reg64(R64::X11, R64::X9));
    let b_dok = sel.site_label("bc_dok");
    let b_dmax_def = sel.site_label("bc_dmax_def");
    let b_dmax_die = sel.site_label("bc_dmax_die");
    sel.bcond(C64::Ls, &b_dok);
    sel.cbz(R64::X9, &b_dmax_def);
    sel.place(&b_dmax_die);
    // 之二十三：经 L_DIE_DEEP 组装「原生运行时：递归过深（栈 N 层，顶层 名）」
    // x11＝帧数 depth（已 +1）；名取当前最内活跃帧（调用方）＝CurInfo 槽（此处尚未切换）info*（name_ptr@32、name_len@40）
    load_addr(&mut sel.words, R64::X9, BASE + RW_OFF_FIXED + A64_CURINFO_OFF);
    sel.words.push(e::ldr64(R64::X9, R64::X9, 0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X11));
    sel.words.push(e::ldr64(R64::X1, R64::X9, 32));
    sel.words.push(e::ldr64(R64::X2, R64::X9, 40));
    sel.bl_rt(tabs.die_deep);
    sel.place(&b_dmax_def);
    sel.words.push(e::movz64(R64::X9, 2000, 0));
    sel.words.push(e::cmp_reg64(R64::X11, R64::X9));
    sel.bcond(C64::Ls, &b_dok);
    sel.b(&b_dmax_die);
    sel.place(&b_dok);
    // argc 守卫（参数过多 → INFO toomany 文案 die）
    sel.words.push(e::ldr64(R64::X10, R64::X23, 0)); // info*
    sel.words.push(e::mov_reg64(R64::X24, R64::X10));
    // D316：CurInfo 切换（旧值入 x25——被调若经 try 接住，记录恢复；正常返回
    // 则由 blr 后还原；x86 rt_call 的 [rbp−48] 同律）
    load_addr(&mut sel.words, R64::X10, BASE + RW_OFF_FIXED + A64_CURINFO_OFF);
    sel.words.push(e::ldr64(R64::X25, R64::X10, 0));
    sel.words.push(e::str64(R64::X24, R64::X10, 0));
    sel.words.push(e::ldr64(R64::X11, R64::X24, 8)); // nparams
    sel.words.push(e::cmp_reg64(R64::X21, R64::X11));
    let b_aok = sel.site_label("bc_aok");
    sel.bcond(C64::Ls, &b_aok);
    sel.words.push(e::ldr64(R64::X0, R64::X24, 16)); // toomany ptr（x10 已是
    // CurInfo 槽址——D316 排障：原用 info* 的 x10 被覆盖，改 x24）
    sel.words.push(e::ldr64(R64::X1, R64::X24, 24)); // toomany len
    sel.bl_rt(tabs.die);
    sel.place(&b_aok);
    // —— upvalue 预写（x86 rt_call 同构——blr 不压栈＝被调帧顶＝本例程 sp−16；
    // 槽址＝sp−16−UPTOP−8(u+1)〔frame 消去〕，UPTOP＝INFO.uptop@48＝16nregs+8nlocals；
    // cell 指针自 ClosureObj.ups 内联数组升序读，槽降序写）——
    sel.words.push(e::ldr64(R64::X9, R64::X23, 8)); // nups
    let b_ups = sel.site_label("bc_ups");
    let b_upd = sel.site_label("bc_updone");
    sel.cbz(R64::X9, &b_upd);
    sel.words.push(e::ldr64(R64::X12, R64::X24, 48)); // uptop
    sel.words.push(e::mov_sp64(R64::X13));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 16, false));
    sel.words.push(e::sub_reg64(R64::X13, R64::X13, R64::X12)); // 槽基游标
    sel.words.push(e::add_imm64(R64::X14, R64::X23, 16, false)); // ups 游标
    sel.place(&b_ups);
    sel.cbz(R64::X9, &b_upd); // 回边检查（曾只查入口＝X9 下溢死环）
    sel.words.push(e::ldr64(R64::X10, R64::X14, 0));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 8, false));
    sel.words.push(e::str64(R64::X10, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X14, R64::X14, 8, false));
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    sel.b(&b_ups);
    sel.place(&b_upd);
    // 派发：x9=argc x10=实参基址（被调序言落槽用）——blr entry
    sel.words.push(e::mov_reg64(R64::X9, R64::X21));
    sel.words.push(e::mov_reg64(R64::X10, R64::X20));
    sel.words.push(e::ldr64(R64::X11, R64::X24, 0)); // entry
    sel.words.push(blr_via_x11());
    // D316：走链分类主站点＝blr 后一字（被调帧 [x29+8] 恰此址⇒昙雪帧）
    sel.dispatch_bg = Some(sel.words.len());
    load_addr(&mut sel.words, R64::X10, BASE + RW_OFF_FIXED + A64_CURINFO_OFF);
    sel.words.push(e::str64(R64::X25, R64::X10, 0)); // 正常返回：CurInfo 还原
    // 返回：Depth−1；结果 → [dst]/[dst+8]（x0/x1 = (tag, pay)）
    sel.words.push(e::movz64(R64::X10, 0, 0));
    sel.words.push(e::movk64(R64::X10, ((BASE + RW_OFF_FIXED) >> 16) as u16, 1));
    sel.words.push(e::ldr64(R64::X11, R64::X10, 56));
    sel.words.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    sel.words.push(e::str64(R64::X11, R64::X10, 56));
    sel.words.push(e::str64(R64::X0, R64::X22, 0));
    sel.words.push(e::str64(R64::X1, R64::X22, 8));
    sel.place("bc_ret");
    lib_epilogue(sel, 128);

    // ---- bg_big_from_dec(x0=十进制串 ptr, x1=len) → x0=BigObj*（norm 形；
    //      x86 rt_big_from_dec 逐条转录——全宽 ×10+d Horner：W=len/8+4 limb
    //      清零起步；逐 digit 全 limb ×10+carry〔首 limb +d〕；尾 sign=0/n=W→
    //      bg_norm 剔前导零。x19=串 x20=len x21=bytes x22=digit 游标 x23=carry
    //      x24=limb 游标 x25=digit x26=W）----
    sel.place("bg_big_from_dec");
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // 串
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // len
    // W = len/8 + 4
    sel.words.push(e::movz64(R64::X8, 8, 0));
    sel.words.push(e::udiv64(R64::X0, R64::X20, R64::X8));
    sel.words.push(e::add_imm64(R64::X0, R64::X0, 4, false));
    sel.words.push(e::mov_reg64(R64::X26, R64::X0)); // W
    sel.words.push(e::lsl64(R64::X0, R64::X26, 2)); // W×4
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // bytes
    // 清零 W limb
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.place("bfd_z");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X26));
    let bfd_zd = sel.site_label("bfd_zd");
    sel.bcond(C64::Cs, &bfd_zd);
    limb_shift4!(sel, R64::X10, R64::X9);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::strw32(R64::Zr, R64::X10, 0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bfd_z");
    sel.place(&bfd_zd);
    // 逐 digit：全 limb ×10 + carry（首 limb +d）
    sel.words.push(e::movz64(R64::X22, 0, 0)); // digit 游标
    sel.place("bfd_d");
    sel.words.push(e::cmp_reg64(R64::X22, R64::X20));
    let bfd_dn = sel.site_label("bfd_dn");
    sel.bcond(C64::Cs, &bfd_dn);
    sel.words.push(e::add_reg64(R64::X10, R64::X22, R64::X19));
    sel.words.push(e::ldrb32(R64::X25, R64::X10, 0));
    sel.words.push(e::sub_imm64(R64::X25, R64::X25, 0x30, false)); // d
    sel.words.push(e::movz64(R64::X23, 0, 0)); // carry
    sel.words.push(e::movz64(R64::X24, 0, 0)); // limb 游标
    sel.place("bfd_l");
    sel.words.push(e::cmp_reg64(R64::X24, R64::X26));
    let bfd_ld = sel.site_label("bfd_ld");
    sel.bcond(C64::Cs, &bfd_ld);
    limb_shift4!(sel, R64::X10, R64::X24);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::ldrw32(R64::X11, R64::X10, 0)); // limb
    sel.words.push(e::movz64(R64::X12, 10, 0));
    sel.words.push(e::mul64(R64::X11, R64::X11, R64::X12)); // limb×10
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X23)); // +carry
    sel.words.push(e::cmp_imm64(R64::X24, 0));
    let bfd_nof = sel.site_label("bfd_nof");
    sel.bcond(C64::Ne, &bfd_nof);
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X25)); // 首 limb +d
    sel.place(&bfd_nof);
    sel.words.push(e::strw32(R64::X11, R64::X10, 0)); // 存低 32
    sel.words.push(e::lsr64(R64::X23, R64::X11, 32)); // carry = cur>>32
    sel.words.push(e::add_imm64(R64::X24, R64::X24, 1, false));
    sel.b("bfd_l");
    sel.place(&bfd_ld);
    sel.words.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    sel.b("bfd_d");
    sel.place(&bfd_dn);
    // sign=0／n=W → norm 剔前导零
    sel.words.push(e::sub_imm64(R64::X10, R64::X21, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X10, 0));
    sel.words.push(e::sub_imm64(R64::X10, R64::X21, 8, false));
    sel.words.push(e::str64(R64::X26, R64::X10, 0));
    sel.words.push(e::sub_imm64(R64::X0, R64::X21, 16, false));
    sel.bl("bg_norm"); // x0 = normed（真叶）
    lib_epilogue(sel, 96);

    // ---- bg_mag_divmod(x0=a obj, x1=b obj) → x0=q bytes, x1=r bytes
    //      （幅值长除——x86 rt_mag_divmod 逐条转录：移位减法机。位形：
    //      x19=a x20=b x21=rem bytes x22=q bytes x23=carry；帧槽 nb@80
    //      nb1@88 bits@96 remN@104 qN@112；x24 通用游标）----
    let tab_mag_divmod = sel.words.len();
    sel.place("bg_mag_divmod");
    lib_prologue(sel, 160);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // a
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // b
    // a < b → (0, copy(a))
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_cmp");
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    let b_lt = sel.site_label("md_lt");
    sel.bcond(C64::Lt, &b_lt);
    // nb 落槽；nb1 落槽
    sel.words.push(e::ldr64(R64::X10, R64::X20, 8));
    sel.str_sp(R64::X10, 80);
    sel.words.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    sel.str_sp(R64::X10, 88);
    // bits(a) = 32(na−1) + 64 − clz(zext(顶肢))
    sel.words.push(e::ldr64(R64::X9, R64::X19, 8)); // na
    sel.words.push(e::sub_imm64(R64::X10, R64::X9, 1, false));
    sel.words.push(e::lsl64(R64::X11, R64::X10, 2));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X12, R64::X11, 16)); // 顶肢（zext）
    sel.words.push(e::clz64(R64::X12, R64::X12));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 5));
    sel.words.push(e::add_imm64(R64::X10, R64::X10, 64, false));
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X12)); // bits
    sel.str_sp(R64::X10, 96);
    // 分配 rem（nb1×4）/q（na×4）
    sel.ldr_sp(R64::X0, 88);
    sel.words.push(e::lsl64(R64::X0, R64::X0, 2));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // rem bytes
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8));
    sel.words.push(e::lsl64(R64::X0, R64::X0, 2));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::mov_reg64(R64::X22, R64::X0)); // q bytes
    // 头：rem sign=0 N=nb1；q sign=0 N=na
    sel.words.push(e::sub_imm64(R64::X10, R64::X21, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X10, 0));
    sel.ldr_sp(R64::X11, 88);
    sel.words.push(e::str64(R64::X11, R64::X10, 8));
    sel.words.push(e::sub_imm64(R64::X10, R64::X22, 16, false));
    sel.words.push(e::str64(R64::Zr, R64::X10, 0));
    sel.words.push(e::ldr64(R64::X11, R64::X19, 8));
    sel.words.push(e::str64(R64::X11, R64::X10, 8));
    // remN/qN 落槽（计数驱动——M5b-24 同律）
    sel.ldr_sp(R64::X10, 88);
    sel.str_sp(R64::X10, 104);
    sel.words.push(e::ldr64(R64::X10, R64::X19, 8));
    sel.str_sp(R64::X10, 112);
    // 清零 rem（0..remN）
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.place("md_zr");
    sel.ldr_sp(R64::X11, 104);
    sel.words.push(e::cmp_reg64(R64::X25, R64::X11));
    let b_zq = sel.site_label("md_zq");
    sel.bcond(C64::Cs, &b_zq);
    limb_shift4!(sel, R64::X10, R64::X25);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::strw32(R64::Zr, R64::X10, 0));
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    sel.b("md_zr");
    sel.place(&b_zq);
    // 清零 q（0..qN）
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.place("md_zqa");
    sel.ldr_sp(R64::X11, 112);
    sel.words.push(e::cmp_reg64(R64::X25, R64::X11));
    let b_loop = sel.site_label("md_loop");
    sel.bcond(C64::Cs, &b_loop);
    limb_shift4!(sel, R64::X10, R64::X25);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X22));
    sel.words.push(e::strw32(R64::Zr, R64::X10, 0));
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    sel.b("md_zqa");
    // —— 主循环：i 自 bits−1 递减至 0 ——
    sel.place(&b_loop);
    sel.ldr_sp(R64::X10, 96);
    sel.words.push(e::cmp_imm64(R64::X10, 0));
    let b_end = sel.site_label("md_end");
    sel.bcond(C64::Eq, &b_end);
    sel.words.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    sel.str_sp(R64::X10, 96); // i
    // bit = (a.limbs[i>>5] >> (i&31)) & 1
    sel.words.push(e::lsr64(R64::X11, R64::X10, 5));
    sel.words.push(e::lsl64(R64::X11, R64::X11, 2));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X19));
    sel.words.push(e::ldrw32(R64::X12, R64::X11, 16)); // limb
    sel.words.push(e::movz64(R64::X13, 31, 0));
    sel.words.push(0x8A0D014D); // and x13, x10, x13（i&31）
    sel.words.push(e::lsrv64(R64::X12, R64::X12, R64::X13));
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(0x8A0E018C); // and x12, x12, x14（bit——AND 非 ANDS XZR 形恒零〔本批排障⑫〕）
    // rem = rem<<1 | bit（carry 链 0..nb1）
    sel.words.push(e::mov_reg64(R64::X23, R64::X12)); // carry = bit
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.place("md_sh");
    sel.ldr_sp(R64::X11, 88);
    sel.words.push(e::cmp_reg64(R64::X25, R64::X11));
    let b_shd = sel.site_label("md_shd");
    sel.bcond(C64::Hi, &b_shd);
    limb_shift4!(sel, R64::X10, R64::X25);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::ldrw32(R64::X9, R64::X10, 0)); // t
    sel.words.push(e::lsl64(R64::X11, R64::X9, 1));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X23)); // |carry
    sel.words.push(e::strw32(R64::X11, R64::X10, 0));
    sel.words.push(e::lsr64(R64::X23, R64::X9, 31)); // 新 carry
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    sel.b("md_sh");
    // —— rem ≥ b？——
    sel.place(&b_shd);
    // 顶肢非零 → rem ≥ 2^(32nb) > b
    sel.ldr_sp(R64::X10, 80);
    limb_shift4!(sel, R64::X10, R64::X10);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::ldrw32(R64::X9, R64::X10, 0));
    let b_sub = sel.site_label("md_sub");
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Ne, &b_sub);
    // 逐肢比 nb−1..0（全等→sub；小→nos）
    sel.ldr_sp(R64::X25, 80);
    sel.place("md_cmpl");
    sel.words.push(e::cmp_imm64(R64::X25, 0));
    sel.bcond(C64::Eq, &b_sub);
    sel.words.push(e::sub_imm64(R64::X25, R64::X25, 1, false));
    limb_shift4!(sel, R64::X10, R64::X25);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::ldrw32(R64::X9, R64::X10, 0)); // rem 肢
    limb_shift4!(sel, R64::X11, R64::X25);
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X20));
    sel.words.push(e::ldrw32(R64::X12, R64::X11, 16)); // b 肢
    sel.words.push(e::cmp_reg64(R64::X9, R64::X12));
    sel.bcond(C64::Hi, &b_sub);
    let b_nos = sel.site_label("md_nos");
    sel.bcond(C64::Cc, &b_nos);
    sel.b("md_cmpl"); // 相等——续比
    // —— rem −= b（借位链 0..nb1；b 越界肢取 0——M5b-27/D098 同律）——
    sel.place(&b_sub);
    sel.words.push(e::movz64(R64::X23, 0, 0)); // borrow
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.place("md_sb");
    sel.ldr_sp(R64::X11, 88);
    sel.words.push(e::cmp_reg64(R64::X25, R64::X11));
    let b_qb = sel.site_label("md_qb");
    sel.bcond(C64::Cs, &b_qb);
    limb_shift4!(sel, R64::X10, R64::X25);
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X21));
    sel.words.push(e::ldrw32(R64::X9, R64::X10, 0)); // t = rem 肢
    // b 肢（越界取 0）——x25 < nb 装肢；否则 0 直跳减法（曾 b md_bgd＝ldrw32
    // 用残 x11 读垃圾址〔本批排障⑬——x86 jmp md_bgd 跳过装载非读取〕）
    let b_bok = sel.site_label("md_bok");
    let b_sbgo = sel.site_label("md_sbgo");
    sel.ldr_sp(R64::X11, 80);
    sel.words.push(e::cmp_reg64(R64::X25, R64::X11));
    sel.bcond(C64::Cc, &b_bok);
    sel.words.push(e::movz64(R64::X12, 0, 0));
    sel.b(&b_sbgo);
    sel.place(&b_bok);
    limb_shift4!(sel, R64::X11, R64::X25);
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X20));
    sel.words.push(e::ldrw32(R64::X12, R64::X11, 16)); // b 肢
    sel.place(&b_sbgo);
    sel.words.push(e::sub_reg64(R64::X9, R64::X9, R64::X12));
    // 末次减用 SUBS 置旗（x86 sub 置旗——曾 plain sub 后读旗＝陈旗〔D255-3b
    // 根因：borrow 链 LT 读到循环 cmp 的陈 N 位〕）；x86 jS＝SF1 严格对位 MI
    // （LT＝N≠V——减 1 可溢出置 V，借位判定会被 V 干扰）
    sel.words.push(e::subs64(R64::X9, R64::X9, R64::X23));
    let b_sbb = sel.site_label("md_sbb");
    sel.bcond(C64::Mi, &b_sbb); // 负 → 借位
    sel.words.push(e::movz64(R64::X23, 0, 0));
    sel.b("md_sbs");
    sel.place(&b_sbb);
    // +2^32（0x1_0000_0000）
    sel.words.push(e::movz64(R64::X11, 1, 0));
    sel.words.push(e::lsl64(R64::X11, R64::X11, 32));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X11));
    sel.words.push(e::movz64(R64::X23, 1, 0));
    sel.place("md_sbs");
    sel.words.push(e::strw32(R64::X9, R64::X10, 0));
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    sel.b("md_sb");
    // —— 置商位：q |= 1<<(i&31)（word = i>>5）——
    sel.place(&b_qb);
    sel.ldr_sp(R64::X10, 96); // i
    // 字址＝(i>>5)×4（曾 i>>3＝⌊i/8⌋≠⌊i/32⌋·4——i=31 写到 q+3 字节未对齐
    // ＝q=2^55 误值〔D255-3b 排障③；100÷7 的 i≤6 恰两者皆 0 故 unit 溜过〕；
    // 另曾 lsl64(i,5) 死行残留）
    sel.words.push(e::lsr64(R64::X11, R64::X10, 5));
    sel.words.push(e::lsl64(R64::X11, R64::X11, 2)); // word×4
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X22));
    sel.words.push(e::movz64(R64::X12, 1, 0));
    sel.words.push(e::movz64(R64::X13, 31, 0));
    sel.words.push(0x8A0D014D); // and x13, x10, x13（i&31——曾 XZR 形恒零）
    sel.words.push(e::lslv64(R64::X12, R64::X12, R64::X13)); // 1<<bit
    sel.words.push(e::ldrw32(R64::X9, R64::X11, 0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X12)); // OR（位未置——加合法）
    sel.words.push(e::strw32(R64::X9, R64::X11, 0));
    sel.b(&b_loop);
    sel.place(&b_nos);
    sel.b(&b_loop);
    // —— 收尾：norm q → x22 持 obj；norm r ——
    sel.place(&b_end);
    // norm r 先（x21=rem bytes——norm q 后 x21 被覆写则 r 不可达〔排障⑭〕）
    sel.words.push(e::sub_imm64(R64::X0, R64::X21, 16, false));
    sel.bl("bg_norm");
    sel.words.push(e::mov_reg64(R64::X20, R64::X0)); // r obj
    sel.words.push(e::sub_imm64(R64::X0, R64::X22, 16, false));
    sel.bl("bg_norm");
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // q obj
    // —— md_lt：q = 0；r = copy(a) ——（寄存器随 b_fin 返回约定：x21=q obj
    // x20=r obj——曾 q→x22/r→x21＝返回面换位〔D255-3b 排障②——a<b 案 q=copy(a)
    // r=b 全倒〕；b 仅 memcpy 源 a 之外无用，x20 可覆）
    let b_fin = sel.site_label("md_fin");
    sel.b(&b_fin);
    sel.place(&b_lt);
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::sub_imm64(R64::X21, R64::X0, 16, false)); // q obj
    sel.words.push(e::str64(R64::Zr, R64::X21, 0)); // sign
    sel.words.push(e::str64(R64::Zr, R64::X21, 8)); // n
    sel.words.push(e::ldr64(R64::X0, R64::X19, 8));
    sel.words.push(e::lsl64(R64::X0, R64::X0, 2));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::sub_imm64(R64::X20, R64::X0, 16, false)); // r obj
    sel.words.push(e::str64(R64::Zr, R64::X20, 0)); // sign
    sel.words.push(e::ldr64(R64::X10, R64::X19, 8));
    sel.words.push(e::str64(R64::X10, R64::X20, 8)); // n = na
    sel.words.push(e::add_imm64(R64::X0, R64::X20, 16, false));
    sel.words.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    sel.words.push(e::ldr64(R64::X2, R64::X19, 8));
    sel.words.push(e::lsl64(R64::X2, R64::X2, 2));
    sel.bl_rt(tabs.memcpy);
    sel.place(&b_fin);
    // 返回 (x0,x1) = (q obj, r obj)
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    lib_epilogue(sel, 160);

    // ---- bg_big_divmod(x0=a, x1=b) → x0=商 obj, x1=余 obj
    //      （x86 rt_big_divmod 逐条：b==0 die DIV0 → mag_divmod → 符号
    //      （q=sa^sb、r=sa）→ floor 调整（r≠0 且 sa≠sb → q−1/r+b））----
    let tab_big_divmod = sel.words.len();
    sel.place("bg_big_divmod");
    lib_prologue(sel, 96);
    let b_fin2 = sel.site_label("dm_fin2");
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // a
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // b
    sel.words.push(e::ldr64(R64::X9, R64::X20, 8));
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    let b_dmok = sel.site_label("dm_ok");
    sel.bcond(C64::Ne, &b_dmok);
    sel.die_msg(tabs, "原生运行时：除以零");
    sel.place(&b_dmok);
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_divmod"); // x0=q x1=r
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // q
    sel.words.push(e::mov_reg64(R64::X22, R64::X1)); // r
    // 符号：q n>0 → sa^sb
    sel.words.push(e::ldr64(R64::X9, R64::X21, 8));
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    let b_rs = sel.site_label("dm_rs");
    sel.bcond(C64::Eq, &b_rs);
    sel.words.push(e::ldr64(R64::X10, R64::X19, 0));
    sel.words.push(e::ldr64(R64::X11, R64::X20, 0));
    sel.words.push(e::eor_reg64(R64::X10, R64::X10, R64::X11));
    sel.words.push(e::str64(R64::X10, R64::X21, 0));
    sel.place(&b_rs);
    // r n>0 → sa（r.n==0 跳 dm_adj＝floor 检查重入——x86 同构）
    sel.words.push(e::ldr64(R64::X9, R64::X22, 8));
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    let b_adj = sel.site_label("dm_adj");
    sel.bcond(C64::Eq, &b_adj);
    sel.words.push(e::ldr64(R64::X10, R64::X19, 0));
    sel.words.push(e::str64(R64::X10, R64::X22, 0));
    sel.place(&b_adj);
    // floor 调整：r≠0 且 sa≠sb → q−1/r+b
    sel.words.push(e::ldr64(R64::X9, R64::X22, 8));
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Eq, &b_fin2);
    sel.words.push(e::ldr64(R64::X10, R64::X19, 0));
    sel.words.push(e::ldr64(R64::X11, R64::X20, 0));
    sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
    sel.bcond(C64::Eq, &b_fin2);
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.bl("bg_from_i64"); // x0 = BIG(1)
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.words.push(e::mov_reg64(R64::X1, R64::X23));
    sel.bl("bg_big_sub"); // q−1
    sel.words.push(e::mov_reg64(R64::X21, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_big_add"); // r+b
    sel.words.push(e::mov_reg64(R64::X22, R64::X0));
    sel.place(&b_fin2);
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.words.push(e::mov_reg64(R64::X1, R64::X22));
    lib_epilogue(sel, 96);

    // ---- bg_powf_int(x0=底 f64 位形, x1=指数幅值 u64) → x0=结果位形 ----
    //      M7 powf_int 同构同序（acc=1；奇位乘底＋底平方＋指数右移；叶函数）
    sel.place("bg_powf_int");
    sel.words.push(e::fmov_d_gpr(0, R64::X0));
    flt_cst(sel, R64::X9, 0x3FF0_0000_0000_0000);
    sel.words.push(e::fmov_d_gpr(1, R64::X9)); // acc = 1.0
    sel.cbz(R64::X1, "pwfi_done");
    sel.place("pwfi_lp");
    sel.tbz(R64::X1, 0, "pwfi_nomul");
    sel.words.push(e::fmul_d(1, 1, 0));
    sel.place("pwfi_nomul");
    sel.words.push(e::fmul_d(0, 0, 0));
    sel.words.push(e::lsr64(R64::X1, R64::X1, 1));
    sel.cbnz(R64::X1, "pwfi_lp");
    sel.place("pwfi_done");
    sel.words.push(e::fmov_gpr_d(R64::X0, 1));
    sel.words.push(e::ret());

    // ---- bg_powf_neg(x0=底 f64 位形, x1=指数幅值 u64 ≥ 1) → x0=base^(−e) 位形 ----
    //      x86 rt_powf_neg 逐条同构（D393）：全幅幂有限 → 1.0/r；上溢 → 看半指数
    //      h=e>>1：h 次幂也上溢 → 带符零；否则 p=1.0/base^h、p*p/base^(e&1)。
    //      不递归。底/指数存 x19/x20、p 与 p*p 存 x21/x22——lib_prologue 保全。
    sel.place("bg_powf_neg");
    lib_prologue(sel, 144);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.bl("bg_powf_int");
    sel.words.push(e::lsl64(R64::X9, R64::X0, 1));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 53));
    sel.words.push(e::cmp_imm64(R64::X9, 0x7FF));
    sel.bcond(C64::Eq, "pwn_split");
    flt_cst(sel, R64::X9, 0x3FF0_0000_0000_0000); // 1.0
    sel.words.push(e::fmov_d_gpr(1, R64::X9));
    sel.words.push(e::fmov_d_gpr(0, R64::X0));
    sel.words.push(e::fdiv_d(0, 1, 0)); // 1.0 / r
    sel.words.push(e::fmov_gpr_d(R64::X0, 0));
    sel.b("pwn_ret");
    sel.place("pwn_split");
    sel.words.push(e::lsr64(R64::X1, R64::X20, 1)); // h = e>>1
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.bl("bg_powf_int");
    sel.words.push(e::lsl64(R64::X9, R64::X0, 1));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 53));
    sel.words.push(e::cmp_imm64(R64::X9, 0x7FF));
    sel.bcond(C64::Eq, "pwn_zero");
    flt_cst(sel, R64::X9, 0x3FF0_0000_0000_0000); // 1.0
    sel.words.push(e::fmov_d_gpr(1, R64::X9));
    sel.words.push(e::fmov_d_gpr(0, R64::X0));
    sel.words.push(e::fdiv_d(0, 1, 0)); // d0 = p
    sel.words.push(e::fmov_gpr_d(R64::X21, 0));
    sel.words.push(e::fmov_d_gpr(1, R64::X21));
    sel.words.push(e::fmul_d(0, 0, 1)); // d0 = p*p
    sel.words.push(e::fmov_gpr_d(R64::X22, 0));
    sel.words.push(e::ubfx64(R64::X1, R64::X20, 0, 1)); // e&1
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.bl("bg_powf_int"); // x0 = base^(e&1)
    sel.words.push(e::fmov_d_gpr(1, R64::X22));
    sel.words.push(e::fmov_d_gpr(0, R64::X0));
    sel.words.push(e::fdiv_d(0, 1, 0)); // p*p / base^(e&1)
    sel.words.push(e::fmov_gpr_d(R64::X0, 0));
    sel.b("pwn_ret");
    sel.place("pwn_zero");
    sel.words.push(e::lsr64(R64::X9, R64::X19, 63)); // sign(base)
    sel.words.push(e::and_reg64(R64::X9, R64::X9, R64::X20)); // × (e&1)
    sel.words.push(e::lsl64(R64::X9, R64::X9, 63)); // 符号位
    sel.words.push(e::mov_reg64(R64::X0, R64::X9)); // ±0.0
    sel.place("pwn_ret");
    lib_epilogue(sel, 144);

    // ---- bg_big_to_f64(x0=BigObj*) → x0=f64 位形 ----
    //      x86 rt_big_to_f64 逐条同构：高 64 位窗（round-to-odd——被弃位非零置
    //      LSB，使二次舍入正确）→ scvtf → ×2^exp；exp>1024 或乘后 inf →
    //      die MSG_TOOF64（VM ops::big_to_f64 同判同文）。x19=obj x20=sign
    //      x21=n x22=顶肢址 x23=s x24=k x25=窗 x26=limb[s+2] x27=64−k
    sel.place("bg_big_to_f64");
    lib_prologue(sel, 144);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::ldr64(R64::X20, R64::X19, 0)); // sign
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // n
    sel.cbnz(R64::X21, "btf_nz");
    sel.words.push(e::movz64(R64::X0, 0, 0)); // 零 → +0.0
    sel.b("btf_ret0");
    sel.place("btf_nz");
    // 顶肢址＝obj+16+4(n−1)
    sel.words.push(e::sub_imm64(R64::X9, R64::X21, 1, false));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 2));
    sel.words.push(e::add_reg64(R64::X22, R64::X19, R64::X9));
    sel.words.push(e::add_imm64(R64::X22, R64::X22, 16, false));
    sel.words.push(e::ldrw32(R64::X10, R64::X22, 0));
    sel.words.push(e::clz64(R64::X11, R64::X10));
    sel.words.push(e::lsl64(R64::X12, R64::X21, 5)); // 32n
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 32, false));
    sel.words.push(e::sub_reg64(R64::X12, R64::X12, R64::X11)); // bits
    sel.words.push(e::cmp_imm64(R64::X12, 64));
    sel.bcond(C64::Le, "btf_small");
    // s=(bits−64)>>5、k=(bits−64)&31
    sel.words.push(e::sub_imm64(R64::X13, R64::X12, 64, false));
    sel.words.push(e::lsr64(R64::X23, R64::X13, 5));
    sel.words.push(e::ubfx64(R64::X24, R64::X13, 0, 5));
    // &limb[s] → x9
    sel.words.push(e::lsl64(R64::X9, R64::X23, 2));
    sel.words.push(e::add_reg64(R64::X9, R64::X19, R64::X9));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    sel.words.push(e::ldrw32(R64::X25, R64::X9, 0));
    sel.words.push(e::ldrw32(R64::X10, R64::X9, 4));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 32));
    sel.words.push(e::orr_reg64(R64::X25, R64::X25, R64::X10));
    // limb[s+2]（s+2 ≥ n → 0）
    sel.words.push(e::add_imm64(R64::X10, R64::X23, 2, false));
    sel.words.push(e::cmp_reg64(R64::X10, R64::X21));
    sel.bcond(C64::Cs, "btf_s2zero");
    sel.words.push(e::lsl64(R64::X10, R64::X23, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X19, R64::X10));
    sel.words.push(e::add_imm64(R64::X10, R64::X10, 16, false));
    sel.words.push(e::ldrw32(R64::X26, R64::X10, 8));
    sel.b("btf_shr");
    sel.place("btf_s2zero");
    sel.words.push(e::movz64(R64::X26, 0, 0));
    sel.place("btf_shr");
    sel.cbz(R64::X24, "btf_noshr");
    sel.words.push(e::movz64(R64::X27, 64, 0));
    sel.words.push(e::sub_reg64(R64::X27, R64::X27, R64::X24));
    sel.words.push(e::lsrv64(R64::X25, R64::X25, R64::X24));
    sel.words.push(e::lslv64(R64::X26, R64::X26, R64::X27));
    sel.words.push(e::orr_reg64(R64::X25, R64::X25, R64::X26));
    // round-to-odd：limb[s] 低 k 位 + limbs[0..s) 任一非零 → 窗 |= 1
    sel.words.push(e::ldrw32(R64::X10, R64::X9, 0));
    sel.words.push(e::movz64(R64::X11, 1, 0));
    sel.words.push(e::lslv64(R64::X11, R64::X11, R64::X24));
    sel.words.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    sel.words.push(e::and_reg64(R64::X10, R64::X10, R64::X11));
    sel.words.push(e::movz64(R64::X28, 0, 0)); // j（x12=bits 不可踩）
    sel.place("btf_scan");
    sel.words.push(e::cmp_reg64(R64::X28, R64::X23));
    sel.bcond(C64::Cs, "btf_scan_done");
    sel.words.push(e::lsl64(R64::X13, R64::X28, 2));
    sel.words.push(e::add_reg64(R64::X13, R64::X19, R64::X13));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 16, false));
    sel.words.push(e::ldrw32(R64::X13, R64::X13, 0));
    sel.words.push(e::orr_reg64(R64::X10, R64::X10, R64::X13));
    sel.words.push(e::add_imm64(R64::X28, R64::X28, 1, false));
    sel.b("btf_scan");
    sel.place("btf_scan_done");
    sel.cbz(R64::X10, "btf_noshr");
    sel.words.push(e::movz64(R64::X11, 1, 0));
    sel.words.push(e::orr_reg64(R64::X25, R64::X25, R64::X11));
    sel.place("btf_noshr");
    sel.b("btf_tail");
    // bits ≤ 64：尾数＝全值（1–2 肢）
    sel.place("btf_small");
    sel.words.push(e::ldrw32(R64::X25, R64::X19, 16));
    sel.words.push(e::cmp_imm64(R64::X21, 1));
    sel.bcond(C64::Le, "btf_tail");
    sel.words.push(e::ldrw32(R64::X10, R64::X19, 20));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 32));
    sel.words.push(e::orr_reg64(R64::X25, R64::X25, R64::X10));
    sel.place("btf_tail");
    // exp = bits − fls(窗) = bits − 64 + clz(窗)
    sel.words.push(e::clz64(R64::X10, R64::X25));
    sel.words.push(e::sub_imm64(R64::X11, R64::X12, 64, false));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X10));
    sel.words.push(e::cmp_imm64(R64::X11, 1024));
    sel.bcond(C64::Gt, "btf_too");
    sel.words.push(e::movz64(R64::X13, 1023, 0));
    sel.words.push(e::cmp_reg64(R64::X11, R64::X13));
    sel.bcond(C64::Le, "btf_sc");
    sel.words.push(e::mov_reg64(R64::X11, R64::X13));
    sel.place("btf_sc");
    sel.words.push(e::add_imm64(R64::X13, R64::X11, 1023, false));
    sel.words.push(e::lsl64(R64::X13, R64::X13, 52)); // scale 位形
    // bit63 置位 → 折半（round-to-odd 保奇），转后 ×2
    sel.words.push(e::lsr64(R64::X14, R64::X25, 63));
    sel.cbz(R64::X14, "btf_cv");
    sel.words.push(e::lsr64(R64::X10, R64::X25, 1));
    sel.words.push(e::movz64(R64::X11, 1, 0));
    sel.words.push(e::and_reg64(R64::X11, R64::X25, R64::X11));
    sel.words.push(e::orr_reg64(R64::X10, R64::X10, R64::X11));
    sel.words.push(e::mov_reg64(R64::X25, R64::X10));
    sel.place("btf_cv");
    sel.words.push(e::scvtf_d(0, R64::X25));
    sel.words.push(e::fmov_d_gpr(1, R64::X13));
    sel.words.push(e::fmul_d(0, 0, 1));
    sel.cbz(R64::X14, "btf_nod");
    flt_cst(sel, R64::X9, 0x4000_0000_0000_0000);
    sel.words.push(e::fmov_d_gpr(2, R64::X9));
    sel.words.push(e::fmul_d(0, 0, 2));
    sel.place("btf_nod");
    sel.words.push(e::fmov_gpr_d(R64::X0, 0));
    // inf/NaN 后查（VM is_infinite → Err 同文）
    sel.words.push(e::lsl64(R64::X9, R64::X0, 1));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 53));
    sel.words.push(e::cmp_imm64(R64::X9, 0x7FF));
    sel.bcond(C64::Eq, "btf_too");
    sel.cbz(R64::X20, "btf_ret0");
    flt_cst(sel, R64::X9, 0x8000_0000_0000_0000);
    sel.words.push(e::eor_reg64(R64::X0, R64::X0, R64::X9));
    sel.place("btf_ret0");
    lib_epilogue(sel, 144);
    sel.place("btf_too");
    sel.die_msg(tabs, MSG_TOOF64);

    // ---- bg_pow(x0=tagA, x1=payA, x2=tagB, x3=payB) → x0=tagR, x1=payR ----
    //      x86 emit_pow_val＋rt_pow/rt_pow_b/rt_pow_eb 同域分派：
    //      FLT 参与 → 浮点共享臂（非整/超界/非有限明 die）；INT^INT 快路
    //      （est 128 位＋smulh 溢出判——溢出升格 bg_pow_bin）；BIG 底正指数
    //      （特例先于指数域）；BIG 指数（x86 rt_pow_eb 同判：负→指数过大、
    //      n==1 尾接、n==2 est、n≥3 指数过大）。非数 → 对名 die（VM 同文）。
    sel.place("bg_pow");
    lib_prologue(sel, 144);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // tagA
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // payA
    sel.words.push(e::mov_reg64(R64::X21, R64::X2)); // tagB
    sel.words.push(e::mov_reg64(R64::X22, R64::X3)); // payB
    sel.words.push(e::cmp_imm64(R64::X19, TAG_FLT as u16));
    sel.bcond(C64::Eq, "pw_flt");
    sel.words.push(e::cmp_imm64(R64::X21, TAG_FLT as u16));
    sel.bcond(C64::Eq, "pw_flt");
    // 类型面：a ∈ {INT,BIG}、b ∈ {INT,BIG}；余 → 对名 die
    sel.words.push(e::cmp_imm64(R64::X19, TAG_INT as u16));
    sel.bcond(C64::Eq, "pw_a_ok");
    sel.words.push(e::cmp_imm64(R64::X19, TAG_BIG as u16));
    sel.bcond(C64::Eq, "pw_a_ok");
    sel.b("pw_pair");
    sel.place("pw_a_ok");
    sel.words.push(e::cmp_imm64(R64::X21, TAG_INT as u16));
    sel.bcond(C64::Eq, "pw_lb");
    sel.words.push(e::cmp_imm64(R64::X21, TAG_BIG as u16));
    sel.bcond(C64::Eq, "pw_leb");
    sel.b("pw_pair");
    // 指数 INT（x22 有符号）：负 → 浮点倒数臂；否则按底 tag 分派
    sel.place("pw_lb");
    sel.tbnz(R64::X22, 63, "pw_fltneg");
    sel.words.push(e::cmp_imm64(R64::X19, TAG_BIG as u16));
    sel.bcond(C64::Eq, "pw_bigbase");
    sel.b("pw_intbase");

    // —— BIG 指数（底 INT/BIG——x86 rt_pow_eb 同判）——
    sel.place("pw_leb");
    sel.words.push(e::ldr64(R64::X9, R64::X22, 0)); // sign
    sel.cbnz(R64::X9, "pw_die_exp"); // 负 BIG 指数 → 指数过大（x86 同判）
    sel.words.push(e::cmp_imm64(R64::X19, TAG_INT as u16));
    sel.bcond(C64::Ne, "pw_leb_big");
    sel.cbz(R64::X20, "pw_leb_zero_int");
    sel.words.push(e::cmp_imm64(R64::X20, 1));
    sel.bcond(C64::Eq, "pw_ret_int_one");
    flt_cst(sel, R64::X9, u64::MAX);
    sel.words.push(e::cmp_reg64(R64::X20, R64::X9));
    sel.bcond(C64::Eq, "pw_leb_m1_int");
    sel.b("pw_leb_gen");
    sel.place("pw_leb_big");
    sel.words.push(e::ldr64(R64::X9, R64::X20, 8)); // n
    sel.cbz(R64::X9, "pw_leb_zero_big");
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    sel.bcond(C64::Ne, "pw_leb_gen");
    sel.words.push(e::ldrw32(R64::X10, R64::X20, 16));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond(C64::Ne, "pw_leb_gen");
    sel.words.push(e::ldr64(R64::X9, R64::X20, 0)); // sign
    sel.cbnz(R64::X9, "pw_leb_m1_big");
    sel.b("pw_ret_int_one");
    sel.place("pw_leb_zero_int");
    sel.place("pw_leb_zero_big");
    sel.words.push(e::ldr64(R64::X9, R64::X22, 8)); // exp n
    sel.cbz(R64::X9, "pw_ret_int_one"); // x^0
    sel.b("pw_ret_int_zero");
    sel.place("pw_leb_m1_int");
    sel.place("pw_leb_m1_big");
    sel.words.push(e::ldr64(R64::X9, R64::X22, 8));
    sel.cbz(R64::X9, "pw_ret_int_one");
    sel.words.push(e::ldrw32(R64::X10, R64::X22, 16));
    sel.words.push(e::movz64(R64::X9, 1, 0));
    sel.words.push(e::and_reg64(R64::X10, R64::X10, R64::X9));
    sel.cbnz(R64::X10, "pw_ret_int_m1");
    sel.b("pw_ret_int_one");
    sel.place("pw_leb_gen");
    sel.words.push(e::ldr64(R64::X9, R64::X22, 8)); // exp n
    sel.cbz(R64::X9, "pw_ret_int_one"); // x^0 = 1
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    sel.bcond(C64::Ne, "pw_leb_n2");
    sel.words.push(e::ldrw32(R64::X22, R64::X22, 16)); // exp = limb0（< 2^32）
    sel.words.push(e::movz64(R64::X21, TAG_INT as u16, 0));
    sel.b("pw_lb");
    sel.place("pw_leb_n2");
    sel.words.push(e::cmp_imm64(R64::X9, 2));
    sel.bcond(C64::Ne, "pw_die_exp"); // n ≥ 3：值 ≥ 2^64 超 u64 → 指数过大
    sel.b("pw_die_est"); // n == 2：est 恒超（结果过大）

    // —— INT 底 ^ INT 指数（非负）——
    sel.place("pw_intbase");
    sel.cbz(R64::X20, "pw_ib_zero");
    sel.words.push(e::cmp_imm64(R64::X20, 1));
    sel.bcond(C64::Eq, "pw_ret_int_one");
    flt_cst(sel, R64::X9, u64::MAX);
    sel.words.push(e::cmp_reg64(R64::X20, R64::X9));
    sel.bcond(C64::Eq, "pw_ib_m1");
    sel.b("pw_ib_gen");
    sel.place("pw_ib_zero");
    sel.cbz(R64::X22, "pw_ret_int_one");
    sel.b("pw_ret_int_zero");
    sel.place("pw_ib_m1");
    sel.words.push(e::movz64(R64::X9, 1, 0));
    sel.words.push(e::and_reg64(R64::X9, R64::X22, R64::X9));
    sel.cbnz(R64::X9, "pw_ret_int_m1");
    sel.b("pw_ret_int_one");
    sel.place("pw_ib_gen");
    // |base| → bits = 64 − clz
    sel.words.push(e::mov_reg64(R64::X23, R64::X20));
    sel.tbnz(R64::X23, 63, "pw_ib_absneg");
    sel.b("pw_ib_abs");
    sel.place("pw_ib_absneg");
    sel.words.push(e::sub_reg64(R64::X23, R64::Zr, R64::X23));
    sel.place("pw_ib_abs");
    sel.words.push(e::clz64(R64::X24, R64::X23));
    sel.words.push(e::movz64(R64::X9, 64, 0));
    sel.words.push(e::sub_reg64(R64::X24, R64::X9, R64::X24)); // bits
    // est_digits = bits×exp/4 > 1e6 → 结果过大（128 位积）
    sel.words.push(e::mul64(R64::X9, R64::X24, R64::X22));
    sel.words.push(e::umulh64(R64::X10, R64::X24, R64::X22));
    sel.cbnz(R64::X10, "pw_die_est");
    sel.words.push(e::lsr64(R64::X9, R64::X9, 2));
    flt_cst(sel, R64::X11, 1_000_000);
    sel.words.push(e::cmp_reg64(R64::X9, R64::X11));
    sel.bcond(C64::Hi, "pw_die_est");
    // 指数域（u32——VM 中 est 恒先炸，死码保序）
    sel.words.push(e::lsr64(R64::X9, R64::X22, 32));
    sel.cbnz(R64::X9, "pw_die_exp");
    sel.words.push(e::mov_reg64(R64::X27, R64::X22)); // 原指数（升格重取）
    sel.words.push(e::movz64(R64::X25, 1, 0)); // acc
    sel.words.push(e::mov_reg64(R64::X26, R64::X20)); // base
    sel.words.push(e::mov_reg64(R64::X24, R64::X22)); // e
    sel.place("pw_ib_loop");
    sel.cbz(R64::X24, "pw_ib_done");
    sel.tbz(R64::X24, 0, "pw_ib_sqr");
    sel.words.push(e::mul64(R64::X9, R64::X25, R64::X26));
    sel.words.push(e::smulh64(R64::X10, R64::X25, R64::X26));
    sel.words.push(e::asr64(R64::X11, R64::X9, 63));
    sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
    sel.bcond(C64::Ne, "pw_ib_big");
    sel.words.push(e::mov_reg64(R64::X25, R64::X9));
    sel.place("pw_ib_sqr");
    sel.words.push(e::lsr64(R64::X24, R64::X24, 1));
    sel.cbz(R64::X24, "pw_ib_done");
    sel.words.push(e::mul64(R64::X9, R64::X26, R64::X26));
    sel.words.push(e::smulh64(R64::X10, R64::X26, R64::X26));
    sel.words.push(e::asr64(R64::X11, R64::X9, 63));
    sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
    sel.bcond(C64::Ne, "pw_ib_big");
    sel.words.push(e::mov_reg64(R64::X26, R64::X9));
    sel.b("pw_ib_loop");
    sel.place("pw_ib_done");
    sel.words.push(e::movz64(R64::X0, TAG_INT as u16, 0));
    sel.words.push(e::mov_reg64(R64::X1, R64::X25));
    lib_epilogue(sel, 144);
    sel.place("pw_ib_big");
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X27));
    sel.bl("bg_pow_bin");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::movz64(R64::X0, TAG_BIG as u16, 0));
    lib_epilogue(sel, 144);

    // —— BIG 底 ^ INT 指数（非负）——
    sel.place("pw_bigbase");
    sel.words.push(e::ldr64(R64::X9, R64::X20, 8)); // n
    sel.cbz(R64::X9, "pw_bb_zero");
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    sel.bcond(C64::Ne, "pw_bb_gen");
    sel.words.push(e::ldrw32(R64::X10, R64::X20, 16));
    sel.words.push(e::cmp_imm64(R64::X10, 1));
    sel.bcond(C64::Ne, "pw_bb_gen");
    sel.words.push(e::ldr64(R64::X10, R64::X20, 0));
    sel.cbnz(R64::X10, "pw_bb_m1");
    sel.b("pw_ret_int_one");
    sel.place("pw_bb_zero");
    sel.cbz(R64::X22, "pw_ret_int_one");
    sel.b("pw_ret_int_zero");
    sel.place("pw_bb_m1");
    sel.words.push(e::movz64(R64::X10, 1, 0));
    sel.words.push(e::and_reg64(R64::X9, R64::X22, R64::X10));
    sel.cbnz(R64::X9, "pw_ret_int_m1");
    sel.b("pw_ret_int_one");
    sel.place("pw_bb_gen");
    // bits = 32n + 32 − clz32(顶肢)（零扩展后 clz64 同值）
    sel.words.push(e::sub_imm64(R64::X10, R64::X9, 1, false));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X20, R64::X10));
    sel.words.push(e::add_imm64(R64::X10, R64::X10, 16, false));
    sel.words.push(e::ldrw32(R64::X11, R64::X10, 0));
    sel.words.push(e::clz64(R64::X11, R64::X11));
    sel.words.push(e::lsl64(R64::X12, R64::X9, 5));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 32, false));
    sel.words.push(e::sub_reg64(R64::X12, R64::X12, R64::X11)); // bits
    sel.words.push(e::mul64(R64::X10, R64::X12, R64::X22));
    sel.words.push(e::umulh64(R64::X11, R64::X12, R64::X22));
    sel.cbnz(R64::X11, "pw_die_est");
    sel.words.push(e::lsr64(R64::X10, R64::X10, 2));
    flt_cst(sel, R64::X13, 1_000_000);
    sel.words.push(e::cmp_reg64(R64::X10, R64::X13));
    sel.bcond(C64::Hi, "pw_die_est");
    sel.words.push(e::lsr64(R64::X10, R64::X22, 32));
    sel.cbnz(R64::X10, "pw_die_exp");
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.words.push(e::mov_reg64(R64::X1, R64::X22));
    sel.bl("bg_pow_bin");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::movz64(R64::X0, TAG_BIG as u16, 0));
    lib_epilogue(sel, 144);

    // —— 浮点共享臂（x86 pwf 同域）：底 → x23；指数 → 幅值 x24＋负旗 x25 ——
    sel.place("pw_flt");
    sel.words.push(e::cmp_imm64(R64::X19, TAG_FLT as u16));
    sel.bcond(C64::Eq, "pw_fb_flt");
    sel.words.push(e::cmp_imm64(R64::X19, TAG_INT as u16));
    sel.bcond(C64::Eq, "pw_fb_int");
    sel.words.push(e::cmp_imm64(R64::X19, TAG_BIG as u16));
    sel.bcond(C64::Eq, "pw_fb_big");
    sel.b("pw_pair");
    sel.place("pw_fb_flt");
    sel.words.push(e::mov_reg64(R64::X23, R64::X20));
    sel.b("pw_exp");
    sel.place("pw_fb_int");
    sel.words.push(e::scvtf_d(0, R64::X20));
    sel.words.push(e::fmov_gpr_d(R64::X23, 0));
    sel.b("pw_exp");
    sel.place("pw_fb_big");
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.bl("bg_big_to_f64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.place("pw_exp");
    sel.words.push(e::cmp_imm64(R64::X21, TAG_INT as u16));
    sel.bcond(C64::Eq, "pw_expint");
    sel.words.push(e::cmp_imm64(R64::X21, TAG_FLT as u16));
    sel.bcond(C64::Eq, "pw_expflt");
    sel.words.push(e::cmp_imm64(R64::X21, TAG_BIG as u16));
    sel.bcond(C64::Eq, "pw_expbig");
    sel.b("pw_pair");
    sel.place("pw_expint");
    sel.words.push(e::mov_reg64(R64::X24, R64::X22));
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.tbnz(R64::X22, 63, "pw_expint_neg");
    sel.b("pw_go");
    sel.place("pw_expint_neg");
    sel.words.push(e::sub_reg64(R64::X24, R64::Zr, R64::X22));
    sel.words.push(e::movz64(R64::X25, 1, 0));
    sel.b("pw_go");
    // —— FLT 指数：非有限→非整（VM 同判）；|exp|≥2^63→指数过大；非整→非整 ——
    sel.place("pw_expflt");
    sel.words.push(e::fmov_d_gpr(0, R64::X22));
    sel.words.push(e::fcmp_d(0, 0));
    sel.bcond(C64::Vs, "pw_die_fexp");
    flt_cst(sel, R64::X9, 0x7FFF_FFFF_FFFF_FFFF);
    sel.words.push(e::and_reg64(R64::X10, R64::X22, R64::X9));
    flt_cst(sel, R64::X11, 0x7FF0_0000_0000_0000);
    sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
    sel.bcond(C64::Cs, "pw_die_fexp"); // ±inf → 非整
    flt_cst(sel, R64::X11, 0x43E0_0000_0000_0000);
    sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
    sel.bcond(C64::Cs, "pw_die_exp"); // |exp| ≥ 2^63
    sel.words.push(e::fcvtzs64(R64::X9, 0));
    sel.words.push(e::scvtf_d(1, R64::X9));
    sel.words.push(e::fcmp_d(0, 1));
    sel.bcond(C64::Ne, "pw_die_fexp"); // 非整值
    sel.words.push(e::mov_reg64(R64::X24, R64::X9));
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.tbnz(R64::X24, 63, "pw_expflt_neg");
    sel.b("pw_go");
    sel.place("pw_expflt_neg");
    sel.words.push(e::sub_reg64(R64::X24, R64::Zr, R64::X24));
    sel.words.push(e::movz64(R64::X25, 1, 0));
    sel.b("pw_go");
    // —— BIG 指数（浮点臂）：n≤2、幅值 ≤2^63（x86 pwf_bb 同判）——
    sel.place("pw_expbig");
    sel.words.push(e::ldr64(R64::X9, R64::X22, 0)); // sign
    sel.words.push(e::ldr64(R64::X10, R64::X22, 8)); // n
    sel.words.push(e::cmp_imm64(R64::X10, 2));
    sel.bcond(C64::Hi, "pw_die_exp");
    sel.cbz(R64::X10, "pw_expbig_zero");
    sel.words.push(e::ldrw32(R64::X24, R64::X22, 16));
    sel.words.push(e::cmp_imm64(R64::X10, 2));
    sel.bcond(C64::Lt, "pw_expbig_mag");
    sel.words.push(e::ldrw32(R64::X11, R64::X22, 20));
    sel.words.push(e::lsl64(R64::X11, R64::X11, 32));
    sel.words.push(e::orr_reg64(R64::X24, R64::X24, R64::X11));
    sel.place("pw_expbig_mag");
    flt_cst(sel, R64::X11, 1u64 << 63);
    sel.words.push(e::cmp_reg64(R64::X24, R64::X11));
    sel.bcond(C64::Hi, "pw_die_exp");
    sel.words.push(e::mov_reg64(R64::X25, R64::X9));
    sel.b("pw_go");
    sel.place("pw_expbig_zero");
    sel.words.push(e::movz64(R64::X24, 0, 0));
    sel.words.push(e::movz64(R64::X25, 0, 0));
    sel.place("pw_go");
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::mov_reg64(R64::X1, R64::X24));
    // D393：负指数走 bg_powf_neg（全幅幂上溢时改走半指数）——此前「全幅幂＋倒数」
    // 把 2^-1074 这类次正规结果静默归零
    sel.cbnz(R64::X25, "pw_neg");
    sel.bl("bg_powf_int");
    sel.words.push(e::mov_reg64(R64::X26, R64::X0));
    sel.b("pw_chk");
    sel.place("pw_neg");
    sel.bl("bg_powf_neg");
    sel.words.push(e::mov_reg64(R64::X26, R64::X0));
    sel.place("pw_chk");
    sel.words.push(e::lsl64(R64::X9, R64::X26, 1));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 53));
    sel.words.push(e::cmp_imm64(R64::X9, 0x7FF));
    sel.bcond(C64::Ne, "pw_flt_ok");
    sel.die_msg(tabs, MSG_FLTOVF);
    sel.place("pw_flt_ok");
    sel.words.push(e::movz64(R64::X0, TAG_FLT as u16, 0));
    sel.words.push(e::mov_reg64(R64::X1, R64::X26));
    lib_epilogue(sel, 144);

    // —— 负 INT 指数（底 INT/BIG）：f64 负整数幂（x86 负指数臂同构——D393 bg_powf_neg）——
    sel.place("pw_fltneg");
    sel.words.push(e::sub_reg64(R64::X24, R64::Zr, R64::X22)); // 幅值（MIN→2^63）
    sel.words.push(e::cmp_imm64(R64::X19, TAG_INT as u16));
    sel.bcond(C64::Ne, "pw_fn_big");
    sel.words.push(e::scvtf_d(0, R64::X20));
    sel.words.push(e::fmov_gpr_d(R64::X23, 0));
    sel.b("pw_fn_go");
    sel.place("pw_fn_big");
    sel.words.push(e::mov_reg64(R64::X0, R64::X20));
    sel.bl("bg_big_to_f64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.place("pw_fn_go");
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::mov_reg64(R64::X1, R64::X24));
    sel.bl("bg_powf_neg");
    sel.words.push(e::mov_reg64(R64::X26, R64::X0));
    sel.b("pw_chk");

    // —— 非数对名 die（VM「^ 只能用于数（X 与 Y）」同文）——
    sel.place("pw_pair");
    bg_die_pair_call(sel, PAIR_POW_A, R64::X19, R64::X21, "）", "类型不符");
    sel.place("pw_ret_int_one");
    sel.words.push(e::movz64(R64::X1, 1, 0));
    sel.b("pw_ret_int");
    sel.place("pw_ret_int_zero");
    sel.words.push(e::movz64(R64::X1, 0, 0));
    sel.b("pw_ret_int");
    sel.place("pw_ret_int_m1");
    flt_cst(sel, R64::X1, u64::MAX);
    sel.place("pw_ret_int");
    sel.words.push(e::movz64(R64::X0, TAG_INT as u16, 0));
    lib_epilogue(sel, 144);
    sel.place("pw_die_exp");
    sel.die_msg(tabs, MSG_POW_EXP);
    sel.place("pw_die_est");
    sel.die_msg(tabs, MSG_POW_EST);
    sel.place("pw_die_fexp");
    sel.die_msg(tabs, MSG_POW_FEXP);

    // ---- bg_big_bitlen(x0=BigObj*) → x0=有效位数（零值→0；x86 rt_big_bitlen 同构）----
    //      D395 bg_div_exact 的位长步。叶：踩 x9–x12。
    sel.place("bg_big_bitlen");
    sel.words.push(e::ldr64(R64::X9, R64::X0, 8)); // n
    sel.cbz(R64::X9, "bbl_z");
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::lsl64(R64::X10, R64::X9, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X0));
    sel.words.push(e::ldrw32(R64::X11, R64::X10, 16)); // 顶肢（零扩展——norm 形保证非零）
    sel.words.push(e::clz64(R64::X11, R64::X11));
    sel.words.push(e::movz64(R64::X12, 64, 0));
    sel.words.push(e::sub_reg64(R64::X12, R64::X12, R64::X11)); // 顶肢有效位
    sel.words.push(e::lsl64(R64::X9, R64::X9, 5)); // (n−1)×32
    sel.words.push(e::add_reg64(R64::X0, R64::X9, R64::X12));
    sel.words.push(e::ret());
    sel.place("bbl_z");
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.words.push(e::ret());

    // ---- bg_big_shl(x0=BigObj*, x1=位数 k) → x0=新 BigObj*（幅值左移 k 位，sign 照抄，
    //      norm 形；n==0 或 k==0 → 返回原对象；x86 rt_big_shl 逐条同构）——D395 的定点化
    //      原语。x19=a、x20=k、x21=n、x22=肢移、x23=位移、x24=bytes、x25=新肢数（保守——
    //      顶肢为零再削）、x26=obj、x27=i、x28=进位 ----
    sel.place("bg_big_shl");
    lib_prologue(sel, 144);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // a
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // k
    sel.words.push(e::ldr64(R64::X21, R64::X19, 8)); // n
    sel.cbz(R64::X21, "bsh_self");
    sel.cbz(R64::X20, "bsh_self");
    sel.words.push(e::lsr64(R64::X22, R64::X20, 5)); // 肢移
    sel.words.push(e::ubfx64(R64::X23, R64::X20, 0, 5)); // 位移
    sel.words.push(e::add_reg64(R64::X25, R64::X21, R64::X22));
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1, false)); // 新肢数（保守）
    sel.words.push(e::lsl64(R64::X0, R64::X25, 2));
    sel.bl_rt(tabs.strnew);
    sel.words.push(e::sub_imm64(R64::X26, R64::X0, 16, false)); // obj＝bytes−16
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0));
    sel.words.push(e::str64(R64::X9, R64::X26, 0)); // sign
    sel.words.push(e::str64(R64::X25, R64::X26, 8)); // n
    // 低「肢移」个肢清零（x9 计数、写 wzr）
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.place("bsh_zl");
    sel.words.push(e::cmp_reg64(R64::X9, R64::X22));
    sel.bcond(C64::Cs, "bsh_zd");
    sel.words.push(e::lsl64(R64::X10, R64::X9, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X26));
    sel.words.push(e::strw32(R64::Zr, R64::X10, 16));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.b("bsh_zl");
    sel.place("bsh_zd");
    // 主循环：x27=i、x28=进位、x23=位移
    sel.words.push(e::movz64(R64::X27, 0, 0));
    sel.words.push(e::movz64(R64::X28, 0, 0));
    sel.place("bsh_lp");
    sel.words.push(e::cmp_reg64(R64::X27, R64::X21));
    sel.bcond(C64::Cs, "bsh_hi");
    sel.words.push(e::lsl64(R64::X10, R64::X27, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X19));
    sel.words.push(e::ldrw32(R64::X11, R64::X10, 16));
    sel.words.push(e::lslv64(R64::X12, R64::X11, R64::X23));
    sel.words.push(e::orr_reg64(R64::X12, R64::X12, R64::X28));
    sel.words.push(e::add_reg64(R64::X10, R64::X27, R64::X22));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X26));
    sel.words.push(e::strw32(R64::X12, R64::X10, 16));
    sel.words.push(e::lsr64(R64::X28, R64::X12, 32));
    sel.words.push(e::add_imm64(R64::X27, R64::X27, 1, false));
    sel.b("bsh_lp");
    sel.place("bsh_hi");
    // 顶肢＝末次进位（位移为零时恒零——削肢）
    sel.words.push(e::add_reg64(R64::X10, R64::X21, R64::X22));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 2));
    sel.words.push(e::add_reg64(R64::X10, R64::X10, R64::X26));
    sel.words.push(e::strw32(R64::X28, R64::X10, 16));
    sel.cbnz(R64::X28, "bsh_done");
    sel.words.push(e::sub_imm64(R64::X25, R64::X25, 1, false));
    sel.words.push(e::str64(R64::X25, R64::X26, 8));
    sel.place("bsh_done");
    sel.words.push(e::mov_reg64(R64::X0, R64::X26));
    sel.b("bsh_ret");
    sel.place("bsh_self");
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.place("bsh_ret");
    lib_epilogue(sel, 144);

    // ---- bg_div_exact(x0=a 载荷, x1=a tag, x2=b 载荷, x3=b tag) → x0=a/b 的 f64 位形 ----
    //      x86 rt_div_exact 逐条同构（D395；蓝本 CPython long_true_divide 的语义——按
    //      精确商半偶舍入）：INT 现转 BigObj；A==0 → ±0；e=bitlen(A)−bitlen(B)，
    //      `A<<max(0,−e) < B<<max(0,e)` 则 e−1；e≥1024 → 浮点结果溢出；e<−1075 → ±0；
    //      e<−1022（次正规）divmod(A<<1074, B)；e≤52 divmod(A<<(52−e), B)；否则
    //      divmod(A, B<<(e−52))——商恒落 53 位格点；「2×余数 对 有效除数 D」半偶舍入；
    //      进位 2^53 → 商 2^52、e+1。负立即数不可编码——`e<−n` 写作 `e+n<0`。
    //      帧 160：x19/x20=a、x21/x22=b、x23=A、x24=B、x25=e、x26=D、x27=q、x28=比较；
    //      槽 [sp+96]=号、[sp+104]=次正规旗。B==0 → 除以零（防御）。
    sel.place("bg_div_exact");
    lib_prologue(sel, 160);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::mov_reg64(R64::X21, R64::X2));
    sel.words.push(e::mov_reg64(R64::X22, R64::X3));
    sel.words.push(e::cmp_imm64(R64::X20, TAG_INT as u16));
    sel.bcond(C64::Ne, "dx_a_big");
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0)); // A
    sel.b("dx_b");
    sel.place("dx_a_big");
    sel.words.push(e::mov_reg64(R64::X23, R64::X19));
    sel.place("dx_b");
    sel.words.push(e::cmp_imm64(R64::X22, TAG_INT as u16));
    sel.bcond(C64::Ne, "dx_b_big");
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X24, R64::X0)); // B
    sel.b("dx_have");
    sel.place("dx_b_big");
    sel.words.push(e::mov_reg64(R64::X24, R64::X21));
    sel.place("dx_have");
    // 号 = sign(A) ^ sign(B)
    sel.words.push(e::ldr64(R64::X9, R64::X23, 0));
    sel.words.push(e::ldr64(R64::X10, R64::X24, 0));
    sel.words.push(e::eor_reg64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::ubfx64(R64::X9, R64::X9, 0, 1));
    sel.str_sp(R64::X9, 96);
    // B==0 → 除以零（防御）
    sel.words.push(e::ldr64(R64::X9, R64::X24, 8));
    sel.cbnz(R64::X9, "dx_bn");
    sel.die_msg(tabs, "原生运行时：除以零");
    sel.place("dx_bn");
    // A==0 → ±0
    sel.words.push(e::ldr64(R64::X9, R64::X23, 8));
    sel.cbz(R64::X9, "dx_zero");
    // e = bitlen(A) − bitlen(B)
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.bl("bg_big_bitlen");
    sel.words.push(e::mov_reg64(R64::X25, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X24));
    sel.bl("bg_big_bitlen");
    sel.words.push(e::sub_reg64(R64::X25, R64::X25, R64::X0));
    // 定 e：cmp(A<<max(0,−e), B<<max(0,e)) < 0 → e−1
    sel.words.push(e::cmp_imm64(R64::X25, 0));
    sel.bcond(C64::Ge, "dx_pos");
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::sub_reg64(R64::X1, R64::Zr, R64::X25));
    sel.bl("bg_big_shl"); // x0 = A<<−e
    sel.words.push(e::mov_reg64(R64::X1, R64::X24));
    sel.bl("bg_mag_cmp"); // cmp(A<<−e, B)
    sel.b("dx_cmp");
    sel.place("dx_pos");
    sel.words.push(e::mov_reg64(R64::X0, R64::X24));
    sel.words.push(e::mov_reg64(R64::X1, R64::X25));
    sel.bl("bg_big_shl");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.bl("bg_mag_cmp");
    sel.place("dx_cmp");
    sel.words.push(e::cmp_imm64(R64::X0, 0));
    sel.bcond(C64::Ge, "dx_e");
    sel.words.push(e::sub_imm64(R64::X25, R64::X25, 1, false));
    sel.place("dx_e");
    sel.words.push(e::cmp_imm64(R64::X25, 1024));
    sel.bcond(C64::Ge, "dx_ovf");
    sel.words.push(e::add_imm64(R64::X9, R64::X25, 1075, false)); // e < −1075 ⟺ e+1075 < 0
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Lt, "dx_zero");
    sel.str_sp(R64::Zr, 104); // 次正规旗 = 0
    sel.words.push(e::add_imm64(R64::X9, R64::X25, 1022, false)); // e < −1022 ⟺ e+1022 < 0
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Lt, "dx_sub");
    sel.b("dx_norm");
    // 次正规：X = A<<1074；D = B
    sel.place("dx_sub");
    sel.words.push(e::movz64(R64::X9, 1, 0));
    sel.str_sp(R64::X9, 104);
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::movz64(R64::X1, 1074, 0));
    sel.bl("bg_big_shl");
    sel.words.push(e::mov_reg64(R64::X1, R64::X24));
    sel.bl("bg_mag_divmod"); // x0=q、x1=r
    sel.words.push(e::mov_reg64(R64::X26, R64::X24)); // D（x0 仍是 q）
    sel.b("dx_qr");
    // 正规：t = 52 − e；t ≥ 0 → divmod(A<<t, B)；t < 0 → divmod(A, B<<(−t))
    sel.place("dx_norm");
    sel.words.push(e::movz64(R64::X9, 52, 0));
    sel.words.push(e::sub_reg64(R64::X9, R64::X9, R64::X25));
    sel.words.push(e::cmp_imm64(R64::X9, 0));
    sel.bcond(C64::Lt, "dx_den");
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::mov_reg64(R64::X1, R64::X9));
    sel.bl("bg_big_shl");
    sel.words.push(e::mov_reg64(R64::X1, R64::X24));
    sel.bl("bg_mag_divmod");
    sel.words.push(e::mov_reg64(R64::X26, R64::X24)); // D（x0 仍是 q）
    sel.b("dx_qr");
    sel.place("dx_den");
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    sel.words.push(e::mov_reg64(R64::X0, R64::X24));
    sel.words.push(e::mov_reg64(R64::X1, R64::X9));
    sel.bl("bg_big_shl");
    sel.words.push(e::mov_reg64(R64::X26, R64::X0)); // D = B<<(e−52)
    sel.words.push(e::mov_reg64(R64::X1, R64::X26));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.bl("bg_mag_divmod");
    sel.place("dx_qr");
    sel.words.push(e::mov_reg64(R64::X27, R64::X0)); // q
    // 舍入比较：2r 对 D
    sel.words.push(e::mov_reg64(R64::X0, R64::X1)); // r
    sel.words.push(e::movz64(R64::X1, 1, 0));
    sel.bl("bg_big_shl");
    sel.words.push(e::mov_reg64(R64::X1, R64::X26));
    sel.bl("bg_mag_cmp");
    sel.words.push(e::mov_reg64(R64::X28, R64::X0));
    // qv = q.limb1:q.limb0（q 至多 53 位——n ≤ 2）
    sel.words.push(e::ldrw32(R64::X9, R64::X27, 16));
    sel.words.push(e::ldr64(R64::X10, R64::X27, 8));
    sel.words.push(e::cmp_imm64(R64::X10, 2));
    sel.bcond(C64::Cc, "dx_q1");
    sel.words.push(e::ldrw32(R64::X10, R64::X27, 20));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 32));
    sel.words.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    sel.place("dx_q1");
    // 半偶：2r>D → +1；2r==D → 奇则 +1
    sel.words.push(e::cmp_imm64(R64::X28, 0));
    sel.bcond(C64::Lt, "dx_rounded");
    sel.bcond(C64::Gt, "dx_up");
    sel.words.push(e::movz64(R64::X11, 1, 0));
    sel.words.push(e::and_reg64(R64::X10, R64::X9, R64::X11));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    sel.b("dx_rounded");
    sel.place("dx_up");
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.place("dx_rounded");
    // 组装：号位
    sel.ldr_sp(R64::X10, 96);
    sel.words.push(e::lsl64(R64::X10, R64::X10, 63));
    sel.ldr_sp(R64::X11, 104);
    sel.cbz(R64::X11, "dx_nbits");
    sel.words.push(e::orr_reg64(R64::X0, R64::X10, R64::X9)); // 次正规：号 | qv
    sel.b("dx_bits");
    sel.place("dx_nbits");
    flt_cst(sel, R64::X11, 1u64 << 53);
    sel.words.push(e::cmp_reg64(R64::X9, R64::X11));
    sel.bcond(C64::Ne, "dx_nc");
    flt_cst(sel, R64::X9, 1u64 << 52); // 进位：商 2^52、e+1
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    sel.place("dx_nc");
    sel.words.push(e::cmp_imm64(R64::X25, 1024));
    sel.bcond(C64::Ge, "dx_ovf");
    sel.words.push(e::add_imm64(R64::X25, R64::X25, 1023, false));
    sel.words.push(e::lsl64(R64::X25, R64::X25, 52));
    sel.words.push(e::orr_reg64(R64::X10, R64::X10, R64::X25));
    flt_cst(sel, R64::X11, 1u64 << 52);
    sel.words.push(e::sub_reg64(R64::X9, R64::X9, R64::X11));
    sel.words.push(e::orr_reg64(R64::X0, R64::X10, R64::X9));
    sel.place("dx_bits");
    sel.b("dx_ret");
    sel.place("dx_zero");
    sel.ldr_sp(R64::X10, 96);
    sel.words.push(e::lsl64(R64::X10, R64::X10, 63));
    sel.words.push(e::mov_reg64(R64::X0, R64::X10));
    sel.place("dx_ret");
    lib_epilogue(sel, 160);
    sel.place("dx_ovf");
    sel.die_msg(tabs, MSG_FLTOVF);

    // ---- bg_flt_floor(x0=f64 位形) → x0=floor 位形 ----
    //      bg_floordiv 的 floor 步（D394 起不再被选择器直调——x86 侧内联于
    //      rt_floordiv）；x86 rt_floordiv 的 floor 段逐条同构：
    //      |x|≥2^52 已整直通（含 NaN/inf 无序——保值）；否则 trunc 往返比对——
    //      正/整值取 trunc、负小数取 trunc−1、NaN 保值。叶函数：踩 x9/x10 与 d0/d1/d2。
    sel.place("bg_flt_floor");
    sel.words.push(e::fmov_d_gpr(0, R64::X0)); // d0 = x
    flt_cst(sel, R64::X9, 0x7FFF_FFFF_FFFF_FFFF);
    sel.words.push(e::and_reg64(R64::X10, R64::X0, R64::X9)); // |x| 位形
    sel.words.push(e::fmov_d_gpr(1, R64::X10)); // d1 = |x|
    flt_cst(sel, R64::X9, 0x4330_0000_0000_0000); // 2^52
    sel.words.push(e::fmov_d_gpr(2, R64::X9));
    sel.words.push(e::fcmp_d(1, 2));
    sel.bcond(C64::Cs, "fl_d"); // |x|≥2^52（无序亦 C=1——NaN 保值直通）
    sel.words.push(e::fcvtzs64(R64::X9, 0)); // trunc
    sel.words.push(e::scvtf_d(1, R64::X9)); // d1 = (f64)trunc
    sel.words.push(e::fcmp_d(0, 1));
    sel.bcond(C64::Vs, "fl_d"); // NaN 保值
    sel.bcond(C64::Cs, "fl_t"); // x ≥ trunc：floor = trunc
    flt_cst(sel, R64::X10, 0x3FF0_0000_0000_0000); // 1.0
    sel.words.push(e::fmov_d_gpr(2, R64::X10));
    sel.words.push(e::fsub_d(1, 1, 2)); // 负小数：trunc − 1
    sel.place("fl_t");
    sel.words.push(e::fmov_gpr_d(R64::X0, 1));
    sel.place("fl_d");
    sel.words.push(e::ret());

    // ---- bg_fmod_raw(x0=x 位形, x1=y 位形) → x0=纯 IEEE fmod 位形（D394 起为
    //      底层入口——bg_fmod 与 bg_floordiv 共用）----
    //      逐行蓝本＝fltspec::fmod_bits_spec（x86 rt_fmod_raw 同构）：尾数分解
    //      （次正规左移规范化）→ s=ex−ey；s<0 返 x；R=(hx·2^s) mod hy 走
    //      「先 hx mod hy，再 s 次倍增-回减」→ 重规范化（e<−1022 走次正规移位）。
    //      特形：y=±0→NaN、x=±0→x、x=inf/NaN→NaN、y=±inf→x、y=NaN→NaN。
    //      叶函数：x0/x1 只读入参（x1 保到调用方调整臂）、x9–x17 草稿。
    sel.place("bg_fmod_raw");
    flt_cst(sel, R64::X16, 0x7FFF_FFFF_FFFF_FFFF);
    // —— 特形一：y=±0 → NaN ——
    sel.words.push(e::and_reg64(R64::X17, R64::X1, R64::X16));
    sel.cbz(R64::X17, "fmod_nan");
    // —— 特形二：x=±0 → 返 x（保号；±0 不入调整臂）——
    sel.words.push(e::and_reg64(R64::X17, R64::X0, R64::X16));
    sel.cbz(R64::X17, "fmod_out");
    // —— 特形三：x=inf/NaN → NaN ——
    sel.words.push(e::ubfx64(R64::X17, R64::X0, 52, 11)); // ex 场
    sel.words.push(e::cmp_imm64(R64::X17, 0x7FF));
    sel.bcond(C64::Eq, "fmod_nan");
    // —— 特形四：y=inf/NaN ——
    sel.words.push(e::ubfx64(R64::X17, R64::X1, 52, 11));
    sel.words.push(e::cmp_imm64(R64::X17, 0x7FF));
    sel.bcond(C64::Ne, "fmod_main");
    flt_cst(sel, R64::X16, 0x000F_FFFF_FFFF_FFFF); // MAN
    sel.words.push(e::and_reg64(R64::X17, R64::X1, R64::X16));
    sel.cbz(R64::X17, "fmod_out"); // y=±inf：fmod=x（有限 x）
    sel.b("fmod_nan"); // y=NaN
    // —— 主路径：尾数分解 ——
    sel.place("fmod_main");
    sel.words.push(e::lsr64(R64::X9, R64::X0, 63)); // sx
    sel.words.push(e::ubfx64(R64::X11, R64::X0, 52, 11)); // ex 场
    sel.words.push(e::ubfx64(R64::X10, R64::X0, 0, 52)); // hx 尾数
    sel.cbnz(R64::X11, "fmod_ximpl");
    // x 次正规：k=clz−11；hx<<=k；ex=−1011−clz
    sel.words.push(e::clz64(R64::X17, R64::X10));
    sel.words.push(e::sub_imm64(R64::X15, R64::X17, 11, false));
    sel.words.push(e::lslv64(R64::X10, R64::X10, R64::X15));
    sel.words.push(e::add_imm64(R64::X11, R64::X17, 1011, false));
    sel.words.push(e::sub_reg64(R64::X11, R64::Zr, R64::X11));
    sel.b("fmod_xdone");
    sel.place("fmod_ximpl");
    sel.words.push(e::movz64(R64::X16, 1, 0));
    sel.words.push(e::lsl64(R64::X16, R64::X16, 52)); // 隐含位 1<<52
    sel.words.push(e::orr_reg64(R64::X10, R64::X10, R64::X16));
    sel.words.push(e::sub_imm64(R64::X11, R64::X11, 1023, false)); // 无偏
    sel.place("fmod_xdone");
    // y 侧：hy(x12)、ey(x13)
    sel.words.push(e::ubfx64(R64::X13, R64::X1, 52, 11));
    sel.words.push(e::ubfx64(R64::X12, R64::X1, 0, 52));
    sel.cbnz(R64::X13, "fmod_yimpl");
    sel.words.push(e::clz64(R64::X17, R64::X12));
    sel.words.push(e::sub_imm64(R64::X15, R64::X17, 11, false));
    sel.words.push(e::lslv64(R64::X12, R64::X12, R64::X15));
    sel.words.push(e::add_imm64(R64::X13, R64::X17, 1011, false));
    sel.words.push(e::sub_reg64(R64::X13, R64::Zr, R64::X13));
    sel.b("fmod_ydone");
    sel.place("fmod_yimpl");
    sel.words.push(e::movz64(R64::X16, 1, 0));
    sel.words.push(e::lsl64(R64::X16, R64::X16, 52));
    sel.words.push(e::orr_reg64(R64::X12, R64::X12, R64::X16));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 1023, false));
    sel.place("fmod_ydone");
    // s = ex − ey；s<0 → |x|<|y| → 返 x
    sel.words.push(e::sub_reg64(R64::X14, R64::X11, R64::X13));
    sel.words.push(e::cmp_imm64(R64::X14, 0));
    sel.bcond(C64::Lt, "fmod_lt");
    // R = hx mod hy（至多一减）
    sel.words.push(e::cmp_reg64(R64::X10, R64::X12));
    sel.bcond(C64::Cc, "fmod_r0");
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X12));
    sel.place("fmod_r0");
    // s 次「倍增-回减」
    sel.place("fmod_lp");
    sel.cbz(R64::X14, "fmod_rfin");
    sel.words.push(e::lsl64(R64::X10, R64::X10, 1));
    sel.words.push(e::cmp_reg64(R64::X10, R64::X12));
    sel.bcond(C64::Cc, "fmod_ns");
    sel.words.push(e::sub_reg64(R64::X10, R64::X10, R64::X12));
    sel.place("fmod_ns");
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b("fmod_lp");
    sel.place("fmod_rfin");
    sel.cbz(R64::X10, "fmod_zero"); // R==0 → ±0（x 号）
    // 重规范化：k=clz−11；e=ey−k；e+1022<0 → 次正规
    sel.words.push(e::clz64(R64::X17, R64::X10));
    sel.words.push(e::sub_imm64(R64::X15, R64::X17, 11, false)); // k
    sel.words.push(e::sub_reg64(R64::X16, R64::X13, R64::X15)); // e
    sel.words.push(e::add_imm64(R64::X16, R64::X16, 1022, false)); // e+1022
    sel.words.push(e::cmp_imm64(R64::X16, 0));
    sel.bcond(C64::Lt, "fmod_den");
    // 正规：R<<k 入 [2^52,2^53) → 剥隐含位 → 指数场 (e+1023)<<52
    sel.words.push(e::lslv64(R64::X10, R64::X10, R64::X15));
    flt_cst(sel, R64::X17, 0x000F_FFFF_FFFF_FFFF); // MAN
    sel.words.push(e::and_reg64(R64::X10, R64::X10, R64::X17));
    sel.words.push(e::add_imm64(R64::X16, R64::X16, 1, false)); // e+1023
    sel.words.push(e::lsl64(R64::X16, R64::X16, 52));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 63));
    sel.words.push(e::orr_reg64(R64::X0, R64::X9, R64::X16));
    sel.words.push(e::orr_reg64(R64::X0, R64::X0, R64::X10));
    sel.b("fmod_out");
    sel.place("fmod_den");
    // 次正规：m = R·2^(ey+1022)（恰可表示 ⇒ 移位无失）
    sel.words.push(e::add_imm64(R64::X17, R64::X13, 1022, false)); // shift
    sel.words.push(e::cmp_imm64(R64::X17, 0));
    sel.bcond(C64::Lt, "fmod_dr");
    sel.words.push(e::lslv64(R64::X10, R64::X10, R64::X17));
    sel.b("fmod_db");
    sel.place("fmod_dr");
    sel.words.push(e::sub_reg64(R64::X17, R64::Zr, R64::X17));
    sel.words.push(e::lsrv64(R64::X10, R64::X10, R64::X17));
    sel.place("fmod_db");
    sel.words.push(e::lsl64(R64::X9, R64::X9, 63));
    sel.words.push(e::orr_reg64(R64::X0, R64::X9, R64::X10));
    sel.b("fmod_out");
    sel.place("fmod_zero");
    sel.words.push(e::lsl64(R64::X9, R64::X9, 63));
    sel.words.push(e::mov_reg64(R64::X0, R64::X9));
    sel.b("fmod_out");
    sel.place("fmod_lt");
    sel.b("fmod_out"); // |x|<|y|：fmod=x（x0 仍是 x 位形）
    sel.place("fmod_nan");
    flt_cst(sel, R64::X0, 0x7FF8_0000_0000_0000); // 安静正 NaN
    sel.place("fmod_out");
    sel.words.push(e::ret());

    // ---- bg_fmod(x0=x 位形, x1=y 位形) → x0=floored fmod 位形 ----
    //      ＝bg_fmod_raw＋公共调整臂（ops::floor_op 取余尾；孪生 fltspec::
    //      fmod_floor_spec，x86 rt_fmod 同构）：r≠±0 且 sign(r)≠sign(y) → r+y；
    //      r==±0 → 零号取 y（D396；蓝本 CPython float_rem 的 copysign(0, wx)
    //      ——清 r 的符号位、或上 y 的符号位）。非叶（bl）——lib 序言存 x30；
    //      x1 经 raw 只读，调整臂仍取 y。
    sel.place("bg_fmod");
    lib_prologue(sel, 96);
    sel.bl("bg_fmod_raw"); // x0 = fmod(x,y)
    sel.place("fmod_adj");
    flt_cst(sel, R64::X16, 0x7FFF_FFFF_FFFF_FFFF);
    sel.words.push(e::and_reg64(R64::X17, R64::X0, R64::X16));
    sel.cbz(R64::X17, "fmod_adj_zero"); // ±0：零号取除数（D396）
    sel.words.push(e::lsr64(R64::X17, R64::X0, 63));
    sel.words.push(e::lsr64(R64::X15, R64::X1, 63));
    sel.words.push(e::cmp_reg64(R64::X17, R64::X15));
    sel.bcond(C64::Eq, "fmod_adj_out"); // 同号不调
    sel.words.push(e::fmov_d_gpr(0, R64::X0));
    sel.words.push(e::fmov_d_gpr(1, R64::X1));
    sel.words.push(e::fadd_d(0, 0, 1));
    sel.words.push(e::fmov_gpr_d(R64::X0, 0));
    sel.b("fmod_adj_out");
    sel.place("fmod_adj_zero"); // x16 仍为 0x7FFF…（上方已装）
    sel.words.push(e::movz64(R64::X17, 0x8000, 3)); // 2^63（符号位）
    sel.words.push(e::and_reg64(R64::X17, R64::X17, R64::X1)); // y 的符号位
    sel.words.push(e::and_reg64(R64::X0, R64::X0, R64::X16)); // 清 r 的符号位
    sel.words.push(e::orr_reg64(R64::X0, R64::X0, R64::X17));
    sel.place("fmod_adj_out");
    lib_epilogue(sel, 96);

    // ---- bg_floordiv(x0=x 位形, x1=y 位形) → x0=floor(x/y) 位形 ----
    //      x86 rt_floordiv 逐条同构（D394；蓝本 CPython _float_div_mod；孪生
    //      fltspec::floordiv_spec）：m=bg_fmod_raw(x,y)；div=(x−m)/y；m≠±0 且
    //      sign(m)≠sign(y) → div−=1.0；div≠±0 → bg_flt_floor 后「div−floor > 0.5
    //      → +1.0」吸附（`1.0 // 0.1`：div=8.999999999999998 → 9；旧 x/y 取整得
    //      10）；商上溢得 inf——floor(inf)=inf、inf−inf=NaN 不吸附，交调用方 inf 哨；
    //      div==±0 → 带符零（sign(x) XOR sign(y)）。
    //      x19=x、x20=y、x21=m、x22=div、x23=floor——lib_prologue 保全。
    sel.place("bg_floordiv");
    lib_prologue(sel, 144);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.bl("bg_fmod_raw"); // x0 = m
    sel.words.push(e::mov_reg64(R64::X21, R64::X0));
    // d0 = div = (x − m) / y
    sel.words.push(e::fmov_d_gpr(0, R64::X19));
    sel.words.push(e::fmov_d_gpr(1, R64::X21));
    sel.words.push(e::fsub_d(0, 0, 1));
    sel.words.push(e::fmov_d_gpr(1, R64::X20));
    sel.words.push(e::fdiv_d(0, 0, 1));
    // 异号调整：m≠±0 且 sign(m)≠sign(y) → div −= 1.0
    flt_cst(sel, R64::X9, 0x7FFF_FFFF_FFFF_FFFF);
    sel.words.push(e::and_reg64(R64::X10, R64::X21, R64::X9));
    sel.cbz(R64::X10, "fdiv_adj_done"); // m==±0 不调
    sel.words.push(e::lsr64(R64::X10, R64::X21, 63));
    sel.words.push(e::lsr64(R64::X11, R64::X20, 63));
    sel.words.push(e::cmp_reg64(R64::X10, R64::X11));
    sel.bcond(C64::Eq, "fdiv_adj_done"); // 同号不调
    flt_cst(sel, R64::X9, 0xBFF0_0000_0000_0000); // −1.0
    sel.words.push(e::fmov_d_gpr(1, R64::X9));
    sel.words.push(e::fadd_d(0, 0, 1));
    sel.place("fdiv_adj_done");
    sel.words.push(e::fmov_gpr_d(R64::X22, 0)); // div 位形
    flt_cst(sel, R64::X9, 0x7FFF_FFFF_FFFF_FFFF);
    sel.words.push(e::and_reg64(R64::X10, R64::X22, R64::X9));
    sel.cbnz(R64::X10, "fdiv_nonzero");
    // div==±0 → 带符零
    sel.words.push(e::eor_reg64(R64::X9, R64::X19, R64::X20));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 63));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 63));
    sel.words.push(e::mov_reg64(R64::X0, R64::X9));
    sel.b("fdiv_ret");
    sel.place("fdiv_nonzero");
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.bl("bg_flt_floor"); // x0 = floor(div)（叶：踩 x9/x10、d0–d2）
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    // 吸附：div − floor > 0.5 → floor += 1.0
    sel.words.push(e::fmov_d_gpr(0, R64::X22));
    sel.words.push(e::fmov_d_gpr(1, R64::X23));
    sel.words.push(e::fsub_d(0, 0, 1));
    flt_cst(sel, R64::X9, 0x3FE0_0000_0000_0000); // 0.5
    sel.words.push(e::fmov_d_gpr(1, R64::X9));
    sel.words.push(e::fcmp_d(0, 1));
    sel.bcond(C64::Le, "fdiv_ret"); // ≤0.5 或无序不吸
    flt_cst(sel, R64::X9, 0x3FF0_0000_0000_0000); // 1.0
    sel.words.push(e::fmov_d_gpr(1, R64::X9));
    sel.words.push(e::fmov_d_gpr(0, R64::X23));
    sel.words.push(e::fadd_d(0, 0, 1));
    sel.words.push(e::fmov_gpr_d(R64::X23, 0));
    sel.place("fdiv_ret");
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    lib_epilogue(sel, 144);


    A64BigTabs {
        from_i64: sel.base + tab_from_i64,
        norm: sel.base + tab_norm,
        mag_cmp: sel.base + tab_mag_cmp,
        mag_add: sel.base + tab_mag_add,
        mag_sub: sel.base + tab_mag_sub,
        big_add: sel.base + tab_big_add,
        big_sub: sel.base + tab_big_sub,
        mag_mul: sel.base + tab_mag_mul,
        big_mul: sel.base + tab_big_mul,
        big_neg: sel.base + tab_big_neg,
        to_i64: sel.base + tab_to_i64,
        div_small: sel.base + tab_div_small,
        to_str: sel.base + tab_to_str,
        big_divmod: sel.base + tab_big_divmod,
        mag_divmod: sel.base + tab_mag_divmod,
        big_cmp: 0,
        pow_bin: 0,
        flt_to_buf: 0,
    }
}

// ============================================================
// 浮点打印区（D255-1b——x86 rt_flt_to_buf 1,445 行 154 标签最短往返机
// 逐条转录；fltspec 单源正确舍入同锚。P5/P10 表经 rodata 增量池直载。
// 帧布局：x86 lcl(off) → [x29, off+2000]（帧 2096＝x29/x30 头 96＋局部 2000
// ——pair imm7 ±512 越域故手展开 prologue/epilogue）。
// 寄存器：x19=bits x20=P5 基 x21=P10 基 x26=输出缓冲；x9-x15＝x86
// rax/rcx/rdx/r8/r9/r10/r11 逐位映射；跨 bl 持值一律 x19-x28 或槽。
// ============================================================

/// bg_flt_to_buf 局部槽（x86 O_* → A64 [x29, off+2000]）
const FO_M0: i64 = 1984;
const FO_K0: i64 = 1976;
const FO_M: i64 = 1968;
const FO_K: i64 = 1960;
const FO_T: i64 = 1952;
const FO_D: i64 = 1944;
const FO_N: i64 = 1936;
const FO_J: i64 = 1928;
const FO_E2: i64 = 1920;
const FO_SIGN: i64 = 1912;
const FO_ND: i64 = 1904;
const FO_PTR: i64 = 1896;
const FO_SCR: i64 = 1888;
const FO_TM: i64 = 1880;
const FO_E: i64 = 1832;
const FO_L: i64 = 1784;
const FO_RLO: i64 = 1736;
const FO_RHI: i64 = 1688;
const FO_DIG: i64 = 1568;
const FO_BUF: i64 = 1440;
const FO_TMP: i64 = 1408;
const FO_DIGB: i64 = 608;
const FO_OUT: i64 = 96;
// D303：双候选暂存（near 在 FO_N/FO_J，另一侧在此；帧头 0..96 为空隙）
const FO_N2: i64 = 88;
const FO_J2: i64 = 80;

/// 常量入寄存器（movz 全清零语义——高位 hw 不写则零；v>16 位逐 hw movk）
fn flt_cst(sel: &mut Sel, r: R64, v: u64) {
    sel.words.push(e::movz64(r, (v & 0xFFFF) as u16, 0));
    if v >> 16 != 0 {
        sel.words.push(e::movk64(r, ((v >> 16) & 0xFFFF) as u16, 1));
    }
    if v >> 32 != 0 {
        sel.words.push(e::movk64(r, ((v >> 32) & 0xFFFF) as u16, 2));
        sel.words.push(e::movk64(r, ((v >> 48) & 0xFFFF) as u16, 3));
    }
}

/// 静态串写 [x26] → x0=len → f_ret（x86 flt_buf_static 同构）
fn flt_static(sel: &mut Sel, tabs: &RtTabs, s: &str) {
    let it = sel.ro_add(s.as_bytes());
    sel.words.push(e::mov_reg64(R64::X0, R64::X26));
    sel.load_ro(R64::X1, it);
    sel.movz_len(R64::X2, A64RefKind::StaticLen, s.len());
    sel.bl_rt(tabs.memcpy);
    sel.movz_len(R64::X0, A64RefKind::StaticLen, s.len());
    sel.b("f_ret");
}

/// die（x86 flt_die 同构——A64 最小 die 形＝文案＋换行）
fn flt_die_sel(sel: &mut Sel, tabs: &RtTabs, s: &str) {
    let it = sel.ro_add_die(s.as_bytes());
    sel.load_ro(R64::X0, it);
    sel.movz_len(R64::X1, A64RefKind::StaticLen, s.len());
    sel.bl_rt(tabs.die);
}

/// u384 槽 ← u64 槽（单字＋高五字清零——x86 flt_store_u64 同构）
fn flt_store_u64_a(sel: &mut Sel, dst: i64, src: i64) {
    sel.words.push(e::ldr64(R64::X9, R64::X29, src));
    sel.words.push(e::str64(R64::X9, R64::X29, dst));
    sel.words.push(e::movz64(R64::X9, 0, 0));
    for w in 1..6 {
        sel.words.push(e::str64(R64::X9, R64::X29, dst + w * 8));
    }
}

/// u384 槽 ×= [x14 表项]×x10（x86 flt_mul 同构：六字 ×+进位链——
/// mul64 低积＋umulh64 高积；adds64 置 C＋adcs64 高位吃进位）
fn flt_mul_a(sel: &mut Sel, dst: i64) {
    sel.words.push(e::movz64(R64::X15, 0, 0)); // carry
    for w in 0..6 {
        sel.words.push(e::ldr64(R64::X9, R64::X14, w * 8));
        sel.words.push(e::umulh64(R64::X11, R64::X9, R64::X10));
        sel.words.push(e::mul64(R64::X9, R64::X9, R64::X10));
        sel.words.push(e::adds64(R64::X9, R64::X9, R64::X15));
        sel.words.push(e::adcs64(R64::X11, R64::X11, R64::Zr));
        sel.words.push(e::str64(R64::X9, R64::X29, dst + w * 8));
        sel.words.push(e::mov_reg64(R64::X15, R64::X11));
    }
}

/// u384 槽 <<= [x29+FO_E2]（x86 flt_shl 同构：字移位 w∈{0,1,2} 循环＋
/// 位移环 lslv/lsrv/orr 合成——D303：域内 |移位| ≤ 191，旧单字窗截断
/// 2^-140 类 e2∈[128,191] 的移位）
fn flt_shl_a(sel: &mut Sel, dst: i64, tag: &str) {
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_E2));
    flt_cst(sel, R64::X13, 63);
    sel.words.push(e::and_reg64(R64::X10, R64::X14, R64::X13)); // cl
    sel.words.push(e::lsr64(R64::X15, R64::X14, 6)); // w
    let ns = format!("fs_ns{tag}");
    let wl = format!("fs_wl{tag}");
    sel.cbz(R64::X15, &ns);
    sel.place(&wl);
    for i in (1..6).rev() {
        sel.words
            .push(e::ldr64(R64::X9, R64::X29, dst + (i - 1) * 8));
        sel.words.push(e::str64(R64::X9, R64::X29, dst + i * 8));
    }
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.words.push(e::str64(R64::X9, R64::X29, dst));
    sel.words.push(e::sub_imm64(R64::X15, R64::X15, 1, false));
    sel.cbnz(R64::X15, &wl);
    sel.place(&ns);
    let dn = format!("fs_dn{tag}");
    sel.cbz(R64::X10, &dn); // cl==0 免位移
    flt_cst(sel, R64::X13, 64);
    sel.words.push(e::sub_reg64(R64::X13, R64::X13, R64::X10)); // 64−cl
    for i in (1..6).rev() {
        sel.words
            .push(e::ldr64(R64::X9, R64::X29, dst + (i - 1) * 8));
        sel.words.push(e::lsrv64(R64::X11, R64::X9, R64::X13));
        sel.words.push(e::ldr64(R64::X9, R64::X29, dst + i * 8));
        sel.words.push(e::lslv64(R64::X9, R64::X9, R64::X10));
        sel.words.push(e::orr_reg64(R64::X9, R64::X9, R64::X11));
        sel.words.push(e::str64(R64::X9, R64::X29, dst + i * 8));
    }
    sel.words.push(e::ldr64(R64::X9, R64::X29, dst));
    sel.words.push(e::lslv64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::str64(R64::X9, R64::X29, dst));
    sel.place(&dn);
}

/// 候选归一：尾零折入 j（j<0 且 n%10==0 且 n≠0——fltspec::norm_cand 同律）
fn flt_norm_a(sel: &mut Sel, tag: &str) {
    let lp = sel.site_label(&format!("fn_lp{tag}"));
    let dn = sel.site_label(&format!("fn_dn{tag}"));
    sel.place(&lp);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    sel.tbz(R64::X9, 63, &dn); // j ≥ 0 出
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.cbz(R64::X9, &dn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    flt_cst(sel, R64::X12, 10);
    sel.words.push(e::udiv64(R64::X13, R64::X9, R64::X12));
    sel.words.push(e::msub64(R64::X11, R64::X13, R64::X12, R64::X9));
    sel.cbnz(R64::X11, &dn);
    sel.words.push(e::str64(R64::X13, R64::X29, FO_N));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_J));
    sel.b(&lp);
    sel.place(&dn);
}

/// 最短往返判定（A64 u384 通路——fltspec::round_trips 同构）。
/// D303：2 的幂下边界（m0==2^52 且 k0<1074）换 (4m0−1,4m0+2)×2^(-k0-2)；
/// 成功跳 out、失败跳 fail（调用侧双候选各调一次，pick_d 同律同序）。
fn flt_rt_a(sel: &mut Sel, tag: &str, out: &str, fail: &str) {
    let normal = sel.site_label(&format!("fbrt_n{tag}"));
    let jc = sel.site_label(&format!("fbrt_jc{tag}"));
    let sh = sel.site_label(&format!("fbrt_sh{tag}"));
    let shr = sel.site_label(&format!("fbrt_shr{tag}"));
    let cmp = sel.site_label(&format!("fbrt_cmp{tag}"));
    let jz = sel.site_label(&format!("fbrt_jz{tag}"));
    let jl = sel.site_label(&format!("fbrt_jl{tag}"));
    let g1 = sel.site_label(&format!("fbrt_g1{tag}"));
    // 下边界判定：m0 == 2^52 && k0 < 1074
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    flt_cst(sel, R64::X10, 1u64 << 52);
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    sel.bcond(C64::Ne, &normal);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::cmp_imm64(R64::X9, 1074));
    sel.bcond(C64::Ge, &normal);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 2));
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND)); // lo
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 2, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR)); // hi
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 2, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e2 = k0+2+j
    sel.b(&jc);
    sel.place(&normal);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X9));
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND)); // lo
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR)); // hi
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e2 = k0+1+j
    sel.place(&jc);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    sel.cbz(R64::X9, &jz);
    sel.tbnz(R64::X9, 63, &jl);
    // j > 0：L = P5[j]×n；R± = lo/hi
    sel.words.push(e::lsl64(R64::X11, R64::X9, 5));
    sel.words.push(e::lsl64(R64::X12, R64::X9, 4));
    sel.words.push(e::add_reg64(R64::X14, R64::X20, R64::X11));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X12));
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_N));
    flt_mul_a(sel, FO_L);
    flt_store_u64_a(sel, FO_RLO, FO_ND);
    flt_store_u64_a(sel, FO_RHI, FO_PTR);
    sel.b(&sh);
    sel.place(&jl);
    // j < 0：L = n；R± = P5[q]×(2m0±1)
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9)); // q
    sel.words.push(e::lsl64(R64::X11, R64::X9, 5));
    sel.words.push(e::lsl64(R64::X12, R64::X9, 4));
    sel.words.push(e::add_reg64(R64::X14, R64::X20, R64::X11));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X12));
    flt_store_u64_a(sel, FO_L, FO_N);
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_ND));
    flt_mul_a(sel, FO_RLO);
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_PTR));
    flt_mul_a(sel, FO_RHI);
    sel.b(&sh);
    sel.place(&jz);
    flt_store_u64_a(sel, FO_L, FO_N);
    flt_store_u64_a(sel, FO_RLO, FO_ND);
    flt_store_u64_a(sel, FO_RHI, FO_PTR);
    sel.place(&sh);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E2));
    sel.tbnz(R64::X9, 63, &shr);
    flt_shl_a(sel, FO_L, &format!("{}L", tag));
    sel.b(&cmp);
    sel.place(&shr);
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2));
    flt_shl_a(sel, FO_RLO, &format!("{}A", tag));
    flt_shl_a(sel, FO_RHI, &format!("{}B", tag));
    sel.place(&cmp);
    // even = (m0 & 1) == 0 → FO_SCR
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    let ev1 = sel.site_label(&format!("f_ev1{tag}"));
    sel.tbz(R64::X9, 0, &ev1);
    sel.words.push(e::movz64(R64::X14, 0, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    let ev0 = sel.site_label(&format!("f_ev0{tag}"));
    sel.b(&ev0);
    sel.place(&ev1);
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    sel.place(&ev0);
    flt_cmp3_a(sel, FO_L, FO_RLO, &format!("{}a", tag));
    sel.words.push(e::cmp_imm64(R64::X9, 2));
    sel.bcond(C64::Eq, &g1);
    sel.cbnz(R64::X9, fail);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, fail);
    sel.place(&g1);
    flt_cmp3_a(sel, FO_L, FO_RHI, &format!("{}b", tag));
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    sel.bcond(C64::Eq, out);
    sel.cbnz(R64::X9, fail);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, fail);
    sel.b(out);
}

/// 最短往返判定（A64 BigObj 通路——fltspec::round_trips_big 同构；下边界同律）
fn flt_rt_big_a(sel: &mut Sel, tag: &str, out: &str, fail: &str) {
    let normal = sel.site_label(&format!("fbrtbn{tag}"));
    let jc = sel.site_label(&format!("fbrtbjc{tag}"));
    let sh = sel.site_label(&format!("fbrtbsh{tag}"));
    let shr = sel.site_label(&format!("fbrtbshr{tag}"));
    let cmp = sel.site_label(&format!("fbrtbcmp{tag}"));
    let jz = sel.site_label(&format!("fbrtbjz{tag}"));
    let jl = sel.site_label(&format!("fbrtbjl{tag}"));
    let g1 = sel.site_label(&format!("fbrtbg1{tag}"));
    // 下边界判定：m0 == 2^52 && k0 < 1074
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    flt_cst(sel, R64::X10, 1u64 << 52);
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    sel.bcond(C64::Ne, &normal);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::cmp_imm64(R64::X9, 1074));
    sel.bcond(C64::Ge, &normal);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 2));
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 2, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 2, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2));
    sel.b(&jc);
    sel.place(&normal);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X9)); // 2m0
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND)); // lo
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR)); // hi
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e
    sel.place(&jc);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    sel.cbz(R64::X9, &jz);
    sel.tbnz(R64::X9, 63, &jl);
    // j > 0：L = 5^j × n；R = lo/hi（幂驻槽——跨调用走槽）
    sel.words.push(e::movz64(R64::X0, 5, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_J));
    sel.bl("bg_pow_bin"); // 5^j
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_N));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L)); // L
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_ND));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_PTR));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.b(&sh);
    sel.place(&jl);
    // j < 0：R = (2m0±1)×5^q（q=−j）；L = n（5^q 暂驻 FO_SCR）
    sel.words.push(e::movz64(R64::X0, 5, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9)); // q
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::mov_reg64(R64::X1, R64::X9));
    sel.bl("bg_pow_bin"); // 5^q
    sel.words.push(e::str64(R64::X0, R64::X29, FO_SCR));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_ND));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_PTR));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_N));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.b(&sh);
    sel.place(&jz);
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_N));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_ND));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_PTR));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.place(&sh);
    // e ≥ 0：L ×= 2^e；e < 0：R± ×= 2^|e|
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E2));
    sel.tbnz(R64::X9, 63, &shr);
    sel.words.push(e::movz64(R64::X0, 2, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_E2));
    sel.bl("bg_pow_bin");
    sel.words.push(e::mov_reg64(R64::X14, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::mov_reg64(R64::X1, R64::X14));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.b(&cmp);
    sel.place(&shr);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E2));
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2));
    sel.words.push(e::movz64(R64::X0, 2, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_E2));
    sel.bl("bg_pow_bin");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_SCR));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_RHI));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.place(&cmp);
    // even = (m0 & 1) == 0 → FO_SCR
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    let ev1 = sel.site_label(&format!("fbev1{tag}"));
    sel.tbz(R64::X9, 0, &ev1);
    sel.words.push(e::movz64(R64::X14, 0, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    let ev0 = sel.site_label(&format!("fbev0{tag}"));
    sel.b(&ev0);
    sel.place(&ev1);
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    sel.place(&ev0);
    // gt_lo：L > Rlo 或（== 且偶尾数）
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_RLO));
    sel.bl("bg_big_cmp");
    sel.words.push(e::mov_reg64(R64::X9, R64::X0));
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    sel.bcond(C64::Eq, &g1);
    sel.cbnz(R64::X9, fail); // −1 → 不大于下界
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, fail); // 等下界：仅偶尾数过（ties-to-even）
    sel.place(&g1);
    // lt_hi：L < Rhi 或（== 且偶尾数）
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_RHI));
    sel.bl("bg_big_cmp");
    sel.words.push(e::mov_reg64(R64::X9, R64::X0));
    sel.words.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    sel.cbz(R64::X10, out); // −1 → 出
    sel.cbnz(R64::X9, fail); // +1 → 不小于上界
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, fail);
    sel.b(out);
}

/// u384 槽比较 a vs b（本地槽）→ x9 = 2(GT)/1(LT)/0(EQ)——x86 flt_cmp3 同构
fn flt_cmp3_a(sel: &mut Sel, a: i64, b: i64, tag: &str) {
    let gt = format!("fc_gt{tag}");
    let lt = format!("fc_lt{tag}");
    let dn = format!("fc_dn{tag}");
    for w in (0..6).rev() {
        sel.words.push(e::ldr64(R64::X10, R64::X29, b + w * 8));
        sel.words.push(e::ldr64(R64::X9, R64::X29, a + w * 8));
        sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
        sel.bcond(C64::Hi, &gt);
        sel.bcond(C64::Cc, &lt);
    }
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.b(&dn);
    sel.place(&gt);
    sel.words.push(e::movz64(R64::X9, 2, 0));
    sel.b(&dn);
    sel.place(&lt);
    sel.words.push(e::movz64(R64::X9, 1, 0));
    sel.place(&dn);
}

/// u384 本地槽 a vs [x14 表项]（x86 flt_cmp3_ptr 同构）
fn flt_cmp3_ptr_a(sel: &mut Sel, a: i64, tag: &str) {
    let gt = format!("fp_gt{tag}");
    let lt = format!("fp_lt{tag}");
    let dn = format!("fp_dn{tag}");
    for w in (0..6).rev() {
        sel.words.push(e::ldr64(R64::X10, R64::X14, w * 8));
        sel.words.push(e::ldr64(R64::X9, R64::X29, a + w * 8));
        sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
        sel.bcond(C64::Hi, &gt);
        sel.bcond(C64::Cc, &lt);
    }
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.b(&dn);
    sel.place(&gt);
    sel.words.push(e::movz64(R64::X9, 2, 0));
    sel.b(&dn);
    sel.place(&lt);
    sel.words.push(e::movz64(R64::X9, 1, 0));
    sel.place(&dn);
}

/// fold：x9 = Σ digits[hi..lo]（x86 flt_fold 同构——x14=hi 槽读出递降）
fn flt_fold_a(sel: &mut Sel, hi: i64, lo: Option<i64>, tag: &str) {
    let lp = format!("ff_lp{tag}");
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.words.push(e::ldr64(R64::X14, R64::X29, hi));
    flt_cst(sel, R64::X12, 10);
    sel.place(&lp);
    sel.words.push(e::mul64(R64::X9, R64::X9, R64::X12));
    sel.words
        .push(e::add_imm64(R64::X11, R64::X29, FO_DIG as u16, false));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X14));
    sel.words.push(e::ldrb32(R64::X10, R64::X11, 0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    match lo {
        Some(off) => {
            sel.words.push(e::ldr64(R64::X15, R64::X29, off));
            sel.words.push(e::cmp_reg64(R64::X14, R64::X15));
            sel.bcond(C64::Ge, &lp);
        }
        None => {
            sel.words.push(e::cmp_imm64(R64::X14, 0));
            sel.bcond(C64::Ge, &lp);
        }
    }
}

/// 浮点打印区三件：bg_big_cmp＋bg_pow_bin＋bg_flt_to_buf（emit_big_lib 同 Sel
/// 追加——bl 按名直达）
fn emit_flt_lib(sel: &mut Sel, tabs: &RtTabs) -> (usize, usize, usize) {
    #[allow(unused_assignments)] // tab_*：place 即字下标捕获——初值恒被覆写
    let (mut tab_big_cmp, mut tab_pow_bin, mut tab_flt_to_buf) = (0usize, 0usize, 0usize);
    // ---- bg_big_cmp(x0=a, x1=b) → x0=−1/0/1（x86 emit_big_cmp 同构：
    //      异号按符号直判；同号 mag_cmp＋同负翻转）----
    sel.place("bg_big_cmp");
    tab_big_cmp = sel.words.len();
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.words.push(e::mov_reg64(R64::X20, R64::X1));
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // sa
    sel.words.push(e::ldr64(R64::X10, R64::X20, 0)); // sb
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    let bc_smag = sel.site_label("bc_smag");
    sel.bcond(C64::Eq, &bc_smag);
    // 异号：sa<sb（a 正 b 负）→ +1；sa>sb → −1（movz 全清零——0xFFFF×4 hw）
    sel.words.push(e::movz64(R64::X0, 1, 0));
    let bc_q = sel.site_label("bc_q");
    sel.bcond(C64::Lt, &bc_q);
    flt_cst(sel, R64::X0, u64::MAX);
    sel.b(&bc_q);
    sel.place(&bc_smag);
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X20));
    sel.bl("bg_mag_cmp"); // x0 = 幅值比较（−1/0/1）
    // D257-5 极性钉：x86 同位是「幅值==0 才跳过翻转」（jcc Eq）；本处曾写
    // cbnz（非零即跳）＝幅值结论永不翻转，同负数比较全反。现形＝正数直接返回，
    // 负数取反（0 取反仍 0——无需特判）。
    sel.words.push(e::ldr64(R64::X9, R64::X19, 0)); // sa
    sel.cbz(R64::X9, &bc_q); // 正：幅值结论即终
    sel.words.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0)); // 同负翻转
    sel.place(&bc_q);
    lib_epilogue(sel, 96);

    // ---- bg_cmp_i64_f64(x0=i64, d0=f64) → x0=−1/0/1（D257-6 精确混合比较）----
    // ops::cmp_i64_float 逐条同判：NaN→0（VM 不可达，防御面）；t=trunc(y)（越界
    // 饱和恰给域界结论——FCVTZS 饱和到 i64::MAX/MIN，回读 SCVTF 与 y 比序仍真）；
    // x≠t 则符号随 x−t；x=t 时 y>t→−1、y<t→+1、等→0。叶函数（无 bl、不碰 x19+）。
    sel.place("bg_cmp_i64_f64");
    let ci_nan = sel.site_label("ci_nan");
    let ci_dom = sel.site_label("ci_dom");
    let ci_cmp = sel.site_label("ci_cmp");
    let ci_zero = sel.site_label("ci_zero");
    let ci_neg = sel.site_label("ci_neg");
    let ci_pos = sel.site_label("ci_pos");
    sel.words.push(e::fcmp_d(0, 0));
    sel.bcond(C64::Vs, &ci_nan); // 无序（NaN）
    // |y| ≥ 2^63 走域界直判（饱和截断在 y=2^63 时 f64(t) 恰等于 y——判等会假真；
    // 故先按域界分流，域内才用截断往返）
    sel.words.push(e::fmov_gpr_d(R64::X10, 0)); // 原形
    flt_cst(sel, R64::X11, 0x7FFF_FFFF_FFFF_FFFF);
    sel.words.push(e::and_reg64(R64::X9, R64::X10, R64::X11)); // |y| 形
    flt_cst(sel, R64::X11, 0x43E0_0000_0000_0000); // +2^63
    sel.words.push(e::fmov_d_gpr(1, R64::X11));
    sel.words.push(e::fmov_d_gpr(2, R64::X9));
    sel.words.push(e::fcmp_d(2, 1));
    sel.bcond(C64::Cs, &ci_dom); // |y| ≥ 2^63
    sel.words.push(e::fcvtzs64(R64::X10, 0)); // t = trunc(y)（域内不饱和）
    sel.words.push(e::scvtf_d(1, R64::X10)); // d1 = f64(t)（精确）
    sel.words.push(e::cmp_reg64(R64::X0, R64::X10));
    sel.bcond(C64::Ne, &ci_cmp);
    sel.words.push(e::fcmp_d(0, 1));
    sel.bcond(C64::Eq, &ci_zero);
    sel.bcond(C64::Gt, &ci_neg); // y > t → x(=t) < y
    sel.b(&ci_pos); // y < t → x > y
    sel.place(&ci_cmp);
    sel.bcond(C64::Lt, &ci_neg); // 旗标仍是 cmp x0,x10（fcmp 已跳过）
    sel.b(&ci_pos);
    sel.place(&ci_dom);
    sel.words.push(e::lsr64(R64::X10, R64::X10, 63)); // 符号位（原形）
    sel.cbnz(R64::X10, &ci_pos); // y 负 → x 恒大
    sel.b(&ci_neg); // y 正 → x 恒小
    sel.place(&ci_nan);
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.words.push(e::ret());
    sel.place(&ci_zero);
    sel.words.push(e::movz64(R64::X0, 0, 0));
    sel.words.push(e::ret());
    sel.place(&ci_neg);
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.words.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    sel.words.push(e::ret());
    sel.place(&ci_pos);
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.words.push(e::ret());

    // ---- bg_pow_bin(x0=底 BigObj*, x1=exp u64) → x0=BigObj*
    //      （x86 emit_pow_bin 同构：二进制幂——奇位乘 acc＋平方；指数耗尽免尾乘）----
    sel.place("bg_pow_bin");
    tab_pow_bin = sel.words.len();
    lib_prologue(sel, 96);
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // base
    sel.words.push(e::mov_reg64(R64::X20, R64::X1)); // exp
    sel.words.push(e::movz64(R64::X0, 1, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X21, R64::X0)); // acc
    let pb_lp = sel.site_label("pb_lp");
    sel.place(&pb_lp);
    sel.cbnz(R64::X20, "pb_go");
    let pb_dn = sel.site_label("pb_dn");
    sel.b(&pb_dn);
    sel.place("pb_go");
    sel.tbz(R64::X20, 0, "pb_sqr");
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    sel.words.push(e::mov_reg64(R64::X1, R64::X19));
    sel.bl("bg_big_mul");
    sel.words.push(e::mov_reg64(R64::X21, R64::X0));
    sel.place("pb_sqr");
    sel.words.push(e::lsr64(R64::X20, R64::X20, 1));
    sel.cbnz(R64::X20, "pb_s2");
    sel.b(&pb_dn);
    sel.place("pb_s2");
    sel.words.push(e::mov_reg64(R64::X0, R64::X19));
    sel.words.push(e::mov_reg64(R64::X1, R64::X19));
    sel.bl("bg_big_mul");
    sel.words.push(e::mov_reg64(R64::X19, R64::X0));
    sel.b(&pb_lp);
    sel.place(&pb_dn);
    sel.words.push(e::mov_reg64(R64::X0, R64::X21));
    lib_epilogue(sel, 96);

    // ---- bg_flt_to_buf(x0=f64 位形, x1=目标缓冲 ≥128B) → x0=len ----
    sel.place("bg_flt_to_buf");
    tab_flt_to_buf = sel.words.len();
    // prologue（帧 2096：x29/x30 头 96＋局部 2000）
    sel.words
        .push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    sel.words
        .push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    sel.words
        .push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    sel.words
        .push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    sel.words
        .push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    sel.words
        .push(e::sub_imm64(R64::Sp, R64::Sp, 2000, false));
    sel.words.push(e::mov_sp64(R64::X29));
    sel.words.push(e::mov_reg64(R64::X19, R64::X0)); // bits
    sel.words.push(e::mov_reg64(R64::X26, R64::X1)); // 输出缓冲
    // P5/P10 表基址（rodata 增量池——fltspec 静态直载）
    let p5b: Vec<u8> = crate::native::fltspec::P5
        .iter()
        .flat_map(|u| u.0.iter())
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let p10b: Vec<u8> = crate::native::fltspec::P10
        .iter()
        .flat_map(|u| u.0.iter())
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let it_p5 = sel.ro_add(&p5b);
    let it_p10 = sel.ro_add(&p10b);
    sel.load_ro(R64::X20, it_p5);
    sel.load_ro(R64::X21, it_p10);

    // ── A. 特殊值：NaN/±inf/±0 ──
    sel.words.push(e::mov_reg64(R64::X9, R64::X19));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 1));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 53)); // exp 场
    sel.words.push(e::cmp_imm64(R64::X9, 0x7FF));
    let fa_zero = sel.site_label("fA_zero");
    sel.bcond(C64::Ne, &fa_zero);
    sel.words.push(e::mov_reg64(R64::X9, R64::X19));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 12));
    let fa_nan = sel.site_label("fA_nan");
    sel.cbnz(R64::X9, &fa_nan); // 尾数非零 → NaN
    sel.tbz(R64::X19, 63, "fA_inf");
    flt_static(sel, tabs, "-inf");
    sel.place("fA_inf");
    flt_static(sel, tabs, "inf");
    sel.place(&fa_nan);
    flt_static(sel, tabs, "NaN");
    sel.place(&fa_zero);
    sel.words.push(e::mov_reg64(R64::X9, R64::X19));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 1));
    let fb = sel.site_label("fB");
    sel.cbnz(R64::X9, &fb);
    flt_static(sel, tabs, "0");

    // ── B. 分解：m0/k0；剥离；折叠；整值快路径 ──
    sel.place(&fb);
    sel.words.push(e::lsr64(R64::X9, R64::X19, 63)); // sign
    sel.words.push(e::str64(R64::X9, R64::X29, FO_SIGN));
    sel.words.push(e::mov_reg64(R64::X9, R64::X19));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 12));
    sel.words.push(e::lsr64(R64::X9, R64::X9, 12)); // frac
    sel.words.push(e::mov_reg64(R64::X10, R64::X19));
    sel.words.push(e::lsl64(R64::X10, R64::X10, 1));
    sel.words.push(e::lsr64(R64::X10, R64::X10, 53)); // exp
    let fb_norm = sel.site_label("fB_norm");
    sel.cbnz(R64::X10, &fb_norm);
    sel.words.push(e::str64(R64::X9, R64::X29, FO_M0)); // 次正规
    flt_cst(sel, R64::X14, 1074);
    sel.words.push(e::str64(R64::X14, R64::X29, FO_K0));
    let fb_strip = sel.site_label("fB_strip");
    sel.b(&fb_strip);
    sel.place(&fb_norm);
    flt_cst(sel, R64::X14, 1u64 << 52);
    sel.words.push(e::orr_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_M0));
    flt_cst(sel, R64::X14, 1075);
    sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X10));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_K0));
    sel.place(&fb_strip);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_K0));
    let fb_slp = sel.site_label("fB_slp");
    sel.place(&fb_slp);
    sel.words.push(e::cmp_imm64(R64::X10, 0));
    let fb_striped = sel.site_label("fB_striped");
    sel.bcond(C64::Le, &fb_striped);
    sel.tbz(R64::X9, 0, "fB_step");
    sel.b(&fb_striped);
    sel.place("fB_step");
    sel.words.push(e::lsr64(R64::X9, R64::X9, 1));
    sel.words.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    sel.b(&fb_slp);
    sel.place(&fb_striped);
    sel.words.push(e::cmp_imm64(R64::X10, 0));
    let fb_folded = sel.site_label("fB_folded");
    sel.bcond(C64::Ge, &fb_folded);
    // k<0：值 = m × 2^|k| —— 左移入 u384 通道（|k|>127 → M8 BigObj 通道）
    sel.words.push(e::str64(R64::X9, R64::X29, FO_M));
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X10)); // |k|
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2));
    sel.words.push(e::cmp_imm64(R64::X9, 127));
    let fbigh = sel.site_label("f_big_hi");
    sel.bcond(C64::Hi, &fbigh);
    flt_store_u64_a(sel, FO_E, FO_M);
    flt_shl_a(sel, FO_E, "F");
    sel.words.push(e::movz64(R64::X10, 0, 0));
    sel.words.push(e::str64(R64::X10, R64::X29, FO_K));
    let ft_init = sel.site_label("f_t_init");
    sel.b(&ft_init);
    sel.place(&fb_folded);
    sel.words.push(e::str64(R64::X9, R64::X29, FO_M));
    sel.words.push(e::str64(R64::X10, R64::X29, FO_K));
    let ffrac = sel.site_label("f_frac");
    sel.cbnz(R64::X10, &ffrac);
    let ffast0 = sel.site_label("f_fast0");
    sel.b(&ffast0);
    sel.place(&ffast0);
    // k==0 整值快路径：sign '-'＋int_to_buf 草稿＋memcpy（len 驻 x22——x13
    // 跨 bl 不可靠＝AAPCS64 调用者保存）
    sel.words.push(e::movz64(R64::X22, 0, 0)); // len 累计
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_SIGN));
    let ffast = sel.site_label("f_fast");
    sel.cbz(R64::X9, &ffast);
    flt_cst(sel, R64::X9, b'-' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X26, 0));
    sel.words.push(e::movz64(R64::X22, 1, 0));
    sel.place(&ffast);
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_M));
    sel.words
        .push(e::add_imm64(R64::X1, R64::X29, (FO_TMP + 32) as u16, false));
    sel.bl_rt(tabs.inttobuf); // x0 = len
    sel.words.push(e::mov_reg64(R64::X23, R64::X0)); // digit len
    sel.words
        .push(e::add_imm64(R64::X24, R64::X29, (FO_TMP + 32) as u16, false));
    sel.words.push(e::sub_reg64(R64::X24, R64::X24, R64::X23)); // src 起点
    sel.words.push(e::add_reg64(R64::X0, R64::X26, R64::X22)); // dst 游标
    sel.words.push(e::mov_reg64(R64::X1, R64::X24));
    sel.words.push(e::mov_reg64(R64::X2, R64::X23));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::add_reg64(R64::X22, R64::X22, R64::X23));
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.b("f_ret");
    sel.place(&ffrac);
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_K));
    sel.words.push(e::cmp_imm64(R64::X10, 142));
    let fgen = sel.site_label("f_general");
    sel.bcond(C64::Le, &fgen);
    let fblo = sel.site_label("f_big_lo");
    sel.b(&fblo);

    // ── B2. M8 BigObj 通道：小端 k>142 与大端 |k|>127 汇入。E = 5^k×m（k 保留）
    //      或 2^|k|×m（k 置 0）；十进制/round_d/round_trips/摆位全走 BigObj emitter ──
    sel.place(&fbigh);
    // f_big_hi：E = 2^|k| × m；k := 0（|k| 已在 O_E2、m 在 O_M）
    sel.words.push(e::movz64(R64::X0, 2, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0)); // 2 obj（跨 bl 持——被调保存）
    sel.words.push(e::mov_reg64(R64::X0, R64::X23)); // x0＝底（bg_pow_bin 约定）
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_E2)); // x1＝|k|
    sel.bl("bg_pow_bin"); // x0 = 2^|k|
    sel.words.push(e::str64(R64::X0, R64::X29, FO_E2)); // 幂驻槽
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_M));
    sel.bl("bg_from_i64"); // m obj
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_E2));
    sel.bl("bg_big_mul"); // E
    sel.words.push(e::str64(R64::X0, R64::X29, FO_E2));
    sel.words.push(e::movz64(R64::X10, 0, 0));
    sel.words.push(e::str64(R64::X10, R64::X29, FO_K));
    let fbgo = sel.site_label("f_big_go");
    sel.b(&fbgo);
    sel.place(&fblo);
    // f_big_lo：E = 5^k × m（k 保留在 O_K）
    sel.words.push(e::movz64(R64::X0, 5, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_K));
    sel.bl("bg_pow_bin"); // 5^k
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L)); // 幂暂驻 O_L
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_M));
    sel.bl("bg_from_i64"); // m obj
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_E2)); // E 指针
    sel.place(&fbgo);
    // E → 十进制串 → 逆序数字数组（低位在前，O_DIGB；t → O_T）
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_E2));
    sel.bl("bg_big_to_str"); // x0 = StrObj*（E 恒正）
    sel.words.push(e::ldr64(R64::X14, R64::X0, 8)); // t = len
    sel.words.push(e::str64(R64::X14, R64::X29, FO_T));
    sel.words
        .push(e::add_imm64(R64::X13, R64::X29, FO_DIGB as u16, false)); // dst 游标
    sel.words.push(e::add_imm64(R64::X15, R64::X0, 16, false)); // bytes
    sel.words.push(e::add_reg64(R64::X15, R64::X15, R64::X14)); // 尾后
    let fbcp = sel.site_label("f_big_cp");
    sel.place(&fbcp);
    let fbcpd = sel.site_label("f_big_cpd");
    sel.cbz(R64::X14, &fbcpd);
    sel.words.push(e::sub_imm64(R64::X15, R64::X15, 1, false));
    sel.words.push(e::ldrb32(R64::X9, R64::X15, 0));
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 48, false)); // ASCII − '0'
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fbcp);
    sel.place(&fbcpd);
    // d 循环（round_d_big + round_trips_big——fltspec 同律同序）
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_D));
    let fbdlp = sel.site_label("f_big_dlp");
    sel.place(&fbdlp);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_D));
    sel.words.push(e::cmp_imm64(R64::X14, 18));
    let fdie = sel.site_label("f_die_int");
    sel.bcond(C64::Cs, &fdie); // d=17 数学必往返——防御
    let fbout = sel.site_label("f_big_out");
    let fbnorm = sel.site_label("f_big_norm");
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_T));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_D));
    sel.words.push(e::cmp_reg64(R64::X14, R64::X9));
    let fbsm = sel.site_label("f_big_sm");
    sel.bcond(C64::Le, &fbsm); // t ≤ d
    // cut = t − d → O_SCR；kept = fold digits[t−1 .. cut]
    sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X9));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    sel.words.push(e::movz64(R64::X9, 0, 0)); // kept
    sel.words.push(e::ldr64(R64::X13, R64::X29, FO_T));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 1, false)); // i = t−1
    sel.words.push(e::ldr64(R64::X15, R64::X29, FO_SCR)); // 下界 cut
    flt_cst(sel, R64::X12, 10);
    sel.words
        .push(e::add_imm64(R64::X14, R64::X29, FO_DIGB as u16, false));
    let fbfold = sel.site_label("f_big_fold");
    sel.place(&fbfold);
    sel.words.push(e::cmp_reg64(R64::X13, R64::X15));
    let fbfold_d = sel.site_label("f_big_foldd");
    sel.bcond(C64::Lt, &fbfold_d);
    sel.words.push(e::mul64(R64::X9, R64::X9, R64::X12)); // kept ×10
    sel.words.push(e::add_reg64(R64::X11, R64::X14, R64::X13)); // &DIGB[i]
    sel.words.push(e::ldrb32(R64::X10, R64::X11, 0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    sel.b(&fbfold);
    sel.place(&fbfold_d);
    // dropped = DIGB[cut−1]；≥5 → near=kept+1（other=kept），否则 near=kept（other=kept+1）
    sel.words.push(e::add_reg64(R64::X11, R64::X14, R64::X15));
    sel.words.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    sel.words.push(e::ldrb32(R64::X10, R64::X11, 0));
    sel.words.push(e::mov_reg64(R64::X24, R64::X10)); // dropped
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N)); // kept
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_K));
    sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X10)); // j = cut − k
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J));
    let fbdn5 = sel.site_label("f_big_dn5");
    sel.words.push(e::cmp_imm64(R64::X24, 5));
    sel.bcond(C64::Cc, &fbdn5); // <5：截断侧为最近
    // 进位侧为最近：near = kept+1，other = kept
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_N));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_N2));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J2));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.b(&fbnorm);
    sel.place(&fbdn5);
    // 截断侧为最近：near = kept，other = kept+1
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J2));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N2));
    sel.b(&fbnorm);
    sel.place(&fbsm); // t ≤ d：n = fold 全部、j = −k
    sel.words.push(e::movz64(R64::X9, 0, 0));
    sel.words.push(e::ldr64(R64::X13, R64::X29, FO_T));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::movz64(R64::X15, 0, 0));
    flt_cst(sel, R64::X12, 10);
    sel.words
        .push(e::add_imm64(R64::X14, R64::X29, FO_DIGB as u16, false));
    let fbfolds = sel.site_label("f_big_folds");
    sel.place(&fbfolds);
    sel.words.push(e::cmp_reg64(R64::X13, R64::X15));
    let fbfolds_d = sel.site_label("f_big_folds_d");
    sel.bcond(C64::Lt, &fbfolds_d);
    sel.words.push(e::mul64(R64::X9, R64::X9, R64::X12));
    sel.words.push(e::add_reg64(R64::X11, R64::X14, R64::X13));
    sel.words.push(e::ldrb32(R64::X10, R64::X11, 0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    sel.b(&fbfolds);
    sel.place(&fbfolds_d);
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_K));
    sel.words.push(e::sub_reg64(R64::X14, R64::Zr, R64::X14)); // j = −k
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N2));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J2));
    // f_big_norm：near 归一后先判；失败再装另一侧重判（D303 双候选）
    sel.place(&fbnorm);
    flt_norm_a(sel, "C");
    let fbtry2 = sel.site_label("f_big_try2");
    let fbnx = sel.site_label("f_big_nx");
    flt_rt_big_a(sel, "C", &fbout, &fbtry2);
    sel.place(&fbtry2);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N2));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J2));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_J));
    flt_norm_a(sel, "D");
    let fbrt = sel.site_label("f_big_rt");
    sel.b(&fbrt);
    // round_trips_big：lo/hi → O_ND/O_PTR；e = k0+1+j → O_E2；L/R 全 BigObj
    sel.place(&fbrt);
    let fbsh = sel.site_label("f_big_sh");
    let fbjc = sel.site_label("f_big_jc");
    // D303 下边界：m0==2^52 且 k0<1074 → (4m0−1, 4m0+2)×2^(-k0-2)
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    flt_cst(sel, R64::X10, 1u64 << 52);
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    let fbrtn = sel.site_label("f_big_rtn");
    sel.bcond(C64::Ne, &fbrtn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::cmp_imm64(R64::X9, 1074));
    sel.bcond(C64::Ge, &fbrtn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 2));
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 2, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 2, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e = k0+2+j
    sel.b(&fbjc);
    sel.place(&fbrtn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X9)); // 2m0
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND)); // lo
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR)); // hi
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e
    sel.place(&fbjc);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    let fbrtz = sel.site_label("f_big_rtz");
    sel.cbz(R64::X9, &fbrtz);
    let fbrtl = sel.site_label("f_big_rtl");
    sel.tbnz(R64::X9, 63, &fbrtl);
    // j > 0：L = 5^j × n；R = lo/hi（幂驻槽——跨调用走槽）
    sel.words.push(e::movz64(R64::X0, 5, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_J));
    sel.bl("bg_pow_bin"); // 5^j
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_N));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L)); // L
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_ND));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_PTR));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.b(&fbsh);
    sel.place(&fbrtl); // j < 0：R = (2m0±1)×5^q（q=−j）；L = n（5^q 暂驻 O_SCR）
    sel.words.push(e::movz64(R64::X0, 5, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9)); // q
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::mov_reg64(R64::X1, R64::X9));
    sel.bl("bg_pow_bin"); // 5^q
    sel.words.push(e::str64(R64::X0, R64::X29, FO_SCR)); //（even 在 f_big_cmp 重算）
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_ND));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_PTR));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X1, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_N));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.b(&fbsh);
    sel.place(&fbrtz); // j == 0
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_N));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_ND));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_PTR));
    sel.bl("bg_from_i64");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.place(&fbsh); // e ≥ 0：L ×= 2^e；e < 0：R± ×= 2^|e|
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E2));
    let fbshr = sel.site_label("f_big_shr");
    sel.tbnz(R64::X9, 63, &fbshr);
    sel.words.push(e::movz64(R64::X0, 2, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_E2));
    sel.bl("bg_pow_bin");
    sel.words.push(e::mov_reg64(R64::X14, R64::X0));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::mov_reg64(R64::X1, R64::X14));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_L));
    let fbcmp = sel.site_label("f_big_cmp");
    sel.b(&fbcmp);
    sel.place(&fbshr);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E2));
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2));
    sel.words.push(e::movz64(R64::X0, 2, 0));
    sel.bl("bg_from_i64");
    sel.words.push(e::mov_reg64(R64::X23, R64::X0));
    sel.words.push(e::mov_reg64(R64::X0, R64::X23));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_E2));
    sel.bl("bg_pow_bin");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_SCR)); // 2^|e| 驻槽——两次 mul 复用
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RLO));
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_RHI));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_SCR));
    sel.bl("bg_big_mul");
    sel.words.push(e::str64(R64::X0, R64::X29, FO_RHI));
    sel.place(&fbcmp);
    // even = (m0 & 1) == 0 → O_SCR
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    let fbev1 = sel.site_label("f_big_ev1");
    sel.tbz(R64::X9, 0, &fbev1);
    sel.words.push(e::movz64(R64::X14, 0, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    let fbev0 = sel.site_label("f_big_ev0");
    sel.b(&fbev0);
    sel.place(&fbev1);
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    sel.place(&fbev0);
    // gt_lo：L > Rlo 或（== 且偶尾数）
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_RLO));
    sel.bl("bg_big_cmp");
    sel.words.push(e::mov_reg64(R64::X9, R64::X0));
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    let fbg1 = sel.site_label("f_big_g1");
    sel.bcond(C64::Eq, &fbg1);
    sel.cbnz(R64::X9, &fbnx); // −1 → 不大于下界
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, &fbnx); // 等下界：仅偶尾数过（ties-to-even）
    sel.place(&fbg1);
    // lt_hi：L < Rhi 或（== 且偶尾数）
    sel.words.push(e::ldr64(R64::X0, R64::X29, FO_L));
    sel.words.push(e::ldr64(R64::X1, R64::X29, FO_RHI));
    sel.bl("bg_big_cmp");
    sel.words.push(e::mov_reg64(R64::X9, R64::X0));
    sel.words.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    sel.cbz(R64::X10, &fbout); // −1 → 出
    sel.cbnz(R64::X9, &fbnx); // +1 → 不小于上界
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, &fbnx);
    sel.b(&fbout);
    sel.place(&fbnx);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_D));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_D));
    sel.b(&fbdlp);

    // ── 摆位输出（place_point 同形；写 O_OUT → x26 缓冲，尾走 f_ret）──
    sel.place(&fdie);
    flt_die_sel(sel, tabs, crate::native::runtime::MSG_FLT_INTERNAL);
    sel.place(&fbout);
    sel.words
        .push(e::add_imm64(R64::X13, R64::X29, FO_OUT as u16, false));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_SIGN));
    let fbo1 = sel.site_label("f_big_o1");
    sel.cbz(R64::X9, &fbo1);
    flt_cst(sel, R64::X9, b'-' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.place(&fbo1);
    // itoa(n) → O_TMP 排他尾（向下写）
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words
        .push(e::add_imm64(R64::X12, R64::X29, (FO_TMP + 31) as u16, false));
    flt_cst(sel, R64::X10, 10);
    let fbitoa = sel.site_label("f_big_itoa");
    sel.place(&fbitoa);
    // 商驻 X9（x86 div 的 rax 同位）——X13＝输出游标不可碰（D255-1b 排障：
    // 曾商入 X13＝游标被毁，输出丢首位）
    sel.words.push(e::mov_reg64(R64::X14, R64::X9)); // 暂存 n
    sel.words.push(e::udiv64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::msub64(R64::X11, R64::X9, R64::X10, R64::X14));
    sel.words.push(e::add_imm64(R64::X11, R64::X11, 48, false));
    sel.words.push(e::sub_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::strb32(R64::X11, R64::X12, 0));
    sel.cbnz(R64::X9, &fbitoa);
    sel.words
        .push(e::add_imm64(R64::X11, R64::X29, (FO_TMP + 31) as u16, false));
    sel.words.push(e::sub_reg64(R64::X11, R64::X11, R64::X12)); // nd
    sel.words.push(e::str64(R64::X11, R64::X29, FO_ND));
    sel.words.push(e::str64(R64::X12, R64::X29, FO_PTR)); // digits 起点
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    let fbfrac = sel.site_label("f_big_frac");
    sel.tbnz(R64::X9, 63, &fbfrac);
    // j ≥ 0：nd 位 + j 个 '0'
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    let fbcp1 = sel.site_label("f_big_cp1");
    sel.place(&fbcp1);
    let fbz1 = sel.site_label("f_big_z1");
    sel.cbz(R64::X14, &fbz1);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fbcp1);
    sel.place(&fbz1);
    sel.words.push(e::mov_reg64(R64::X14, R64::X9)); // rax 仍为 j
    let fbzl1 = sel.site_label("f_big_zl1");
    sel.place(&fbzl1);
    let fbw = sel.site_label("f_big_w");
    sel.cbz(R64::X14, &fbw);
    flt_cst(sel, R64::X9, b'0' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fbzl1);
    // j < 0：p = nd + j
    sel.place(&fbfrac);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X9));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR)); // pp
    sel.words.push(e::cmp_imm64(R64::X14, 0));
    let fbmid = sel.site_label("f_big_mid");
    sel.bcond(C64::Gt, &fbmid);
    // p ≤ 0："0." + (−p) 个 '0' + nd 位
    flt_cst(sel, R64::X9, b'0' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    flt_cst(sel, R64::X9, b'.' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.words.push(e::sub_reg64(R64::X14, R64::Zr, R64::X14));
    let fbzl2 = sel.site_label("f_big_zl2");
    sel.place(&fbzl2);
    let fbcp4 = sel.site_label("f_big_cp4");
    sel.cbz(R64::X14, &fbcp4);
    flt_cst(sel, R64::X9, b'0' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fbzl2);
    sel.place(&fbcp4);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    let fbcp5 = sel.site_label("f_big_cp5");
    sel.place(&fbcp5);
    sel.cbz(R64::X14, &fbw);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fbcp5);
    // 中插点：前 p 位 + '.' + nd−p 位
    sel.place(&fbmid);
    sel.words.push(e::ldr64(R64::X15, R64::X29, FO_SCR));
    let fbcp2 = sel.site_label("f_big_cp2");
    sel.place(&fbcp2);
    let fbdot = sel.site_label("f_big_dot");
    sel.cbz(R64::X15, &fbdot);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X15, R64::X15, 1, false));
    sel.b(&fbcp2);
    sel.place(&fbdot);
    flt_cst(sel, R64::X9, b'.' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::ldr64(R64::X15, R64::X29, FO_SCR));
    sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X15));
    let fbcp3 = sel.site_label("f_big_cp3");
    sel.place(&fbcp3);
    sel.cbz(R64::X14, &fbw);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fbcp3);
    sel.place(&fbw);
    sel.words.push(e::mov_reg64(R64::X22, R64::X13)); // 尾后指针
    sel.words
        .push(e::add_imm64(R64::X14, R64::X29, FO_OUT as u16, false));
    sel.words.push(e::sub_reg64(R64::X22, R64::X22, R64::X14)); // len
    sel.words.push(e::mov_reg64(R64::X0, R64::X26));
    sel.words.push(e::mov_reg64(R64::X1, R64::X14));
    sel.words.push(e::mov_reg64(R64::X2, R64::X22));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.b("f_ret"); // 大通道成功路收束——不补则跌入 u384 段（D255-1b 排障⑦）
    // ── C. E = P5[k]×m；t = 位数（u384 通路——k ∈ (0,142]）──
    sel.place(&fgen);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K));
    sel.words.push(e::lsl64(R64::X11, R64::X9, 5)); // k×32
    sel.words.push(e::lsl64(R64::X12, R64::X9, 4)); // k×16
    sel.words.push(e::add_reg64(R64::X14, R64::X20, R64::X11));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X12)); // P5+k*48
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_M)); // m
    flt_mul_a(sel, FO_E);
    sel.place(&ft_init); // k<0 臂（E 已 = m<<|k|）直入此
    sel.words.push(e::movz64(R64::X14, 116, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_T));
    let ft_lp = sel.site_label("f_t_lp");
    sel.place(&ft_lp);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_T));
    sel.words.push(e::cmp_imm64(R64::X14, 1));
    let ft_dn = sel.site_label("f_t_dn");
    sel.bcond(C64::Le, &ft_dn);
    // P10 + (t−1)*48 → x14；E vs 表项三值比
    sel.words.push(e::sub_imm64(R64::X9, R64::X14, 1, false));
    sel.words.push(e::lsl64(R64::X11, R64::X9, 5));
    sel.words.push(e::lsl64(R64::X12, R64::X9, 4));
    sel.words.push(e::add_reg64(R64::X14, R64::X21, R64::X11));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X12));
    flt_cmp3_ptr_a(sel, FO_E, "T");
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    let ft_dec = sel.site_label("f_t_dec");
    sel.bcond(C64::Eq, &ft_dec); // E < P10[t−1] → 位数还能更短
    sel.b(&ft_dn);
    sel.place(&ft_dec);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_T));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_T));
    sel.b(&ft_lp);
    sel.place(&ft_dn);

    // ── D. digits：E 原地逐 10^9 除出 9 位肢（A64 无 128÷64——hi<d<2^30
    //      不变量下两步 32 位切块：q=q1<<32|q2）──
    sel.words.push(e::movz64(R64::X15, 0, 0)); // pos
    flt_cst(sel, R64::X23, 32);
    flt_cst(sel, R64::X24, 1_000_000_000);
    flt_cst(sel, R64::X25, 0xFFFF_FFFF);
    flt_cst(sel, R64::X12, 10);
    sel.words.push(e::movz64(R64::X14, 0, 0)); // cur_r（hi 链）
    let fdg_out = sel.site_label("f_dg_out");
    sel.place(&fdg_out);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_T));
    sel.words.push(e::cmp_reg64(R64::X15, R64::X9));
    let fdg_dn = sel.site_label("f_dg_dn");
    sel.bcond(C64::Ge, &fdg_dn);
    for w in (0..6).rev() {
        sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E + w * 8)); // lo
        // step1：hi2 = hi<<32 | lo>>32（hi < d 不变量）→ q1/r1
        sel.words.push(e::lsr64(R64::X11, R64::X9, 32));
        sel.words.push(e::lslv64(R64::X12, R64::X14, R64::X23));
        sel.words.push(e::orr_reg64(R64::X12, R64::X12, R64::X11));
        sel.words.push(e::udiv64(R64::X13, R64::X12, R64::X24)); // q1
        sel.words.push(e::msub64(R64::X11, R64::X13, R64::X24, R64::X12)); // r1
        // step2：lo2 = r1<<32 | lo&0xFFFFFFFF → q2/rem
        sel.words.push(e::and_reg64(R64::X12, R64::X9, R64::X25));
        sel.words.push(e::lslv64(R64::X11, R64::X11, R64::X23));
        sel.words.push(e::orr_reg64(R64::X11, R64::X11, R64::X12));
        sel.words.push(e::udiv64(R64::X12, R64::X11, R64::X24)); // q2
        sel.words.push(e::msub64(R64::X14, R64::X12, R64::X24, R64::X11)); // rem→hi 链
        sel.words.push(e::lslv64(R64::X13, R64::X13, R64::X23));
        sel.words.push(e::orr_reg64(R64::X13, R64::X13, R64::X12)); // quo
        sel.words.push(e::str64(R64::X13, R64::X29, FO_E + w * 8));
    }
    // cur_r（X14）＝末轮余数；X12 被 limb 循环草稿占用——重装 10（x86 每轮
    // 重载 r8=10 同律）
    flt_cst(sel, R64::X12, 10);
    sel.words.push(e::movz64(R64::X10, 0, 0)); // i = 0
    let fdg_in = sel.site_label("f_dg_in");
    sel.place(&fdg_in);
    sel.words.push(e::cmp_imm64(R64::X10, 9));
    sel.bcond(C64::Ge, &fdg_out);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_T));
    sel.words.push(e::cmp_reg64(R64::X15, R64::X9));
    sel.bcond(C64::Ge, &fdg_out);
    // cur ÷ 10 → 位
    sel.words.push(e::udiv64(R64::X13, R64::X14, R64::X12));
    sel.words.push(e::msub64(R64::X9, R64::X13, R64::X12, R64::X14));
    sel.words.push(e::mov_reg64(R64::X14, R64::X13)); // cur_r = q
    sel.words
        .push(e::add_imm64(R64::X11, R64::X29, FO_DIG as u16, false));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X15));
    sel.words.push(e::strb32(R64::X9, R64::X11, 0));
    sel.words.push(e::add_imm64(R64::X15, R64::X15, 1, false));
    sel.words.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    sel.b(&fdg_in);
    sel.place(&fdg_dn);

    // ── E. d 循环：round_d + round_trips（u384 面）──
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_D));
    let fdlp = sel.site_label("f_d_lp");
    sel.place(&fdlp);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_D));
    sel.words.push(e::cmp_imm64(R64::X14, 18));
    sel.bcond(C64::Cs, &fdie);
    // round_d
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_T));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_D));
    sel.words.push(e::cmp_reg64(R64::X14, R64::X9));
    let frdsm = sel.site_label("f_rd_sm");
    sel.bcond(C64::Le, &frdsm);
    sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X9));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR)); // cut
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_T));
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_TM)); // t−1
    flt_fold_a(sel, FO_TM, Some(FO_SCR), "K"); // kept
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.words
        .push(e::add_imm64(R64::X11, R64::X29, FO_DIG as u16, false));
    sel.words.push(e::add_reg64(R64::X11, R64::X11, R64::X14));
    sel.words.push(e::ldrb32(R64::X10, R64::X11, 0)); // dropped = DIG[cut−1]
    sel.words.push(e::mov_reg64(R64::X24, R64::X10)); // dropped 驻 X24
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_SCR));
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_K));
    sel.words.push(e::sub_reg64(R64::X9, R64::X9, R64::X10)); // j = cut − k
    sel.words.push(e::str64(R64::X9, R64::X29, FO_J));
    let fnorm = sel.site_label("f_norm");
    let frdn5 = sel.site_label("f_rd_dn5");
    sel.words.push(e::cmp_imm64(R64::X24, 5));
    sel.bcond(C64::Cc, &frdn5); // <5：截断侧为最近
    // 进位侧为最近：near = kept+1，other = kept
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_N));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_N2));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J2));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.b(&fnorm);
    sel.place(&frdn5);
    // 截断侧为最近：near = kept，other = kept+1
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_J2));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N2));
    sel.b(&fnorm);
    sel.place(&frdsm);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_T));
    sel.words.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_TM));
    flt_fold_a(sel, FO_TM, None, "S"); // n = fold(t−1..0)
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K));
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_J));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_J2));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N2));
    // f_norm：near 归一后先判；失败再装另一侧重判（D303 双候选）
    sel.place(&fnorm);
    flt_norm_a(sel, "A");
    let fout = sel.site_label("f_out");
    let ftry2 = sel.site_label("f_try2");
    flt_rt_a(sel, "A", &fout, &ftry2);
    sel.place(&ftry2);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N2));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_N));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J2));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_J));
    flt_norm_a(sel, "B");
    let frt = sel.site_label("f_rt");
    sel.b(&frt);
    // round_trips（u384）
    sel.place(&frt);
    let frtsh = sel.site_label("f_rt_sh");
    let frtjc = sel.site_label("f_rt_jc");
    // D303 下边界：m0==2^52 且 k0<1074 → (4m0−1, 4m0+2)×2^(-k0-2)
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    flt_cst(sel, R64::X10, 1u64 << 52);
    sel.words.push(e::cmp_reg64(R64::X9, R64::X10));
    let frtn = sel.site_label("f_rt_n");
    sel.bcond(C64::Ne, &frtn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::cmp_imm64(R64::X9, 1074));
    sel.bcond(C64::Ge, &frtn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::lsl64(R64::X9, R64::X9, 2));
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 2, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 2, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e2 = k0+2+j
    sel.b(&frtjc);
    sel.place(&frtn);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X9));
    sel.words.push(e::sub_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_ND)); // lo
    sel.words.push(e::add_imm64(R64::X14, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_PTR)); // hi
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_K0));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_J));
    sel.words.push(e::add_reg64(R64::X9, R64::X9, R64::X14));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2)); // e2 = k0+1+j
    sel.place(&frtjc);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    let frtjz = sel.site_label("f_rt_jz");
    sel.cbz(R64::X9, &frtjz);
    let frtjl = sel.site_label("f_rt_jl");
    sel.tbnz(R64::X9, 63, &frtjl);
    // j > 0：L = P5[j]×n；R± = lo/hi
    sel.words.push(e::lsl64(R64::X11, R64::X9, 5));
    sel.words.push(e::lsl64(R64::X12, R64::X9, 4));
    sel.words.push(e::add_reg64(R64::X14, R64::X20, R64::X11));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X12));
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_N));
    flt_mul_a(sel, FO_L);
    flt_store_u64_a(sel, FO_RLO, FO_ND);
    flt_store_u64_a(sel, FO_RHI, FO_PTR);
    sel.b(&frtsh);
    sel.place(&frtjl);
    // j < 0：L = n；R± = P5[q]×(2m0±1)
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9)); // q
    sel.words.push(e::lsl64(R64::X11, R64::X9, 5));
    sel.words.push(e::lsl64(R64::X12, R64::X9, 4));
    sel.words.push(e::add_reg64(R64::X14, R64::X20, R64::X11));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X12));
    flt_store_u64_a(sel, FO_L, FO_N);
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_ND));
    flt_mul_a(sel, FO_RLO);
    sel.words.push(e::ldr64(R64::X10, R64::X29, FO_PTR));
    flt_mul_a(sel, FO_RHI);
    sel.b(&frtsh);
    sel.place(&frtjz);
    flt_store_u64_a(sel, FO_L, FO_N);
    flt_store_u64_a(sel, FO_RLO, FO_ND);
    flt_store_u64_a(sel, FO_RHI, FO_PTR);
    sel.place(&frtsh);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_E2));
    let frtshr = sel.site_label("f_rt_shr");
    sel.tbnz(R64::X9, 63, &frtshr);
    flt_shl_a(sel, FO_L, "L");
    let frtcmp = sel.site_label("f_rt_cmp");
    sel.b(&frtcmp);
    sel.place(&frtshr);
    sel.words.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_E2));
    flt_shl_a(sel, FO_RLO, "A");
    flt_shl_a(sel, FO_RHI, "B");
    sel.place(&frtcmp);
    // even = (m0 & 1) == 0 → O_SCR
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_M0));
    let fev1 = sel.site_label("f_ev1");
    sel.tbz(R64::X9, 0, &fev1);
    sel.words.push(e::movz64(R64::X14, 0, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    let fev0 = sel.site_label("f_ev0");
    sel.b(&fev0);
    sel.place(&fev1);
    sel.words.push(e::movz64(R64::X14, 1, 0));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    sel.place(&fev0);
    flt_cmp3_a(sel, FO_L, FO_RLO, "A");
    sel.words.push(e::cmp_imm64(R64::X9, 2));
    let fg1 = sel.site_label("f_g1");
    sel.bcond(C64::Eq, &fg1);
    let fnx = sel.site_label("f_nx");
    sel.cbnz(R64::X9, &fnx);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, &fnx);
    sel.place(&fg1);
    flt_cmp3_a(sel, FO_L, FO_RHI, "B");
    sel.words.push(e::cmp_imm64(R64::X9, 1));
    sel.bcond(C64::Eq, &fout);
    sel.cbnz(R64::X9, &fnx);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.cbz(R64::X14, &fnx);
    sel.b(&fout);
    sel.place(&fnx);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_D));
    sel.words.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    sel.words.push(e::str64(R64::X9, R64::X29, FO_D));
    sel.b(&fdlp);

    // ── F. 输出：sign + itoa(n) + 摆位（O_BUF 面）──
    sel.place(&fout);
    sel.words
        .push(e::add_imm64(R64::X13, R64::X29, FO_BUF as u16, false));
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_SIGN));
    let fo1 = sel.site_label("f_o1");
    sel.cbz(R64::X9, &fo1);
    flt_cst(sel, R64::X9, b'-' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.place(&fo1);
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_N));
    sel.words
        .push(e::add_imm64(R64::X12, R64::X29, (FO_TMP + 31) as u16, false));
    flt_cst(sel, R64::X10, 10);
    let fitoa = sel.site_label("f_itoa");
    sel.place(&fitoa);
    // 商驻 X9（x86 div 的 rax 同位）——X13＝输出游标不可碰（同 f_big_itoa）
    sel.words.push(e::mov_reg64(R64::X14, R64::X9)); // 暂存 n
    sel.words.push(e::udiv64(R64::X9, R64::X9, R64::X10));
    sel.words.push(e::msub64(R64::X11, R64::X9, R64::X10, R64::X14));
    sel.words.push(e::add_imm64(R64::X11, R64::X11, 48, false));
    sel.words.push(e::sub_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::strb32(R64::X11, R64::X12, 0));
    sel.cbnz(R64::X9, &fitoa);
    sel.words
        .push(e::add_imm64(R64::X11, R64::X29, (FO_TMP + 31) as u16, false));
    sel.words.push(e::sub_reg64(R64::X11, R64::X11, R64::X12)); // nd
    sel.words.push(e::str64(R64::X11, R64::X29, FO_ND));
    sel.words.push(e::str64(R64::X12, R64::X29, FO_PTR)); // digits 起点
    sel.words.push(e::ldr64(R64::X9, R64::X29, FO_J));
    let fofrac = sel.site_label("f_o_frac");
    sel.tbnz(R64::X9, 63, &fofrac);
    // j ≥ 0：拷 nd 位 + j 个 '0'
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    let fcp1 = sel.site_label("f_cp1");
    sel.place(&fcp1);
    let fz1 = sel.site_label("f_z1");
    sel.cbz(R64::X14, &fz1);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fcp1);
    sel.place(&fz1);
    sel.words.push(e::mov_reg64(R64::X14, R64::X9)); // rax 仍为 j
    let fzl1 = sel.site_label("f_zl1");
    sel.place(&fzl1);
    let fw = sel.site_label("f_w");
    sel.cbz(R64::X14, &fw);
    flt_cst(sel, R64::X9, b'0' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fzl1);
    // j < 0：p = nd + j
    sel.place(&fofrac);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::add_reg64(R64::X14, R64::X14, R64::X9));
    sel.words.push(e::str64(R64::X14, R64::X29, FO_SCR));
    sel.words.push(e::cmp_imm64(R64::X14, 0));
    let fomid = sel.site_label("f_o_mid");
    sel.bcond(C64::Gt, &fomid);
    // 前导零形："0." + (−p) 个 '0' + nd 位
    flt_cst(sel, R64::X9, b'0' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    flt_cst(sel, R64::X9, b'.' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_SCR));
    sel.words.push(e::sub_reg64(R64::X14, R64::Zr, R64::X14));
    let fzl2 = sel.site_label("f_zl2");
    sel.place(&fzl2);
    let fcp4 = sel.site_label("f_cp4");
    sel.cbz(R64::X14, &fcp4);
    flt_cst(sel, R64::X9, b'0' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fzl2);
    sel.place(&fcp4);
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    let fcp5 = sel.site_label("f_cp5");
    sel.place(&fcp5);
    sel.cbz(R64::X14, &fw);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fcp5);
    // 中插点形：前 p 位 + '.' + 余 nd−p 位
    sel.place(&fomid);
    sel.words.push(e::ldr64(R64::X15, R64::X29, FO_SCR));
    let fcp2 = sel.site_label("f_cp2");
    sel.place(&fcp2);
    let fdot = sel.site_label("f_dot");
    sel.cbz(R64::X15, &fdot);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X15, R64::X15, 1, false));
    sel.b(&fcp2);
    sel.place(&fdot);
    flt_cst(sel, R64::X9, b'.' as u64);
    sel.words.push(e::strb32(R64::X9, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::ldr64(R64::X14, R64::X29, FO_ND));
    sel.words.push(e::ldr64(R64::X15, R64::X29, FO_SCR));
    sel.words.push(e::sub_reg64(R64::X14, R64::X14, R64::X15));
    let fcp3 = sel.site_label("f_cp3");
    sel.place(&fcp3);
    sel.cbz(R64::X14, &fw);
    sel.words.push(e::ldrb32(R64::X11, R64::X12, 0));
    sel.words.push(e::strb32(R64::X11, R64::X13, 0));
    sel.words.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    sel.words.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    sel.words.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    sel.b(&fcp3);
    sel.place(&fw);
    sel.words.push(e::mov_reg64(R64::X22, R64::X13)); // 尾后指针
    sel.words
        .push(e::add_imm64(R64::X14, R64::X29, FO_BUF as u16, false));
    sel.words.push(e::sub_reg64(R64::X22, R64::X22, R64::X14)); // len
    sel.words.push(e::mov_reg64(R64::X0, R64::X26));
    sel.words.push(e::mov_reg64(R64::X1, R64::X14));
    sel.words.push(e::mov_reg64(R64::X2, R64::X22));
    sel.bl_rt(tabs.memcpy);
    sel.words.push(e::mov_reg64(R64::X0, R64::X22));
    sel.b("f_ret"); // 大通道成功路——不补则跌入 u384 段重算垃圾（D255-1b 排障）
    sel.place("f_ret");
    // epilogue（帧 2096）
    sel.words
        .push(e::add_imm64(R64::Sp, R64::X29, 2000, false));
    sel.words
        .push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    sel.words
        .push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    sel.words
        .push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    sel.words
        .push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    sel.words
        .push(e::ldp64(R64::X29, R64::X30, R64::Sp, 0, PairMode::Off));
    sel.lea_sp(R64::Sp, 96);
    sel.words.push(e::ret());
    (tab_big_cmp, tab_pow_bin, tab_flt_to_buf)
}
