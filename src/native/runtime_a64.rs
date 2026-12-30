//! A64 运行时骨架（D235 幕二一；D238 幕二续 A 字符串地基；D240 幕二续 B 数值与
//! 数组；D241 幕二续 C 字典与迭代；D242 幕二续 D 内置分派骨架＋四内置；
//! D243 幕二续 E 字符串内置第二批；D244 幕二续 F1 syscall 门＋文件系统写入面；
//! D245 幕二续 F2 文件读取面十四臂）
//! ——经 encode_a64 白名单发射，零手写字节。
//!
//! 与 x86 runtime.rs 的分工：x86 侧是手写机器码模板（15k 行）；A64 侧先以
//! 「编码器驱动的发射器」立骨架——每条指令都过白名单黄金/模拟器裁决，幕三
//! cgen 移植时与镜像转录同法对拍。所有内存访问走绝对地址 MOVZ/MOVK 装载
//! （房规：ADRP/ADR 禁——与 x86「RIP 相对全禁」对仗）。
//!
//! **rt 内部调用规约**（幕二一立法；幕三 cgen 沿用）：
//! - 实参 x0–x2、返回 x0（双返回 x0/x1——cp_step/arr_pop 先例）；x8 恒为
//!   系统调用号域（内核 ABI）。
//! - rt 函数保护 x19–x28（AAPCS64 被调者保存集）——结构用 x19–x28 持值、
//!   速写用 x9–x17；x30（lr）仅叶函数裸用（svc 不改 lr）。
//! - 调用位 SP 恒 16 字节对齐（AAPCS64 SP 对齐律——内核 create_elf_tables
//!   STACK_ROUND &~15 verbatim 同源）。
//! - 非叶例程统一 stp x29,x30 帧式（Pre 建帧／Post 还帧）——bl 链安全。
//!
//! **内核初始栈**（create_elf_tables verbatim）：[sp]=argc、argv 指针表＋NULL、
//! envp 指针表＋NULL、auxv（终 AT_NULL）——字符串在低位、指针表高位。
//! _start 把 argc/argv 快照进 RW 槽、初始化堆三槽、bl MAIN（链接期回填）。
//!
//! **静态串区**（幕二续 B 立法）：常量字节附于代码字尾（RX 段内、4 字节对齐
//! 零垫），地址＝IMG_BASE+HDR_A64+代码字数×4+区偏移——发射期 load_static
//! 恒发三字（MOVZ+MOVK×2），地址值在 finish 补钉（编码字数与地址值无关，
//! 「槽值无关性」不破）。字面值单源＝x86 runtime.rs 常量（同源同判）。
//! MAIN 标签＝静态区之后一字——程序体由链接器附加即恰落 MAIN。

use super::elf::{BASE as IMG_BASE, HDR_A64};
use super::encode_a64::{self as e, C64, PairMode, R64};
use super::runtime::{
    DKEY_A, IX_A, IX_B, IX_C, MSG_AR_ARGC, MSG_BUILTIN_M4B, MSG_DELF_ARGC, MSG_DELF_FAIL,
    MSG_DELF_TYPE, MSG_DKEY_GET, MSG_EMPTY_ARGC, MSG_EMPTY_TYPE, MSG_EW_A, MSG_EW_ARGC, MSG_EW_B,
    MSG_IXGET_INT, MSG_IXGET_ONLY, MSG_IXSET_INT, MSG_IXSET_KEY, MSG_IXSET_ONLY, MSG_ITER_BOOL,
    MSG_ITER_FN, MSG_ITER_NULL, MSG_ITER_NUM, MSG_LEN_ARGC, MSG_LEN_TYPE, MSG_LO_A, MSG_LO_ARGC,
    MSG_MKD_ARGC, MSG_MKD_FAIL, MSG_MKD_TYPE, MSG_PATH_NUL, MSG_POP_ARGC, MSG_POP_EMPTY,
    MSG_POP_TYPE, MSG_PUSH_ARGC, MSG_PUSH_TYPE, MSG_REN_A, MSG_REN_ARGC, MSG_REN_B, MSG_REN_FAIL,
    MSG_RMD_ARGC, MSG_RMD_FAIL, MSG_RMD_TYPE, MSG_SW_A, MSG_SW_ARGC, MSG_SW_B, MSG_TM_A,
    MSG_TM_ARGC, MSG_TYPE, MSG_TYPE_ARGC, MSG_UP_A, MSG_UP_ARGC, MSG_WF_ARGC, MSG_WF_CONT, MSG_WF_FAIL,
    MSG_WF_NAME, S_FALSE, S_NULL, S_T_ARR, S_T_BOOL, S_T_DICT, S_T_FN, S_T_NUM, S_T_STR, S_TRUE,
    MSG_OOM,
};
use super::runtime::{MSG_TOSTR_ARGC, MSG_TN_ARGC, MSG_TN_A, MSG_TN_BAD};
use super::runtime::{LCG_ADD, LCG_GOLDEN, LCG_MUL};
use super::runtime::{
    MSG_BD_ARGC, MSG_BD_BIG, MSG_BD_INT, MSG_IO_ARGC, MSG_IO_BIG, MSG_IO_INT,
    MSG_XO_ARGC, MSG_XO_BIG, MSG_XO_INT,
    MSG_NT_ARGC, MSG_NT_BIG, MSG_NT_INT,
    MSG_SR_ARGC, MSG_SR_BIG, MSG_SR_BITS, MSG_SR_INT,
    MSG_SL_ARGC, MSG_SL_BIG, MSG_SL_BITS, MSG_SL_INT, MSG_SL_OVF,
    MSG_CH_ARGC, MSG_CH_BIG, MSG_CH_INT, MSG_CH_RANGE,
    MSG_OD_ARGC, MSG_OD_ONE, MSG_OD_STR,
    MSG_VAL_ARGC, MSG_VAL_DIGIT, MSG_VAL_TYPE,
    MSG_CK_ARGC, MSG_WS_ARGC, MSG_WS_TYPE,
    MSG_LINES_ARGC, MSG_LINES_TYPE,
    MSG_QUOTE_ARGC, MSG_QUOTE_TYPE,
    MSG_SEED_ARGC, MSG_SEED_TYPE,
    MSG_RND_ARGC, MSG_RND_LO, MSG_RND_HI, MSG_RND_RANGE, MSG_RND_SPAN,
    MSG_RN_ARGC, MSG_RN_TYPE,
    MSG_KE_ARGC, MSG_KE_NDOM, MSG_KE_NTYPE, MSG_KE_TYPE,
    MSG_CD_ARGC, MSG_CD_FAIL, MSG_CD_TYPE, MSG_EX_ARGC, MSG_EX_TYPE, MSG_FS_ARGC,
    MSG_MT_ARGC, MSG_MT_TYPE, MSG_MT_FAIL,
    MSG_FS_FAIL, MSG_FS_TYPE, MSG_GC_ARGC, MSG_GC_FAIL, MSG_GC_UTF8, MSG_IL_ARGC,
    MSG_IL_TYPE, MSG_LD_ARGC, MSG_LD_FAIL, MSG_LD_TYPE, MSG_RB_ARGC, MSG_RB_FAIL,
    MSG_RB_NAME, MSG_RDBL_ARGC, MSG_RDBL_TYPE, MSG_RDLK_ARGC, MSG_RDLK_FAIL,
    MSG_RDLK_TYPE, MSG_RDLK_UTF8, MSG_RF_ARGC, MSG_RF_FAIL, MSG_RF_NAME, MSG_RF_UTF8,
    MSG_RL_ARGC, MSG_RL_EOF, MSG_RL_FAIL, MSG_SD_ARGC, MSG_SD_TYPE, MSG_SF_ARGC, MSG_SF_TYPE,
    MSG_SI_UTF8, MSG_STDIN_ARGC, MSG_STDIN_FAIL, MSG_WRBL_ARGC, MSG_WRBL_TYPE,
    MSG_XECL_ARGC, MSG_XECL_TYPE,
};
use super::runtime::{
    EV_A, MSG_EL_ARGC, MSG_ENV_EMPTY, MSG_ENV_EQ, MSG_ENV_NUL, MSG_EV_ARGC, MSG_EV_TYPE,
    MSG_EV_UTF8, MSG_EXX_ARGC, MSG_EXX_ATYPE, MSG_EXX_DIR, MSG_EXX_DTYPE, MSG_EXX_ETYP,
    MSG_EXX_FAIL, MSG_EXX_PITEM, MSG_EXX_PITYP, MSG_EXX_PNTYP, MSG_EXX_PTYP, MSG_EXX_PVTYP,
    MSG_EXX_TYPE, MSG_RUN_ARGC, MSG_RUN_ATYPE, MSG_RUN_DIR, MSG_RUN_DTYPE, MSG_RUN_ETYP,
    MSG_RUN_FAIL, MSG_RUN_PITEM, MSG_RUN_PITYP, MSG_RUN_PNTYP, MSG_RUN_PTYP, MSG_RUN_PVTYP,
    MSG_RUN_TYPE, MSG_RUN_ITYP, MSG_RUN_UTF8, MSG_TRYSO,
    MSG_SE_ARGC, MSG_SE_NTYPE, MSG_SE_VTYPE, MSG_UE_ARGC, MSG_UE_NTYPE,
    MSG_WN_A, MSG_WN_ARGC, MSG_WN_B, MSG_WB_ARGC, MSG_WB_BYTE, MSG_WB_CONT, MSG_WB_FAIL,
    MSG_WB_NAME, AS_A, MSG_AS_ARGC_HI, MSG_AS_ARGC_LO, MSG_AS_COND, MSG_AS_MSGT, MSG_AS_PLAIN,
    PREFIX, S_LINE_PRE, S_LINE_SUF, W_PRE,
    MSG_FD_A, MSG_FD_ARGC, MSG_FD_B, MSG_HAS_ARGC, MSG_HAS_KEY, MSG_HAS_TYPE,
    MSG_JN_A, MSG_JN_ARGC, MSG_JN_B, MSG_JN_E, MSG_NULLEQ, MSG_RP_A, MSG_RP_ARGC, MSG_RP_B,
    MSG_AE_ARGC_LO, MSG_AE_ARGC_HI, MSG_AE_MSGT, MSG_DEEPCYCLE, AE_A, AE_MID, AE_SEMI,
    MSG_RP_C, MSG_RP_EMPTY, MSG_SEG_ARGC, MSG_SEG_BIG, MSG_SEG_IDX, MSG_SEG_TYPE,
    MSG_SP_A, MSG_SP_ARGC, MSG_SP_B, MSG_SP_EMPTY, SEG_A, SEG_B, SEG_C, SEG_MID,
    MSG_ST_ARGC, MSG_ST_ARGC3, MSG_ST_A, MSG_ST_KEY, MSG_ARR_CMP, MSG_DICT_CMP, MSG_BOOLEQ,
    PAIR_CMP_A, PAIR_CMP_B, S_AND, MSG_CALL_T,
    TRACE_HEAD, TRACE_MID, TRACE_NAME_ANON, TRACE_NAME_MAIN, TRACE_OMIT_PRE, TRACE_OMIT_SUF,
    TRACE_PRE, TRACE_SUF,
};

/// RW 槽布局（D257-2b 十六槽 128 B——原七槽＋尝试族六槽；x86 Layout 的 A64 子集）
#[derive(Clone, Copy, Debug)]
pub struct A64Layout {
    pub rw_vaddr: u64,
    pub argc: u64,
    pub argv: u64,
    pub envp: u64,
    pub bump: u64,
    pub heap_start: u64,
    pub heap_end: u64,
    /// Depth 槽址（rw+56——bg_call 内联同名槽；rt_try 族经此存取）
    pub depth: u64,
    /// 尝试栈游标（rw+48——字节偏移入 TryBuf，0＝空；D257-2b）
    pub try_sp: u64,
    /// pending_err 指针（rw+64——bg_throw 装存，ErrLoad 源）
    pub err_ptr: u64,
    /// pending_err 长度（rw+72）
    pub err_len: u64,
    /// 码 slug 静态字节址（rw+80——bg_throw 前由发射点装）
    pub err_code_a: u64,
    /// 码 slug 长度（rw+88）
    pub err_code_l: u64,
    /// TryBuf 基址（rw+96——_start 堆首分配 TRY_CAP×40 B，D316 记录扩五字）
    pub try_base: u64,
    /// D291 栈字节护栏界（rw+112——_start 存初始 sp−4 MiB；语言函数序言验界）
    pub stack_limit: u64,
    /// **D315（原 D312 尝试）当前源码行**（rw+120——`Ins::Line` 写入；die 硬死路径拼行号尾）
    pub cur_line: u64,
    /// **D316：当前帧 ProtoInfo 指针**（rw+104——`bg_call`/`L_RTCALL` 切换，
    /// 接住记录同存同还；`L_DIE_HARD` 走链的 die 帧名/锚表基。0＝无元数据不印栈）
    pub cur_info: u64,
    /// **D385：帧数档位**（rw+136——CurInfo@128 之后、Globals@144 之前的对齐填充位，
    /// 布局零变化）。`_start` 的 L_STK_INIT 按 `TANSNOW_DEPTH` 写入，缺省 2000；
    /// `bg_call`／`L_RTCALL` 以此为界，**0＝未设＝语言缺省 2000**（纯运行时镜像
    /// 手工装 MAIN、无入口初始化——零初始化照常）
    pub depth_max: u64,
    pub heap_base: u64,
    /// 初始堆顶（heap_base＋初始堆——_start 初始化 heap_end 槽用）
    pub heap_cap: u64,
    /// **D322：绝对堆限**（heap_base＋cap——rt_bump 先验此界，再按 heap_end 决定
    /// 是否 brk 扩堆；与 heap_cap 分离，令「初始 8 KiB→brk 增长」的选择器路径
    /// 仍有 1.85 GiB 上限，而用户面初始即帽、无须增长）
    pub heap_limit: u64,
}

/// D291：栈字节护栏预算（4 MiB——sub sp 的 imm12<<12 形；x86 STACK_BUDGET 同值）
pub const STACK_BUDGET_A64: u16 = 0x400;

/// **D322：A64 绝对堆限**（1.85 GiB——x86 HEAP 同值；D257-3a 已否决 3.5 GiB 提帽）。
/// 与 `A64Layout.heap_cap`（初始堆顶）分离：选择器/运行时镜像以 8 KiB 初始堆启程，
/// 经 brk 增长到此绝对界；用户面初始即此界，不再增长。
pub const HEAP_LIMIT_A64: u64 = 1_985_442_560;

// ---- D316：INFO 表（每 proto 112B）字段偏移——x86 ProtoInfo 112B 的 A64 异构体。
// 前 56B 为 D257 调用面既有字段（bg_call/L_RTCALL 消费）；D316 扩锚表与走链字段。
// 地址类字段（anch_ptr/dispatch/code_end）在账本快照时仍为 0（ro_fixes 收束落笔）。
pub const A64_INF_PID: usize = 56;
pub const A64_INF_NPROTOS: usize = 64;
pub const A64_INF_DISPATCH_BG: usize = 72;
pub const A64_INF_DISPATCH_RC: usize = 80;
pub const A64_INF_ANCH_PTR: usize = 88;
pub const A64_INF_ANCH_CNT: usize = 96;
pub const A64_INF_CODE_END: usize = 104;
pub const A64_INF_SIZE: u64 = 112;

// ---- 标签发射器（分支偏移＝指令字差×4——encode_a64 收字节并断言对齐）----
#[derive(Clone, Copy)]
enum Fix {
    B,
    Bl,
    Cond(C64),
    Cbz(R64),
    Cbnz(R64),
    /// D259-6：位测分支（tbz/tbnz——浮点机符号位/偶尾数判定单指令化；
    /// imm14 域，bit<32 走 0x36/0x37 基座、≥32 走 0xB6/0xB7）
    Tbz(R64, u32),
    Tbnz(R64, u32),
}

pub struct Asm {
    words: Vec<u32>,
    labels: Vec<Option<usize>>,
    fixes: Vec<(usize, Fix, usize)>,
    /// 静态数据区（RX 尾——add_static 注册；finish 附加并补地址）。
    /// D259-6：文案之外收二进制块（P5/P10 幂表——D255-1b 选择器 rodata 同源）
    statics: Vec<Vec<u8>>,
    /// 静态地址修补（字下标, hw, sym）——load_static 恒发 MOVZ+MOVK×2 三字
    sfixes: Vec<(usize, u32, usize)>,
    /// D277：静态串槽前 16B 诊断头（slug 址/长）的 slug 序；None＝二进制块
    static_slugs: Vec<Option<usize>>,
    /// D277：56 个 slug 字串的静态槽号（static_slugs 的索引→槽）
    slug_syms: Vec<usize>,
}

impl Asm {
    pub fn with_labels(n: usize) -> Self {
        Asm {
            words: Vec::new(),
            labels: vec![None; n],
            fixes: Vec::new(),
            statics: Vec::new(),
            sfixes: Vec::new(),
            static_slugs: Vec::new(),
            slug_syms: Vec::new(),
        }
    }

    pub fn place(&mut self, id: usize) {
        assert!(self.labels[id].is_none(), "标签 {id} 重定义");
        self.labels[id] = Some(self.words.len());
    }

    /// 外部标签（MAIN＝静态区之后的程序首字——发射尾设置，可越过发射期）
    pub fn set_label(&mut self, id: usize, idx: usize) {
        assert!(self.labels[id].is_none(), "标签 {id} 重定义");
        self.labels[id] = Some(idx);
    }

    pub fn push(&mut self, w: u32) {
        self.words.push(w);
    }

    /// 注册静态数据（序号即 sym id；finish 附加为零垫 4 字节对齐字）。
    /// D259-6：收 `&[u8]`——二进制块（幂表）与文案同池；字面值单源不变。
    /// D277：每槽前置 16B 诊断头（slug 址/长）——文案类记 slug，二进制记 None。
    pub fn add_static(&mut self, bytes: &[u8]) -> usize {
        self.statics.push(bytes.to_vec());
        self.static_slugs.push(slug_of(bytes));
        self.statics.len() - 1
    }

    /// D338：**显式二进制槽**登记（镜像 cgen `a64静字` 旁路字典）。
    /// 旧律只靠「字节碰巧非 UTF-8」判二进制——powtab 全是 ASCII 控制字节，
    /// 恰好是合法 UTF-8，会被误挂 16 B 诊断头，双镜像即差 16 B。
    /// 二进制表必须**声明**为二进制，不靠巧合（cgen 侧本就是声明式）。
    pub fn add_static_bin(&mut self, bytes: &[u8]) -> usize {
        self.statics.push(bytes.to_vec());
        self.static_slugs.push(None);
        self.statics.len() - 1
    }

    /// 静态槽数（D277：slug 槽登记起点）
    pub fn statics_len(&self) -> usize {
        self.statics.len()
    }

    /// D277：登记 56 个 slug 字串的槽号（索引＝errcode::slug_list 序）
    pub fn set_slug_syms(&mut self, syms: Vec<usize>) {
        self.slug_syms = syms;
    }

    /// D277：该静态槽是否带 16B 诊断头（文案且非 slug 字串本身；二进制无头）
    fn has_head(&self, i: usize) -> bool {
        self.static_slugs[i].is_some() && !self.slug_syms.contains(&i)
    }

    /// 静态地址装载＝MOVZ+MOVK×2 三字（地址值发射期未知——finish 补钉。
    /// 恒发三字保证「编码字数与地址值无关」——槽值无关性/fixpoint 判据的 A64 面）
    pub fn load_static(&mut self, rd: R64, sym: usize) {
        for hw in 0..3u32 {
            let at = self.words.len();
            self.sfixes.push((at, hw, sym));
            self.words.push(match hw {
                0 => e::movz64(rd, 0, 0),
                h => e::movk64(rd, 0, h),
            });
        }
    }

    /// 静态区字数（4 字节对齐垫零后＋文案槽 4 字诊断头）——MAIN 标签定位用
    pub fn statics_words(&self) -> usize {
        self.statics
            .iter()
            .enumerate()
            .map(|(i, s)| ((s.len() + 3) & !3) / 4 + if self.has_head(i) { 4 } else { 0 })
            .sum()
    }

    pub fn b(&mut self, id: usize) {
        self.fixes.push((self.words.len(), Fix::B, id));
        self.words.push(0);
    }

    pub fn bl(&mut self, id: usize) {
        self.fixes.push((self.words.len(), Fix::Bl, id));
        self.words.push(0);
    }

    pub fn bcond(&mut self, c: C64, id: usize) {
        self.fixes.push((self.words.len(), Fix::Cond(c), id));
        self.words.push(0);
    }

    pub fn cbnz(&mut self, rt: R64, id: usize) {
        self.fixes.push((self.words.len(), Fix::Cbnz(rt), id));
        self.words.push(0);
    }

    pub fn cbz(&mut self, rt: R64, id: usize) {
        self.fixes.push((self.words.len(), Fix::Cbz(rt), id));
        self.words.push(0);
    }

    /// 位零即跳（D259-6——x86 test+jz 单指令化；imm14 域）
    pub fn tbz(&mut self, rt: R64, bit: u32, id: usize) {
        self.fixes.push((self.words.len(), Fix::Tbz(rt, bit), id));
        self.words.push(0);
    }

    /// 位一即跳（D259-6——x86 test+js 单指令化；imm14 域）
    pub fn tbnz(&mut self, rt: R64, bit: u32, id: usize) {
        self.fixes.push((self.words.len(), Fix::Tbnz(rt, bit), id));
        self.words.push(0);
    }

    /// 收束：静态地址补钉 → 分支回填 → 附加静态区（每槽 16B 诊断头＋字节）。
    /// D277：头 4 字＝slug 址（2 字）＋slug 长（2 字）；二进制槽头恒零。
    pub fn finish(mut self, statics_base: u64) -> (Vec<u32>, Vec<u64>) {
        let code_words = self.words.len() as u64;
        let heads: Vec<bool> = (0..self.statics.len()).map(|i| self.has_head(i)).collect();
        let mut offs = Vec::with_capacity(self.statics.len());
        let mut off = 0u64;
        for (i, s) in self.statics.iter().enumerate() {
            offs.push(off);
            off += if heads[i] { 16 } else { 0 } + ((s.len() as u64 + 3) & !3);
        }
        let mut addrs = Vec::with_capacity(self.statics.len());
        for i in 0..self.statics.len() {
            addrs.push(statics_base + code_words * 4 + offs[i] + if heads[i] { 16 } else { 0 });
        }
        for (at, hw, sym) in std::mem::take(&mut self.sfixes) {
            let addr = addrs[sym];
            let imm = ((addr >> (hw * 16)) & 0xFFFF) as u32;
            self.words[at] = (self.words[at] & !(0xFFFF << 5)) | imm << 5;
        }
        let fixes = std::mem::take(&mut self.fixes);
        for (at, kind, label) in fixes {
            let target = self.labels[label].expect("标签未定义");
            // 有符号差：向后分支 target < at 时 usize 相减会在 debug 构建溢出
            // （release 回绕恰好得负值——曾使 phase4_a64 五测在 cargo test 下红灯）。
            let off = (target as i64 - at as i64) * 4;
            self.words[at] = match kind {
                Fix::B => e::b(off),
                Fix::Bl => e::bl(off),
                Fix::Cond(c) => e::bcond(c, off),
                Fix::Cbz(r) => e::cbz64(r, off),
                Fix::Cbnz(r) => e::cbnz64(r, off),
                Fix::Tbz(r, bit) => e::tbz64(r, bit, off),
                Fix::Tbnz(r, bit) => e::tbnz64(r, bit, off),
            };
        }
        if std::env::var_os("TANSNOW_A64_LABELS").is_some() {
            for (i, l) in self.labels.iter().enumerate() {
                if let Some(w) = l {
                    eprintln!("LABEL {i} = word {w} (0x{:X})", 0x4000b0u64 + (*w as u64) * 4);
                }
            }
        }
        // 静态区：文案槽 4 字零头（诊断头，下面回填）＋4 对齐字节
        for (i, stat) in self.statics.iter().enumerate() {
            if heads[i] {
                for _ in 0..4 {
                    self.words.push(0);
                }
            }
            let mut b = stat.clone();
            while !b.len().is_multiple_of(4) {
                b.push(0);
            }
            for c in b.as_chunks::<4>().0 {
                self.words.push(u32::from_le_bytes(*c));
            }
        }
        // D277：诊断头回填（slug 址/长）；未登记 slug 的槽保持零头（L_DIE 读得 0/0）
        if !self.slug_syms.is_empty() {
            for i in 0..self.statics.len() {
                if !heads[i] {
                    continue;
                }
                let Some(si) = self.static_slugs[i] else { continue };
                let sym = self.slug_syms[si];
                let sa = addrs[sym];
                let sl = self.statics[sym].len() as u64;
                let w = (code_words + offs[i] / 4) as usize;
                self.words[w] = sa as u32;
                self.words[w + 1] = (sa >> 32) as u32;
                self.words[w + 2] = sl as u32;
                self.words[w + 3] = (sl >> 32) as u32;
            }
        }
        (self.words, addrs)
    }
}

/// 绝对地址装载＝MOVZ/MOVK 序列（房规——ADRP 禁）
fn load_addr(a: &mut Asm, rd: R64, addr: u64) {
    a.push(e::movz64(rd, (addr & 0xFFFF) as u16, 0));
    let hi = (addr >> 16) & 0xFFFF;
    if hi != 0 {
        a.push(e::movk64(rd, hi as u16, 1));
    }
    let hi2 = (addr >> 32) & 0xFFFF;
    if hi2 != 0 {
        a.push(e::movk64(rd, hi2 as u16, 2));
    }
    let hi3 = (addr >> 48) & 0xFFFF;
    if hi3 != 0 {
        a.push(e::movk64(rd, hi3 as u16, 3));
    }
}

/// 静态文案的 slug 序（D277——二进制块 None；同目录 rustc/llvm 先例见 D277 台账）
fn slug_of(bytes: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(bytes).ok()?;
    let slug = crate::errcode::classify(s);
    crate::errcode::slug_list().iter().position(|x| *x == slug)
}

/// slug 文本 → 序（D277 动态 die 站点点名装码用）
fn slug_index(name: &str) -> usize {
    crate::errcode::slug_list()
        .iter()
        .position(|x| *x == name)
        .unwrap_or_else(|| panic!("slug 不在表：{name}"))
}

/// 动态 die 例程的码装（D277——slug 静态槽号＋长；L_DIE_KEEP 前调用）
fn set_code(a: &mut Asm, lay: &A64Layout, sym: usize, len: usize) {
    load_addr(a, R64::X9, lay.err_code_a);
    a.load_static(R64::X10, sym);
    a.push(e::str64(R64::X10, R64::X9, 0));
    load_addr(a, R64::X9, lay.err_code_l);
    a.push(e::movz64(R64::X10, len as u16, 0));
    a.push(e::str64(R64::X10, R64::X9, 0));
}

/// 静态文案直发 rt_die（x0=文案, x1=长——die_static 同形）
fn die_s(a: &mut Asm, sym: usize, len: usize) {
    a.load_static(R64::X0, sym);
    a.push(e::movz64(R64::X1, len as u16, 0));
    a.bl(L_DIE);
}

/// 「前缀＋名(tag)」→ rt_die_typ（x2=tag）
fn die_t(a: &mut Asm, sym: usize, len: usize, tag: R64) {
    a.load_static(R64::X0, sym);
    a.push(e::movz64(R64::X1, len as u16, 0));
    a.push(e::mov_reg64(R64::X2, tag));
    a.bl(L_DIETYP);
}

// ==================== D259-6：rt_flt_to_buf（u384 最短往返机） ====================
// 选择器 bg_flt_to_buf（cgen_a64.rs emit_flt_lib——D255-1b fltspec 全量移植）的
// u384 通道同构转录；帧槽布局逐项同（BigObj 通道不入——窗外明 die，MSG_TS_FLT_EXT）。
// 语义单源＝fltspec::fmt_float_spec（＝value::fmt_float＝dump 词文规范形）。

/// 常量入寄存器（movz 全清零语义——高位 hw 不写则零；选择器 flt_cst 同构）
fn flt_cst_a(a: &mut Asm, r: R64, v: u64) {
    a.push(e::movz64(r, (v & 0xFFFF) as u16, 0));
    if v >> 16 != 0 {
        a.push(e::movk64(r, ((v >> 16) & 0xFFFF) as u16, 1));
    }
    if v >> 32 != 0 {
        a.push(e::movk64(r, ((v >> 32) & 0xFFFF) as u16, 2));
        a.push(e::movk64(r, ((v >> 48) & 0xFFFF) as u16, 3));
    }
}

const L_EXIT: usize = 0;
const L_PRINT: usize = 1;
const L_BUMP: usize = 2;
const L_MAIN: usize = 3;
const L_PRINT_LOOP: usize = 4;
const L_BUMP_OK: usize = 5;
const L_BUMP_GROW: usize = 6;
const L_BUMP_OK2: usize = 7;
/// D322：OOM 出口（越限/brk 失败共用；L_DIE 静态头读码，可接住）
const L_BUMP_OOM: usize = 1351;
// 幕二续 A：字符串地基（memcpy／StrObj 三件／码点两件）
const L_MEMCPY: usize = 8;
const L_MC_LOOP: usize = 9;
const L_MC_DONE: usize = 10;
const L_STRNEW: usize = 11;
const L_STREQ: usize = 12;
const L_SE_LOOP: usize = 13;
const L_SE_TRUE: usize = 14;
const L_SE_FALSE: usize = 15;
const L_STRCAT: usize = 16;
const L_CPCOUNT: usize = 17;
const L_CC_LOOP: usize = 18;
const L_CC_NEXT: usize = 19;
const L_CC_DONE: usize = 20;
const L_CPSTEP: usize = 21;
const L_CPS_LOOP: usize = 22;
const L_CPS_DONE: usize = 23;
// 幕二续 B：数值与数组（write／int_to_buf／print_int／print_val／数组三件／
// die 族最小面／index 两件／dict_set——依赖序微调：index_set 字典臂需 dict_set，
// 自 C 批按依赖序提前；C 批剩 dict_new＋迭代）
const L_WRITE: usize = 24;
const L_RW_LOOP: usize = 25;
const L_RW_OK: usize = 26;
const L_RW_FAIL: usize = 27;
const L_RW_DONE: usize = 28;
const L_ITOB: usize = 29;
const L_IB_POS: usize = 30;
const L_IB_LOOP: usize = 31;
const L_IB_NOSIGN: usize = 32;
const L_PRINTINT: usize = 33;
const L_PRINTVAL: usize = 34;
// D268：打印容器/函数/内置——流式 repr（不预分配整串；多次 write 字节流与
// x86 rt_val_to_str 单次 write 等价）。旧 PV_* 五分支已被 PRREPR 统一。
const L_WR1: usize = 888;
const L_PRREPR: usize = 889;
const L_PR_TRUNC: usize = 890;
const L_PR_DONE: usize = 891;
const L_PR_INT: usize = 892;
const L_PR_FLT: usize = 893;
const L_PR_BIG: usize = 894;
const L_PR_STR: usize = 895;
const L_PR_SQ: usize = 896;
const L_PR_BOOL: usize = 897;
const L_PR_BF: usize = 898;
const L_PR_BW: usize = 899;
const L_PR_NULL: usize = 900;
const L_PR_FN: usize = 901;
const L_PR_FNS: usize = 902;
const L_PR_BUILTIN: usize = 903;
const L_PR_ARR: usize = 904;
const L_PR_AL: usize = 905;
const L_PR_AS: usize = 906;
const L_PR_AG: usize = 907;
const L_PR_AD: usize = 908;
const L_PR_DICT: usize = 909;
const L_PR_DL: usize = 910;
const L_PR_DS: usize = 911;
const L_PR_DG: usize = 912;
const L_PR_DD: usize = 913;
// D269：转字 容器/函数——两段法 repr（x86 emit_repr_len/app 同构）
const L_V2S: usize = 914;
const L_RLEN: usize = 915;
const L_RAPP: usize = 916;
const L_FNSTR: usize = 917;
const L_RL_TRUNC: usize = 918;
const L_RL_INT: usize = 919;
const L_RL_FLT: usize = 920;
const L_RL_BIG: usize = 921;
const L_RL_STR: usize = 922;
const L_RL_BOOL: usize = 923;
const L_RL_NULL: usize = 924;
const L_RL_FN: usize = 925;
const L_RL_BUILTIN: usize = 926;
const L_RL_ARR: usize = 927;
const L_RL_AL: usize = 928;
const L_RL_AD: usize = 929;
const L_RL_DICT: usize = 930;
const L_RL_DL: usize = 931;
const L_RL_DD: usize = 932;
const L_RL_RET: usize = 933;
const L_RA_TRUNC: usize = 934;
const L_RA_INT: usize = 935;
const L_RA_FLT: usize = 936;
const L_RA_BIG: usize = 937;
const L_RA_STR: usize = 938;
const L_RA_BOOL: usize = 940;
const L_RA_BF: usize = 941;
const L_RA_BW: usize = 942;
const L_RA_NULL: usize = 943;
const L_RA_FN: usize = 944;
const L_RA_BUILTIN: usize = 945;
const L_RA_ARR: usize = 946;
const L_RA_AL: usize = 947;
const L_RA_AD: usize = 949;
const L_RA_DICT: usize = 950;
const L_RA_DL: usize = 951;
const L_RA_DD: usize = 953;
const L_RA_DONE: usize = 954;
const L_FT_ANON: usize = 956;
const L_FT_SUF: usize = 957;
const L_RL_AL_GO: usize = 959;
const L_RL_DL_GO: usize = 960;
const L_RA_STR_GO: usize = 961;
const L_RA_AG: usize = 962;
const L_RA_DG: usize = 963;
const L_ARRNEW: usize = 41;
const L_AN_CP: usize = 42;
const L_AN_SKIP: usize = 43;
const L_ARRPUSH: usize = 44;
const L_AP_WRITE: usize = 45;
const L_AP_G1: usize = 46;
const L_AP_G2: usize = 47;
const L_ARRPOP: usize = 48;
const L_PP_OK: usize = 49;
const L_DIE: usize = 50;
const L_DIETYP: usize = 51;
/// D277：跳过诊断头读取的 die 入口（动态消息例程已自行装码）
const L_DIE_KEEP: usize = 966;
const L_DT_NUM: usize = 52;
const L_DT_STR: usize = 53;
const L_DT_BOOL: usize = 54;
const L_DT_NULL: usize = 55;
const L_DT_ARR: usize = 56;
const L_DT_DICT: usize = 57;
const L_DT_GO: usize = 58;
const L_DIEIX: usize = 59;
const L_DIE_DKEY: usize = 60;
const L_IXGET: usize = 61;
const L_IG_ARR: usize = 62;
const L_IG_DICT: usize = 63;
const L_IG_INT: usize = 64;
const L_IG_POS: usize = 65;
const L_IG_OOB: usize = 66;
const L_IG_LP: usize = 67;
const L_IG_FOUND: usize = 68;
const L_IG_MISS: usize = 69;
const L_IG_RET: usize = 70;
const L_IXSET: usize = 71;
const L_IS_ARR: usize = 72;
const L_IS_DICT: usize = 73;
const L_IS_INT: usize = 74;
const L_IS_POS: usize = 75;
const L_IS_OOB: usize = 76;
const L_IS_KEY: usize = 77;
const L_IS_RET: usize = 78;
const L_DICTSET: usize = 79;
const L_DS_LP: usize = 80;
const L_DS_HIT: usize = 81;
const L_DS_MISS: usize = 82;
const L_DS_G1: usize = 83;
const L_DS_G2: usize = 84;
const L_DS_APP: usize = 85;
const L_DS_RET: usize = 86;
const L_IG_KEY: usize = 87;
const L_IG_BIG: usize = 965;
/// D326：BIG 下标收不得时的原值诊断入口（x0=BigObj*, x1=len）
const L_DIEIXB: usize = 1352;
/// D326：index_set 的 BIG 收窄臂（能收 i64 即受，收不得走 L_DIEIXB）
const L_IS_BIG: usize = 1353;
// D338：文转数 长有效数字精确路（Go strconv.decimal 形态的纯整数十进制数组）——
// 双 832 B 工作区交替、800 位截断＋sticky、按 2^k 左右移、半偶舍入、次正规。
const L_TN_LONG: usize = 1354;
const L_TL_Z: usize = 1355;
const L_TL_ZD: usize = 1356;
const L_TL_CP: usize = 1357;
const L_TL_CPD: usize = 1358;
const L_TL_TR: usize = 1359;
const L_TL_TRS: usize = 1360;
const L_TL_TRD: usize = 1361;
const L_TL_TRIM: usize = 1362;
const L_TL_TRIMZ: usize = 1363;
const L_TL_TRIMD: usize = 1364;
const L_TL_SHIFT: usize = 1365;
const L_TL_SH_LOOP: usize = 1366;
const L_TL_SH_R: usize = 1367;
const L_TL_SH_L1: usize = 1368;
const L_TL_SH_CALL_L: usize = 1369;
const L_TL_SH_R1: usize = 1370;
const L_TL_SH_CALL_R: usize = 1371;
const L_TL_SH_END: usize = 1372;
const L_TL_LSHIFT: usize = 1373;
const L_TL_LS_LOOP: usize = 1374;
const L_TL_LS_EXTRA: usize = 1375;
const L_TL_LS_DROP: usize = 1376;
const L_TL_LS_NEXT: usize = 1377;
const L_TL_LS_DROP2: usize = 1378;
const L_TL_LS_NEXT2: usize = 1379;
const L_TL_LS_DONE: usize = 1380;
const L_TL_LS_ND: usize = 1381;
const L_TL_RSHIFT: usize = 1382;
const L_TL_RS_L1: usize = 1383;
const L_TL_RS_L1E: usize = 1384;
const L_TL_RS_L1P: usize = 1385;
const L_TL_RS_L1D: usize = 1386;
const L_TL_RS_L2: usize = 1387;
const L_TL_RS_L3: usize = 1388;
const L_TL_RS_DROP: usize = 1389;
const L_TL_RS_MUL: usize = 1390;
const L_TL_RS_DONE: usize = 1391;
const L_TL_FB: usize = 1392;
const L_TL_FB_L1: usize = 1393;
const L_TL_FB_N27: usize = 1394;
const L_TL_FB_S1: usize = 1395;
const L_TL_FB_L2: usize = 1396;
const L_TL_FB_DO2: usize = 1397;
const L_TL_FB_END2: usize = 1398;
const L_TL_FB_N27B: usize = 1399;
const L_TL_FB_S2: usize = 1400;
const L_TL_FB_EXPCHK: usize = 1401;
const L_TL_FB_DEN: usize = 1402;
const L_TL_FB_BITS: usize = 1403;
const L_TL_FB_RET: usize = 1404;
const L_TL_RI_L1: usize = 1405;
const L_TL_RI_L2: usize = 1406;
const L_TL_RI_RUP: usize = 1407;
const L_TL_RI_DONE: usize = 1408;
const L_TL_RI_GE5: usize = 1409;
const L_TL_RI_UP: usize = 1410;
const L_TL_LS_TAIL: usize = 1411;
const L_TL_LS_TSET: usize = 1412;
const L_TL_LS_ND2: usize = 1413;
// 幕二续 C：字典与迭代（dict_new——键 tag 查＋逐对 dict_set；iter_new 三臂快照＋
// iter_next 叶函数——依赖序接在 dict_set 之后）
const L_DICTNEW: usize = 88;
const L_DN_LP: usize = 89;
const L_DN_DONE: usize = 90;
const L_ITERNEW: usize = 91;
const L_IN_STR: usize = 92;
const L_IN_ARR: usize = 93;
const L_IN_DICT: usize = 94;
const L_ID_LP: usize = 95;
const L_IN_DBOOL: usize = 96;
const L_IN_DNULL: usize = 97;
const L_IN_DNUM: usize = 98;
const L_IS_LP: usize = 99;
const L_IS_DONE: usize = 100;
const L_IT_HDR: usize = 101;
const L_ITERNEXT: usize = 102;
const L_IN_END: usize = 103;
const L_DN_KEY: usize = 104;
// 幕二续 D：内置分派骨架＋四内置（长度/追加/弹出/是空——结果形全覆盖 INT/NULL/
// 双值/BOOL；段/含/查找挂大数批〔BIG 收窄依赖〕；其余内置随 syscall 批）
const L_BUILTIN: usize = 105;
const L_BU_LEN: usize = 106;
const L_BU_LEN1: usize = 107;
const L_BU_LENSTR: usize = 108;
const L_BU_LENCONT: usize = 109;
const L_BU_PUSH: usize = 110;
const L_BU_PUSH1: usize = 111;
const L_BU_PUSH2: usize = 112;
const L_BU_POP: usize = 113;
const L_BU_POP1: usize = 114;
const L_BU_POP2: usize = 115;
const L_BU_IE: usize = 116;
const L_BU_IE1: usize = 117;
const L_BU_IES: usize = 118;
const L_BU_IEC: usize = 119;
const L_BU_IEJ: usize = 120;
const L_BU_DONE: usize = 121;
// 幕二续 E：字符串内置第二批（大写/小写 ASCII 字节级＋开头是/结尾是字节 cmp＋
// 去空白 rt_isws 五元——三路同判〔取证档 §十一〕）
const L_ISWS: usize = 122;
const L_IW1: usize = 123;
const L_BU_UP: usize = 124;
const L_BU_UP1: usize = 125;
const L_BU_UPL: usize = 126;
const L_BU_UPK: usize = 127;
const L_BU_UPD: usize = 128;
const L_BU_LO: usize = 129;
const L_BU_LO1: usize = 130;
const L_BU_LOL: usize = 131;
const L_BU_LOK: usize = 132;
const L_BU_LOD: usize = 133;
const L_BU_TM: usize = 134;
const L_BU_TM1: usize = 135;
const L_BU_TM2: usize = 136;
const L_BU_TMS: usize = 137;
const L_BU_TME: usize = 138;
const L_BU_TMW: usize = 139;
const L_BU_TMB: usize = 140;
const L_BU_SW: usize = 141;
const L_BU_SW1: usize = 142;
const L_BU_SW2: usize = 143;
const L_BU_SW3: usize = 144;
const L_BU_SWL: usize = 145;
const L_BU_SWT: usize = 146;
const L_BU_SWF: usize = 147;
const L_BU_EW: usize = 148;
const L_BU_EW1: usize = 149;
const L_BU_EW2: usize = 150;
const L_BU_EW3: usize = 151;
const L_BU_EWL: usize = 152;
const L_BU_EWT: usize = 153;
const L_BU_EWF: usize = 154;
const L_BU_UP2_SKIP: usize = 155;
const L_BU_LO_SKIP: usize = 156;
// 幕二续 F1：syscall 门＋文件系统写入面（写文件/删文件/建目录/删目录/改名）
// 辅助（rt_fs_path/open/close/write/unlink/mkdir/rename）
const L_FS_PATH: usize = 157;
const L_FS_PATH_LOOP: usize = 158;
const L_FS_PATH_DONE: usize = 159;
const L_FS_PATH_NUL: usize = 160;
const L_FS_OPEN: usize = 161;
const L_FS_CLOSE: usize = 162;
const L_FS_WRITE: usize = 163;
const L_FS_WRITE_LOOP: usize = 164;
const L_FS_WRITE_OK: usize = 165;
const L_FS_WRITE_DONE: usize = 166;
const L_FS_WRITE_ZERO: usize = 199;
const L_FS_UNLINK: usize = 167;
const L_FS_MKDIR: usize = 168;
const L_FS_RENAME: usize = 169;
// 内置臂：写文件
const L_FS_WF: usize = 170;
const L_FS_WF1: usize = 171;
const L_FS_WF2: usize = 172;
const L_FS_WF3: usize = 173;
const L_FS_WF_OPEN_OK: usize = 174;
const L_FS_WF_CLOSE: usize = 175;
const L_FS_WF_OK: usize = 176;
const L_FS_WF_FAIL: usize = 177;
// 内置臂：删文件
const L_FS_DELF: usize = 178;
const L_FS_DELF1: usize = 179;
const L_FS_DELF2: usize = 196;
const L_FS_DELF_OK: usize = 180;
const L_FS_DELF_FAIL: usize = 181;
// 内置臂：建目录
const L_FS_MKD: usize = 182;
const L_FS_MKD1: usize = 183;
const L_FS_MKD2: usize = 197;
const L_FS_MKD_OK: usize = 184;
const L_FS_MKD_FAIL: usize = 185;
// 内置臂：删目录
const L_FS_RMD: usize = 186;
const L_FS_RMD1: usize = 187;
const L_FS_RMD2: usize = 198;
const L_FS_RMD_OK: usize = 188;
const L_FS_RMD_FAIL: usize = 189;
// 内置臂：改名
const L_FS_REN: usize = 190;
const L_FS_REN1: usize = 191;
const L_FS_REN2: usize = 192;
const L_FS_REN3: usize = 195;
const L_FS_REN_OK: usize = 193;
const L_FS_REN_FAIL: usize = 194;
const L_UTF8OK: usize = 200;
const L_U8_LOOP: usize = 201;
const L_U8_ASCII: usize = 202;
const L_U8_TWO: usize = 203;
const L_U8_THREE: usize = 204;
const L_U8_T_ED: usize = 205;
const L_U8_FOUR: usize = 206;
const L_U8_F_F4: usize = 207;
const L_U8_CONT: usize = 208;
const L_U8_K: usize = 209;
const L_U8_ADV: usize = 210;
const L_U8_OK: usize = 211;
const L_U8_BAD: usize = 212;
const L_STRCMP: usize = 213;
const L_SC_MINB: usize = 214;
const L_SC_MIN: usize = 215;
const L_SC_LOOP: usize = 216;
const L_SC_LEN: usize = 217;
const L_SC_DIFF: usize = 218;
const L_SC_EQ: usize = 219;
const L_SC_LT: usize = 220;
const L_SC_GT: usize = 221;
const L_FS_READ: usize = 222;
const L_FS_READ_LOOP: usize = 223;
const L_FS_READ_RET: usize = 224;
const L_FS_STAT: usize = 225;
const L_FS_FACCESSAT: usize = 226;
const L_FS_GETCWD: usize = 227;
const L_FS_CHDIR: usize = 228;
const L_FS_READLINK: usize = 229;
const L_FS_GETDENTS: usize = 230;
const L_FS_RDF: usize = 231;
const L_FS_RDF1: usize = 232;
const L_FS_RDF2: usize = 233;
const L_FS_RDF_OPEN: usize = 234;
const L_FS_RDF_SZ: usize = 235;
const L_FS_RDF_SZ1: usize = 236;
const L_FS_RDF_ALLOC: usize = 237;
const L_FS_RDF_LP: usize = 238;
const L_FS_RDF_READ: usize = 239;
const L_FS_RDF_GOT: usize = 240;
const L_FS_RDF_DN: usize = 241;
const L_FS_RDF_U8: usize = 242;
const L_FS_RDF_NL: usize = 243;
const L_FS_RDF_NLLP: usize = 244;
const L_FS_RDF_CP: usize = 245;
const L_FS_RDF_FIN: usize = 246;
const L_FS_RDF_FAIL: usize = 247;
const L_FS_RDB: usize = 248;
const L_FS_RDB1: usize = 249;
const L_FS_RDB2: usize = 250;
const L_FS_RDB_OPEN: usize = 251;
const L_FS_RDB_SZ: usize = 252;
const L_FS_RDB_SZ1: usize = 253;
const L_FS_RDB_ALLOC: usize = 254;
const L_FS_RDB_LP: usize = 255;
const L_FS_RDB_READ: usize = 256;
const L_FS_RDB_GOT: usize = 257;
const L_FS_RDB_DN: usize = 258;
const L_FS_RDB_ARR: usize = 259;
const L_FS_RDB_FL: usize = 260;
const L_FS_RDB_FD: usize = 261;
const L_FS_RDB_FAIL: usize = 262;
const L_FS_LD: usize = 263;
const L_FS_LD1: usize = 264;
const L_FS_LD2: usize = 265;
const L_FS_LD_OPEN: usize = 266;
const L_FS_LD_FILL: usize = 267;
const L_FS_LD_WALK: usize = 268;
const L_FS_LD_WALK_LP: usize = 269;
const L_FS_LD_RC: usize = 270;
const L_FS_LD_SL: usize = 271;
const L_FS_LD_SLD: usize = 272;
const L_FS_LD_D2: usize = 273;
const L_FS_LD_ADD: usize = 274;
const L_FS_LD_SKIP: usize = 275;
const L_FS_LD_CLOSE: usize = 276;
const L_FS_LD_SORT: usize = 277;
const L_FS_LD_SI: usize = 278;
const L_FS_LD_SJ: usize = 279;
const L_FS_LD_INS: usize = 280;
const L_FS_LD_OUT: usize = 281;
const L_FS_LD_FAIL: usize = 282;
const L_FS_EX: usize = 283;
const L_FS_EX1: usize = 284;
const L_FS_EX2: usize = 285;
const L_FS_EX_F: usize = 286;
const L_FS_EX_T: usize = 287;
const L_FS_SD: usize = 288;
const L_FS_SD1: usize = 289;
const L_FS_SD2: usize = 290;
const L_FS_SD_F: usize = 291;
const L_FS_SD_T: usize = 292;
const L_FS_SF: usize = 293;
const L_FS_SF1: usize = 294;
const L_FS_SF2: usize = 295;
const L_FS_SF_F: usize = 296;
const L_FS_SF_T: usize = 297;
const L_FS_GC: usize = 298;
const L_FS_GC1: usize = 299;
const L_FS_GC_SCAN: usize = 300;
const L_FS_GC_LP: usize = 301;
const L_FS_GC_DONE: usize = 302;
const L_FS_GC_U8: usize = 303;
const L_FS_GC_FAIL: usize = 304;
const L_FS_SZ: usize = 305;
const L_FS_SZ1: usize = 306;
const L_FS_SZ2: usize = 307;
const L_FS_SZ_FAIL: usize = 308;
const L_FS_SZ_OK: usize = 309;
const L_FS_CD: usize = 310;
const L_FS_CD1: usize = 311;
const L_FS_CD2: usize = 312;
const L_FS_CD_FAIL: usize = 313;
const L_FS_CD_OK: usize = 314;
const L_FS_IL: usize = 315;
const L_FS_IL1: usize = 316;
const L_FS_IL2: usize = 317;
const L_FS_IL_F: usize = 318;
const L_FS_IL_T: usize = 319;
const L_FS_RL: usize = 320;
const L_FS_RL1: usize = 321;
const L_FS_RL2: usize = 322;
const L_FS_RL_OK: usize = 323;
const L_FS_RL_OK2: usize = 324;
const L_FS_RL_U8: usize = 325;
const L_FS_RL_FAIL: usize = 326;
const L_FS_RBL: usize = 327;
const L_FS_RBL1: usize = 328;
const L_FS_RBL2: usize = 329;
const L_FS_RBL_F: usize = 330;
const L_FS_RBL_T: usize = 331;
const L_FS_WBL: usize = 332;
const L_FS_WBL1: usize = 333;
const L_FS_WBL2: usize = 334;
const L_FS_WBL_F: usize = 335;
const L_FS_WBL_T: usize = 336;
const L_FS_XEL: usize = 337;
const L_FS_XEL1: usize = 338;
const L_FS_XEL2: usize = 339;
const L_FS_XEL_F: usize = 340;
const L_FS_XEL_T: usize = 341;
// D246 流家族：读行（F3a）
const L_BU_RL: usize = 342;
const L_RL0: usize = 343;
const L_RL_LP: usize = 344;
const L_RL_EOF: usize = 345;
const L_RL_EOF_DIE: usize = 346;
const L_RL_FIN: usize = 347;
const L_RL_TR: usize = 348;
const L_RL_DONE: usize = 349;
const L_RL_FAIL: usize = 350;
// D246 流家族：标准输入（F3a）
const L_BU_SI: usize = 351;
const L_SI0: usize = 352;
const L_SI_LP: usize = 353;
const L_SI_GROW: usize = 354;
const L_SI_READ: usize = 355;
const L_SI_FIN: usize = 356;
const L_SI_NL: usize = 357;
const L_SI_NLLP: usize = 358;
const L_SI_NP: usize = 359;
const L_SI_NF: usize = 360;
const L_SI_FAIL: usize = 361;
// D247 环境读面：rt_env_find＋环境变量＋环境列
const L_ENVFIND: usize = 362;
const L_EF_NEXT: usize = 363;
const L_EF_CMP: usize = 364;
const L_EF_EQ: usize = 365;
const L_EF_VLEN: usize = 366;
const L_EF_RET: usize = 367;
const L_EF_MISS: usize = 368;
const L_BU_EV: usize = 369;
const L_EV0: usize = 370;
const L_EV1: usize = 371;
const L_EV_MISS: usize = 372;
const L_EV_ENVMISS: usize = 373;
const L_EV_U8BAD: usize = 374;
const L_BU_EL: usize = 375;
const L_EL0: usize = 376;
const L_EL_CNT: usize = 377;
const L_EL_CNT_LEN: usize = 378;
const L_EL_CNT_LEN_END: usize = 379;
const L_EL_CNT_END: usize = 380;
const L_EL_FILL: usize = 381;
const L_EL_FIND_EQ: usize = 382;
const L_EL_PAIR: usize = 383;
const L_EL_VALUE: usize = 384;
const L_EL_VALUE_END: usize = 385;
const L_EL_DONE: usize = 386;
const L_EL_U8BAD: usize = 387;
const L_DIE_ENVMISS: usize = 388;
// —— 幕二续 F3b1：出口（D213——id 70）——
const L_BU_EX: usize = 389;
const L_EX1: usize = 390;
const L_EX2: usize = 391;
const L_EX3: usize = 392;
const L_EX3D1: usize = 393;
const L_EX4: usize = 394;
const L_EX6: usize = 395;
const L_EX6S: usize = 396;
const L_EX7: usize = 397;
const L_EXE_G: usize = 398;
const L_EXEZ: usize = 399;
const L_EXE1: usize = 400;
const L_EXE2: usize = 401;
const L_EXE3: usize = 402;
const L_EXE4: usize = 403;
const L_EXE5: usize = 404;
const L_EXE6: usize = 405;
const L_EXE7: usize = 406;
const L_EXE7A: usize = 407;
const L_EXE7D: usize = 408;
const L_EXE7F: usize = 409;
const L_EXE7G: usize = 410;
const L_EXE8: usize = 411;
const L_EXEA: usize = 412;
const L_EXEB: usize = 413;
const L_EXEC: usize = 414;
const L_EXED: usize = 415;
const L_EXEE: usize = 416;
const L_EXEF: usize = 417;
const L_EXEG: usize = 418;
const L_EXEH: usize = 419;
const L_EX8: usize = 420;
const L_EX8N: usize = 421;
const L_EX8D: usize = 422;
const L_EX9: usize = 423;
const L_EXGO: usize = 424;
const L_EXE7D1: usize = 425;
const L_EXE7D2: usize = 426;
const L_EXE7G1: usize = 427;
const L_EXE7D0: usize = 428;
// —— 幕二续 F3b2：运行（D196/D201/D213/D214——id 67）——
const L_BU_RUN: usize = 429;
const L_RUN1: usize = 430;
const L_RUN2: usize = 431;
const L_RUN3: usize = 432;
const L_RUN3D1: usize = 433;
const L_RUN4: usize = 434;
const L_RUN6: usize = 435;
const L_RUN6S: usize = 436;
const L_RUN7: usize = 437;
const L_RUNE_G: usize = 438;
const L_RUNEZ: usize = 439;
const L_RUNE1: usize = 440;
const L_RUNE2: usize = 441;
const L_RUNE3: usize = 442;
const L_RUNE4: usize = 443;
const L_RUNE5: usize = 444;
const L_RUNE6: usize = 445;
const L_RUNE7: usize = 446;
const L_RUNE7A: usize = 447;
const L_RUNE7D0: usize = 448;
const L_RUNE7D: usize = 449;
const L_RUNE7D1: usize = 450;
const L_RUNE7D2: usize = 451;
const L_RUNE7F: usize = 452;
const L_RUNE7G: usize = 453;
const L_RUNE7G1: usize = 454;
const L_RUNE8: usize = 455;
const L_RUNEA: usize = 456;
const L_RUNEB: usize = 457;
const L_RUNEC: usize = 458;
const L_RUNED: usize = 459;
const L_RUNEE: usize = 460;
const L_RUNEF: usize = 461;
const L_RUNEG: usize = 462;
const L_RUNEH: usize = 463;
const L_RUNPC: usize = 464;
const L_RUN6D: usize = 465;
const L_RUN6N: usize = 466;
const L_RUNP: usize = 467;
const L_RUN9: usize = 468;
const L_RUN9E: usize = 469;
const L_RUNP1: usize = 470;
const L_RUNC: usize = 471;
const L_RUNCX: usize = 472;
const L_RUNR1: usize = 473;
const L_RUNW: usize = 474;
const L_RUNEP: usize = 475;
const L_RUNSIG: usize = 476;
const L_RUNCD: usize = 477;
const L_RUNUTF8: usize = 478;
const L_RUNRF: usize = 479;
const L_RUNW1: usize = 480;
// —— 之二十一：运行 第 5 参 stdin 喂料（memfd_create/lseek/dup3）——
const L_RUNIS0: usize = 1456;
const L_RUNIM: usize = 1457;
const L_RUNIW: usize = 1458;
const L_RUNIS: usize = 1459;
const L_RUNIF: usize = 1460;
const L_RUNID: usize = 1461;
const L_RUNCI_SKIP: usize = 1462;
const L_RUNPI_SKIP: usize = 1463;
// —— D251：环境写面（D200 第 68/69 对——rt_env_slot＋NUL 扫描＋设/删两臂）——
const L_ENVSLOT: usize = 481;
const L_ESL_NEXT: usize = 482;
const L_ESL_CMP: usize = 483;
const L_ESL_SEP: usize = 484;
const L_ESL_MISS: usize = 485;
const L_NULFREE: usize = 486;
const L_NF_LOOP: usize = 487;
const L_NF_OK: usize = 488;
const L_NF_BAD: usize = 489;
const L_BU_SE: usize = 490;
const L_SEN0: usize = 491;
const L_SEN1: usize = 492;
const L_SEN2: usize = 493;
const L_SEN3: usize = 494;
const L_SEN4: usize = 495;
const L_SEN5: usize = 496;
const L_SEN6: usize = 497;
const L_SEN7: usize = 498;
const L_SEN_EQ: usize = 499;
const L_SEN_APPEND: usize = 500;
const L_SEN_CNT: usize = 501;
const L_SEN_CNTD: usize = 502;
const L_SEN_DONE: usize = 503;
const L_BU_UE: usize = 504;
const L_UEN0: usize = 505;
const L_UEN1: usize = 506;
const L_UEN2: usize = 507;
const L_UEN3: usize = 508;
const L_UEN4: usize = 509;
const L_UEN5: usize = 510;
const L_UEN6: usize = 511;
const L_UEN_DONE: usize = 512;
const L_UEN_SHIFT: usize = 513;
// D257-2b：尝试族 rt（记录 {sp,x29,catch,depth}＝32 B）
const L_TRYPUSH: usize = 514;
const L_TRYFULL: usize = 515;
const L_TRYPOP: usize = 516;
/// D257-6：rt_die 尝试栈支（接住块跳转）与裸消息存点
const L_DIE_HARD: usize = 517;
const L_DIE_BARE: usize = 518;
// D257-3a 子批 1a：位与/位或（D058 取整契约）——rt 侧 BIG 收窄子程序＋两臂。
// 收窄子程序是 x86 rt_big_to_i64 的 A64 同构（bg_to_i64 在 Sel 侧 big lib，
// rt 层不可跨层 bl——故 rt 侧独立一份，语义单源＝vm/ops 的 to_i64 同判）。
const L_TO_I64: usize = 519;
const L_TI_N: usize = 520;
const L_TI_NZ: usize = 521;
const L_TI_ONE: usize = 522;
const L_TI_POS: usize = 523;
const L_TI_GOOD: usize = 524;
const L_TI_BAD: usize = 525;
// 位与：每参数五站点（入口/BIG 收窄/INT 取值/完成/BIG 越界）——x86 s5_int_val 同构
const L_BU_AND: usize = 526;
const L_AND_LD0: usize = 527;
const L_AND_I0: usize = 528;
const L_AND_CV0: usize = 529;
const L_AND_OK0: usize = 530;
const L_AND_BAD0: usize = 531;
const L_AND_I1: usize = 533;
const L_AND_CV1: usize = 534;
const L_AND_OK1: usize = 535;
const L_AND_BAD1: usize = 536;
const L_BU_IOR: usize = 537;
const L_IOR_LD0: usize = 538;
const L_IOR_I0: usize = 539;
const L_IOR_CV0: usize = 540;
const L_IOR_OK0: usize = 541;
const L_IOR_BAD0: usize = 542;
const L_IOR_I1: usize = 544;
const L_IOR_CV1: usize = 545;
const L_IOR_OK1: usize = 546;
const L_IOR_BAD1: usize = 547;
// 左移：每参数四站点＋位数域/溢出两站点
const L_BU_SHL: usize = 548;
const L_SHL_LD0: usize = 549;
const L_SHL_I0: usize = 550;
const L_SHL_CV0: usize = 551;
const L_SHL_OK0: usize = 552;
const L_SHL_BAD0: usize = 553;
const L_SHL_I1: usize = 554;
const L_SHL_CV1: usize = 555;
const L_SHL_OK1: usize = 556;
const L_SHL_BAD1: usize = 557;
const L_SHL_RNG: usize = 558;
const L_SHL_OVF: usize = 559;
// 字符：码点→UTF-8 单字符（1–4 字节分档）
const L_BU_CH: usize = 560;
const L_CH_1: usize = 561;
const L_CH_INT: usize = 562;
const L_CH_BIG: usize = 563;
const L_CH_RNG: usize = 565;
const L_CH_A: usize = 566;
const L_CH_B: usize = 567;
const L_CH_V: usize = 568;
const L_CH_L1: usize = 569;
const L_CH_L2: usize = 570;
const L_CH_L3: usize = 571;
const L_CH_L4: usize = 572;
const L_CH_RET: usize = 573;
// 转码：UTF-8 单字符→码点
const L_BU_OD: usize = 574;
const L_OD_1: usize = 575;
const L_OD_2: usize = 576;
const L_OD_ONE_B: usize = 577;
const L_OD_TWO: usize = 578;
const L_OD_THREE: usize = 579;
const L_OD_FOUR: usize = 580;
const L_OD_BAD: usize = 581;
const L_OD_OK: usize = 582;
const L_CH_BIGBAD: usize = 583;
// D257-3a 子批 2b：串算法族三叶例程（x86 rt_memfind／rt_cp_count_n／rt_die_seg 同构）
const L_MEMFIND: usize = 584;
const L_MF_EMPTY: usize = 585;
const L_MF_TOP: usize = 586;
const L_MF_IN: usize = 587;
const L_MF_HIT: usize = 588;
const L_MF_ADV: usize = 589;
const L_MF_NF: usize = 590;
const L_CPCOUNTN: usize = 591;
const L_CN_LP: usize = 592;
const L_CN_NEXT: usize = 593;
const L_CN_DONE: usize = 594;
const L_DIESEG: usize = 595;
// 段（id 4）：码点含两端切片；D119 空区间直通；越界动态拼装
const L_BU_SEG: usize = 596;
const L_SG_3: usize = 597;
const L_SG_A: usize = 598;
const L_SG_AI: usize = 599;
const L_SG_ACV: usize = 600;
const L_SG_ABAD: usize = 601;
const L_SG_B: usize = 602;
const L_SG_BI: usize = 603;
const L_SG_BCV: usize = 604;
const L_SG_BAD: usize = 605;
const L_SG_CHK: usize = 606;
const L_SG_C2: usize = 607;
const L_SG_C3: usize = 608;
const L_SG_OOB: usize = 609;
const L_SG_EMPTY: usize = 610;
const L_SG_LP: usize = 611;
const L_SG_NOA: usize = 612;
const L_SG_STEP: usize = 613;
const L_SG_CUT: usize = 614;
// 含（id 5）：字典查键全量；数组臂＝逐元素 ops::eq（D397 起 L_VALEQ：同类容器深比、余标量）
const L_BU_HAS: usize = 615;
const L_HA_2: usize = 616;
const L_HD: usize = 617;
const L_HD_LP: usize = 618;
const L_HD_LP2: usize = 619;
const L_HA: usize = 620;
const L_HA_LP: usize = 621;
// （622..630 退役：D397 起 含 数组臂逐元素走 L_VALEQ——容器深比／标量全族单源）
const L_H_TRUE: usize = 631;
const L_H_FALSE: usize = 632;
// 查找（id 20）：首个命中→命中前缀码点数
const L_BU_FD: usize = 633;
const L_FD_2: usize = 634;
const L_FD_3: usize = 635;
const L_FD_4: usize = 636;
const L_FD_NF: usize = 637;
// 切分（id 21）：先数段数、一次写排、末段收尾
const L_BU_SP: usize = 638;
const L_SP_2: usize = 639;
const L_SP_3: usize = 640;
const L_SP_GO: usize = 641;
const L_SP_CTOP: usize = 642;
const L_SP_COUNTED: usize = 643;
const L_SP_FILL: usize = 644;
const L_SP_LAST: usize = 646;
// 替换（id 22）：先数命中数、量长、一次分配
const L_BU_RP: usize = 647;
const L_RP_2: usize = 648;
const L_RP_3: usize = 649;
const L_RP_4: usize = 650;
const L_RP_GO: usize = 651;
const L_RP_CTOP: usize = 652;
const L_RP_COUNTED: usize = 653;
const L_RP_FILL: usize = 654;
const L_RP_LAST: usize = 656;
// 连接（id 39）：一遍量长（顺带验元素类型）、一遍拷贝
const L_BU_JN: usize = 657;
const L_JN_2: usize = 658;
const L_JN_3: usize = 659;
const L_JN_CTOP: usize = 660;
const L_JN_MEASURED: usize = 661;
const L_JN_FILL: usize = 662;
const L_JN_C3: usize = 663;
const L_JN_DONE: usize = 664;
// 子批 2b 臂内补位（空针/空旧串跳过 die 与两段类型检查的续点）
const L_FD_4B: usize = 665;
const L_SP_CTOP0: usize = 666;
const L_RP_CTOP0: usize = 667;
const L_JN_GO: usize = 668;
// D257-3a 子批 2c-1：类型/列/参数表
const L_BU_TY: usize = 669;
const L_TY_1: usize = 670;
const L_TY_STR: usize = 671;
const L_TY_BOOL: usize = 672;
const L_TY_NULL: usize = 673;
const L_TY_ARR: usize = 674;
const L_TY_DICT: usize = 675;
const L_TY_FN: usize = 676;
const L_TY_NUM: usize = 677;
const L_TY_MAKE: usize = 678;
const L_BU_LI: usize = 679;
const L_BU_AR: usize = 680;
const L_AR_OK: usize = 681;
const L_AR_EMPTY: usize = 682;
const L_AR_LOOP: usize = 683;
const L_AR_SLEN: usize = 684;
const L_AR_SDONE: usize = 685;
const L_AR_FIN: usize = 686;
const L_AR_RET: usize = 687;
// D257-3a 子批 2c-2：警告（id 40）
const L_BU_WN: usize = 688;
const L_WN_1: usize = 689;
const L_WN_2: usize = 690;
const L_WN_3: usize = 691;
const L_WN_NUM: usize = 692;
// D257-3a 子批 2c-3：写字节（id 35）
const L_BU_WB: usize = 693;
const L_WB_1: usize = 694;
const L_WB_2: usize = 695;
const L_WB_3: usize = 696;
const L_WB_LOOP: usize = 697;
const L_WB_INT: usize = 698;
const L_WB_BIG: usize = 699;
const L_WB_CHK: usize = 700;
const L_WB_OK: usize = 701;
const L_WB_BAD: usize = 702;
const L_WB_OPEN: usize = 703;
const L_WB_CLOSE: usize = 704;
const L_WB_WFAIL: usize = 705;
const L_WB_FAIL: usize = 706;
const L_WB_RET: usize = 707;
// D257-3a 子批 2c-4：断言（id 45）
const L_BU_AS: usize = 708;
const L_AS_LO: usize = 709;
const L_AS_ARGC: usize = 710;
const L_AS_BOOL: usize = 711;
const L_AS_FALSE: usize = 712;
const L_AS_MSG: usize = 713;
const L_AS_MAKE: usize = 714;
// D257-3a-2e：位族补全（位异或 id 31／位反 id 32／右移 id 34）
const L_BU_XOR: usize = 715;
const L_XO_LD0: usize = 716;
const L_XO_I0: usize = 717;
const L_XO_CV0: usize = 718;
const L_XO_OK0: usize = 719;
const L_XO_I1: usize = 720;
const L_XO_CV1: usize = 721;
const L_XO_BAD0: usize = 722;
const L_XO_BAD1: usize = 723;
const L_XO_OK1: usize = 724;
const L_BU_NT: usize = 725;
const L_NT_LD0: usize = 726;
const L_NT_I0: usize = 727;
const L_NT_CV0: usize = 728;
const L_NT_BAD0: usize = 729;
const L_NT_OK0: usize = 730;
const L_BU_SHR: usize = 731;
const L_SR_LD0: usize = 732;
const L_SR_I0: usize = 733;
const L_SR_CV0: usize = 734;
const L_SR_OK0: usize = 735;
const L_SR_I1: usize = 736;
const L_SR_CV1: usize = 737;
const L_SR_BAD0: usize = 738;
const L_SR_BAD1: usize = 739;
const L_SR_OK1: usize = 740;
const L_SR_RNG: usize = 741;
// D257-3a-2f：转字（id 7）
const L_BU_TS: usize = 742;
const L_TS_1: usize = 743;
const L_TS_STR: usize = 744;
const L_TS_INT: usize = 745;
const L_TS_BOOL: usize = 746;
const L_TS_NULL: usize = 747;
const L_TS_MK: usize = 748;
const L_TS_UNSUP: usize = 749;
const L_TS_REPR: usize = 964;
const L_TS_I64: usize = 796;
const L_TS_FLT: usize = 797;
// D304：旧 L_FLT 全量臂退役；仅保留标签作 runtime-only 镜像显式 die 桩。
const L_FLT: usize = 798;

// D260-1：转字 BIG 臂——rt_big_to_str（短除 10^9 收组；x86 emit_big_to_str 同构）
const L_BIGTS: usize = 873;
const L_BTS_WB: usize = 874;
const L_BTS_CP: usize = 875;
const L_BTS_CPD: usize = 876;
const L_BTS_RD: usize = 877;
const L_BTS_CK: usize = 878;
const L_BTS_ZERO: usize = 879;
const L_BTS_DV: usize = 880;
const L_BTS_DL: usize = 881;
const L_BTS_DD: usize = 882;
const L_BTS_ASM: usize = 883;
const L_BTS_G: usize = 884;
const L_BTS_GD: usize = 885;
const L_BTS_OUT: usize = 886;
/// 外审／之十八：零快速路入口（n=0 与全零活动肢共用——曾全零肢落 ASM 读
/// 组游标＝buf+buflen 越界 4 字节）
const L_BTS_Z0: usize = 1455;
const L_TS_BIG: usize = 887;
// D257-3a-2g：文转数（id 28）
const L_BU_TN: usize = 750;
const L_TN_1: usize = 751;
const L_TN_2: usize = 752;
const L_TONUM: usize = 753;
const L_TN_PLUS: usize = 754;
const L_TN_INT: usize = 755;
const L_TN_IUND: usize = 757;
const L_TN_IEND: usize = 758;
const L_TN_EXP: usize = 759;
const L_TN_FLOOP: usize = 760;
const L_TN_FEND: usize = 761;
const L_TN_E: usize = 762;
const L_TN_ESKIP: usize = 763;
const L_TN_EDIG: usize = 764;
const L_TN_ELOOP: usize = 765;
const L_TN_ESKIPD: usize = 766;
const L_TN_EEND: usize = 767;
const L_TN_EPOS: usize = 768;
const L_TN_TAIL: usize = 769;
const L_TN_BIGPATH: usize = 770;
const L_TN_Z: usize = 771;
const L_TN_ZD: usize = 772;
const L_TN_DLOOP: usize = 773;
const L_TN_L: usize = 774;
const L_TN_LD: usize = 775;
const L_TN_DDONE: usize = 776;
const L_TN_NORM: usize = 777;
const L_TN_NZERO: usize = 778;
const L_TN_NSET: usize = 779;
const L_TN_BIGFIT: usize = 780;
const L_TN_INT2: usize = 781;
const L_TN_RET: usize = 782;
const L_TN_MLOOP: usize = 783;
const L_TN_MEND: usize = 784;
const L_TN_FZERO: usize = 785;
const L_TN_FZR: usize = 786;
/// D336：溢出 die（p > P_MAX 或 E > 971）——复用原 Clinger 臂释放的标签号。
const L_TN_OVF: usize = 789;
const L_TN_FRET: usize = 791;
const L_TN_UNSUP: usize = 792;
const L_TN_BAD: usize = 793;
const L_TN_NOD: usize = 794;
const L_TN_SIGN0: usize = 795;
// D283：数值（10）／时钟（13）／写错流（47）——低垂内置清偿
const L_BU_VA: usize = 967;
const L_VA_1: usize = 968;
const L_VA_2: usize = 969;
const L_VA_3: usize = 970;
const L_VA_BAD: usize = 971;
const L_BU_CK: usize = 972;
const L_CK_0: usize = 973;
const L_BU_WS: usize = 974;
const L_WS_1: usize = 975;
const L_WS_2: usize = 976;
// D284：拆行（11）／修改时间（62）
const L_BU_LN: usize = 977;
const L_LN_1: usize = 978;
const L_LN_2: usize = 979;
const L_LN_3: usize = 980;
const L_LN_CLP: usize = 981;
const L_LN_CS: usize = 982;
const L_LN_CDN: usize = 983;
const L_LN_NT: usize = 984;
const L_LN_LP: usize = 985;
const L_LN_CUT: usize = 986;
const L_LN_LAST: usize = 987;
const L_LN_ARR: usize = 988;
const L_BU_MT: usize = 989;
const L_MT_1: usize = 990;
const L_MT_2: usize = 991;
const L_MT_OK: usize = 992;
// D285：引（8）／设种子（18）／随机（19）
const L_BU_QT: usize = 993;
const L_QT_1: usize = 994;
const L_QT_2: usize = 1030;
const L_QT_C1: usize = 995;
const L_QT_CX: usize = 996;
const L_QT_CN: usize = 997;
const L_QT_C9: usize = 998;
const L_QT_W1: usize = 999;
const L_QT_EN: usize = 1000;
const L_QT_ET: usize = 1001;
const L_QT_ER: usize = 1002;
const L_QT_ES: usize = 1003;
const L_QT_WW: usize = 1004;
const L_QT_W9: usize = 1005;
const L_BU_SD: usize = 1006;
const L_SD_1: usize = 1007;
const L_SD_INT: usize = 1008;
const L_SD_BIG: usize = 1009;
const L_SD_BP: usize = 1010;
const L_SD_BV: usize = 1011;
const L_SD_GO: usize = 1012;
const L_SD_Z: usize = 1013;
const L_SD_ST: usize = 1014;
const L_BU_RD: usize = 1015;
const L_RD_1: usize = 1016;
const L_RD_LB: usize = 1017;
const L_RD_LOK: usize = 1018;
const L_RD_HI: usize = 1019;
const L_RD_HB: usize = 1020;
const L_RD_HOK: usize = 1021;
const L_RD_RNG: usize = 1022;
const L_RD_SPAN: usize = 1023;
const L_RD_LOOP: usize = 1024;
const L_RD_SEED: usize = 1025;
const L_RD_MOD: usize = 1026;
const L_RD_LD: usize = 1027;
const L_RD_HD: usize = 1028;
const L_RD_SP: usize = 1029;
// D286：取整（44）——roundTiesToEven＋整值 f64→BigObj（x86 bu_rn 同构）
const L_BU_RN: usize = 1031;
const L_RN_1: usize = 1032;
const L_RN_ID: usize = 1033;
const L_RN_F: usize = 1034;
const L_RN_BIG: usize = 1035;
const L_RN_BF: usize = 1036;
const L_RN_BF_Z: usize = 1037;
const L_RN_BF_ZL: usize = 1038;
const L_RN_BF_ZD: usize = 1039;
const L_RN_BF_WS: usize = 1040;
const L_RN_BF_WSD: usize = 1041;
const L_RN_BF_WZ: usize = 1042;
const L_RN_BF_WZD: usize = 1043;
const L_RN_BF_BS: usize = 1044;
const L_RN_BF_DONE: usize = 1045;
const L_RN_TE: usize = 1046;
const L_RN_TE_TIE: usize = 1047;
const L_RN_TE_KEEP: usize = 1048;
const L_RN_TE_MK: usize = 1049;
const L_RN_TE_OUT: usize = 1050;
// D287：保留（43）——定点 N 位半偶（x86 bu_ke/rt_fixed_flt/rt_fixed_place 同构）
const L_BU_KE: usize = 1051;
const L_KE_2: usize = 1052;
const L_KE_N1: usize = 1053;
const L_KE_NB: usize = 1054;
const L_KE_N3: usize = 1055;
const L_KE_ND: usize = 1056;
const L_KE_F: usize = 1057;
const L_KE_I: usize = 1058;
const L_KE_I0: usize = 1059;
const L_KE_I2: usize = 1060;
const L_KE_I3: usize = 1061;
const L_KE_I4: usize = 1062;
const L_KE_B: usize = 1063;
const L_KE_OUT: usize = 1064;
// —— FLT 定点例程（m×5^n 肢进位环＋t≥0 左移／t<0 半偶肢除）——
const L_KE_FLT: usize = 1065;
const L_KE_MN: usize = 1066;
const L_KE_MH: usize = 1067;
const L_KE_ML: usize = 1068;
const L_KE_MLZ: usize = 1069;
const L_KE_ML1: usize = 1070;
const L_KE_F5: usize = 1071;
const L_KE_F5I: usize = 1072;
const L_KE_F5D: usize = 1073;
const L_KE_F5D2: usize = 1074;
const L_KE_F5D3: usize = 1075;
const L_KE_FMV0: usize = 1076;
const L_KE_FMV: usize = 1077;
const L_KE_FMZ: usize = 1078;
const L_KE_FMZL: usize = 1079;
const L_KE_FCL: usize = 1080;
const L_KE_FSB: usize = 1081;
const L_KE_FTR: usize = 1082;
const L_KE_FTR2: usize = 1083;
const L_KE_FNEG: usize = 1084;
const L_KE_FNBIT: usize = 1085;
const L_KE_FNL: usize = 1086;
const L_KE_FNL2: usize = 1087;
const L_KE_FNY: usize = 1088;
const L_KE_FND: usize = 1089;
const L_KE_FQ0: usize = 1090;
const L_KE_FQSB: usize = 1091;
const L_KE_FQSB2: usize = 1092;
const L_KE_FQLP: usize = 1093;
const L_KE_FQLP0: usize = 1094;
const L_KE_FQLP1: usize = 1095;
const L_KE_FQTR: usize = 1096;
const L_KE_FQTR2: usize = 1097;
const L_KE_FROK: usize = 1098;
const L_KE_FADD: usize = 1099;
const L_KE_FADD2: usize = 1100;
const L_KE_FADD3: usize = 1101;
const L_KE_FGO: usize = 1102;
// —— ×10^n 缩放例程（INT/BIG 整数通路共用）——
const L_KE_SH10: usize = 1103;
const L_KE_S10: usize = 1104;
const L_KE_S10I: usize = 1105;
const L_KE_S10D: usize = 1106;
const L_KE_S10D2: usize = 1107;
const L_KE_S10D3: usize = 1108;
// —— 插点例程（x86 rt_fixed_place 同构）——
const L_KE_PLACE: usize = 1109;
const L_KE_PHAVE: usize = 1110;
const L_KE_PNOAN: usize = 1111;
const L_KE_PSIGND: usize = 1112;
const L_KE_PN0: usize = 1113;
const L_KE_PLE: usize = 1114;
const L_KE_PZL: usize = 1115;
const L_KE_PZLD: usize = 1116;
const L_KE_POUT: usize = 1117;
// D288：断言等（46）——bu_ae 臂、== 语义（deep_eq/pair_eq/scalar_eq）与
// die_ae 双值拼装；尾段续号（1051–1117 为 D287 保留段）。
const L_BU_AE: usize = 1118;
const L_AE_GO: usize = 1119;
const L_AE_LO: usize = 1120;
const L_AE_CMP: usize = 1122;
const L_AE_CONTA: usize = 1123;
const L_AE_CONTB: usize = 1124;
const L_AE_SCALAR: usize = 1125;
const L_AE_DIE: usize = 1126;
const L_AE_DIE2: usize = 1187;
const L_AE_OK: usize = 1127;
const L_DEEQ: usize = 1128;
/// D397：rt_val_eq（x0/x1=Val*）——同类容器 → L_DEEQ、余 → L_AE_SEQ（含 等外调）
const L_VALEQ: usize = 1467;
const L_VEQ_NA: usize = 1468;
/// D397：深相等迭代机内部标签（旧递归版 1129..1145／1190／1191 退役）
const L_DQ_LOOP: usize = 1469;
const L_DQ_GO: usize = 1470;
const L_DQ_DLP: usize = 1471;
const L_DQ_DIN: usize = 1472;
const L_DQ_DFOUND: usize = 1473;
const L_DQ_ARR: usize = 1474;
const L_DQ_ALP: usize = 1475;
const L_DQ_NEXT: usize = 1476;
const L_DQ_TRUE: usize = 1477;
const L_DQ_FALSE: usize = 1478;
const L_DQ_RET: usize = 1479;
const L_DQ_PAIR: usize = 1480;
const L_DP_NA: usize = 1481;
const L_DP_CONT: usize = 1482;
const L_DP_ALIAS: usize = 1483;
const L_DP_SEEN: usize = 1484;
const L_DP_SCALAR: usize = 1485;
const L_DQ_PUSH: usize = 1486;
const L_DP_GOT: usize = 1487;
const L_DQ_HINS: usize = 1488;
const L_HI_PROBE: usize = 1489;
const L_HI_CHK: usize = 1490;
const L_HI_NEXT: usize = 1491;
const L_HI_NEW: usize = 1492;
const L_DQ_HGROW: usize = 1493;
const L_DQ_HASH: usize = 1494;
const L_HG_ZL: usize = 1495;
const L_HG_ZLDONE: usize = 1496;
const L_HG_LP: usize = 1497;
const L_HG_ADV: usize = 1498;
const L_HG_ADV2: usize = 1499;
const L_HG_NEXT: usize = 1500;
const L_HG_PROBE: usize = 1501;
const L_HG_DONE: usize = 1502;
const L_DQ_ZL: usize = 1503;
const L_DQ_ZLDONE: usize = 1504;
/// D397：深相等已访对表哈希混合常数（x86 同式）
const DQ_K1: u64 = 0x9E37_79B9_7F4A_7C15;
const DQ_K2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const L_AE_SEQ: usize = 1146;
const L_SQ_NULL: usize = 1147;
const L_SQ_BIG: usize = 1148;
const L_SQ_BIG2: usize = 1149;
const L_SQ_BIGA: usize = 1188;
const L_SQ_ID3: usize = 1189;
const L_SQ_BB: usize = 1150;
const L_SQ_BI: usize = 1151;
const L_SQ_BF: usize = 1152;
const L_SQ_IB: usize = 1153;
const L_SQ_FB: usize = 1154;
const L_SQ_STR: usize = 1155;
const L_SQ_FLT: usize = 1156;
const L_SQ_MIX: usize = 1157;
const L_SQ_MIX2: usize = 1192;
const L_SQ_IF: usize = 1158;
const L_SQ_IDENT: usize = 1160;
const L_SQ_ID2: usize = 1161;
const L_SQ_PAY: usize = 1162;
const L_SQ_ONE: usize = 1163;
const L_SQ_ZERO: usize = 1164;
const L_SQ_RET: usize = 1165;
const L_BEQI: usize = 1166;
const L_BEQI_ZERO: usize = 1167;
const L_BEQI_NEG: usize = 1168;
const L_BEQI_MAG: usize = 1169;
const L_BEQI_ONE: usize = 1170;
const L_BEQI_TWO: usize = 1171;
const L_BEQI_TRUE: usize = 1172;
const L_BEQI_BAD: usize = 1173;
const L_BEQB: usize = 1174;
const L_BEQB_LOOP: usize = 1175;
const L_BEQB_TRUE: usize = 1176;
const L_BEQB_FALSE: usize = 1177;
const L_IEF: usize = 1178;
const L_IEF_TRUE: usize = 1179;
const L_IEF_FALSE: usize = 1180;
const L_BFGT: usize = 1181;
const L_BFGT_DIE: usize = 1182;
const L_BFGT_RET: usize = 1183;
const L_DIE_AE: usize = 1184;
const L_DAE_ALLOC: usize = 1185;
const L_DAE_DIE: usize = 1186;
// D289：排序（42）——稳定插入（32B 记录统一键/无键）＋精确序比较族＋键形
// rt_call 最小镜像（bg_call 的 FN/BUILTIN 派发面）。x86 bu_st/rt_sort_cmp 同判。
const L_BU_ST: usize = 1193;
const L_ST_1: usize = 1194;
const L_ST_2: usize = 1195;
const L_ST_ARR: usize = 1196;
const L_ST_TYOK: usize = 1197;
const L_ST_NOKEY: usize = 1198;
const L_ST_KOK: usize = 1199;
const L_ST_ALLOC: usize = 1200;
const L_ST_FILL: usize = 1201;
const L_ST_FILLD: usize = 1202;
const L_ST_KEY: usize = 1203;
const L_ST_KEYD: usize = 1204;
const L_ST_SORT: usize = 1205;
const L_ST_SORTD: usize = 1206;
const L_ST_J: usize = 1207;
const L_ST_NEXT: usize = 1208;
const L_ST_WB: usize = 1209;
const L_ST_WBP: usize = 1210;
const L_ST_WBD: usize = 1211;
const L_ST_DONE: usize = 1212;
// 比较器（rt_sort_cmp 的 A64 面）
const L_STC: usize = 1213;
const L_STC_RET: usize = 1214;
const L_STC_INT: usize = 1215;
const L_STC_IF: usize = 1216;
const L_STC_IF_EQ: usize = 1217;
const L_STC_IF_LT: usize = 1218;
const L_STC_IF_GT: usize = 1219;
const L_STC_FLT: usize = 1220;
const L_STC_BIGA: usize = 1221;
const L_STC_BIGB: usize = 1222;
const L_STC_BB: usize = 1223;
const L_STC_BI: usize = 1224;
const L_STC_IB: usize = 1225;
const L_STC_BF: usize = 1226;
const L_STC_FB: usize = 1227;
const L_STC_STR: usize = 1228;
const L_STC_ARR: usize = 1229;
const L_STC_DICT: usize = 1230;
const L_STC_BOOL: usize = 1231;
const L_STC_NULL: usize = 1232;
const L_STC_PAIR: usize = 1233;
const L_STC_NEG: usize = 1234;
const L_STC_POS: usize = 1235;
const L_STC_ZERO: usize = 1236;
// 幅值比较（BigObj 肢族）
const L_MAGCMP: usize = 1237;
const L_MC_EQ: usize = 1238;
const L_MC_NDIFF: usize = 1240;
const L_MAGC_LOOP: usize = 1241;
const L_MC_LDIFF: usize = 1242;
// 带符号 BIG×BIG
const L_BGCMP: usize = 1243;
const L_BC_DIFF: usize = 1244;
const L_BC_MAG: usize = 1245;
const L_BC_DONE: usize = 1246;
// BIG×INT
const L_BGCI: usize = 1247;
const L_GI_DIFF: usize = 1248;
const L_GI_SAME: usize = 1249;
const L_GI_ZERO: usize = 1250;
const L_GI_ONE: usize = 1251;
const L_GI_TWO: usize = 1252;
const L_GI_POSM: usize = 1253;
const L_GI_NEGM: usize = 1254;
const L_GI_APPLY: usize = 1255;
const L_GI_POS: usize = 1256;
const L_GI_NEG: usize = 1257;
// BIG×FLT（整值 f64 → BigObj 走 L_RN_BF；非整值 → 截断整数＋小数定序）
const L_STC_BFF: usize = 1258;
const L_BF_FIN: usize = 1259;
const L_BF_SMALL: usize = 1260;
const L_BF_LT: usize = 1261;
const L_BF_GT: usize = 1262;
const L_BF_OUT: usize = 1263;
// 混型对 die（「X 与 Y 不能比大小」动态拼装）
const L_DIE_PAIR: usize = 1264;
// 类型名选择（die_pair 用；与 L_DIETYP 同表）
const L_TPNAME: usize = 1265;
const L_TP_NUM: usize = 1266;
const L_TP_STR: usize = 1267;
const L_TP_BOOL: usize = 1268;
const L_TP_NULL: usize = 1269;
const L_TP_ARR: usize = 1270;
const L_TP_DICT: usize = 1271;
const L_TP_FN: usize = 1272;
// 键形回调（x0=callee Val*, x1=args, x2=argc → x0/x1 结果）
const L_RTCALL: usize = 1273;
const L_RC_BUILTIN: usize = 1274;
const L_RC_FN: usize = 1275;
const L_RC_DEPTH_OK: usize = 1276;
const L_RC_ARGC_OK: usize = 1277;
const L_RC_UP: usize = 1278;
const L_RC_UPDONE: usize = 1279;
const L_RC_OUT: usize = 1280;
const L_RC_OUT2: usize = 1281;
// D289 补充站点（循环头/分派续点/子例程返回）
const L_ST_KEYL: usize = 1282;
const L_ST_SORTL: usize = 1283;
const L_STC_N1: usize = 1284;
const L_STC_N2: usize = 1285;
const L_STC_NS: usize = 1286;
const L_STC_NA: usize = 1287;
const L_STC_ND: usize = 1288;
const L_STC_FI: usize = 1289;
const L_STC_IFI: usize = 1290;
const L_GI_MAGOK: usize = 1292;
const L_GI_DONE: usize = 1293;
const L_BC_DIFF_N: usize = 1294;
const L_BF_OUT_ZERO: usize = 1295;
const L_MC_POS: usize = 1296;
const L_MC_NEG: usize = 1297;
// BIG×INT 相等归零站点（幅值相等/双零——x0 须显式置 0，勿带 BigObj 指针）
const L_GI_EQ: usize = 1298;
// D299：n>16——16 分块插入＋自底向上归并（x86 bum_k/bum_n 同构；记录 32B
// 单数组＝keys/work 双数组在 A64 的合流形，归并只需一块 n×32B aux）
const L_ST_DISP: usize = 1299;
const L_ST_MG_INIT: usize = 1300;
const L_ST_MG_BLK: usize = 1301;
const L_ST_MG_HI: usize = 1302;
const L_ST_MG_II: usize = 1303;
const L_ST_MG_JJ: usize = 1304;
const L_ST_MG_NEXT: usize = 1305;
const L_ST_MG_BLKNEXT: usize = 1306;
const L_ST_MG_AUX: usize = 1307;
const L_ST_MG_ROUND: usize = 1308;
const L_ST_MG_SEG: usize = 1309;
const L_ST_MG_SEGOK: usize = 1310;
const L_ST_MG_HIB: usize = 1311;
const L_ST_MG_LOOP: usize = 1312;
const L_ST_MG_R: usize = 1313;
const L_ST_MG_TAIL: usize = 1314;
const L_ST_MG_TAIL2: usize = 1315;
const L_ST_MG_SEGN: usize = 1316;
const L_ST_MG_CP: usize = 1317;
const L_ST_MG_CPD: usize = 1318;
const L_ST_MG_ROUND2: usize = 1319;
const L_ST_WBSKIP: usize = 1453; // 排序写回：无键跳过 payload 偏移
const L_STK_NUM_OK: usize = 1454; // 栈帽/帧数严格整串解析：合法结束
// D304：浮点打印服务跳板——完整映像由选择器改指 bg_flt_to_buf（BigObj 全域单源）；
// runtime-only 镜像保持指向 L_FLT（镜像基准，不执行语言面转字）
const L_FLT_SVC: usize = 1330;
// D316：调用栈块走链（L_DIE_HARD 内联——x86 emit_die_trace 同构）
const L_TR_SKIP: usize = 1331;
const L_TR_WALK: usize = 1332;
const L_TR_LP: usize = 1333;
const L_TR_GD: usize = 1334;
const L_TR_SCAN: usize = 1335;
const L_TR_NEXT: usize = 1336;
const L_TR_FOUND: usize = 1337;
const L_TR_STORE: usize = 1338;
const L_TR_ADV: usize = 1339;
const L_TR_AL: usize = 1340;
const L_TR_ALDONE: usize = 1341;
const L_TR_DONE: usize = 1342;
const L_TR_PP: usize = 1343;
const L_TR_PD: usize = 1344;
const L_TR_END: usize = 1345;
const L_TR_ND_MAIN: usize = 1346;
const L_TR_ND_PRN: usize = 1347;
const L_TR_NF_MAIN: usize = 1348;
const L_TR_NF_PRN: usize = 1349;
const L_TR_NOSKIP: usize = 1350;
// D339：repr 与 引 共用转义核（1414..1427）
const L_QESC_LEN: usize = 1414;
const L_QL_LP: usize = 1415;
const L_QL_X: usize = 1416;
const L_QL_N: usize = 1417;
const L_QL_RET: usize = 1418;
const L_QESC_APP: usize = 1419;
const L_QA_LP: usize = 1420;
const L_QA_N: usize = 1421;
const L_QA_T: usize = 1422;
const L_QA_R: usize = 1423;
const L_QA_S: usize = 1424;
const L_QA_W: usize = 1425;
const L_QA_RET: usize = 1426;
const L_RL_STR0: usize = 1427;
// D339：流式转义写（打印路径 L_PRREPR 用；1428..1437）
const L_QESC_WR: usize = 1428;
const L_QW_LP: usize = 1429;
const L_QW_SCAN: usize = 1430;
const L_QW_FLUSH: usize = 1431;
const L_QW_ONE: usize = 1432;
const L_QW_T1: usize = 1433;
const L_QW_T2: usize = 1434;
const L_QW_T3: usize = 1435;
const L_QW_ST: usize = 1436;
const L_QW_RET: usize = 1437;
// D385：运行时自管栈（L_STK_INIT 族；镜像 cgen.tsnow 同号）
const L_STK_INIT: usize = 1438;
const L_STK_ENV: usize = 1439;
const L_STK_SCANNED: usize = 1440;
const L_STK_NEXT: usize = 1441;
const L_STK_TRY_DEPTH: usize = 1442;
const L_STK_NUM: usize = 1443;
const L_STK_NUM_DONE: usize = 1444;
const L_STK_D1: usize = 1445;
const L_STK_D2: usize = 1446;
const L_STK_S1: usize = 1447;
const L_STK_S2: usize = 1448;
const L_STK_OS: usize = 1449;
const L_STK_OK: usize = 1450;
/// L_RTCALL 帧数护栏：档位槽为 0（未设）时的缺省比较支／两条支路汇合的 die 位
const L_RC_DMAX_DEF: usize = 1451;
const L_DIE_DEEP: usize = 1464;
const L_DD_QM: usize = 1465;
const L_DD_NAMED: usize = 1466;
const L_RC_DMAX_DIE: usize = 1452;
const N_LABELS: usize = 1505; // D397：L_VALEQ／L_VEQ_NA／深相等迭代机标签（1467..1504）；旧深相等标签 1129..1145／1190／1191 退役 // 之二十三：L_DIE_DEEP／L_DD_QM／L_DD_NAMED（1464..1466） // D339：…（1414..1437）；D385：…（1438..1452）；审查修复：L_ST_WBSKIP／L_STK_NUM_OK（1453..1454）；外审：L_BTS_Z0（1455）；之二十一：RUN 输入 memfd 族（1456..1463）

/// A64 `rt_builtin` 分派面（与下方线性 cmp 链同批维护；x86 历史 ID 编号）。
/// 用途＝自举四源内置并集普查（`d257_a64_builtin_census`）：新增臂必须同批
/// 入此表，否则「已覆盖但表缺」会让普查把缺口误报为未覆盖。
pub const A64_BUILTIN_IDS: &[u64] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 29, 30, 31, 32, 33, 28, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70,
];

/// 含 的数组臂在 A64 rt 侧的显式边界（容器深比较／数族跨表征精确比较挂账——
/// 与「未实现内置」同族：明 die 不静默；文案随记债批退役）
const MSG_HAS_UNSUP: &[u8] = "原生运行时：含 的数组元素比较暂不支持此类型组合".as_bytes();

/// D288：断言等 的 A64 诚实边界（BIG 与浮点判等需 BigObj 构造——与选择器
/// `BIG == FLT` 的既有挂账同源：BIG 能收 i64 时走精确 INT×FLT；超域明 die）
const MSG_AE_BIGFLT: &str =
    "原生运行时：A64 断言等 暂不支持超出 64 位的 BIG 与浮点判等（BigObj 通道记债）";

/// D257-3a-2f：转字 的 A64 诚实边界（BIG 十进制 / 容器与函数 repr 未入——记债；
/// D259-6 起 FLT 走 u384 全量臂，仅极值窗口另走 MSG_TS_FLT_EXT）
const MSG_TS_UNSUP: &str = "原生运行时：A64 转字 暂不支持此类型（容器/函数——记债）";

/// D259-6：转字 FLT 的 A64 诚实边界二（u384 窗外——E = m×5^k 超 384 位：
/// 值 ≲1e-27（含全部次正规）或整值 ≳2^180；BigObj 通道随文转数全域批后置）
const MSG_TS_FLT_EXT: &str = "原生运行时：A64 转字 暂不支持极值浮点（BigObj 通道记债）";

/// D336 立、D338 改义：`文转数` 长数字精确路的**不变量闸**——十进制缩放迭代数
/// 或取整时的小数点位置越出结构上界（正常输入永不触发；触发即算法缺陷，宁 die 勿错值）。
/// D336 时此文为「有效数字过长（超过 19 位）」，D338 起 >19 位走精确路，不再明 die。
const MSG_TN_UNSUP: &str = "原生运行时：A64 文转数 的长数字缩放超限";
/// D336：十进制指数或结果超出 f64 域（VM「浮点超出范围」同文，D042 无 Infinity）。
const MSG_TN_OVF: &str = "原生运行时：浮点超出范围";

/// D257-2b／D316：尝试栈域（x86 TRY_CAP/TRY_REC 同律；A64 记录 5 字＝40 B——
/// {sp,x29,catch,depth,curinfo}；D316 起与 x86 同含 curinfo——接住恢复后
/// 走链/帧名仍指向正确 proto（否则 catch 后下一次 die 会报已死函数的帧））
pub const TRY_CAP_A64: u64 = 1024;
pub const TRY_REC_A64: u64 = 40;

// 静态串 sym 号（emit_tabs 内 add_static 注册序——逐一对齐）
const SY_NL: usize = 0;
const SY_TRUE: usize = 1;
const SY_FALSE: usize = 2;
const SY_NULL: usize = 3;
const SY_MSG_TYPE: usize = 4;
const SY_POP_EMPTY: usize = 5;
const SY_IXGET_ONLY: usize = 6;
const SY_IXGET_INT: usize = 7;
const SY_DKEY_GET: usize = 8;
const SY_IXSET_ONLY: usize = 9;
const SY_IXSET_INT: usize = 10;
const SY_IXSET_KEY: usize = 11;
const SY_DKEY_A: usize = 12;
const SY_IX_A: usize = 13;
const SY_IX_B: usize = 14;
const SY_IX_C: usize = 15;
const SY_T_NUM: usize = 16;
const SY_T_STR: usize = 17;
const SY_T_BOOL: usize = 18;
const SY_T_ARR: usize = 19;
const SY_T_DICT: usize = 20;
const SY_T_FN: usize = 21;
// 幕二续 C：迭代拒收四文案（die_static 直发——无类型名，x86 die_static 同形）
const SY_ITER_NUM: usize = 22;
const SY_ITER_BOOL: usize = 23;
const SY_ITER_NULL: usize = 24;
const SY_ITER_FN: usize = 25;
// 幕二续 D：内置分派文案（argc 族 die_static／类型族 die_typ——单源＝x86 常量）
const SY_BUILTIN_M4B: usize = 26;
const SY_LEN_ARGC: usize = 27;
const SY_LEN_TYPE: usize = 28;
const SY_PUSH_ARGC: usize = 29;
const SY_PUSH_TYPE: usize = 30;
const SY_POP_ARGC: usize = 31;
const SY_POP_TYPE: usize = 32;
const SY_EMPTY_ARGC: usize = 33;
const SY_EMPTY_TYPE: usize = 34;
// 幕二续 E：字符串内置文案
const SY_UP_ARGC: usize = 35;
const SY_UP_A: usize = 36;
const SY_LO_ARGC: usize = 37;
const SY_LO_A: usize = 38;
const SY_TM_ARGC: usize = 39;
const SY_TM_A: usize = 40;
const SY_SW_ARGC: usize = 41;
const SY_SW_A: usize = 42;
const SY_SW_B: usize = 43;
const SY_EW_ARGC: usize = 44;
const SY_EW_A: usize = 45;
const SY_EW_B: usize = 46;
// 幕二续 F1：文件系统写入面文案（单源＝x86 runtime.rs 常量）
const SY_WF_ARGC: usize = 47;
const SY_WF_NAME: usize = 48;
const SY_WF_CONT: usize = 49;
const SY_WF_FAIL: usize = 50;
const SY_PATH_NUL: usize = 51;
const SY_DELF_ARGC: usize = 52;
const SY_DELF_TYPE: usize = 53;
const SY_DELF_FAIL: usize = 54;
const SY_MKD_ARGC: usize = 55;
const SY_MKD_TYPE: usize = 56;
const SY_MKD_FAIL: usize = 57;
const SY_RMD_ARGC: usize = 58;
const SY_RMD_TYPE: usize = 59;
const SY_RMD_FAIL: usize = 60;
const SY_REN_ARGC: usize = 61;
const SY_REN_A: usize = 62;
const SY_REN_B: usize = 63;
const SY_REN_FAIL: usize = 64;

const SY_RF_ARGC: usize = 65;
const SY_RF_NAME: usize = 66;
const SY_RF_FAIL: usize = 67;
const SY_RF_UTF8: usize = 68;
const SY_RB_ARGC: usize = 69;
const SY_RB_NAME: usize = 70;
const SY_RB_FAIL: usize = 71;
const SY_LD_ARGC: usize = 72;
const SY_LD_TYPE: usize = 73;
const SY_LD_FAIL: usize = 74;
const SY_EX_ARGC: usize = 75;
const SY_EX_TYPE: usize = 76;
const SY_SD_ARGC: usize = 77;
const SY_SD_TYPE: usize = 78;
const SY_SF_ARGC: usize = 79;
const SY_SF_TYPE: usize = 80;
const SY_GC_ARGC: usize = 81;
const SY_GC_FAIL: usize = 82;
const SY_GC_UTF8: usize = 83;
const SY_FS_ARGC: usize = 84;
const SY_FS_TYPE: usize = 85;
const SY_FS_FAIL: usize = 86;
const SY_CD_ARGC: usize = 87;
const SY_CD_TYPE: usize = 88;
const SY_CD_FAIL: usize = 89;
const SY_IL_ARGC: usize = 90;
const SY_IL_TYPE: usize = 91;
const SY_RDLK_ARGC: usize = 92;
const SY_RDLK_TYPE: usize = 93;
const SY_RDLK_FAIL: usize = 94;
const SY_RDLK_UTF8: usize = 95;
const SY_RDBL_ARGC: usize = 96;
const SY_RDBL_TYPE: usize = 97;
const SY_WRBL_ARGC: usize = 98;
const SY_WRBL_TYPE: usize = 99;
const SY_XECL_ARGC: usize = 100;
const SY_XECL_TYPE: usize = 101;
// D246 流家族（x86 常量单源）
const SY_RL_ARGC: usize = 102;
const SY_RL_EOF: usize = 103;
const SY_RL_FAIL: usize = 104;
const SY_SI_ARGC: usize = 105;
const SY_SI_FAIL: usize = 106;
const SY_SI_UTF8: usize = 107;
// D247 环境读面（x86 常量单源）
const SY_EV_A: usize = 108;
const SY_EV_ARGC: usize = 109;
const SY_EV_TYPE: usize = 110;
const SY_EV_UTF8: usize = 111;
const SY_EL_ARGC: usize = 112;
// —— 幕二续 F3b1：出口（D213——文案单源＝x86 MSG_EXX_*／MSG_ENV_* 常量）——
const SY_EXX_ARGC: usize = 113;
const SY_EXX_TYPE: usize = 114;
const SY_EXX_ATYPE: usize = 115;
const SY_EXX_ETYP: usize = 116;
const SY_EXX_PTYP: usize = 117;
const SY_EXX_PITYP: usize = 118;
const SY_EXX_PITEM: usize = 119;
const SY_EXX_PNTYP: usize = 120;
const SY_EXX_PVTYP: usize = 121;
const SY_EXX_DTYPE: usize = 122;
const SY_EXX_DIR: usize = 123;
const SY_EXX_FAIL: usize = 124;
const SY_ENV_EMPTY: usize = 125;
const SY_ENV_NUL: usize = 126;
const SY_ENV_EQ: usize = 127;
// —— 幕二续 F3b2：运行（D196——文案单源＝x86 MSG_RUN_* 常量）——
const SY_RUN_ARGC: usize = 128;
const SY_RUN_TYPE: usize = 129;
const SY_RUN_ATYPE: usize = 130;
const SY_RUN_ETYP: usize = 131;
const SY_RUN_PTYP: usize = 132;
const SY_RUN_PITYP: usize = 133;
const SY_RUN_PITEM: usize = 134;
const SY_RUN_PNTYP: usize = 135;
const SY_RUN_PVTYP: usize = 136;
const SY_RUN_DTYPE: usize = 137;
const SY_RUN_DIR: usize = 138;
const SY_RUN_FAIL: usize = 139;
const SY_RUN_UTF8: usize = 140;
// D251：环境写面（D200 第 68/69 对——五条文案；类型族为前缀，die_typ 追加类型名）
const SY_SE_ARGC: usize = 141;
const SY_SE_NTYPE: usize = 142;
const SY_SE_VTYPE: usize = 143;
const SY_UE_ARGC: usize = 144;
const SY_UE_NTYPE: usize = 145;
// D257-2b：尝试栈溢出文案（x86 MSG_TRYSO 单源同字）
const SY_TRYSO: usize = 146;
// D257-6：诊断前缀（「原生运行时：」18B）——rt_die 接住路径剥离用（静符单源＝x86 PREFIX）
const SY_PREFIX: usize = 147;
// D257-3a 子批 1a：位与/位或 文案（x86 runtime.rs 常量单源同字；D058 取整契约）
const SY_BD_ARGC: usize = 148;
const SY_BD_BIG: usize = 149;
const SY_BD_INT: usize = 150;
const SY_IO_ARGC: usize = 151;
const SY_IO_BIG: usize = 152;
const SY_IO_INT: usize = 153;
// D257-3a 子批 1b：左移 文案（x86 常量单源同字）
const SY_SL_ARGC: usize = 154;
const SY_SL_BIG: usize = 155;
const SY_SL_INT: usize = 156;
const SY_SL_BITS: usize = 157;
const SY_SL_OVF: usize = 158;
// D257-3a 子批 2a：字符/转码（UTF-8 编解码对偶——x86 常量单源同字）
const SY_CH_ARGC: usize = 159;
const SY_CH_BIG: usize = 160;
const SY_CH_INT: usize = 161;
const SY_CH_RANGE: usize = 162;
const SY_OD_ARGC: usize = 163;
const SY_OD_STR: usize = 164;
const SY_OD_ONE: usize = 165;
// D257-3a 子批 2b：串算法族六臂文案（x86 常量单源同字；SY178＝A64 侧自有边界文案）
const SY_SEG_ARGC: usize = 166;
const SY_SEG_TYPE: usize = 167;
const SY_SEG_IDX: usize = 168;
const SY_SEG_BIG: usize = 169;
const SY_SEG_A: usize = 170;
const SY_SEG_MID: usize = 171;
const SY_SEG_B: usize = 172;
const SY_SEG_C: usize = 173;
const SY_HAS_ARGC: usize = 174;
const SY_HAS_TYPE: usize = 175;
const SY_HAS_KEY: usize = 176;
const SY_NULLEQ: usize = 177;
const SY_HAS_UNSUP: usize = 178;
const SY_FD_ARGC: usize = 179;
const SY_FD_A: usize = 180;
const SY_FD_B: usize = 181;
const SY_SP_ARGC: usize = 182;
const SY_SP_A: usize = 183;
const SY_SP_B: usize = 184;
const SY_SP_EMPTY: usize = 185;
const SY_RP_ARGC: usize = 186;
const SY_RP_A: usize = 187;
const SY_RP_B: usize = 188;
const SY_RP_C: usize = 189;
const SY_RP_EMPTY: usize = 190;
const SY_JN_ARGC: usize = 191;
const SY_JN_A: usize = 192;
const SY_JN_B: usize = 193;
const SY_JN_E: usize = 194;
const SY_TYPE_ARGC: usize = 195;
const SY_AR_ARGC: usize = 196;
// D257-3a 子批 2c-2：警告文案与定形输出片段（x86 常量单源同字）
const SY_WN_ARGC: usize = 197;
const SY_WN_A: usize = 198;
const SY_WN_B: usize = 199;
const SY_W_PRE: usize = 200;
const SY_LINE_PRE: usize = 201;
const SY_LINE_SUF: usize = 202;
// D257-3a 子批 2c-3：写字节文案（x86 常量单源同字）
const SY_WB_ARGC: usize = 203;
const SY_WB_NAME: usize = 204;
const SY_WB_CONT: usize = 205;
const SY_WB_BYTE: usize = 206;
const SY_WB_FAIL: usize = 207;
// D257-3a 子批 2c-4：断言文案（x86 常量单源同字）
const SY_AS_ARGC_LO: usize = 208;
const SY_AS_ARGC_HI: usize = 209;
const SY_AS_COND: usize = 210;
const SY_AS_MSGT: usize = 211;
const SY_AS_PLAIN: usize = 212;
const SY_AS_A: usize = 213;
// D257-3a-2e：位族补全（位异或/位反/右移——四源自举并集普查缺口）
const SY_XO_ARGC: usize = 214;
const SY_XO_BIG: usize = 215;
const SY_XO_INT: usize = 216;
const SY_NT_ARGC: usize = 217;
const SY_NT_BIG: usize = 218;
const SY_NT_INT: usize = 219;
const SY_SR_ARGC: usize = 220;
const SY_SR_BIG: usize = 221;
const SY_SR_INT: usize = 222;
const SY_SR_BITS: usize = 223;
// D257-3a-2f：转字（自举必需面 INT/STR/BOOL/NULL；余类显式记债）
const SY_TS_ARGC: usize = 224;
const SY_TS_UNSUP: usize = 225;
// D257-3a-2g：文转数（扫描器＋BigObj＋Clinger 快路；域外显式记债）
const SY_TN_ARGC: usize = 226;
const SY_TN_A: usize = 227;
const SY_TN_BAD: usize = 228;
const SY_TN_UNSUP: usize = 229;
// D259-6：转字 FLT 全量臂（u384 通道——极值窗口明 die 记债；P5/P10 幂表入池）
const SY_TS_FLT_EXT: usize = 230;
const SY_P5TAB: usize = 231;
const SY_P10TAB: usize = 232;
const SY_FLT_NINF: usize = 233;
const SY_FLT_INF: usize = 234;
const SY_FLT_NAN: usize = 235;
const SY_FLT_ZERO: usize = 236;
const SY_FLT_INTERNAL: usize = 237;
// D260-1a：rt_write 诊断尾（一次性裸写——自身失败仍静默 127）
const SY_RW_ERR_PRE: usize = 238;
const SY_RW_ERR_SUF: usize = 239;
// D268：打印 repr 头尾（函数名/内置名）——尾插，既有号零位移
const SY_FNPFX: usize = 240;
const SY_FNSFX: usize = 241;
const SY_BUILTIN: usize = 242;
// D283：数值/时钟/写错流 文案（x86 常量单源；尾插不扰动既有 SY 号与 slug 起）
const SY_VAL_ARGC: usize = 243;
const SY_VAL_TYPE: usize = 244;
const SY_VAL_DIGIT: usize = 245;
const SY_CK_ARGC: usize = 246;
const SY_WS_ARGC: usize = 247;
const SY_WS_TYPE: usize = 248;
// D284：拆行/修改时间 文案
const SY_LINES_ARGC: usize = 249;
const SY_LINES_TYPE: usize = 250;
const SY_MT_ARGC: usize = 251;
const SY_MT_TYPE: usize = 252;
const SY_MT_FAIL: usize = 253;
// D285：引/设种子/随机 文案
const SY_QUOTE_ARGC: usize = 254;
const SY_QUOTE_TYPE: usize = 255;
const SY_SEED_ARGC: usize = 256;
const SY_SEED_TYPE: usize = 257;
const SY_RND_ARGC: usize = 258;
const SY_RND_LO: usize = 259;
const SY_RND_HI: usize = 260;
const SY_RND_RANGE: usize = 261;
const SY_RND_SPAN: usize = 262;
// D286：取整 文案（x86 MSG_RN_* 单源）
const SY_RN_ARGC: usize = 263;
const SY_RN_TYPE: usize = 264;
// D287：保留 文案（x86 MSG_KE_* 单源）
const SY_KE_ARGC: usize = 265;
const SY_KE_NTYPE: usize = 266;
const SY_KE_NDOM: usize = 267;
const SY_KE_TYPE: usize = 268;
// D288：断言等 文案（x86 MSG_AE_*/AE_* 单源）＋A64 边界/深等文案（尾插）
const SY_AE_ARGC_LO: usize = 269;
const SY_AE_ARGC_HI: usize = 270;
const SY_AE_MSGT: usize = 271;
const SY_AE_A: usize = 272;
const SY_AE_MID: usize = 273;
const SY_AE_SEMI: usize = 274;
const SY_AE_BIGFLT: usize = 275;
const SY_DEEPCYCLE: usize = 276;
// D289：排序 文案与比较 die 族（x86 MSG_ST_*/MSG_*_CMP/PAIR_CMP_*/S_AND 单源）
const SY_ST_ARGC: usize = 277;
const SY_ST_ARGC3: usize = 278;
const SY_ST_A: usize = 279;
const SY_ST_KEY: usize = 280;
const SY_ARR_CMP: usize = 281;
const SY_DICT_CMP: usize = 282;
const SY_BOOLEQ: usize = 283;
const SY_PAIR_A: usize = 284;
const SY_PAIR_B: usize = 285;
const SY_AND: usize = 286;
const SY_DEEP: usize = 287;
const SY_CALL_T: usize = 288;
// D316：调用栈块静态片段（x86 runtime.rs TRACE_* 逐字同源——D208 三端同文）
const SY_TRACE_HEAD: usize = 289;
const SY_TRACE_PRE: usize = 290;
const SY_TRACE_MID: usize = 291;
const SY_TRACE_SUF: usize = 292;
const SY_TRACE_OMIT_PRE: usize = 293;
const SY_TRACE_OMIT_SUF: usize = 294;
const SY_TRACE_NAME_MAIN: usize = 295;
const SY_TRACE_NAME_ANON: usize = 296;
/// **D322**：OOM 静态串（x86 `MSG_OOM` 同字节；`L_BUMP` 越限与 brk 失败共用）
const SY_OOM: usize = 297;
/// D336：`文转数` 溢出文案（x86 `MSG_TN_OVF` 同字节）
const SY_TN_OVF: usize = 298;
/// D336：`文转数` 的 10^p 表（`tntab::POW10` 685×16 B 二进制入池）
const SY_TN_POW10: usize = 299;
/// D338：长数字精确路的「十进制指数→二进制移位量」 cheatsheet（Go `powtab` 同表，
/// 9 字节：dp∈1..8 时一次移位即把小数点拉到 0 附近，免逐位试移）。
const SY_TN_PTAB: usize = 300;
const SY_RUN_ITYP: usize = 301;
const SY_DEEP_A2: usize = 302;
const SY_DEEP_B2: usize = 303;
const SY_DEEP_C2: usize = 304;
const SY_QM2: usize = 305;
const DEEP_A_DYN: &str = "原生运行时：递归过深（栈 ";
const DEEP_B_DYN: &str = " 层，顶层 ";
const DEEP_C_DYN: &str = "）";
/// D338：`powtab` 字节（与 `自举/cgen.tsnow` SY300 逐字节同）
const TN_PTAB: [u8; 9] = [1, 3, 6, 9, 13, 16, 19, 23, 26];

/// 换行字节（非语言面——全后端同字；语言面文案一律自 x86 runtime.rs 常量）
const NL_BYTES: &[u8] = b"\n";

/// rt 标签字下标表（链接器回填程序内 bl 的锚）
pub struct RtTabs {
    /// MAIN 标签（＝静态区尾——用户区首字；幕三链接器/围栏的程序基位）
    pub main: usize,
    pub exit: usize,
    pub print: usize,
    pub bump: usize,
    pub memcpy: usize,
    pub strnew: usize,
    pub streq: usize,
    pub strcat: usize,
    pub cpcount: usize,
    pub cpstep: usize,
    pub write: usize,
    pub inttobuf: usize,
    pub printint: usize,
    pub printval: usize,
    pub arrnew: usize,
    pub arrpush: usize,
    pub arrpop: usize,
    pub die: usize,
    pub dietyp: usize,
    pub dieix: usize,
    pub diedkey: usize,
    pub indexget: usize,
    pub indexset: usize,
    pub dictset: usize,
    pub dictnew: usize,
    pub iternew: usize,
    pub iternext: usize,
    pub builtin: usize,
    /// D257-2b：尝试族（TryPush/TryPop——bg_throw 走 Sel 侧 big lib，不在此表）
    pub trypush: usize,
    pub trypop: usize,
    /// D257-6：字符串码点序比较（文字比大小——曾挂账；x86 rt_strcmp 同判）
    pub strcmp: usize,
    /// D277：跳过诊断头读取的 die 入口（动态消息例程已装码）
    pub die_keep: usize,
    pub die_deep: usize,
    /// D290：深等入口（x0/x1=两容器 Val* → x0=0/1——选择器 `==` 容器臂调用；
    /// 与断言等 46 同一 L_DEEQ，单一事实源）
    pub deeq: usize,
    /// D301：BIG×FLT 精确混合序（x0=BigObj*、x1=f64 位形 → x0=−1/0/1——
    /// 选择器 `==`/`<` 混合臂调用；与排序 L_STC 同一 L_STC_BFF，单一事实源）
    pub bff: usize,
    /// D304：浮点服务跳板 b 指令的字下标（完整映像改指选择器 bg_flt_to_buf）
    pub flt_svc_jump: usize,
    /// **D316**：L_RTCALL 的 `blr` 之后一字的字下标——调用栈走链分类的
    /// 「昙雪帧」第二派发站点（sort 键回调等同语言函数经此进入）
    pub rtcall_ret: usize,
    /// D277：56 个 slug 字串的运行时址（Sel 侧诊断头回填用）
    pub slug_addrs: Vec<u64>,
    /// D277：56 个 slug 的字节长（与 slug_addrs 同序）
    pub slug_lens: Vec<usize>,
}

/// 发射运行时（_start 首字＝映像入口；MAIN 标签回填到静态区尾——
/// 程序体紧随其后即被调用）。返回标签下标供程序侧链接。
pub fn emit_tabs(lay: &A64Layout) -> (Vec<u32>, RtTabs) {
    let mut a = Asm::with_labels(N_LABELS);
    #[allow(clippy::needless_late_init)] // 在 L_RTCALL 发射点才可求值
    let rtcall_ret: usize;
    // ---- 静态串区注册（先于代码——sym 号恒定；字面值单源＝x86 常量）----
    let s_nl = a.add_static(NL_BYTES);
    assert_eq!(s_nl, SY_NL, "静态 sym 序错位");
    assert_eq!(a.add_static(S_TRUE.as_bytes()), SY_TRUE);
    assert_eq!(a.add_static(S_FALSE.as_bytes()), SY_FALSE);
    assert_eq!(a.add_static(S_NULL.as_bytes()), SY_NULL);
    assert_eq!(a.add_static(MSG_TYPE.as_bytes()), SY_MSG_TYPE);
    assert_eq!(a.add_static(MSG_POP_EMPTY.as_bytes()), SY_POP_EMPTY);
    assert_eq!(a.add_static(MSG_IXGET_ONLY.as_bytes()), SY_IXGET_ONLY);
    assert_eq!(a.add_static(MSG_IXGET_INT.as_bytes()), SY_IXGET_INT);
    assert_eq!(a.add_static(MSG_DKEY_GET.as_bytes()), SY_DKEY_GET);
    assert_eq!(a.add_static(MSG_IXSET_ONLY.as_bytes()), SY_IXSET_ONLY);
    assert_eq!(a.add_static(MSG_IXSET_INT.as_bytes()), SY_IXSET_INT);
    assert_eq!(a.add_static(MSG_IXSET_KEY.as_bytes()), SY_IXSET_KEY);
    assert_eq!(a.add_static(DKEY_A.as_bytes()), SY_DKEY_A);
    assert_eq!(a.add_static(IX_A.as_bytes()), SY_IX_A);
    assert_eq!(a.add_static(IX_B.as_bytes()), SY_IX_B);
    assert_eq!(a.add_static(IX_C.as_bytes()), SY_IX_C);
    assert_eq!(a.add_static(S_T_NUM.as_bytes()), SY_T_NUM);
    assert_eq!(a.add_static(S_T_STR.as_bytes()), SY_T_STR);
    assert_eq!(a.add_static(S_T_BOOL.as_bytes()), SY_T_BOOL);
    assert_eq!(a.add_static(S_T_ARR.as_bytes()), SY_T_ARR);
    assert_eq!(a.add_static(S_T_DICT.as_bytes()), SY_T_DICT);
    assert_eq!(a.add_static(S_T_FN.as_bytes()), SY_T_FN);
    assert_eq!(a.add_static(MSG_ITER_NUM.as_bytes()), SY_ITER_NUM);
    assert_eq!(a.add_static(MSG_ITER_BOOL.as_bytes()), SY_ITER_BOOL);
    assert_eq!(a.add_static(MSG_ITER_NULL.as_bytes()), SY_ITER_NULL);
    assert_eq!(a.add_static(MSG_ITER_FN.as_bytes()), SY_ITER_FN);
    assert_eq!(a.add_static(MSG_BUILTIN_M4B.as_bytes()), SY_BUILTIN_M4B);
    assert_eq!(a.add_static(MSG_LEN_ARGC.as_bytes()), SY_LEN_ARGC);
    assert_eq!(a.add_static(MSG_LEN_TYPE.as_bytes()), SY_LEN_TYPE);
    assert_eq!(a.add_static(MSG_PUSH_ARGC.as_bytes()), SY_PUSH_ARGC);
    assert_eq!(a.add_static(MSG_PUSH_TYPE.as_bytes()), SY_PUSH_TYPE);
    assert_eq!(a.add_static(MSG_POP_ARGC.as_bytes()), SY_POP_ARGC);
    assert_eq!(a.add_static(MSG_POP_TYPE.as_bytes()), SY_POP_TYPE);
    assert_eq!(a.add_static(MSG_EMPTY_ARGC.as_bytes()), SY_EMPTY_ARGC);
    assert_eq!(a.add_static(MSG_EMPTY_TYPE.as_bytes()), SY_EMPTY_TYPE);
    assert_eq!(a.add_static(MSG_UP_ARGC.as_bytes()), SY_UP_ARGC);
    assert_eq!(a.add_static(MSG_UP_A.as_bytes()), SY_UP_A);
    assert_eq!(a.add_static(MSG_LO_ARGC.as_bytes()), SY_LO_ARGC);
    assert_eq!(a.add_static(MSG_LO_A.as_bytes()), SY_LO_A);
    assert_eq!(a.add_static(MSG_TM_ARGC.as_bytes()), SY_TM_ARGC);
    assert_eq!(a.add_static(MSG_TM_A.as_bytes()), SY_TM_A);
    assert_eq!(a.add_static(MSG_SW_ARGC.as_bytes()), SY_SW_ARGC);
    assert_eq!(a.add_static(MSG_SW_A.as_bytes()), SY_SW_A);
    assert_eq!(a.add_static(MSG_SW_B.as_bytes()), SY_SW_B);
    assert_eq!(a.add_static(MSG_EW_ARGC.as_bytes()), SY_EW_ARGC);
    assert_eq!(a.add_static(MSG_EW_A.as_bytes()), SY_EW_A);
    assert_eq!(a.add_static(MSG_EW_B.as_bytes()), SY_EW_B);
    // 幕二续 F1：文件系统写入面静态串
    assert_eq!(a.add_static(MSG_WF_ARGC.as_bytes()), SY_WF_ARGC);
    assert_eq!(a.add_static(MSG_WF_NAME.as_bytes()), SY_WF_NAME);
    assert_eq!(a.add_static(MSG_WF_CONT.as_bytes()), SY_WF_CONT);
    assert_eq!(a.add_static(MSG_WF_FAIL.as_bytes()), SY_WF_FAIL);
    assert_eq!(a.add_static(MSG_PATH_NUL.as_bytes()), SY_PATH_NUL);
    assert_eq!(a.add_static(MSG_DELF_ARGC.as_bytes()), SY_DELF_ARGC);
    assert_eq!(a.add_static(MSG_DELF_TYPE.as_bytes()), SY_DELF_TYPE);
    assert_eq!(a.add_static(MSG_DELF_FAIL.as_bytes()), SY_DELF_FAIL);
    assert_eq!(a.add_static(MSG_MKD_ARGC.as_bytes()), SY_MKD_ARGC);
    assert_eq!(a.add_static(MSG_MKD_TYPE.as_bytes()), SY_MKD_TYPE);
    assert_eq!(a.add_static(MSG_MKD_FAIL.as_bytes()), SY_MKD_FAIL);
    assert_eq!(a.add_static(MSG_RMD_ARGC.as_bytes()), SY_RMD_ARGC);
    assert_eq!(a.add_static(MSG_RMD_TYPE.as_bytes()), SY_RMD_TYPE);
    assert_eq!(a.add_static(MSG_RMD_FAIL.as_bytes()), SY_RMD_FAIL);
    assert_eq!(a.add_static(MSG_REN_ARGC.as_bytes()), SY_REN_ARGC);
    assert_eq!(a.add_static(MSG_REN_A.as_bytes()), SY_REN_A);
    assert_eq!(a.add_static(MSG_REN_B.as_bytes()), SY_REN_B);
    assert_eq!(a.add_static(MSG_REN_FAIL.as_bytes()), SY_REN_FAIL);
    assert_eq!(a.add_static(MSG_RF_ARGC.as_bytes()), SY_RF_ARGC);
    assert_eq!(a.add_static(MSG_RF_NAME.as_bytes()), SY_RF_NAME);
    assert_eq!(a.add_static(MSG_RF_FAIL.as_bytes()), SY_RF_FAIL);
    assert_eq!(a.add_static(MSG_RF_UTF8.as_bytes()), SY_RF_UTF8);
    assert_eq!(a.add_static(MSG_RB_ARGC.as_bytes()), SY_RB_ARGC);
    assert_eq!(a.add_static(MSG_RB_NAME.as_bytes()), SY_RB_NAME);
    assert_eq!(a.add_static(MSG_RB_FAIL.as_bytes()), SY_RB_FAIL);
    assert_eq!(a.add_static(MSG_LD_ARGC.as_bytes()), SY_LD_ARGC);
    assert_eq!(a.add_static(MSG_LD_TYPE.as_bytes()), SY_LD_TYPE);
    assert_eq!(a.add_static(MSG_LD_FAIL.as_bytes()), SY_LD_FAIL);
    assert_eq!(a.add_static(MSG_EX_ARGC.as_bytes()), SY_EX_ARGC);
    assert_eq!(a.add_static(MSG_EX_TYPE.as_bytes()), SY_EX_TYPE);
    assert_eq!(a.add_static(MSG_SD_ARGC.as_bytes()), SY_SD_ARGC);
    assert_eq!(a.add_static(MSG_SD_TYPE.as_bytes()), SY_SD_TYPE);
    assert_eq!(a.add_static(MSG_SF_ARGC.as_bytes()), SY_SF_ARGC);
    assert_eq!(a.add_static(MSG_SF_TYPE.as_bytes()), SY_SF_TYPE);
    assert_eq!(a.add_static(MSG_GC_ARGC.as_bytes()), SY_GC_ARGC);
    assert_eq!(a.add_static(MSG_GC_FAIL.as_bytes()), SY_GC_FAIL);
    assert_eq!(a.add_static(MSG_GC_UTF8.as_bytes()), SY_GC_UTF8);
    assert_eq!(a.add_static(MSG_FS_ARGC.as_bytes()), SY_FS_ARGC);
    assert_eq!(a.add_static(MSG_FS_TYPE.as_bytes()), SY_FS_TYPE);
    assert_eq!(a.add_static(MSG_FS_FAIL.as_bytes()), SY_FS_FAIL);
    assert_eq!(a.add_static(MSG_CD_ARGC.as_bytes()), SY_CD_ARGC);
    assert_eq!(a.add_static(MSG_CD_TYPE.as_bytes()), SY_CD_TYPE);
    assert_eq!(a.add_static(MSG_CD_FAIL.as_bytes()), SY_CD_FAIL);
    assert_eq!(a.add_static(MSG_IL_ARGC.as_bytes()), SY_IL_ARGC);
    assert_eq!(a.add_static(MSG_IL_TYPE.as_bytes()), SY_IL_TYPE);
    assert_eq!(a.add_static(MSG_RDLK_ARGC.as_bytes()), SY_RDLK_ARGC);
    assert_eq!(a.add_static(MSG_RDLK_TYPE.as_bytes()), SY_RDLK_TYPE);
    assert_eq!(a.add_static(MSG_RDLK_FAIL.as_bytes()), SY_RDLK_FAIL);
    assert_eq!(a.add_static(MSG_RDLK_UTF8.as_bytes()), SY_RDLK_UTF8);
    assert_eq!(a.add_static(MSG_RDBL_ARGC.as_bytes()), SY_RDBL_ARGC);
    assert_eq!(a.add_static(MSG_RDBL_TYPE.as_bytes()), SY_RDBL_TYPE);
    assert_eq!(a.add_static(MSG_WRBL_ARGC.as_bytes()), SY_WRBL_ARGC);
    assert_eq!(a.add_static(MSG_WRBL_TYPE.as_bytes()), SY_WRBL_TYPE);
    assert_eq!(a.add_static(MSG_XECL_ARGC.as_bytes()), SY_XECL_ARGC);
    assert_eq!(a.add_static(MSG_XECL_TYPE.as_bytes()), SY_XECL_TYPE);
    assert_eq!(a.add_static(MSG_RL_ARGC.as_bytes()), SY_RL_ARGC);
    assert_eq!(a.add_static(MSG_RL_EOF.as_bytes()), SY_RL_EOF);
    assert_eq!(a.add_static(MSG_RL_FAIL.as_bytes()), SY_RL_FAIL);
    assert_eq!(a.add_static(MSG_STDIN_ARGC.as_bytes()), SY_SI_ARGC);
    assert_eq!(a.add_static(MSG_STDIN_FAIL.as_bytes()), SY_SI_FAIL);
    assert_eq!(a.add_static(MSG_SI_UTF8.as_bytes()), SY_SI_UTF8);
    assert_eq!(a.add_static(EV_A.as_bytes()), SY_EV_A);
    assert_eq!(a.add_static(MSG_EV_ARGC.as_bytes()), SY_EV_ARGC);
    assert_eq!(a.add_static(MSG_EV_TYPE.as_bytes()), SY_EV_TYPE);
    assert_eq!(a.add_static(MSG_EV_UTF8.as_bytes()), SY_EV_UTF8);
    assert_eq!(a.add_static(MSG_EL_ARGC.as_bytes()), SY_EL_ARGC);
    // —— 幕二续 F3b1：出口（D213）——
    assert_eq!(a.add_static(MSG_EXX_ARGC.as_bytes()), SY_EXX_ARGC);
    assert_eq!(a.add_static(MSG_EXX_TYPE.as_bytes()), SY_EXX_TYPE);
    assert_eq!(a.add_static(MSG_EXX_ATYPE.as_bytes()), SY_EXX_ATYPE);
    assert_eq!(a.add_static(MSG_EXX_ETYP.as_bytes()), SY_EXX_ETYP);
    assert_eq!(a.add_static(MSG_EXX_PTYP.as_bytes()), SY_EXX_PTYP);
    assert_eq!(a.add_static(MSG_EXX_PITYP.as_bytes()), SY_EXX_PITYP);
    assert_eq!(a.add_static(MSG_EXX_PITEM.as_bytes()), SY_EXX_PITEM);
    assert_eq!(a.add_static(MSG_EXX_PNTYP.as_bytes()), SY_EXX_PNTYP);
    assert_eq!(a.add_static(MSG_EXX_PVTYP.as_bytes()), SY_EXX_PVTYP);
    assert_eq!(a.add_static(MSG_EXX_DTYPE.as_bytes()), SY_EXX_DTYPE);
    assert_eq!(a.add_static(MSG_EXX_DIR.as_bytes()), SY_EXX_DIR);
    assert_eq!(a.add_static(MSG_EXX_FAIL.as_bytes()), SY_EXX_FAIL);
    assert_eq!(a.add_static(MSG_ENV_EMPTY.as_bytes()), SY_ENV_EMPTY);
    assert_eq!(a.add_static(MSG_ENV_NUL.as_bytes()), SY_ENV_NUL);
    assert_eq!(a.add_static(MSG_ENV_EQ.as_bytes()), SY_ENV_EQ);
    // —— 幕二续 F3b2：运行（D196）——
    assert_eq!(a.add_static(MSG_RUN_ARGC.as_bytes()), SY_RUN_ARGC);
    assert_eq!(a.add_static(MSG_RUN_TYPE.as_bytes()), SY_RUN_TYPE);
    assert_eq!(a.add_static(MSG_RUN_ATYPE.as_bytes()), SY_RUN_ATYPE);
    assert_eq!(a.add_static(MSG_RUN_ETYP.as_bytes()), SY_RUN_ETYP);
    assert_eq!(a.add_static(MSG_RUN_PTYP.as_bytes()), SY_RUN_PTYP);
    assert_eq!(a.add_static(MSG_RUN_PITYP.as_bytes()), SY_RUN_PITYP);
    assert_eq!(a.add_static(MSG_RUN_PITEM.as_bytes()), SY_RUN_PITEM);
    assert_eq!(a.add_static(MSG_RUN_PNTYP.as_bytes()), SY_RUN_PNTYP);
    assert_eq!(a.add_static(MSG_RUN_PVTYP.as_bytes()), SY_RUN_PVTYP);
    assert_eq!(a.add_static(MSG_RUN_DTYPE.as_bytes()), SY_RUN_DTYPE);
    assert_eq!(a.add_static(MSG_RUN_DIR.as_bytes()), SY_RUN_DIR);
    assert_eq!(a.add_static(MSG_RUN_FAIL.as_bytes()), SY_RUN_FAIL);
    assert_eq!(a.add_static(MSG_RUN_UTF8.as_bytes()), SY_RUN_UTF8);
    // —— D251：环境写面（设/删）——
    assert_eq!(a.add_static(MSG_SE_ARGC.as_bytes()), SY_SE_ARGC);
    assert_eq!(a.add_static(MSG_SE_NTYPE.as_bytes()), SY_SE_NTYPE);
    assert_eq!(a.add_static(MSG_SE_VTYPE.as_bytes()), SY_SE_VTYPE);
    assert_eq!(a.add_static(MSG_UE_ARGC.as_bytes()), SY_UE_ARGC);
    assert_eq!(a.add_static(MSG_UE_NTYPE.as_bytes()), SY_UE_NTYPE);
    assert_eq!(a.add_static(MSG_TRYSO.as_bytes()), SY_TRYSO);
    assert_eq!(a.add_static(PREFIX.as_bytes()), SY_PREFIX);
    // —— D257-3a 子批 1a：位与/位或（顺序即 sym 号——追加不动既有）——
    assert_eq!(a.add_static(MSG_BD_ARGC.as_bytes()), SY_BD_ARGC);
    assert_eq!(a.add_static(MSG_BD_BIG.as_bytes()), SY_BD_BIG);
    assert_eq!(a.add_static(MSG_BD_INT.as_bytes()), SY_BD_INT);
    assert_eq!(a.add_static(MSG_IO_ARGC.as_bytes()), SY_IO_ARGC);
    assert_eq!(a.add_static(MSG_IO_BIG.as_bytes()), SY_IO_BIG);
    assert_eq!(a.add_static(MSG_IO_INT.as_bytes()), SY_IO_INT);
    // —— D257-3a 子批 1b：左移 ——
    assert_eq!(a.add_static(MSG_SL_ARGC.as_bytes()), SY_SL_ARGC);
    assert_eq!(a.add_static(MSG_SL_BIG.as_bytes()), SY_SL_BIG);
    assert_eq!(a.add_static(MSG_SL_INT.as_bytes()), SY_SL_INT);
    assert_eq!(a.add_static(MSG_SL_BITS.as_bytes()), SY_SL_BITS);
    assert_eq!(a.add_static(MSG_SL_OVF.as_bytes()), SY_SL_OVF);
    // —— D257-3a 子批 2a：字符/转码 ——
    assert_eq!(a.add_static(MSG_CH_ARGC.as_bytes()), SY_CH_ARGC);
    assert_eq!(a.add_static(MSG_CH_BIG.as_bytes()), SY_CH_BIG);
    assert_eq!(a.add_static(MSG_CH_INT.as_bytes()), SY_CH_INT);
    assert_eq!(a.add_static(MSG_CH_RANGE.as_bytes()), SY_CH_RANGE);
    assert_eq!(a.add_static(MSG_OD_ARGC.as_bytes()), SY_OD_ARGC);
    assert_eq!(a.add_static(MSG_OD_STR.as_bytes()), SY_OD_STR);
    assert_eq!(a.add_static(MSG_OD_ONE.as_bytes()), SY_OD_ONE);
    assert_eq!(a.add_static(MSG_SEG_ARGC.as_bytes()), SY_SEG_ARGC);
    assert_eq!(a.add_static(MSG_SEG_TYPE.as_bytes()), SY_SEG_TYPE);
    assert_eq!(a.add_static(MSG_SEG_IDX.as_bytes()), SY_SEG_IDX);
    assert_eq!(a.add_static(MSG_SEG_BIG.as_bytes()), SY_SEG_BIG);
    assert_eq!(a.add_static(SEG_A.as_bytes()), SY_SEG_A);
    assert_eq!(a.add_static(SEG_MID.as_bytes()), SY_SEG_MID);
    assert_eq!(a.add_static(SEG_B.as_bytes()), SY_SEG_B);
    assert_eq!(a.add_static(SEG_C.as_bytes()), SY_SEG_C);
    assert_eq!(a.add_static(MSG_HAS_ARGC.as_bytes()), SY_HAS_ARGC);
    assert_eq!(a.add_static(MSG_HAS_TYPE.as_bytes()), SY_HAS_TYPE);
    assert_eq!(a.add_static(MSG_HAS_KEY.as_bytes()), SY_HAS_KEY);
    assert_eq!(a.add_static(MSG_NULLEQ.as_bytes()), SY_NULLEQ);
    assert_eq!(a.add_static(MSG_HAS_UNSUP), SY_HAS_UNSUP);
    assert_eq!(a.add_static(MSG_FD_ARGC.as_bytes()), SY_FD_ARGC);
    assert_eq!(a.add_static(MSG_FD_A.as_bytes()), SY_FD_A);
    assert_eq!(a.add_static(MSG_FD_B.as_bytes()), SY_FD_B);
    assert_eq!(a.add_static(MSG_SP_ARGC.as_bytes()), SY_SP_ARGC);
    assert_eq!(a.add_static(MSG_SP_A.as_bytes()), SY_SP_A);
    assert_eq!(a.add_static(MSG_SP_B.as_bytes()), SY_SP_B);
    assert_eq!(a.add_static(MSG_SP_EMPTY.as_bytes()), SY_SP_EMPTY);
    assert_eq!(a.add_static(MSG_RP_ARGC.as_bytes()), SY_RP_ARGC);
    assert_eq!(a.add_static(MSG_RP_A.as_bytes()), SY_RP_A);
    assert_eq!(a.add_static(MSG_RP_B.as_bytes()), SY_RP_B);
    assert_eq!(a.add_static(MSG_RP_C.as_bytes()), SY_RP_C);
    assert_eq!(a.add_static(MSG_RP_EMPTY.as_bytes()), SY_RP_EMPTY);
    assert_eq!(a.add_static(MSG_JN_ARGC.as_bytes()), SY_JN_ARGC);
    assert_eq!(a.add_static(MSG_JN_A.as_bytes()), SY_JN_A);
    assert_eq!(a.add_static(MSG_JN_B.as_bytes()), SY_JN_B);
    assert_eq!(a.add_static(MSG_JN_E.as_bytes()), SY_JN_E);
    // —— D257-3a 子批 2c-1：类型/参数表 ——
    assert_eq!(a.add_static(MSG_TYPE_ARGC.as_bytes()), SY_TYPE_ARGC);
    assert_eq!(a.add_static(MSG_AR_ARGC.as_bytes()), SY_AR_ARGC);
    // —— D257-3a 子批 2c-2：警告 ——
    assert_eq!(a.add_static(MSG_WN_ARGC.as_bytes()), SY_WN_ARGC);
    assert_eq!(a.add_static(MSG_WN_A.as_bytes()), SY_WN_A);
    assert_eq!(a.add_static(MSG_WN_B.as_bytes()), SY_WN_B);
    assert_eq!(a.add_static(W_PRE.as_bytes()), SY_W_PRE);
    assert_eq!(a.add_static(S_LINE_PRE.as_bytes()), SY_LINE_PRE);
    assert_eq!(a.add_static(S_LINE_SUF.as_bytes()), SY_LINE_SUF);
    // —— D257-3a 子批 2c-3：写字节 ——
    assert_eq!(a.add_static(MSG_WB_ARGC.as_bytes()), SY_WB_ARGC);
    assert_eq!(a.add_static(MSG_WB_NAME.as_bytes()), SY_WB_NAME);
    assert_eq!(a.add_static(MSG_WB_CONT.as_bytes()), SY_WB_CONT);
    assert_eq!(a.add_static(MSG_WB_BYTE.as_bytes()), SY_WB_BYTE);
    assert_eq!(a.add_static(MSG_WB_FAIL.as_bytes()), SY_WB_FAIL);
    // —— D257-3a 子批 2c-4：断言 ——
    assert_eq!(a.add_static(MSG_AS_ARGC_LO.as_bytes()), SY_AS_ARGC_LO);
    assert_eq!(a.add_static(MSG_AS_ARGC_HI.as_bytes()), SY_AS_ARGC_HI);
    assert_eq!(a.add_static(MSG_AS_COND.as_bytes()), SY_AS_COND);
    assert_eq!(a.add_static(MSG_AS_MSGT.as_bytes()), SY_AS_MSGT);
    assert_eq!(a.add_static(MSG_AS_PLAIN.as_bytes()), SY_AS_PLAIN);
    assert_eq!(a.add_static(AS_A.as_bytes()), SY_AS_A);
    // —— D257-3a-2e：位族补全（四源并集缺口——右移/位反；位异或 补全面）——
    assert_eq!(a.add_static(MSG_XO_ARGC.as_bytes()), SY_XO_ARGC);
    assert_eq!(a.add_static(MSG_XO_BIG.as_bytes()), SY_XO_BIG);
    assert_eq!(a.add_static(MSG_XO_INT.as_bytes()), SY_XO_INT);
    assert_eq!(a.add_static(MSG_NT_ARGC.as_bytes()), SY_NT_ARGC);
    assert_eq!(a.add_static(MSG_NT_BIG.as_bytes()), SY_NT_BIG);
    assert_eq!(a.add_static(MSG_NT_INT.as_bytes()), SY_NT_INT);
    assert_eq!(a.add_static(MSG_SR_ARGC.as_bytes()), SY_SR_ARGC);
    assert_eq!(a.add_static(MSG_SR_BIG.as_bytes()), SY_SR_BIG);
    assert_eq!(a.add_static(MSG_SR_INT.as_bytes()), SY_SR_INT);
    assert_eq!(a.add_static(MSG_SR_BITS.as_bytes()), SY_SR_BITS);
    // —— D257-3a-2f：转字 ——
    assert_eq!(a.add_static(MSG_TOSTR_ARGC.as_bytes()), SY_TS_ARGC);
    assert_eq!(a.add_static(MSG_TS_UNSUP.as_bytes()), SY_TS_UNSUP);
    // —— D257-3a-2g：文转数 ——
    assert_eq!(a.add_static(MSG_TN_ARGC.as_bytes()), SY_TN_ARGC);
    assert_eq!(a.add_static(MSG_TN_A.as_bytes()), SY_TN_A);
    assert_eq!(a.add_static(MSG_TN_BAD.as_bytes()), SY_TN_BAD);
    assert_eq!(a.add_static(MSG_TN_UNSUP.as_bytes()), SY_TN_UNSUP);
    // —— D259-6：转字 FLT 全量臂（极值 die 文案＋P5/P10 幂表二进制入池＋特殊值四形
    //    单源＝x86 runtime.rs S_* 常量）——
    assert_eq!(a.add_static(MSG_TS_FLT_EXT.as_bytes()), SY_TS_FLT_EXT);
    {
        let p5b: Vec<u8> = crate::native::fltspec::P5
            .iter()
            .flat_map(|u| u.0.iter())
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(a.add_static(&p5b), SY_P5TAB);
        let p10b: Vec<u8> = crate::native::fltspec::P10
            .iter()
            .flat_map(|u| u.0.iter())
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(a.add_static(&p10b), SY_P10TAB);
    }
    assert_eq!(a.add_static(super::runtime::S_NINF.as_bytes()), SY_FLT_NINF);
    assert_eq!(a.add_static(super::runtime::S_INF.as_bytes()), SY_FLT_INF);
    assert_eq!(a.add_static(super::runtime::S_NAN.as_bytes()), SY_FLT_NAN);
    assert_eq!(a.add_static(super::runtime::S_ZERO.as_bytes()), SY_FLT_ZERO);
    assert_eq!(
        a.add_static(super::runtime::MSG_FLT_INTERNAL.as_bytes()),
        SY_FLT_INTERNAL
    );
    assert_eq!(
        a.add_static(super::runtime::RW_ERR_PRE.as_bytes()),
        SY_RW_ERR_PRE
    );
    assert_eq!(
        a.add_static(super::runtime::RW_ERR_SUF.as_bytes()),
        SY_RW_ERR_SUF
    );
    // D268：打印 repr 头尾（函数/内置）——cgen a64静文 尾同序三条
    assert_eq!(a.add_static("〈函数".as_bytes()), SY_FNPFX);
    assert_eq!(a.add_static("〉".as_bytes()), SY_FNSFX);
    assert_eq!(a.add_static("〈内置函数〉".as_bytes()), SY_BUILTIN);
    // —— D283：数值/时钟/写错流（cgen a64静文 尾同序六条）——
    assert_eq!(a.add_static(MSG_VAL_ARGC.as_bytes()), SY_VAL_ARGC);
    assert_eq!(a.add_static(MSG_VAL_TYPE.as_bytes()), SY_VAL_TYPE);
    assert_eq!(a.add_static(MSG_VAL_DIGIT.as_bytes()), SY_VAL_DIGIT);
    assert_eq!(a.add_static(MSG_CK_ARGC.as_bytes()), SY_CK_ARGC);
    assert_eq!(a.add_static(MSG_WS_ARGC.as_bytes()), SY_WS_ARGC);
    assert_eq!(a.add_static(MSG_WS_TYPE.as_bytes()), SY_WS_TYPE);
    // —— D284：拆行/修改时间（cgen a64静文 尾同序五条）——
    assert_eq!(a.add_static(MSG_LINES_ARGC.as_bytes()), SY_LINES_ARGC);
    assert_eq!(a.add_static(MSG_LINES_TYPE.as_bytes()), SY_LINES_TYPE);
    assert_eq!(a.add_static(MSG_MT_ARGC.as_bytes()), SY_MT_ARGC);
    assert_eq!(a.add_static(MSG_MT_TYPE.as_bytes()), SY_MT_TYPE);
    assert_eq!(a.add_static(MSG_MT_FAIL.as_bytes()), SY_MT_FAIL);
    // —— D285：引/设种子/随机（cgen a64静文 尾同序九条）——
    assert_eq!(a.add_static(MSG_QUOTE_ARGC.as_bytes()), SY_QUOTE_ARGC);
    assert_eq!(a.add_static(MSG_QUOTE_TYPE.as_bytes()), SY_QUOTE_TYPE);
    assert_eq!(a.add_static(MSG_SEED_ARGC.as_bytes()), SY_SEED_ARGC);
    assert_eq!(a.add_static(MSG_SEED_TYPE.as_bytes()), SY_SEED_TYPE);
    assert_eq!(a.add_static(MSG_RND_ARGC.as_bytes()), SY_RND_ARGC);
    assert_eq!(a.add_static(MSG_RND_LO.as_bytes()), SY_RND_LO);
    assert_eq!(a.add_static(MSG_RND_HI.as_bytes()), SY_RND_HI);
    assert_eq!(a.add_static(MSG_RND_RANGE.as_bytes()), SY_RND_RANGE);
    assert_eq!(a.add_static(MSG_RND_SPAN.as_bytes()), SY_RND_SPAN);
    // —— D286：取整（cgen a64静文 尾同序二条）——
    assert_eq!(a.add_static(MSG_RN_ARGC.as_bytes()), SY_RN_ARGC);
    assert_eq!(a.add_static(MSG_RN_TYPE.as_bytes()), SY_RN_TYPE);
    // —— D287：保留（cgen a64静文 尾同序四条）——
    assert_eq!(a.add_static(MSG_KE_ARGC.as_bytes()), SY_KE_ARGC);
    assert_eq!(a.add_static(MSG_KE_NTYPE.as_bytes()), SY_KE_NTYPE);
    assert_eq!(a.add_static(MSG_KE_NDOM.as_bytes()), SY_KE_NDOM);
    assert_eq!(a.add_static(MSG_KE_TYPE.as_bytes()), SY_KE_TYPE);
    // —— D288：断言等（cgen a64静文 尾同序八条）——
    assert_eq!(a.add_static(MSG_AE_ARGC_LO.as_bytes()), SY_AE_ARGC_LO);
    assert_eq!(a.add_static(MSG_AE_ARGC_HI.as_bytes()), SY_AE_ARGC_HI);
    assert_eq!(a.add_static(MSG_AE_MSGT.as_bytes()), SY_AE_MSGT);
    assert_eq!(a.add_static(AE_A.as_bytes()), SY_AE_A);
    assert_eq!(a.add_static(AE_MID.as_bytes()), SY_AE_MID);
    assert_eq!(a.add_static(AE_SEMI.as_bytes()), SY_AE_SEMI);
    assert_eq!(a.add_static(MSG_AE_BIGFLT.as_bytes()), SY_AE_BIGFLT);
    assert_eq!(a.add_static(MSG_DEEPCYCLE.as_bytes()), SY_DEEPCYCLE);
    // —— D289：排序（cgen a64静文 尾同序十二条）——
    assert_eq!(a.add_static(MSG_ST_ARGC.as_bytes()), SY_ST_ARGC);
    assert_eq!(a.add_static(MSG_ST_ARGC3.as_bytes()), SY_ST_ARGC3);
    assert_eq!(a.add_static(MSG_ST_A.as_bytes()), SY_ST_A);
    assert_eq!(a.add_static(MSG_ST_KEY.as_bytes()), SY_ST_KEY);
    assert_eq!(a.add_static(MSG_ARR_CMP.as_bytes()), SY_ARR_CMP);
    assert_eq!(a.add_static(MSG_DICT_CMP.as_bytes()), SY_DICT_CMP);
    assert_eq!(a.add_static(MSG_BOOLEQ.as_bytes()), SY_BOOLEQ);
    assert_eq!(a.add_static(PAIR_CMP_A.as_bytes()), SY_PAIR_A);
    assert_eq!(a.add_static(PAIR_CMP_B.as_bytes()), SY_PAIR_B);
    assert_eq!(a.add_static(S_AND.as_bytes()), SY_AND);
    assert_eq!(
        a.add_static("原生运行时：递归过深".as_bytes()),
        SY_DEEP
    );
    assert_eq!(a.add_static(MSG_CALL_T.as_bytes()), SY_CALL_T);
    // —— D316：调用栈块静态片段（cgen a64静文 尾同序八条；x86 TRACE_* 同字）——
    assert_eq!(a.add_static(TRACE_HEAD.as_bytes()), SY_TRACE_HEAD);
    assert_eq!(a.add_static(TRACE_PRE.as_bytes()), SY_TRACE_PRE);
    assert_eq!(a.add_static(TRACE_MID.as_bytes()), SY_TRACE_MID);
    assert_eq!(a.add_static(TRACE_SUF.as_bytes()), SY_TRACE_SUF);
    assert_eq!(a.add_static(TRACE_OMIT_PRE.as_bytes()), SY_TRACE_OMIT_PRE);
    assert_eq!(a.add_static(TRACE_OMIT_SUF.as_bytes()), SY_TRACE_OMIT_SUF);
    assert_eq!(a.add_static(TRACE_NAME_MAIN.as_bytes()), SY_TRACE_NAME_MAIN);
    assert_eq!(a.add_static(TRACE_NAME_ANON.as_bytes()), SY_TRACE_NAME_ANON);
    // D322：OOM 串尾插（既有 SY 号不动；cgen a64静文 同位同序）
    assert_eq!(a.add_static(MSG_OOM.as_bytes()), SY_OOM);
    // D336：文转数 溢出文案＋10^p 表尾插（既有 SY 号不动；cgen 同位同序）
    assert_eq!(a.add_static(MSG_TN_OVF.as_bytes()), SY_TN_OVF);
    {
        let tab: Vec<u8> = crate::native::tntab::POW10
            .iter()
            .flat_map(|e| e.iter())
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(tab.len(), 685 * 16, "10^p 表须 685 项 × 16 B");
        assert_eq!(a.add_static_bin(&tab), SY_TN_POW10);
    }
    // D338：长数字精确路的 powtab 尾插（既有 SY 号不动；cgen a64静文 同位同序）
    assert_eq!(a.add_static_bin(&TN_PTAB), SY_TN_PTAB);
    // 之二十一：运行 第 5 参输入类型错（尾插不扰既有 SY；cgen 同位同序）
    assert_eq!(a.add_static(MSG_RUN_ITYP.as_bytes()), SY_RUN_ITYP);
    assert_eq!(a.add_static(DEEP_A_DYN.as_bytes()), SY_DEEP_A2);
    assert_eq!(a.add_static(DEEP_B_DYN.as_bytes()), SY_DEEP_B2);
    assert_eq!(a.add_static(DEEP_C_DYN.as_bytes()), SY_DEEP_C2);
    assert_eq!(a.add_static(b"?"), SY_QM2);
    // ---- D277：56 个 slug 字串入库（诊断头引用目标；序＝errcode::slug_list）----
    // 尾插不扰动既有 SY 号；L_DIE 头读、动态例程装码皆以此为址。
    let slug_start = a.statics_len();
    let slugs = crate::errcode::slug_list();
    for s in &slugs {
        a.add_static(s.as_bytes());
    }
    a.set_slug_syms((0..slugs.len()).map(|i| slug_start + i).collect());
    // ---- _start：内核边界（argc/argv 快照＋堆三槽初始化＋调 MAIN）----
    // D385：栈字节护栏界改由 L_STK_INIT 写（运行时自管栈——见本函数尾；mmap 回退
    // 时才是 D291 的「初始 sp − 4 MiB」）
    // **D315**：CurLine 槽初始化为 0——无 `Ins::Line` 站点时（纯表达式程序）
    // 行号尾打「（第 0 行）」而非 bss 残值（x86 `CurLine` 同律）。
    load_addr(&mut a, R64::X9, lay.cur_line);
    a.push(e::movz64(R64::X13, 0, 0));
    a.push(e::str64(R64::X13, R64::X9, 0));
    // **D316**：CurInfo 槽清零（手工装机器码/MAIN 之前 die 面不印栈——0＝无元数据）；
    // x29 清零＝x29 链终止条件（内核入口 x29 无定义；MAIN 序言把 0 存入帧底，
    // 走链至 0 停——x86 `_start xor ebp` 同律）。
    load_addr(&mut a, R64::X9, lay.cur_info);
    a.push(e::str64(R64::Zr, R64::X9, 0));
    a.push(e::mov_reg64(R64::X29, R64::Zr));
    a.push(e::ldr64(R64::X0, R64::Sp, 0)); // x0 = [sp] = argc
    load_addr(&mut a, R64::X9, lay.argc);
    a.push(e::str64(R64::X0, R64::X9, 0));
    a.push(e::add_imm64(R64::X10, R64::Sp, 8, false)); // argv 指针表基址
    load_addr(&mut a, R64::X9, lay.argv);
    a.push(e::str64(R64::X10, R64::X9, 0));
    // D247：envp 指针表＝sp + 8*(argc+2)——[argc][argv…][NULL][envp…]
    a.push(e::add_imm64(R64::X10, R64::X0, 2, false));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X10)); // ×2
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X10)); // ×4
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X10)); // ×8
    a.push(e::mov_sp64(R64::X11));
    a.push(e::add_reg64(R64::X10, R64::X11, R64::X10));
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::str64(R64::X10, R64::X9, 0));
    load_addr(&mut a, R64::X9, lay.heap_start);
    load_addr(&mut a, R64::X13, lay.heap_base);
    a.push(e::str64(R64::X13, R64::X9, 0));
    load_addr(&mut a, R64::X9, lay.heap_end);
    load_addr(&mut a, R64::X14, lay.heap_cap);
    a.push(e::str64(R64::X14, R64::X9, 0)); // heap_end 槽＝堆帽（brk 前的初始域顶）
    load_addr(&mut a, R64::X9, lay.bump);
    a.push(e::str64(R64::X13, R64::X9, 0));
    // D257-2b：尝试栈——TrySp＝0；TryBuf＝堆首分配（bump 起于堆基，首配即落堆基；
    // TRY_CAP×32 B——rt_try_push/rt_throw 经 try_sp/try_base 槽存取）
    load_addr(&mut a, R64::X9, lay.try_sp);
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::movz64(R64::X0, (TRY_CAP_A64 * TRY_REC_A64) as u16, 0));
    a.bl(L_BUMP); // x0＝TryBuf 基（堆首——首配 bump＝堆基）
    load_addr(&mut a, R64::X9, lay.try_base);
    a.push(e::str64(R64::X0, R64::X9, 0));
    a.bl(L_STK_INIT);
    a.bl(L_MAIN);
    a.push(e::movz64(R64::X0, 0, 0));
    a.b(L_EXIT);
    // ---- D385：L_STK_INIT——运行时自管栈（x86 `rt_stk_init` 同律，取经见其注释）----
    // 入口在 `_start` 的 argc/argv/envp 捕获之后：起 mmap 一块自用栈并切过去；预算与
    // 帧数上限是两个显式档位（环境变量 `TANSNOW_STACK`＝字节、`TANSNOW_DEPTH`＝帧），
    // 缺省保持既有语义（4 MiB／2000 帧）。夹取：栈 [256 KiB, 4 GiB]、帧 [256, 2^24]；
    // 映射长＝预算＋预留 4 MiB；mmap 失败留在入口栈、预算退回 D291 的 4 MiB。
    // 寄存器（_start 语境无活值）：x19＝返回址｜x20＝栈预算｜x21＝帧数档｜x22＝环境
    // 游标｜x23＝当前字符｜x24＝累加器｜x25＝映射长。
    a.place(L_STK_INIT);
    a.push(e::mov_reg64(R64::X19, R64::X30));
    a.push(e::movz64(R64::X20, 0x40, 1)); // 栈预算缺省 4 MiB
    a.push(e::movz64(R64::X21, 2000, 0)); // 帧数档缺省 2000
    load_addr(&mut a, R64::X22, lay.envp);
    a.push(e::ldr64(R64::X22, R64::X22, 0));
    a.place(L_STK_ENV);
    // 严格逐字节：环境串铺在初始栈的最顶端，多字节装载会越过串尾（最靠上的串再往上
    // 可能就是未映射页）。每读一字节都以前一字节非 NUL 为前提。
    a.push(e::ldr64(R64::X23, R64::X22, 0));
    a.cbz(R64::X23, L_STK_SCANNED);
    a.push(e::ldrb32(R64::X9, R64::X23, 0));
    a.push(e::cmp_imm64(R64::X9, 84));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 1));
    a.push(e::cmp_imm64(R64::X9, 65));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 2));
    a.push(e::cmp_imm64(R64::X9, 78));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 3));
    a.push(e::cmp_imm64(R64::X9, 83));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 4));
    a.push(e::cmp_imm64(R64::X9, 78));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 5));
    a.push(e::cmp_imm64(R64::X9, 79));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 6));
    a.push(e::cmp_imm64(R64::X9, 87));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 7));
    a.push(e::cmp_imm64(R64::X9, 95));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 8));
    a.push(e::cmp_imm64(R64::X9, b'D' as u16));
    a.bcond(C64::Eq, L_STK_TRY_DEPTH);
    a.push(e::cmp_imm64(R64::X9, b'S' as u16));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 9));
    a.push(e::cmp_imm64(R64::X9, 84));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 10));
    a.push(e::cmp_imm64(R64::X9, 65));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 11));
    a.push(e::cmp_imm64(R64::X9, 67));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 12));
    a.push(e::cmp_imm64(R64::X9, 75));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 13));
    a.push(e::cmp_imm64(R64::X9, 61));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::add_imm64(R64::X23, R64::X23, 14, false));
    a.push(e::mov_reg64(R64::X24, R64::Zr));
    a.bl(L_STK_NUM);
    a.cbz(R64::X24, L_STK_NEXT); // 空值／非数字＝未设（保持缺省）
    a.push(e::mov_reg64(R64::X20, R64::X24));
    a.b(L_STK_NEXT);
    a.place(L_STK_TRY_DEPTH);
    a.push(e::ldrb32(R64::X9, R64::X23, 9));
    a.push(e::cmp_imm64(R64::X9, 69));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 10));
    a.push(e::cmp_imm64(R64::X9, 80));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 11));
    a.push(e::cmp_imm64(R64::X9, 84));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 12));
    a.push(e::cmp_imm64(R64::X9, 72));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::ldrb32(R64::X9, R64::X23, 13));
    a.push(e::cmp_imm64(R64::X9, 61));
    a.bcond(C64::Ne, L_STK_NEXT);
    a.push(e::add_imm64(R64::X23, R64::X23, 14, false));
    a.push(e::mov_reg64(R64::X24, R64::Zr));
    a.bl(L_STK_NUM);
    a.cbz(R64::X24, L_STK_NEXT);
    a.push(e::mov_reg64(R64::X21, R64::X24));
    a.place(L_STK_NEXT);
    a.push(e::add_imm64(R64::X22, R64::X22, 8, false));
    a.b(L_STK_ENV);
    // L_STK_NUM：x23＝数字串，x24＝累加器（逐字节，遇非数字止）
    a.place(L_STK_NUM);
    a.push(e::ldrb32(R64::X9, R64::X23, 0));
    a.push(e::cmp_imm64(R64::X9, b'0' as u16));
    a.bcond(C64::Cc, L_STK_NUM_DONE); // Lo
    a.push(e::cmp_imm64(R64::X9, b'9' as u16));
    a.bcond(C64::Hi, L_STK_NUM_DONE);
    a.push(e::sub_imm64(R64::X9, R64::X9, b'0' as u16, false));
    a.push(e::lsl64(R64::X10, R64::X24, 1)); // ×2
    a.push(e::lsl64(R64::X24, R64::X24, 3)); // ×8
    a.push(e::add_reg64(R64::X24, R64::X24, R64::X10)); // ×10
    a.push(e::add_reg64(R64::X24, R64::X24, R64::X9));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_STK_NUM);
    a.place(L_STK_NUM_DONE);
    // 严格整串：终止字节须为 NUL（x9 为首次非数字字节）；带非法后缀视作未设
    a.cbz(R64::X9, L_STK_NUM_OK);
    a.push(e::mov_reg64(R64::X24, R64::Zr));
    a.place(L_STK_NUM_OK);
    a.push(e::ret());
    // —— 帧数档 → [DepthMax]（夹在 [256, 2^24]）——
    a.place(L_STK_SCANNED);
    a.push(e::movz64(R64::X9, 256, 0));
    a.push(e::cmp_reg64(R64::X21, R64::X9));
    a.bcond(C64::Cs, L_STK_D1); // Hs
    a.push(e::mov_reg64(R64::X21, R64::X9));
    a.place(L_STK_D1);
    a.push(e::movz64(R64::X9, 0x0100, 1)); // 2^24
    a.push(e::cmp_reg64(R64::X21, R64::X9));
    a.bcond(C64::Ls, L_STK_D2);
    a.push(e::mov_reg64(R64::X21, R64::X9));
    a.place(L_STK_D2);
    load_addr(&mut a, R64::X10, lay.depth_max);
    a.push(e::str64(R64::X21, R64::X10, 0));
    // —— 栈字节档（夹在 [256 KiB, 4 GiB]）——
    a.push(e::movz64(R64::X9, 4, 1)); // 256 KiB
    a.push(e::cmp_reg64(R64::X20, R64::X9));
    a.bcond(C64::Cs, L_STK_S1); // Hs
    a.push(e::mov_reg64(R64::X20, R64::X9));
    a.place(L_STK_S1);
    a.push(e::movz64(R64::X9, 1, 2)); // 4 GiB
    a.push(e::cmp_reg64(R64::X20, R64::X9));
    a.bcond(C64::Ls, L_STK_S2);
    a.push(e::mov_reg64(R64::X20, R64::X9));
    a.place(L_STK_S2);
    // mmap(0, 预算＋预留 4 MiB 按页上取整, RW, PRIVATE|ANONYMOUS|NORESERVE, -1, 0)
    a.push(e::add_imm64(R64::X25, R64::X20, STACK_BUDGET_A64, true)); // 预留 4 MiB
    a.push(e::add_imm64(R64::X25, R64::X25, 0xFFF, false));
    a.push(e::lsr64(R64::X25, R64::X25, 12));
    a.push(e::lsl64(R64::X25, R64::X25, 12));
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X2, 3, 0));
    a.push(e::movz64(R64::X3, 0x22, 0));
    // MAP_NORESERVE = 0x4000（bit 14，hw=0）；曾误写 imm16=0x40,hw=1 → 0x400000（arm64 未定义位）
    a.push(e::movk64(R64::X3, 0x4000, 0));
    a.push(e::movz64(R64::X4, 0, 0));
    a.push(e::sub_imm64(R64::X4, R64::X4, 1, false));
    a.push(e::movz64(R64::X5, 0, 0));
    a.push(e::movz64(R64::X8, 222, 0));
    a.push(e::svc(0));
    // 成功＝地址（恒 < 2^64−4096）；失败＝−errno（无符号 ≥ −4096）
    load_addr(&mut a, R64::X9, 0xFFFF_FFFF_FFFF_F000);
    a.push(e::cmp_reg64(R64::X0, R64::X9));
    a.bcond(C64::Cs, L_STK_OS); // Hs
    a.place(L_STK_OK);
    // 新栈顶＝(基址＋长) 对 16；界＝新栈顶 − 预算
    a.push(e::add_reg64(R64::X9, R64::X0, R64::X25));
    a.push(e::lsr64(R64::X9, R64::X9, 4));
    a.push(e::lsl64(R64::X9, R64::X9, 4));
    a.push(e::sub_reg64(R64::X11, R64::X9, R64::X20));
    load_addr(&mut a, R64::X10, lay.stack_limit);
    a.push(e::str64(R64::X11, R64::X10, 0));
    // 回程：返回址落到新栈顶，sp 切过去，ret 回到 `_start` 的下一条指令
    a.push(e::sub_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X19, R64::X9, 0));
    a.push(e::add_imm64(R64::Sp, R64::X9, 0, false));
    a.push(e::mov_reg64(R64::X30, R64::X19));
    a.push(e::ret());
    // —— 回退：mmap 失败——留在入口栈，界＝初始 sp − 4 MiB（D291 原样）——
    a.place(L_STK_OS);
    load_addr(&mut a, R64::X10, lay.stack_limit);
    a.push(e::sub_imm64(R64::X9, R64::Sp, STACK_BUDGET_A64, true));
    a.push(e::str64(R64::X9, R64::X10, 0));
    a.push(e::mov_reg64(R64::X30, R64::X19));
    a.push(e::ret());
    // ---- rt_exit：x0=出口码（93 exit——arm64 号表）----
    a.place(L_EXIT);
    a.push(e::movz64(R64::X8, 93, 0));
    a.push(e::svc(0));
    // ---- rt_print_u64：x0=无符号值 → 十进制＋换行（栈缓冲 64B，尾位递减）----
    a.place(L_PRINT);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::movz64(R64::X10, 10, 0)); // 除数（UDIV 无立即形——寄存器装载）
    // 换行固定末位（sp+63）；数字自 sp+62 递减——正读即「值＋换行」序（D235 排障⑥）
    a.push(e::add_imm64(R64::X12, R64::Sp, 63, false));
    a.push(e::movz64(R64::X13, 10, 0));
    a.push(e::strb32(R64::X13, R64::X12, 0));
    a.push(e::add_imm64(R64::X11, R64::Sp, 62, false)); // 数字位指针
    a.place(L_PRINT_LOOP);
    a.push(e::udiv64(R64::X12, R64::X0, R64::X10));
    a.push(e::msub64(R64::X13, R64::X12, R64::X10, R64::X0)); // 余数
    a.push(e::add_imm64(R64::X13, R64::X13, 0x30, false));
    a.push(e::strb32(R64::X13, R64::X11, 0));
    a.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::mov_reg64(R64::X0, R64::X12));
    a.cbnz(R64::X0, L_PRINT_LOOP); // 回边＝寄存器非零（cbnz 读寄存器，不吃旗标）
    a.push(e::add_imm64(R64::X1, R64::X11, 1, false)); // buf = 最高位数字
    a.push(e::add_imm64(R64::X14, R64::Sp, 63, false));
    a.push(e::sub_reg64(R64::X2, R64::X14, R64::X11)); // len = 尾位 − 当前位
    a.push(e::movz64(R64::X0, 1, 0)); // fd=1
    a.push(e::movz64(R64::X8, 64, 0)); // write
    a.push(e::svc(0));
    a.push(e::add_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::ret());
    // ---- rt_bump_alloc：x0=字节数（16 对齐契约——调用方保证）→ x0=旧 bump ----
    a.place(L_BUMP);
    load_addr(&mut a, R64::X9, lay.bump);
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // bump
    a.push(e::add_reg64(R64::X11, R64::X10, R64::X0)); // new_end
    // D322：先验回绕（new_end < bump → 无符号借位 Cc）；未越 heap_end 即无须看
    // 绝对堆限（heap_end ≤ heap_limit 恒成立），把帽检查收进扩堆路径，常规分配
    // 只多一条 cmp/b.cc。
    a.push(e::cmp_reg64(R64::X11, R64::X10));
    a.bcond(C64::Cc, L_BUMP_OOM); // new_end < bump → 回绕
    load_addr(&mut a, R64::X15, lay.heap_end);
    a.push(e::ldr64(R64::X16, R64::X15, 0)); // heap_end
    a.push(e::cmp_reg64(R64::X11, R64::X16));
    a.bcond(C64::Hi, L_BUMP_GROW); // new_end > end → 扩（等于允许）
    a.place(L_BUMP_OK);
    a.push(e::str64(R64::X11, R64::X9, 0)); // bump = new_end
    a.push(e::mov_reg64(R64::X0, R64::X10)); // 返回旧 bump
    a.push(e::ret());
    // 扩堆：brk(new_end)（214）——成功＝返回值即请求值；失败＝原 break（内核语义）
    a.place(L_BUMP_GROW);
    // D322：绝对堆限只在扩堆前验（用户面初始即帽→此处必 OOM；选择器 8 KiB
    // 启程可增长到 1.85 GiB）。
    load_addr(&mut a, R64::X14, lay.heap_limit);
    a.push(e::cmp_reg64(R64::X11, R64::X14));
    a.bcond(C64::Hi, L_BUMP_OOM); // new_end > 绝对堆限
    a.push(e::mov_reg64(R64::X0, R64::X11));
    a.push(e::movz64(R64::X8, 214, 0));
    a.push(e::svc(0));
    a.push(e::cmp_reg64(R64::X0, R64::X11));
    a.bcond(C64::Eq, L_BUMP_OK2);
    a.b(L_BUMP_OOM); // D322：不再是裸 L_EXIT——带消息/码，可接住
    a.place(L_BUMP_OK2);
    a.push(e::str64(R64::X11, R64::X9, 0)); // bump = new_end
    load_addr(&mut a, R64::X9, lay.heap_end);
    a.push(e::str64(R64::X11, R64::X9, 0)); // heap_end 同步
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::ret());
    // D322：OOM 单点——L_DIE 读静态头 [ptr−16] 装 ErrCode，栈非空可被尝试接住；
    // 栈空走 die_hard（stderr「原生运行时：堆耗尽」＋exit 127）。x86 die_static 同义。
    a.place(L_BUMP_OOM);
    a.load_static(R64::X0, SY_OOM);
    a.push(e::movz64(R64::X1, MSG_OOM.len() as u16, 0));
    a.bl(L_DIE);
    // ---- rt_memcpy：x0=dst, x1=src, x2=n → x0=dst（逐字节——先语义后性能；
    //      幕二续 B 起可换 musl 三段式 ldp/stp 流水，语义锚不变）----
    a.place(L_MEMCPY);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.place(L_MC_LOOP);
    a.cbz(R64::X2, L_MC_DONE);
    a.push(e::ldrb32(R64::X10, R64::X1, 0));
    a.push(e::strb32(R64::X10, R64::X0, 0));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::add_imm64(R64::X1, R64::X1, 1, false));
    a.push(e::sub_imm64(R64::X2, R64::X2, 1, false));
    a.b(L_MC_LOOP);
    a.place(L_MC_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.push(e::ret());
    // ---- rt_str_new：x0=len → x0=bytes 指针（StrObj{rc=1,len,bytes}；obj=bytes−16）----
    a.place(L_STRNEW);
    a.push(e::stp64(R64::X19, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    // D324：剩余字节前置检查——len > heap_limit−bump 直接 OOM，先于 len+31。
    // 这里必须用**绝对堆限**而非当前 heap_end：选择器 8 KiB 启程可 brk 增长；
    // 用 heap_end 会把每次需要扩堆的普通串误杀。len 不超过绝对余量（≤1.85 GiB），
    // 故后续加 31 必不回绕；L_BUMP 仍按 heap_end/绝对限决定是否 brk。
    load_addr(&mut a, R64::X9, lay.bump);
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    load_addr(&mut a, R64::X16, lay.heap_limit);
    a.push(e::sub_reg64(R64::X16, R64::X16, R64::X10)); // limit−bump
    a.push(e::cmp_reg64(R64::X0, R64::X16));
    a.bcond(C64::Hi, L_BUMP_OOM);
    a.push(e::add_imm64(R64::X0, R64::X0, 31, false));
    a.push(e::and_align16(R64::X0, R64::X0));
    a.bl(L_BUMP);
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::X0, 0)); // rc=1（无 decref——M1/M2 同律）
    a.push(e::str64(R64::X19, R64::X0, 8)); // len
    a.push(e::add_imm64(R64::X0, R64::X0, 16, false)); // bytes
    a.push(e::ldp64(R64::X19, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // ---- rt_streq：x0=A, x1=B（StrObj*）→ x0=1 等／0 不等（先比 len 再逐字节）----
    a.place(L_STREQ);
    a.push(e::ldr64(R64::X9, R64::X0, 8));
    a.push(e::ldr64(R64::X10, R64::X1, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ne, L_SE_FALSE);
    a.push(e::add_imm64(R64::X0, R64::X0, 16, false));
    a.push(e::add_imm64(R64::X1, R64::X1, 16, false));
    a.place(L_SE_LOOP);
    a.cbz(R64::X9, L_SE_TRUE);
    a.push(e::ldrb32(R64::X10, R64::X0, 0));
    a.push(e::ldrb32(R64::X11, R64::X1, 0));
    a.push(e::cmp_reg64(R64::X10, R64::X11));
    a.bcond(C64::Ne, L_SE_FALSE);
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::add_imm64(R64::X1, R64::X1, 1, false));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_SE_LOOP);
    a.place(L_SE_TRUE);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_SE_FALSE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // ---- rt_str_cat：x0=A, x1=B → x0=新 StrObj*（bump 新分配；别名永不见变异）----
    a.place(L_STRCAT);
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 16, PairMode::Off));
    a.push(e::str64(R64::X30, R64::Sp, 32));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // A
    a.push(e::mov_reg64(R64::X20, R64::X1)); // B
    a.push(e::ldr64(R64::X21, R64::X19, 8)); // lenA
    a.push(e::ldr64(R64::X9, R64::X20, 8)); // lenB
    a.push(e::adds64(R64::X0, R64::X21, R64::X9)); // D324：置 C＝长度加总进位
    a.bcond(C64::Cs, L_BUMP_OOM); // 回绕即 OOM（ARM Cc＝进位清；加法溢出用 Cs）
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // bytes
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::mov_reg64(R64::X2, R64::X21));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X0, R64::X22, R64::X21));
    a.push(e::add_imm64(R64::X1, R64::X20, 16, false));
    a.push(e::ldr64(R64::X2, R64::X20, 8));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X0, R64::X22, 16, false));
    a.push(e::ldr64(R64::X30, R64::Sp, 32));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 48, PairMode::Post));
    a.push(e::ret());
    // ---- rt_cp_count：x0=StrObj* → x0=码点数（UTF-8 前导字节计数——chars().count 语义）----
    a.place(L_CPCOUNT);
    a.push(e::ldr64(R64::X9, R64::X0, 8)); // len
    a.push(e::add_imm64(R64::X0, R64::X0, 16, false)); // bytes
    a.push(e::movz64(R64::X10, 0, 0)); // count
    a.place(L_CC_LOOP);
    a.cbz(R64::X9, L_CC_DONE);
    a.push(e::ldrb32(R64::X11, R64::X0, 0));
    a.push(e::ubfx64(R64::X11, R64::X11, 6, 2)); // 续字节＝0b10
    a.push(e::cmp_imm64(R64::X11, 2));
    a.bcond(C64::Eq, L_CC_NEXT);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.place(L_CC_NEXT);
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_CC_LOOP);
    a.place(L_CC_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::ret());
    // ---- rt_cp_step：x0=ptr, x1=剩余 → x0=新指针, x1=新剩余, x2=本码点字节长
    //      调用方保证 remaining ≥ 1（x86 同形——迭代器只在有剩余时调）----
    a.place(L_CPSTEP);
    a.push(e::movz64(R64::X2, 1, 0));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::sub_imm64(R64::X1, R64::X1, 1, false));
    a.place(L_CPS_LOOP);
    a.cbz(R64::X1, L_CPS_DONE);
    a.push(e::ldrb32(R64::X9, R64::X0, 0));
    a.push(e::ubfx64(R64::X9, R64::X9, 6, 2));
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Ne, L_CPS_DONE);
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::sub_imm64(R64::X1, R64::X1, 1, false));
    a.push(e::add_imm64(R64::X2, R64::X2, 1, false));
    a.b(L_CPS_LOOP);
    a.place(L_CPS_DONE);
    a.push(e::ret());
    // ---- rt_write：x0=fd, x1=ptr, x2=len（D091 短写循环——EINTR 重试、
    //      失败 exit 127 不静默；模拟器裁决 fd 1/2 同入 out）----
    a.place(L_WRITE);
    a.cbz(R64::X2, L_RW_DONE);
    a.push(e::movz64(R64::X9, 4, 0));
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9)); // neg x9 = −4（EINTR）
    a.place(L_RW_LOOP);
    a.push(e::movz64(R64::X8, 64, 0));
    a.push(e::svc(0));
    a.push(e::cmp_reg64(R64::X0, R64::Zr));
    a.bcond(C64::Gt, L_RW_OK);
    a.push(e::cmp_reg64(R64::X0, R64::X9));
    a.bcond(C64::Eq, L_RW_LOOP); // EINTR → 重试（x86 rt_write 同序）
    a.b(L_RW_FAIL);
    a.place(L_RW_OK);
    a.push(e::add_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::sub_reg64(R64::X2, R64::X2, R64::X0));
    a.cbnz(R64::X2, L_RW_LOOP); // 回边＝读寄存器（cbnz 纪律）
    a.place(L_RW_DONE);
    a.push(e::ret());
    a.place(L_RW_FAIL);
    // D260-1a：诊断尾——errno 一次性裸写（不进写环：裸 svc 自身失败不查不重试，
    // 径落 exit——杜绝「诊断写再失败→递归 rw_fail」；D259-6 会话曾因本路径
    // 静默 127 误诊半天的教训落为显式文案）。errno 持 x10（svc 只踩 x0/x8）。
    a.push(e::mov_reg64(R64::X10, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0)); // write
    a.load_static(R64::X1, SY_RW_ERR_PRE);
    a.push(e::movz64(R64::X2, super::runtime::RW_ERR_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X8, 64, 0));
    a.push(e::svc(0));
    a.push(e::mov_reg64(R64::X0, R64::X10)); // errno
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false)); // 排他尾
    a.bl(L_ITOB); // x0=len
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::movz64(R64::X8, 64, 0));
    a.push(e::svc(0));
    a.push(e::add_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::movz64(R64::X0, 1, 0));
    a.load_static(R64::X1, SY_RW_ERR_SUF);
    a.push(e::movz64(R64::X2, super::runtime::RW_ERR_SUF.len() as u16, 0));
    a.push(e::movz64(R64::X8, 64, 0));
    a.push(e::svc(0));
    a.push(e::movz64(R64::X0, 127, 0));
    a.push(e::movz64(R64::X8, 93, 0));
    a.push(e::svc(0));
    // ---- rt_int_to_buf：x0=i64 值, x1=排他尾 → x0=len（纯寄存器零调用——
    //      x86 emit_int_to_buf 同锚：asr 63 符号检测、负幅值取反〔i64::MIN 幅值
    //      经无符号环绕恰得 2^63——UDIV 逐位仍正确〕、数字向下写、负号补 '-'；
    //      乘逆元/两位查表后补〔取证档 §八②——先逐位保语义〕）----
    a.place(L_ITOB);
    a.push(e::mov_reg64(R64::X2, R64::X1)); // cursor
    a.push(e::mov_reg64(R64::X3, R64::X0)); // 幅值
    a.push(e::asr64(R64::X4, R64::X0, 63)); // 符号（0/−1）
    a.cbz(R64::X4, L_IB_POS);
    a.push(e::sub_reg64(R64::X3, R64::Zr, R64::X3)); // 幅值取反
    a.place(L_IB_POS);
    a.push(e::movz64(R64::X5, 10, 0));
    a.place(L_IB_LOOP);
    a.push(e::udiv64(R64::X6, R64::X3, R64::X5));
    a.push(e::msub64(R64::X7, R64::X6, R64::X5, R64::X3)); // 余数
    a.push(e::add_imm64(R64::X7, R64::X7, 0x30, false));
    a.push(e::sub_imm64(R64::X2, R64::X2, 1, false));
    a.push(e::strb32(R64::X7, R64::X2, 0));
    a.push(e::mov_reg64(R64::X3, R64::X6));
    a.cbnz(R64::X3, L_IB_LOOP);
    a.cbz(R64::X4, L_IB_NOSIGN);
    a.push(e::sub_imm64(R64::X2, R64::X2, 1, false));
    a.push(e::movz64(R64::X7, 0x2D, 0)); // '-'
    a.push(e::strb32(R64::X7, R64::X2, 0));
    a.place(L_IB_NOSIGN);
    a.push(e::sub_reg64(R64::X0, R64::X1, R64::X2)); // len = buf − cursor
    a.push(e::ret());
    // ---- rt_print_int：x0=i64 → 写十进制（无换行——print_val 补；帧 64B，
    //      buf sp+16..63、排他尾 sp+63——最多 21 字节〔负号+20 位〕）----
    a.place(L_PRINTINT);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::add_imm64(R64::X1, R64::Sp, 63, false)); // 排他尾
    a.bl(L_ITOB); // x0=len（x1=尾保持——int_to_buf 只读 x1）
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0)); // 起点 = 尾 − len
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 64, PairMode::Post));
    a.push(e::ret());
    // ---- rt_print_val：x0=Val* → print_repr(v, nested=0) ＋换行（D034/D017）----
    //      D268：容器/函数/内置由流式 repr 承担（多次 write 的字节流与 x86
    //      rt_val_to_str 单次 write 等价——不预分配整串，bump 零浪费）。
    a.place(L_PRINTVAL);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::movz64(R64::X1, 0, 0));
    a.bl(L_PRREPR);
    a.load_static(R64::X1, SY_NL);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_WRITE);
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // ---- rt_wr1：x0=单字节 → 写 stdout（叶；帧 32B——临时字节区 [sp+16]
    //      必须避开 [sp+0]/[sp+8] 的 x29/x30 保存槽：16B 帧曾让 strb 覆盖
    //      x30 低字节 → ret 飞到 +3 非对齐地址，emu 当场「未裁决」）----
    a.place(L_WR1);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -32, PairMode::Pre));
    a.push(e::strb32(R64::X0, R64::Sp, 16));
    a.push(e::add_imm64(R64::X1, R64::Sp, 16, false));
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_WRITE);
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 32, PairMode::Post));
    a.push(e::ret());
    // ---- D339：rt_qesc_wr（x0=StrObj* → 流式写转义体到 fd 1；普通段成批、特殊字节单写）
    a.place(L_QESC_WR);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -32, PairMode::Pre));
    a.push(e::ldr64(R64::X9, R64::X0, 8)); // len
    a.push(e::add_imm64(R64::X10, R64::X0, 16, false)); // 源游标
    a.push(e::mov_reg64(R64::X11, R64::X9)); // 剩余
    a.place(L_QW_LP);
    a.cbz(R64::X11, L_QW_RET);
    a.push(e::movz64(R64::X12, 0, 0)); // 普通段长
    a.place(L_QW_SCAN);
    a.cbz(R64::X11, L_QW_FLUSH);
    a.push(e::ldrb32(R64::X13, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X13, 0x0A));
    a.bcond(C64::Eq, L_QW_FLUSH);
    a.push(e::cmp_imm64(R64::X13, 0x09));
    a.bcond(C64::Eq, L_QW_FLUSH);
    a.push(e::cmp_imm64(R64::X13, 0x0D));
    a.bcond(C64::Eq, L_QW_FLUSH);
    a.push(e::cmp_imm64(R64::X13, 0x22));
    a.bcond(C64::Eq, L_QW_FLUSH);
    a.push(e::cmp_imm64(R64::X13, 0x5C));
    a.bcond(C64::Eq, L_QW_FLUSH);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.b(L_QW_SCAN);
    a.place(L_QW_FLUSH);
    a.cbz(R64::X12, L_QW_ONE);
    a.push(e::sub_reg64(R64::X1, R64::X10, R64::X12)); // 段起点
    a.push(e::mov_reg64(R64::X2, R64::X12));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_QW_LP);
    a.place(L_QW_ONE);
    a.push(e::ldrb32(R64::X13, R64::X10, 0)); // 特殊字节
    a.push(e::movz64(R64::X14, 0x5C, 0));
    a.push(e::strb32(R64::X14, R64::Sp, 16));
    a.push(e::cmp_imm64(R64::X13, 0x0A));
    a.bcond(C64::Ne, L_QW_T1);
    a.push(e::movz64(R64::X14, 0x6E, 0)); // n
    a.b(L_QW_ST);
    a.place(L_QW_T1);
    a.push(e::cmp_imm64(R64::X13, 0x09));
    a.bcond(C64::Ne, L_QW_T2);
    a.push(e::movz64(R64::X14, 0x74, 0)); // t
    a.b(L_QW_ST);
    a.place(L_QW_T2);
    a.push(e::cmp_imm64(R64::X13, 0x0D));
    a.bcond(C64::Ne, L_QW_T3);
    a.push(e::movz64(R64::X14, 0x72, 0)); // r
    a.b(L_QW_ST);
    a.place(L_QW_T3);
    a.push(e::mov_reg64(R64::X14, R64::X13)); // " 与 \ 原样
    a.place(L_QW_ST);
    a.push(e::strb32(R64::X14, R64::Sp, 17));
    a.push(e::add_imm64(R64::X1, R64::Sp, 16, false));
    a.push(e::movz64(R64::X2, 2, 0));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    a.b(L_QW_LP);
    a.place(L_QW_RET);
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 32, PairMode::Post));
    a.push(e::ret());
    // ---- rt_print_repr：x0=Val*, x1=nested → 写 repr 字节（不换行）----
    //      x86 emit_repr_len/emit_repr_app 的流式等价：同上界（nested>64 →
    //      〈…〉9B）、同引号规则（容器内文字加半角引号、裸拷不转义——D034）、
    //      同分隔（", "、"\": "）、同类型分派。x19=Val* x20=nested 跨递归。
    a.place(L_PRREPR);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::cmp_imm64(R64::X20, 64));
    a.bcond(C64::Hi, L_PR_TRUNC);
    a.push(e::ldr64(R64::X9, R64::X19, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_PR_INT);
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Eq, L_PR_FLT);
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_PR_STR);
    a.push(e::cmp_imm64(R64::X9, 4));
    a.bcond(C64::Eq, L_PR_BOOL);
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Eq, L_PR_NULL);
    a.push(e::cmp_imm64(R64::X9, 6));
    a.bcond(C64::Eq, L_PR_FN);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_PR_ARR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_PR_DICT);
    a.push(e::cmp_imm64(R64::X9, 9));
    a.bcond(C64::Eq, L_PR_BUILTIN);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_PR_BIG);
    a.load_static(R64::X0, SY_MSG_TYPE);
    a.push(e::movz64(R64::X1, MSG_TYPE.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // 深度截断：〈…〉9 字节（E3 80 88 E2 80 A6 E3 80 89——x86 imm64 同字节）
    a.place(L_PR_TRUNC);
    a.push(e::movz64(R64::X9, 0x80E3, 0));
    a.push(e::movk64(R64::X9, 0xE288, 1));
    a.push(e::movk64(R64::X9, 0xA680, 2));
    a.push(e::movk64(R64::X9, 0x80E3, 3));
    a.push(e::str64(R64::X9, R64::Sp, 64));
    a.push(e::movz64(R64::X9, 0x89, 0));
    a.push(e::strb32(R64::X9, R64::Sp, 72));
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::add_imm64(R64::X1, R64::Sp, 64, false));
    a.push(e::movz64(R64::X2, 9, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    a.place(L_PR_INT);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.bl(L_PRINTINT);
    a.b(L_PR_DONE);
    a.place(L_PR_FLT);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 768, false));
    a.push(e::mov_sp64(R64::X1));
    a.bl(L_FLT_SVC);
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::mov_sp64(R64::X1));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 768, false));
    a.b(L_PR_DONE);
    a.place(L_PR_BIG);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.bl(L_BIGTS); // → x0=StrObj*
    a.push(e::ldr64(R64::X2, R64::X0, 8));
    a.push(e::add_imm64(R64::X1, R64::X0, 16, false));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    a.place(L_PR_STR);
    a.push(e::ldr64(R64::X9, R64::X19, 8)); // StrObj*
    a.cbnz(R64::X20, L_PR_SQ); // 容器内加引号
    a.push(e::ldr64(R64::X2, R64::X9, 8));
    a.push(e::add_imm64(R64::X1, R64::X9, 16, false));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    a.place(L_PR_SQ);
    a.push(e::movz64(R64::X0, 34, 0));
    a.bl(L_WR1);
    a.push(e::ldr64(R64::X0, R64::X19, 8)); // StrObj*
    a.bl(L_QESC_WR); // D339：流式转义写
    a.push(e::movz64(R64::X0, 34, 0));
    a.bl(L_WR1);
    a.b(L_PR_DONE);
    a.place(L_PR_BOOL);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.cbz(R64::X9, L_PR_BF);
    a.load_static(R64::X1, SY_TRUE);
    a.push(e::movz64(R64::X2, S_TRUE.len() as u16, 0));
    a.b(L_PR_BW);
    a.place(L_PR_BF);
    a.load_static(R64::X1, SY_FALSE);
    a.push(e::movz64(R64::X2, S_FALSE.len() as u16, 0));
    a.place(L_PR_BW);
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    a.place(L_PR_NULL);
    a.load_static(R64::X1, SY_NULL);
    a.push(e::movz64(R64::X2, S_NULL.len() as u16, 0));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    // 函数：〈函数[ 名]〉——info@32 名指针／@40 名长；建像期匿名/主已置空名
    a.place(L_PR_FN);
    a.push(e::ldr64(R64::X9, R64::X19, 8)); // ClosureObj*
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // info*
    a.push(e::ldr64(R64::X21, R64::X10, 32));
    a.push(e::ldr64(R64::X22, R64::X10, 40));
    a.load_static(R64::X1, SY_FNPFX);
    a.push(e::movz64(R64::X2, 9, 0)); // 〈函数 = 9 字节
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.cbz(R64::X22, L_PR_FNS);
    a.push(e::movz64(R64::X0, 32, 0)); // 空格
    a.bl(L_WR1);
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.place(L_PR_FNS);
    a.load_static(R64::X1, SY_FNSFX);
    a.push(e::movz64(R64::X2, 3, 0));
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    a.place(L_PR_BUILTIN);
    a.load_static(R64::X1, SY_BUILTIN);
    a.push(e::movz64(R64::X2, 18, 0)); // 〈内置函数〉= 18 字节
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_WRITE);
    a.b(L_PR_DONE);
    // 数组：'[' 元素(nested+1) ", " … ']'
    a.place(L_PR_ARR);
    a.push(e::ldr64(R64::X23, R64::X19, 8)); // obj
    a.push(e::ldr64(R64::X22, R64::X23, 24)); // elems
    a.push(e::ldr64(R64::X23, R64::X23, 8)); // len
    a.push(e::movz64(R64::X24, 1, 0));
    a.push(e::movz64(R64::X0, 91, 0));
    a.bl(L_WR1);
    a.place(L_PR_AL);
    a.cbz(R64::X23, L_PR_AD);
    a.cbnz(R64::X24, L_PR_AG);
    a.place(L_PR_AS);
    a.push(e::movz64(R64::X0, 44, 0));
    a.bl(L_WR1);
    a.push(e::movz64(R64::X0, 32, 0));
    a.bl(L_WR1);
    a.place(L_PR_AG);
    a.push(e::movz64(R64::X24, 0, 0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::add_imm64(R64::X1, R64::X20, 1, false));
    a.bl(L_PRREPR);
    a.push(e::add_imm64(R64::X22, R64::X22, 16, false));
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_PR_AL);
    a.place(L_PR_AD);
    a.push(e::movz64(R64::X0, 93, 0));
    a.bl(L_WR1);
    a.b(L_PR_DONE);
    // 字典：'{' "键": 值(nested+1) ", " … '}'
    a.place(L_PR_DICT);
    a.push(e::ldr64(R64::X23, R64::X19, 8)); // obj
    a.push(e::ldr64(R64::X22, R64::X23, 24)); // entries
    a.push(e::ldr64(R64::X23, R64::X23, 8)); // len
    a.push(e::movz64(R64::X24, 1, 0));
    a.push(e::movz64(R64::X0, 123, 0));
    a.bl(L_WR1);
    a.place(L_PR_DL);
    a.cbz(R64::X23, L_PR_DD);
    a.cbnz(R64::X24, L_PR_DG);
    a.place(L_PR_DS);
    a.push(e::movz64(R64::X0, 44, 0));
    a.bl(L_WR1);
    a.push(e::movz64(R64::X0, 32, 0));
    a.bl(L_WR1);
    a.place(L_PR_DG);
    a.push(e::movz64(R64::X24, 0, 0));
    a.push(e::movz64(R64::X0, 34, 0));
    a.bl(L_WR1);
    a.push(e::ldr64(R64::X0, R64::X22, 0)); // key StrObj*
    a.bl(L_QESC_WR); // D339：键走流式转义写
    a.push(e::movz64(R64::X0, 34, 0));
    a.bl(L_WR1);
    a.push(e::movz64(R64::X0, 58, 0));
    a.bl(L_WR1);
    a.push(e::movz64(R64::X0, 32, 0));
    a.bl(L_WR1);
    a.push(e::add_imm64(R64::X0, R64::X22, 8, false)); // Val* = entry+8
    a.push(e::add_imm64(R64::X1, R64::X20, 1, false));
    a.bl(L_PRREPR);
    a.push(e::add_imm64(R64::X22, R64::X22, 24, false));
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_PR_DL);
    a.place(L_PR_DD);
    a.push(e::movz64(R64::X0, 125, 0));
    a.bl(L_WR1);
    a.b(L_PR_DONE);
    a.place(L_PR_DONE);
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 96, PairMode::Post));
    a.push(e::ret());
    // ---- D269：转字 容器/函数——两段法（x86 emit_val_to_str/repr_len/repr_app 同构）
    //      repr_len(x0=Val*, x1=nested)→x0=len；repr_app(x0=Val*, x1=cursor, x2=nested)
    //      →x0=新 cursor；val_to_str(x0=Val*)→x0=StrObj*；fn_to_str(x0=ClosureObj*)
    //      →x0=StrObj*。两函数对同一 Val 必须产出等量字节（x86 同契约）。
    a.place(L_V2S);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.bl(L_RLEN);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // bytes
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_RAPP);
    a.push(e::sub_reg64(R64::X2, R64::X0, R64::X21));
    a.push(e::sub_imm64(R64::X9, R64::X21, 8, false));
    a.push(e::str64(R64::X2, R64::X9, 0));
    a.push(e::sub_imm64(R64::X0, R64::X21, 16, false));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 48, PairMode::Post));
    a.push(e::ret());
    // ---- D339：rt_qesc_len / rt_qesc_app（repr 与 引 共用转义核；叶子，仅用 x0–x17）
    a.place(L_QESC_LEN);
    a.push(e::ldr64(R64::X1, R64::X0, 8)); // len
    a.push(e::add_imm64(R64::X2, R64::X0, 16, false)); // 源游标
    a.push(e::movz64(R64::X4, 0, 0)); // 额外字节
    a.place(L_QL_LP);
    a.cbz(R64::X1, L_QL_RET);
    a.push(e::ldrb32(R64::X5, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X5, 0x0A));
    a.bcond(C64::Eq, L_QL_X);
    a.push(e::cmp_imm64(R64::X5, 0x09));
    a.bcond(C64::Eq, L_QL_X);
    a.push(e::cmp_imm64(R64::X5, 0x0D));
    a.bcond(C64::Eq, L_QL_X);
    a.push(e::cmp_imm64(R64::X5, 0x22));
    a.bcond(C64::Eq, L_QL_X);
    a.push(e::cmp_imm64(R64::X5, 0x5C));
    a.bcond(C64::Ne, L_QL_N);
    a.place(L_QL_X);
    a.push(e::add_imm64(R64::X4, R64::X4, 1, false));
    a.place(L_QL_N);
    a.push(e::add_imm64(R64::X2, R64::X2, 1, false));
    a.push(e::sub_imm64(R64::X1, R64::X1, 1, false));
    a.b(L_QL_LP);
    a.place(L_QL_RET);
    a.push(e::ldr64(R64::X0, R64::X0, 8));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X4));
    a.push(e::ret());
    a.place(L_QESC_APP);
    a.push(e::ldr64(R64::X2, R64::X0, 8)); // len
    a.push(e::add_imm64(R64::X3, R64::X0, 16, false)); // 源游标
    a.push(e::mov_reg64(R64::X4, R64::X1)); // 目标游标
    a.place(L_QA_LP);
    a.cbz(R64::X2, L_QA_RET);
    a.push(e::ldrb32(R64::X5, R64::X3, 0));
    a.push(e::cmp_imm64(R64::X5, 0x0A));
    a.bcond(C64::Eq, L_QA_N);
    a.push(e::cmp_imm64(R64::X5, 0x09));
    a.bcond(C64::Eq, L_QA_T);
    a.push(e::cmp_imm64(R64::X5, 0x0D));
    a.bcond(C64::Eq, L_QA_R);
    a.push(e::cmp_imm64(R64::X5, 0x22));
    a.bcond(C64::Eq, L_QA_S);
    a.push(e::cmp_imm64(R64::X5, 0x5C));
    a.bcond(C64::Eq, L_QA_S);
    a.push(e::strb32(R64::X5, R64::X4, 0)); // 普通字节
    a.push(e::add_imm64(R64::X4, R64::X4, 1, false));
    a.push(e::add_imm64(R64::X3, R64::X3, 1, false));
    a.push(e::sub_imm64(R64::X2, R64::X2, 1, false));
    a.b(L_QA_LP);
    a.place(L_QA_N);
    a.push(e::movz64(R64::X6, 0x6E, 0)); // n
    a.b(L_QA_W);
    a.place(L_QA_T);
    a.push(e::movz64(R64::X6, 0x74, 0)); // t
    a.b(L_QA_W);
    a.place(L_QA_R);
    a.push(e::movz64(R64::X6, 0x72, 0)); // r
    a.b(L_QA_W);
    a.place(L_QA_S);
    a.push(e::mov_reg64(R64::X6, R64::X5)); // " 与 \ 原样
    a.place(L_QA_W);
    a.push(e::movz64(R64::X7, 0x5C, 0)); // \\
    a.push(e::strb32(R64::X7, R64::X4, 0));
    a.push(e::add_imm64(R64::X4, R64::X4, 1, false));
    a.push(e::strb32(R64::X6, R64::X4, 0));
    a.push(e::add_imm64(R64::X4, R64::X4, 1, false));
    a.push(e::add_imm64(R64::X3, R64::X3, 1, false));
    a.push(e::sub_imm64(R64::X2, R64::X2, 1, false));
    a.b(L_QA_LP);
    a.place(L_QA_RET);
    a.push(e::mov_reg64(R64::X0, R64::X4));
    a.push(e::ret());
    // ---- rt_repr_len
    a.place(L_RLEN);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::cmp_imm64(R64::X20, 64));
    a.bcond(C64::Hi, L_RL_TRUNC);
    a.push(e::ldr64(R64::X9, R64::X19, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_RL_INT);
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Eq, L_RL_FLT);
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RL_STR);
    a.push(e::cmp_imm64(R64::X9, 4));
    a.bcond(C64::Eq, L_RL_BOOL);
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Eq, L_RL_NULL);
    a.push(e::cmp_imm64(R64::X9, 6));
    a.bcond(C64::Eq, L_RL_FN);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_RL_ARR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_RL_DICT);
    a.push(e::cmp_imm64(R64::X9, 9));
    a.bcond(C64::Eq, L_RL_BUILTIN);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_RL_BIG);
    a.load_static(R64::X0, SY_MSG_TYPE);
    a.push(e::movz64(R64::X1, MSG_TYPE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RL_TRUNC);
    a.push(e::movz64(R64::X0, 9, 0));
    a.b(L_RL_RET);
    a.place(L_RL_INT);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::add_imm64(R64::X1, R64::Sp, 63, false));
    a.bl(L_ITOB);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 64, false));
    a.b(L_RL_RET);
    a.place(L_RL_FLT);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 768, false));
    a.push(e::mov_sp64(R64::X1));
    a.bl(L_FLT_SVC);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 768, false));
    a.b(L_RL_RET);
    a.place(L_RL_BIG);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.bl(L_BIGTS);
    a.push(e::ldr64(R64::X0, R64::X0, 8));
    a.b(L_RL_RET);
    a.place(L_RL_STR);
    a.push(e::ldr64(R64::X0, R64::X19, 8)); // StrObj*
    a.cbz(R64::X20, L_RL_STR0);
    a.bl(L_QESC_LEN); // D339：与 引 同一转义核
    a.push(e::add_imm64(R64::X0, R64::X0, 2, false));
    a.b(L_RL_RET);
    a.place(L_RL_STR0);
    a.push(e::ldr64(R64::X0, R64::X0, 8));
    a.b(L_RL_RET);
    a.place(L_RL_BOOL);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::movz64(R64::X0, S_FALSE.len() as u16, 0));
    a.cbz(R64::X9, L_RL_RET);
    a.push(e::movz64(R64::X0, S_TRUE.len() as u16, 0));
    a.b(L_RL_RET);
    a.place(L_RL_NULL);
    a.push(e::movz64(R64::X0, S_NULL.len() as u16, 0));
    a.b(L_RL_RET);
    a.place(L_RL_BUILTIN);
    a.push(e::movz64(R64::X0, 18, 0));
    a.b(L_RL_RET);
    a.place(L_RL_FN);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.bl(L_FNSTR);
    a.push(e::ldr64(R64::X0, R64::X0, 8));
    a.b(L_RL_RET);
    // ARR：2 + Σ(elem, nested+1) + 2*(n−1)
    a.place(L_RL_ARR);
    a.push(e::ldr64(R64::X23, R64::X19, 8));
    a.push(e::ldr64(R64::X22, R64::X23, 24));
    a.push(e::ldr64(R64::X23, R64::X23, 8));
    a.push(e::movz64(R64::X21, 2, 0));
    a.push(e::movz64(R64::X24, 1, 0));
    a.place(L_RL_AL);
    a.cbz(R64::X23, L_RL_AD);
    a.cbnz(R64::X24, L_RL_AL_GO);
    a.push(e::add_imm64(R64::X21, R64::X21, 2, false));
    a.place(L_RL_AL_GO);
    a.push(e::movz64(R64::X24, 0, 0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::add_imm64(R64::X1, R64::X20, 1, false));
    a.bl(L_RLEN);
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X0));
    a.push(e::add_imm64(R64::X22, R64::X22, 16, false));
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_RL_AL);
    a.place(L_RL_AD);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.b(L_RL_RET);
    // DICT：2 + Σ(keylen+4 + val(nested+1)) + 2*(n−1)
    a.place(L_RL_DICT);
    a.push(e::ldr64(R64::X23, R64::X19, 8));
    a.push(e::ldr64(R64::X22, R64::X23, 24));
    a.push(e::ldr64(R64::X23, R64::X23, 8));
    a.push(e::movz64(R64::X21, 2, 0));
    a.push(e::movz64(R64::X24, 1, 0));
    a.place(L_RL_DL);
    a.cbz(R64::X23, L_RL_DD);
    a.cbnz(R64::X24, L_RL_DL_GO);
    a.push(e::add_imm64(R64::X21, R64::X21, 2, false));
    a.place(L_RL_DL_GO);
    a.push(e::movz64(R64::X24, 0, 0));
    a.push(e::ldr64(R64::X0, R64::X22, 0)); // key StrObj*
    a.bl(L_QESC_LEN); // D339：键走同一转义核
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X0));
    a.push(e::add_imm64(R64::X21, R64::X21, 4, false));
    a.push(e::add_imm64(R64::X0, R64::X22, 8, false));
    a.push(e::add_imm64(R64::X1, R64::X20, 1, false));
    a.bl(L_RLEN);
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X0));
    a.push(e::add_imm64(R64::X22, R64::X22, 24, false));
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_RL_DL);
    a.place(L_RL_DD);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.place(L_RL_RET);
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 96, PairMode::Post));
    a.push(e::ret());
    // ---- rt_repr_app
    a.place(L_RAPP);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X22, R64::X1));
    a.push(e::mov_reg64(R64::X20, R64::X2));
    a.push(e::cmp_imm64(R64::X20, 64));
    a.bcond(C64::Hi, L_RA_TRUNC);
    a.push(e::ldr64(R64::X9, R64::X19, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_RA_INT);
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Eq, L_RA_FLT);
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RA_STR);
    a.push(e::cmp_imm64(R64::X9, 4));
    a.bcond(C64::Eq, L_RA_BOOL);
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Eq, L_RA_NULL);
    a.push(e::cmp_imm64(R64::X9, 6));
    a.bcond(C64::Eq, L_RA_FN);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_RA_ARR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_RA_DICT);
    a.push(e::cmp_imm64(R64::X9, 9));
    a.bcond(C64::Eq, L_RA_BUILTIN);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_RA_BIG);
    a.load_static(R64::X0, SY_MSG_TYPE);
    a.push(e::movz64(R64::X1, MSG_TYPE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RA_TRUNC);
    a.push(e::movz64(R64::X9, 0x80E3, 0));
    a.push(e::movk64(R64::X9, 0xE288, 1));
    a.push(e::movk64(R64::X9, 0xA680, 2));
    a.push(e::movk64(R64::X9, 0x80E3, 3));
    a.push(e::str64(R64::X9, R64::X22, 0));
    a.push(e::movz64(R64::X9, 0x89, 0));
    a.push(e::strb32(R64::X9, R64::X22, 8));
    a.push(e::add_imm64(R64::X0, R64::X22, 9, false));
    a.b(L_RA_DONE);
    a.place(L_RA_INT);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::add_imm64(R64::X1, R64::Sp, 63, false));
    a.bl(L_ITOB);
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X2, R64::X21));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::add_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_FLT);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.bl(L_FLT_SVC);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_BIG);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.bl(L_BIGTS);
    a.push(e::ldr64(R64::X2, R64::X0, 8));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::add_imm64(R64::X1, R64::X0, 16, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_STR);
    a.push(e::ldr64(R64::X9, R64::X19, 8)); // StrObj*
    a.cbz(R64::X20, L_RA_STR_GO);
    a.push(e::mov_reg64(R64::X10, R64::X9));
    a.push(e::movz64(R64::X9, 34, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.bl(L_QESC_APP); // D339：与 引 同一转义核
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::movz64(R64::X9, 34, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_STR_GO);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::ldr64(R64::X2, R64::X9, 8));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::add_imm64(R64::X1, R64::X9, 16, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_BOOL);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.cbz(R64::X9, L_RA_BF);
    a.load_static(R64::X1, SY_TRUE);
    a.push(e::movz64(R64::X2, S_TRUE.len() as u16, 0));
    a.b(L_RA_BW);
    a.place(L_RA_BF);
    a.load_static(R64::X1, SY_FALSE);
    a.push(e::movz64(R64::X2, S_FALSE.len() as u16, 0));
    a.place(L_RA_BW);
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_NULL);
    a.load_static(R64::X1, SY_NULL);
    a.push(e::movz64(R64::X2, S_NULL.len() as u16, 0));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_BUILTIN);
    a.load_static(R64::X1, SY_BUILTIN);
    a.push(e::movz64(R64::X2, 18, 0));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    a.place(L_RA_FN);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.bl(L_FNSTR);
    a.push(e::ldr64(R64::X2, R64::X0, 8));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::add_imm64(R64::X1, R64::X0, 16, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    // ARR：'[' 元素 ", " … ']'
    a.place(L_RA_ARR);
    a.push(e::ldr64(R64::X23, R64::X19, 8));
    a.push(e::ldr64(R64::X21, R64::X23, 24));
    a.push(e::ldr64(R64::X23, R64::X23, 8));
    a.push(e::movz64(R64::X24, 1, 0));
    a.push(e::movz64(R64::X9, 91, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.place(L_RA_AL);
    a.cbz(R64::X23, L_RA_AD);
    a.cbnz(R64::X24, L_RA_AG);
    a.push(e::movz64(R64::X9, 44, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::movz64(R64::X9, 32, 0));
    a.push(e::strb32(R64::X9, R64::X22, 1));
    a.push(e::add_imm64(R64::X22, R64::X22, 2, false));
    a.place(L_RA_AG);
    a.push(e::movz64(R64::X24, 0, 0));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::add_imm64(R64::X2, R64::X20, 1, false));
    a.bl(L_RAPP);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::add_imm64(R64::X21, R64::X21, 16, false));
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_RA_AL);
    a.place(L_RA_AD);
    a.push(e::movz64(R64::X9, 93, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_RA_DONE);
    // DICT：'{' "键": 值 ", " … '}'
    a.place(L_RA_DICT);
    a.push(e::ldr64(R64::X23, R64::X19, 8));
    a.push(e::ldr64(R64::X21, R64::X23, 24));
    a.push(e::ldr64(R64::X23, R64::X23, 8));
    a.push(e::movz64(R64::X24, 1, 0));
    a.push(e::movz64(R64::X9, 123, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.place(L_RA_DL);
    a.cbz(R64::X23, L_RA_DD);
    a.cbnz(R64::X24, L_RA_DG);
    a.push(e::movz64(R64::X9, 44, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::movz64(R64::X9, 32, 0));
    a.push(e::strb32(R64::X9, R64::X22, 1));
    a.push(e::add_imm64(R64::X22, R64::X22, 2, false));
    a.place(L_RA_DG);
    a.push(e::movz64(R64::X24, 0, 0));
    a.push(e::movz64(R64::X9, 34, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.push(e::ldr64(R64::X0, R64::X21, 0)); // key StrObj*
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.bl(L_QESC_APP); // D339：键走同一转义核
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::movz64(R64::X9, 34, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::movz64(R64::X9, 58, 0));
    a.push(e::strb32(R64::X9, R64::X22, 1));
    a.push(e::movz64(R64::X9, 32, 0));
    a.push(e::strb32(R64::X9, R64::X22, 2));
    a.push(e::add_imm64(R64::X22, R64::X22, 3, false));
    a.push(e::add_imm64(R64::X0, R64::X21, 8, false));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::add_imm64(R64::X2, R64::X20, 1, false));
    a.bl(L_RAPP);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::add_imm64(R64::X21, R64::X21, 24, false));
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_RA_DL);
    a.place(L_RA_DD);
    a.push(e::movz64(R64::X9, 125, 0));
    a.push(e::strb32(R64::X9, R64::X22, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.place(L_RA_DONE);
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 96, PairMode::Post));
    a.push(e::ret());
    // ---- rt_fn_to_str：x0=ClosureObj* → x0=StrObj*（x86 emit_fn_to_str 同构；
    //      匿名（name_len=0）→〈函数〉，有名→〈函数 名〉）
    a.place(L_FNSTR);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::str64(R64::X23, R64::Sp, 48));
    a.push(e::ldr64(R64::X9, R64::X0, 0)); // info*
    a.push(e::ldr64(R64::X21, R64::X9, 32));
    a.push(e::ldr64(R64::X22, R64::X9, 40));
    a.push(e::movz64(R64::X0, 12, 0));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X22));
    a.cbz(R64::X22, L_FT_ANON);
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.place(L_FT_ANON);
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // bytes
    a.push(e::mov_reg64(R64::X19, R64::X0)); // cursor
    a.load_static(R64::X1, SY_FNPFX);
    a.push(e::movz64(R64::X2, 9, 0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X19, R64::X19, 9, false));
    a.cbz(R64::X22, L_FT_SUF);
    a.push(e::movz64(R64::X9, 32, 0));
    a.push(e::strb32(R64::X9, R64::X19, 0));
    a.push(e::add_imm64(R64::X19, R64::X19, 1, false));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X19, R64::X19, R64::X22));
    a.place(L_FT_SUF);
    a.load_static(R64::X1, SY_FNSFX);
    a.push(e::movz64(R64::X2, 3, 0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X19, R64::X19, 3, false));
    a.push(e::sub_reg64(R64::X2, R64::X19, R64::X23));
    a.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    a.push(e::str64(R64::X2, R64::X9, 0));
    a.push(e::sub_imm64(R64::X0, R64::X23, 16, false));
    a.push(e::ldr64(R64::X23, R64::Sp, 48));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 64, PairMode::Post));
    a.push(e::ret());
    // ---- rt_arr_new：x0=count, x1=src Vals*（降址——elem i 在 src−16i）→
    //      x0=ArrObj*（元素独立块＋32B 头 rc=1 len=cap=count——x86 同锚；
    //      乘 16 走 MUL 常量寄存器——不引 LSL 形，白名单最小化）----
    a.place(L_ARRNEW);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // count
    a.push(e::mov_reg64(R64::X20, R64::X1)); // src
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X19, R64::X10)); // count*16（已 16 对齐）
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 元素块
    a.cbz(R64::X19, L_AN_SKIP);
    a.push(e::movz64(R64::X8, 0, 0)); // i = 0
    a.place(L_AN_CP);
    a.push(e::cmp_reg64(R64::X8, R64::X19));
    a.bcond(C64::Cs, L_AN_SKIP); // i ≥ count（无符号）
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X9, R64::X8, R64::X10)); // i*16
    a.push(e::sub_reg64(R64::X11, R64::X20, R64::X9)); // 源 Val* = src − 16i
    a.push(e::add_reg64(R64::X12, R64::X21, R64::X9)); // 目标槽
    a.push(e::ldr64(R64::X13, R64::X11, 0));
    a.push(e::str64(R64::X13, R64::X12, 0));
    a.push(e::ldr64(R64::X13, R64::X11, 8));
    a.push(e::str64(R64::X13, R64::X12, 8));
    a.push(e::add_imm64(R64::X8, R64::X8, 1, false));
    a.b(L_AN_CP);
    a.place(L_AN_SKIP);
    a.push(e::movz64(R64::X0, 32, 0)); // 头 32B
    a.bl(L_BUMP);
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::X0, 0)); // rc=1
    a.push(e::str64(R64::X19, R64::X0, 8)); // len
    a.push(e::str64(R64::X19, R64::X0, 16)); // cap
    a.push(e::str64(R64::X21, R64::X0, 24)); // elems
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 48, PairMode::Post));
    a.push(e::ret());
    // ---- rt_arr_push：x0=ArrObj*, x1=Val*（len<cap 原位写；否则 cap×2 新块
    //      整体拷贝——头指针永驻〔别名 D043〕；cap==0 起 4——x86 同锚，
    //      与 Rust min_non_zero_cap(16B 元素)=4 独立趋同〔取证档 §八①〕）----
    a.place(L_ARRPUSH);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // obj
    a.push(e::mov_reg64(R64::X20, R64::X1)); // val
    a.push(e::ldr64(R64::X21, R64::X19, 8)); // len
    a.push(e::ldr64(R64::X9, R64::X19, 16)); // cap
    a.push(e::cmp_reg64(R64::X21, R64::X9));
    a.bcond(C64::Cc, L_AP_WRITE); // len < cap → 原位写
    a.push(e::ldr64(R64::X9, R64::X19, 16));
    a.cbnz(R64::X9, L_AP_G1);
    a.push(e::movz64(R64::X9, 4, 0));
    a.b(L_AP_G2);
    a.place(L_AP_G1);
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X9)); // cap×2
    a.place(L_AP_G2);
    a.push(e::mov_reg64(R64::X22, R64::X9)); // newcap
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X9, R64::X10)); // newcap*16
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // 新块
    a.push(e::ldr64(R64::X1, R64::X19, 24)); // 旧块
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X2, R64::X21, R64::X10)); // len*16
    a.push(e::str64(R64::X23, R64::X19, 24)); // elems ← 新块
    a.push(e::str64(R64::X22, R64::X19, 16)); // cap ← newcap
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.bl(L_MEMCPY);
    a.place(L_AP_WRITE);
    a.push(e::ldr64(R64::X9, R64::X19, 24)); // elems
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X11, R64::X21, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X11)); // elems + len*16
    a.push(e::ldr64(R64::X12, R64::X20, 0));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.push(e::ldr64(R64::X12, R64::X20, 8));
    a.push(e::str64(R64::X12, R64::X9, 8));
    a.push(e::ldr64(R64::X11, R64::X19, 8));
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::str64(R64::X11, R64::X19, 8)); // len += 1
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 64, PairMode::Post));
    a.push(e::ret());
    // ---- rt_arr_pop：x0=ArrObj* → x0=tag, x1=pay（空 → die POP_EMPTY——
    //      不静默；叶函数——die 路径不返回，无帧）----
    a.place(L_ARRPOP);
    a.push(e::ldr64(R64::X9, R64::X0, 8)); // len
    a.cbnz(R64::X9, L_PP_OK);
    a.load_static(R64::X0, SY_POP_EMPTY);
    a.push(e::movz64(R64::X1, MSG_POP_EMPTY.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_PP_OK);
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::X0, 8)); // len -= 1
    a.push(e::ldr64(R64::X10, R64::X0, 24)); // elems
    a.push(e::movz64(R64::X11, 16, 0));
    a.push(e::mul64(R64::X9, R64::X9, R64::X11));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9));
    a.push(e::ldr64(R64::X0, R64::X10, 0)); // tag
    a.push(e::ldr64(R64::X1, R64::X10, 8)); // pay
    a.push(e::ret());
    // ---- rt_die：x0=msg ptr, x1=len（D257-6 起＝x86 emit_die 全语义域之 A64 面）----
    // 尝试栈先查（全部 die 变体经此单点）：非空 → 剥「原生运行时：」前缀（错： 裸
    // 消息不匹配按裸存）→ 存 ErrPtr/ErrLen → 弹记录恢复 sp/x29/depth → x30=catch;
    // ret；栈空落 die_hard——stderr 消息＋换行＋exit 127。
    // D315 已落行号尾（本函数下方自 CurLine 槽读装配）；调用栈块（D212 同文）仍挂账＝D316（须 Sel 锚表＋x29 链）。
    a.place(L_DIE);
    // D277：静态串头读——[x0-16]=slug 址、[x0-8]=slug 长（二进制槽零头→空码）。
    // 动态消息例程（die_typ/ix/dkey/seg/envmiss/assert/throw）走 L_DIE_KEEP。
    a.push(e::sub_imm64(R64::X9, R64::X0, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    load_addr(&mut a, R64::X12, lay.err_code_a);
    a.push(e::str64(R64::X10, R64::X12, 0));
    load_addr(&mut a, R64::X12, lay.err_code_l);
    a.push(e::str64(R64::X11, R64::X12, 0));
    a.place(L_DIE_KEEP);
    load_addr(&mut a, R64::X9, lay.try_sp);
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // 游标
    a.cbz(R64::X10, L_DIE_HARD);
    a.push(e::cmp_imm64(R64::X1, PREFIX.len() as u16));
    a.bcond(C64::Cc, L_DIE_BARE); // 短于前缀 → 裸存
    a.load_static(R64::X11, SY_PREFIX);
    a.push(e::ldr64(R64::X12, R64::X11, 0));
    a.push(e::ldr64(R64::X13, R64::X0, 0));
    a.push(e::cmp_reg64(R64::X12, R64::X13));
    a.bcond(C64::Ne, L_DIE_BARE);
    a.push(e::ldr64(R64::X12, R64::X11, 8));
    a.push(e::ldr64(R64::X13, R64::X0, 8));
    a.push(e::cmp_reg64(R64::X12, R64::X13));
    a.bcond(C64::Ne, L_DIE_BARE);
    a.push(e::ldrb32(R64::X12, R64::X11, 16)); // 「：」首字节
    a.push(e::ldrb32(R64::X13, R64::X0, 16));
    a.push(e::cmp_reg64(R64::X12, R64::X13));
    a.bcond(C64::Ne, L_DIE_BARE);
    a.push(e::ldrb32(R64::X12, R64::X11, 17));
    a.push(e::ldrb32(R64::X13, R64::X0, 17));
    a.push(e::cmp_reg64(R64::X12, R64::X13));
    a.bcond(C64::Ne, L_DIE_BARE);
    a.push(e::add_imm64(R64::X0, R64::X0, PREFIX.len() as u16, false)); // 剥前缀
    a.push(e::sub_imm64(R64::X1, R64::X1, PREFIX.len() as u16, false));
    a.place(L_DIE_BARE);
    load_addr(&mut a, R64::X12, lay.err_ptr);
    a.push(e::str64(R64::X0, R64::X12, 0));
    load_addr(&mut a, R64::X12, lay.err_len);
    a.push(e::str64(R64::X1, R64::X12, 0));
    a.push(e::sub_imm64(R64::X10, R64::X10, TRY_REC_A64 as u16, false));
    a.push(e::str64(R64::X10, R64::X9, 0)); // 弹记录
    load_addr(&mut a, R64::X11, lay.try_base);
    a.push(e::ldr64(R64::X11, R64::X11, 0));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X10)); // 记录基
    a.push(e::ldr64(R64::X12, R64::X11, 0)); // sp
    a.push(e::ldr64(R64::X13, R64::X11, 8)); // x29
    a.push(e::ldr64(R64::X14, R64::X11, 16)); // catch
    a.push(e::ldr64(R64::X15, R64::X11, 24)); // depth
    a.push(e::ldr64(R64::X17, R64::X11, 32)); // curinfo（D316）
    load_addr(&mut a, R64::X16, lay.depth);
    a.push(e::str64(R64::X15, R64::X16, 0)); // 护栏计数随记录恢复
    load_addr(&mut a, R64::X16, lay.cur_info);
    a.push(e::str64(R64::X17, R64::X16, 0)); // CurInfo 随记录恢复（D316）
    a.push(e::add_imm64(R64::Sp, R64::X12, 0, false));
    a.push(e::mov_reg64(R64::X29, R64::X13));
    a.push(e::mov_reg64(R64::X30, R64::X14)); // → catch
    a.push(e::ret());
    a.place(L_DIE_HARD);
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 2, 0)); // fd=2 stderr
    a.bl(L_WRITE);
    // —— **D315 行号尾**（D064：与 VM `（第 N 行）` 逐字同形）——
    // 只在硬死路径追加（接住路径存裸消息——x86 `die_hard` 同律）。
    // 装配蓝本＝`rt_warn` 既有行号尾（SY_LINE_PRE/SUF＋L_ITOB）；此处行号
    // **自 CurLine 槽读**（`Ins::Line` 写入），非调用方传入。
    a.load_static(R64::X1, SY_LINE_PRE);
    a.push(e::movz64(R64::X2, S_LINE_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    load_addr(&mut a, R64::X9, lay.cur_line);
    a.push(e::ldr64(R64::X0, R64::X9, 0)); // 当前行号
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::add_imm64(R64::X1, R64::Sp, 31, false)); // 排他尾
    a.bl(L_ITOB); // x0=len（x1=尾保持）
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X2)); // 起点 = 尾 − len
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 32, false));
    a.load_static(R64::X1, SY_LINE_SUF);
    a.push(e::movz64(R64::X2, S_LINE_SUF.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    // ================= D316：调用栈块（x86 emit_die_trace 同构） =================
    // 数据面：CurInfo 槽→die 帧 INFO（pid/nprotos/两派发返回址/锚表/code_end）；
    // 帧链：x29→[x29]=上一帧、[x29+8]=返回址；[返回址∈proto 域] 记帧。
    // 分类：返回址==bg_call 或 L_RTCALL 的 blr 后一字 ⇒ 昙雪帧（跳过自身），
    // 否则 helper 帧（首个 proto 命中＝die 帧同 proto——skip_first 跳一次）。
    // 与 x86 逐字同形：头＋die 帧＋≤15 walk 帧＋cap 16 的省略行。
    load_addr(&mut a, R64::X10, lay.cur_info);
    a.push(e::ldr64(R64::X28, R64::X10, 0)); // info*
    a.cbz(R64::X28, L_TR_END); // 0＝手工装机器码/无元数据——不印栈（57 栅栏零改）
    a.push(e::ldr64(R64::X20, R64::X28, A64_INF_PID as i64));
    a.push(e::movz64(R64::X21, A64_INF_SIZE as u16, 0));
    a.push(e::mul64(R64::X20, R64::X20, R64::X21));
    a.push(e::sub_reg64(R64::X24, R64::X28, R64::X20)); // INFO 表基
    a.push(e::ldr64(R64::X25, R64::X28, A64_INF_NPROTOS as i64));
    a.push(e::ldr64(R64::X26, R64::X28, A64_INF_DISPATCH_BG as i64));
    a.push(e::ldr64(R64::X27, R64::X28, A64_INF_DISPATCH_RC as i64));
    // —— 头：\n调用栈（内→外）： ——
    a.load_static(R64::X1, SY_TRACE_HEAD);
    a.push(e::movz64(R64::X2, TRACE_HEAD.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    // —— die 帧：\n  于 {名} 第 {行} 行 ——
    a.load_static(R64::X1, SY_TRACE_PRE);
    a.push(e::movz64(R64::X2, TRACE_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::ldr64(R64::X1, R64::X28, 32)); // name_ptr
    a.push(e::ldr64(R64::X2, R64::X28, 40)); // name_len
    a.cbnz(R64::X2, L_TR_ND_PRN);
    a.push(e::cmp_reg64(R64::X28, R64::X24)); // 无名：pid0→主，否则匿名
    a.bcond(C64::Eq, L_TR_ND_MAIN);
    a.load_static(R64::X1, SY_TRACE_NAME_ANON);
    a.push(e::movz64(R64::X2, TRACE_NAME_ANON.len() as u16, 0));
    a.b(L_TR_ND_PRN);
    a.place(L_TR_ND_MAIN);
    a.load_static(R64::X1, SY_TRACE_NAME_MAIN);
    a.push(e::movz64(R64::X2, TRACE_NAME_MAIN.len() as u16, 0));
    a.place(L_TR_ND_PRN);
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.load_static(R64::X1, SY_TRACE_MID);
    a.push(e::movz64(R64::X2, TRACE_MID.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    load_addr(&mut a, R64::X9, lay.cur_line);
    a.push(e::ldr64(R64::X0, R64::X9, 0));
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false));
    a.bl(L_ITOB); // x0=len（x1=尾保持）
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X2));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 32, false));
    a.load_static(R64::X1, SY_TRACE_SUF);
    a.push(e::movz64(R64::X2, TRACE_SUF.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    // —— 走链：分类起点（昙雪帧跳自身；helper 帧 skip_first＝1） ——
    a.push(e::mov_reg64(R64::X19, R64::X29));
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 544, false)); // 16×32B 帧缓冲＋32B 草稿
    a.push(e::mov_sp64(R64::X22));
    a.push(e::movz64(R64::X21, 0, 0)); // count
    a.push(e::movz64(R64::X20, 0, 0)); // prev
    a.cbz(R64::X19, L_TR_DONE);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X26));
    a.bcond(C64::Eq, L_TR_SKIP);
    a.push(e::cmp_reg64(R64::X9, R64::X27));
    a.bcond(C64::Eq, L_TR_SKIP);
    // helper die：仅当当前帧返回址落在 **CurInfo 自身 proto** 时 skip_first（首个
    // proto 命中＝die 帧同 proto）；若 helper 是 bg_call 前置面（参数过多/缺参前
    // 裁决），返回址在调用方 proto——首命中是调用方帧，必须记，不得跳。
    a.push(e::movz64(R64::X23, 1, 0));
    a.push(e::ldr64(R64::X10, R64::X28, 0)); // CurInfo.entry
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cc, L_TR_NOSKIP);
    a.push(e::ldr64(R64::X10, R64::X28, A64_INF_CODE_END as i64));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_TR_NOSKIP);
    a.b(L_TR_WALK);
    a.place(L_TR_NOSKIP);
    a.push(e::movz64(R64::X23, 0, 0));
    a.b(L_TR_WALK);
    a.place(L_TR_SKIP);
    a.push(e::ldr64(R64::X19, R64::X19, 0)); // 昙雪帧——跳过自身
    a.push(e::movz64(R64::X23, 0, 0));
    a.place(L_TR_WALK);
    // 守卫：nxt≠0 且 nxt>prev（调用方帧恒高位——链残断即停走照印）
    a.place(L_TR_LP);
    a.cbz(R64::X19, L_TR_DONE);
    a.cbz(R64::X20, L_TR_GD);
    a.push(e::cmp_reg64(R64::X19, R64::X20));
    a.bcond(C64::Ls, L_TR_DONE);
    a.place(L_TR_GD);
    a.push(e::mov_reg64(R64::X20, R64::X19)); // prev = cur
    a.push(e::ldr64(R64::X9, R64::X19, 8)); // ret
    a.push(e::movz64(R64::X10, 0, 0)); // i
    a.push(e::mov_reg64(R64::X11, R64::X24)); // info_i
    a.place(L_TR_SCAN);
    a.push(e::cmp_reg64(R64::X10, R64::X25));
    a.bcond(C64::Cs, L_TR_ADV); // 无命中
    a.push(e::ldr64(R64::X12, R64::X11, 0)); // entry
    a.push(e::cmp_reg64(R64::X9, R64::X12));
    a.bcond(C64::Cc, L_TR_NEXT);
    a.push(e::ldr64(R64::X13, R64::X11, A64_INF_CODE_END as i64));
    a.push(e::cmp_reg64(R64::X9, R64::X13));
    a.bcond(C64::Cc, L_TR_FOUND);
    a.place(L_TR_NEXT);
    a.push(e::add_imm64(R64::X11, R64::X11, A64_INF_SIZE as u16, false));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TR_SCAN);
    a.place(L_TR_FOUND);
    a.cbz(R64::X23, L_TR_STORE);
    a.push(e::movz64(R64::X23, 0, 0)); // skip_first 一次性
    a.b(L_TR_ADV);
    a.place(L_TR_STORE);
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false)); // count++
    a.push(e::cmp_imm64(R64::X21, 16));
    a.bcond(C64::Hi, L_TR_ADV); // >16 不入缓冲（计数照走）
    a.push(e::ldr64(R64::X12, R64::X11, 32)); // name_ptr
    a.push(e::str64(R64::X12, R64::X22, 0));
    a.push(e::ldr64(R64::X12, R64::X11, 40)); // name_len
    a.push(e::str64(R64::X12, R64::X22, 8));
    // 锚查行：rel = ret − entry；(u32 off,u32 行) 线性扫取 ≤rel 末项
    a.push(e::ldr64(R64::X12, R64::X11, 0));
    a.push(e::sub_reg64(R64::X9, R64::X9, R64::X12)); // rel
    a.push(e::ldr64(R64::X13, R64::X11, A64_INF_ANCH_PTR as i64));
    a.push(e::ldr64(R64::X14, R64::X11, A64_INF_ANCH_CNT as i64));
    a.push(e::movz64(R64::X15, 0, 0)); // 兜底行 0
    a.cbz(R64::X14, L_TR_ALDONE);
    a.push(e::ldrw32(R64::X15, R64::X13, 4)); // 首 line
    a.push(e::add_imm64(R64::X13, R64::X13, 8, false));
    a.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    a.place(L_TR_AL);
    a.cbz(R64::X14, L_TR_ALDONE);
    a.push(e::ldrw32(R64::X12, R64::X13, 0)); // off
    a.push(e::cmp_reg64(R64::X12, R64::X9));
    a.bcond(C64::Hi, L_TR_ALDONE); // off > rel——上一项即所求
    a.push(e::ldrw32(R64::X15, R64::X13, 4));
    a.push(e::add_imm64(R64::X13, R64::X13, 8, false));
    a.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    a.b(L_TR_AL);
    a.place(L_TR_ALDONE);
    a.push(e::str64(R64::X15, R64::X22, 16)); // line
    a.push(e::str64(R64::X11, R64::X22, 24)); // info*
    a.push(e::add_imm64(R64::X22, R64::X22, 32, false));
    a.place(L_TR_ADV);
    a.push(e::ldr64(R64::X19, R64::X19, 0)); // nxt
    a.b(L_TR_LP);
    // —— 印缓冲帧（≤15；die 帧已先行＝cap 16 含 die） ——
    a.place(L_TR_DONE);
    a.push(e::mov_sp64(R64::X22)); // 游标复位
    a.push(e::movz64(R64::X15, 0, 0)); // 印计数
    a.place(L_TR_PP);
    a.push(e::cmp_reg64(R64::X15, R64::X21));
    a.bcond(C64::Cs, L_TR_PD);
    a.push(e::cmp_imm64(R64::X15, 15));
    a.bcond(C64::Cs, L_TR_PD);
    a.load_static(R64::X1, SY_TRACE_PRE);
    a.push(e::movz64(R64::X2, TRACE_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::ldr64(R64::X1, R64::X22, 0));
    a.push(e::ldr64(R64::X2, R64::X22, 8));
    a.cbnz(R64::X2, L_TR_NF_PRN);
    a.push(e::ldr64(R64::X9, R64::X22, 24));
    a.push(e::cmp_reg64(R64::X9, R64::X24));
    a.bcond(C64::Eq, L_TR_NF_MAIN);
    a.load_static(R64::X1, SY_TRACE_NAME_ANON);
    a.push(e::movz64(R64::X2, TRACE_NAME_ANON.len() as u16, 0));
    a.b(L_TR_NF_PRN);
    a.place(L_TR_NF_MAIN);
    a.load_static(R64::X1, SY_TRACE_NAME_MAIN);
    a.push(e::movz64(R64::X2, TRACE_NAME_MAIN.len() as u16, 0));
    a.place(L_TR_NF_PRN);
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.load_static(R64::X1, SY_TRACE_MID);
    a.push(e::movz64(R64::X2, TRACE_MID.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::ldr64(R64::X0, R64::X22, 16));
    a.push(e::add_imm64(R64::X1, R64::Sp, 544, false)); // 草稿排他尾（缓冲尾 32B）
    a.bl(L_ITOB);
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X2));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.load_static(R64::X1, SY_TRACE_SUF);
    a.push(e::movz64(R64::X2, TRACE_SUF.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::X22, R64::X22, 32, false));
    a.push(e::add_imm64(R64::X15, R64::X15, 1, false));
    a.b(L_TR_PP);
    a.place(L_TR_PD);
    // 省略行：总数＝walk 数＋die 帧；>16 印「…（共 N 帧）」
    a.push(e::add_imm64(R64::X20, R64::X21, 1, false));
    a.push(e::cmp_imm64(R64::X20, 16));
    a.bcond(C64::Ls, L_TR_END);
    a.load_static(R64::X1, SY_TRACE_OMIT_PRE);
    a.push(e::movz64(R64::X2, TRACE_OMIT_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::add_imm64(R64::X1, R64::Sp, 544, false));
    a.bl(L_ITOB);
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X2));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.load_static(R64::X1, SY_TRACE_OMIT_SUF);
    a.push(e::movz64(R64::X2, TRACE_OMIT_SUF.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.place(L_TR_END);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 544, false));
    a.load_static(R64::X1, SY_NL);
    a.push(e::movz64(R64::X0, 2, 0));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_WRITE);
    a.push(e::movz64(R64::X0, 127, 0));
    a.push(e::movz64(R64::X8, 93, 0));
    a.push(e::svc(0));
    // ---- rt_die_typ：x0=前缀 ptr, x1=前缀 len, x2=tag →「前缀＋名(tag)」→ die
    //      （typ 选择链＝x86 emit_die_typ 同表：INT/FLT/BIG→数、STR→文字、
    //      BOOL→真假值、NULL→空、ARR→数组、DICT→字典、FN/未知→函数）----
    a.place(L_DIETYP);
    // D277：前缀串头读（x0 仍是静态前缀——分类与 x86 die_typ 同点）；末端走 KEEP
    a.push(e::sub_imm64(R64::X9, R64::X0, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    load_addr(&mut a, R64::X12, lay.err_code_a);
    a.push(e::str64(R64::X10, R64::X12, 0));
    load_addr(&mut a, R64::X12, lay.err_code_l);
    a.push(e::str64(R64::X11, R64::X12, 0));
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // 前缀 ptr
    a.push(e::mov_reg64(R64::X20, R64::X1)); // 前缀 len
    a.push(e::mov_reg64(R64::X21, R64::X2)); // tag
    a.push(e::cmp_imm64(R64::X21, 1));
    a.bcond(C64::Eq, L_DT_NUM);
    a.push(e::cmp_imm64(R64::X21, 2));
    a.bcond(C64::Eq, L_DT_NUM);
    a.push(e::cmp_imm64(R64::X21, 10));
    a.bcond(C64::Eq, L_DT_NUM);
    a.push(e::cmp_imm64(R64::X21, 3));
    a.bcond(C64::Eq, L_DT_STR);
    a.push(e::cmp_imm64(R64::X21, 4));
    a.bcond(C64::Eq, L_DT_BOOL);
    a.push(e::cmp_imm64(R64::X21, 5));
    a.bcond(C64::Eq, L_DT_NULL);
    a.push(e::cmp_imm64(R64::X21, 7));
    a.bcond(C64::Eq, L_DT_ARR);
    a.push(e::cmp_imm64(R64::X21, 8));
    a.bcond(C64::Eq, L_DT_DICT);
    a.load_static(R64::X22, SY_T_FN); // FN/BUILTIN/未知 → 函数（type_name 同构）
    a.push(e::movz64(R64::X23, S_T_FN.len() as u16, 0));
    a.b(L_DT_GO);
    a.place(L_DT_NUM);
    a.load_static(R64::X22, SY_T_NUM);
    a.push(e::movz64(R64::X23, S_T_NUM.len() as u16, 0));
    a.b(L_DT_GO);
    a.place(L_DT_STR);
    a.load_static(R64::X22, SY_T_STR);
    a.push(e::movz64(R64::X23, S_T_STR.len() as u16, 0));
    a.b(L_DT_GO);
    a.place(L_DT_BOOL);
    a.load_static(R64::X22, SY_T_BOOL);
    a.push(e::movz64(R64::X23, S_T_BOOL.len() as u16, 0));
    a.b(L_DT_GO);
    a.place(L_DT_NULL);
    a.load_static(R64::X22, SY_NULL);
    a.push(e::movz64(R64::X23, S_NULL.len() as u16, 0));
    a.b(L_DT_GO);
    a.place(L_DT_ARR);
    a.load_static(R64::X22, SY_T_ARR);
    a.push(e::movz64(R64::X23, S_T_ARR.len() as u16, 0));
    a.b(L_DT_GO);
    a.place(L_DT_DICT);
    a.load_static(R64::X22, SY_T_DICT);
    a.push(e::movz64(R64::X23, S_T_DICT.len() as u16, 0));
    a.place(L_DT_GO);
    a.push(e::add_reg64(R64::X0, R64::X20, R64::X23)); // 总长 = 前缀＋名
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0)); // bytes
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY); // 前缀
    a.push(e::add_reg64(R64::X0, R64::X24, R64::X20));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::mov_reg64(R64::X2, R64::X23));
    a.bl(L_MEMCPY); // 名(tag)
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.push(e::add_reg64(R64::X1, R64::X20, R64::X23));
    a.b(L_DIE_KEEP);
    // ---- rt_die_ix：x0=i, x1=len →「数组下标越界：{i}（长度 {len}）」→ die
    //      （文案＝vm norm_index 逐字〔x86 emit_die_ix 同锚〕；草稿区帧内 32B——
    //      int_to_buf 排他尾向下写）----
    a.place(L_DIEIX);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("下标越界"),
        "下标越界".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -112, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // i（原始——文案逐字）
    a.push(e::mov_reg64(R64::X20, R64::X1)); // len
    a.push(e::movz64(
        R64::X0,
        (IX_A.len() + 21 + IX_B.len() + 21 + IX_C.len()) as u16,
        0,
    ));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 头
    a.push(e::mov_reg64(R64::X25, R64::X0)); // 游标
    a.load_static(R64::X1, SY_IX_A);
    a.push(e::movz64(R64::X2, IX_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, IX_A.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X19)); // itoa(i)
    a.push(e::add_imm64(R64::X1, R64::Sp, 111, false)); // 草稿排他尾
    a.bl(L_ITOB);
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X2)); // 游标先推进（memcpy 消费 x2→0）
    a.bl(L_MEMCPY);
    a.load_static(R64::X1, SY_IX_B);
    a.push(e::movz64(R64::X2, IX_B.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, IX_B.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X20)); // itoa(len)
    a.push(e::add_imm64(R64::X1, R64::Sp, 111, false));
    a.bl(L_ITOB);
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X2)); // 游标先推进（memcpy 消费 x2→0）
    a.bl(L_MEMCPY);
    a.load_static(R64::X1, SY_IX_C);
    a.push(e::movz64(R64::X2, IX_C.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, IX_C.len() as u16, false)); // 尾段游标亦推进（x86 emit_typ_piece 同锚——总长含 IX_C）
    a.push(e::mov_reg64(R64::X0, R64::X21)); // 头
    a.push(e::sub_reg64(R64::X1, R64::X25, R64::X21)); // 总长 = 游标 − 头
    a.b(L_DIE_KEEP);
    // ---- 之二十三：L_DIE_DEEP——递归超深动态诊断（x86 rt_die_deep 同字）----
    // 入：x0=帧数、x1=名 ptr、x2=名长（0→"?"）；码＝「递归过深」；可接住性走 L_DIE_KEEP。
    a.place(L_DIE_DEEP);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("递归过深"),
        "递归过深".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -112, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // 帧数
    a.cbz(R64::X2, L_DD_QM);
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.b(L_DD_NAMED);
    a.place(L_DD_QM);
    a.load_static(R64::X1, SY_QM2);
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::movz64(R64::X24, 1, 0));
    a.place(L_DD_NAMED);
    a.push(e::movz64(
        R64::X0,
        (DEEP_A_DYN.len() + 20 + DEEP_B_DYN.len() + DEEP_C_DYN.len()) as u16,
        0,
    ));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X24));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 头
    a.push(e::mov_reg64(R64::X25, R64::X0)); // 游标
    a.load_static(R64::X1, SY_DEEP_A2);
    a.push(e::movz64(R64::X2, DEEP_A_DYN.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, DEEP_A_DYN.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X19)); // itoa 帧数
    a.push(e::add_imm64(R64::X1, R64::Sp, 111, false)); // 草稿排他尾
    a.bl(L_ITOB);
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X2));
    a.bl(L_MEMCPY);
    a.load_static(R64::X1, SY_DEEP_B2);
    a.push(e::movz64(R64::X2, DEEP_B_DYN.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, DEEP_B_DYN.len() as u16, false));
    a.push(e::mov_reg64(R64::X1, R64::X20)); // 名
    a.push(e::mov_reg64(R64::X2, R64::X24));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X24));
    a.load_static(R64::X1, SY_DEEP_C2);
    a.push(e::movz64(R64::X2, DEEP_C_DYN.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, DEEP_C_DYN.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X21)); // 头
    a.push(e::sub_reg64(R64::X1, R64::X25, R64::X21)); // 总长
    a.b(L_DIE_KEEP);
    // ---- D326：rt_die_ix_big——x0=BigObj*, x1=len →「数组下标越界：{big}（长度 {len}）」
    //      → die。BIG 十进制经 L_BIGTS 现转，不再先卷 i64::MAX；码同 L_DIEIX。
    a.place(L_DIEIXB);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("下标越界"),
        "下标越界".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -112, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // BigObj*
    a.push(e::mov_reg64(R64::X20, R64::X1)); // len
    a.bl(L_BIGTS); // x0=StrObj*
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 十进制串
    a.push(e::ldr64(R64::X22, R64::X21, 8)); // 十进制长
    a.push(e::add_imm64(R64::X23, R64::X21, 16, false)); // 十进制 bytes
    a.push(e::movz64(
        R64::X0,
        (IX_A.len() + IX_B.len() + 21 + IX_C.len()) as u16,
        0,
    ));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X22)); // 总长 = 前缀＋大数＋中缀＋21＋尾
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0)); // 头
    a.push(e::mov_reg64(R64::X25, R64::X0)); // 游标
    a.load_static(R64::X1, SY_IX_A);
    a.push(e::movz64(R64::X2, IX_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, IX_A.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X22)); // memcpy 消费 x2，先推进游标
    a.bl(L_MEMCPY);
    a.load_static(R64::X1, SY_IX_B);
    a.push(e::movz64(R64::X2, IX_B.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, IX_B.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X20)); // itoa(len)
    a.push(e::add_imm64(R64::X1, R64::Sp, 111, false));
    a.bl(L_ITOB);
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X2));
    a.bl(L_MEMCPY);
    a.load_static(R64::X1, SY_IX_C);
    a.push(e::movz64(R64::X2, IX_C.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X25, IX_C.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X24)); // 头
    a.push(e::sub_reg64(R64::X1, R64::X25, R64::X24)); // 总长 = 游标 − 头
    a.b(L_DIE_KEEP);
    // ---- rt_die_dkey：x0=key StrObj* →「字典没有键：{k}」→ die（键字节原样——
    //      x86 emit_die_dkey 同锚；码=键缺失面挂 D 批装码）----
    a.place(L_DIE_DKEY);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("键缺失"),
        "键缺失".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // key
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // 键长
    a.push(e::movz64(R64::X10, DKEY_A.len() as u16, 0));
    a.push(e::add_reg64(R64::X0, R64::X20, R64::X10));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 头
    a.push(e::mov_reg64(R64::X22, R64::X0)); // 游标
    a.load_static(R64::X1, SY_DKEY_A);
    a.push(e::movz64(R64::X2, DKEY_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X22, R64::X22, DKEY_A.len() as u16, false));
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false)); // 键 bytes
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::movz64(R64::X1, DKEY_A.len() as u16, 0));
    a.push(e::add_reg64(R64::X1, R64::X1, R64::X20)); // 总长 = 前缀＋键长
    a.b(L_DIE_KEEP);
    // ---- rt_index_get：x0=dst Val*, x1=target Val*, x2=idx Val*（vm.rs
    //      index_get 逐字——数组[int]负尾索引=len+i、越界 die_ix 文案用原始 i；
    //      字典[文字]线性扫描 streq、缺键 die_dkey；BIG 收窄臂挂 D 批〔大数
    //      u384 单列——取证档 §八边界〕）----
    a.place(L_IXGET);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::stp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // dst
    a.push(e::mov_reg64(R64::X20, R64::X1)); // target
    a.push(e::mov_reg64(R64::X21, R64::X2)); // idx
    a.push(e::ldr64(R64::X9, R64::X20, 0)); // target tag
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_IG_ARR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_IG_DICT);
    a.load_static(R64::X0, SY_IXGET_ONLY);
    a.push(e::movz64(R64::X1, MSG_IXGET_ONLY.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_IG_ARR);
    a.push(e::ldr64(R64::X22, R64::X20, 8)); // ArrObj*
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // idx tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_IG_INT);
    a.push(e::cmp_imm64(R64::X9, 10)); // TAG_BIG
    a.bcond(C64::Eq, L_IG_BIG);
    a.load_static(R64::X0, SY_IXGET_INT);
    a.push(e::movz64(R64::X1, MSG_IXGET_INT.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    // D271 BIG 收窄臂（x86 ig_big 同构）：能收 i64 即受（值等价放行）；收不得
    // 走 D326 原值诊断（不再回写 i64::MAX）。L_TO_I64 只触 x9–x14，x27
    // 保存 BigObj*；x29/x30 已在序言保存。
    a.place(L_IG_BIG);
    a.push(e::ldr64(R64::X27, R64::X21, 8)); // BigObj* 原值
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_TO_I64); // x0=i64 x1=1 可收窄／0 越界
    a.push(e::str64(R64::X0, R64::X21, 8)); // 槽位回写（tag 留 BIG——L_IG_INT 只读 pay）
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_IG_INT);
    a.push(e::mov_reg64(R64::X0, R64::X27)); // BigObj* 原值
    a.push(e::ldr64(R64::X1, R64::X22, 8)); // len
    a.bl(L_DIEIXB); // 不返回
    a.place(L_IG_INT);
    a.push(e::ldr64(R64::X23, R64::X21, 8)); // i（原始）
    a.push(e::ldr64(R64::X24, R64::X22, 8)); // len
    a.push(e::mov_reg64(R64::X25, R64::X23));
    a.push(e::cmp_reg64(R64::X25, R64::Zr));
    a.bcond(C64::Ge, L_IG_POS); // i ≥ 0（符号）
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X24)); // ii = len + i
    a.place(L_IG_POS);
    a.push(e::cmp_reg64(R64::X25, R64::Zr));
    a.bcond(C64::Mi, L_IG_OOB); // ii < 0
    a.push(e::cmp_reg64(R64::X25, R64::X24));
    a.bcond(C64::Ge, L_IG_OOB); // ii ≥ len
    a.push(e::ldr64(R64::X9, R64::X22, 24)); // elems
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X11, R64::X25, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X11));
    a.push(e::ldr64(R64::X12, R64::X9, 0));
    a.push(e::str64(R64::X12, R64::X19, 0)); // copy_val dst←elem（tag）
    a.push(e::ldr64(R64::X12, R64::X9, 8));
    a.push(e::str64(R64::X12, R64::X19, 8)); // （pay）
    a.b(L_IG_RET);
    a.place(L_IG_OOB);
    a.push(e::mov_reg64(R64::X0, R64::X23)); // 原始 i
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.bl(L_DIEIX); // 不返回
    a.place(L_IG_DICT);
    a.push(e::ldr64(R64::X22, R64::X20, 8)); // DictObj*
    a.push(e::ldr64(R64::X9, R64::X21, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_IG_KEY);
    a.load_static(R64::X0, SY_DKEY_GET);
    a.push(e::movz64(R64::X1, MSG_DKEY_GET.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_IG_KEY);
    a.push(e::ldr64(R64::X27, R64::X22, 24)); // entries
    a.push(e::movz64(R64::X26, 0, 0)); // j = 0
    a.place(L_IG_LP);
    a.push(e::ldr64(R64::X9, R64::X22, 8)); // len（每轮重读——x86 同）
    a.push(e::cmp_reg64(R64::X26, R64::X9));
    a.bcond(C64::Cs, L_IG_MISS); // j ≥ len（无符号）
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X9, R64::X26, R64::X10)); // j*ENT_SIZE
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X27)); // entry 基址
    a.push(e::ldr64(R64::X0, R64::X9, 0)); // entry key StrObj*
    a.push(e::ldr64(R64::X1, R64::X21, 8)); // idx pay = StrObj*
    a.bl(L_STREQ);
    a.cbnz(R64::X0, L_IG_FOUND);
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.b(L_IG_LP);
    a.place(L_IG_FOUND);
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X9, R64::X26, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X27));
    a.push(e::ldr64(R64::X12, R64::X9, 8)); // ENT_TAG
    a.push(e::str64(R64::X12, R64::X19, 0));
    a.push(e::ldr64(R64::X12, R64::X9, 16)); // ENT_PAY
    a.push(e::str64(R64::X12, R64::X19, 8));
    a.b(L_IG_RET);
    a.place(L_IG_MISS);
    a.push(e::ldr64(R64::X0, R64::X21, 8)); // key StrObj*
    a.bl(L_DIE_DKEY); // 不返回
    a.place(L_IG_RET);
    a.push(e::ldp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 96, PairMode::Post));
    a.push(e::ret());
    // ---- rt_index_set：x0=target, x1=idx, x2=src（vm.rs index_set 逐字——
    //      set 族文案无类型名〔die_static 直发〕；字典臂 → rt_dict_set）----
    a.place(L_IXSET);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -80, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // target
    a.push(e::mov_reg64(R64::X20, R64::X1)); // idx
    a.push(e::mov_reg64(R64::X21, R64::X2)); // src
    a.push(e::ldr64(R64::X9, R64::X19, 0));
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_IS_ARR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_IS_DICT);
    a.load_static(R64::X0, SY_IXSET_ONLY);
    a.push(e::movz64(R64::X1, MSG_IXSET_ONLY.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IS_ARR);
    a.push(e::ldr64(R64::X22, R64::X19, 8)); // ArrObj*
    a.push(e::ldr64(R64::X9, R64::X20, 0)); // idx tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_IS_INT);
    a.push(e::cmp_imm64(R64::X9, 10)); // TAG_BIG
    a.bcond(C64::Eq, L_IS_BIG);
    a.load_static(R64::X0, SY_IXSET_INT);
    a.push(e::movz64(R64::X1, MSG_IXSET_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // D326：index_set 的 BIG 收窄臂——能收 i64 即受（值等价放行），收不得
    // 走原值诊断；与 x86 is_big 同构。
    a.place(L_IS_BIG);
    a.push(e::ldr64(R64::X26, R64::X20, 8)); // BigObj* 原值
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.bl(L_TO_I64); // x0=i64 x1=1 可收窄／0 越界
    a.push(e::str64(R64::X0, R64::X20, 8)); // 槽位回写（tag 留 BIG）
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_IS_INT);
    a.push(e::mov_reg64(R64::X0, R64::X26)); // BigObj* 原值
    a.push(e::ldr64(R64::X1, R64::X22, 8)); // len
    a.bl(L_DIEIXB); // 不返回
    a.place(L_IS_INT);
    a.push(e::ldr64(R64::X23, R64::X20, 8)); // i（原始）
    a.push(e::ldr64(R64::X24, R64::X22, 8)); // len
    a.push(e::mov_reg64(R64::X25, R64::X23));
    a.push(e::cmp_reg64(R64::X25, R64::Zr));
    a.bcond(C64::Ge, L_IS_POS);
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X24));
    a.place(L_IS_POS);
    a.push(e::cmp_reg64(R64::X25, R64::Zr));
    a.bcond(C64::Mi, L_IS_OOB);
    a.push(e::cmp_reg64(R64::X25, R64::X24));
    a.bcond(C64::Ge, L_IS_OOB);
    a.push(e::ldr64(R64::X9, R64::X22, 24));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X11, R64::X25, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X11));
    a.push(e::ldr64(R64::X12, R64::X21, 0));
    a.push(e::str64(R64::X12, R64::X9, 0)); // copy_val elem←src
    a.push(e::ldr64(R64::X12, R64::X21, 8));
    a.push(e::str64(R64::X12, R64::X9, 8));
    a.b(L_IS_RET);
    a.place(L_IS_OOB);
    a.push(e::mov_reg64(R64::X0, R64::X23)); // 原始 i
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.bl(L_DIEIX); // 不返回
    a.place(L_IS_DICT);
    a.push(e::ldr64(R64::X22, R64::X19, 8)); // DictObj*
    a.push(e::ldr64(R64::X9, R64::X20, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_IS_KEY);
    a.load_static(R64::X0, SY_IXSET_KEY);
    a.push(e::movz64(R64::X1, MSG_IXSET_KEY.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IS_KEY);
    a.push(e::mov_reg64(R64::X0, R64::X22)); // obj
    a.push(e::ldr64(R64::X1, R64::X20, 8)); // key StrObj*
    a.push(e::mov_reg64(R64::X2, R64::X21)); // src
    a.bl(L_DICTSET);
    a.place(L_IS_RET);
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 80, PairMode::Post));
    a.push(e::ret());
    // ---- rt_dict_set：x0=obj, x1=key StrObj*, x2=src Val*（已有键原位换值保
    //      插入序〔Q053 香蕉 5→6 仍居第二位〕；缺键追加——满则 cap×2 换块，
    //      cap==0 起 4；键共享不增 rc——文字不可变〔x86 同锚〕；自 C 批按依赖序
    //      提前——index_set 字典臂的依赖件）----
    a.place(L_DICTSET);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -80, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // obj
    a.push(e::mov_reg64(R64::X20, R64::X1)); // key
    a.push(e::mov_reg64(R64::X21, R64::X2)); // src
    a.push(e::ldr64(R64::X22, R64::X19, 24)); // entries
    a.push(e::ldr64(R64::X23, R64::X19, 8)); // len
    a.push(e::movz64(R64::X25, 0, 0)); // j = 0
    a.place(L_DS_LP);
    a.push(e::cmp_reg64(R64::X25, R64::X23));
    a.bcond(C64::Cs, L_DS_MISS); // j ≥ len（无符号）
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X9, R64::X25, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X22)); // entry 基址
    a.push(e::ldr64(R64::X0, R64::X9, 0)); // entry key
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_STREQ);
    a.cbnz(R64::X0, L_DS_HIT);
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_DS_LP);
    a.place(L_DS_HIT);
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X9, R64::X25, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X22));
    a.push(e::ldr64(R64::X12, R64::X21, 0));
    a.push(e::str64(R64::X12, R64::X9, 8)); // ENT_TAG ← src.tag（原位换值）
    a.push(e::ldr64(R64::X12, R64::X21, 8));
    a.push(e::str64(R64::X12, R64::X9, 16)); // ENT_PAY ← src.pay
    a.b(L_DS_RET);
    a.place(L_DS_MISS);
    a.push(e::ldr64(R64::X24, R64::X19, 16)); // cap
    a.push(e::cmp_reg64(R64::X23, R64::X24));
    a.bcond(C64::Cc, L_DS_APP); // len < cap → 直接追加
    a.cbnz(R64::X24, L_DS_G1);
    a.push(e::movz64(R64::X24, 4, 0));
    a.b(L_DS_G2);
    a.place(L_DS_G1);
    a.push(e::add_reg64(R64::X24, R64::X24, R64::X24)); // cap×2
    a.place(L_DS_G2);
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X0, R64::X24, R64::X10)); // newcap*ENT_SIZE
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X26, R64::X0)); // 新块
    a.push(e::mov_reg64(R64::X1, R64::X22)); // 旧块
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X2, R64::X23, R64::X10)); // len*ENT_SIZE
    a.push(e::str64(R64::X26, R64::X19, 24)); // entries ← 新块
    a.push(e::str64(R64::X24, R64::X19, 16)); // cap ← newcap
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X22, R64::X26)); // entries 换新
    a.place(L_DS_APP);
    a.push(e::movz64(R64::X10, 24, 0));
    a.push(e::mul64(R64::X9, R64::X23, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X22)); // 新 entry 基址
    a.push(e::str64(R64::X20, R64::X9, 0)); // ENT_KEY ← key（共享——文字不可变）
    a.push(e::ldr64(R64::X12, R64::X21, 0));
    a.push(e::str64(R64::X12, R64::X9, 8));
    a.push(e::ldr64(R64::X12, R64::X21, 8));
    a.push(e::str64(R64::X12, R64::X9, 16));
    a.push(e::ldr64(R64::X11, R64::X19, 8));
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::str64(R64::X11, R64::X19, 8)); // len += 1
    a.place(L_DS_RET);
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 80, PairMode::Post));
    a.push(e::ret());
    // ---- rt_dict_new：x0=对数, x1=src（降址——对 i 的键 Val* 在 src−32i、值
    //      Val* 在键下方 16B）→ x0=DictObj*（头 32B rc=1 len=0 cap=0 entries=0；
    //      逐对键 tag 查 STR〔非文字 → die_typ DKEY_GET〕后 dict_set——last-wins
    //      与插入序＝rt_dict_set 原生得；Python dict(iterable) verbatim 同判
    //      〔取证档 §九〕；i 持 x22——dict_set 帧保存 x19–x26 不踩）----
    a.place(L_DICTNEW);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // 对数
    a.push(e::mov_reg64(R64::X20, R64::X1)); // src
    a.push(e::movz64(R64::X0, 32, 0));
    a.bl(L_BUMP); // 头 32B
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::X0, 0)); // rc=1
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::X0, 8)); // len=0
    a.push(e::str64(R64::X9, R64::X0, 16)); // cap=0
    a.push(e::str64(R64::X9, R64::X0, 24)); // entries=0
    a.push(e::mov_reg64(R64::X21, R64::X0)); // obj
    a.push(e::movz64(R64::X22, 0, 0)); // i = 0
    a.place(L_DN_LP);
    a.push(e::cmp_reg64(R64::X22, R64::X19));
    a.bcond(C64::Cs, L_DN_DONE); // i ≥ 对数（无符号）
    a.push(e::movz64(R64::X10, 32, 0));
    a.push(e::mul64(R64::X9, R64::X22, R64::X10)); // i*32
    a.push(e::sub_reg64(R64::X9, R64::X20, R64::X9)); // 键 Val* = src − 32i
    a.push(e::ldr64(R64::X11, R64::X9, 0)); // 键 tag
    a.push(e::cmp_imm64(R64::X11, 3));
    a.bcond(C64::Ne, L_DN_KEY); // 非文字 → 键类型 die 臂（后置）
    a.push(e::ldr64(R64::X1, R64::X9, 8)); // key StrObj*
    a.push(e::sub_imm64(R64::X2, R64::X9, 16, false)); // 值 Val*（键下方 16B）
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_DICTSET);
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_DN_LP);
    a.place(L_DN_KEY);
    a.load_static(R64::X0, SY_DKEY_GET);
    a.push(e::movz64(R64::X1, MSG_DKEY_GET.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.bl(L_DIETYP); // 不返回
    a.place(L_DN_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 48, PairMode::Post));
    a.push(e::ret());
    // ---- rt_iter_new：x0=src Val* → x0=IterObj*{rc=1,len,pos=0,elems}（快照
    //      复制——VM IterNew 同构〔取证档 §九：快照先例 Swift 值语义/Erlang
    //      to_list/Python list(d) 惯用法；Go 序不指定＋Python 活视图 RuntimeError
    //      裁弃〕：数组元素浅拷／字典键 StrObj 指针快照〔文字永生——零拷贝〕／
    //      字符串逐码点造单字 StrObj〔Python「索引产长 1 串」verbatim 同构〕；
    //      数/真假值/空/函数 die_static 四文案。块基 x22 持值——str/dict 臂游标
    //      步进不动基址，头组装从寄存器取〔x86 [rbp-64] 槽的寄存器替代〕）----
    a.place(L_ITERNEW);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // src Val*
    a.push(e::ldr64(R64::X20, R64::X19, 0)); // tag
    a.push(e::cmp_imm64(R64::X20, 3));
    a.bcond(C64::Eq, L_IN_STR);
    a.push(e::cmp_imm64(R64::X20, 7));
    a.bcond(C64::Eq, L_IN_ARR);
    a.push(e::cmp_imm64(R64::X20, 8));
    a.bcond(C64::Eq, L_IN_DICT);
    a.push(e::cmp_imm64(R64::X20, 4));
    a.bcond(C64::Eq, L_IN_DBOOL);
    a.push(e::cmp_imm64(R64::X20, 5));
    a.bcond(C64::Eq, L_IN_DNULL);
    a.push(e::cmp_imm64(R64::X20, 1));
    a.bcond(C64::Eq, L_IN_DNUM);
    a.push(e::cmp_imm64(R64::X20, 2));
    a.bcond(C64::Eq, L_IN_DNUM);
    a.load_static(R64::X0, SY_ITER_FN);
    a.push(e::movz64(R64::X1, MSG_ITER_FN.len() as u16, 0));
    a.bl(L_DIE); // 不返回（FN/BIG/BUILTIN 未知面）
    a.place(L_IN_DBOOL);
    a.load_static(R64::X0, SY_ITER_BOOL);
    a.push(e::movz64(R64::X1, MSG_ITER_BOOL.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IN_DNULL);
    a.load_static(R64::X0, SY_ITER_NULL);
    a.push(e::movz64(R64::X1, MSG_ITER_NULL.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IN_DNUM);
    a.load_static(R64::X0, SY_ITER_NUM);
    a.push(e::movz64(R64::X1, MSG_ITER_NUM.len() as u16, 0));
    a.bl(L_DIE); // 不返回（INT/FLT 同文案）
    // —— 数组：元素浅拷（Val 逐槽 memcpy——VM clone().into_iter() 同判）----
    a.place(L_IN_ARR);
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // ArrObj*
    a.push(e::ldr64(R64::X21, R64::X20, 8)); // len
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X21, R64::X10)); // n*16
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // 块基
    a.push(e::ldr64(R64::X1, R64::X20, 24)); // elems
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X2, R64::X21, R64::X10));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_MEMCPY);
    a.b(L_IT_HDR);
    // —— 字典：键快照（StrObj 永生——指针快照零拷贝，与 VM Rc 新串同构）----
    a.place(L_IN_DICT);
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // DictObj*
    a.push(e::ldr64(R64::X21, R64::X20, 8)); // len
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X21, R64::X10)); // n*16
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // 块基
    a.push(e::mov_reg64(R64::X23, R64::X22)); // 写游标
    a.push(e::ldr64(R64::X24, R64::X20, 24)); // entries 读游标
    a.push(e::mov_reg64(R64::X25, R64::X21)); // 倒计数
    a.place(L_ID_LP);
    a.cbz(R64::X25, L_IT_HDR);
    a.push(e::movz64(R64::X9, 3, 0)); // TAG_STR
    a.push(e::str64(R64::X9, R64::X23, 0));
    a.push(e::ldr64(R64::X10, R64::X24, 0)); // ENT_KEY
    a.push(e::str64(R64::X10, R64::X23, 8));
    a.push(e::add_imm64(R64::X23, R64::X23, 16, false));
    a.push(e::add_imm64(R64::X24, R64::X24, 24, false)); // ENT_SIZE
    a.push(e::sub_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_ID_LP);
    // —— 字符串：逐码点造单字 StrObj（cp_count→块→cp_step×n→str_new→memcpy）----
    a.place(L_IN_STR);
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // StrObj*
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_CPCOUNT); // → x0 = 码点数
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X21, R64::X10)); // n*16
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // 块基
    a.push(e::mov_reg64(R64::X23, R64::X22)); // 写游标
    a.push(e::add_imm64(R64::X26, R64::X20, 16, false)); // bytes 游标
    a.push(e::ldr64(R64::X25, R64::X20, 8)); // 剩余字节
    a.place(L_IS_LP);
    a.cbz(R64::X25, L_IS_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.bl(L_CPSTEP); // → x0=新指针, x1=新剩余, x2=码点字节长
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::mov_reg64(R64::X25, R64::X1));
    a.push(e::mov_reg64(R64::X0, R64::X2)); // 单字长
    a.bl(L_STRNEW); // → x0 = bytes（clobber x0/x9/x10/x11/x15/x16；x2 幸存）
    a.push(e::sub_imm64(R64::X10, R64::X0, 16, false)); // StrObj*
    a.push(e::movz64(R64::X9, 3, 0)); // TAG_STR
    a.push(e::str64(R64::X9, R64::X23, 0));
    a.push(e::str64(R64::X10, R64::X23, 8));
    a.push(e::add_imm64(R64::X23, R64::X23, 16, false));
    a.push(e::sub_reg64(R64::X1, R64::X26, R64::X2)); // 码点起点 = 步进后 − 长
    a.bl(L_MEMCPY); // 码点字节入新串（x0=bytes 原值——上三句未动）
    a.b(L_IS_LP);
    a.place(L_IS_DONE);
    // —— 头 32B（x21=len、x22=块基——str/dict 臂游标已步进不动基址）----
    a.place(L_IT_HDR);
    a.push(e::movz64(R64::X0, 32, 0));
    a.bl(L_BUMP);
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::X0, 0)); // rc=1
    a.push(e::str64(R64::X21, R64::X0, 8)); // len
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::X0, 16)); // pos=0
    a.push(e::str64(R64::X22, R64::X0, 24)); // elems
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 64, PairMode::Post));
    a.push(e::ret());
    // ---- rt_iter_next：x0=IterObj*, x1=cur Val*, x2=ok Val*（叶函数——
    //      pos<len → cur=elems[pos++]、ok={BOOL,1}；否则 ok={BOOL,0} 且 cur
    //      保持——VM IterNext None 臂不写 cur 同判〔取证档 §九〕）----
    a.place(L_ITERNEXT);
    a.push(e::ldr64(R64::X9, R64::X0, 16)); // pos
    a.push(e::ldr64(R64::X10, R64::X0, 8)); // len
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_IN_END); // pos ≥ len（无符号）
    a.push(e::ldr64(R64::X11, R64::X0, 24)); // elems
    a.push(e::movz64(R64::X12, 16, 0));
    a.push(e::mul64(R64::X9, R64::X9, R64::X12)); // pos*16
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X9)); // elem 槽
    a.push(e::ldr64(R64::X13, R64::X11, 0));
    a.push(e::str64(R64::X13, R64::X1, 0)); // cur.tag
    a.push(e::ldr64(R64::X13, R64::X11, 8));
    a.push(e::str64(R64::X13, R64::X1, 8)); // cur.pay
    a.push(e::ldr64(R64::X9, R64::X0, 16));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::X0, 16)); // pos += 1
    a.push(e::movz64(R64::X9, 4, 0)); // TAG_BOOL
    a.push(e::str64(R64::X9, R64::X2, 0));
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::X2, 8)); // ok=真
    a.push(e::ret());
    a.place(L_IN_END);
    a.push(e::movz64(R64::X9, 4, 0)); // TAG_BOOL
    a.push(e::str64(R64::X9, R64::X2, 0));
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::X2, 8)); // ok=假（cur 保持）
    a.push(e::ret());
    // ---- 幕二续 F1：syscall 门（x8=号，svc #0；成功 x0≥0，失败 x0=-errno）----
    // 号表第一手＝generic unistd（取证档 §一）：openat 56／close 57／write 64／
    // unlinkat 35／mkdirat 34／renameat 38；AT_FDCWD=-100。
    // rt_fs_path：x0=StrObj* → x0=NUL 终结草稿 bytes；路径含 NUL → die（D091）
    a.place(L_FS_PATH);
    // 非叶（bl strnew/memcpy）——D235 房规：存 x29/x30，ret 前还帧
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // len
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // src
    a.push(e::movz64(R64::X22, 0, 0)); // i
    a.place(L_FS_PATH_LOOP);
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Cs, L_FS_PATH_DONE); // i >= len（无符号）
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X22));
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.cbz(R64::X10, L_FS_PATH_NUL);
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_FS_PATH_LOOP);
    a.place(L_FS_PATH_NUL);
    a.load_static(R64::X0, SY_PATH_NUL);
    a.push(e::movz64(R64::X1, MSG_PATH_NUL.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_FS_PATH_DONE);
    a.push(e::add_imm64(R64::X0, R64::X20, 1, false)); // len+1（新地恒零）
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // rt_fs_open：x0=path, x1=flags, x2=mode → x0=fd/-errno
    a.place(L_FS_OPEN);
    a.push(e::mov_reg64(R64::X3, R64::X2));
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64); // AT_FDCWD
    a.push(e::movz64(R64::X8, 56, 0)); // openat
    a.push(e::svc(0));
    a.push(e::ret());
    // rt_fs_close：x0=fd → x0=0/-errno
    a.place(L_FS_CLOSE);
    a.push(e::movz64(R64::X8, 57, 0)); // close
    a.push(e::svc(0));
    a.push(e::ret());
    // rt_fs_write：x0=fd, x1=buf, x2=len → x0=0 写完／负 errno
    // 短写续写＋EINTR 重试（write(2) verbatim；x86 rt_write 同律）。
    // 只用 x9–x11（内核保留）——调用臂的 x19+ 不被污染。
    a.place(L_FS_WRITE);
    a.push(e::mov_reg64(R64::X9, R64::X0)); // fd
    a.push(e::mov_reg64(R64::X10, R64::X1)); // buf
    a.push(e::mov_reg64(R64::X11, R64::X2)); // rem
    a.place(L_FS_WRITE_LOOP);
    a.cbz(R64::X11, L_FS_WRITE_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.push(e::mov_reg64(R64::X1, R64::X10));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.push(e::movz64(R64::X8, 64, 0)); // write
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Gt, L_FS_WRITE_OK);
    a.cbz(R64::X0, L_FS_WRITE_ZERO); // 0 字节 ≠ 写完；显式失败不静默
    a.push(e::add_imm64(R64::X12, R64::X0, 4, false));
    a.cbz(R64::X12, L_FS_WRITE_LOOP); // x0 == -4（EINTR）→ 重试
    a.push(e::ret()); // 负 errno 原样返回
    a.place(L_FS_WRITE_ZERO);
    a.push(e::movz64(R64::X0, 5, 0)); // EIO
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.push(e::ret());
    a.place(L_FS_WRITE_OK);
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X0));
    a.push(e::sub_reg64(R64::X11, R64::X11, R64::X0));
    a.b(L_FS_WRITE_LOOP);
    a.place(L_FS_WRITE_DONE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // rt_fs_unlink：x0=path, x1=flags → x0=0/-errno
    a.place(L_FS_UNLINK);
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64);
    a.push(e::movz64(R64::X8, 35, 0)); // unlinkat
    a.push(e::svc(0));
    a.push(e::ret());
    // rt_fs_mkdir：x0=path, x1=mode → x0=0/-errno
    a.place(L_FS_MKDIR);
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64);
    a.push(e::movz64(R64::X8, 34, 0)); // mkdirat
    a.push(e::svc(0));
    a.push(e::ret());
    // rt_fs_rename：x0=old, x1=new → x0=0/-errno（renameat 原子替换）
    a.place(L_FS_RENAME);
    a.push(e::mov_reg64(R64::X3, R64::X1));
    load_addr(&mut a, R64::X2, (-100i64) as u64);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64);
    a.push(e::movz64(R64::X8, 38, 0)); // renameat
    a.push(e::svc(0));
    a.push(e::ret());
    // ---- rt_builtin：x0=id, x1=argc, x2=args 基址（args[i] 在基址−16i——
    //      x86 M4-7 同契约）→ x0=tag, x1=pay。分派＝线性 cmp 链（白名单禁间接
    //      跳转——取证档 §十：CPython CFunction 表/computed-goto 皆间接形，
    //      裁弃）；骨架＋四内置（长度/追加/弹出/是空——结果形全覆盖
    //      INT/NULL/双值/BOOL）；段/含/查找挂大数批〔BIG 收窄依赖 rt_big_to_i64〕，
    //      syscall 族（文件/目录/环境/进程/时钟/随机）随内核批；未知 id →
    //      die_static MSG_BUILTIN_M4B；argc 族 die_static／类型族 die_typ
    //      （文案单源＝x86 常量）；装码（x86 emit_code ErrCode 槽）＝后续批
    //      〔模拟器面 stderr+exit 127 语义已全同，ErrCode 消费面在 CLI〕；
    //      **非叶——帧 96 存 x29/x30＋x19–x28**（bl 覆写 x30——无帧则 L_BU_DONE
    //     ret 回嵌套 bl 返回址成死循环〔排障④〕；E 批臂用 x19–x24 故全量保护；
    //     D235 房规「非叶统一 stp x30」实录）----
    // ---- rt_utf8_ok：x0=ptr, x1=len → x0=1 严格 UTF-8／0 非法（D090 同判；
    //      叶函数——x9–x17 速写，x19+ 不动）。逐字节范围判：覆盖过长编码
    //      （C0/C1 拒）、代理区（ED A0..BF 拒）、超范围（F5+ 拒、F4 90+ 拒）。
    a.place(L_UTF8OK);
    a.push(e::mov_reg64(R64::X9, R64::X0)); // p
    a.push(e::mov_reg64(R64::X10, R64::X1)); // len
    a.push(e::movz64(R64::X11, 0, 0)); // i
    a.place(L_U8_LOOP);
    a.push(e::cmp_reg64(R64::X11, R64::X10));
    a.bcond(C64::Cs, L_U8_OK); // i ≥ len（无符号）
    a.push(e::add_reg64(R64::X12, R64::X9, R64::X11));
    a.push(e::ldrb32(R64::X13, R64::X12, 0)); // b
    a.push(e::cmp_imm64(R64::X13, 0x80));
    a.bcond(C64::Cc, L_U8_ASCII); // < 0x80
    a.push(e::cmp_imm64(R64::X13, 0xC2));
    a.bcond(C64::Cc, L_U8_BAD); // 0x80..0xC1（含过长首字节）
    a.push(e::cmp_imm64(R64::X13, 0xE0));
    a.bcond(C64::Cc, L_U8_TWO);
    a.push(e::cmp_imm64(R64::X13, 0xF0));
    a.bcond(C64::Cc, L_U8_THREE);
    a.push(e::cmp_imm64(R64::X13, 0xF5));
    a.bcond(C64::Cc, L_U8_FOUR);
    a.b(L_U8_BAD); // ≥ 0xF5
    a.place(L_U8_ASCII);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.b(L_U8_LOOP);
    a.place(L_U8_TWO);
    a.push(e::movz64(R64::X14, 1, 0)); // n＝续字节数
    a.push(e::movz64(R64::X15, 0x80, 0)); // lo
    a.push(e::movz64(R64::X16, 0xBF, 0)); // hi
    a.b(L_U8_CONT);
    a.place(L_U8_THREE);
    a.push(e::movz64(R64::X14, 2, 0));
    a.push(e::movz64(R64::X15, 0x80, 0));
    a.push(e::movz64(R64::X16, 0xBF, 0));
    a.push(e::cmp_imm64(R64::X13, 0xE0));
    a.bcond(C64::Ne, L_U8_T_ED);
    a.push(e::movz64(R64::X15, 0xA0, 0)); // E0 后须 A0..BF（拒过长）
    a.b(L_U8_CONT);
    a.place(L_U8_T_ED);
    a.push(e::cmp_imm64(R64::X13, 0xED));
    a.bcond(C64::Ne, L_U8_CONT);
    a.push(e::movz64(R64::X16, 0x9F, 0)); // ED 后须 80..9F（拒代理区）
    a.b(L_U8_CONT);
    a.place(L_U8_FOUR);
    a.push(e::movz64(R64::X14, 3, 0));
    a.push(e::movz64(R64::X15, 0x80, 0));
    a.push(e::movz64(R64::X16, 0xBF, 0));
    a.push(e::cmp_imm64(R64::X13, 0xF0));
    a.bcond(C64::Ne, L_U8_F_F4);
    a.push(e::movz64(R64::X15, 0x90, 0)); // F0 后须 90..BF（拒过长）
    a.b(L_U8_CONT);
    a.place(L_U8_F_F4);
    a.push(e::cmp_imm64(R64::X13, 0xF4));
    a.bcond(C64::Ne, L_U8_CONT);
    a.push(e::movz64(R64::X16, 0x8F, 0)); // F4 后须 80..8F（拒 > U+10FFFF）
    a.b(L_U8_CONT);
    a.place(L_U8_CONT);
    a.push(e::add_reg64(R64::X17, R64::X11, R64::X14));
    a.push(e::cmp_reg64(R64::X17, R64::X10));
    a.bcond(C64::Cs, L_U8_BAD); // 续位不全（i+n ≥ len）
    a.push(e::add_reg64(R64::X17, R64::X9, R64::X11));
    a.push(e::add_imm64(R64::X17, R64::X17, 1, false));
    a.push(e::ldrb32(R64::X0, R64::X17, 0)); // 第二字节
    a.push(e::cmp_reg64(R64::X0, R64::X15));
    a.bcond(C64::Cc, L_U8_BAD);
    a.push(e::cmp_reg64(R64::X0, R64::X16));
    a.bcond(C64::Hi, L_U8_BAD);
    a.push(e::movz64(R64::X12, 2, 0)); // k
    a.place(L_U8_K);
    a.push(e::cmp_reg64(R64::X12, R64::X14));
    a.bcond(C64::Hi, L_U8_ADV); // k > n
    a.push(e::add_reg64(R64::X17, R64::X9, R64::X11));
    a.push(e::add_reg64(R64::X17, R64::X17, R64::X12));
    a.push(e::ldrb32(R64::X0, R64::X17, 0));
    a.push(e::cmp_imm64(R64::X0, 0x80));
    a.bcond(C64::Cc, L_U8_BAD);
    a.push(e::cmp_imm64(R64::X0, 0xBF));
    a.bcond(C64::Hi, L_U8_BAD);
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.b(L_U8_K);
    a.place(L_U8_ADV);
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X14));
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.b(L_U8_LOOP);
    a.place(L_U8_OK);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_U8_BAD);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // ---- rt_strcmp：x0=A, x1=B（StrObj*）→ x0=-1/0/1（无符号字节序——
    //      UTF-8 字节序＝码点序，列目录排序免解码；Go bytealg.CompareString 同律）。
    //      叶函数——x9–x15 速写。
    a.place(L_STRCMP);
    a.push(e::ldr64(R64::X9, R64::X0, 8)); // alen
    a.push(e::ldr64(R64::X10, R64::X1, 8)); // blen
    a.push(e::add_imm64(R64::X11, R64::X0, 16, false)); // ap
    a.push(e::add_imm64(R64::X12, R64::X1, 16, false)); // bp
    a.push(e::mov_reg64(R64::X13, R64::X9));
    a.push(e::cmp_reg64(R64::X13, R64::X10));
    a.bcond(C64::Cs, L_SC_MINB); // alen ≥ blen → n＝blen
    a.b(L_SC_MIN);
    a.place(L_SC_MINB);
    a.push(e::mov_reg64(R64::X13, R64::X10));
    a.place(L_SC_MIN);
    a.place(L_SC_LOOP);
    a.cbz(R64::X13, L_SC_LEN);
    a.push(e::ldrb32(R64::X14, R64::X11, 0));
    a.push(e::ldrb32(R64::X15, R64::X12, 0));
    a.push(e::cmp_reg64(R64::X14, R64::X15));
    a.bcond(C64::Ne, L_SC_DIFF);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_SC_LOOP);
    a.place(L_SC_LEN);
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Eq, L_SC_EQ);
    a.bcond(C64::Cc, L_SC_LT); // alen < blen
    a.b(L_SC_GT);
    a.place(L_SC_DIFF);
    a.bcond(C64::Hi, L_SC_GT); // a 字节 > b 字节（无符号）
    a.b(L_SC_LT);
    a.place(L_SC_EQ);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    a.place(L_SC_LT);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0)); // -1
    a.push(e::ret());
    a.place(L_SC_GT);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    // ==================== D257-3a 子批 2b：串算法族例程与六臂 ====================
    // 语义单源＝x86 runtime.rs（bu_seg/bu_has/bu_fd/bu_sp/bu_rp/bu_jn＋
    // rt_memfind/rt_cp_count_n/rt_die_seg）；只换编码不换语义。
    // 寄存器纪律：结构值住 x19–x28（rt_builtin 帧已存）；叶例程只触 x9–x17；
    // 经 BU_DONE 返回的臂不建局部帧（十寄存器内闭环）。
    // ---- rt_memfind：x0=干草指针, x1=干草长, x2=针指针, x3=针长, x4=from →
    //      x0=命中字节偏移／−1（空针返 from——x86 rt_memfind 同契约）。左起首个命中；
    //      叶函数。首尾字节预筛：候选位先比针首/针尾字节，不中即进 1——x86 逐字节
    //      内环比多两比；与 Python fastsearch「首字节不中即跳」同型（仅剔除必不
    //      命中位，语义恒等）。寄存器面：x16＝干草基址内环保活，针侧经 x9 求址
    //      （曾把字节值装回 x16 当基址——第二轮内环 0xBA 越域，S1 首跑擒获）----
    a.place(L_MEMFIND);
    a.cbz(R64::X3, L_MF_EMPTY);
    a.push(e::mov_reg64(R64::X10, R64::X4)); // o
    a.push(e::mov_reg64(R64::X11, R64::X1)); // hlen
    a.push(e::sub_imm64(R64::X13, R64::X3, 1, false)); // nlen−1
    a.push(e::ldrb32(R64::X14, R64::X2, 0)); // 针首字节
    a.push(e::add_reg64(R64::X15, R64::X2, R64::X13));
    a.push(e::ldrb32(R64::X15, R64::X15, 0)); // 针尾字节
    a.place(L_MF_TOP);
    a.push(e::add_reg64(R64::X16, R64::X10, R64::X3));
    a.push(e::cmp_reg64(R64::X16, R64::X11));
    a.bcond(C64::Hi, L_MF_NF); // o+nlen > hlen → 再无可能
    a.push(e::add_reg64(R64::X16, R64::X0, R64::X10)); // hay+o（内环保活）
    a.push(e::ldrb32(R64::X17, R64::X16, 0));
    a.push(e::cmp_reg64(R64::X17, R64::X14));
    a.bcond(C64::Ne, L_MF_ADV);
    a.push(e::add_reg64(R64::X17, R64::X16, R64::X13));
    a.push(e::ldrb32(R64::X17, R64::X17, 0));
    a.push(e::cmp_reg64(R64::X17, R64::X15));
    a.bcond(C64::Ne, L_MF_ADV);
    a.push(e::movz64(R64::X12, 1, 0)); // j（x2＝针指针恒在）
    a.place(L_MF_IN);
    a.push(e::cmp_reg64(R64::X12, R64::X13));
    a.bcond(C64::Cs, L_MF_HIT); // j ≥ nlen−1
    a.push(e::add_reg64(R64::X17, R64::X16, R64::X12));
    a.push(e::ldrb32(R64::X17, R64::X17, 0));
    a.push(e::add_reg64(R64::X9, R64::X2, R64::X12)); // 针侧（x9＝环内暂存）
    a.push(e::ldrb32(R64::X9, R64::X9, 0));
    a.push(e::cmp_reg64(R64::X17, R64::X9));
    a.bcond(C64::Ne, L_MF_ADV);
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.b(L_MF_IN);
    a.place(L_MF_HIT);
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::ret());
    a.place(L_MF_ADV);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_MF_TOP);
    a.place(L_MF_NF);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0)); // −1
    a.push(e::ret());
    a.place(L_MF_EMPTY);
    a.push(e::mov_reg64(R64::X0, R64::X4));
    a.push(e::ret());
    // ---- rt_cp_count_n：x0=字节指针, x1=长 → x0=[ptr,ptr+len) 码点数（续字节不计数）
    //      ——查找 的码点下标＝命中前缀码点数；叶函数----
    a.place(L_CPCOUNTN);
    a.push(e::movz64(R64::X9, 0, 0)); // i
    a.push(e::movz64(R64::X10, 0, 0)); // count
    a.place(L_CN_LP);
    a.push(e::cmp_reg64(R64::X9, R64::X1));
    a.bcond(C64::Cs, L_CN_DONE);
    a.push(e::add_reg64(R64::X11, R64::X0, R64::X9));
    a.push(e::ldrb32(R64::X11, R64::X11, 0));
    a.push(e::ubfx64(R64::X11, R64::X11, 6, 2));
    a.push(e::cmp_imm64(R64::X11, 2));
    a.bcond(C64::Eq, L_CN_NEXT);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.place(L_CN_NEXT);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_CN_LP);
    a.place(L_CN_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::ret());
    // ---- rt_die_seg：x0=a, x1=b, x2=n →「段 越界：{a}..{b}（长度 {n}）」→ rt_die
    //      （x86 emit_die_seg 同锚；码随 A64 die 族批）。帧 160：x19–x24 入栈；
    //      三段 21B 数字草稿 sp+64/88/112（int_to_buf 排他尾向下写）；先量后配。----
    a.place(L_DIESEG);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("段越界"),
        "段越界".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -160, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // a
    a.push(e::mov_reg64(R64::X20, R64::X1)); // b
    a.push(e::mov_reg64(R64::X21, R64::X2)); // n
    a.push(e::add_imm64(R64::X1, R64::Sp, 85, false));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_ITOB);
    a.push(e::mov_reg64(R64::X25, R64::X0)); // la
    a.push(e::add_imm64(R64::X22, R64::Sp, 85, false));
    a.push(e::sub_reg64(R64::X22, R64::X22, R64::X25)); // pa
    a.push(e::add_imm64(R64::X1, R64::Sp, 109, false));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_ITOB);
    a.push(e::mov_reg64(R64::X26, R64::X0)); // lb
    a.push(e::add_imm64(R64::X23, R64::Sp, 109, false));
    a.push(e::sub_reg64(R64::X23, R64::X23, R64::X26)); // pb
    a.push(e::add_imm64(R64::X1, R64::Sp, 133, false));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_ITOB);
    a.push(e::mov_reg64(R64::X27, R64::X0)); // ln
    a.push(e::add_imm64(R64::X21, R64::Sp, 133, false));
    a.push(e::sub_reg64(R64::X21, R64::X21, R64::X27)); // pn
    a.push(e::add_reg64(R64::X0, R64::X25, R64::X26));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X27));
    a.push(e::movz64(
        R64::X9,
        (SEG_A.len() + SEG_MID.len() + SEG_B.len() + SEG_C.len()) as u16,
        0,
    ));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X9));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0)); // 头（x28＝游标——曾共用 x28，拼装完 x0 停在尾，接住 e 得脏头）
    a.push(e::mov_reg64(R64::X28, R64::X0)); // 游标
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.load_static(R64::X1, SY_SEG_A);
    a.push(e::movz64(R64::X2, SEG_A.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X28, R64::X28, SEG_A.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::mov_reg64(R64::X2, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X28, R64::X28, R64::X25));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.load_static(R64::X1, SY_SEG_MID);
    a.push(e::movz64(R64::X2, SEG_MID.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X28, R64::X28, SEG_MID.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X26));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X28, R64::X28, R64::X26));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.load_static(R64::X1, SY_SEG_B);
    a.push(e::movz64(R64::X2, SEG_B.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X28, R64::X28, SEG_B.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X27));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X28, R64::X28, R64::X27));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.load_static(R64::X1, SY_SEG_C);
    a.push(e::movz64(R64::X2, SEG_C.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X28, R64::X28, SEG_C.len() as u16, false));
    a.push(e::movz64(
        R64::X9,
        (SEG_A.len() + SEG_MID.len() + SEG_B.len() + SEG_C.len()) as u16,
        0,
    )); // 常量片长（x9 经 strnew/memcpy 已失——重装）
    a.push(e::add_reg64(R64::X1, R64::X25, R64::X26));
    a.push(e::add_reg64(R64::X1, R64::X1, R64::X27));
    a.push(e::add_reg64(R64::X1, R64::X1, R64::X9)); // 总长＝三数＋四常量片
    a.push(e::mov_reg64(R64::X0, R64::X24)); // 头（bytes）
    a.b(L_DIE_KEEP);
    // ---- rt_fs_read：x0=fd, x1=buf, x2=len → x0=字节数(≥0)／负 errno
    //      EINTR(-4) 原地重试（PEP 475／man 2 read 同律）；0＝EOF 原样上抛。
    a.place(L_FS_READ);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::mov_reg64(R64::X10, R64::X1));
    a.push(e::mov_reg64(R64::X11, R64::X2));
    a.place(L_FS_READ_LOOP);
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.push(e::mov_reg64(R64::X1, R64::X10));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.push(e::movz64(R64::X8, 63, 0)); // read
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_READ_RET);
    a.push(e::add_imm64(R64::X12, R64::X0, 4, false));
    a.cbz(R64::X12, L_FS_READ_LOOP); // -4 EINTR → 重试
    a.place(L_FS_READ_RET);
    a.push(e::ret());
    // ---- rt_env_find：x0=名 bytes, x1=名长 → x0=值 bytes, x1=值长；缺名 0/0。
    //      envp 链＝`名=值\0` 序列（_start 捕获）；名逐字节＋名长全等。
    //      叶函数——x9–x16 速写，x19+ 不动。
    a.place(L_ENVFIND);
    a.push(e::mov_reg64(R64::X9, R64::X0)); // 名 ptr
    a.push(e::mov_reg64(R64::X10, R64::X1)); // 名长
    load_addr(&mut a, R64::X11, lay.envp);
    a.push(e::ldr64(R64::X11, R64::X11, 0)); // envp 表
    a.place(L_EF_NEXT);
    a.push(e::ldr64(R64::X12, R64::X11, 0)); // 项头
    a.cbz(R64::X12, L_EF_MISS);
    a.push(e::add_imm64(R64::X11, R64::X11, 8, false));
    a.push(e::mov_reg64(R64::X13, R64::X12)); // 项游标
    a.push(e::movz64(R64::X14, 0, 0)); // 名下标
    a.place(L_EF_CMP);
    a.push(e::add_reg64(R64::X15, R64::X13, R64::X14));
    a.push(e::ldrb32(R64::X15, R64::X15, 0));
    a.push(e::cmp_imm64(R64::X15, 61)); // '='
    a.bcond(C64::Eq, L_EF_EQ);
    a.cbz(R64::X15, L_EF_NEXT); // 畸形项（无 =）跳过
    a.push(e::cmp_reg64(R64::X14, R64::X10));
    a.bcond(C64::Cs, L_EF_NEXT); // 项名长于查名
    a.push(e::add_reg64(R64::X16, R64::X9, R64::X14));
    a.push(e::ldrb32(R64::X16, R64::X16, 0));
    a.push(e::cmp_reg64(R64::X15, R64::X16));
    a.bcond(C64::Ne, L_EF_NEXT);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.b(L_EF_CMP);
    a.place(L_EF_EQ);
    a.push(e::cmp_reg64(R64::X14, R64::X10));
    a.bcond(C64::Ne, L_EF_NEXT); // 名长不等
    a.push(e::add_reg64(R64::X0, R64::X12, R64::X14));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false)); // 值 ptr
    a.push(e::movz64(R64::X1, 0, 0)); // 值长
    a.place(L_EF_VLEN);
    a.push(e::add_reg64(R64::X15, R64::X0, R64::X1));
    a.push(e::ldrb32(R64::X15, R64::X15, 0));
    a.cbz(R64::X15, L_EF_RET);
    a.push(e::add_imm64(R64::X1, R64::X1, 1, false));
    a.b(L_EF_VLEN);
    a.place(L_EF_RET);
    a.push(e::ret());
    a.place(L_EF_MISS);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::ret());
    // ---- rt_die_envmiss：x0=名 StrObj* → 「EV_A＋名」调 rt_die（不返回）----
    a.place(L_DIE_ENVMISS);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("键缺失"),
        "键缺失".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // 名长
    a.push(e::movz64(R64::X21, EV_A.len() as u16, 0));
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X20)); // 总长
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.load_static(R64::X1, SY_EV_A);
    a.push(e::movz64(R64::X2, EV_A.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X0, R64::X22, EV_A.len() as u16, false));
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.b(L_DIE_KEEP);
    // ---- rt_fs_stat：x0=path, x1=buf, x2=flags → x0=0／-errno
    //      newfstatat(79)：AT_FDCWD, path, statbuf, flags（flags=0 跟随链／
    //      0x100 不跟随——AT_SYMLINK_NOFOLLOW）。
    a.place(L_FS_STAT);
    a.push(e::mov_reg64(R64::X3, R64::X2));
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64); // AT_FDCWD
    a.push(e::movz64(R64::X8, 79, 0)); // newfstatat
    a.push(e::svc(0));
    a.push(e::ret());
    // ---- rt_fs_access：x0=path, x1=mode(F_OK0/R_OK4/W_OK2/X_OK1) → 0／-errno
    //      faccessat(48) 三参内核签名（第四参 flags 内核不用——man 2 faccessat）。
    a.place(L_FS_FACCESSAT);
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64);
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X8, 48, 0)); // faccessat
    a.push(e::svc(0));
    a.push(e::ret());
    // ---- rt_fs_getcwd：x0=buf, x1=size → x0=长度(含 NUL)／-errno ----
    a.place(L_FS_GETCWD);
    a.push(e::movz64(R64::X8, 17, 0)); // getcwd
    a.push(e::svc(0));
    a.push(e::ret());
    // ---- rt_fs_chdir：x0=path → x0=0／-errno ----
    a.place(L_FS_CHDIR);
    a.push(e::movz64(R64::X8, 49, 0)); // chdir（49——50 是 fchdir）
    a.push(e::svc(0));
    a.push(e::ret());
    // ---- rt_fs_readlink：x0=path, x1=buf, x2=size → x0=目标长／-errno
    //      readlinkat(78)：AT_FDCWD, path, buf, bufsiz（arm64 无裸 readlink）。
    a.place(L_FS_READLINK);
    a.push(e::mov_reg64(R64::X3, R64::X2));
    a.push(e::mov_reg64(R64::X2, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    load_addr(&mut a, R64::X0, (-100i64) as u64);
    a.push(e::movz64(R64::X8, 78, 0)); // readlinkat
    a.push(e::svc(0));
    a.push(e::ret());
    // ---- rt_fs_getdents：x0=fd, x1=buf, x2=len → x0=字节数／-errno ----
    a.place(L_FS_GETDENTS);
    a.push(e::movz64(R64::X8, 61, 0)); // getdents64
    a.push(e::svc(0));
    a.push(e::ret());
    a.place(L_BUILTIN);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::stp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::cmp_imm64(R64::X0, 1));
    a.bcond(C64::Eq, L_BU_LEN);
    a.push(e::cmp_imm64(R64::X0, 2));
    a.bcond(C64::Eq, L_BU_PUSH);
    a.push(e::cmp_imm64(R64::X0, 3));
    a.bcond(C64::Eq, L_BU_POP);
    a.push(e::cmp_imm64(R64::X0, 6));
    a.bcond(C64::Eq, L_BU_IE);
    // D257-3a-2f：转字（id 7——四源自举必需；STR 直返、INT 十进制、BOOL/NULL 静态字）
    a.push(e::cmp_imm64(R64::X0, 7));
    a.bcond(C64::Eq, L_BU_TS);
    // D257-3a 子批 2c-1：类型/列/参数表（x86 ID 9/12/16 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 9));
    a.bcond(C64::Eq, L_BU_TY);
    a.push(e::cmp_imm64(R64::X0, 12));
    a.bcond(C64::Eq, L_BU_LI);
    a.push(e::cmp_imm64(R64::X0, 16));
    a.bcond(C64::Eq, L_BU_AR);
    // D257-3a 子批 2c-2：警告（x86 ID 40 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 40));
    a.bcond(C64::Eq, L_BU_WN);
    // D257-3a 子批 2c-3：写字节（x86 ID 35 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 35));
    a.bcond(C64::Eq, L_BU_WB);
    // D257-3a 子批 2c-4：断言（x86 ID 45 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 45));
    a.bcond(C64::Eq, L_BU_AS);
    a.push(e::cmp_imm64(R64::X0, 24));
    a.bcond(C64::Eq, L_BU_UP);
    a.push(e::cmp_imm64(R64::X0, 25));
    a.bcond(C64::Eq, L_BU_LO);
    a.push(e::cmp_imm64(R64::X0, 26));
    a.bcond(C64::Eq, L_BU_SW);
    a.push(e::cmp_imm64(R64::X0, 27));
    a.bcond(C64::Eq, L_BU_EW);
    // D257-3a-2g：文转数（id 28——自举最后缺口；冷启动解 dump 的底座）
    a.push(e::cmp_imm64(R64::X0, 28));
    a.bcond(C64::Eq, L_BU_TN);
    a.push(e::cmp_imm64(R64::X0, 23));
    a.bcond(C64::Eq, L_BU_TM);
    // D257-3a 子批 1a：位与/位或（D058 取整契约——cgen 打包码依赖；序与镜像
    // cgen.tsnow 同批同点，逐字节对拍面要求两侧分派次序一致）
    a.push(e::cmp_imm64(R64::X0, 29));
    a.bcond(C64::Eq, L_BU_AND);
    a.push(e::cmp_imm64(R64::X0, 30));
    a.bcond(C64::Eq, L_BU_IOR);
    // D257-3a-2e：位族补全（位异或 31／位反 32／右移 34——与 29/30/33 同组）
    a.push(e::cmp_imm64(R64::X0, 31));
    a.bcond(C64::Eq, L_BU_XOR);
    a.push(e::cmp_imm64(R64::X0, 32));
    a.bcond(C64::Eq, L_BU_NT);
    a.push(e::cmp_imm64(R64::X0, 33));
    a.bcond(C64::Eq, L_BU_SHL);
    a.push(e::cmp_imm64(R64::X0, 34));
    a.bcond(C64::Eq, L_BU_SHR);
    // D257-3a 子批 2a：字符/转码（UTF-8 编解码对偶；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 37));
    a.bcond(C64::Eq, L_BU_CH);
    a.push(e::cmp_imm64(R64::X0, 41));
    a.bcond(C64::Eq, L_BU_OD);
    // D257-3a 子批 2b：串算法族六件（x86 ID 4/5/20/21/22/39 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 4));
    a.bcond(C64::Eq, L_BU_SEG);
    a.push(e::cmp_imm64(R64::X0, 5));
    a.bcond(C64::Eq, L_BU_HAS);
    a.push(e::cmp_imm64(R64::X0, 20));
    a.bcond(C64::Eq, L_BU_FD);
    a.push(e::cmp_imm64(R64::X0, 21));
    a.bcond(C64::Eq, L_BU_SP);
    a.push(e::cmp_imm64(R64::X0, 22));
    a.bcond(C64::Eq, L_BU_RP);
    a.push(e::cmp_imm64(R64::X0, 39));
    a.bcond(C64::Eq, L_BU_JN);
    // 幕二续 F1：文件系统写入面五件（x86 ID 14/48/49/50/51 逐字同）
    a.push(e::cmp_imm64(R64::X0, 14));
    a.bcond(C64::Eq, L_FS_WF);
    a.push(e::cmp_imm64(R64::X0, 48));
    a.bcond(C64::Eq, L_FS_DELF);
    a.push(e::cmp_imm64(R64::X0, 49));
    a.bcond(C64::Eq, L_FS_MKD);
    a.push(e::cmp_imm64(R64::X0, 50));
    a.bcond(C64::Eq, L_FS_RMD);
    a.push(e::cmp_imm64(R64::X0, 51));
    a.bcond(C64::Eq, L_FS_REN);
    // 幕二续 F2：文件读取面（x86 ID 逐字同）
    a.push(e::cmp_imm64(R64::X0, 15));
    a.bcond(C64::Eq, L_FS_RDF);
    a.push(e::cmp_imm64(R64::X0, 36));
    a.bcond(C64::Eq, L_FS_RDB);
    a.push(e::cmp_imm64(R64::X0, 52));
    a.bcond(C64::Eq, L_FS_LD);
    a.push(e::cmp_imm64(R64::X0, 53));
    a.bcond(C64::Eq, L_FS_EX);
    a.push(e::cmp_imm64(R64::X0, 54));
    a.bcond(C64::Eq, L_FS_SD);
    a.push(e::cmp_imm64(R64::X0, 55));
    a.bcond(C64::Eq, L_FS_SF);
    a.push(e::cmp_imm64(R64::X0, 56));
    a.bcond(C64::Eq, L_FS_GC);
    a.push(e::cmp_imm64(R64::X0, 59));
    a.bcond(C64::Eq, L_FS_IL);
    a.push(e::cmp_imm64(R64::X0, 60));
    a.bcond(C64::Eq, L_FS_RL);
    a.push(e::cmp_imm64(R64::X0, 61));
    a.bcond(C64::Eq, L_FS_SZ);
    a.push(e::cmp_imm64(R64::X0, 63));
    a.bcond(C64::Eq, L_FS_CD);
    a.push(e::cmp_imm64(R64::X0, 64));
    a.bcond(C64::Eq, L_FS_RBL);
    a.push(e::cmp_imm64(R64::X0, 65));
    a.bcond(C64::Eq, L_FS_WBL);
    a.push(e::cmp_imm64(R64::X0, 66));
    a.bcond(C64::Eq, L_FS_XEL);
    // D246 流家族：读行 17／标准输入 38（x86 ID 逐字同）
    a.push(e::cmp_imm64(R64::X0, 17));
    a.bcond(C64::Eq, L_BU_RL);
    a.push(e::cmp_imm64(R64::X0, 38));
    a.bcond(C64::Eq, L_BU_SI);
    // D247 环境读面：环境变量 57／环境列 58（x86 ID 逐字同）
    a.push(e::cmp_imm64(R64::X0, 57));
    a.bcond(C64::Eq, L_BU_EV);
    a.push(e::cmp_imm64(R64::X0, 58));
    a.bcond(C64::Eq, L_BU_EL);
    // 幕二续 F3b1：出口（D213——x86 ID 70 逐字同）
    a.push(e::cmp_imm64(R64::X0, 70));
    a.bcond(C64::Eq, L_BU_EX);
    // 幕二续 F3b2：运行（D196/D201——x86 ID 67 逐字同）
    a.push(e::cmp_imm64(R64::X0, 67));
    a.bcond(C64::Eq, L_BU_RUN);
    // D251 环境写面：设环境变量 68／删环境变量 69（D200——x86 ID 逐字同）
    a.push(e::cmp_imm64(R64::X0, 68));
    a.bcond(C64::Eq, L_BU_SE);
    a.push(e::cmp_imm64(R64::X0, 69));
    a.bcond(C64::Eq, L_BU_UE);
    // D283：数值 10／时钟 13／写错流 47（x86 ID 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 10));
    a.bcond(C64::Eq, L_BU_VA);
    a.push(e::cmp_imm64(R64::X0, 13));
    a.bcond(C64::Eq, L_BU_CK);
    a.push(e::cmp_imm64(R64::X0, 47));
    a.bcond(C64::Eq, L_BU_WS);
    // D284：拆行 11／修改时间 62（x86 ID 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 11));
    a.bcond(C64::Eq, L_BU_LN);
    a.push(e::cmp_imm64(R64::X0, 62));
    a.bcond(C64::Eq, L_BU_MT);
    // D285：引 8／设种子 18／随机 19（x86 ID 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 8));
    a.bcond(C64::Eq, L_BU_QT);
    a.push(e::cmp_imm64(R64::X0, 18));
    a.bcond(C64::Eq, L_BU_SD);
    a.push(e::cmp_imm64(R64::X0, 19));
    a.bcond(C64::Eq, L_BU_RD);
    // D286：取整 44（x86 ID 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 44));
    a.bcond(C64::Eq, L_BU_RN);
    // D287：保留 43（x86 ID 逐字同；序与镜像同点——x86 分派序 43→44→45）
    a.push(e::cmp_imm64(R64::X0, 43));
    a.bcond(C64::Eq, L_BU_KE);
    // D288：断言等 46（x86 ID 逐字同；序与镜像同点）
    a.push(e::cmp_imm64(R64::X0, 46));
    a.bcond(C64::Eq, L_BU_AE);
    // D289：排序 42（x86 ID 逐字同；序与镜像同点——x86 分派 42→43→44→45→46）
    a.push(e::cmp_imm64(R64::X0, 42));
    a.bcond(C64::Eq, L_BU_ST);
    a.load_static(R64::X0, SY_BUILTIN_M4B);
    a.push(e::movz64(R64::X1, MSG_BUILTIN_M4B.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // —— 长度：str=码点数（「中英双语」=4）/ arr=dict=len（同偏移 8）——
    a.place(L_BU_LEN);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_BU_LEN1);
    a.load_static(R64::X0, SY_LEN_ARGC);
    a.push(e::movz64(R64::X1, MSG_LEN_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_LEN1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_LENSTR);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_BU_LENCONT);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_BU_LENCONT);
    a.load_static(R64::X0, SY_LEN_TYPE);
    a.push(e::movz64(R64::X1, MSG_LEN_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_LENSTR);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // StrObj*
    a.bl(L_CPCOUNT); // → x0 = 码点数
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    a.place(L_BU_LENCONT);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // obj
    a.push(e::ldr64(R64::X1, R64::X9, 8)); // len（Arr/Dict 同偏移）
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 追加：别名语义（头内 len/元素块——D043）——
    a.place(L_BU_PUSH);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_BU_PUSH1);
    a.load_static(R64::X0, SY_PUSH_ARGC);
    a.push(e::movz64(R64::X1, MSG_PUSH_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_PUSH1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_BU_PUSH2);
    a.load_static(R64::X0, SY_PUSH_TYPE);
    a.push(e::movz64(R64::X1, MSG_PUSH_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_PUSH2);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // ArrObj*
    a.push(e::sub_imm64(R64::X1, R64::X2, 16, false)); // args[1] = 基址−16
    a.bl(L_ARRPUSH);
    a.push(e::movz64(R64::X0, 5, 0)); // TAG_NULL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // —— 弹出：arr_pop 直还双值（tag/pay）——
    a.place(L_BU_POP);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_BU_POP1);
    a.load_static(R64::X0, SY_POP_ARGC);
    a.push(e::movz64(R64::X1, MSG_POP_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_POP1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_BU_POP2);
    a.load_static(R64::X0, SY_POP_TYPE);
    a.push(e::movz64(R64::X1, MSG_POP_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_POP2);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // ArrObj*
    a.bl(L_ARRPOP); // → x0=tag, x1=pay
    a.b(L_BU_DONE);
    // —— 是空：str=字节长／arr=dict=len（x86 bu_ies 同「字节长」）——
    a.place(L_BU_IE);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_BU_IE1);
    a.load_static(R64::X0, SY_EMPTY_ARGC);
    a.push(e::movz64(R64::X1, MSG_EMPTY_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_IE1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_IES);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_BU_IEC);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_BU_IEC);
    a.load_static(R64::X0, SY_EMPTY_TYPE);
    a.push(e::movz64(R64::X1, MSG_EMPTY_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_IES);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X10, R64::X9, 8)); // 字节长
    a.b(L_BU_IEJ);
    a.place(L_BU_IEC);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // obj
    a.push(e::ldr64(R64::X10, R64::X9, 8)); // len
    a.place(L_BU_IEJ);
    a.push(e::movz64(R64::X0, 4, 0)); // TAG_BOOL
    a.push(e::movz64(R64::X1, 0, 0)); // len≠0 → 假
    a.push(e::cmp_reg64(R64::X10, R64::Zr));
    a.bcond(C64::Ne, L_BU_DONE);
    a.push(e::movz64(R64::X1, 1, 0)); // len==0 → 真
    a.b(L_BU_DONE);
    // —— 类型：tag → 固定中文类型名（INT/FLT/BIG 同「数」；内置与用户函数同「函数」）——
    a.place(L_BU_TY);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_TY_1);
    a.load_static(R64::X0, SY_TYPE_ARGC);
    a.push(e::movz64(R64::X1, MSG_TYPE_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_TY_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_TY_STR);
    a.push(e::cmp_imm64(R64::X9, 4));
    a.bcond(C64::Eq, L_TY_BOOL);
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Eq, L_TY_NULL);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_TY_ARR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_TY_DICT);
    a.push(e::cmp_imm64(R64::X9, 6));
    a.bcond(C64::Eq, L_TY_FN);
    a.push(e::cmp_imm64(R64::X9, 9));
    a.bcond(C64::Eq, L_TY_FN);
    a.b(L_TY_NUM);
    a.place(L_TY_STR);
    a.load_static(R64::X0, SY_T_STR);
    a.push(e::movz64(R64::X1, S_T_STR.len() as u16, 0));
    a.b(L_TY_MAKE);
    a.place(L_TY_BOOL);
    a.load_static(R64::X0, SY_T_BOOL);
    a.push(e::movz64(R64::X1, S_T_BOOL.len() as u16, 0));
    a.b(L_TY_MAKE);
    a.place(L_TY_NULL);
    a.load_static(R64::X0, SY_NULL);
    a.push(e::movz64(R64::X1, S_NULL.len() as u16, 0));
    a.b(L_TY_MAKE);
    a.place(L_TY_ARR);
    a.load_static(R64::X0, SY_T_ARR);
    a.push(e::movz64(R64::X1, S_T_ARR.len() as u16, 0));
    a.b(L_TY_MAKE);
    a.place(L_TY_DICT);
    a.load_static(R64::X0, SY_T_DICT);
    a.push(e::movz64(R64::X1, S_T_DICT.len() as u16, 0));
    a.b(L_TY_MAKE);
    a.place(L_TY_FN);
    a.load_static(R64::X0, SY_T_FN);
    a.push(e::movz64(R64::X1, S_T_FN.len() as u16, 0));
    a.b(L_TY_MAKE);
    a.place(L_TY_NUM);
    a.load_static(R64::X0, SY_T_NUM);
    a.push(e::movz64(R64::X1, S_T_NUM.len() as u16, 0));
    a.place(L_TY_MAKE);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::mov_reg64(R64::X0, R64::X1));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X0, R64::X0, 16, false));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    // —— 列：变参浅构造（实参槽本就降序，直喂 rt_arr_new；零参合法）——
    a.place(L_BU_LI);
    a.push(e::mov_reg64(R64::X0, R64::X1));
    a.push(e::mov_reg64(R64::X1, R64::X2));
    a.bl(L_ARRNEW);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 7, 0));
    a.b(L_BU_DONE);
    // —— 参数表：argv[1..] → 文字数组（_start 已捕获 argc/argv；空参数保留）——
    a.place(L_BU_AR);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_AR_OK);
    a.load_static(R64::X0, SY_AR_ARGC);
    a.push(e::movz64(R64::X1, MSG_AR_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_AR_OK);
    load_addr(&mut a, R64::X9, lay.argc);
    a.push(e::ldr64(R64::X19, R64::X9, 0));
    load_addr(&mut a, R64::X9, lay.argv);
    a.push(e::ldr64(R64::X20, R64::X9, 0));
    a.push(e::sub_imm64(R64::X19, R64::X19, 1, false));
    a.cbz(R64::X19, L_AR_EMPTY);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X0, R64::X10));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X22, R64::X19, R64::X10));
    a.push(e::add_reg64(R64::X22, R64::X21, R64::X22));
    a.push(e::sub_imm64(R64::X22, R64::X22, 16, false));
    a.push(e::mov_reg64(R64::X26, R64::X22));
    a.push(e::add_imm64(R64::X23, R64::X20, 8, false));
    a.push(e::mov_reg64(R64::X24, R64::X19));
    a.place(L_AR_LOOP);
    a.cbz(R64::X24, L_AR_FIN);
    a.push(e::ldr64(R64::X25, R64::X23, 0));
    a.push(e::mov_reg64(R64::X9, R64::X25));
    a.place(L_AR_SLEN);
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.cbz(R64::X10, L_AR_SDONE);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_AR_SLEN);
    a.place(L_AR_SDONE);
    a.push(e::sub_reg64(R64::X27, R64::X9, R64::X25));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X27));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X0, R64::X0, 16, false));
    a.push(e::str64(R64::X0, R64::X22, 8));
    a.push(e::movz64(R64::X9, 3, 0));
    a.push(e::str64(R64::X9, R64::X22, 0));
    a.push(e::sub_imm64(R64::X22, R64::X22, 16, false));
    a.push(e::add_imm64(R64::X23, R64::X23, 8, false));
    a.push(e::sub_imm64(R64::X24, R64::X24, 1, false));
    a.b(L_AR_LOOP);
    a.place(L_AR_FIN);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.bl(L_ARRNEW);
    a.b(L_AR_RET);
    a.place(L_AR_EMPTY);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::mov_reg64(R64::X1, R64::X2));
    a.bl(L_ARRNEW);
    a.place(L_AR_RET);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 7, 0));
    a.b(L_BU_DONE);
    // —— 警告：stderr 定形一行，不终止；行号只收 TAG_INT（与 x86 bu_wn 同域）——
    a.place(L_BU_WN);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_WN_1);
    a.load_static(R64::X0, SY_WN_ARGC);
    a.push(e::movz64(R64::X1, MSG_WN_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_WN_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_WN_2);
    a.load_static(R64::X0, SY_WN_A);
    a.push(e::movz64(R64::X1, MSG_WN_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_WN_2);
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Eq, L_WN_3);
    a.load_static(R64::X0, SY_WN_B);
    a.push(e::movz64(R64::X1, MSG_WN_B.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP);
    a.place(L_WN_3);
    a.push(e::ldr64(R64::X19, R64::X2, 8));
    a.push(e::ldr64(R64::X20, R64::X19, 8));
    a.push(e::sub_imm64(R64::X9, R64::X2, 8, false));
    a.push(e::ldr64(R64::X21, R64::X9, 0));
    a.load_static(R64::X1, SY_W_PRE);
    a.push(e::movz64(R64::X2, W_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.load_static(R64::X1, SY_LINE_PRE);
    a.push(e::movz64(R64::X2, S_LINE_PRE.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::add_imm64(R64::X1, R64::Sp, 31, false));
    a.bl(L_ITOB);
    a.place(L_WN_NUM);
    a.push(e::mov_reg64(R64::X2, R64::X0));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X2));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 32, false));
    a.load_static(R64::X1, SY_LINE_SUF);
    a.push(e::movz64(R64::X2, S_LINE_SUF.len() as u16, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.load_static(R64::X1, SY_NL);
    a.push(e::movz64(R64::X2, 1, 0));
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_WRITE);
    a.push(e::movz64(R64::X0, 5, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // —— 写字节：先验值并铺连续缓冲，再 open/write/close；短写与 EINTR 由 rt_fs_write 承担 ——
    a.place(L_BU_WB);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_WB_1);
    a.load_static(R64::X0, SY_WB_ARGC);
    a.push(e::movz64(R64::X1, MSG_WB_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_WB_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_WB_2);
    a.load_static(R64::X0, SY_WB_NAME);
    a.push(e::movz64(R64::X1, MSG_WB_NAME.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_WB_2);
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 7));
    a.bcond(C64::Eq, L_WB_3);
    a.load_static(R64::X0, SY_WB_CONT);
    a.push(e::movz64(R64::X1, MSG_WB_CONT.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP);
    a.place(L_WB_3);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X0, R64::X2, 8));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X25, R64::X0));
    a.push(e::sub_imm64(R64::X9, R64::X24, 16, false));
    a.push(e::ldr64(R64::X19, R64::X9, 8));
    a.push(e::ldr64(R64::X20, R64::X19, 8));
    a.push(e::ldr64(R64::X21, R64::X19, 24));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::add_imm64(R64::X0, R64::X0, 15, false));
    a.push(e::and_align16(R64::X0, R64::X0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X22, 0, 0));
    a.place(L_WB_LOOP);
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Cs, L_WB_OPEN);
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X9, R64::X22, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Eq, L_WB_INT);
    a.push(e::cmp_imm64(R64::X10, 10));
    a.bcond(C64::Eq, L_WB_BIG);
    a.b(L_WB_BAD);
    a.place(L_WB_INT);
    a.push(e::ldr64(R64::X0, R64::X9, 8));
    a.b(L_WB_CHK);
    a.place(L_WB_BIG);
    a.push(e::ldr64(R64::X0, R64::X9, 8));
    a.bl(L_TO_I64);
    a.cbz(R64::X1, L_WB_BAD);
    a.place(L_WB_CHK);
    a.push(e::cmp_imm64(R64::X0, 255));
    a.bcond(C64::Ls, L_WB_OK);
    a.b(L_WB_BAD);
    a.place(L_WB_OK);
    a.push(e::add_reg64(R64::X9, R64::X26, R64::X22));
    a.push(e::strb32(R64::X0, R64::X9, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_WB_LOOP);
    a.place(L_WB_BAD);
    a.load_static(R64::X0, SY_WB_BYTE);
    a.push(e::movz64(R64::X1, MSG_WB_BYTE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_WB_OPEN);
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::movz64(R64::X1, 0x241, 0));
    a.push(e::movz64(R64::X2, 0x1A4, 0));
    a.bl(L_FS_OPEN);
    a.push(e::cmp_reg64(R64::X0, R64::Zr));
    a.bcond(C64::Lt, L_WB_FAIL);
    a.push(e::mov_reg64(R64::X27, R64::X0));
    a.cbz(R64::X20, L_WB_CLOSE);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_FS_WRITE);
    a.cbz(R64::X0, L_WB_CLOSE);
    a.b(L_WB_WFAIL);
    a.place(L_WB_WFAIL);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_FS_CLOSE);
    a.b(L_WB_FAIL);
    a.place(L_WB_CLOSE);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_FS_CLOSE);
    a.push(e::cmp_reg64(R64::X0, R64::Zr));
    a.bcond(C64::Lt, L_WB_FAIL);
    a.b(L_WB_RET);
    a.place(L_WB_FAIL);
    a.load_static(R64::X0, SY_WB_FAIL);
    a.push(e::movz64(R64::X1, MSG_WB_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_WB_RET);
    a.push(e::movz64(R64::X0, 5, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // —— 断言：严格布尔；真直接返回空（不验消息），假时组装「断言失败：消息」并可接住 ——
    a.place(L_BU_AS);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_AS_ARGC);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_AS_ARGC);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_AS_LO);
    a.load_static(R64::X0, SY_AS_ARGC_HI);
    a.push(e::movz64(R64::X1, MSG_AS_ARGC_HI.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_AS_LO);
    a.load_static(R64::X0, SY_AS_ARGC_LO);
    a.push(e::movz64(R64::X1, MSG_AS_ARGC_LO.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_AS_ARGC);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 4));
    a.bcond(C64::Eq, L_AS_BOOL);
    a.load_static(R64::X0, SY_AS_COND);
    a.push(e::movz64(R64::X1, MSG_AS_COND.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_AS_BOOL);
    a.push(e::ldr64(R64::X9, R64::X2, 8));
    a.cbz(R64::X9, L_AS_FALSE);
    a.push(e::movz64(R64::X0, 5, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    a.place(L_AS_FALSE);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Ne, L_AS_MSG);
    a.load_static(R64::X0, SY_AS_PLAIN);
    a.push(e::movz64(R64::X1, MSG_AS_PLAIN.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_AS_MSG);
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 3));
    a.bcond(C64::Eq, L_AS_MAKE);
    a.load_static(R64::X0, SY_AS_MSGT);
    a.push(e::movz64(R64::X1, MSG_AS_MSGT.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP);
    a.place(L_AS_MAKE);
    a.push(e::ldr64(R64::X19, R64::X9, 8));
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("断言失败"),
        "断言失败".len(),
    );
    a.load_static(R64::X20, SY_AS_A);
    a.push(e::movz64(R64::X21, AS_A.len() as u16, 0));
    a.push(e::ldr64(R64::X22, R64::X19, 8));
    a.push(e::add_reg64(R64::X23, R64::X21, R64::X22));
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::mov_reg64(R64::X2, R64::X21));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X0, R64::X24, R64::X21));
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.b(L_DIE_KEEP);
    // —— D288：断言等（46）——x86 bu_ae/rt_deep_eq/rt_scalar_eq/rt_die_ae 同判同文 ——
    // 入：x0=内置 ID(46)、x1=argc、x2=&args[0]（args[i] 在 x2−16i——D113 同律）。
    // 成功返回 TAG_NULL/0 → L_BU_DONE；失败 → L_DIE_AE 不返回。
    a.place(L_BU_AE);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_AE_GO);
    a.push(e::cmp_imm64(R64::X1, 3));
    a.bcond(C64::Eq, L_AE_GO);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Cc, L_AE_LO); // argc < 2 →「需要 2 或 3 个」（VM 同判）
    a.load_static(R64::X0, SY_AE_ARGC_HI);
    a.push(e::movz64(R64::X1, MSG_AE_ARGC_HI.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AE_LO);
    a.load_static(R64::X0, SY_AE_ARGC_LO);
    a.push(e::movz64(R64::X1, MSG_AE_ARGC_LO.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AE_GO);
    a.push(e::mov_reg64(R64::X19, R64::X2)); // &左
    a.push(e::sub_imm64(R64::X20, R64::X2, 16, false)); // &右
    a.push(e::mov_reg64(R64::X21, R64::X1)); // argc（跨 bl 保活）
    a.push(e::cmp_imm64(R64::X21, 3));
    a.bcond(C64::Ne, L_AE_CMP);
    a.push(e::sub_imm64(R64::X9, R64::X2, 32, false)); // &消息
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 3));
    a.bcond(C64::Eq, L_AE_CMP);
    a.load_static(R64::X0, SY_AE_MSGT);
    a.push(e::movz64(R64::X1, MSG_AE_MSGT.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP); // 不返回
    a.place(L_AE_CMP);
    a.push(e::ldr64(R64::X9, R64::X19, 0)); // 左 tag
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Eq, L_SQ_NULL); // 空 参与 → 与 x86 同文 die
    a.push(e::ldr64(R64::X10, R64::X20, 0)); // 右 tag
    a.push(e::cmp_imm64(R64::X10, 5));
    a.bcond(C64::Eq, L_SQ_NULL);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_AE_CONTA);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_AE_CONTA);
    a.b(L_AE_SCALAR);
    a.place(L_AE_CONTA);
    a.push(e::cmp_imm64(R64::X10, 7));
    a.bcond(C64::Eq, L_AE_CONTB);
    a.push(e::cmp_imm64(R64::X10, 8));
    a.bcond(C64::Eq, L_AE_CONTB);
    a.b(L_AE_DIE); // 容器 vs 非容器 → 恒不等
    a.place(L_AE_CONTB);
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ne, L_AE_DIE); // 数组 vs 字典 → 恒不等
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_DEEQ);
    a.cbnz(R64::X0, L_AE_OK);
    a.b(L_AE_DIE);
    a.place(L_AE_SCALAR);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_AE_SEQ);
    a.cbnz(R64::X0, L_AE_OK);
    a.place(L_AE_DIE);
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::cmp_imm64(R64::X21, 3));
    a.bcond(C64::Ne, L_AE_DIE2);
    a.push(e::sub_imm64(R64::X9, R64::X20, 16, false));
    a.push(e::ldr64(R64::X2, R64::X9, 8)); // 消息载荷（StrObj*）
    a.place(L_AE_DIE2);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_DIE_AE); // 不返回
    a.place(L_AE_OK);
    a.push(e::movz64(R64::X0, 5, 0)); // TAG_NULL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // —— D397：深相等迭代机（与 VM ops::deep_eq 同构；x0/x1=两容器 Val*（调用方已证同 tag）
    //    → x0=0/1）——修前递归＋父记录链：共享菱形 DAG 指数展开、深链先下潜后判同级标量
    //    （原生报「比较过深」而 VM 得假）、含 偏一。现：别名即等；全局已访对表（开放寻址
    //    16B/槽：pa,pf；过半倍增重散）；显式栈后进先出（24B/项：e,f,深度；弹出深度 ≥1000
    //    才报）；栈与表从 bump 堆取、退出回滚 bump（作用域块；临时 BigObj 同归）。
    //    L_VALEQ（rt_val_eq；「含」等外调）：x0/x1=Val*——同类容器 → L_DEEQ，余 → L_AE_SEQ。
    a.place(L_VALEQ);
    a.push(e::ldr64(R64::X9, R64::X0, 0));
    a.push(e::ldr64(R64::X10, R64::X1, 0));
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Ne, L_VEQ_NA);
    a.push(e::cmp_imm64(R64::X10, 7));
    a.bcond(C64::Eq, L_DEEQ);
    a.b(L_AE_SEQ);
    a.place(L_VEQ_NA);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Ne, L_AE_SEQ);
    a.push(e::cmp_imm64(R64::X10, 8));
    a.bcond(C64::Eq, L_DEEQ);
    a.b(L_AE_SEQ);
    // L_DEEQ 帧 272：sp+0 x29／+8 x30／+16 入口 bump／+24 S／+32 spn／+40 cap／+48 H／
    //   +56 mask／+64 已访数／+72 ev／+80 fv／+88 depth／+96 ea／+104 eb／+112 n／
    //   +120 key／+128 j／+136 新H／+144 lenB／+152 新S(留)／+160 a／+168 b／+176 eb基址／
    //   +184 LR1(hins)／+192 LR2(hgrow)／+200 LR3(push)／+208 pa／+216 pf／+224 新槽数／
    //   +232 E0／+240 F0／+248 D0／+256 LR4(pair)／+264 TMP1。
    a.place(L_DEEQ);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -272, PairMode::Pre));
    a.push(e::str64(R64::X0, R64::Sp, 160));
    a.push(e::str64(R64::X1, R64::Sp, 168));
    // 入口 bump 存槽（先于别名短路：别名径同样经 L_DQ_RET 回滚）
    load_addr(&mut a, R64::X9, lay.bump);
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::str64(R64::X10, R64::Sp, 16));
    // 别名指针即等
    a.push(e::ldr64(R64::X9, R64::X0, 8));
    a.push(e::ldr64(R64::X10, R64::X1, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Eq, L_DQ_TRUE);
    // 栈 S：64 项 × 24B＝1536
    a.push(e::movz64(R64::X0, 64 * 24, 0));
    a.bl(L_BUMP);
    a.push(e::str64(R64::X0, R64::Sp, 24));
    a.push(e::movz64(R64::X9, 64, 0));
    a.push(e::str64(R64::X9, R64::Sp, 40));
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::Sp, 32));
    // 已访表 H：256 槽 × 16B＝4096，清零
    a.push(e::movz64(R64::X0, 256 * 16, 0));
    a.bl(L_BUMP);
    a.push(e::str64(R64::X0, R64::Sp, 48));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::movz64(R64::X3, 512, 0));
    a.place(L_DQ_ZL);
    a.cbz(R64::X3, L_DQ_ZLDONE);
    a.push(e::str64(R64::X2, R64::X1, 0));
    a.push(e::add_imm64(R64::X1, R64::X1, 8, false));
    a.push(e::sub_imm64(R64::X3, R64::X3, 1, false));
    a.b(L_DQ_ZL);
    a.place(L_DQ_ZLDONE);
    a.push(e::movz64(R64::X9, 255, 0));
    a.push(e::str64(R64::X9, R64::Sp, 56));
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::Sp, 64));
    // 顶层对入已访表与栈（深度 0）
    a.push(e::ldr64(R64::X9, R64::Sp, 160));
    a.push(e::ldr64(R64::X0, R64::X9, 8));
    a.push(e::ldr64(R64::X9, R64::Sp, 168));
    a.push(e::ldr64(R64::X1, R64::X9, 8));
    a.bl(L_DQ_HINS);
    a.push(e::ldr64(R64::X0, R64::Sp, 160));
    a.push(e::ldr64(R64::X1, R64::Sp, 168));
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_DQ_PUSH);
    // 主循环：弹出 → 深度护栏 → 走完其元素对
    a.place(L_DQ_LOOP);
    a.push(e::ldr64(R64::X9, R64::Sp, 32));
    a.cbz(R64::X9, L_DQ_TRUE);
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::Sp, 32));
    a.push(e::lsl64(R64::X10, R64::X9, 4));
    a.push(e::lsl64(R64::X11, R64::X9, 3));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X11));
    a.push(e::ldr64(R64::X11, R64::Sp, 24));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X11));
    a.push(e::ldr64(R64::X12, R64::X10, 0));
    a.push(e::str64(R64::X12, R64::Sp, 72));
    a.push(e::ldr64(R64::X12, R64::X10, 8));
    a.push(e::str64(R64::X12, R64::Sp, 80));
    a.push(e::ldr64(R64::X12, R64::X10, 16));
    a.push(e::str64(R64::X12, R64::Sp, 88));
    a.push(e::cmp_imm64(R64::X12, 1000));
    a.bcond(C64::Lt, L_DQ_GO);
    a.load_static(R64::X0, SY_DEEPCYCLE);
    a.push(e::movz64(R64::X1, MSG_DEEPCYCLE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_DQ_GO);
    a.push(e::ldr64(R64::X9, R64::Sp, 72));
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_DQ_ARR);
    // —— 字典：与序无关（a 的每个键在 b 中找同键条目，键 L_STREQ）——
    a.push(e::ldr64(R64::X9, R64::Sp, 72));
    a.push(e::ldr64(R64::X9, R64::X9, 8));
    a.push(e::ldr64(R64::X10, R64::Sp, 80));
    a.push(e::ldr64(R64::X10, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::ldr64(R64::X12, R64::X10, 8));
    a.push(e::cmp_reg64(R64::X11, R64::X12));
    a.bcond(C64::Ne, L_DQ_FALSE);
    a.push(e::str64(R64::X11, R64::Sp, 112));
    a.push(e::str64(R64::X12, R64::Sp, 144));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::Sp, 96));
    a.push(e::ldr64(R64::X12, R64::X10, 24));
    a.push(e::str64(R64::X12, R64::Sp, 176));
    a.place(L_DQ_DLP);
    a.push(e::ldr64(R64::X9, R64::Sp, 112));
    a.cbz(R64::X9, L_DQ_NEXT);
    a.push(e::ldr64(R64::X10, R64::Sp, 96));
    a.push(e::ldr64(R64::X11, R64::X10, 0));
    a.push(e::str64(R64::X11, R64::Sp, 120));
    a.push(e::ldr64(R64::X12, R64::Sp, 176));
    a.push(e::str64(R64::X12, R64::Sp, 104));
    a.push(e::movz64(R64::X13, 0, 0));
    a.push(e::str64(R64::X13, R64::Sp, 128));
    a.place(L_DQ_DIN);
    a.push(e::ldr64(R64::X13, R64::Sp, 128));
    a.push(e::ldr64(R64::X14, R64::Sp, 144));
    a.push(e::cmp_reg64(R64::X13, R64::X14));
    a.bcond(C64::Cs, L_DQ_FALSE);
    a.push(e::ldr64(R64::X15, R64::Sp, 104));
    a.push(e::ldr64(R64::X0, R64::X15, 0));
    a.push(e::ldr64(R64::X1, R64::Sp, 120));
    a.bl(L_STREQ);
    a.cbnz(R64::X0, L_DQ_DFOUND);
    a.push(e::ldr64(R64::X15, R64::Sp, 104));
    a.push(e::add_imm64(R64::X15, R64::X15, 24, false));
    a.push(e::str64(R64::X15, R64::Sp, 104));
    a.push(e::ldr64(R64::X13, R64::Sp, 128));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.push(e::str64(R64::X13, R64::Sp, 128));
    a.b(L_DQ_DIN);
    a.place(L_DQ_DFOUND);
    a.push(e::ldr64(R64::X0, R64::Sp, 96));
    a.push(e::add_imm64(R64::X0, R64::X0, 8, false));
    a.push(e::ldr64(R64::X1, R64::Sp, 104));
    a.push(e::add_imm64(R64::X1, R64::X1, 8, false));
    a.push(e::ldr64(R64::X2, R64::Sp, 88));
    a.bl(L_DQ_PAIR);
    a.cbz(R64::X0, L_DQ_FALSE);
    a.push(e::ldr64(R64::X10, R64::Sp, 96));
    a.push(e::add_imm64(R64::X10, R64::X10, 24, false));
    a.push(e::str64(R64::X10, R64::Sp, 96));
    a.push(e::ldr64(R64::X9, R64::Sp, 112));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::Sp, 112));
    a.b(L_DQ_DLP);
    // —— 数组：逐元素对 ——
    a.place(L_DQ_ARR);
    a.push(e::ldr64(R64::X9, R64::Sp, 72));
    a.push(e::ldr64(R64::X9, R64::X9, 8));
    a.push(e::ldr64(R64::X10, R64::Sp, 80));
    a.push(e::ldr64(R64::X10, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::ldr64(R64::X12, R64::X10, 8));
    a.push(e::cmp_reg64(R64::X11, R64::X12));
    a.bcond(C64::Ne, L_DQ_FALSE);
    a.push(e::str64(R64::X11, R64::Sp, 112));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::Sp, 96));
    a.push(e::ldr64(R64::X12, R64::X10, 24));
    a.push(e::str64(R64::X12, R64::Sp, 104));
    a.place(L_DQ_ALP);
    a.push(e::ldr64(R64::X9, R64::Sp, 112));
    a.cbz(R64::X9, L_DQ_NEXT);
    a.push(e::ldr64(R64::X0, R64::Sp, 96));
    a.push(e::ldr64(R64::X1, R64::Sp, 104));
    a.push(e::ldr64(R64::X2, R64::Sp, 88));
    a.bl(L_DQ_PAIR);
    a.cbz(R64::X0, L_DQ_FALSE);
    a.push(e::ldr64(R64::X9, R64::Sp, 96));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 96));
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 104));
    a.push(e::ldr64(R64::X9, R64::Sp, 112));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::Sp, 112));
    a.b(L_DQ_ALP);
    a.place(L_DQ_NEXT);
    a.b(L_DQ_LOOP);
    a.place(L_DQ_TRUE);
    a.push(e::movz64(R64::X0, 1, 0));
    a.b(L_DQ_RET);
    a.place(L_DQ_FALSE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.place(L_DQ_RET);
    load_addr(&mut a, R64::X9, lay.bump);
    a.push(e::ldr64(R64::X10, R64::Sp, 16));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 272, PairMode::Post));
    a.push(e::ret());
    // —— 元素对：x0=e, x1=f, x2=深度 → x0=1 继续／0 不等（VM pair_step 同构）——
    //    同类容器：同引用即等；未访则入栈（深度＋1）。非同类容器对＝标量判等（尾跳）。
    a.place(L_DQ_PAIR);
    a.push(e::ldr64(R64::X9, R64::X0, 0));
    a.push(e::ldr64(R64::X10, R64::X1, 0));
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Ne, L_DP_NA);
    a.push(e::cmp_imm64(R64::X10, 7));
    a.bcond(C64::Ne, L_DP_SCALAR);
    a.b(L_DP_CONT);
    a.place(L_DP_NA);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Ne, L_DP_SCALAR);
    a.push(e::cmp_imm64(R64::X10, 8));
    a.bcond(C64::Ne, L_DP_SCALAR);
    a.place(L_DP_CONT);
    a.push(e::str64(R64::X30, R64::Sp, 256));
    a.push(e::str64(R64::X0, R64::Sp, 232));
    a.push(e::str64(R64::X1, R64::Sp, 240));
    a.push(e::str64(R64::X2, R64::Sp, 248));
    a.push(e::ldr64(R64::X9, R64::X0, 8));
    a.push(e::ldr64(R64::X10, R64::X1, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Eq, L_DP_ALIAS);
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.push(e::mov_reg64(R64::X1, R64::X10));
    a.bl(L_DQ_HINS);
    a.push(e::ldr64(R64::X30, R64::Sp, 256));
    a.cbz(R64::X0, L_DP_SEEN);
    a.push(e::ldr64(R64::X0, R64::Sp, 232));
    a.push(e::ldr64(R64::X1, R64::Sp, 240));
    a.push(e::ldr64(R64::X2, R64::Sp, 248));
    a.push(e::add_imm64(R64::X2, R64::X2, 1, false));
    a.b(L_DQ_PUSH);
    a.place(L_DP_SEEN);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_DP_ALIAS);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_DP_SCALAR);
    a.b(L_AE_SEQ);
    // —— 入栈：x0=e, x1=f, x2=深度 → x0=1（满则 cap×2，新块拷旧）——
    a.place(L_DQ_PUSH);
    a.push(e::str64(R64::X30, R64::Sp, 200));
    a.push(e::str64(R64::X0, R64::Sp, 232));
    a.push(e::str64(R64::X1, R64::Sp, 240));
    a.push(e::str64(R64::X2, R64::Sp, 248));
    a.push(e::ldr64(R64::X9, R64::Sp, 32));
    a.push(e::ldr64(R64::X10, R64::Sp, 40));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cc, L_DP_GOT);
    a.push(e::lsl64(R64::X9, R64::X10, 1));
    a.push(e::str64(R64::X9, R64::Sp, 40));
    a.push(e::lsl64(R64::X10, R64::X9, 4));
    a.push(e::lsl64(R64::X11, R64::X9, 3));
    a.push(e::add_reg64(R64::X0, R64::X10, R64::X11));
    a.bl(L_BUMP);
    a.push(e::str64(R64::X0, R64::Sp, 208));
    a.push(e::ldr64(R64::X1, R64::Sp, 24));
    a.push(e::ldr64(R64::X2, R64::Sp, 32));
    a.push(e::lsl64(R64::X10, R64::X2, 4));
    a.push(e::lsl64(R64::X11, R64::X2, 3));
    a.push(e::add_reg64(R64::X2, R64::X10, R64::X11));
    a.bl(L_MEMCPY);
    a.push(e::ldr64(R64::X9, R64::Sp, 208));
    a.push(e::str64(R64::X9, R64::Sp, 24));
    a.place(L_DP_GOT);
    a.push(e::ldr64(R64::X9, R64::Sp, 32));
    a.push(e::lsl64(R64::X10, R64::X9, 4));
    a.push(e::lsl64(R64::X11, R64::X9, 3));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X11));
    a.push(e::ldr64(R64::X11, R64::Sp, 24));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X11));
    a.push(e::ldr64(R64::X12, R64::Sp, 232));
    a.push(e::str64(R64::X12, R64::X10, 0));
    a.push(e::ldr64(R64::X12, R64::Sp, 240));
    a.push(e::str64(R64::X12, R64::X10, 8));
    a.push(e::ldr64(R64::X12, R64::Sp, 248));
    a.push(e::str64(R64::X12, R64::X10, 16));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::Sp, 32));
    a.push(e::ldr64(R64::X30, R64::Sp, 200));
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    // —— 已访对插入：x0=pa, x1=pf → x0=1 新插入／0 已在；过半即倍增 ——
    a.place(L_DQ_HINS);
    a.push(e::str64(R64::X30, R64::Sp, 184));
    a.push(e::str64(R64::X0, R64::Sp, 208));
    a.push(e::str64(R64::X1, R64::Sp, 216));
    a.bl(L_DQ_HASH);
    a.push(e::mov_reg64(R64::X10, R64::X0));
    a.place(L_HI_PROBE);
    a.push(e::ldr64(R64::X11, R64::Sp, 48));
    a.push(e::lsl64(R64::X12, R64::X10, 4));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X12));
    a.push(e::ldr64(R64::X13, R64::X11, 0));
    a.cbnz(R64::X13, L_HI_CHK);
    a.push(e::ldr64(R64::X13, R64::X11, 8));
    a.cbnz(R64::X13, L_HI_CHK);
    a.push(e::ldr64(R64::X13, R64::Sp, 208));
    a.push(e::str64(R64::X13, R64::X11, 0));
    a.push(e::ldr64(R64::X13, R64::Sp, 216));
    a.push(e::str64(R64::X13, R64::X11, 8));
    a.push(e::ldr64(R64::X13, R64::Sp, 64));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.push(e::str64(R64::X13, R64::Sp, 64));
    a.push(e::lsl64(R64::X14, R64::X13, 1));
    a.push(e::ldr64(R64::X15, R64::Sp, 56));
    a.push(e::add_imm64(R64::X15, R64::X15, 1, false));
    a.push(e::cmp_reg64(R64::X14, R64::X15));
    a.bcond(C64::Ls, L_HI_NEW);
    a.bl(L_DQ_HGROW);
    a.place(L_HI_NEW);
    a.push(e::ldr64(R64::X30, R64::Sp, 184));
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_HI_CHK);
    a.push(e::ldr64(R64::X13, R64::Sp, 208));
    a.push(e::ldr64(R64::X14, R64::X11, 0));
    a.push(e::cmp_reg64(R64::X14, R64::X13));
    a.bcond(C64::Ne, L_HI_NEXT);
    a.push(e::ldr64(R64::X13, R64::Sp, 216));
    a.push(e::ldr64(R64::X14, R64::X11, 8));
    a.push(e::cmp_reg64(R64::X14, R64::X13));
    a.bcond(C64::Ne, L_HI_NEXT);
    a.push(e::ldr64(R64::X30, R64::Sp, 184));
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    a.place(L_HI_NEXT);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.push(e::ldr64(R64::X13, R64::Sp, 56));
    a.push(e::and_reg64(R64::X10, R64::X10, R64::X13));
    a.b(L_HI_PROBE);
    // —— 已访表倍增：新表清零 → 旧表逐槽重散 → 换基址与掩码 ——
    a.place(L_DQ_HGROW);
    a.push(e::str64(R64::X30, R64::Sp, 192));
    a.push(e::ldr64(R64::X9, R64::Sp, 56));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::lsl64(R64::X10, R64::X9, 1));
    a.push(e::str64(R64::X10, R64::Sp, 224));
    a.push(e::lsl64(R64::X0, R64::X10, 4));
    a.bl(L_BUMP);
    a.push(e::str64(R64::X0, R64::Sp, 136));
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::ldr64(R64::X2, R64::Sp, 224));
    a.push(e::lsl64(R64::X2, R64::X2, 1));
    a.push(e::movz64(R64::X3, 0, 0));
    a.place(L_HG_ZL);
    a.cbz(R64::X2, L_HG_ZLDONE);
    a.push(e::str64(R64::X3, R64::X1, 0));
    a.push(e::add_imm64(R64::X1, R64::X1, 8, false));
    a.push(e::sub_imm64(R64::X2, R64::X2, 1, false));
    a.b(L_HG_ZL);
    a.place(L_HG_ZLDONE);
    a.push(e::ldr64(R64::X10, R64::Sp, 224));
    a.push(e::sub_imm64(R64::X11, R64::X10, 1, false));
    a.push(e::str64(R64::X11, R64::Sp, 56));
    a.push(e::ldr64(R64::X8, R64::Sp, 48));
    a.push(e::ldr64(R64::X9, R64::Sp, 224));
    a.push(e::lsr64(R64::X9, R64::X9, 1));
    a.place(L_HG_LP);
    a.cbz(R64::X9, L_HG_DONE);
    a.push(e::ldr64(R64::X11, R64::X8, 0));
    a.push(e::ldr64(R64::X12, R64::X8, 8));
    a.cbz(R64::X11, L_HG_ADV);
    a.cbz(R64::X12, L_HG_ADV);
    a.push(e::str64(R64::X9, R64::Sp, 264));
    a.push(e::mov_reg64(R64::X0, R64::X11));
    a.push(e::mov_reg64(R64::X1, R64::X12));
    a.bl(L_DQ_HASH);
    a.push(e::ldr64(R64::X9, R64::Sp, 264));
    a.push(e::lsl64(R64::X14, R64::X0, 4));
    a.push(e::ldr64(R64::X13, R64::Sp, 136));
    a.push(e::add_reg64(R64::X13, R64::X13, R64::X14));
    a.place(L_HG_PROBE);
    a.push(e::ldr64(R64::X15, R64::X13, 0));
    a.cbnz(R64::X15, L_HG_NEXT);
    a.push(e::ldr64(R64::X15, R64::X8, 0));
    a.push(e::str64(R64::X15, R64::X13, 0));
    a.push(e::ldr64(R64::X15, R64::X8, 8));
    a.push(e::str64(R64::X15, R64::X13, 8));
    a.b(L_HG_ADV2);
    a.place(L_HG_NEXT);
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::ldr64(R64::X15, R64::Sp, 56));
    a.push(e::and_reg64(R64::X0, R64::X0, R64::X15));
    a.push(e::lsl64(R64::X14, R64::X0, 4));
    a.push(e::ldr64(R64::X13, R64::Sp, 136));
    a.push(e::add_reg64(R64::X13, R64::X13, R64::X14));
    a.b(L_HG_PROBE);
    a.place(L_HG_ADV2);
    a.push(e::ldr64(R64::X9, R64::Sp, 264));
    a.place(L_HG_ADV);
    a.push(e::add_imm64(R64::X8, R64::X8, 16, false));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_HG_LP);
    a.place(L_HG_DONE);
    a.push(e::ldr64(R64::X10, R64::Sp, 136));
    a.push(e::str64(R64::X10, R64::Sp, 48));
    a.push(e::ldr64(R64::X30, R64::Sp, 192));
    a.push(e::ret());
    // —— 哈希（x86 同式）：x0=pa, x1=pf → x0 = hash & MASK ——
    a.place(L_DQ_HASH);
    a.push(e::lsr64(R64::X9, R64::X0, 4));
    load_addr(&mut a, R64::X10, DQ_K1);
    a.push(e::mul64(R64::X9, R64::X9, R64::X10));
    a.push(e::lsr64(R64::X11, R64::X1, 4));
    load_addr(&mut a, R64::X10, DQ_K2);
    a.push(e::mul64(R64::X11, R64::X11, R64::X10));
    a.push(e::eor_reg64(R64::X9, R64::X9, R64::X11));
    a.push(e::lsr64(R64::X11, R64::X9, 29));
    a.push(e::eor_reg64(R64::X9, R64::X9, R64::X11));
    a.push(e::ldr64(R64::X10, R64::Sp, 56));
    a.push(e::and_reg64(R64::X0, R64::X9, R64::X10));
    a.push(e::ret());
    // —— 标量判等（ops::eq 非容器臂）：x0/x1=两 Val* → x0=0/1 ——
    a.place(L_AE_SEQ);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::ldr64(R64::X21, R64::X19, 0)); // 左 tag
    a.push(e::ldr64(R64::X22, R64::X20, 0)); // 右 tag
    a.push(e::cmp_imm64(R64::X21, 5));
    a.bcond(C64::Eq, L_SQ_NULL);
    a.push(e::cmp_imm64(R64::X22, 5));
    a.bcond(C64::Eq, L_SQ_NULL);
    a.push(e::cmp_imm64(R64::X21, 1));
    a.bcond(C64::Ne, L_SQ_BIG);
    a.push(e::cmp_imm64(R64::X22, 1));
    a.bcond(C64::Ne, L_SQ_BIG);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::ldr64(R64::X10, R64::X20, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Eq, L_SQ_ONE);
    a.b(L_SQ_ZERO);
    a.place(L_SQ_BIG);
    a.push(e::cmp_imm64(R64::X21, 10));
    a.bcond(C64::Eq, L_SQ_BIGA);
    a.push(e::cmp_imm64(R64::X22, 10));
    a.bcond(C64::Eq, L_SQ_BIG2);
    a.b(L_SQ_STR);
    a.place(L_SQ_BIGA);
    a.push(e::cmp_imm64(R64::X22, 10));
    a.bcond(C64::Eq, L_SQ_BB);
    a.push(e::cmp_imm64(R64::X22, 1));
    a.bcond(C64::Eq, L_SQ_BI);
    a.push(e::cmp_imm64(R64::X22, 2));
    a.bcond(C64::Eq, L_SQ_BF);
    a.b(L_SQ_ZERO);
    a.place(L_SQ_BIG2);
    a.push(e::cmp_imm64(R64::X21, 1));
    a.bcond(C64::Eq, L_SQ_IB);
    a.push(e::cmp_imm64(R64::X21, 2));
    a.bcond(C64::Eq, L_SQ_FB);
    a.b(L_SQ_ZERO);
    a.place(L_SQ_BB);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_BEQB);
    a.b(L_SQ_RET);
    a.place(L_SQ_BI);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_BEQI);
    a.b(L_SQ_RET);
    a.place(L_SQ_BF);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_BFGT);
    a.b(L_SQ_RET);
    a.place(L_SQ_IB);
    a.push(e::ldr64(R64::X0, R64::X20, 8));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_BEQI);
    a.b(L_SQ_RET);
    a.place(L_SQ_FB);
    a.push(e::ldr64(R64::X0, R64::X20, 8));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_BFGT);
    a.b(L_SQ_RET);
    a.place(L_SQ_STR);
    a.push(e::cmp_imm64(R64::X21, 3));
    a.bcond(C64::Ne, L_SQ_FLT);
    a.push(e::cmp_imm64(R64::X22, 3));
    a.bcond(C64::Ne, L_SQ_FLT);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_STREQ);
    a.b(L_SQ_RET);
    a.place(L_SQ_FLT);
    a.push(e::cmp_imm64(R64::X21, 2));
    a.bcond(C64::Ne, L_SQ_MIX);
    a.push(e::cmp_imm64(R64::X22, 2));
    a.bcond(C64::Ne, L_SQ_MIX);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::ldr64(R64::X10, R64::X20, 8));
    a.push(e::fmov_d_gpr(0, R64::X9));
    a.push(e::fmov_d_gpr(1, R64::X10));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Eq, L_SQ_ONE); // 无序（NaN）Z=0 → 不等
    a.b(L_SQ_ZERO);
    a.place(L_SQ_MIX);
    a.push(e::cmp_imm64(R64::X21, 1));
    a.bcond(C64::Ne, L_SQ_MIX2);
    a.push(e::cmp_imm64(R64::X22, 2));
    a.bcond(C64::Eq, L_SQ_IF);
    a.place(L_SQ_MIX2);
    a.push(e::cmp_imm64(R64::X21, 2));
    a.bcond(C64::Ne, L_SQ_IDENT);
    a.push(e::cmp_imm64(R64::X22, 1));
    a.bcond(C64::Ne, L_SQ_IDENT);
    a.push(e::ldr64(R64::X0, R64::X20, 8));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_IEF);
    a.b(L_SQ_RET);
    a.place(L_SQ_IF);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_IEF);
    a.b(L_SQ_RET);
    a.place(L_SQ_IDENT);
    a.push(e::cmp_imm64(R64::X21, 4));
    a.bcond(C64::Ne, L_SQ_ID2);
    a.push(e::cmp_imm64(R64::X22, 4));
    a.bcond(C64::Eq, L_SQ_PAY);
    a.b(L_SQ_ZERO);
    a.place(L_SQ_ID2);
    a.push(e::cmp_imm64(R64::X21, 6));
    a.bcond(C64::Ne, L_SQ_ID3);
    a.push(e::cmp_imm64(R64::X22, 6));
    a.bcond(C64::Eq, L_SQ_PAY);
    a.b(L_SQ_ZERO);
    a.place(L_SQ_ID3);
    a.push(e::cmp_imm64(R64::X21, 9));
    a.bcond(C64::Ne, L_SQ_ZERO);
    a.push(e::cmp_imm64(R64::X22, 9));
    a.bcond(C64::Ne, L_SQ_ZERO);
    a.place(L_SQ_PAY);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::ldr64(R64::X10, R64::X20, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Eq, L_SQ_ONE);
    a.b(L_SQ_ZERO);
    a.place(L_SQ_NULL);
    a.load_static(R64::X0, SY_NULLEQ);
    a.push(e::movz64(R64::X1, MSG_NULLEQ.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SQ_ONE);
    a.push(e::movz64(R64::X0, 1, 0));
    a.b(L_SQ_RET);
    a.place(L_SQ_ZERO);
    a.push(e::movz64(R64::X0, 0, 0));
    a.place(L_SQ_RET);
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 64, PairMode::Post));
    a.push(e::ret());
    // —— BIG×BIG 精确等（norm 形：sign/n/肢逐比）——
    a.place(L_BEQB);
    a.push(e::ldr64(R64::X9, R64::X0, 0));
    a.push(e::ldr64(R64::X10, R64::X1, 0));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ne, L_BEQB_FALSE);
    a.push(e::ldr64(R64::X11, R64::X0, 8));
    a.push(e::ldr64(R64::X12, R64::X1, 8));
    a.push(e::cmp_reg64(R64::X11, R64::X12));
    a.bcond(C64::Ne, L_BEQB_FALSE);
    a.push(e::add_imm64(R64::X9, R64::X0, 16, false));
    a.push(e::add_imm64(R64::X10, R64::X1, 16, false));
    a.place(L_BEQB_LOOP);
    a.cbz(R64::X11, L_BEQB_TRUE);
    a.push(e::ldrw32(R64::X12, R64::X9, 0));
    a.push(e::ldrw32(R64::X13, R64::X10, 0));
    a.push(e::cmp_reg64(R64::X12, R64::X13));
    a.bcond(C64::Ne, L_BEQB_FALSE);
    a.push(e::add_imm64(R64::X9, R64::X9, 4, false));
    a.push(e::add_imm64(R64::X10, R64::X10, 4, false));
    a.push(e::sub_imm64(R64::X11, R64::X11, 1, false));
    a.b(L_BEQB_LOOP);
    a.place(L_BEQB_TRUE);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_BEQB_FALSE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // —— BIG×INT 精确等：x0=BigObj*、x1=i64 → x0=0/1 ——
    a.place(L_BEQI);
    a.push(e::ldr64(R64::X9, R64::X0, 0)); // sign
    a.push(e::ldr64(R64::X10, R64::X0, 8)); // n
    a.cbz(R64::X1, L_BEQI_ZERO);
    a.push(e::lsr64(R64::X12, R64::X1, 63)); // 期望符号
    a.push(e::cmp_reg64(R64::X9, R64::X12));
    a.bcond(C64::Ne, L_BEQI_BAD);
    a.push(e::cmp_reg64(R64::X1, R64::Zr));
    a.bcond(C64::Lt, L_BEQI_NEG);
    a.push(e::mov_reg64(R64::X11, R64::X1));
    a.b(L_BEQI_MAG);
    a.place(L_BEQI_NEG);
    a.push(e::sub_reg64(R64::X11, R64::Zr, R64::X1));
    a.place(L_BEQI_MAG);
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Eq, L_BEQI_ONE);
    a.push(e::cmp_imm64(R64::X10, 2));
    a.bcond(C64::Eq, L_BEQI_TWO);
    a.b(L_BEQI_BAD);
    a.place(L_BEQI_ONE);
    a.push(e::ldrw32(R64::X12, R64::X0, 16));
    a.push(e::cmp_reg64(R64::X12, R64::X11));
    a.bcond(C64::Eq, L_BEQI_TRUE);
    a.b(L_BEQI_BAD);
    a.place(L_BEQI_TWO);
    a.push(e::ldrw32(R64::X12, R64::X0, 16));
    a.push(e::ldrw32(R64::X13, R64::X0, 20));
    a.push(e::lsl64(R64::X13, R64::X13, 32));
    a.push(e::orr_reg64(R64::X12, R64::X12, R64::X13));
    a.push(e::cmp_reg64(R64::X12, R64::X11));
    a.bcond(C64::Eq, L_BEQI_TRUE);
    a.b(L_BEQI_BAD);
    a.place(L_BEQI_ZERO);
    a.cbz(R64::X10, L_BEQI_TRUE); // 零 BIG 等于 0
    a.b(L_BEQI_BAD);
    a.place(L_BEQI_TRUE);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_BEQI_BAD);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // —— INT×FLT 精确等：x0=i64、x1=f64 位形（截断往返＋域界——x86 sq_mix 同判）——
    a.place(L_IEF);
    a.push(e::fmov_d_gpr(0, R64::X1));
    a.push(e::fcmp_d(0, 0));
    a.bcond(C64::Ne, L_IEF_FALSE); // NaN
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::movk64(R64::X9, 0x43E0, 3)); // +2^63
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Ge, L_IEF_FALSE);
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::movk64(R64::X9, 0xC3E0, 3)); // −2^63
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Lt, L_IEF_FALSE); // 严格小于才拒；等于 −2^63 交给整数比对
    a.push(e::fcvtzs64(R64::X9, 0));
    a.push(e::scvtf_d(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Ne, L_IEF_FALSE); // 非整值
    a.push(e::cmp_reg64(R64::X9, R64::X0));
    a.bcond(C64::Eq, L_IEF_TRUE);
    a.b(L_IEF_FALSE);
    a.place(L_IEF_TRUE);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_IEF_FALSE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // —— BIG×FLT：判等与序同源（D301 L_STC_BFF 单一实现）——
    // NaN 在 L_STC_BFF 走等号序返 0；判等须再按指数场排除（VM int_eq_f64：
    // !is_finite 恒不等）。±inf 由 L_STC_BFF 返 ±1，天然不等。
    a.place(L_BFGT);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.bl(L_STC_BFF);
    a.cbnz(R64::X0, L_BFGT_DIE);
    a.push(e::ubfx64(R64::X9, R64::X20, 52, 11));
    a.push(e::cmp_imm64(R64::X9, 0x7FF));
    a.push(e::cset64(R64::X9, C64::Ne));
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.b(L_BFGT_RET);
    a.place(L_BFGT_DIE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.place(L_BFGT_RET);
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 48, PairMode::Post));
    a.push(e::ret());
    // —— rt_die_ae：x0=&左、x1=&右、x2=msg StrObj*|0 ——
    // 「断言失败：左=X 右=Y[；msg]」两段法 repr（nested=1——文字带引号）；
    // 码「断言失败」先装，L_DIE_KEEP 收尾（x86 emit_die_ae 同判）。
    a.place(L_DIE_AE);
    set_code(
        &mut a,
        lay,
        slug_start + slug_index("断言失败"),
        "断言失败".len(),
    );
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -112, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::movz64(R64::X22, (AE_A.len() + AE_MID.len()) as u16, 0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::movz64(R64::X1, 1, 0));
    a.bl(L_RLEN);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::movz64(R64::X1, 1, 0));
    a.bl(L_RLEN);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X0));
    a.cbz(R64::X21, L_DAE_ALLOC);
    a.push(e::ldr64(R64::X9, R64::X21, 8));
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X9));
    a.push(e::add_imm64(R64::X22, R64::X22, AE_SEMI.len() as u16, false));
    a.place(L_DAE_ALLOC);
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // 游标
    a.push(e::mov_reg64(R64::X23, R64::X0)); // 头
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.load_static(R64::X1, SY_AE_A);
    a.push(e::movz64(R64::X2, AE_A.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X22, R64::X22, AE_A.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_RAPP);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.load_static(R64::X1, SY_AE_MID);
    a.push(e::movz64(R64::X2, AE_MID.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X22, R64::X22, AE_MID.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_RAPP);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.cbz(R64::X21, L_DAE_DIE);
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.load_static(R64::X1, SY_AE_SEMI);
    a.push(e::movz64(R64::X2, AE_SEMI.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X22, R64::X22, AE_SEMI.len() as u16, false));
    a.push(e::ldr64(R64::X24, R64::X21, 8));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::add_imm64(R64::X1, R64::X21, 16, false));
    a.push(e::mov_reg64(R64::X2, R64::X24));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X24));
    a.place(L_DAE_DIE);
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::sub_reg64(R64::X1, R64::X22, R64::X23));
    a.b(L_DIE_KEEP);
    // ==================== D289：排序（42） ====================
    // 语义基准＝x86 bu_st/rt_sort_cmp（D108/D108b；逐字同判——只换编码不换语义）。
    // 算法＝稳定插入排序（D048 契约：≤ 取左，同键保出现先后）；n×32B 记录统一
    // 键形与无键形：记录 {primary@0, payload@16}——无键 primary=值，键形
    // primary=键、payload=原值。**强保证**：只动副本，全部比较/键调用成功才写回。
    // 键形：键对每元素**恰一次**（L_RTCALL 同步回调——bg_call 的 FN/BUILTIN 派发
    // 面镜像），键间比较同 L_STC；键抛错/混型 die 时原数组保持调用前状态。
    // 寄存器面（L_BUILTIN 帧已存 x19–x28）：x19=n，x20=原元素基，x21=记录基，
    // x22=键 Val*|0，x23=i，x24=j。跨 bl 活值全驻 x19–x24（L_STC/L_RTCALL 保全）。
    a.place(L_BU_ST);
    a.push(e::mov_reg64(R64::X28, R64::X1)); // argc
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_ST_1);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Hi, L_ST_2);
    a.b(L_ST_ARR);
    a.place(L_ST_1);
    die_s(&mut a, SY_ST_ARGC, MSG_ST_ARGC.len());
    a.place(L_ST_2);
    die_s(&mut a, SY_ST_ARGC3, MSG_ST_ARGC3.len());
    a.place(L_ST_ARR);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_ST_TYOK);
    die_t(&mut a, SY_ST_A, MSG_ST_A.len(), R64::X9);
    a.place(L_ST_TYOK);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // ArrObj*
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 0)); // 保存 ArrObj*（外层 16B 帧；回调可改元素块）
    a.push(e::ldr64(R64::X19, R64::X9, 8)); // n
    a.push(e::ldr64(R64::X20, R64::X9, 24)); // 原元素基址
    a.push(e::movz64(R64::X22, 0, 0)); // 键缺省
    a.push(e::cmp_imm64(R64::X28, 2));
    a.bcond(C64::Ne, L_ST_NOKEY);
    // D113 同律：第二实参在基址−16（逆序实参布局）
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X9, 6)); // TAG_FN
    a.bcond(C64::Eq, L_ST_KOK);
    a.push(e::cmp_imm64(R64::X9, 9)); // TAG_BUILTIN
    a.bcond(C64::Eq, L_ST_KOK);
    die_t(&mut a, SY_ST_KEY, MSG_ST_KEY.len(), R64::X9);
    a.place(L_ST_KOK);
    a.push(e::sub_imm64(R64::X22, R64::X2, 16, false)); // 键 Val*
    a.place(L_ST_NOKEY);
    a.cbz(R64::X19, L_ST_DONE); // 空数组：原样成功
    // 记录块＝n×32B
    a.push(e::lsl64(R64::X0, R64::X19, 5));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 记录基
    a.push(e::mov_reg64(R64::X24, R64::Zr)); // 拷贝目标偏移：无键 @0
    a.cbz(R64::X22, L_ST_ALLOC);
    a.push(e::movz64(R64::X24, 16, 0)); // 键形先填 payload @16
    a.b(L_ST_ALLOC);
    // —— 填充副本（回调前一次拷完，快照语义）：目标＝记录基＋x24 ——
    a.place(L_ST_ALLOC);
    a.push(e::mov_reg64(R64::X23, R64::Zr));
    a.place(L_ST_FILL);
    a.push(e::cmp_reg64(R64::X23, R64::X19));
    a.bcond(C64::Ge, L_ST_FILLD);
    a.push(e::lsl64(R64::X9, R64::X23, 4));
    a.push(e::add_reg64(R64::X10, R64::X20, R64::X9));
    a.push(e::lsl64(R64::X11, R64::X23, 5));
    a.push(e::add_reg64(R64::X11, R64::X21, R64::X11));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X24));
    a.push(e::ldr64(R64::X12, R64::X10, 0));
    a.push(e::str64(R64::X12, R64::X11, 0));
    a.push(e::ldr64(R64::X12, R64::X10, 8));
    a.push(e::str64(R64::X12, R64::X11, 8));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_FILL);
    a.place(L_ST_FILLD);
    a.cbnz(R64::X22, L_ST_KEY);
    a.b(L_ST_DISP);
    // —— 键形第二相：primary ← 键(payload 副本)（每元素恰一次，不再读原数组） ——
    a.place(L_ST_KEY);
    a.push(e::mov_reg64(R64::X23, R64::Zr));
    a.place(L_ST_KEYL);
    a.push(e::cmp_reg64(R64::X23, R64::X19));
    a.bcond(C64::Ge, L_ST_KEYD);
    a.push(e::lsl64(R64::X11, R64::X23, 5));
    a.push(e::add_reg64(R64::X11, R64::X21, R64::X11));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::add_imm64(R64::X1, R64::X11, 16, false));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_RTCALL);
    a.push(e::lsl64(R64::X11, R64::X23, 5));
    a.push(e::add_reg64(R64::X11, R64::X21, R64::X11));
    a.push(e::str64(R64::X0, R64::X11, 0));
    a.push(e::str64(R64::X1, R64::X11, 8));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_KEYL);
    a.place(L_ST_KEYD);
    // D299：n≤16 走稳定插入；n>16 走 16 分块插入＋自底向上归并（宿主 sort_stable
    // 同构——「≤ 取左」稳定契约定影，比较仍走 L_STC 单一事实源）
    a.place(L_ST_DISP);
    a.push(e::cmp_imm64(R64::X19, 16));
    a.bcond(C64::Gt, L_ST_MG_INIT);
    // —— 稳定插入（记录主域比较；order>0 才交换） ——
    a.place(L_ST_SORT);
    a.push(e::movz64(R64::X23, 1, 0)); // i = 1
    a.place(L_ST_SORTL);
    a.push(e::cmp_reg64(R64::X23, R64::X19));
    a.bcond(C64::Ge, L_ST_SORTD);
    a.push(e::mov_reg64(R64::X24, R64::X23)); // j = i
    a.place(L_ST_J);
    a.cbz(R64::X24, L_ST_NEXT);
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9)); // &rec[j]
    a.push(e::sub_imm64(R64::X10, R64::X9, 32, false)); // &rec[j-1]
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::mov_reg64(R64::X1, R64::X9));
    a.bl(L_STC);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Le, L_ST_NEXT); // ≤ 取左（稳定）
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9));
    a.push(e::sub_imm64(R64::X10, R64::X9, 32, false));
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::ldr64(R64::X12, R64::X10, 0));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.push(e::str64(R64::X11, R64::X10, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::ldr64(R64::X12, R64::X10, 8));
    a.push(e::str64(R64::X12, R64::X9, 8));
    a.push(e::str64(R64::X11, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 16));
    a.push(e::ldr64(R64::X12, R64::X10, 16));
    a.push(e::str64(R64::X12, R64::X9, 16));
    a.push(e::str64(R64::X11, R64::X10, 16));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::ldr64(R64::X12, R64::X10, 24));
    a.push(e::str64(R64::X12, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::X10, 24));
    a.push(e::sub_imm64(R64::X24, R64::X24, 1, false));
    a.b(L_ST_J);
    a.place(L_ST_NEXT);
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_SORTL);
    a.place(L_ST_SORTD);
    // —— 写回：快照语义——新分配 n×16 元素块装已排序值（无键 primary／键形 payload），
    // 直接替换 ArrObj 的 elems/len/cap；回调重入改过原数组亦不复用旧基址/旧长度。
    a.place(L_ST_WB);
    a.push(e::lsl64(R64::X0, R64::X19, 4)); // n×16
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X25, R64::X0)); // 新元素基址
    a.push(e::mov_reg64(R64::X23, R64::Zr));
    a.place(L_ST_WBP);
    a.push(e::cmp_reg64(R64::X23, R64::X19));
    a.bcond(C64::Ge, L_ST_WBD);
    a.push(e::lsl64(R64::X11, R64::X23, 5));
    a.push(e::add_reg64(R64::X11, R64::X21, R64::X11));
    a.cbz(R64::X22, L_ST_WBSKIP); // 无键 primary@0；键形 payload@16
    a.push(e::add_imm64(R64::X11, R64::X11, 16, false));
    a.place(L_ST_WBSKIP);
    a.push(e::lsl64(R64::X9, R64::X23, 4));
    a.push(e::add_reg64(R64::X10, R64::X25, R64::X9));
    a.push(e::ldr64(R64::X12, R64::X11, 0));
    a.push(e::str64(R64::X12, R64::X10, 0));
    a.push(e::ldr64(R64::X12, R64::X11, 8));
    a.push(e::str64(R64::X12, R64::X10, 8));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_WBP);
    a.place(L_ST_WBD);
    a.push(e::ldr64(R64::X9, R64::Sp, 0)); // ArrObj*（外层 16B 帧）
    a.push(e::str64(R64::X25, R64::X9, 24)); // elems
    a.push(e::str64(R64::X19, R64::X9, 8)); // len
    a.push(e::str64(R64::X19, R64::X9, 16)); // cap
    a.b(L_ST_DONE);
    a.place(L_ST_DONE);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 16, false));
    a.push(e::movz64(R64::X0, 5, 0)); // TAG_NULL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // ==================== D299：n>16——16 分块插入＋自底向上归并 ====================
    // 契约逐字不变：稳定＝「≤ 取左」；比较仍走 L_STC 单一事实源；强保证＝只动
    // 副本，L_ST_WB 仍是唯一触碰原元素表之处。记录 32B 单数组（primary+payload
    // 同迁），归并只需一块 n×32B aux——x86 keys/work 双数组在 A64 的合流形。
    // 结构同宿主 sort_stable：先按 16 分块稳定插入，再 width 自 16 倍增、每轮
    // records→aux 归并后整块拷回（结果恒在主记录数组——无轮换终态歧义）。
    // L_STC 保全 x19–x24、clobber x9–x17——活值只驻 x19(n)/x21(记录)/x23(i)/
    // x24(j)；aux/lo/mid/hi/width 一律帧槽（sub sp,#64：[sp+0]aux、[sp+8]lo/blk、
    // [sp+16]mid、[sp+24]hi、[sp+32]width），比较后从槽重算（D108 房规 A64 面）。
    a.place(L_ST_MG_INIT);
    a.push(e::lsl64(R64::X0, R64::X19, 5)); // n×32B
    a.bl(L_BUMP);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::str64(R64::X0, R64::Sp, 0)); // aux
    a.push(e::str64(R64::Zr, R64::Sp, 8)); // blk = 0
    // ① 16 分块稳定插入（块内下界 blk，块 hi=min(blk+16,n)）
    a.place(L_ST_MG_BLK);
    a.push(e::ldr64(R64::X9, R64::Sp, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X19));
    a.bcond(C64::Ge, L_ST_MG_AUX);
    a.push(e::add_imm64(R64::X10, R64::X9, 16, false));
    a.push(e::cmp_reg64(R64::X10, R64::X19));
    a.bcond(C64::Le, L_ST_MG_HI);
    a.push(e::mov_reg64(R64::X10, R64::X19));
    a.place(L_ST_MG_HI);
    a.push(e::str64(R64::X10, R64::Sp, 16)); // 块 hi
    a.push(e::add_imm64(R64::X23, R64::X9, 1, false)); // i = blk+1
    a.place(L_ST_MG_II);
    a.push(e::ldr64(R64::X9, R64::Sp, 16));
    a.push(e::cmp_reg64(R64::X23, R64::X9));
    a.bcond(C64::Ge, L_ST_MG_BLKNEXT);
    a.push(e::mov_reg64(R64::X24, R64::X23)); // j = i
    a.place(L_ST_MG_JJ);
    a.push(e::ldr64(R64::X9, R64::Sp, 8)); // blk（块内下界）
    a.push(e::cmp_reg64(R64::X24, R64::X9));
    a.bcond(C64::Eq, L_ST_MG_NEXT); // j == blk → 稳定停
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9)); // &rec[j]
    a.push(e::sub_imm64(R64::X10, R64::X9, 32, false)); // &rec[j-1]
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::mov_reg64(R64::X1, R64::X9));
    a.bl(L_STC);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Le, L_ST_MG_NEXT); // ≤ 取左（稳定）
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9));
    a.push(e::sub_imm64(R64::X10, R64::X9, 32, false));
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::ldr64(R64::X12, R64::X10, 0));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.push(e::str64(R64::X11, R64::X10, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::ldr64(R64::X12, R64::X10, 8));
    a.push(e::str64(R64::X12, R64::X9, 8));
    a.push(e::str64(R64::X11, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 16));
    a.push(e::ldr64(R64::X12, R64::X10, 16));
    a.push(e::str64(R64::X12, R64::X9, 16));
    a.push(e::str64(R64::X11, R64::X10, 16));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::ldr64(R64::X12, R64::X10, 24));
    a.push(e::str64(R64::X12, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::X10, 24));
    a.push(e::sub_imm64(R64::X24, R64::X24, 1, false));
    a.b(L_ST_MG_JJ);
    a.place(L_ST_MG_NEXT);
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_MG_II);
    a.place(L_ST_MG_BLKNEXT);
    a.push(e::ldr64(R64::X9, R64::Sp, 8));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 8));
    a.b(L_ST_MG_BLK);
    // ② 自底向上归并：width 自 16 倍增，每轮 records→aux 后整块拷回
    a.place(L_ST_MG_AUX);
    a.push(e::movz64(R64::X9, 16, 0));
    a.push(e::str64(R64::X9, R64::Sp, 32)); // width = 16
    a.place(L_ST_MG_ROUND);
    a.push(e::str64(R64::Zr, R64::Sp, 8)); // lo = 0
    a.place(L_ST_MG_SEG);
    a.push(e::ldr64(R64::X9, R64::Sp, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X19));
    a.bcond(C64::Ge, L_ST_MG_CP); // 全段归并毕 → 拷回
    a.push(e::ldr64(R64::X10, R64::Sp, 32));
    a.push(e::add_reg64(R64::X10, R64::X9, R64::X10)); // lo+width
    a.push(e::cmp_reg64(R64::X10, R64::X19));
    a.bcond(C64::Le, L_ST_MG_SEGOK);
    a.push(e::mov_reg64(R64::X10, R64::X19)); // mid = min(lo+width, n)
    a.place(L_ST_MG_SEGOK);
    a.push(e::str64(R64::X10, R64::Sp, 16));
    a.push(e::ldr64(R64::X11, R64::Sp, 32));
    a.push(e::add_reg64(R64::X11, R64::X10, R64::X11)); // mid+width
    a.push(e::cmp_reg64(R64::X11, R64::X19));
    a.bcond(C64::Le, L_ST_MG_HIB);
    a.push(e::mov_reg64(R64::X11, R64::X19)); // hi = min(mid+width, n)
    a.place(L_ST_MG_HIB);
    a.push(e::str64(R64::X11, R64::Sp, 24));
    a.push(e::ldr64(R64::X23, R64::Sp, 8)); // i = lo
    a.push(e::ldr64(R64::X24, R64::Sp, 16)); // j = mid
    a.place(L_ST_MG_LOOP);
    a.push(e::ldr64(R64::X9, R64::Sp, 16));
    a.push(e::cmp_reg64(R64::X23, R64::X9));
    a.bcond(C64::Ge, L_ST_MG_TAIL);
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::cmp_reg64(R64::X24, R64::X9));
    a.bcond(C64::Ge, L_ST_MG_TAIL);
    a.push(e::lsl64(R64::X9, R64::X23, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9)); // &rec[i]
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9)); // &rec[j]
    a.push(e::mov_reg64(R64::X1, R64::X9));
    a.bl(L_STC);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Gt, L_ST_MG_R); // 左 ≤ 右 → 取左（稳定）
    // 取左：k=i+j-mid；aux[k]←rec[i]；i+=1
    a.push(e::add_reg64(R64::X9, R64::X23, R64::X24));
    a.push(e::ldr64(R64::X10, R64::Sp, 16));
    a.push(e::sub_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::lsl64(R64::X9, R64::X9, 5));
    a.push(e::ldr64(R64::X10, R64::Sp, 0));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9)); // &aux[k]
    a.push(e::lsl64(R64::X9, R64::X23, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9)); // &rec[i]
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::str64(R64::X11, R64::X10, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::str64(R64::X11, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 16));
    a.push(e::str64(R64::X11, R64::X10, 16));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::X10, 24));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_MG_LOOP);
    a.place(L_ST_MG_R);
    // 取右：aux[k]←rec[j]；j+=1（k 同上重算）
    a.push(e::add_reg64(R64::X9, R64::X23, R64::X24));
    a.push(e::ldr64(R64::X10, R64::Sp, 16));
    a.push(e::sub_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::lsl64(R64::X9, R64::X9, 5));
    a.push(e::ldr64(R64::X10, R64::Sp, 0));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9));
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9));
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::str64(R64::X11, R64::X10, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::str64(R64::X11, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 16));
    a.push(e::str64(R64::X11, R64::X10, 16));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::X10, 24));
    a.push(e::add_imm64(R64::X24, R64::X24, 1, false));
    a.b(L_ST_MG_LOOP);
    // 尾部：先 i 侧剩余，再 j 侧剩余（同位记录搬运，无比较）
    a.place(L_ST_MG_TAIL);
    a.push(e::ldr64(R64::X9, R64::Sp, 16));
    a.push(e::cmp_reg64(R64::X23, R64::X9));
    a.bcond(C64::Ge, L_ST_MG_TAIL2);
    a.push(e::add_reg64(R64::X9, R64::X23, R64::X24));
    a.push(e::ldr64(R64::X10, R64::Sp, 16));
    a.push(e::sub_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::lsl64(R64::X9, R64::X9, 5));
    a.push(e::ldr64(R64::X10, R64::Sp, 0));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9));
    a.push(e::lsl64(R64::X9, R64::X23, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9));
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::str64(R64::X11, R64::X10, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::str64(R64::X11, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 16));
    a.push(e::str64(R64::X11, R64::X10, 16));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::X10, 24));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_MG_TAIL);
    a.place(L_ST_MG_TAIL2);
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::cmp_reg64(R64::X24, R64::X9));
    a.bcond(C64::Ge, L_ST_MG_SEGN);
    a.push(e::add_reg64(R64::X9, R64::X23, R64::X24));
    a.push(e::ldr64(R64::X10, R64::Sp, 16));
    a.push(e::sub_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::lsl64(R64::X9, R64::X9, 5));
    a.push(e::ldr64(R64::X10, R64::Sp, 0));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9));
    a.push(e::lsl64(R64::X9, R64::X24, 5));
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9));
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::str64(R64::X11, R64::X10, 0));
    a.push(e::ldr64(R64::X11, R64::X9, 8));
    a.push(e::str64(R64::X11, R64::X10, 8));
    a.push(e::ldr64(R64::X11, R64::X9, 16));
    a.push(e::str64(R64::X11, R64::X10, 16));
    a.push(e::ldr64(R64::X11, R64::X9, 24));
    a.push(e::str64(R64::X11, R64::X10, 24));
    a.push(e::add_imm64(R64::X24, R64::X24, 1, false));
    a.b(L_ST_MG_TAIL2);
    a.place(L_ST_MG_SEGN);
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::str64(R64::X9, R64::Sp, 8)); // lo = hi
    a.b(L_ST_MG_SEG);
    // 整块拷回：aux→records（结果恒在主记录数组——与宿主 sort_stable 同构）
    a.place(L_ST_MG_CP);
    a.push(e::mov_reg64(R64::X23, R64::Zr));
    a.place(L_ST_MG_CPD);
    a.push(e::cmp_reg64(R64::X23, R64::X19));
    a.bcond(C64::Ge, L_ST_MG_ROUND2);
    a.push(e::lsl64(R64::X9, R64::X23, 5));
    a.push(e::ldr64(R64::X10, R64::Sp, 0));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9)); // &aux[i]
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X9)); // &rec[i]
    a.push(e::ldr64(R64::X11, R64::X10, 0));
    a.push(e::str64(R64::X11, R64::X9, 0));
    a.push(e::ldr64(R64::X11, R64::X10, 8));
    a.push(e::str64(R64::X11, R64::X9, 8));
    a.push(e::ldr64(R64::X11, R64::X10, 16));
    a.push(e::str64(R64::X11, R64::X9, 16));
    a.push(e::ldr64(R64::X11, R64::X10, 24));
    a.push(e::str64(R64::X11, R64::X9, 24));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_ST_MG_CPD);
    a.place(L_ST_MG_ROUND2);
    a.push(e::ldr64(R64::X9, R64::Sp, 32));
    a.push(e::lsl64(R64::X9, R64::X9, 1));
    a.push(e::str64(R64::X9, R64::Sp, 32)); // width *= 2
    a.push(e::cmp_reg64(R64::X9, R64::X19));
    a.bcond(C64::Lt, L_ST_MG_ROUND); // width < n → 下一轮
    a.push(e::add_imm64(R64::Sp, R64::Sp, 64, false));
    // L_ST_WB 标签在 mov x23,Zr 之后（插入路径顺落清零）——此路须显式清零写回游标
    a.push(e::mov_reg64(R64::X23, R64::Zr));
    a.b(L_ST_WB);
    // —— rt_sort_cmp 的 A64 面：x0=&A x1=&B（Val*）→ x0=−1/0/1 ——
    // 分派与 rt_sort_cmp 逐字同序：Null die → INT → INT×FLT 精确 → FLT →
    // BIG 四向 → 文字码点序 → 同型不可序 die → 混型对名 die。保全 x19–x24。
    a.place(L_STC);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -64, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::ldr64(R64::X21, R64::X19, 0)); // tagA
    a.push(e::ldr64(R64::X22, R64::X20, 0)); // tagB
    a.push(e::cmp_imm64(R64::X21, 5));
    a.bcond(C64::Eq, L_STC_NULL);
    a.push(e::cmp_imm64(R64::X22, 5));
    a.bcond(C64::Eq, L_STC_NULL);
    a.push(e::cmp_imm64(R64::X21, 1));
    a.bcond(C64::Ne, L_STC_N1);
    // A=INT
    a.push(e::cmp_imm64(R64::X22, 1));
    a.bcond(C64::Eq, L_STC_INT);
    a.push(e::cmp_imm64(R64::X22, 2));
    a.bcond(C64::Eq, L_STC_IF);
    a.push(e::cmp_imm64(R64::X22, 10));
    a.bcond(C64::Eq, L_STC_BIGB);
    a.b(L_STC_PAIR);
    a.place(L_STC_N1);
    a.push(e::cmp_imm64(R64::X21, 2));
    a.bcond(C64::Ne, L_STC_N2);
    // A=FLT
    a.push(e::cmp_imm64(R64::X22, 1));
    a.bcond(C64::Eq, L_STC_FI);
    a.push(e::cmp_imm64(R64::X22, 2));
    a.bcond(C64::Eq, L_STC_FLT);
    a.push(e::cmp_imm64(R64::X22, 10));
    a.bcond(C64::Eq, L_STC_BIGB);
    a.b(L_STC_PAIR);
    a.place(L_STC_N2);
    a.push(e::cmp_imm64(R64::X21, 10));
    a.bcond(C64::Eq, L_STC_BIGA);
    a.push(e::cmp_imm64(R64::X22, 10));
    a.bcond(C64::Eq, L_STC_BIGB);
    a.push(e::cmp_imm64(R64::X21, 3));
    a.bcond(C64::Ne, L_STC_NS);
    a.push(e::cmp_imm64(R64::X22, 3));
    a.bcond(C64::Eq, L_STC_STR);
    a.b(L_STC_PAIR);
    // （L_STC_FI 为 FLT×INT 反序位——紧随其后定义，避免远跳域外）
    a.place(L_STC_NS);
    a.push(e::cmp_imm64(R64::X21, 4));
    a.bcond(C64::Ne, L_STC_NA);
    a.push(e::cmp_imm64(R64::X22, 4));
    a.bcond(C64::Eq, L_STC_BOOL);
    a.b(L_STC_PAIR);
    a.place(L_STC_NA);
    a.push(e::cmp_imm64(R64::X21, 7));
    a.bcond(C64::Ne, L_STC_ND);
    a.push(e::cmp_imm64(R64::X22, 7));
    a.bcond(C64::Eq, L_STC_ARR);
    a.b(L_STC_PAIR);
    a.place(L_STC_ND);
    a.push(e::cmp_imm64(R64::X21, 8));
    a.bcond(C64::Ne, L_STC_PAIR);
    a.push(e::cmp_imm64(R64::X22, 8));
    a.bcond(C64::Eq, L_STC_DICT);
    a.b(L_STC_PAIR);
    a.place(L_STC_INT);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::ldr64(R64::X10, R64::X20, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Lt, L_STC_NEG);
    a.bcond(C64::Gt, L_STC_POS);
    a.b(L_STC_ZERO);
    a.place(L_STC_IF);
    a.push(e::ldr64(R64::X0, R64::X19, 8)); // i64
    a.push(e::ldr64(R64::X9, R64::X20, 8));
    a.push(e::fmov_d_gpr(0, R64::X9));
    a.bl(L_STC_IFI);
    a.b(L_STC_RET);
    // FLT×INT：反序调用后取反
    a.place(L_STC_FI);
    a.push(e::ldr64(R64::X0, R64::X20, 8));
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::fmov_d_gpr(0, R64::X9));
    a.bl(L_STC_IFI);
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.b(L_STC_RET);
    a.place(L_STC_FLT);
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::fmov_d_gpr(0, R64::X9));
    a.push(e::fcmp_d(0, 0));
    a.bcond(C64::Vs, L_STC_ZERO); // NaN（防御）→ 等号序
    a.push(e::ldr64(R64::X9, R64::X20, 8));
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Lt, L_STC_NEG);
    a.bcond(C64::Gt, L_STC_POS);
    a.b(L_STC_ZERO);
    a.place(L_STC_BIGA);
    a.push(e::cmp_imm64(R64::X22, 10));
    a.bcond(C64::Eq, L_STC_BB);
    a.push(e::cmp_imm64(R64::X22, 1));
    a.bcond(C64::Eq, L_STC_BI);
    a.push(e::cmp_imm64(R64::X22, 2));
    a.bcond(C64::Eq, L_STC_BF);
    a.b(L_STC_PAIR);
    a.place(L_STC_BIGB);
    a.push(e::cmp_imm64(R64::X21, 1));
    a.bcond(C64::Eq, L_STC_IB);
    a.push(e::cmp_imm64(R64::X21, 2));
    a.bcond(C64::Eq, L_STC_FB);
    a.b(L_STC_PAIR);
    a.place(L_STC_BB);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_BGCMP);
    a.b(L_STC_RET);
    a.place(L_STC_BI);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_BGCI);
    a.b(L_STC_RET);
    a.place(L_STC_IB);
    a.push(e::ldr64(R64::X0, R64::X20, 8));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_BGCI);
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.b(L_STC_RET);
    a.place(L_STC_BF);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_STC_BFF);
    a.b(L_STC_RET);
    a.place(L_STC_FB);
    a.push(e::ldr64(R64::X0, R64::X20, 8));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_STC_BFF);
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.b(L_STC_RET);
    a.place(L_STC_STR);
    a.push(e::ldr64(R64::X0, R64::X19, 8));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_STRCMP);
    a.b(L_STC_RET);
    a.place(L_STC_ARR);
    die_s(&mut a, SY_ARR_CMP, MSG_ARR_CMP.len());
    a.place(L_STC_DICT);
    die_s(&mut a, SY_DICT_CMP, MSG_DICT_CMP.len());
    a.place(L_STC_BOOL);
    die_s(&mut a, SY_BOOLEQ, MSG_BOOLEQ.len());
    a.place(L_STC_NULL);
    die_s(&mut a, SY_NULLEQ, MSG_NULLEQ.len());
    a.place(L_STC_PAIR);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.bl(L_DIE_PAIR); // 不返回
    a.place(L_STC_NEG);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.b(L_STC_RET);
    a.place(L_STC_POS);
    a.push(e::movz64(R64::X0, 1, 0));
    a.b(L_STC_RET);
    a.place(L_STC_ZERO);
    a.push(e::movz64(R64::X0, 0, 0));
    a.place(L_STC_RET);
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 64, PairMode::Post));
    a.push(e::ret());
    // —— i64×f64 精确序：x0=i64、d0=f64 → x0=−1/0/1（x < f；x86 rt_cmp_i64_f64 同判）——
    // |f| ≥ 2^63 按域界；域内截断后先比整值、再以小数部分定序。
    a.place(L_STC_IFI);
    a.push(e::fcmp_d(0, 0));
    a.bcond(C64::Vs, L_STC_IF_EQ);
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::movk64(R64::X9, 0x43E0, 3)); // +2^63
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Ge, L_STC_IF_LT);
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::movk64(R64::X9, 0xC3E0, 3)); // −2^63
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Lt, L_STC_IF_GT);
    a.push(e::fcvtzs64(R64::X9, 0));
    a.push(e::cmp_reg64(R64::X0, R64::X9));
    a.bcond(C64::Lt, L_STC_IF_LT);
    a.bcond(C64::Gt, L_STC_IF_GT);
    a.push(e::scvtf_d(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Gt, L_STC_IF_LT);
    a.bcond(C64::Lt, L_STC_IF_GT);
    a.place(L_STC_IF_EQ);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    a.place(L_STC_IF_LT);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.push(e::ret());
    a.place(L_STC_IF_GT);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    // —— 幅值比较：x0=a、x1=b（BigObj*，norm 形）→ x0=−1/0/1 ——
    a.place(L_MAGCMP);
    a.push(e::ldr64(R64::X9, R64::X0, 8)); // na
    a.push(e::ldr64(R64::X10, R64::X1, 8)); // nb
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ne, L_MC_NDIFF);
    a.cbz(R64::X9, L_MC_EQ);
    a.push(e::lsl64(R64::X10, R64::X9, 2));
    a.push(e::sub_imm64(R64::X10, R64::X10, 4, false)); // (n−1)×4
    a.push(e::add_imm64(R64::X11, R64::X0, 16, false));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X10));
    a.push(e::add_imm64(R64::X12, R64::X1, 16, false));
    a.push(e::add_reg64(R64::X12, R64::X12, R64::X10));
    a.place(L_MAGC_LOOP);
    a.push(e::ldrw32(R64::X13, R64::X11, 0));
    a.push(e::ldrw32(R64::X14, R64::X12, 0));
    a.push(e::cmp_reg64(R64::X13, R64::X14));
    a.bcond(C64::Ne, L_MC_LDIFF);
    a.push(e::sub_imm64(R64::X11, R64::X11, 4, false));
    a.push(e::sub_imm64(R64::X12, R64::X12, 4, false));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.cbnz(R64::X9, L_MAGC_LOOP);
    a.place(L_MC_EQ);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    a.place(L_MC_LDIFF);
    a.bcond(C64::Hi, L_MC_POS);
    a.b(L_MC_NEG);
    a.place(L_MC_NDIFF);
    a.bcond(C64::Hi, L_MC_POS);
    a.b(L_MC_NEG);
    a.place(L_MC_POS);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_MC_NEG);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.push(e::ret());
    // —— BIG×BIG 带符号：x0=a、x1=b → x0=−1/0/1 ——
    a.place(L_BGCMP);
    a.push(e::ldr64(R64::X9, R64::X0, 0)); // sa
    a.push(e::ldr64(R64::X10, R64::X1, 0)); // sb
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ne, L_BC_DIFF);
    a.place(L_BC_MAG);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -32, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.bl(L_MAGCMP);
    a.cbz(R64::X0, L_BC_DONE);
    a.push(e::ldr64(R64::X9, R64::X19, 0)); // sa
    a.cbz(R64::X9, L_BC_DONE); // 正：幅值结论原样
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.place(L_BC_DONE);
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 32, PairMode::Post));
    a.push(e::ret());
    a.place(L_BC_DIFF);
    a.cbnz(R64::X9, L_BC_DIFF_N);
    a.push(e::movz64(R64::X0, 1, 0)); // a 正 b 负
    a.push(e::ret());
    a.place(L_BC_DIFF_N);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.push(e::ret());
    // —— BIG×INT 带符号：x0=BigObj*、x1=i64 → x0=−1/0/1 ——
    a.place(L_BGCI);
    a.push(e::ldr64(R64::X9, R64::X0, 0)); // sa
    a.push(e::lsr64(R64::X10, R64::X1, 63)); // si
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ne, L_GI_DIFF);
    a.place(L_GI_SAME);
    a.push(e::mov_reg64(R64::X11, R64::X1));
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Ge, L_GI_MAGOK);
    a.push(e::sub_reg64(R64::X11, R64::Zr, R64::X1));
    a.place(L_GI_MAGOK);
    a.push(e::ldr64(R64::X12, R64::X0, 8)); // n
    a.cbz(R64::X12, L_GI_ZERO);
    a.push(e::cmp_imm64(R64::X12, 1));
    a.bcond(C64::Eq, L_GI_ONE);
    a.push(e::cmp_imm64(R64::X12, 2));
    a.bcond(C64::Eq, L_GI_TWO);
    a.b(L_GI_POSM); // n>2：|big| > 2^64 > |i|
    a.place(L_GI_ZERO);
    a.cbz(R64::X11, L_GI_EQ);
    a.b(L_GI_NEGM);
    a.place(L_GI_ONE);
    a.push(e::ldrw32(R64::X13, R64::X0, 16));
    a.push(e::cmp_reg64(R64::X13, R64::X11));
    a.bcond(C64::Eq, L_GI_EQ);
    a.bcond(C64::Hi, L_GI_POSM);
    a.b(L_GI_NEGM);
    a.place(L_GI_TWO);
    a.push(e::ldrw32(R64::X13, R64::X0, 16));
    a.push(e::ldrw32(R64::X14, R64::X0, 20));
    a.push(e::lsl64(R64::X14, R64::X14, 32));
    a.push(e::orr_reg64(R64::X13, R64::X13, R64::X14));
    a.push(e::cmp_reg64(R64::X13, R64::X11));
    a.bcond(C64::Eq, L_GI_EQ);
    a.bcond(C64::Hi, L_GI_POSM);
    a.b(L_GI_NEGM);
    a.place(L_GI_EQ);
    a.push(e::movz64(R64::X0, 0, 0));
    a.b(L_GI_APPLY);
    a.place(L_GI_POSM);
    a.push(e::movz64(R64::X0, 1, 0));
    a.b(L_GI_APPLY);
    a.place(L_GI_NEGM);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.place(L_GI_APPLY);
    a.cbz(R64::X9, L_GI_DONE); // sa=0 正：原样
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.place(L_GI_DONE);
    a.push(e::ret());
    a.place(L_GI_DIFF);
    a.cbz(R64::X9, L_GI_POS); // big 正、i 负
    a.place(L_GI_NEG);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.push(e::ret());
    a.place(L_GI_POS);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    // —— BIG×FLT 精确序：x0=BigObj*、x1=f64 位形 → x0=−1/0/1 ——
    // 整值且 |f| ≥ 2^52 → L_RN_BF 精确构造后 big_cmp；|f| < 2^52 → 截断整数
    // 比较＋小数定序；NaN/±inf 防御与 x86 rt_cmp_big_f64 同判。
    a.place(L_STC_BFF);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -48, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // BigObj*
    a.push(e::mov_reg64(R64::X20, R64::X1)); // 位形
    a.push(e::fmov_d_gpr(0, R64::X20));
    a.push(e::ubfx64(R64::X9, R64::X20, 52, 11)); // eb
    a.push(e::cmp_imm64(R64::X9, 0x7FF));
    a.bcond(C64::Ne, L_BF_FIN);
    a.push(e::lsl64(R64::X10, R64::X20, 12));
    a.cbnz(R64::X10, L_BF_OUT_ZERO); // NaN → 等号序
    a.push(e::lsr64(R64::X10, R64::X20, 63));
    a.cbnz(R64::X10, L_BF_GT); // −inf → x > f
    a.b(L_BF_LT); // +inf → x < f
    a.place(L_BF_FIN);
    a.push(e::cmp_imm64(R64::X9, 1075)); // 2^52 指数域
    a.bcond(C64::Lt, L_BF_SMALL);
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_RN_BF); // → x0=BigObj*（|f|≥2^52 整值，结构式对 e≥0 恒真）
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_BGCMP);
    a.b(L_BF_OUT);
    a.place(L_BF_SMALL);
    a.push(e::fcvtzs64(R64::X21, 0)); // trunc（|f|<2^52 必在域内）
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_BGCI);
    a.cbnz(R64::X0, L_BF_OUT);
    a.push(e::scvtf_d(1, R64::X21));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Gt, L_BF_LT); // f > trunc（正小数）→ big < f
    a.bcond(C64::Lt, L_BF_GT); // f < trunc（负小数）→ big > f
    a.place(L_BF_OUT_ZERO);
    a.push(e::movz64(R64::X0, 0, 0));
    a.b(L_BF_OUT);
    a.place(L_BF_LT);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.b(L_BF_OUT);
    a.place(L_BF_GT);
    a.push(e::movz64(R64::X0, 1, 0));
    a.place(L_BF_OUT);
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 48, PairMode::Post));
    a.push(e::ret());
    // —— rt_die_pair：x0=tagA、x1=tagB →「原生运行时：A 与 B 不能比大小」——
    // 两段拼装；码「不可比」（x86 emit_die_pair 同文；L_DIE_KEEP 收尾）。
    a.place(L_DIE_PAIR);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -112, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::stp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.bl(L_TPNAME);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 名A 指针
    a.push(e::mov_reg64(R64::X22, R64::X1)); // 名A 长
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_TPNAME);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // 名B 指针
    a.push(e::mov_reg64(R64::X24, R64::X1)); // 名B 长
    a.push(e::movz64(R64::X25, PAIR_CMP_A.len() as u16, 0));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X22));
    a.push(e::add_imm64(R64::X25, R64::X25, S_AND.len() as u16, false));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X24));
    a.push(e::add_imm64(R64::X25, R64::X25, PAIR_CMP_B.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X26, R64::X0)); // 头
    a.push(e::mov_reg64(R64::X27, R64::X0)); // 游标
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.load_static(R64::X1, SY_PAIR_A);
    a.push(e::movz64(R64::X2, PAIR_CMP_A.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X27, R64::X27, PAIR_CMP_A.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X22));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.load_static(R64::X1, SY_AND);
    a.push(e::movz64(R64::X2, S_AND.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X27, R64::X27, S_AND.len() as u16, false));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X24));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X24));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.load_static(R64::X1, SY_PAIR_B);
    a.push(e::movz64(R64::X2, PAIR_CMP_B.len() as u16, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X27, R64::X27, PAIR_CMP_B.len() as u16, false));
    set_code(&mut a, lay, slug_start + slug_index("不可比"), "不可比".len());
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::sub_reg64(R64::X1, R64::X27, R64::X26));
    a.b(L_DIE_KEEP); // 不返回
    // —— 类型名选择：x0=tag → x0=名指针、x1=名长（die_typ 同表）——
    a.place(L_TPNAME);
    a.push(e::cmp_imm64(R64::X0, 1));
    a.bcond(C64::Eq, L_TP_NUM);
    a.push(e::cmp_imm64(R64::X0, 2));
    a.bcond(C64::Eq, L_TP_NUM);
    a.push(e::cmp_imm64(R64::X0, 10));
    a.bcond(C64::Eq, L_TP_NUM);
    a.push(e::cmp_imm64(R64::X0, 3));
    a.bcond(C64::Eq, L_TP_STR);
    a.push(e::cmp_imm64(R64::X0, 4));
    a.bcond(C64::Eq, L_TP_BOOL);
    a.push(e::cmp_imm64(R64::X0, 5));
    a.bcond(C64::Eq, L_TP_NULL);
    a.push(e::cmp_imm64(R64::X0, 7));
    a.bcond(C64::Eq, L_TP_ARR);
    a.push(e::cmp_imm64(R64::X0, 8));
    a.bcond(C64::Eq, L_TP_DICT);
    a.b(L_TP_FN);
    a.place(L_TP_NUM);
    a.load_static(R64::X0, SY_T_NUM);
    a.push(e::movz64(R64::X1, S_T_NUM.len() as u16, 0));
    a.push(e::ret());
    a.place(L_TP_STR);
    a.load_static(R64::X0, SY_T_STR);
    a.push(e::movz64(R64::X1, S_T_STR.len() as u16, 0));
    a.push(e::ret());
    a.place(L_TP_BOOL);
    a.load_static(R64::X0, SY_T_BOOL);
    a.push(e::movz64(R64::X1, S_T_BOOL.len() as u16, 0));
    a.push(e::ret());
    a.place(L_TP_NULL);
    a.load_static(R64::X0, SY_NULL);
    a.push(e::movz64(R64::X1, S_NULL.len() as u16, 0));
    a.push(e::ret());
    a.place(L_TP_ARR);
    a.load_static(R64::X0, SY_T_ARR);
    a.push(e::movz64(R64::X1, S_T_ARR.len() as u16, 0));
    a.push(e::ret());
    a.place(L_TP_DICT);
    a.load_static(R64::X0, SY_T_DICT);
    a.push(e::movz64(R64::X1, S_T_DICT.len() as u16, 0));
    a.push(e::ret());
    a.place(L_TP_FN);
    a.load_static(R64::X0, SY_T_FN);
    a.push(e::movz64(R64::X1, S_T_FN.len() as u16, 0));
    a.push(e::ret());
    // —— rt_call：x0=callee Val*、x1=实参基址、x2=argc → x0/x1=(tag,pay) ——
    // bg_call（cgen_a64）的运行时侧最小镜像：FN→Depth 护栏＋argc 守卫＋upvalue
    // 预写＋blr entry；BUILTIN→L_BUILTIN。差形＝不写 dst 槽（结果直交 x0/x1——
    // 排序键回调恰需此形）。被调 ABI 同 bg_call（x9=argc、x10=argsb）。
    a.place(L_RTCALL);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -112, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::stp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    // D321：深计数旗入帧槽 [sp+104]（0=内置）——跨 blr 的活值不押寄存器。
    a.push(e::mov_reg64(R64::X9, R64::Zr));
    a.push(e::str64(R64::X9, R64::Sp, 104));
    a.push(e::ldr64(R64::X9, R64::X19, 0));
    a.push(e::cmp_imm64(R64::X9, 9)); // TAG_BUILTIN
    a.bcond(C64::Eq, L_RC_BUILTIN);
    a.push(e::cmp_imm64(R64::X9, 6)); // TAG_FN
    a.bcond(C64::Eq, L_RC_FN);
    die_t(&mut a, SY_CALL_T, MSG_CALL_T.len(), R64::X9);
    a.place(L_RC_BUILTIN);
    a.push(e::ldr64(R64::X0, R64::X19, 8)); // id
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_BUILTIN);
    a.b(L_RC_OUT);
    a.place(L_RC_FN);
    a.push(e::ldr64(R64::X22, R64::X19, 8)); // ClosureObj*
    a.push(e::ldr64(R64::X23, R64::X22, 0)); // info*
    // D321：CurInfo 切换（旧值入帧槽 [sp+96]——跨 blr 的活值不押寄存器；
    // D316 的 try 记录恢复律不变：接住则本还原不执行）
    load_addr(&mut a, R64::X9, lay.cur_info);
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::str64(R64::X10, R64::Sp, 96));
    a.push(e::str64(R64::X23, R64::X9, 0));
    load_addr(&mut a, R64::X9, lay.depth);
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.push(e::str64(R64::X10, R64::X9, 0));
    // D385：界＝[DepthMax]（档位槽——depth 槽＋80；0＝未设＝语言缺省 2000：纯运行时
    // 镜像无入口初始化，零值照常）。快路径指令数不变（多一条 ldr、少一条立即数比较）
    a.push(e::add_imm64(R64::X9, R64::X9, (lay.depth_max - lay.depth) as u16, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::cmp_reg64(R64::X10, R64::X9));
    a.bcond(C64::Ls, L_RC_DEPTH_OK);
    a.cbz(R64::X9, L_RC_DMAX_DEF);
    a.place(L_RC_DMAX_DIE);
    // 之二十三：动态拼装「递归过深（栈 N 层，顶层 名）」——x10＝帧数；名取当前最内活跃帧
    // （调用方）＝旧 CurInfo（刚存于 [sp+96]），与 VM frames.last()／x86 CurInfo 同锚（name_ptr@32、name_len@40）。
    a.push(e::ldr64(R64::X11, R64::Sp, 96));
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.push(e::ldr64(R64::X1, R64::X11, 32));
    a.push(e::ldr64(R64::X2, R64::X11, 40));
    a.b(L_DIE_DEEP);
    a.place(L_RC_DMAX_DEF);
    a.push(e::movz64(R64::X9, 2000, 0));
    a.push(e::cmp_reg64(R64::X10, R64::X9));
    a.bcond(C64::Ls, L_RC_DEPTH_OK);
    a.b(L_RC_DMAX_DIE);
    a.place(L_RC_DEPTH_OK);
    a.push(e::ldr64(R64::X11, R64::X23, 8)); // nparams
    a.push(e::cmp_reg64(R64::X21, R64::X11));
    a.bcond(C64::Ls, L_RC_ARGC_OK);
    a.push(e::ldr64(R64::X0, R64::X23, 16)); // toomany ptr（rodata 带诊断头）
    a.push(e::ldr64(R64::X1, R64::X23, 24));
    a.bl(L_DIE); // 不返回
    a.place(L_RC_ARGC_OK);
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::Sp, 104)); // 深计数入旗＝1
    a.push(e::ldr64(R64::X9, R64::X22, 8)); // nups
    a.cbz(R64::X9, L_RC_UPDONE);
    a.push(e::ldr64(R64::X12, R64::X23, 48)); // uptop
    a.push(e::mov_sp64(R64::X13));
    a.push(e::sub_imm64(R64::X13, R64::X13, 16, false));
    a.push(e::sub_reg64(R64::X13, R64::X13, R64::X12)); // 槽基游标
    a.push(e::add_imm64(R64::X14, R64::X22, 16, false)); // ups 游标
    a.place(L_RC_UP);
    a.cbz(R64::X9, L_RC_UPDONE);
    a.push(e::ldr64(R64::X10, R64::X14, 0));
    a.push(e::sub_imm64(R64::X13, R64::X13, 8, false));
    a.push(e::str64(R64::X10, R64::X13, 0));
    a.push(e::add_imm64(R64::X14, R64::X14, 8, false));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_RC_UP);
    a.place(L_RC_UPDONE);
    a.push(e::mov_reg64(R64::X9, R64::X21));
    a.push(e::mov_reg64(R64::X10, R64::X20));
    a.push(e::ldr64(R64::X11, R64::X23, 0)); // entry
    a.push(e::blr64(R64::X11));
    rtcall_ret = a.words.len(); // D316：L_RTCALL 派发返回址（走链分类第二站点）
    load_addr(&mut a, R64::X9, lay.cur_info);
    a.push(e::ldr64(R64::X10, R64::Sp, 96));
    a.push(e::str64(R64::X10, R64::X9, 0)); // 正常返回：CurInfo 还原
    a.place(L_RC_OUT);
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.cbz(R64::X9, L_RC_OUT2);
    load_addr(&mut a, R64::X9, lay.depth);
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.place(L_RC_OUT2);
    a.push(e::ldp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 112, PairMode::Post));
    a.push(e::ret());
    // —— D257-3a 子批 1a：rt 侧 BIG 收窄（x86 rt_big_to_i64 同构）——
    // 入：x0=BigObj*　出：x0=i64、x1=1 可收窄／0 越界。叶函数，只触 x9–x14。
    // 布局与 Sel 侧 bg_to_i64 同源：sign@0、n@8、limb0@16(u32)、limb1@20(u32)；
    // norm 形无零高位肢 ⇒ n≤2 即可判；sign=1 为负（M5b 约定）。
    a.place(L_TO_I64);
    a.push(e::ldr64(R64::X9, R64::X0, 0)); // sign
    a.push(e::ldr64(R64::X10, R64::X0, 8)); // n
    a.push(e::cmp_imm64(R64::X10, 2));
    a.bcond(C64::Ls, L_TI_N); // n ≤ 2
    a.b(L_TI_BAD);
    a.place(L_TI_N);
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Ge, L_TI_NZ);
    a.push(e::movz64(R64::X11, 0, 0)); // n==0（零 BIG）
    a.b(L_TI_ONE);
    a.place(L_TI_NZ);
    a.push(e::ldrw32(R64::X11, R64::X0, 16)); // limb0（零扩展）
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Eq, L_TI_ONE);
    a.push(e::ldrw32(R64::X12, R64::X0, 20)); // limb1
    a.push(e::lsl64(R64::X12, R64::X12, 32));
    a.push(e::orr_reg64(R64::X11, R64::X11, R64::X12)); // |mag| u64
    a.place(L_TI_ONE);
    a.push(e::movz64(R64::X12, 1, 0));
    a.push(e::lsl64(R64::X12, R64::X12, 63)); // 2^63
    a.push(e::cmp_imm64(R64::X9, 0));
    a.bcond(C64::Eq, L_TI_POS);
    // 负：|mag| ≤ 2^63（恰 2^63 收 MIN——两补码取负直达）
    a.push(e::cmp_reg64(R64::X11, R64::X12));
    a.bcond(C64::Hi, L_TI_BAD);
    a.push(e::sub_reg64(R64::X11, R64::Zr, R64::X11));
    a.b(L_TI_GOOD);
    a.place(L_TI_POS);
    // 正：mag < 2^63（mag＝2^63 超 MAX）
    a.push(e::cmp_reg64(R64::X11, R64::X12));
    a.bcond(C64::Cs, L_TI_BAD);
    a.place(L_TI_GOOD);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::mov_reg64(R64::X0, R64::X11));
    a.push(e::ret());
    a.place(L_TI_BAD);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::ret());
    // —— 位与（D058：BIG 能收 i64 即受；非整数/BIG 越界显式 die）——
    // 站点序与 x86 s5_int_val 同：INT 快路先行、BIG 收窄、余者「需要整数」；
    // BIG 越界「需要 64 位内的整数」。x19/x20 跨收窄 bl 保活（rt_builtin 帧已存）。
    a.place(L_BU_AND);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_AND_LD0);
    a.load_static(R64::X0, SY_BD_ARGC);
    a.push(e::movz64(R64::X1, MSG_BD_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AND_LD0);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_AND_I0);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_AND_CV0);
    a.load_static(R64::X0, SY_BD_INT);
    a.push(e::movz64(R64::X1, MSG_BD_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AND_I0);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // args[0].pay
    a.b(L_AND_OK0);
    a.place(L_AND_CV0);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // BigObj*
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_AND_BAD0);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_AND_OK0);
    a.place(L_AND_OK0);
    a.push(e::sub_imm64(R64::X21, R64::X2, 16, false)); // args[1] 基址（无负偏移缩放形）
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_AND_I1);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_AND_CV1);
    a.load_static(R64::X0, SY_BD_INT);
    a.push(e::movz64(R64::X1, MSG_BD_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AND_I1);
    a.push(e::ldr64(R64::X20, R64::X21, 8)); // args[1].pay
    a.b(L_AND_OK1);
    a.place(L_AND_CV1);
    a.push(e::ldr64(R64::X0, R64::X21, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_AND_BAD1);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_AND_OK1);
    a.place(L_AND_BAD0);
    a.load_static(R64::X0, SY_BD_BIG);
    a.push(e::movz64(R64::X1, MSG_BD_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AND_BAD1);
    a.load_static(R64::X0, SY_BD_BIG);
    a.push(e::movz64(R64::X1, MSG_BD_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_AND_OK1);
    a.push(e::and_reg64(R64::X1, R64::X19, R64::X20)); // pay
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 位或（同上——文案族 MSG_IO_*）——
    a.place(L_BU_IOR);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_IOR_LD0);
    a.load_static(R64::X0, SY_IO_ARGC);
    a.push(e::movz64(R64::X1, MSG_IO_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IOR_LD0);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_IOR_I0);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_IOR_CV0);
    a.load_static(R64::X0, SY_IO_INT);
    a.push(e::movz64(R64::X1, MSG_IO_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IOR_I0);
    a.push(e::ldr64(R64::X19, R64::X2, 8));
    a.b(L_IOR_OK0);
    a.place(L_IOR_CV0);
    a.push(e::ldr64(R64::X0, R64::X2, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_IOR_BAD0);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_IOR_OK0);
    a.place(L_IOR_OK0);
    a.push(e::sub_imm64(R64::X21, R64::X2, 16, false)); // args[1] 基址
    a.push(e::ldr64(R64::X9, R64::X21, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_IOR_I1);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_IOR_CV1);
    a.load_static(R64::X0, SY_IO_INT);
    a.push(e::movz64(R64::X1, MSG_IO_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IOR_I1);
    a.push(e::ldr64(R64::X20, R64::X21, 8));
    a.b(L_IOR_OK1);
    a.place(L_IOR_CV1);
    a.push(e::ldr64(R64::X0, R64::X21, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_IOR_BAD1);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_IOR_OK1);
    a.place(L_IOR_BAD0);
    a.load_static(R64::X0, SY_IO_BIG);
    a.push(e::movz64(R64::X1, MSG_IO_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IOR_BAD1);
    a.load_static(R64::X0, SY_IO_BIG);
    a.push(e::movz64(R64::X1, MSG_IO_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_IOR_OK1);
    a.push(e::orr_reg64(R64::X1, R64::X19, R64::X20)); // pay
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 左移（D058：位数域 0..=63；数学值 a·2^b 须落 i64——溢出显式 die）——
    // 守卫＝回读法：r＝a<<b；asr(r,b)==a ⇔ a·2^b ∈ i64（b∈[0,63] 两补码等价；
    // 与 x86 MIN>>b/MAX>>b 双比较同义而更短）。LSLV/ASRV 移位量取 mod 64——
    // b>63 必须先拒，否则静默按 b&63 移位（ARM DDI 0602 C6.2.20/21）。
    a.place(L_BU_SHL);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_SHL_LD0);
    a.load_static(R64::X0, SY_SL_ARGC);
    a.push(e::movz64(R64::X1, MSG_SL_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SHL_LD0);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SHL_I0);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SHL_CV0);
    a.load_static(R64::X0, SY_SL_INT);
    a.push(e::movz64(R64::X1, MSG_SL_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SHL_I0);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // a
    a.b(L_SHL_OK0);
    a.place(L_SHL_CV0);
    a.push(e::ldr64(R64::X0, R64::X2, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SHL_BAD0);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_SHL_OK0);
    a.place(L_SHL_OK0);
    a.push(e::sub_imm64(R64::X21, R64::X2, 16, false)); // args[1] 基址
    a.push(e::ldr64(R64::X9, R64::X21, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SHL_I1);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SHL_CV1);
    a.load_static(R64::X0, SY_SL_INT);
    a.push(e::movz64(R64::X1, MSG_SL_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SHL_I1);
    a.push(e::ldr64(R64::X20, R64::X21, 8)); // b
    a.b(L_SHL_OK1);
    a.place(L_SHL_CV1);
    a.push(e::ldr64(R64::X0, R64::X21, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SHL_BAD1);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_SHL_OK1);
    a.place(L_SHL_BAD0);
    a.load_static(R64::X0, SY_SL_BIG);
    a.push(e::movz64(R64::X1, MSG_SL_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SHL_BAD1);
    a.load_static(R64::X0, SY_SL_BIG);
    a.push(e::movz64(R64::X1, MSG_SL_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SHL_OK1);
    // 位数域 0..=63（无符号比——负位数视作超大即越域）
    a.push(e::cmp_imm64(R64::X20, 63));
    a.bcond(C64::Ls, L_SHL_RNG);
    a.load_static(R64::X0, SY_SL_BITS);
    a.push(e::movz64(R64::X1, MSG_SL_BITS.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SHL_RNG);
    a.push(e::lslv64(R64::X11, R64::X19, R64::X20));
    a.push(e::asrv64(R64::X12, R64::X11, R64::X20));
    a.push(e::cmp_reg64(R64::X12, R64::X19));
    a.bcond(C64::Ne, L_SHL_OVF);
    a.push(e::mov_reg64(R64::X1, R64::X11)); // pay
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    a.place(L_SHL_OVF);
    a.load_static(R64::X0, SY_SL_OVF);
    a.push(e::movz64(R64::X1, MSG_SL_OVF.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // —— 位异或（D058 同族：BIG 能收 i64 即受；非整数/BIG 越界显式 die）——
    a.place(L_BU_XOR);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_XO_LD0);
    a.load_static(R64::X0, SY_XO_ARGC);
    a.push(e::movz64(R64::X1, MSG_XO_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_XO_LD0);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_XO_I0);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_XO_CV0);
    a.load_static(R64::X0, SY_XO_INT);
    a.push(e::movz64(R64::X1, MSG_XO_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_XO_I0);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // args[0].pay
    a.b(L_XO_OK0);
    a.place(L_XO_CV0);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // BigObj*
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_XO_BAD0);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_XO_OK0);
    a.place(L_XO_OK0);
    a.push(e::sub_imm64(R64::X21, R64::X2, 16, false)); // args[1] 基址
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_XO_I1);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_XO_CV1);
    a.load_static(R64::X0, SY_XO_INT);
    a.push(e::movz64(R64::X1, MSG_XO_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_XO_I1);
    a.push(e::ldr64(R64::X20, R64::X21, 8)); // args[1].pay
    a.b(L_XO_OK1);
    a.place(L_XO_CV1);
    a.push(e::ldr64(R64::X0, R64::X21, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_XO_BAD1);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_XO_OK1);
    a.place(L_XO_BAD0);
    a.load_static(R64::X0, SY_XO_BIG);
    a.push(e::movz64(R64::X1, MSG_XO_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_XO_BAD1);
    a.load_static(R64::X0, SY_XO_BIG);
    a.push(e::movz64(R64::X1, MSG_XO_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_XO_OK1);
    a.push(e::eor_reg64(R64::X1, R64::X19, R64::X20)); // pay
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 位反（两补码全一翻转＝-a-1；BIG 能收 i64 即受）——
    a.place(L_BU_NT);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_NT_LD0);
    a.load_static(R64::X0, SY_NT_ARGC);
    a.push(e::movz64(R64::X1, MSG_NT_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_NT_LD0);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_NT_I0);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_NT_CV0);
    a.load_static(R64::X0, SY_NT_INT);
    a.push(e::movz64(R64::X1, MSG_NT_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_NT_I0);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // args[0].pay
    a.b(L_NT_OK0);
    a.place(L_NT_CV0);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // BigObj*
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_NT_BAD0);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_NT_OK0);
    a.place(L_NT_BAD0);
    a.load_static(R64::X0, SY_NT_BIG);
    a.push(e::movz64(R64::X1, MSG_NT_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_NT_OK0);
    a.push(e::sub_reg64(R64::X1, R64::Zr, R64::X19)); // -a
    a.push(e::sub_imm64(R64::X1, R64::X1, 1, false)); // -a-1 = ~a
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 右移（算术右移——与 i64>>/BigInt floor 语义一致；位数域 0..=63；无溢出面）——
    a.place(L_BU_SHR);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_SR_LD0);
    a.load_static(R64::X0, SY_SR_ARGC);
    a.push(e::movz64(R64::X1, MSG_SR_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SR_LD0);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SR_I0);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SR_CV0);
    a.load_static(R64::X0, SY_SR_INT);
    a.push(e::movz64(R64::X1, MSG_SR_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SR_I0);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // a
    a.b(L_SR_OK0);
    a.place(L_SR_CV0);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // BigObj*
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SR_BAD0);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_SR_OK0);
    a.place(L_SR_OK0);
    a.push(e::sub_imm64(R64::X21, R64::X2, 16, false)); // args[1] 基址
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SR_I1);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SR_CV1);
    a.load_static(R64::X0, SY_SR_INT);
    a.push(e::movz64(R64::X1, MSG_SR_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SR_I1);
    a.push(e::ldr64(R64::X20, R64::X21, 8)); // 位数
    a.b(L_SR_OK1);
    a.place(L_SR_CV1);
    a.push(e::ldr64(R64::X0, R64::X21, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SR_BAD1);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_SR_OK1);
    a.place(L_SR_BAD0);
    a.load_static(R64::X0, SY_SR_BIG);
    a.push(e::movz64(R64::X1, MSG_SR_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SR_BAD1);
    a.load_static(R64::X0, SY_SR_BIG);
    a.push(e::movz64(R64::X1, MSG_SR_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SR_OK1);
    // 位数域 0..=63（无符号比——负位数视作超大即越域；ASRV 取 mod 64 须先拒）
    a.push(e::cmp_imm64(R64::X20, 63));
    a.bcond(C64::Ls, L_SR_RNG);
    a.load_static(R64::X0, SY_SR_BITS);
    a.push(e::movz64(R64::X1, MSG_SR_BITS.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_SR_RNG);
    a.push(e::asrv64(R64::X1, R64::X19, R64::X20)); // pay
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 转字（D257-3a-2f：INT/STR/BOOL/NULL；FLT 全量＝D259-6 u384 机；
    //      BIG/容器/函数仍显式 die 记债）——
    a.place(L_BU_TS);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_TS_1);
    a.load_static(R64::X0, SY_TS_ARGC);
    a.push(e::movz64(R64::X1, MSG_TOSTR_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_TS_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_TS_STR);
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_TS_INT);
    a.push(e::cmp_imm64(R64::X9, 4));
    a.bcond(C64::Eq, L_TS_BOOL);
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Eq, L_TS_NULL);
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Eq, L_TS_FLT);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_TS_BIG);
    // D269：容器/函数/内置 → 两段法 val_to_str（x86 转字 同判：repr 全类型）
    a.push(e::cmp_imm64(R64::X9, 6));
    a.bcond(C64::Eq, L_TS_REPR);
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_TS_REPR);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_TS_REPR);
    a.push(e::cmp_imm64(R64::X9, 9));
    a.bcond(C64::Eq, L_TS_REPR);
    a.b(L_TS_UNSUP);
    a.place(L_TS_STR);
    a.push(e::ldr64(R64::X1, R64::X2, 8)); // StrObj*（不可变——直接返回同对象）
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_TS_INT);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // i64
    a.place(L_TS_I64); // FLT 整值汇入：x19 已装 i64；减栈在共享段
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::add_imm64(R64::X1, R64::Sp, 63, false)); // 排他尾
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_ITOB); // x0=len（x1 保持）
    a.push(e::mov_reg64(R64::X20, R64::X0)); // len
    a.push(e::sub_reg64(R64::X21, R64::X1, R64::X0)); // src＝尾−len
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // bytes ptr
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X22, 16, false));
    a.push(e::add_imm64(R64::Sp, R64::Sp, 64, false));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_TS_BOOL);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // pay 0/1
    a.load_static(R64::X23, SY_TRUE);
    a.push(e::movz64(R64::X24, S_TRUE.len() as u16, 0));
    a.push(e::cmp_reg64(R64::X9, R64::Zr));
    a.bcond(C64::Ne, L_TS_MK);
    a.load_static(R64::X23, SY_FALSE);
    a.push(e::movz64(R64::X24, S_FALSE.len() as u16, 0));
    a.b(L_TS_MK);
    a.place(L_TS_NULL);
    a.load_static(R64::X23, SY_NULL);
    a.push(e::movz64(R64::X24, S_NULL.len() as u16, 0));
    a.place(L_TS_MK);
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X24));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X22, 16, false));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    // FLT 臂（D259-6 全量）：rt_flt_to_buf 最短往返——草稿 768B 自栈下探
    // （帧寻址 [x29+] 不受扰——选择器 bg_vs_flt 同约定），len→strnew→memcpy
    // →obj=bytes−16；返回 x0=TAG_STR x1=obj（BU_DONE 约定）。
    a.place(L_TS_FLT);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // f64 位形
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 768, false));
    a.push(e::mov_sp64(R64::X1)); // buf 基
    a.bl(L_FLT_SVC); // x0 = len
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW); // bytes
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::mov_sp64(R64::X1));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::Sp, R64::Sp, 768, false));
    a.push(e::sub_imm64(R64::X1, R64::X21, 16, false)); // obj
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    // BIG 臂（D260-1）：rt_big_to_str 现转——x0=StrObj* 直还（STR 臂同约定）
    a.place(L_TS_BIG);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // BigObj*
    a.bl(L_BIGTS);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_TS_REPR);
    a.push(e::mov_reg64(R64::X0, R64::X2));
    a.bl(L_V2S);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_TS_UNSUP);
    a.load_static(R64::X0, SY_TS_UNSUP);
    a.push(e::movz64(R64::X1, MSG_TS_UNSUP.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // —— 文转数（D257-3a-2g：扫描器＋BigObj＋Clinger 快路）——
    a.place(L_BU_TN);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_TN_1);
    a.load_static(R64::X0, SY_TN_ARGC);
    a.push(e::movz64(R64::X1, MSG_TN_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_TN_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_TN_2);
    a.load_static(R64::X0, SY_TN_A);
    a.push(e::movz64(R64::X1, MSG_TN_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_TN_2);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X1, R64::X9, 8)); // len
    a.push(e::add_imm64(R64::X0, R64::X9, 16, false)); // bytes
    a.bl(L_TONUM);
    a.b(L_BU_DONE);
    // —— rt_tonum：x0=bytes, x1=len → x0=tag, x1=pay ——
    // 扫描（符号/整数部 _ 规则/小数点/指数）→ 整数走 BigObj＋L_TO_I64 收窄；
    // 浮点走 D336 Cox「unrounded scaling」全域路径：u64 累加有效数（umulh 溢出闸）、
    // 685×128 bit 幂表、单次缩放＋sticky 舍入、次正规与符号；p<−343→0、p>341／
    // E>971→MSG_TN_OVF，绝不静默错值。
    a.place(L_TONUM);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -96, PairMode::Pre));
    a.push(e::stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::stp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::stp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::stp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::stp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // src
    a.push(e::mov_reg64(R64::X20, R64::X1)); // len
    a.push(e::movz64(R64::X21, 0, 0)); // i
    a.push(e::movz64(R64::X23, 0, 0)); // dc
    a.push(e::movz64(R64::X24, 0, 0)); // frac
    a.push(e::movz64(R64::X25, 0, 0)); // exp
    a.push(e::movz64(R64::X26, 0, 0)); // neg
    a.push(e::movz64(R64::X27, 0, 0)); // is_float
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // digits buffer
    // 前导符号
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_INT);
    a.push(e::add_reg64(R64::X10, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X9, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X9, 0x2D));
    a.bcond(C64::Ne, L_TN_PLUS);
    a.push(e::movz64(R64::X26, 1, 0));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_TN_INT);
    a.place(L_TN_PLUS);
    a.push(e::cmp_imm64(R64::X9, 0x2B));
    a.bcond(C64::Ne, L_TN_INT);
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    // 整数部
    a.place(L_TN_INT);
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_IEND);
    a.push(e::add_reg64(R64::X10, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X9, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X9, 0x30));
    a.bcond(C64::Cc, L_TN_IUND);
    a.push(e::cmp_imm64(R64::X9, 0x39));
    a.bcond(C64::Hi, L_TN_IUND);
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X23));
    a.push(e::strb32(R64::X9, R64::X10, 0));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_TN_INT);
    a.place(L_TN_IUND);
    a.push(e::cmp_imm64(R64::X9, 0x5F));
    a.bcond(C64::Ne, L_TN_IEND);
    a.cbz(R64::X23, L_TN_IEND);
    a.push(e::add_imm64(R64::X11, R64::X21, 1, false));
    a.push(e::cmp_reg64(R64::X11, R64::X20));
    a.bcond(C64::Cs, L_TN_IEND);
    a.push(e::add_reg64(R64::X10, R64::X19, R64::X11));
    a.push(e::ldrb32(R64::X9, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X9, 0x30));
    a.bcond(C64::Cc, L_TN_IEND);
    a.push(e::cmp_imm64(R64::X9, 0x39));
    a.bcond(C64::Hi, L_TN_IEND);
    a.push(e::mov_reg64(R64::X21, R64::X11));
    a.b(L_TN_INT);
    a.place(L_TN_IEND);
    a.cbz(R64::X23, L_TN_BAD);
    // 小数点
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_EXP);
    a.push(e::add_reg64(R64::X10, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X9, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X9, 0x2E));
    a.bcond(C64::Ne, L_TN_EXP);
    a.push(e::movz64(R64::X27, 1, 0));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.push(e::mov_reg64(R64::X10, R64::X23)); // start
    a.place(L_TN_FLOOP);
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_FEND);
    a.push(e::add_reg64(R64::X11, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X9, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X9, 0x30));
    a.bcond(C64::Cc, L_TN_FEND);
    a.push(e::cmp_imm64(R64::X9, 0x39));
    a.bcond(C64::Hi, L_TN_FEND);
    a.push(e::add_reg64(R64::X11, R64::X22, R64::X23));
    a.push(e::strb32(R64::X9, R64::X11, 0));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_TN_FLOOP);
    a.place(L_TN_FEND);
    a.push(e::cmp_reg64(R64::X23, R64::X10));
    a.bcond(C64::Eq, L_TN_BAD);
    a.push(e::sub_reg64(R64::X24, R64::X23, R64::X10)); // frac
    // 指数
    a.place(L_TN_EXP);
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_TAIL);
    a.push(e::add_reg64(R64::X10, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X9, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X9, 0x65));
    a.bcond(C64::Eq, L_TN_E);
    a.push(e::cmp_imm64(R64::X9, 0x45));
    a.bcond(C64::Ne, L_TN_TAIL);
    a.place(L_TN_E);
    a.push(e::movz64(R64::X27, 1, 0));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.push(e::movz64(R64::X28, 0, 0)); // esign
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_EDIG);
    a.push(e::add_reg64(R64::X10, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X9, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X9, 0x2B));
    a.bcond(C64::Eq, L_TN_ESKIP);
    a.push(e::cmp_imm64(R64::X9, 0x2D));
    a.bcond(C64::Ne, L_TN_EDIG);
    a.push(e::movz64(R64::X28, 1, 0));
    a.place(L_TN_ESKIP);
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.place(L_TN_EDIG);
    a.push(e::movz64(R64::X9, 0, 0)); // ev
    a.push(e::movz64(R64::X10, 0, 0)); // has
    a.place(L_TN_ELOOP);
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Cs, L_TN_EEND);
    a.push(e::add_reg64(R64::X11, R64::X19, R64::X21));
    a.push(e::ldrb32(R64::X12, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X12, 0x30));
    a.bcond(C64::Cc, L_TN_EEND);
    a.push(e::cmp_imm64(R64::X12, 0x39));
    a.bcond(C64::Hi, L_TN_EEND);
    load_addr(&mut a, R64::X13, 1_000_000_000);
    a.push(e::cmp_reg64(R64::X9, R64::X13));
    a.bcond(C64::Cs, L_TN_ESKIPD);
    a.push(e::movz64(R64::X13, 10, 0));
    a.push(e::mul64(R64::X9, R64::X9, R64::X13));
    a.push(e::sub_imm64(R64::X12, R64::X12, 0x30, false));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X12));
    a.place(L_TN_ESKIPD);
    a.push(e::movz64(R64::X10, 1, 0));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_TN_ELOOP);
    a.place(L_TN_EEND);
    a.cbz(R64::X10, L_TN_BAD);
    a.cbz(R64::X28, L_TN_EPOS);
    a.push(e::sub_reg64(R64::X25, R64::Zr, R64::X9));
    a.b(L_TN_TAIL);
    a.place(L_TN_EPOS);
    a.push(e::mov_reg64(R64::X25, R64::X9));
    a.place(L_TN_TAIL);
    a.push(e::cmp_reg64(R64::X21, R64::X20));
    a.bcond(C64::Ne, L_TN_BAD);
    a.cbz(R64::X27, L_TN_BIGPATH);
    // D336：浮点臂＝Russ Cox「unrounded scaling」Parse（全域正确舍入，含次正规；
    //      纯整数路径——无 FPU、无选择器调用，不触房规 44）。
    //      m 以 u64 累加；**溢出即转 D338 长数字精确路**（不再明 die）：≤19 位走本快路
    //      （零截断：截断在真值恰为 tie 时会跨 h 位桶边界，60 万随机＋36 硬案差分已证零失配），
    //      ≥20 位走 800 位十进制数组＋按 2^k 移位的精确路（Go strconv.decimal 形态）。
    a.push(e::movz64(R64::X9, 0, 0)); // m
    a.push(e::movz64(R64::X10, 0, 0)); // j
    a.push(e::movz64(R64::X12, 10, 0));
    a.place(L_TN_MLOOP);
    a.push(e::cmp_reg64(R64::X10, R64::X23));
    a.bcond(C64::Cs, L_TN_MEND);
    a.push(e::umulh64(R64::X13, R64::X9, R64::X12)); // m×10 高位
    a.cbnz(R64::X13, L_TN_LONG); // 溢出 ⇒ 长数字精确路
    a.push(e::mul64(R64::X9, R64::X9, R64::X12)); // m×10 低位
    a.push(e::add_reg64(R64::X13, R64::X22, R64::X10));
    a.push(e::ldrb32(R64::X11, R64::X13, 0));
    a.push(e::sub_imm64(R64::X11, R64::X11, 0x30, false));
    a.push(e::adds64(R64::X13, R64::X9, R64::X11)); // m×10+digit
    a.bcond(C64::Cs, L_TN_LONG); // 回绕 ⇒ 长数字精确路
    a.push(e::mov_reg64(R64::X9, R64::X13));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TN_MLOOP);
    a.place(L_TN_MEND);
    a.cbz(R64::X9, L_TN_FZERO);
    // p = x25 − x24（十进制指数）
    a.push(e::sub_reg64(R64::X10, R64::X25, R64::X24));
    load_addr(&mut a, R64::X13, (-343i64) as u64);
    a.push(e::cmp_reg64(R64::X10, R64::X13));
    a.bcond(C64::Lt, L_TN_FZERO); // p < P_MIN ⇒ 值 < 5e-324 ⇒ 0
    a.push(e::cmp_imm64(R64::X10, 341));
    a.bcond(C64::Gt, L_TN_OVF); // p > P_MAX ⇒ 溢出
    // b = 64 − clz(d)
    a.push(e::clz64(R64::X11, R64::X9));
    a.push(e::movz64(R64::X12, 64, 0));
    a.push(e::sub_reg64(R64::X12, R64::X12, R64::X11)); // b
    // lp = (p × 108853) >> 15（算术右移——负 p 向下取整）
    load_addr(&mut a, R64::X13, 108853);
    a.push(e::mul64(R64::X13, R64::X10, R64::X13));
    a.push(e::asr64(R64::X13, R64::X13, 15)); // lp
    // e = min(1074, 53 − b − lp)——无分支：t > 1074 时加 (1074 − t)
    a.push(e::movz64(R64::X14, 53, 0));
    a.push(e::sub_reg64(R64::X14, R64::X14, R64::X12));
    a.push(e::sub_reg64(R64::X14, R64::X14, R64::X13)); // t
    a.push(e::movz64(R64::X15, 1074, 0));
    a.push(e::cmp_reg64(R64::X14, R64::X15));
    a.push(e::cset64(R64::X17, C64::Gt));
    a.push(e::sub_reg64(R64::X20, R64::X15, R64::X14)); // 1074 − t
    a.push(e::mul64(R64::X20, R64::X20, R64::X17));
    a.push(e::add_reg64(R64::X14, R64::X14, R64::X20)); // e
    // s = (64 − b) − e − lp − 3
    a.push(e::movz64(R64::X15, 64, 0));
    a.push(e::sub_reg64(R64::X15, R64::X15, R64::X12));
    a.push(e::sub_reg64(R64::X15, R64::X15, R64::X14));
    a.push(e::sub_reg64(R64::X15, R64::X15, R64::X13));
    a.push(e::sub_imm64(R64::X15, R64::X15, 3, false)); // s
    // x = d << (64 − b)
    a.push(e::movz64(R64::X16, 64, 0));
    a.push(e::sub_reg64(R64::X16, R64::X16, R64::X12));
    a.push(e::lslv64(R64::X16, R64::X9, R64::X16)); // x
    // 表：addr = base + 16×(p − P_MIN)
    a.load_static(R64::X17, SY_TN_POW10);
    a.push(e::add_imm64(R64::X20, R64::X10, 343, false));
    a.push(e::lsl64(R64::X20, R64::X20, 4));
    a.push(e::add_reg64(R64::X17, R64::X17, R64::X20));
    a.push(e::ldr64(R64::X20, R64::X17, 0)); // pm.hi
    a.push(e::ldr64(R64::X21, R64::X17, 8)); // pm.lo
    // 192 位积取中间字：hi,mid = x×pm.hi；mid2 = x×pm.lo 的**高** 64 位
    // （mul64 给低位是错的——D336 围栏 63782510e242 一案擒获：中间字差 1 ulp）
    a.push(e::umulh64(R64::X22, R64::X16, R64::X20)); // hi
    a.push(e::mul64(R64::X19, R64::X16, R64::X20)); // mid
    a.push(e::umulh64(R64::X17, R64::X16, R64::X21)); // mid2（高 64 位）
    a.push(e::adds64(R64::X19, R64::X19, R64::X17)); // mid + mid2
    a.push(e::cset64(R64::X17, C64::Cs));
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X17)); // hi += carry
    // s 钳到 63（s ≥ 64 时真值 u = (mid|hi)≠0；钳后同值——已验四象限）
    a.push(e::movz64(R64::X17, 63, 0));
    a.push(e::cmp_reg64(R64::X15, R64::X17));
    a.push(e::cset64(R64::X20, C64::Gt));
    a.push(e::sub_reg64(R64::X21, R64::X15, R64::X17));
    a.push(e::mul64(R64::X21, R64::X21, R64::X20));
    a.push(e::sub_reg64(R64::X15, R64::X15, R64::X21)); // sm
    // sticky = (mid ≠ 0) || (hi & ((1<<sm)−1) ≠ 0)
    a.push(e::movz64(R64::X17, 1, 0));
    a.push(e::lslv64(R64::X17, R64::X17, R64::X15));
    a.push(e::sub_imm64(R64::X17, R64::X17, 1, false)); // mask
    a.push(e::and_reg64(R64::X20, R64::X22, R64::X17));
    a.push(e::orr_reg64(R64::X20, R64::X20, R64::X19));
    a.push(e::cmp_imm64(R64::X20, 0));
    a.push(e::cset64(R64::X20, C64::Ne)); // sticky
    a.push(e::lsrv64(R64::X22, R64::X22, R64::X15)); // hi >> sm
    a.push(e::orr_reg64(R64::X9, R64::X22, R64::X20)); // u
    // sh = (u ≥ ((1<<53)<<2) − 2)
    load_addr(&mut a, R64::X17, ((1u64 << 53) << 2) - 2);
    a.push(e::cmp_reg64(R64::X9, R64::X17));
    a.push(e::cset64(R64::X17, C64::Cs));
    a.push(e::lsrv64(R64::X22, R64::X9, R64::X17)); // u >> sh
    a.push(e::ubfx64(R64::X20, R64::X9, 0, 1)); // u & 1
    a.push(e::orr_reg64(R64::X9, R64::X22, R64::X20)); // u
    a.push(e::sub_reg64(R64::X14, R64::X14, R64::X17)); // e −= sh
    // m = (u + 1 + ((u>>2)&1)) >> 2
    a.push(e::ubfx64(R64::X20, R64::X9, 2, 1));
    a.push(e::add_imm64(R64::X22, R64::X9, 1, false));
    a.push(e::add_reg64(R64::X22, R64::X22, R64::X20));
    a.push(e::lsr64(R64::X22, R64::X22, 2)); // m
    // E = −e；E > 971 ⇒ 值 > 2^1023 ⇒ 溢出
    a.push(e::sub_reg64(R64::X17, R64::Zr, R64::X14));
    a.push(e::cmp_imm64(R64::X17, 971));
    a.bcond(C64::Gt, L_TN_OVF);
    // bits = (m &^ bit52) | (((1075+E) << 52) & mask)，mask = bit52(m) ? ~0 : 0
    // （m 的 bit52 未置＝次正规 ⇒ 不装指数场）
    a.push(e::add_imm64(R64::X20, R64::X17, 1075, false));
    a.push(e::lsl64(R64::X20, R64::X20, 52)); // exp << 52
    a.push(e::ubfx64(R64::X21, R64::X22, 52, 1)); // bit52(m)
    a.push(e::sub_reg64(R64::X21, R64::Zr, R64::X21)); // 0 或 ~0
    a.push(e::and_reg64(R64::X20, R64::X20, R64::X21));
    load_addr(&mut a, R64::X21, !(1u64 << 52));
    a.push(e::and_reg64(R64::X22, R64::X22, R64::X21)); // m &^ bit52
    a.push(e::orr_reg64(R64::X22, R64::X22, R64::X20)); // bits
    // 符号
    a.cbz(R64::X26, L_TN_FRET);
    load_addr(&mut a, R64::X17, 0x8000_0000_0000_0000);
    a.push(e::eor_reg64(R64::X22, R64::X22, R64::X17));
    a.place(L_TN_FRET);
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::movz64(R64::X0, 2, 0));
    a.b(L_TN_RET);
    a.place(L_TN_FZERO);
    a.push(e::movz64(R64::X1, 0, 0));
    a.cbz(R64::X26, L_TN_FZR);
    load_addr(&mut a, R64::X1, 0x8000_0000_0000_0000);
    a.place(L_TN_FZR);
    a.push(e::movz64(R64::X0, 2, 0));
    a.b(L_TN_RET);
    // 整数：BigObj（u32 limbs，×10＋digit）→ 归一 → L_TO_I64 收窄
    a.place(L_TN_BIGPATH);
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::lsr64(R64::X0, R64::X0, 3));
    a.push(e::add_imm64(R64::X0, R64::X0, 4, false));
    a.push(e::mov_reg64(R64::X16, R64::X0)); // W
    a.push(e::mov_reg64(R64::X28, R64::X16)); // W 跨 strnew 保活（L_BUMP 触 x9–x17）
    a.push(e::lsl64(R64::X0, R64::X0, 2));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X17, R64::X0)); // limbs bytes
    a.push(e::mov_reg64(R64::X16, R64::X28)); // 恢复 W
    a.push(e::movz64(R64::X10, 0, 0));
    a.place(L_TN_Z);
    a.push(e::cmp_reg64(R64::X10, R64::X16));
    a.bcond(C64::Cs, L_TN_ZD);
    a.push(e::lsl64(R64::X9, R64::X10, 2));
    a.push(e::add_reg64(R64::X9, R64::X17, R64::X9));
    a.push(e::str64(R64::Zr, R64::X9, 0));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TN_Z);
    a.place(L_TN_ZD);
    a.push(e::movz64(R64::X9, 0, 0)); // digit index
    a.place(L_TN_DLOOP);
    a.push(e::cmp_reg64(R64::X9, R64::X23));
    a.bcond(C64::Cs, L_TN_DDONE);
    a.push(e::add_reg64(R64::X13, R64::X22, R64::X9));
    a.push(e::ldrb32(R64::X12, R64::X13, 0));
    a.push(e::sub_imm64(R64::X12, R64::X12, 0x30, false));
    a.push(e::movz64(R64::X11, 0, 0)); // carry
    a.push(e::movz64(R64::X10, 0, 0)); // limb
    a.place(L_TN_L);
    a.push(e::cmp_reg64(R64::X10, R64::X16));
    a.bcond(C64::Cs, L_TN_LD);
    a.push(e::lsl64(R64::X13, R64::X10, 2));
    a.push(e::add_reg64(R64::X13, R64::X17, R64::X13));
    a.push(e::ldrw32(R64::X15, R64::X13, 0));
    a.push(e::movz64(R64::X14, 10, 0));
    a.push(e::mul64(R64::X15, R64::X15, R64::X14));
    a.push(e::add_reg64(R64::X15, R64::X15, R64::X11));
    a.cbnz(R64::X10, L_TN_NOD);
    a.push(e::add_reg64(R64::X15, R64::X15, R64::X12));
    a.place(L_TN_NOD);
    a.push(e::strw32(R64::X15, R64::X13, 0));
    a.push(e::lsr64(R64::X11, R64::X15, 32));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TN_L);
    a.place(L_TN_LD);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_TN_DLOOP);
    a.place(L_TN_DDONE);
    a.push(e::mov_reg64(R64::X10, R64::X16)); // n
    a.place(L_TN_NORM);
    a.cbz(R64::X10, L_TN_NZERO);
    a.push(e::sub_imm64(R64::X13, R64::X10, 1, false));
    a.push(e::lsl64(R64::X13, R64::X13, 2));
    a.push(e::add_reg64(R64::X13, R64::X17, R64::X13));
    a.push(e::ldrw32(R64::X15, R64::X13, 0));
    a.cbnz(R64::X15, L_TN_NSET);
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TN_NORM);
    a.place(L_TN_NZERO);
    a.push(e::sub_imm64(R64::X0, R64::X17, 16, false)); // BigObj* = payload−16
    a.push(e::str64(R64::Zr, R64::X0, 0));
    a.push(e::str64(R64::Zr, R64::X0, 8));
    a.b(L_TN_BIGFIT);
    a.place(L_TN_NSET);
    a.push(e::sub_imm64(R64::X0, R64::X17, 16, false));
    a.push(e::str64(R64::X10, R64::X0, 8)); // n
    a.cbz(R64::X26, L_TN_SIGN0);
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::str64(R64::X9, R64::X0, 0)); // sign=1
    a.b(L_TN_BIGFIT);
    a.place(L_TN_SIGN0);
    a.push(e::str64(R64::Zr, R64::X0, 0)); // sign=0（覆盖 StrObj rc）
    a.place(L_TN_BIGFIT);
    a.push(e::sub_imm64(R64::X0, R64::X17, 16, false));
    a.bl(L_TO_I64);
    a.cbnz(R64::X1, L_TN_INT2);
    a.push(e::sub_imm64(R64::X1, R64::X17, 16, false)); // BigObj* = payload−16
    a.push(e::movz64(R64::X0, 10, 0));
    a.b(L_TN_RET);
    a.place(L_TN_INT2);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0));
    a.b(L_TN_RET);
    a.place(L_TN_BAD);
    a.load_static(R64::X0, SY_TN_BAD);
    a.push(e::movz64(R64::X1, MSG_TN_BAD.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_TN_UNSUP);
    a.load_static(R64::X0, SY_TN_UNSUP);
    a.push(e::movz64(R64::X1, MSG_TN_UNSUP.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // D336：p > P_MAX 或 E > 971 ⇒ 溢出（VM「浮点超出范围」同文；D042 无 Infinity）
    a.place(L_TN_OVF);
    a.load_static(R64::X0, SY_TN_OVF);
    a.push(e::movz64(R64::X1, MSG_TN_OVF.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    // ===== D338：文转数 长有效数字精确路（u64 累加溢出 ⇒ ≥20 位有效数字）=====
    // 取经（只读）：Go `strconv/decimal.go`＋`atof.go::decimal.floatBits`——800 位十进制
    //   数组、按 2^k 左右移、半偶＋sticky、次正规；Rust core `dec2flt::decimal` 同源。
    //   800 这个上界不是拍的：f64（含 tie）的精确十进制展开最长 767 位，故任何「恰为半程」
    //   的输入都不会被截断，截断只发生在真值严格偏离半程处——sticky 足以定向。
    // 裁弃：① Go `leftcheats` 60 条 cutoff 字串表（~1 KB）——本实现直接算出积的真实位数；
    //   ② Eisel-Lemire（FPU＋约 1300 项 u64 表）与 musl big-integer 慢路（代码量更大）；
    //   ③ 选择器 `bg_big_*`（runtime-only 不可跨层 bl，房规 44）。
    // 自创：① 复用扫描器已收的数字串，不重解析；② 双 832 B 区交替——左移把积**右对齐**
    //   写入另一区，base 直接指向真实起点，零拷贝零搬移；③ 右移就地写（写指针恒落后读
    //   指针，Go 同律）；④ dp 增量按**截断前**的真实位数算（探针曾在此漂移致缩放死循环）；
    //   ⑤ 迭代闸＋取整小数点闸复用 MSG_TN_UNSUP，宁 die 勿错值。
    // 入口：x22=ASCII 数字串, x23=dc, x24=frac, x25=exp10, x26=neg。
    // 工作：x19=exp2, x20=移位量, x21=迭代闸, x22=base, x23=nd, x24=dp, x25=trunc,
    //   x26=neg, x27=buf0, x28=buf1；x9–x17 临时。
    a.place(L_TN_LONG);
    a.push(e::movz64(R64::X0, 1664, 0));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X27, R64::X0)); // buf0
    a.push(e::add_imm64(R64::X28, R64::X0, 832, false)); // buf1
    // 前导零剥离（z）——Go readFloat 同律：前导零只前移 dp，不入有效数字
    a.push(e::movz64(R64::X9, 0, 0));
    a.place(L_TL_Z);
    a.push(e::cmp_reg64(R64::X9, R64::X23));
    a.bcond(C64::Cs, L_TL_ZD);
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X9));
    a.push(e::ldrb32(R64::X11, R64::X10, 0));
    a.push(e::cmp_imm64(R64::X11, 0x30));
    a.bcond(C64::Ne, L_TL_ZD);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_TL_Z);
    a.place(L_TL_ZD);
    a.push(e::cmp_reg64(R64::X9, R64::X23));
    a.bcond(C64::Eq, L_TN_FZERO); // 全零（结构上不可达：m=0 不会溢出）
    a.push(e::sub_reg64(R64::X12, R64::X23, R64::X9)); // total = dc − z
    a.push(e::add_reg64(R64::X13, R64::X12, R64::X25));
    a.push(e::sub_reg64(R64::X13, R64::X13, R64::X24)); // dp = total + exp10 − frac
    a.push(e::movz64(R64::X14, 800, 0));
    a.push(e::cmp_reg64(R64::X12, R64::X14));
    a.push(e::cset64(R64::X15, C64::Hi)); // total > 800？
    a.push(e::sub_reg64(R64::X16, R64::X12, R64::X14));
    a.push(e::mul64(R64::X16, R64::X16, R64::X15));
    a.push(e::sub_reg64(R64::X16, R64::X12, R64::X16)); // nd = min(total, 800)
    // 拷贝 nd 位（ASCII→0..9）
    a.push(e::movz64(R64::X10, 0, 0));
    a.place(L_TL_CP);
    a.push(e::cmp_reg64(R64::X10, R64::X16));
    a.bcond(C64::Cs, L_TL_CPD);
    a.push(e::add_reg64(R64::X11, R64::X9, R64::X10));
    a.push(e::add_reg64(R64::X11, R64::X22, R64::X11));
    a.push(e::ldrb32(R64::X17, R64::X11, 0));
    a.push(e::sub_imm64(R64::X17, R64::X17, 0x30, false));
    a.push(e::add_reg64(R64::X11, R64::X27, R64::X10));
    a.push(e::strb32(R64::X17, R64::X11, 0));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TL_CP);
    a.place(L_TL_CPD);
    // 截断粘位：丢掉的尾数有非零即 trunc（真值严格高于记录值）
    a.push(e::movz64(R64::X25, 0, 0));
    a.cbz(R64::X15, L_TL_TRD);
    a.push(e::mov_reg64(R64::X10, R64::X14)); // j = 800
    a.place(L_TL_TR);
    a.push(e::cmp_reg64(R64::X10, R64::X12));
    a.bcond(C64::Cs, L_TL_TRD);
    a.push(e::add_reg64(R64::X11, R64::X9, R64::X10));
    a.push(e::add_reg64(R64::X11, R64::X22, R64::X11));
    a.push(e::ldrb32(R64::X17, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X17, 0x30));
    a.bcond(C64::Ne, L_TL_TRS);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_TL_TR);
    a.place(L_TL_TRS);
    a.push(e::movz64(R64::X25, 1, 0));
    a.place(L_TL_TRD);
    a.push(e::mov_reg64(R64::X22, R64::X27)); // base = buf0
    a.push(e::mov_reg64(R64::X23, R64::X16)); // nd
    a.push(e::mov_reg64(R64::X24, R64::X13)); // dp
    a.push(e::movz64(R64::X19, 0, 0)); // exp2
    a.push(e::movz64(R64::X21, 0, 0)); // 迭代闸
    a.bl(L_TL_TRIM);
    // —— floatBits：归一化到 [0.5,1) → exp-- → 次正规钳 → shift(53) → 半偶取整 ——
    a.place(L_TL_FB);
    a.cbz(R64::X23, L_TN_FZERO);
    a.push(e::cmp_imm64(R64::X24, 310));
    a.bcond(C64::Gt, L_TN_OVF); // 值 ≥ 10^310 ⇒ 必溢出
    a.push(e::movz64(R64::X9, 330, 0));
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    a.push(e::cmp_reg64(R64::X24, R64::X9));
    a.bcond(C64::Lt, L_TN_FZERO); // 值 < 10^−330 ⇒ 必归零
    a.place(L_TL_FB_L1);
    a.push(e::cmp_imm64(R64::X24, 0));
    a.bcond(C64::Le, L_TL_FB_L2);
    a.push(e::cmp_imm64(R64::X24, 9));
    a.bcond(C64::Cs, L_TL_FB_N27);
    a.load_static(R64::X9, SY_TN_PTAB);
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X24));
    a.push(e::ldrb32(R64::X20, R64::X9, 0)); // n = powtab[dp]
    a.b(L_TL_FB_S1);
    a.place(L_TL_FB_N27);
    a.push(e::movz64(R64::X20, 27, 0));
    a.place(L_TL_FB_S1);
    // exp += n 必须**先记**：SHIFT 收束时 x20 已被余量重载归零（D338 首测即栽在此）
    a.push(e::add_reg64(R64::X19, R64::X19, R64::X20));
    a.push(e::sub_reg64(R64::X20, R64::Zr, R64::X20)); // −n（右移）
    a.bl(L_TL_SHIFT);
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.push(e::cmp_imm64(R64::X21, 4095));
    a.bcond(C64::Cs, L_TN_UNSUP);
    a.b(L_TL_FB_L1);
    a.place(L_TL_FB_L2);
    a.push(e::cmp_imm64(R64::X24, 0));
    a.bcond(C64::Lt, L_TL_FB_DO2);
    a.bcond(C64::Gt, L_TL_FB_END2);
    a.push(e::ldrb32(R64::X9, R64::X22, 0));
    a.push(e::cmp_imm64(R64::X9, 5));
    a.bcond(C64::Cs, L_TL_FB_END2); // dp=0 且首位 ≥5 ⇒ 已入 [0.5,1)
    a.place(L_TL_FB_DO2);
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X24)); // −dp ≥ 0
    a.push(e::cmp_imm64(R64::X9, 9));
    a.bcond(C64::Cs, L_TL_FB_N27B);
    a.load_static(R64::X10, SY_TN_PTAB);
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X9));
    a.push(e::ldrb32(R64::X20, R64::X10, 0));
    a.b(L_TL_FB_S2);
    a.place(L_TL_FB_N27B);
    a.push(e::movz64(R64::X20, 27, 0));
    a.place(L_TL_FB_S2);
    a.push(e::sub_reg64(R64::X19, R64::X19, R64::X20)); // exp −= n（先记，同上）
    a.bl(L_TL_SHIFT); // 左移 n
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.push(e::cmp_imm64(R64::X21, 4095));
    a.bcond(C64::Cs, L_TN_UNSUP);
    a.b(L_TL_FB_L2);
    a.place(L_TL_FB_END2);
    a.push(e::sub_imm64(R64::X19, R64::X19, 1, false)); // [0.5,1) → [1,2)
    a.push(e::movz64(R64::X9, 1022, 0));
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9)); // −1022
    a.push(e::cmp_reg64(R64::X19, R64::X9));
    a.bcond(C64::Ge, L_TL_FB_EXPCHK);
    a.push(e::sub_reg64(R64::X20, R64::X9, R64::X19)); // n = −1022 − exp
    a.push(e::sub_reg64(R64::X20, R64::Zr, R64::X20));
    a.push(e::mov_reg64(R64::X19, R64::X9)); // exp = −1022（先记：x9 亦被 SHIFT 踩）
    a.bl(L_TL_SHIFT); // 次正规：右移到最小正规指数
    a.place(L_TL_FB_EXPCHK);
    a.push(e::add_imm64(R64::X9, R64::X19, 1023, false));
    a.push(e::cmp_imm64(R64::X9, 2047));
    a.bcond(C64::Cs, L_TN_OVF);
    a.push(e::movz64(R64::X20, 53, 0));
    a.bl(L_TL_SHIFT); // 取 1+52 位
    // RoundedInteger：整数部逐位累加，再按 cut=dp 半偶舍入
    a.push(e::cmp_imm64(R64::X24, 20));
    a.bcond(C64::Gt, L_TN_UNSUP); // 结构上界（shift(53) 后 dp ≤ 16）
    a.push(e::movz64(R64::X14, 0, 0)); // n
    a.push(e::movz64(R64::X13, 0, 0)); // i
    a.push(e::movz64(R64::X9, 10, 0));
    a.place(L_TL_RI_L1);
    a.push(e::cmp_reg64(R64::X13, R64::X24));
    a.bcond(C64::Ge, L_TL_RI_L2);
    a.push(e::cmp_reg64(R64::X13, R64::X23));
    a.bcond(C64::Cs, L_TL_RI_L2);
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X13));
    a.push(e::ldrb32(R64::X11, R64::X10, 0));
    a.push(e::madd64(R64::X14, R64::X14, R64::X9, R64::X11));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_TL_RI_L1);
    a.place(L_TL_RI_L2);
    a.push(e::cmp_reg64(R64::X13, R64::X24));
    a.bcond(C64::Ge, L_TL_RI_RUP);
    a.push(e::mul64(R64::X14, R64::X14, R64::X9)); // 不足位补零
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_TL_RI_L2);
    a.place(L_TL_RI_RUP);
    a.push(e::cmp_imm64(R64::X24, 0));
    a.bcond(C64::Lt, L_TL_RI_DONE);
    a.push(e::cmp_reg64(R64::X24, R64::X23));
    a.bcond(C64::Cs, L_TL_RI_DONE);
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X24));
    a.push(e::ldrb32(R64::X11, R64::X10, 0)); // d[cut]
    a.push(e::cmp_imm64(R64::X11, 5));
    a.bcond(C64::Ne, L_TL_RI_GE5);
    a.push(e::add_imm64(R64::X10, R64::X24, 1, false));
    a.push(e::cmp_reg64(R64::X10, R64::X23));
    a.bcond(C64::Ne, L_TL_RI_UP); // 5 后还有数字 ⇒ 大于半程
    a.cbnz(R64::X25, L_TL_RI_UP); // 恰半程但有截断粘位 ⇒ 真值更高
    a.cbz(R64::X24, L_TL_RI_DONE); // cut=0 无前位 ⇒ 视为偶
    a.push(e::sub_imm64(R64::X10, R64::X24, 1, false));
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X10));
    a.push(e::ldrb32(R64::X11, R64::X10, 0));
    a.push(e::ubfx64(R64::X11, R64::X11, 0, 1));
    a.cbz(R64::X11, L_TL_RI_DONE); // 前位偶 ⇒ 舍去
    a.place(L_TL_RI_UP);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.b(L_TL_RI_DONE);
    a.place(L_TL_RI_GE5);
    a.push(e::cmp_imm64(R64::X11, 5));
    a.bcond(C64::Cc, L_TL_RI_DONE);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.place(L_TL_RI_DONE);
    // 舍入进位到 2^53 ⇒ 右移一位、exp++
    load_addr(&mut a, R64::X9, 1u64 << 53);
    a.push(e::cmp_reg64(R64::X14, R64::X9));
    a.bcond(C64::Ne, L_TL_FB_DEN);
    a.push(e::lsr64(R64::X14, R64::X14, 1));
    a.push(e::add_imm64(R64::X19, R64::X19, 1, false));
    a.push(e::add_imm64(R64::X9, R64::X19, 1023, false));
    a.push(e::cmp_imm64(R64::X9, 2047));
    a.bcond(C64::Cs, L_TN_OVF);
    a.place(L_TL_FB_DEN);
    a.push(e::ubfx64(R64::X9, R64::X14, 52, 1));
    a.cbnz(R64::X9, L_TL_FB_BITS);
    a.push(e::movz64(R64::X9, 1023, 0));
    a.push(e::sub_reg64(R64::X19, R64::Zr, R64::X9)); // 次正规 ⇒ 指数场 0
    a.place(L_TL_FB_BITS);
    load_addr(&mut a, R64::X9, !(1u64 << 52));
    a.push(e::and_reg64(R64::X14, R64::X14, R64::X9));
    a.push(e::add_imm64(R64::X9, R64::X19, 1023, false));
    a.push(e::lsl64(R64::X9, R64::X9, 52));
    a.push(e::orr_reg64(R64::X14, R64::X14, R64::X9));
    a.cbz(R64::X26, L_TL_FB_RET);
    load_addr(&mut a, R64::X9, 0x8000_0000_0000_0000);
    a.push(e::eor_reg64(R64::X14, R64::X14, R64::X9));
    a.place(L_TL_FB_RET);
    a.push(e::mov_reg64(R64::X1, R64::X14));
    a.push(e::movz64(R64::X0, 2, 0));
    a.b(L_TN_RET);
    // —— trim：去尾零；nd=0 ⇒ dp=0。尾分支复用（调用者 x30 即返回址，不再 bl）——
    a.place(L_TL_TRIM);
    a.cbz(R64::X23, L_TL_TRIMZ);
    a.push(e::sub_imm64(R64::X10, R64::X23, 1, false));
    a.push(e::add_reg64(R64::X11, R64::X22, R64::X10));
    a.push(e::ldrb32(R64::X11, R64::X11, 0));
    a.cbnz(R64::X11, L_TL_TRIMD);
    a.push(e::mov_reg64(R64::X23, R64::X10));
    a.b(L_TL_TRIM);
    a.place(L_TL_TRIMZ);
    a.push(e::movz64(R64::X24, 0, 0));
    a.place(L_TL_TRIMD);
    a.push(e::ret());
    // —— Shift(x20 有符号)：|k|>27 分块（2^27·10 < 2^34，u64 绰绰）；余量存自身帧 ——
    a.place(L_TL_SHIFT);
    a.push(e::stp64(R64::X29, R64::X30, R64::Sp, -32, PairMode::Pre));
    a.push(e::str64(R64::X20, R64::Sp, 16));
    a.cbz(R64::X23, L_TL_SH_END); // nd=0 ⇒ 零，不动
    a.place(L_TL_SH_LOOP);
    a.push(e::ldr64(R64::X20, R64::Sp, 16));
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Eq, L_TL_SH_END);
    a.bcond(C64::Lt, L_TL_SH_R);
    a.push(e::cmp_imm64(R64::X20, 27));
    a.bcond(C64::Ls, L_TL_SH_L1);
    a.push(e::movz64(R64::X9, 27, 0));
    a.push(e::str64(R64::X9, R64::Sp, 24));
    a.push(e::sub_reg64(R64::X9, R64::X20, R64::X9));
    a.push(e::str64(R64::X9, R64::Sp, 16));
    a.b(L_TL_SH_CALL_L);
    a.place(L_TL_SH_L1);
    a.push(e::str64(R64::X20, R64::Sp, 24));
    a.push(e::str64(R64::Zr, R64::Sp, 16));
    a.place(L_TL_SH_CALL_L);
    a.push(e::ldr64(R64::X20, R64::Sp, 24));
    a.bl(L_TL_LSHIFT);
    a.b(L_TL_SH_LOOP);
    a.place(L_TL_SH_R);
    a.push(e::sub_reg64(R64::X20, R64::Zr, R64::X20)); // k = −k
    a.push(e::cmp_imm64(R64::X20, 27));
    a.bcond(C64::Ls, L_TL_SH_R1);
    a.push(e::movz64(R64::X9, 27, 0));
    a.push(e::str64(R64::X9, R64::Sp, 24));
    a.push(e::ldr64(R64::X10, R64::Sp, 16));
    a.push(e::add_imm64(R64::X10, R64::X10, 27, false));
    a.push(e::str64(R64::X10, R64::Sp, 16));
    a.b(L_TL_SH_CALL_R);
    a.place(L_TL_SH_R1);
    a.push(e::str64(R64::X20, R64::Sp, 24));
    a.push(e::str64(R64::Zr, R64::Sp, 16));
    a.place(L_TL_SH_CALL_R);
    a.push(e::ldr64(R64::X20, R64::Sp, 24));
    a.bl(L_TL_RSHIFT);
    a.b(L_TL_SH_LOOP);
    a.place(L_TL_SH_END);
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 32, PairMode::Post));
    a.push(e::ret());
    // —— leftShift(x20=k≤27)：乘 2^k；积右对齐写入另一区，base 指向真实起点（零拷贝）——
    a.place(L_TL_LSHIFT);
    a.push(e::movz64(R64::X15, 1, 0));
    a.push(e::lslv64(R64::X15, R64::X15, R64::X20)); // mul = 1<<k
    a.push(e::movz64(R64::X14, 0, 0)); // carry
    a.push(e::sub_imm64(R64::X13, R64::X23, 1, false)); // r = nd−1
    a.push(e::movz64(R64::X12, 831, 0)); // w = 831（区尾；832 B 区容得下 800+9 位积）
    a.push(e::cmp_reg64(R64::X22, R64::X28));
    a.push(e::cset64(R64::X16, C64::Cc)); // base 在 buf0？
    a.push(e::sub_reg64(R64::X17, R64::X28, R64::X27)); // 832
    a.push(e::mul64(R64::X17, R64::X17, R64::X16));
    a.push(e::add_reg64(R64::X17, R64::X27, R64::X17)); // other
    a.push(e::movz64(R64::X9, 10, 0));
    a.place(L_TL_LS_LOOP);
    a.push(e::cmp_imm64(R64::X13, 0));
    a.bcond(C64::Lt, L_TL_LS_EXTRA);
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X13));
    a.push(e::ldrb32(R64::X11, R64::X10, 0));
    a.push(e::madd64(R64::X10, R64::X11, R64::X15, R64::X14)); // n = d·mul + carry
    a.push(e::udiv64(R64::X11, R64::X10, R64::X9)); // quo = n/10
    a.push(e::msub64(R64::X10, R64::X11, R64::X9, R64::X10)); // rem = n − 10·quo
    a.push(e::cmp_imm64(R64::X12, 0));
    a.bcond(C64::Lt, L_TL_LS_DROP);
    a.push(e::add_reg64(R64::X16, R64::X17, R64::X12));
    a.push(e::strb32(R64::X10, R64::X16, 0));
    a.b(L_TL_LS_NEXT);
    a.place(L_TL_LS_DROP);
    a.cbz(R64::X10, L_TL_LS_NEXT);
    a.push(e::movz64(R64::X25, 1, 0)); // 越界且非零 ⇒ 粘位
    a.place(L_TL_LS_NEXT);
    a.push(e::sub_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::mov_reg64(R64::X14, R64::X11)); // carry = quo
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_TL_LS_LOOP);
    a.place(L_TL_LS_EXTRA);
    a.cbz(R64::X14, L_TL_LS_DONE);
    a.push(e::udiv64(R64::X11, R64::X14, R64::X9));
    a.push(e::msub64(R64::X10, R64::X11, R64::X9, R64::X14));
    a.push(e::cmp_imm64(R64::X12, 0));
    a.bcond(C64::Lt, L_TL_LS_DROP2);
    a.push(e::add_reg64(R64::X16, R64::X17, R64::X12));
    a.push(e::strb32(R64::X10, R64::X16, 0));
    a.b(L_TL_LS_NEXT2);
    a.place(L_TL_LS_DROP2);
    a.cbz(R64::X10, L_TL_LS_NEXT2);
    a.push(e::movz64(R64::X25, 1, 0));
    a.place(L_TL_LS_NEXT2);
    a.push(e::sub_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::mov_reg64(R64::X14, R64::X11));
    a.b(L_TL_LS_EXTRA);
    a.place(L_TL_LS_DONE);
    a.push(e::movz64(R64::X9, 831, 0));
    a.push(e::sub_reg64(R64::X9, R64::X9, R64::X12)); // len = 831 − w（真实位数）
    a.push(e::sub_reg64(R64::X10, R64::X9, R64::X23));
    a.push(e::add_reg64(R64::X24, R64::X24, R64::X10)); // dp += len − nd（**截断前**）
    a.push(e::movz64(R64::X10, 832, 0));
    a.push(e::sub_reg64(R64::X10, R64::X10, R64::X9)); // 832 − len
    a.push(e::add_reg64(R64::X22, R64::X17, R64::X10)); // base = 积的最高位（零拷贝）
    a.push(e::movz64(R64::X10, 800, 0));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ls, L_TL_LS_ND); // len ≤ 800 ⇒ 无截断
    // len > 800：保**高** 800 位（Go 丢低位同律），丢掉的低位有非零即粘位。
    // 右对齐写满 832 B 区正是为此——若只写 800 B 区，越界的会是高位，值就废了。
    a.push(e::add_imm64(R64::X12, R64::X17, 832, false)); // end = other + 832
    a.push(e::add_reg64(R64::X11, R64::X22, R64::X10)); // j = base + 800
    a.place(L_TL_LS_TAIL);
    a.push(e::cmp_reg64(R64::X11, R64::X12));
    a.bcond(C64::Cs, L_TL_LS_ND);
    a.push(e::ldrb32(R64::X13, R64::X11, 0));
    a.cbnz(R64::X13, L_TL_LS_TSET);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.b(L_TL_LS_TAIL);
    a.place(L_TL_LS_TSET);
    a.push(e::movz64(R64::X25, 1, 0));
    a.place(L_TL_LS_ND);
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Ls, L_TL_LS_ND2);
    a.push(e::mov_reg64(R64::X9, R64::X10)); // nd 封顶 800
    a.place(L_TL_LS_ND2);
    a.push(e::mov_reg64(R64::X23, R64::X9));
    a.b(L_TL_TRIM);
    // —— rightShift(x20=k≤27)：十进制长除；就地写（w 恒落后 r，Go 同律）——
    a.place(L_TL_RSHIFT);
    a.push(e::cmp_reg64(R64::X22, R64::X28));
    a.push(e::cset64(R64::X16, C64::Cc));
    a.push(e::sub_reg64(R64::X17, R64::X28, R64::X27));
    a.push(e::mul64(R64::X17, R64::X17, R64::X16));
    a.push(e::sub_reg64(R64::X17, R64::X28, R64::X17)); // region = base 所在区首
    a.push(e::movz64(R64::X13, 0, 0)); // r
    a.push(e::movz64(R64::X12, 0, 0)); // w
    a.push(e::movz64(R64::X14, 0, 0)); // n
    a.push(e::movz64(R64::X15, 1, 0));
    a.push(e::lslv64(R64::X15, R64::X15, R64::X20));
    a.push(e::sub_imm64(R64::X15, R64::X15, 1, false)); // mask = (1<<k)−1
    a.push(e::movz64(R64::X9, 10, 0));
    a.place(L_TL_RS_L1);
    a.push(e::lsrv64(R64::X10, R64::X14, R64::X20));
    a.cbnz(R64::X10, L_TL_RS_L1D); // 吃够前导位使 n>>k ≠ 0
    a.push(e::cmp_reg64(R64::X13, R64::X23));
    a.bcond(C64::Cs, L_TL_RS_L1E);
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X13));
    a.push(e::ldrb32(R64::X11, R64::X10, 0));
    a.push(e::madd64(R64::X14, R64::X14, R64::X9, R64::X11));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_TL_RS_L1);
    a.place(L_TL_RS_L1E);
    a.cbnz(R64::X14, L_TL_RS_L1P);
    a.push(e::movz64(R64::X23, 0, 0)); // 全零
    a.push(e::mov_reg64(R64::X22, R64::X17));
    a.b(L_TL_TRIM);
    a.place(L_TL_RS_L1P);
    a.push(e::lsrv64(R64::X10, R64::X14, R64::X20));
    a.cbnz(R64::X10, L_TL_RS_L1D);
    a.push(e::mul64(R64::X14, R64::X14, R64::X9)); // 数字用尽 ⇒ 尾部补零
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_TL_RS_L1P);
    a.place(L_TL_RS_L1D);
    a.push(e::sub_imm64(R64::X10, R64::X13, 1, false));
    a.push(e::sub_reg64(R64::X24, R64::X24, R64::X10)); // dp −= r−1
    a.place(L_TL_RS_L2);
    a.push(e::cmp_reg64(R64::X13, R64::X23));
    a.bcond(C64::Cs, L_TL_RS_L3);
    a.push(e::lsrv64(R64::X10, R64::X14, R64::X20)); // dig = n>>k（<10）
    a.push(e::and_reg64(R64::X14, R64::X14, R64::X15));
    a.push(e::add_reg64(R64::X11, R64::X17, R64::X12));
    a.push(e::strb32(R64::X10, R64::X11, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::add_reg64(R64::X11, R64::X22, R64::X13));
    a.push(e::ldrb32(R64::X16, R64::X11, 0));
    a.push(e::madd64(R64::X14, R64::X14, R64::X9, R64::X16));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_TL_RS_L2);
    a.place(L_TL_RS_L3);
    a.cbz(R64::X14, L_TL_RS_DONE);
    a.push(e::lsrv64(R64::X10, R64::X14, R64::X20));
    a.push(e::and_reg64(R64::X14, R64::X14, R64::X15));
    a.push(e::cmp_imm64(R64::X12, 800));
    a.bcond(C64::Cs, L_TL_RS_DROP);
    a.push(e::add_reg64(R64::X11, R64::X17, R64::X12));
    a.push(e::strb32(R64::X10, R64::X11, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.b(L_TL_RS_MUL);
    a.place(L_TL_RS_DROP);
    a.cbz(R64::X10, L_TL_RS_MUL);
    a.push(e::movz64(R64::X25, 1, 0));
    a.place(L_TL_RS_MUL);
    a.push(e::mul64(R64::X14, R64::X14, R64::X9));
    a.b(L_TL_RS_L3);
    a.place(L_TL_RS_DONE);
    a.push(e::mov_reg64(R64::X23, R64::X12));
    a.push(e::mov_reg64(R64::X22, R64::X17));
    a.b(L_TL_TRIM);
    a.place(L_TN_RET);
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 96, PairMode::Post));
    a.push(e::ret());
    // —— 字符（D057 分层：码点→单字符；0..=0x10FFFF 且非代理区）——
    // 1–4 字节 UTF-8 编码；字节写走 strb32（低 8 位截断）；x19=码点保活跨 strnew。
    a.place(L_BU_CH);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_CH_1);
    a.load_static(R64::X0, SY_CH_ARGC);
    a.push(e::movz64(R64::X1, MSG_CH_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_CH_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_CH_INT);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_CH_BIG);
    a.load_static(R64::X0, SY_CH_INT);
    a.push(e::movz64(R64::X1, MSG_CH_INT.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_CH_INT);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // 码点
    a.b(L_CH_RNG);
    a.place(L_CH_BIG);
    a.push(e::ldr64(R64::X0, R64::X2, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_CH_BIGBAD);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_CH_RNG);
    a.place(L_CH_BIGBAD);
    a.load_static(R64::X0, SY_CH_BIG);
    a.push(e::movz64(R64::X1, MSG_CH_BIG.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_CH_RNG);
    a.push(e::cmp_imm64(R64::X19, 0));
    a.bcond(C64::Ge, L_CH_A);
    a.load_static(R64::X0, SY_CH_RANGE);
    a.push(e::movz64(R64::X1, MSG_CH_RANGE.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_CH_A);
    load_addr(&mut a, R64::X9, 0x10FFFF);
    a.push(e::cmp_reg64(R64::X19, R64::X9));
    a.bcond(C64::Ls, L_CH_B);
    a.load_static(R64::X0, SY_CH_RANGE);
    a.push(e::movz64(R64::X1, MSG_CH_RANGE.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_CH_B);
    load_addr(&mut a, R64::X9, 0xD800);
    a.push(e::cmp_reg64(R64::X19, R64::X9));
    a.bcond(C64::Lt, L_CH_V);
    load_addr(&mut a, R64::X9, 0xDFFF);
    a.push(e::cmp_reg64(R64::X19, R64::X9));
    a.bcond(C64::Gt, L_CH_V);
    a.load_static(R64::X0, SY_CH_RANGE); // UTF-16 代理区
    a.push(e::movz64(R64::X1, MSG_CH_RANGE.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_CH_V);
    a.push(e::cmp_imm64(R64::X19, 0x80));
    a.bcond(C64::Lt, L_CH_L1);
    a.push(e::cmp_imm64(R64::X19, 0x800));
    a.bcond(C64::Lt, L_CH_L2);
    load_addr(&mut a, R64::X9, 0x10000);
    a.push(e::cmp_reg64(R64::X19, R64::X9));
    a.bcond(C64::Lt, L_CH_L3);
    a.b(L_CH_L4);
    a.place(L_CH_L1);
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_STRNEW);
    a.push(e::strb32(R64::X19, R64::X0, 0));
    a.b(L_CH_RET);
    a.place(L_CH_L2);
    a.push(e::movz64(R64::X0, 2, 0));
    a.bl(L_STRNEW);
    a.push(e::lsr64(R64::X9, R64::X19, 6));
    a.push(e::movz64(R64::X10, 0xC0, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 0));
    a.push(e::ubfx64(R64::X9, R64::X19, 0, 6));
    a.push(e::movz64(R64::X10, 0x80, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 1));
    a.b(L_CH_RET);
    a.place(L_CH_L3);
    a.push(e::movz64(R64::X0, 3, 0));
    a.bl(L_STRNEW);
    a.push(e::lsr64(R64::X9, R64::X19, 12));
    a.push(e::movz64(R64::X10, 0xE0, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 0));
    a.push(e::lsr64(R64::X9, R64::X19, 6));
    a.push(e::ubfx64(R64::X9, R64::X9, 0, 6));
    a.push(e::movz64(R64::X10, 0x80, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 1));
    a.push(e::ubfx64(R64::X9, R64::X19, 0, 6));
    a.push(e::movz64(R64::X10, 0x80, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 2));
    a.b(L_CH_RET);
    a.place(L_CH_L4);
    a.push(e::movz64(R64::X0, 4, 0));
    a.bl(L_STRNEW);
    a.push(e::lsr64(R64::X9, R64::X19, 18));
    a.push(e::movz64(R64::X10, 0xF0, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 0));
    a.push(e::lsr64(R64::X9, R64::X19, 12));
    a.push(e::ubfx64(R64::X9, R64::X9, 0, 6));
    a.push(e::movz64(R64::X10, 0x80, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 1));
    a.push(e::lsr64(R64::X9, R64::X19, 6));
    a.push(e::ubfx64(R64::X9, R64::X9, 0, 6));
    a.push(e::movz64(R64::X10, 0x80, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 2));
    a.push(e::ubfx64(R64::X9, R64::X19, 0, 6));
    a.push(e::movz64(R64::X10, 0x80, 0));
    a.push(e::orr_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::strb32(R64::X9, R64::X0, 3));
    a.b(L_CH_RET);
    a.place(L_CH_RET);
    a.push(e::sub_imm64(R64::X1, R64::X0, 16, false)); // bytes 指针 → StrObj*
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    // —— 转码（D072：单字符文字→码点；与 字符 互逆）——
    // 字节长即字符长（1–4），逐档校验续位前缀（0b10）——非单字符/非法一律 die。
    a.place(L_BU_OD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_OD_1);
    a.load_static(R64::X0, SY_OD_ARGC);
    a.push(e::movz64(R64::X1, MSG_OD_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_OD_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_OD_2);
    a.load_static(R64::X0, SY_OD_STR);
    a.push(e::movz64(R64::X1, MSG_OD_STR.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_OD_2);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // 字节长
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // 字节基址
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Eq, L_OD_BAD);
    a.push(e::ldrb32(R64::X22, R64::X21, 0)); // 首字节
    a.push(e::cmp_imm64(R64::X22, 0x80));
    a.bcond(C64::Lt, L_OD_ONE_B);
    a.push(e::cmp_imm64(R64::X22, 0xC0));
    a.bcond(C64::Lt, L_OD_BAD); // 0x80..0xBF 悬空续位
    a.push(e::cmp_imm64(R64::X22, 0xE0));
    a.bcond(C64::Lt, L_OD_TWO);
    a.push(e::cmp_imm64(R64::X22, 0xF0));
    a.bcond(C64::Lt, L_OD_THREE);
    a.b(L_OD_FOUR);
    a.place(L_OD_ONE_B);
    a.push(e::cmp_imm64(R64::X20, 1));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.b(L_OD_OK);
    a.place(L_OD_TWO);
    a.push(e::cmp_imm64(R64::X20, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ldrb32(R64::X23, R64::X21, 1));
    a.push(e::ubfx64(R64::X24, R64::X23, 6, 2));
    a.push(e::cmp_imm64(R64::X24, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ubfx64(R64::X0, R64::X22, 0, 5));
    a.push(e::lsl64(R64::X0, R64::X0, 6));
    a.push(e::ubfx64(R64::X24, R64::X23, 0, 6));
    a.push(e::orr_reg64(R64::X0, R64::X0, R64::X24));
    a.b(L_OD_OK);
    a.place(L_OD_THREE);
    a.push(e::cmp_imm64(R64::X20, 3));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ldrb32(R64::X23, R64::X21, 1));
    a.push(e::ldrb32(R64::X24, R64::X21, 2));
    a.push(e::ubfx64(R64::X25, R64::X23, 6, 2));
    a.push(e::cmp_imm64(R64::X25, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ubfx64(R64::X25, R64::X24, 6, 2));
    a.push(e::cmp_imm64(R64::X25, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ubfx64(R64::X0, R64::X22, 0, 4));
    a.push(e::lsl64(R64::X0, R64::X0, 12));
    a.push(e::ubfx64(R64::X25, R64::X23, 0, 6));
    a.push(e::lsl64(R64::X25, R64::X25, 6));
    a.push(e::orr_reg64(R64::X0, R64::X0, R64::X25));
    a.push(e::ubfx64(R64::X25, R64::X24, 0, 6));
    a.push(e::orr_reg64(R64::X0, R64::X0, R64::X25));
    a.b(L_OD_OK);
    a.place(L_OD_FOUR);
    a.push(e::cmp_imm64(R64::X20, 4));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ldrb32(R64::X23, R64::X21, 1));
    a.push(e::ldrb32(R64::X24, R64::X21, 2));
    a.push(e::ldrb32(R64::X25, R64::X21, 3));
    a.push(e::ubfx64(R64::X26, R64::X23, 6, 2));
    a.push(e::cmp_imm64(R64::X26, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ubfx64(R64::X26, R64::X24, 6, 2));
    a.push(e::cmp_imm64(R64::X26, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ubfx64(R64::X26, R64::X25, 6, 2));
    a.push(e::cmp_imm64(R64::X26, 2));
    a.bcond(C64::Ne, L_OD_BAD);
    a.push(e::ubfx64(R64::X0, R64::X22, 0, 3));
    a.push(e::lsl64(R64::X0, R64::X0, 18));
    a.push(e::ubfx64(R64::X26, R64::X23, 0, 6));
    a.push(e::lsl64(R64::X26, R64::X26, 12));
    a.push(e::orr_reg64(R64::X0, R64::X0, R64::X26));
    a.push(e::ubfx64(R64::X26, R64::X24, 0, 6));
    a.push(e::lsl64(R64::X26, R64::X26, 6));
    a.push(e::orr_reg64(R64::X0, R64::X0, R64::X26));
    a.push(e::ubfx64(R64::X26, R64::X25, 0, 6));
    a.push(e::orr_reg64(R64::X0, R64::X0, R64::X26));
    a.b(L_OD_OK);
    a.place(L_OD_BAD);
    a.load_static(R64::X0, SY_OD_ONE);
    a.push(e::movz64(R64::X1, MSG_OD_ONE.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_OD_OK);
    a.push(e::mov_reg64(R64::X1, R64::X0)); // 码点即 pay
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // —— 段（id 4）：码点含两端切片；D119 空区间律（a==b+1 → 空文字直通）；
    //      越界 → rt_die_seg 动态拼装（x86 bu_seg 同锚）----
    a.place(L_BU_SEG);
    a.push(e::cmp_imm64(R64::X1, 3));
    a.bcond(C64::Eq, L_SG_3);
    die_s(&mut a, SY_SEG_ARGC, MSG_SEG_ARGC.len());
    a.place(L_SG_3);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_SG_A);
    die_t(&mut a, SY_SEG_TYPE, MSG_SEG_TYPE.len(), R64::X9);
    a.place(L_SG_A); // 起：args[1]
    a.push(e::sub_imm64(R64::X21, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X21, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SG_AI);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SG_ACV);
    die_s(&mut a, SY_SEG_IDX, MSG_SEG_IDX.len());
    a.place(L_SG_AI);
    a.push(e::ldr64(R64::X19, R64::X21, 8));
    a.b(L_SG_B);
    a.place(L_SG_ACV);
    a.push(e::ldr64(R64::X0, R64::X21, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SG_ABAD);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_SG_B);
    a.place(L_SG_ABAD);
    die_s(&mut a, SY_SEG_BIG, MSG_SEG_BIG.len());
    a.place(L_SG_B); // 止：args[2]
    a.push(e::sub_imm64(R64::X22, R64::X2, 32, false));
    a.push(e::ldr64(R64::X9, R64::X22, 0));
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SG_BI);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SG_BCV);
    die_s(&mut a, SY_SEG_IDX, MSG_SEG_IDX.len());
    a.place(L_SG_BI);
    a.push(e::ldr64(R64::X20, R64::X22, 8));
    a.b(L_SG_CHK);
    a.place(L_SG_BCV);
    a.push(e::ldr64(R64::X0, R64::X22, 8));
    a.bl(L_TO_I64);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SG_BAD);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_SG_CHK);
    a.place(L_SG_BAD);
    die_s(&mut a, SY_SEG_BIG, MSG_SEG_BIG.len());
    a.place(L_SG_CHK);
    a.push(e::ldr64(R64::X21, R64::X2, 8)); // StrObj*
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_CPCOUNT);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // n
    a.push(e::cmp_imm64(R64::X19, 0));
    a.bcond(C64::Lt, L_SG_OOB);
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Lt, L_SG_OOB);
    a.push(e::cmp_reg64(R64::X20, R64::X22));
    a.bcond(C64::Lt, L_SG_C2); // b < n（b==n 亦越界——S2 首跑擒获）
    a.b(L_SG_OOB);
    a.place(L_SG_C2);
    a.push(e::cmp_reg64(R64::X19, R64::X22));
    a.bcond(C64::Le, L_SG_C3); // a ≤ n
    a.b(L_SG_OOB);
    a.place(L_SG_C3);
    a.push(e::sub_imm64(R64::X9, R64::X19, 1, false));
    a.push(e::cmp_reg64(R64::X9, R64::X20));
    a.bcond(C64::Eq, L_SG_EMPTY); // a == b+1 → 空区间
    a.bcond(C64::Gt, L_SG_OOB);
    a.push(e::add_imm64(R64::X23, R64::X21, 16, false)); // p
    a.push(e::ldr64(R64::X24, R64::X21, 8)); // 剩余
    a.push(e::movz64(R64::X27, 0, 0)); // cp
    a.place(L_SG_LP);
    a.push(e::cmp_reg64(R64::X27, R64::X19));
    a.bcond(C64::Ne, L_SG_NOA);
    a.push(e::mov_reg64(R64::X25, R64::X23)); // start（步进前）
    a.place(L_SG_NOA);
    a.push(e::cmp_reg64(R64::X27, R64::X20));
    a.bcond(C64::Ne, L_SG_STEP);
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.bl(L_CPSTEP);
    a.push(e::mov_reg64(R64::X26, R64::X0)); // end
    a.b(L_SG_CUT);
    a.place(L_SG_STEP);
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.bl(L_CPSTEP);
    a.push(e::mov_reg64(R64::X23, R64::X0));
    a.push(e::mov_reg64(R64::X24, R64::X1));
    a.push(e::add_imm64(R64::X27, R64::X27, 1, false));
    a.b(L_SG_LP);
    a.place(L_SG_EMPTY);
    a.push(e::movz64(R64::X0, 0, 0));
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X1, R64::X0, 16, false));
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    a.place(L_SG_OOB);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_DIESEG);
    a.place(L_SG_CUT);
    a.push(e::sub_reg64(R64::X27, R64::X26, R64::X25)); // 字节长
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X28, R64::X0));
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X27));
    a.push(e::mov_reg64(R64::X0, R64::X28));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X28, 16, false));
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    // —— 含（id 5）：字典查键全量；数组臂＝逐元素 ops::eq（D397 起 L_VALEQ：x86
    //      rt_val_eq 同构——同类容器走 L_DEEQ 迭代机、余走 L_AE_SEQ 标量全族）----
    a.place(L_BU_HAS);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_HA_2);
    die_s(&mut a, SY_HAS_ARGC, MSG_HAS_ARGC.len());
    a.place(L_HA_2);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_HA);
    a.push(e::cmp_imm64(R64::X9, 8));
    a.bcond(C64::Eq, L_HD);
    die_t(&mut a, SY_HAS_TYPE, MSG_HAS_TYPE.len(), R64::X9);
    a.place(L_HD); // 字典：文字键线性扫
    a.push(e::sub_imm64(R64::X24, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X24, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_HD_LP);
    die_s(&mut a, SY_HAS_KEY, MSG_HAS_KEY.len());
    a.place(L_HD_LP);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // DictObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // len
    a.push(e::ldr64(R64::X21, R64::X19, 24)); // entries
    a.push(e::movz64(R64::X22, 0, 0)); // i
    a.place(L_HD_LP2);
    a.push(e::movz64(R64::X10, 24, 0)); // 常量重装（streq 踩 x10）
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Cs, L_H_FALSE);
    a.push(e::mul64(R64::X9, R64::X22, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X21));
    a.push(e::ldr64(R64::X0, R64::X9, 0)); // 键 StrObj*
    a.push(e::ldr64(R64::X1, R64::X24, 8));
    a.bl(L_STREQ);
    a.cbnz(R64::X0, L_H_TRUE);
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_HD_LP2);
    a.place(L_HA); // 数组：逐元素 ops::eq（D397：同类容器→迭代深相等、余→标量臂）
    a.push(e::sub_imm64(R64::X24, R64::X2, 16, false));
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // ArrObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // len
    a.push(e::ldr64(R64::X21, R64::X19, 24)); // elems
    a.push(e::movz64(R64::X22, 0, 0)); // i
    a.place(L_HA_LP);
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Cs, L_H_FALSE);
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X23, R64::X22, R64::X10));
    a.push(e::add_reg64(R64::X23, R64::X23, R64::X21)); // 元素 Val*
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.bl(L_VALEQ);
    a.cbnz(R64::X0, L_H_TRUE);
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_HA_LP);
    a.place(L_H_TRUE);
    a.push(e::movz64(R64::X0, 4, 0)); // TAG_BOOL
    a.push(e::movz64(R64::X1, 1, 0));
    a.b(L_BU_DONE);
    a.place(L_H_FALSE);
    a.push(e::movz64(R64::X0, 4, 0)); // TAG_BOOL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // —— 查找（id 20）：查找(串, 子串) → 码点下标／−1；空子串 → 0
    //      （x86 bu_fd 同锚：字节命中→命中前缀码点数）----
    a.place(L_BU_FD);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_FD_2);
    die_s(&mut a, SY_FD_ARGC, MSG_FD_ARGC.len());
    a.place(L_FD_2);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FD_3);
    die_t(&mut a, SY_FD_A, MSG_FD_A.len(), R64::X9);
    a.place(L_FD_3);
    a.push(e::sub_imm64(R64::X24, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X24, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FD_4);
    die_t(&mut a, SY_FD_B, MSG_FD_B.len(), R64::X9);
    a.place(L_FD_4);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // hay StrObj*
    a.push(e::ldr64(R64::X20, R64::X24, 8)); // ned StrObj*
    a.push(e::ldr64(R64::X9, R64::X20, 8));
    a.cbnz(R64::X9, L_FD_4B);
    a.push(e::movz64(R64::X0, 1, 0)); // 空子串 → 0
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    a.place(L_FD_4B);
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.push(e::add_imm64(R64::X2, R64::X20, 16, false));
    a.push(e::mov_reg64(R64::X3, R64::X9));
    a.push(e::movz64(R64::X4, 0, 0));
    a.bl(L_MEMFIND);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    a.cbz(R64::X10, L_FD_NF);
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::mov_reg64(R64::X1, R64::X9)); // 命中前字节前缀
    a.bl(L_CPCOUNTN);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    a.place(L_FD_NF);
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::sub_reg64(R64::X1, R64::Zr, R64::X1)); // −1
    a.b(L_BU_DONE);
    // —— 切分（id 21）：非重叠左扫；空段保留；不在 → [整串]；空分隔符 die
    //      （x86 bu_sp 同锚；rt_arr_new 契约＝src 降址，写排从顶向下）----
    a.place(L_BU_SP);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_SP_2);
    die_s(&mut a, SY_SP_ARGC, MSG_SP_ARGC.len());
    a.place(L_SP_2);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_SP_3);
    die_t(&mut a, SY_SP_A, MSG_SP_A.len(), R64::X9);
    a.place(L_SP_3);
    a.push(e::sub_imm64(R64::X24, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X24, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_SP_GO);
    die_t(&mut a, SY_SP_B, MSG_SP_B.len(), R64::X9);
    a.place(L_SP_GO);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // hay StrObj*
    a.push(e::ldr64(R64::X20, R64::X24, 8)); // ned StrObj*
    a.push(e::ldr64(R64::X9, R64::X20, 8));
    a.cbnz(R64::X9, L_SP_CTOP0);
    die_s(&mut a, SY_SP_EMPTY, MSG_SP_EMPTY.len());
    a.place(L_SP_CTOP0);
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // hay ptr
    a.push(e::ldr64(R64::X22, R64::X19, 8)); // hay len
    a.push(e::add_imm64(R64::X23, R64::X20, 16, false)); // ned ptr
    a.push(e::mov_reg64(R64::X24, R64::X9)); // ned len
    a.push(e::movz64(R64::X25, 0, 0)); // o
    a.push(e::movz64(R64::X26, 0, 0)); // cnt
    a.place(L_SP_CTOP); // 数段（非重叠左扫）
    a.push(e::add_reg64(R64::X0, R64::X21, R64::X25));
    a.push(e::sub_reg64(R64::X1, R64::X22, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X23));
    a.push(e::mov_reg64(R64::X3, R64::X24));
    a.push(e::movz64(R64::X4, 0, 0));
    a.bl(L_MEMFIND);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    a.cbz(R64::X10, L_SP_COUNTED);
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X9));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X24));
    a.b(L_SP_CTOP);
    a.place(L_SP_COUNTED);
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false)); // 段数
    a.push(e::mov_reg64(R64::X19, R64::X26));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X19, R64::X10));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X28, R64::X0)); // 写排块基
    a.push(e::movz64(R64::X10, 16, 0)); // 常量重装（bump 踩 x10——S1 首跑擒获）
    a.push(e::mul64(R64::X27, R64::X19, R64::X10));
    a.push(e::add_reg64(R64::X27, R64::X28, R64::X27)); // 写游标（降址）
    a.push(e::movz64(R64::X25, 0, 0)); // o 重置
    a.place(L_SP_FILL);
    a.push(e::add_reg64(R64::X0, R64::X21, R64::X25));
    a.push(e::sub_reg64(R64::X1, R64::X22, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X23));
    a.push(e::mov_reg64(R64::X3, R64::X24));
    a.push(e::movz64(R64::X4, 0, 0));
    a.bl(L_MEMFIND);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    a.cbz(R64::X10, L_SP_LAST);
    a.push(e::mov_reg64(R64::X26, R64::X9)); // 段长（x26 计数后空闲；跨 strnew/bump 保活）
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X27, R64::X27, 16, false));
    a.push(e::movz64(R64::X10, 3, 0));
    a.push(e::str64(R64::X10, R64::X27, 0)); // TAG_STR
    a.push(e::sub_imm64(R64::X12, R64::X0, 16, false));
    a.push(e::str64(R64::X12, R64::X27, 8)); // pay
    a.push(e::add_reg64(R64::X1, R64::X21, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X26));
    a.bl(L_MEMCPY); // x0＝bytes 恒在
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X26));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X24));
    a.b(L_SP_FILL);
    a.place(L_SP_LAST);
    a.push(e::sub_reg64(R64::X0, R64::X22, R64::X25)); // 末段长（可为 0）
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X27, R64::X27, 16, false));
    a.push(e::movz64(R64::X10, 3, 0));
    a.push(e::str64(R64::X10, R64::X27, 0));
    a.push(e::sub_imm64(R64::X12, R64::X0, 16, false));
    a.push(e::str64(R64::X12, R64::X27, 8));
    a.push(e::add_reg64(R64::X1, R64::X21, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X26));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X0, R64::X19)); // cnt
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X1, R64::X19, R64::X10));
    a.push(e::sub_imm64(R64::X1, R64::X1, 16, false)); // 首件槽（写排最高址）
    a.push(e::add_reg64(R64::X1, R64::X28, R64::X1));
    a.bl(L_ARRNEW);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 7, 0)); // TAG_ARR
    a.b(L_BU_DONE);
    // —— 替换（id 22）：全局左扫不重叠；旧空 die；L＝hlen−cnt×olen+cnt×rlen
    //      一次分配（x86 bu_rp 同锚）----
    a.place(L_BU_RP);
    a.push(e::cmp_imm64(R64::X1, 3));
    a.bcond(C64::Eq, L_RP_2);
    die_s(&mut a, SY_RP_ARGC, MSG_RP_ARGC.len());
    a.place(L_RP_2);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RP_3);
    die_t(&mut a, SY_RP_A, MSG_RP_A.len(), R64::X9);
    a.place(L_RP_3);
    a.push(e::sub_imm64(R64::X24, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X24, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RP_4);
    die_t(&mut a, SY_RP_B, MSG_RP_B.len(), R64::X9);
    a.place(L_RP_4);
    a.push(e::sub_imm64(R64::X25, R64::X2, 32, false));
    a.push(e::ldr64(R64::X9, R64::X25, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RP_GO);
    die_t(&mut a, SY_RP_C, MSG_RP_C.len(), R64::X9);
    a.place(L_RP_GO);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // hay obj
    a.push(e::ldr64(R64::X20, R64::X24, 8)); // old obj
    a.push(e::ldr64(R64::X9, R64::X25, 8)); // rep obj
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // hay ptr
    a.push(e::ldr64(R64::X22, R64::X19, 8)); // hay len
    a.push(e::add_imm64(R64::X23, R64::X20, 16, false)); // old ptr
    a.push(e::ldr64(R64::X24, R64::X20, 8)); // old len
    a.push(e::add_imm64(R64::X26, R64::X9, 16, false)); // rep ptr
    a.push(e::ldr64(R64::X25, R64::X9, 8)); // rep len
    a.cbnz(R64::X24, L_RP_CTOP0);
    die_s(&mut a, SY_RP_EMPTY, MSG_RP_EMPTY.len());
    a.place(L_RP_CTOP0);
    a.push(e::movz64(R64::X27, 0, 0)); // o
    a.push(e::movz64(R64::X28, 0, 0)); // cnt
    a.place(L_RP_CTOP);
    a.push(e::add_reg64(R64::X0, R64::X21, R64::X27));
    a.push(e::sub_reg64(R64::X1, R64::X22, R64::X27));
    a.push(e::mov_reg64(R64::X2, R64::X23));
    a.push(e::mov_reg64(R64::X3, R64::X24));
    a.push(e::movz64(R64::X4, 0, 0));
    a.bl(L_MEMFIND);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    a.cbz(R64::X10, L_RP_COUNTED);
    a.push(e::add_imm64(R64::X28, R64::X28, 1, false));
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X9));
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X24));
    a.b(L_RP_CTOP);
    a.place(L_RP_COUNTED);
    a.push(e::mul64(R64::X9, R64::X28, R64::X24)); // cnt×olen
    a.push(e::mul64(R64::X10, R64::X28, R64::X25)); // cnt×rlen
    a.push(e::sub_reg64(R64::X0, R64::X22, R64::X9));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X10));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0)); // 基址（hay obj 已死）
    a.push(e::mov_reg64(R64::X20, R64::X0)); // 出写游标
    a.push(e::movz64(R64::X27, 0, 0)); // o 重置
    a.place(L_RP_FILL);
    a.push(e::add_reg64(R64::X0, R64::X21, R64::X27));
    a.push(e::sub_reg64(R64::X1, R64::X22, R64::X27));
    a.push(e::mov_reg64(R64::X2, R64::X23));
    a.push(e::mov_reg64(R64::X3, R64::X24));
    a.push(e::movz64(R64::X4, 0, 0));
    a.bl(L_MEMFIND);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::add_imm64(R64::X10, R64::X9, 1, false));
    a.cbz(R64::X10, L_RP_LAST);
    a.push(e::mov_reg64(R64::X11, R64::X9)); // 段长（跨 memcpy 存活）
    a.push(e::add_reg64(R64::X1, R64::X21, R64::X27));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X20, R64::X20, R64::X11));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.push(e::mov_reg64(R64::X2, R64::X25));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X20, R64::X20, R64::X25));
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X11));
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X24));
    a.b(L_RP_FILL);
    a.place(L_RP_LAST);
    a.push(e::sub_reg64(R64::X0, R64::X22, R64::X27)); // 末段长（可为 0）
    a.push(e::mov_reg64(R64::X11, R64::X0));
    a.push(e::add_reg64(R64::X1, R64::X21, R64::X27));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X19, 16, false)); // 基址 → StrObj*（曾误用游标）
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    // —— 连接（id 39）：一遍量长（顺带验元素类型）、一遍拷贝（x86 bu_jn 同锚——
    //      与 切分/拆行 互逆，D066 接合律）；分隔项＝(i≠0)×seplen（零长 memcpy 免跳）----
    a.place(L_BU_JN);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_JN_2);
    die_s(&mut a, SY_JN_ARGC, MSG_JN_ARGC.len());
    a.place(L_JN_2);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 7));
    a.bcond(C64::Eq, L_JN_3);
    die_t(&mut a, SY_JN_A, MSG_JN_A.len(), R64::X9);
    a.place(L_JN_3);
    a.push(e::sub_imm64(R64::X24, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X24, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_JN_GO);
    die_t(&mut a, SY_JN_B, MSG_JN_B.len(), R64::X9);
    a.place(L_JN_GO);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // ArrObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // n
    a.push(e::ldr64(R64::X21, R64::X19, 24)); // elems
    a.push(e::ldr64(R64::X22, R64::X24, 8)); // sep StrObj*
    a.push(e::ldr64(R64::X23, R64::X22, 8)); // seplen
    a.push(e::add_imm64(R64::X24, R64::X22, 16, false)); // sepptr
    a.push(e::movz64(R64::X25, 0, 0)); // total
    a.push(e::movz64(R64::X26, 0, 0)); // i
    a.place(L_JN_CTOP); // ① 量长＋验元素
    a.push(e::cmp_reg64(R64::X26, R64::X20));
    a.bcond(C64::Cs, L_JN_MEASURED);
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X27, R64::X26, R64::X10));
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X21)); // 元素 Val*
    a.push(e::ldr64(R64::X9, R64::X27, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_JN_C3);
    die_t(&mut a, SY_JN_E, MSG_JN_E.len(), R64::X9);
    a.place(L_JN_C3);
    a.push(e::ldr64(R64::X9, R64::X27, 8));
    a.push(e::ldr64(R64::X9, R64::X9, 8));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X9));
    a.push(e::cmp_imm64(R64::X26, 0));
    a.push(e::cset64(R64::X10, C64::Ne));
    a.push(e::mul64(R64::X10, R64::X10, R64::X23));
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X10));
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.b(L_JN_CTOP);
    a.place(L_JN_MEASURED);
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X28, R64::X0)); // bytes 基
    a.push(e::mov_reg64(R64::X27, R64::X0)); // 游标
    a.push(e::movz64(R64::X26, 0, 0)); // i
    a.place(L_JN_FILL); // ② 拷贝
    a.push(e::cmp_reg64(R64::X26, R64::X20));
    a.bcond(C64::Cs, L_JN_DONE);
    a.push(e::cmp_imm64(R64::X26, 0));
    a.push(e::cset64(R64::X10, C64::Ne));
    a.push(e::mul64(R64::X10, R64::X10, R64::X23));
    a.push(e::mov_reg64(R64::X12, R64::X10)); // 分隔长（跨 memcpy 存活）
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.push(e::mov_reg64(R64::X2, R64::X12));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X12));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X9, R64::X26, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X21));
    a.push(e::ldr64(R64::X9, R64::X9, 8)); // StrObj*
    a.push(e::ldr64(R64::X11, R64::X9, 8)); // 元素长
    a.push(e::add_imm64(R64::X1, R64::X9, 16, false));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X11));
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.b(L_JN_FILL);
    a.place(L_JN_DONE);
    a.push(e::sub_imm64(R64::X1, R64::X28, 16, false));
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    // —— rt_isws：x0=字节 → x0=1 空白/0 非空白（五元 0x20/09/0A/0D/0C——
    //      VM trim_matches verbatim 同集〔取证档 §十一〕；叶函数）----
    a.place(L_ISWS);
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::cmp_imm64(R64::X0, 0x20));
    a.bcond(C64::Eq, L_IW1);
    a.push(e::cmp_imm64(R64::X0, 0x09));
    a.bcond(C64::Eq, L_IW1);
    a.push(e::cmp_imm64(R64::X0, 0x0A));
    a.bcond(C64::Eq, L_IW1);
    a.push(e::cmp_imm64(R64::X0, 0x0D));
    a.bcond(C64::Eq, L_IW1);
    a.push(e::cmp_imm64(R64::X0, 0x0C));
    a.bcond(C64::Eq, L_IW1);
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.push(e::ret());
    a.place(L_IW1);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    // —— 大写：ASCII a-z → A-Z（字节级；非字母原样——三路同判 §十一）----
    a.place(L_BU_UP);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_BU_UP1);
    a.load_static(R64::X0, SY_UP_ARGC);
    a.push(e::movz64(R64::X1, MSG_UP_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_UP1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_UP2_SKIP);
    a.load_static(R64::X0, SY_UP_A);
    a.push(e::movz64(R64::X1, MSG_UP_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_UP2_SKIP);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // 字节长
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW); // → x0 = 出 bytes
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 出写
    a.push(e::movz64(R64::X22, 0, 0)); // i
    a.place(L_BU_UPL);
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Cs, L_BU_UPD); // i ≥ len
    a.push(e::add_imm64(R64::X11, R64::X19, 16, false));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X22));
    a.push(e::ldrb32(R64::X12, R64::X11, 0)); // 字节
    a.push(e::cmp_imm64(R64::X12, 0x61));
    a.bcond(C64::Cc, L_BU_UPK); // < 'a'
    a.push(e::cmp_imm64(R64::X12, 0x7A));
    a.bcond(C64::Hi, L_BU_UPK); // > 'z'
    a.push(e::sub_imm64(R64::X12, R64::X12, 0x20, false));
    a.place(L_BU_UPK);
    a.push(e::add_reg64(R64::X13, R64::X21, R64::X22));
    a.push(e::strb32(R64::X12, R64::X13, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_BU_UPL);
    a.place(L_BU_UPD);
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.push(e::sub_imm64(R64::X1, R64::X21, 16, false)); // 出 StrObj*
    a.b(L_BU_DONE);
    // —— 小写：ASCII A-Z → a-z（镜像）----
    a.place(L_BU_LO);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_BU_LO1);
    a.load_static(R64::X0, SY_LO_ARGC);
    a.push(e::movz64(R64::X1, MSG_LO_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_LO1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_LO_SKIP);
    a.load_static(R64::X0, SY_LO_A);
    a.push(e::movz64(R64::X1, MSG_LO_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_LO_SKIP);
    a.push(e::ldr64(R64::X19, R64::X2, 8));
    a.push(e::ldr64(R64::X20, R64::X19, 8));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::movz64(R64::X22, 0, 0));
    a.place(L_BU_LOL);
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Cs, L_BU_LOD);
    a.push(e::add_imm64(R64::X11, R64::X19, 16, false));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X22));
    a.push(e::ldrb32(R64::X12, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X12, 0x41));
    a.bcond(C64::Cc, L_BU_LOK); // < 'A'
    a.push(e::cmp_imm64(R64::X12, 0x5A));
    a.bcond(C64::Hi, L_BU_LOK); // > 'Z'
    a.push(e::add_imm64(R64::X12, R64::X12, 0x20, false));
    a.place(L_BU_LOK);
    a.push(e::add_reg64(R64::X13, R64::X21, R64::X22));
    a.push(e::strb32(R64::X12, R64::X13, 0));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_BU_LOL);
    a.place(L_BU_LOD);
    a.push(e::movz64(R64::X0, 3, 0));
    a.push(e::sub_imm64(R64::X1, R64::X21, 16, false));
    a.b(L_BU_DONE);
    // —— 去空白：起前扫/止后扫 rt_isws 五元——结果中段拷新串（x86 bu_tm 同序；
    //      槽用寄存器——x86 [rbp−16/−24] 栈槽的寄存器替代：x20=bytes x21=len
    //      x22=起 x23=止）----
    a.place(L_BU_TM);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_BU_TM1);
    a.load_static(R64::X0, SY_TM_ARGC);
    a.push(e::movz64(R64::X1, MSG_TM_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_TM1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_TM2);
    a.load_static(R64::X0, SY_TM_A);
    a.push(e::movz64(R64::X1, MSG_TM_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_TM2);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::add_imm64(R64::X20, R64::X19, 16, false)); // bytes
    a.push(e::ldr64(R64::X21, R64::X19, 8)); // len
    a.push(e::movz64(R64::X22, 0, 0)); // 起
    a.place(L_BU_TMS);
    a.push(e::cmp_reg64(R64::X22, R64::X21));
    a.bcond(C64::Cs, L_BU_TME); // 起 ≥ len
    a.push(e::add_reg64(R64::X11, R64::X20, R64::X22));
    a.push(e::ldrb32(R64::X0, R64::X11, 0));
    a.bl(L_ISWS);
    a.cbz(R64::X0, L_BU_TME); // 非空白 → 止
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_BU_TMS);
    a.place(L_BU_TME);
    a.push(e::mov_reg64(R64::X23, R64::X21)); // 止（从尾回退）
    a.place(L_BU_TMW);
    a.push(e::cmp_reg64(R64::X23, R64::X22));
    a.bcond(C64::Ls, L_BU_TMB); // 止 ≤ 起
    a.push(e::add_reg64(R64::X11, R64::X20, R64::X23));
    a.push(e::sub_imm64(R64::X11, R64::X11, 1, false)); // [bytes+止−1]
    a.push(e::ldrb32(R64::X0, R64::X11, 0));
    a.bl(L_ISWS);
    a.cbz(R64::X0, L_BU_TMB); // 非空白 → 止
    a.push(e::sub_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_BU_TMW);
    a.place(L_BU_TMB);
    a.push(e::sub_reg64(R64::X0, R64::X23, R64::X22)); // 结果长
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0)); // 出 bytes
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.push(e::add_reg64(R64::X1, R64::X20, R64::X22)); // src = bytes+起
    a.push(e::sub_reg64(R64::X2, R64::X23, R64::X22)); // n = 止−起
    a.bl(L_MEMCPY);
    a.push(e::movz64(R64::X0, 3, 0));
    a.push(e::sub_imm64(R64::X1, R64::X24, 16, false));
    a.b(L_BU_DONE);
    // —— 开头是(串, 前缀) / 结尾是(串, 后缀) → 真假（字节 cmp；前缀 len>串 len
    //      → 假——x86 bu_sw/bu_ew 同序；args[1] 经 sub 基址−16 再读——A64 uimm
    //      禁负偏移）----
    a.place(L_BU_SW);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_BU_SW1);
    a.load_static(R64::X0, SY_SW_ARGC);
    a.push(e::movz64(R64::X1, MSG_SW_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_SW1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_SW2);
    a.load_static(R64::X0, SY_SW_A);
    a.push(e::movz64(R64::X1, MSG_SW_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_SW2);
    a.push(e::sub_imm64(R64::X11, R64::X2, 16, false)); // args[1] 槽
    a.push(e::ldr64(R64::X9, R64::X11, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_SW3);
    a.load_static(R64::X0, SY_SW_B);
    a.push(e::movz64(R64::X1, MSG_SW_B.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_SW3);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // 串 StrObj*
    a.push(e::add_imm64(R64::X20, R64::X19, 16, false)); // 串 bytes
    a.push(e::ldr64(R64::X21, R64::X19, 8)); // 串 len
    a.push(e::ldr64(R64::X22, R64::X11, 8)); // 前缀 StrObj*
    a.push(e::add_imm64(R64::X23, R64::X22, 16, false)); // 前缀 bytes
    a.push(e::ldr64(R64::X24, R64::X22, 8)); // 前缀 len
    a.push(e::cmp_reg64(R64::X24, R64::X21));
    a.bcond(C64::Hi, L_BU_SWF); // 前缀 len > 串 len → 假
    a.push(e::movz64(R64::X10, 0, 0)); // i
    a.place(L_BU_SWL);
    a.push(e::cmp_reg64(R64::X10, R64::X24));
    a.bcond(C64::Cs, L_BU_SWT); // i ≥ 前缀 len → 全中 → 真
    a.push(e::add_reg64(R64::X11, R64::X20, R64::X10));
    a.push(e::ldrb32(R64::X12, R64::X11, 0));
    a.push(e::add_reg64(R64::X13, R64::X23, R64::X10));
    a.push(e::ldrb32(R64::X14, R64::X13, 0));
    a.push(e::cmp_reg64(R64::X12, R64::X14));
    a.bcond(C64::Ne, L_BU_SWF);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_BU_SWL);
    a.place(L_BU_SWT);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0)); // TAG_BOOL
    a.b(L_BU_DONE);
    a.place(L_BU_SWF);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_BU_EW);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_BU_EW1);
    a.load_static(R64::X0, SY_EW_ARGC);
    a.push(e::movz64(R64::X1, MSG_EW_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_BU_EW1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_EW2);
    a.load_static(R64::X0, SY_EW_A);
    a.push(e::movz64(R64::X1, MSG_EW_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_EW2);
    a.push(e::sub_imm64(R64::X11, R64::X2, 16, false)); // args[1] 槽
    a.push(e::ldr64(R64::X9, R64::X11, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_BU_EW3);
    a.load_static(R64::X0, SY_EW_B);
    a.push(e::movz64(R64::X1, MSG_EW_B.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_BU_EW3);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // 串 StrObj*
    a.push(e::add_imm64(R64::X20, R64::X19, 16, false)); // 串 bytes
    a.push(e::ldr64(R64::X21, R64::X19, 8)); // 串 len
    a.push(e::ldr64(R64::X22, R64::X11, 8)); // 后缀 StrObj*
    a.push(e::add_imm64(R64::X23, R64::X22, 16, false)); // 后缀 bytes
    a.push(e::ldr64(R64::X24, R64::X22, 8)); // 后缀 len
    a.push(e::cmp_reg64(R64::X24, R64::X21));
    a.bcond(C64::Hi, L_BU_EWF); // 后缀 len > 串 len → 假
    a.push(e::movz64(R64::X10, 0, 0)); // i
    a.place(L_BU_EWL);
    a.push(e::cmp_reg64(R64::X10, R64::X24));
    a.bcond(C64::Cs, L_BU_EWT); // i ≥ 后缀 len → 全中 → 真
    a.push(e::add_reg64(R64::X11, R64::X21, R64::X10));
    a.push(e::sub_reg64(R64::X11, R64::X11, R64::X24)); // 串 idx = len−后缀len+i
    a.push(e::add_reg64(R64::X11, R64::X20, R64::X11));
    a.push(e::ldrb32(R64::X12, R64::X11, 0));
    a.push(e::add_reg64(R64::X13, R64::X23, R64::X10));
    a.push(e::ldrb32(R64::X14, R64::X13, 0));
    a.push(e::cmp_reg64(R64::X12, R64::X14));
    a.bcond(C64::Ne, L_BU_EWF);
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_BU_EWL);
    a.place(L_BU_EWT);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0)); // TAG_BOOL
    a.b(L_BU_DONE);
    a.place(L_BU_EWF);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    // —— 幕二续 F1：写文件（openat 0x241/0644 → write 环 → close；D091 全序）——
    a.place(L_FS_WF);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_FS_WF1);
    a.load_static(R64::X0, SY_WF_ARGC);
    a.push(e::movz64(R64::X1, MSG_WF_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_WF1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3)); // TAG_STR
    a.bcond(C64::Eq, L_FS_WF2);
    a.load_static(R64::X0, SY_WF_NAME);
    a.push(e::movz64(R64::X1, MSG_WF_NAME.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_WF2);
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0)); // args[1].tag（负偏移先算址）
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_WF3);
    a.load_static(R64::X0, SY_WF_CONT);
    a.push(e::movz64(R64::X1, MSG_WF_CONT.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_WF3);
    a.push(e::mov_reg64(R64::X24, R64::X2)); // args 基址（helper 不碰 x24）
    a.push(e::ldr64(R64::X19, R64::X24, 8)); // path StrObj*
    a.push(e::sub_imm64(R64::X28, R64::X24, 8, false));
    a.push(e::ldr64(R64::X28, R64::X28, 0)); // content StrObj*（x28 过 path helper 不丢）
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X25, R64::X0)); // path cstr
    a.push(e::ldr64(R64::X26, R64::X28, 8)); // content len
    a.push(e::add_imm64(R64::X27, R64::X28, 16, false)); // content bytes
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::movz64(R64::X1, 0x241, 0)); // O_WRONLY|O_CREAT|O_TRUNC
    a.push(e::movz64(R64::X2, 0x1A4, 0)); // 0644
    a.bl(L_FS_OPEN);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_WF_OPEN_OK);
    a.b(L_FS_WF_FAIL);
    a.place(L_FS_WF_OPEN_OK);
    a.push(e::mov_reg64(R64::X19, R64::X0)); // fd
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X27));
    a.push(e::mov_reg64(R64::X2, R64::X26));
    a.bl(L_FS_WRITE);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_WF_CLOSE);
    // 写失败：先 close 再 die（D098 fd 泄漏同判）
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_CLOSE);
    a.b(L_FS_WF_FAIL);
    a.place(L_FS_WF_CLOSE);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_CLOSE);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_WF_OK);
    a.place(L_FS_WF_FAIL);
    a.load_static(R64::X0, SY_WF_FAIL);
    a.push(e::movz64(R64::X1, MSG_WF_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_WF_OK);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 5, 0)); // TAG_NULL
    a.b(L_BU_DONE);
    // —— 删文件（unlinkat flags=0）——
    a.place(L_FS_DELF);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_DELF1);
    a.load_static(R64::X0, SY_DELF_ARGC);
    a.push(e::movz64(R64::X1, MSG_DELF_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_DELF1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_DELF2);
    a.load_static(R64::X0, SY_DELF_TYPE);
    a.push(e::movz64(R64::X1, MSG_DELF_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_DELF2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X19, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 0, 0));
    a.bl(L_FS_UNLINK);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_DELF_OK);
    a.place(L_FS_DELF_FAIL);
    a.load_static(R64::X0, SY_DELF_FAIL);
    a.push(e::movz64(R64::X1, MSG_DELF_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_DELF_OK);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 5, 0));
    a.b(L_BU_DONE);
    // —— 建目录（mkdirat 0755）——
    a.place(L_FS_MKD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_MKD1);
    a.load_static(R64::X0, SY_MKD_ARGC);
    a.push(e::movz64(R64::X1, MSG_MKD_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_MKD1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_MKD2);
    a.load_static(R64::X0, SY_MKD_TYPE);
    a.push(e::movz64(R64::X1, MSG_MKD_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_MKD2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X19, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 0x1ED, 0)); // 0755
    a.bl(L_FS_MKDIR);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_MKD_OK);
    a.place(L_FS_MKD_FAIL);
    a.load_static(R64::X0, SY_MKD_FAIL);
    a.push(e::movz64(R64::X1, MSG_MKD_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_MKD_OK);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 5, 0));
    a.b(L_BU_DONE);
    // —— 删目录（unlinkat AT_REMOVEDIR=0x200）——
    a.place(L_FS_RMD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_RMD1);
    a.load_static(R64::X0, SY_RMD_ARGC);
    a.push(e::movz64(R64::X1, MSG_RMD_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RMD1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_RMD2);
    a.load_static(R64::X0, SY_RMD_TYPE);
    a.push(e::movz64(R64::X1, MSG_RMD_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_RMD2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X19, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 0x200, 0)); // AT_REMOVEDIR
    a.bl(L_FS_UNLINK);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RMD_OK);
    a.place(L_FS_RMD_FAIL);
    a.load_static(R64::X0, SY_RMD_FAIL);
    a.push(e::movz64(R64::X1, MSG_RMD_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RMD_OK);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 5, 0));
    a.b(L_BU_DONE);
    // —— 改名（renameat 原子替换）——
    a.place(L_FS_REN);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_FS_REN1);
    a.load_static(R64::X0, SY_REN_ARGC);
    a.push(e::movz64(R64::X1, MSG_REN_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_REN1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_REN2);
    a.load_static(R64::X0, SY_REN_A);
    a.push(e::movz64(R64::X1, MSG_REN_A.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_REN2);
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_REN3);
    a.load_static(R64::X0, SY_REN_B);
    a.push(e::movz64(R64::X1, MSG_REN_B.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_REN3);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8)); // old（x25/x26 过 path helper 不丢）
    a.push(e::sub_imm64(R64::X26, R64::X24, 8, false));
    a.push(e::ldr64(R64::X26, R64::X26, 0)); // new
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X25, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.bl(L_FS_RENAME);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_REN_OK);
    a.place(L_FS_REN_FAIL);
    a.load_static(R64::X0, SY_REN_FAIL);
    a.push(e::movz64(R64::X1, MSG_REN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_REN_OK);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 5, 0));
    a.b(L_BU_DONE);
    // ==================== 幕二续 F2：文件读取面（D245） ====================
    // 语义基准＝x86 runtime.rs 同名臂（三端逐字同判）；只换编码不换语义。
    // ABI 锚：asm-generic stat——st_mode@16、st_size@48（x86-64 是 24/48，
    // 换架构必错的两处）；linux_dirent64——d_reclen@16、d_type@18、d_name@19。
    // ---- 读文件：openat(O_RDONLY) → fstat 容量提示 → 读至 EOF → close →
    //      D090 严格 UTF-8 → CRLF 归一（\r\n→\n、孤立 \r→\n）→ StrObj ----
    a.place(L_FS_RDF);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_RDF1);
    a.load_static(R64::X0, SY_RF_ARGC);
    a.push(e::movz64(R64::X1, MSG_RF_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RDF1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_RDF2);
    a.load_static(R64::X0, SY_RF_NAME);
    a.push(e::movz64(R64::X1, MSG_RF_NAME.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_RDF2);
    a.push(e::mov_reg64(R64::X24, R64::X2)); // args 基址
    a.push(e::ldr64(R64::X25, R64::X24, 8)); // 名 StrObj*
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH); // → cstr（x19–x23 被 path 践踏）
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::movz64(R64::X1, 0, 0)); // O_RDONLY
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_OPEN);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RDF_OPEN);
    a.b(L_FS_RDF_FAIL);
    a.place(L_FS_RDF_OPEN);
    a.push(e::mov_reg64(R64::X27, R64::X0)); // fd
    a.push(e::movz64(R64::X0, 128, 0)); // struct stat（asm-generic 128 B）
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0)); // stat 缓冲
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X8, 80, 0)); // fstat
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RDF_SZ);
    a.b(L_FS_RDF_FAIL);
    a.place(L_FS_RDF_SZ);
    a.push(e::ldr64(R64::X21, R64::X20, 48)); // st_size（仅容量提示——D091）
    a.push(e::cmp_imm64(R64::X21, 0));
    a.bcond(C64::Gt, L_FS_RDF_SZ1);
    a.push(e::movz64(R64::X21, 0x2000, 0));
    a.place(L_FS_RDF_SZ1);
    a.push(e::movz64(R64::X9, 0x2000, 0));
    a.push(e::cmp_reg64(R64::X21, R64::X9));
    a.bcond(C64::Cs, L_FS_RDF_ALLOC); // size ≥ 8192 → 用它
    a.push(e::movz64(R64::X21, 0x2000, 0));
    a.place(L_FS_RDF_ALLOC);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // 内容缓冲
    a.push(e::movz64(R64::X19, 0, 0)); // 已读
    a.place(L_FS_RDF_LP);
    a.push(e::cmp_reg64(R64::X19, R64::X21));
    a.bcond(C64::Cc, L_FS_RDF_READ); // len < cap
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X21)); // cap×2
    a.cbz(R64::X21, L_FS_RDF_FAIL);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X19));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X23, R64::X22));
    a.b(L_FS_RDF_LP);
    a.place(L_FS_RDF_READ);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::add_reg64(R64::X1, R64::X23, R64::X19));
    a.push(e::sub_reg64(R64::X2, R64::X21, R64::X19));
    a.bl(L_FS_READ);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Gt, L_FS_RDF_GOT);
    a.bcond(C64::Eq, L_FS_RDF_DN); // 0＝EOF
    a.b(L_FS_RDF_FAIL);
    a.place(L_FS_RDF_GOT);
    a.push(e::add_reg64(R64::X19, R64::X19, R64::X0));
    a.b(L_FS_RDF_LP);
    a.place(L_FS_RDF_DN);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_FS_CLOSE);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RDF_U8);
    a.b(L_FS_RDF_FAIL);
    a.place(L_FS_RDF_U8);
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.bl(L_UTF8OK);
    a.cbnz(R64::X0, L_FS_RDF_NL);
    a.load_static(R64::X0, SY_RF_UTF8);
    a.push(e::movz64(R64::X1, MSG_RF_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RDF_NL);
    a.push(e::mov_reg64(R64::X12, R64::X23)); // 出写游标
    a.push(e::mov_reg64(R64::X13, R64::X23)); // 读游标
    a.push(e::add_reg64(R64::X14, R64::X23, R64::X19)); // 终点
    a.place(L_FS_RDF_NLLP);
    a.push(e::cmp_reg64(R64::X13, R64::X14));
    a.bcond(C64::Cs, L_FS_RDF_FIN);
    a.push(e::ldrb32(R64::X9, R64::X13, 0));
    a.push(e::cmp_imm64(R64::X9, 13)); // '\r'
    a.bcond(C64::Ne, L_FS_RDF_CP);
    a.push(e::movz64(R64::X10, 10, 0)); // '\n'
    a.push(e::strb32(R64::X10, R64::X12, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.push(e::cmp_reg64(R64::X13, R64::X14));
    a.bcond(C64::Cs, L_FS_RDF_FIN);
    a.push(e::ldrb32(R64::X9, R64::X13, 0));
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Ne, L_FS_RDF_NLLP); // 非 LF → 回环重读（游标已越过 CR）
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false)); // CRLF 成对——LF 让位
    a.b(L_FS_RDF_NLLP);
    a.place(L_FS_RDF_CP);
    a.push(e::strb32(R64::X9, R64::X12, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_FS_RDF_NLLP);
    a.place(L_FS_RDF_FIN);
    a.push(e::sub_reg64(R64::X24, R64::X12, R64::X23)); // 终长
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X25, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X24));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X25, 16, false)); // obj＝bytes−16
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    a.place(L_FS_RDF_FAIL);
    a.load_static(R64::X0, SY_RF_FAIL);
    a.push(e::movz64(R64::X1, MSG_RF_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ---- 读字节：同读到 EOF，产物＝Int 数组（每元素 0..=255；不做 UTF-8/CRLF）----
    a.place(L_FS_RDB);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_RDB1);
    a.load_static(R64::X0, SY_RB_ARGC);
    a.push(e::movz64(R64::X1, MSG_RB_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RDB1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_RDB2);
    a.load_static(R64::X0, SY_RB_NAME);
    a.push(e::movz64(R64::X1, MSG_RB_NAME.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_RDB2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_OPEN);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RDB_OPEN);
    a.b(L_FS_RDB_FAIL);
    a.place(L_FS_RDB_OPEN);
    a.push(e::mov_reg64(R64::X27, R64::X0));
    a.push(e::movz64(R64::X0, 128, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X8, 80, 0)); // fstat
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RDB_SZ);
    a.b(L_FS_RDB_FAIL);
    a.place(L_FS_RDB_SZ);
    a.push(e::ldr64(R64::X21, R64::X20, 48));
    a.push(e::cmp_imm64(R64::X21, 0));
    a.bcond(C64::Gt, L_FS_RDB_SZ1);
    a.push(e::movz64(R64::X21, 0x2000, 0));
    a.place(L_FS_RDB_SZ1);
    a.push(e::movz64(R64::X9, 0x2000, 0));
    a.push(e::cmp_reg64(R64::X21, R64::X9));
    a.bcond(C64::Cs, L_FS_RDB_ALLOC);
    a.push(e::movz64(R64::X21, 0x2000, 0));
    a.place(L_FS_RDB_ALLOC);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0));
    a.push(e::movz64(R64::X19, 0, 0));
    a.place(L_FS_RDB_LP);
    a.push(e::cmp_reg64(R64::X19, R64::X21));
    a.bcond(C64::Cc, L_FS_RDB_READ);
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X21));
    a.cbz(R64::X21, L_FS_RDB_FAIL);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.push(e::mov_reg64(R64::X2, R64::X19));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X23, R64::X22));
    a.b(L_FS_RDB_LP);
    a.place(L_FS_RDB_READ);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::add_reg64(R64::X1, R64::X23, R64::X19));
    a.push(e::sub_reg64(R64::X2, R64::X21, R64::X19));
    a.bl(L_FS_READ);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Gt, L_FS_RDB_GOT);
    a.bcond(C64::Eq, L_FS_RDB_DN);
    a.b(L_FS_RDB_FAIL);
    a.place(L_FS_RDB_GOT);
    a.push(e::add_reg64(R64::X19, R64::X19, R64::X0));
    a.b(L_FS_RDB_LP);
    a.place(L_FS_RDB_DN);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.bl(L_FS_CLOSE);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RDB_ARR);
    a.b(L_FS_RDB_FAIL);
    a.place(L_FS_RDB_ARR);
    a.push(e::mov_reg64(R64::X24, R64::X23)); // 内容缓冲
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.bl(L_ARRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // ArrObj*
    a.push(e::movz64(R64::X0, 16, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // Val 草稿槽
    a.push(e::movz64(R64::X20, 0, 0)); // i
    a.place(L_FS_RDB_FL);
    a.push(e::cmp_reg64(R64::X20, R64::X19));
    a.bcond(C64::Cs, L_FS_RDB_FD);
    a.push(e::add_reg64(R64::X9, R64::X24, R64::X20));
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.push(e::movz64(R64::X11, 1, 0)); // TAG_INT
    a.push(e::str64(R64::X11, R64::X23, 0));
    a.push(e::str64(R64::X10, R64::X23, 8));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X23));
    a.bl(L_ARRPUSH);
    a.push(e::add_imm64(R64::X20, R64::X20, 1, false));
    a.b(L_FS_RDB_FL);
    a.place(L_FS_RDB_FD);
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.push(e::movz64(R64::X0, 7, 0)); // TAG_ARR
    a.b(L_BU_DONE);
    a.place(L_FS_RDB_FAIL);
    a.load_static(R64::X0, SY_RB_FAIL);
    a.push(e::movz64(R64::X1, MSG_RB_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ---- 列目录：openat(O_RDONLY|O_DIRECTORY) → getdents64 分批 → 跳 ./.. →
    //      逐名严格 UTF-8 → 数组；尾随插入排序（无符号字节序——码点序同）----
    a.place(L_FS_LD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_LD1);
    a.load_static(R64::X0, SY_LD_ARGC);
    a.push(e::movz64(R64::X1, MSG_LD_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_LD1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_LD2);
    a.load_static(R64::X0, SY_LD_TYPE);
    a.push(e::movz64(R64::X1, MSG_LD_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_LD2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::movz64(R64::X1, 0x4000, 0)); // O_RDONLY|O_DIRECTORY（arm64＝0x4000；x86 为 0x10000）
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_OPEN);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_LD_OPEN);
    a.b(L_FS_LD_FAIL);
    a.place(L_FS_LD_OPEN);
    a.push(e::mov_reg64(R64::X19, R64::X0)); // fd
    a.push(e::movz64(R64::X0, 0x1000, 0)); // 4KB 批缓冲
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.bl(L_ARRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0)); // 结果数组
    a.push(e::movz64(R64::X0, 16, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // Val 草稿槽
    a.place(L_FS_LD_FILL);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X2, 0x1000, 0));
    a.bl(L_FS_GETDENTS);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Gt, L_FS_LD_WALK);
    a.bcond(C64::Eq, L_FS_LD_CLOSE); // 0＝目录读完
    a.b(L_FS_LD_FAIL);
    a.place(L_FS_LD_WALK);
    a.push(e::mov_reg64(R64::X23, R64::X20)); // pos
    a.push(e::add_reg64(R64::X24, R64::X20, R64::X0)); // end
    a.place(L_FS_LD_WALK_LP);
    a.push(e::cmp_reg64(R64::X23, R64::X24));
    a.bcond(C64::Cs, L_FS_LD_FILL); // 本批走完 → 续装填
    a.push(e::ldr64(R64::X9, R64::X23, 16)); // d_reclen（u16 在 +16）
    a.push(e::ubfx64(R64::X9, R64::X9, 0, 16));
    a.cbnz(R64::X9, L_FS_LD_RC);
    a.b(L_FS_LD_FAIL); // reclen=0 坏目录防御
    a.place(L_FS_LD_RC);
    a.push(e::mov_reg64(R64::X28, R64::X9)); // reclen
    a.push(e::add_imm64(R64::X25, R64::X23, 19, false)); // d_name
    a.push(e::movz64(R64::X26, 0, 0)); // nlen
    a.place(L_FS_LD_SL);
    a.push(e::add_reg64(R64::X11, R64::X25, R64::X26));
    a.push(e::ldrb32(R64::X12, R64::X11, 0));
    a.cbz(R64::X12, L_FS_LD_SLD);
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.push(e::cmp_imm64(R64::X26, 256));
    a.bcond(C64::Cc, L_FS_LD_SL);
    a.b(L_FS_LD_FAIL);
    a.place(L_FS_LD_SLD);
    a.push(e::cmp_imm64(R64::X26, 1));
    a.bcond(C64::Ne, L_FS_LD_D2);
    a.push(e::ldrb32(R64::X12, R64::X25, 0));
    a.push(e::cmp_imm64(R64::X12, 0x2E)); // '.'
    a.bcond(C64::Ne, L_FS_LD_D2);
    a.b(L_FS_LD_SKIP);
    a.place(L_FS_LD_D2);
    a.push(e::cmp_imm64(R64::X26, 2));
    a.bcond(C64::Ne, L_FS_LD_ADD);
    a.push(e::ldrb32(R64::X12, R64::X25, 0));
    a.push(e::cmp_imm64(R64::X12, 0x2E));
    a.bcond(C64::Ne, L_FS_LD_ADD);
    a.push(e::ldrb32(R64::X12, R64::X25, 1));
    a.push(e::cmp_imm64(R64::X12, 0x2E));
    a.bcond(C64::Eq, L_FS_LD_SKIP);
    a.place(L_FS_LD_ADD);
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X27, R64::X0)); // name bytes
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X26));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X0, R64::X27));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.bl(L_UTF8OK);
    a.cbz(R64::X0, L_FS_LD_FAIL); // 非法名显式 die 不静默 lossy
    a.push(e::sub_imm64(R64::X9, R64::X27, 16, false));
    a.push(e::movz64(R64::X10, 3, 0)); // TAG_STR
    a.push(e::str64(R64::X10, R64::X22, 0));
    a.push(e::str64(R64::X9, R64::X22, 8));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.bl(L_ARRPUSH);
    a.place(L_FS_LD_SKIP);
    a.push(e::add_reg64(R64::X23, R64::X23, R64::X28)); // pos += reclen
    a.b(L_FS_LD_WALK_LP);
    a.place(L_FS_LD_CLOSE);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_CLOSE); // 返回值忽略（同 x86）
    a.place(L_FS_LD_SORT);
    a.push(e::ldr64(R64::X19, R64::X21, 8)); // len
    a.push(e::cmp_imm64(R64::X19, 2));
    a.bcond(C64::Cc, L_FS_LD_OUT);
    a.push(e::ldr64(R64::X20, R64::X21, 24)); // elems
    a.push(e::movz64(R64::X22, 1, 0)); // i
    a.place(L_FS_LD_SI);
    a.push(e::cmp_reg64(R64::X22, R64::X19));
    a.bcond(C64::Cs, L_FS_LD_OUT);
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X9, R64::X22, R64::X10));
    a.push(e::add_reg64(R64::X23, R64::X20, R64::X9)); // slot i
    a.push(e::ldr64(R64::X24, R64::X23, 0)); // tmp.tag
    a.push(e::ldr64(R64::X25, R64::X23, 8)); // tmp.val
    a.push(e::mov_reg64(R64::X26, R64::X22)); // j
    a.place(L_FS_LD_SJ);
    a.cbz(R64::X26, L_FS_LD_INS);
    a.push(e::sub_imm64(R64::X27, R64::X26, 1, false));
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X9, R64::X27, R64::X10));
    a.push(e::add_reg64(R64::X28, R64::X20, R64::X9)); // slot j−1
    a.push(e::ldr64(R64::X0, R64::X28, 8)); // A＝elem[j−1].val
    a.push(e::mov_reg64(R64::X1, R64::X25)); // B＝tmp
    a.bl(L_STRCMP);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Le, L_FS_LD_INS); // ≤0 → 插入点定
    a.push(e::ldr64(R64::X9, R64::X28, 0));
    a.push(e::str64(R64::X9, R64::X23, 0));
    a.push(e::ldr64(R64::X9, R64::X28, 8));
    a.push(e::str64(R64::X9, R64::X23, 8));
    a.push(e::mov_reg64(R64::X23, R64::X28)); // 槽随之下移
    a.push(e::sub_imm64(R64::X26, R64::X26, 1, false));
    a.b(L_FS_LD_SJ);
    a.place(L_FS_LD_INS);
    a.push(e::str64(R64::X24, R64::X23, 0));
    a.push(e::str64(R64::X25, R64::X23, 8));
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.b(L_FS_LD_SI);
    a.place(L_FS_LD_OUT);
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::movz64(R64::X0, 7, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_LD_FAIL);
    a.load_static(R64::X0, SY_LD_FAIL);
    a.push(e::movz64(R64::X1, MSG_LD_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ---- 判在：faccessat(F_OK)——谓词不 die（Python os.path.exists 同判）----
    a.place(L_FS_EX);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_EX1);
    a.load_static(R64::X0, SY_EX_ARGC);
    a.push(e::movz64(R64::X1, MSG_EX_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_EX1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_EX2);
    a.load_static(R64::X0, SY_EX_TYPE);
    a.push(e::movz64(R64::X1, MSG_EX_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_EX2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 0, 0)); // F_OK
    a.bl(L_FS_FACCESSAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_FS_EX_T);
    a.place(L_FS_EX_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0)); // TAG_BOOL
    a.b(L_BU_DONE);
    a.place(L_FS_EX_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    // ---- 是目录／是文件：newfstatat flags=0 → st_mode@16 的 S_IFMT 四位 ----
    a.place(L_FS_SD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_SD1);
    a.load_static(R64::X0, SY_SD_ARGC);
    a.push(e::movz64(R64::X1, MSG_SD_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_SD1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_SD2);
    a.load_static(R64::X0, SY_SD_TYPE);
    a.push(e::movz64(R64::X1, MSG_SD_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_SD2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X0, 128, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X2, 0, 0)); // flags=0 跟随链
    a.bl(L_FS_STAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ne, L_FS_SD_F); // stat 失败 → 假
    a.push(e::ldr64(R64::X9, R64::X20, 16)); // st_mode（asm-generic 偏移）
    // S_IFMT 四位用 ubfx #12,#4 取——编码器无通用 and_imm（D245）；且免 32 位清高
    a.push(e::ubfx64(R64::X9, R64::X9, 12, 4));
    a.push(e::cmp_imm64(R64::X9, 4)); // S_IFDIR＝0040000
    a.bcond(C64::Eq, L_FS_SD_T);
    a.place(L_FS_SD_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_SD_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_SF);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_SF1);
    a.load_static(R64::X0, SY_SF_ARGC);
    a.push(e::movz64(R64::X1, MSG_SF_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_SF1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_SF2);
    a.load_static(R64::X0, SY_SF_TYPE);
    a.push(e::movz64(R64::X1, MSG_SF_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_SF2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X0, 128, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_STAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ne, L_FS_SF_F);
    a.push(e::ldr64(R64::X9, R64::X20, 16));
    a.push(e::ubfx64(R64::X9, R64::X9, 12, 4));
    a.push(e::cmp_imm64(R64::X9, 8)); // S_IFREG＝0100000
    a.bcond(C64::Eq, L_FS_SF_T);
    a.place(L_FS_SF_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_SF_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    // ---- 当前目录：getcwd(17) 8192 缓冲 → 自扫 NUL 定长 → 严格 UTF-8 ----
    a.place(L_FS_GC);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_FS_GC1);
    a.load_static(R64::X0, SY_GC_ARGC);
    a.push(e::movz64(R64::X1, MSG_GC_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_GC1);
    a.push(e::movz64(R64::X0, 0x2000, 0)); // 8192
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::movz64(R64::X1, 0x2000, 0));
    a.bl(L_FS_GETCWD);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_GC_SCAN);
    a.b(L_FS_GC_FAIL);
    a.place(L_FS_GC_SCAN);
    a.push(e::movz64(R64::X20, 0, 0)); // len（自扫 NUL——不赖内核返回值）
    a.place(L_FS_GC_LP);
    a.push(e::add_reg64(R64::X9, R64::X19, R64::X20));
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.cbz(R64::X10, L_FS_GC_DONE);
    a.push(e::add_imm64(R64::X20, R64::X20, 1, false));
    a.push(e::movz64(R64::X9, 0x2000, 0));
    a.push(e::cmp_reg64(R64::X20, R64::X9));
    a.bcond(C64::Cc, L_FS_GC_LP);
    a.b(L_FS_GC_FAIL);
    a.place(L_FS_GC_DONE);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_UTF8OK);
    a.cbnz(R64::X0, L_FS_GC_U8);
    a.load_static(R64::X0, SY_GC_UTF8);
    a.push(e::movz64(R64::X1, MSG_GC_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_GC_U8);
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X21, 16, false));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_GC_FAIL);
    a.load_static(R64::X0, SY_GC_FAIL);
    a.push(e::movz64(R64::X1, MSG_GC_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ---- 文件大小：newfstatat flags=0 → st_size@48 ----
    a.place(L_FS_SZ);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_SZ1);
    a.load_static(R64::X0, SY_FS_ARGC);
    a.push(e::movz64(R64::X1, MSG_FS_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_SZ1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_SZ2);
    a.load_static(R64::X0, SY_FS_TYPE);
    a.push(e::movz64(R64::X1, MSG_FS_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_SZ2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X0, 128, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_STAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_FS_SZ_OK);
    a.place(L_FS_SZ_FAIL);
    a.load_static(R64::X0, SY_FS_FAIL);
    a.push(e::movz64(R64::X1, MSG_FS_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_SZ_OK);
    a.push(e::ldr64(R64::X1, R64::X20, 48)); // st_size（off_t）
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    // ---- 改目录：chdir(49) ----
    a.place(L_FS_CD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_CD1);
    a.load_static(R64::X0, SY_CD_ARGC);
    a.push(e::movz64(R64::X1, MSG_CD_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_CD1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_CD2);
    a.load_static(R64::X0, SY_CD_TYPE);
    a.push(e::movz64(R64::X1, MSG_CD_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_CD2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.bl(L_FS_CHDIR);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_CD_OK);
    a.place(L_FS_CD_FAIL);
    a.load_static(R64::X0, SY_CD_FAIL);
    a.push(e::movz64(R64::X1, MSG_CD_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_CD_OK);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 5, 0));
    a.b(L_BU_DONE);
    // ---- 是链接：newfstatat flags=AT_SYMLINK_NOFOLLOW(0x100) → S_IFLNK ----
    a.place(L_FS_IL);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_IL1);
    a.load_static(R64::X0, SY_IL_ARGC);
    a.push(e::movz64(R64::X1, MSG_IL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_IL1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_IL2);
    a.load_static(R64::X0, SY_IL_TYPE);
    a.push(e::movz64(R64::X1, MSG_IL_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_IL2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X0, 128, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X2, 0x100, 0)); // AT_SYMLINK_NOFOLLOW
    a.bl(L_FS_STAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ne, L_FS_IL_F);
    a.push(e::ldr64(R64::X9, R64::X20, 16));
    a.push(e::ubfx64(R64::X9, R64::X9, 12, 4));
    a.push(e::cmp_imm64(R64::X9, 10)); // S_IFLNK＝0120000
    a.bcond(C64::Eq, L_FS_IL_T);
    a.place(L_FS_IL_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_IL_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    // ---- 读链接：readlinkat 固定 4096（PATH_MAX）——填满即视为截断 die ----
    a.place(L_FS_RL);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_RL1);
    a.load_static(R64::X0, SY_RDLK_ARGC);
    a.push(e::movz64(R64::X1, MSG_RDLK_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RL1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_RL2);
    a.load_static(R64::X0, SY_RDLK_TYPE);
    a.push(e::movz64(R64::X1, MSG_RDLK_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_RL2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X0, 0x1000, 0));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::movz64(R64::X2, 0x1000, 0));
    a.bl(L_FS_READLINK);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_FS_RL_OK);
    a.b(L_FS_RL_FAIL);
    a.place(L_FS_RL_OK);
    a.push(e::movz64(R64::X9, 0x1000, 0));
    a.push(e::cmp_reg64(R64::X0, R64::X9));
    a.bcond(C64::Ne, L_FS_RL_OK2);
    a.b(L_FS_RL_FAIL); // 填满＝可能截断（man 页明言不补 NUL）——防御式 die
    a.place(L_FS_RL_OK2);
    a.push(e::mov_reg64(R64::X20, R64::X0)); // 目标长
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_UTF8OK);
    a.cbnz(R64::X0, L_FS_RL_U8);
    a.load_static(R64::X0, SY_RDLK_UTF8);
    a.push(e::movz64(R64::X1, MSG_RDLK_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RL_U8);
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X21, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X21, 16, false));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_RL_FAIL);
    a.load_static(R64::X0, SY_RDLK_FAIL);
    a.push(e::movz64(R64::X1, MSG_RDLK_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ---- 可读／可写／可执行：faccessat(R_OK 4／W_OK 2／X_OK 1)——谓词不 die ----
    a.place(L_FS_RBL);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_RBL1);
    a.load_static(R64::X0, SY_RDBL_ARGC);
    a.push(e::movz64(R64::X1, MSG_RDBL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_RBL1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_RBL2);
    a.load_static(R64::X0, SY_RDBL_TYPE);
    a.push(e::movz64(R64::X1, MSG_RDBL_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_RBL2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 4, 0)); // R_OK
    a.bl(L_FS_FACCESSAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_FS_RBL_T);
    a.place(L_FS_RBL_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_RBL_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_WBL);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_WBL1);
    a.load_static(R64::X0, SY_WRBL_ARGC);
    a.push(e::movz64(R64::X1, MSG_WRBL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_WBL1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_WBL2);
    a.load_static(R64::X0, SY_WRBL_TYPE);
    a.push(e::movz64(R64::X1, MSG_WRBL_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_WBL2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 2, 0)); // W_OK
    a.bl(L_FS_FACCESSAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_FS_WBL_T);
    a.place(L_FS_WBL_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_WBL_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_XEL);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_FS_XEL1);
    a.load_static(R64::X0, SY_XECL_ARGC);
    a.push(e::movz64(R64::X1, MSG_XECL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_FS_XEL1);
    a.push(e::ldr64(R64::X9, R64::X2, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_FS_XEL2);
    a.load_static(R64::X0, SY_XECL_TYPE);
    a.push(e::movz64(R64::X1, MSG_XECL_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_FS_XEL2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH);
    a.push(e::movz64(R64::X1, 1, 0)); // X_OK
    a.bl(L_FS_FACCESSAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_FS_XEL_T);
    a.place(L_FS_XEL_F);
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    a.place(L_FS_XEL_T);
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X0, 4, 0));
    a.b(L_BU_DONE);
    // ==================== 幕二续 F3a：流家族（D246） ====================
    // 语义基准＝x86 runtime.rs 同名臂（三端逐字同判）；只换编码不换语义。
    // 读行：read(0) 逐字节至 \n/EOF；EOF 零字节＝die；末行无终符＝一行；
    //       D090 严格 UTF-8（先验、含尾 \r）；剥尾部任意 \r；空行＝空文字。
    a.place(L_BU_RL);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_RL0);
    a.load_static(R64::X0, SY_RL_ARGC);
    a.push(e::movz64(R64::X1, MSG_RL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RL0);
    a.push(e::movz64(R64::X0, 4096, 0));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0)); // 缓冲 bytes
    a.push(e::movz64(R64::X20, 0, 0)); // 已读
    a.push(e::movz64(R64::X21, 4096, 0)); // 容量
    a.place(L_RL_LP);
    a.push(e::movz64(R64::X0, 0, 0)); // fd 0
    a.push(e::add_reg64(R64::X1, R64::X19, R64::X20));
    a.push(e::movz64(R64::X2, 1, 0));
    a.bl(L_FS_READ);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Lt, L_RL_FAIL);
    a.bcond(C64::Eq, L_RL_EOF);
    a.push(e::add_reg64(R64::X9, R64::X19, R64::X20));
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 10)); // '\n'——终符不入行
    a.bcond(C64::Eq, L_RL_FIN);
    a.push(e::add_imm64(R64::X20, R64::X20, 1, false));
    a.push(e::cmp_reg64(R64::X20, R64::X21));
    a.bcond(C64::Lt, L_RL_LP);
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X21)); // 满：容量加倍
    a.cbz(R64::X21, L_RL_FAIL);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X19, R64::X22));
    a.b(L_RL_LP);
    a.place(L_RL_EOF);
    a.cbnz(R64::X20, L_RL_FIN); // EOF 但已有字节＝末行（无终符）
    a.place(L_RL_EOF_DIE);
    a.load_static(R64::X0, SY_RL_EOF);
    a.push(e::movz64(R64::X1, MSG_RL_EOF.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RL_FIN);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_UTF8OK);
    a.cbnz(R64::X0, L_RL_TR);
    a.load_static(R64::X0, SY_RL_FAIL);
    a.push(e::movz64(R64::X1, MSG_RL_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RL_TR); // 剥尾部 \r（可多个；行内 \r 保留）
    a.cbz(R64::X20, L_RL_DONE);
    a.push(e::sub_imm64(R64::X9, R64::X20, 1, false));
    a.push(e::add_reg64(R64::X9, R64::X19, R64::X9));
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 13));
    a.bcond(C64::Ne, L_RL_DONE);
    a.push(e::sub_imm64(R64::X20, R64::X20, 1, false));
    a.b(L_RL_TR);
    a.place(L_RL_DONE);
    a.push(e::sub_imm64(R64::X9, R64::X19, 8, false)); // StrObj.len
    a.push(e::str64(R64::X20, R64::X9, 0));
    a.push(e::sub_imm64(R64::X1, R64::X19, 16, false)); // obj
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    a.place(L_RL_FAIL);
    a.load_static(R64::X0, SY_RL_FAIL);
    a.push(e::movz64(R64::X1, MSG_RL_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // 标准输入：读 fd0 至 EOF；8192 起倍增；D090 严格 UTF-8；D047 CRLF/CR
    // 归一（原地压缩）；不切行（行语义归 拆行）。
    a.place(L_BU_SI);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_SI0);
    a.load_static(R64::X0, SY_SI_ARGC);
    a.push(e::movz64(R64::X1, MSG_STDIN_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SI0);
    a.push(e::movz64(R64::X0, 0x2000, 0));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::movz64(R64::X20, 0, 0));
    a.push(e::movz64(R64::X21, 0x2000, 0));
    a.place(L_SI_LP);
    a.push(e::cmp_reg64(R64::X20, R64::X21));
    a.bcond(C64::Lt, L_SI_READ);
    a.place(L_SI_GROW); // 满：容量加倍 → 新块 → 搬运
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X21));
    a.cbz(R64::X21, L_SI_FAIL);
    a.push(e::mov_reg64(R64::X0, R64::X21));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.push(e::mov_reg64(R64::X19, R64::X22));
    a.place(L_SI_READ);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::add_reg64(R64::X1, R64::X19, R64::X20));
    a.push(e::sub_reg64(R64::X2, R64::X21, R64::X20));
    a.bl(L_FS_READ);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Lt, L_SI_FAIL);
    a.bcond(C64::Eq, L_SI_FIN); // 0＝EOF
    a.push(e::add_reg64(R64::X20, R64::X20, R64::X0));
    a.b(L_SI_LP);
    a.place(L_SI_FIN);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.bl(L_UTF8OK);
    a.cbnz(R64::X0, L_SI_NL);
    a.load_static(R64::X0, SY_SI_UTF8);
    a.push(e::movz64(R64::X1, MSG_SI_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SI_NL); // \r\n → \n；孤立 \r → \n（原地压缩）
    a.push(e::mov_reg64(R64::X12, R64::X19)); // 写游标
    a.push(e::mov_reg64(R64::X13, R64::X19)); // 读游标
    a.push(e::add_reg64(R64::X14, R64::X19, R64::X20)); // 终点
    a.place(L_SI_NLLP);
    a.push(e::cmp_reg64(R64::X13, R64::X14));
    a.bcond(C64::Cs, L_SI_NF);
    a.push(e::ldrb32(R64::X9, R64::X13, 0));
    a.push(e::cmp_imm64(R64::X9, 13));
    a.bcond(C64::Ne, L_SI_NP);
    a.push(e::movz64(R64::X10, 10, 0));
    a.push(e::strb32(R64::X10, R64::X12, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.push(e::cmp_reg64(R64::X13, R64::X14));
    a.bcond(C64::Cs, L_SI_NF);
    a.push(e::ldrb32(R64::X9, R64::X13, 0));
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Ne, L_SI_NLLP); // 非 LF → 回环重读（游标已越过 CR）
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false)); // CRLF 成对——LF 让位
    a.b(L_SI_NLLP);
    a.place(L_SI_NP);
    a.push(e::strb32(R64::X9, R64::X12, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_SI_NLLP);
    a.place(L_SI_NF);
    a.push(e::sub_reg64(R64::X20, R64::X12, R64::X19)); // 终长
    a.push(e::sub_imm64(R64::X9, R64::X19, 8, false));
    a.push(e::str64(R64::X20, R64::X9, 0));
    a.push(e::sub_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::movz64(R64::X0, 3, 0));
    a.b(L_BU_DONE);
    a.place(L_SI_FAIL);
    a.load_static(R64::X0, SY_SI_FAIL);
    a.push(e::movz64(R64::X1, MSG_STDIN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ==================== 幕二续 F3b0：环境读面（D247） ====================
    // 语义基准＝x86 runtime.rs 同名臂（三端逐字同判）；只换编码不换语义。
    // 环境变量：名 STR；envp 链查找；在场（含空值）→ 值；缺失＋缺省 → 缺省
    // 原值（tag/pay 原样）；缺失无缺省 → rt_die_envmiss（码＝键缺失）。
    a.place(L_BU_EV);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_EV0);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_EV0);
    a.load_static(R64::X0, SY_EV_ARGC);
    a.push(e::movz64(R64::X1, MSG_EV_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EV0);
    a.push(e::mov_reg64(R64::X21, R64::X2)); // args 基址
    a.push(e::mov_reg64(R64::X23, R64::X1)); // argc
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_EV1);
    a.load_static(R64::X0, SY_EV_TYPE);
    a.push(e::movz64(R64::X1, MSG_EV_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_EV1);
    a.push(e::ldr64(R64::X19, R64::X21, 8)); // 名 StrObj*
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_ENVFIND); // x0=值 ptr／x1=值长；缺 0/0
    a.cbz(R64::X0, L_EV_MISS);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::mov_reg64(R64::X22, R64::X1));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::mov_reg64(R64::X1, R64::X22));
    a.bl(L_UTF8OK);
    a.cbz(R64::X0, L_EV_U8BAD);
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::sub_imm64(R64::X9, R64::X19, 8, false));
    a.push(e::str64(R64::X22, R64::X9, 0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    a.place(L_EV_MISS);
    a.push(e::cmp_imm64(R64::X23, 2));
    a.bcond(C64::Ne, L_EV_ENVMISS);
    // 缺省原值：args[1] 在基址−16（tag［−16］／pay［−8］）
    a.push(e::sub_imm64(R64::X9, R64::X21, 16, false));
    a.push(e::ldr64(R64::X0, R64::X9, 0));
    a.push(e::ldr64(R64::X1, R64::X9, 8));
    a.b(L_BU_DONE);
    a.place(L_EV_ENVMISS);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_DIE_ENVMISS); // 不返回
    a.place(L_EV_U8BAD);
    a.load_static(R64::X0, SY_EV_UTF8);
    a.push(e::movz64(R64::X1, MSG_EV_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    // 环境列：envp 快照典——两遍（计数＋整项 UTF-8；降址 pairs → dict_new）。
    // 局部帧 96B：0 entry／8 keylen／16 值 ptr／24 值长／32 i／40 n／
    // 48 src／56 P／64 envp 游标。
    a.place(L_BU_EL);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_EL0);
    a.load_static(R64::X0, SY_EL_ARGC);
    a.push(e::movz64(R64::X1, MSG_EL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EL0);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 96, false));
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::str64(R64::X9, R64::Sp, 64)); // envp 游标
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::Sp, 32)); // i
    a.push(e::str64(R64::X9, R64::Sp, 40)); // n
    a.place(L_EL_CNT);
    a.push(e::ldr64(R64::X9, R64::Sp, 64));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.cbz(R64::X10, L_EL_CNT_END);
    a.push(e::add_imm64(R64::X9, R64::X9, 8, false));
    a.push(e::str64(R64::X9, R64::Sp, 64));
    a.push(e::mov_reg64(R64::X11, R64::X10)); // 项游标
    a.place(L_EL_CNT_LEN);
    a.push(e::ldrb32(R64::X12, R64::X11, 0));
    a.cbz(R64::X12, L_EL_CNT_LEN_END);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.b(L_EL_CNT_LEN);
    a.place(L_EL_CNT_LEN_END);
    a.push(e::sub_reg64(R64::X1, R64::X11, R64::X10));
    a.push(e::mov_reg64(R64::X0, R64::X10));
    a.bl(L_UTF8OK);
    a.cbz(R64::X0, L_EL_U8BAD);
    a.push(e::ldr64(R64::X9, R64::Sp, 40));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::Sp, 40));
    a.b(L_EL_CNT);
    a.place(L_EL_CNT_END);
    a.push(e::ldr64(R64::X9, R64::Sp, 40)); // n
    a.push(e::movz64(R64::X10, 32, 0));
    a.push(e::mul64(R64::X0, R64::X9, R64::X10));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 56)); // P
    a.push(e::ldr64(R64::X9, R64::Sp, 40));
    a.push(e::movz64(R64::X10, 32, 0));
    a.push(e::mul64(R64::X9, R64::X9, R64::X10));
    a.push(e::add_reg64(R64::X9, R64::X0, R64::X9));
    a.push(e::sub_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 48)); // src
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::str64(R64::X9, R64::Sp, 64));
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::Sp, 32));
    a.place(L_EL_FILL);
    a.push(e::ldr64(R64::X9, R64::Sp, 32)); // i
    a.push(e::ldr64(R64::X10, R64::Sp, 40)); // n
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_EL_DONE);
    a.push(e::ldr64(R64::X11, R64::Sp, 64));
    a.push(e::ldr64(R64::X12, R64::X11, 0));
    a.push(e::add_imm64(R64::X11, R64::X11, 8, false));
    a.push(e::str64(R64::X11, R64::Sp, 64));
    a.push(e::str64(R64::X12, R64::Sp, 0)); // entry
    a.push(e::mov_reg64(R64::X13, R64::X12));
    a.place(L_EL_FIND_EQ);
    a.push(e::ldrb32(R64::X14, R64::X13, 0));
    a.push(e::cmp_imm64(R64::X14, 61));
    a.bcond(C64::Eq, L_EL_PAIR);
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_EL_FIND_EQ);
    a.place(L_EL_PAIR);
    a.push(e::sub_reg64(R64::X14, R64::X13, R64::X12));
    a.push(e::str64(R64::X14, R64::Sp, 8)); // keylen
    a.push(e::add_imm64(R64::X15, R64::X13, 1, false));
    a.push(e::str64(R64::X15, R64::Sp, 16)); // 值 ptr
    a.push(e::mov_reg64(R64::X16, R64::X15));
    a.place(L_EL_VALUE);
    a.push(e::ldrb32(R64::X9, R64::X16, 0));
    a.cbz(R64::X9, L_EL_VALUE_END);
    a.push(e::add_imm64(R64::X16, R64::X16, 1, false));
    a.b(L_EL_VALUE);
    a.place(L_EL_VALUE_END);
    a.push(e::sub_reg64(R64::X16, R64::X16, R64::X15));
    a.push(e::str64(R64::X16, R64::Sp, 24)); // 值长
    // 键 StrObj
    a.push(e::ldr64(R64::X0, R64::Sp, 8));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::ldr64(R64::X9, R64::Sp, 8));
    a.push(e::sub_imm64(R64::X10, R64::X19, 8, false));
    a.push(e::str64(R64::X9, R64::X10, 0));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.push(e::ldr64(R64::X1, R64::Sp, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X19, R64::X19, 16, false)); // 键 obj
    // 值 StrObj
    a.push(e::ldr64(R64::X0, R64::Sp, 24));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::sub_imm64(R64::X10, R64::X20, 8, false));
    a.push(e::str64(R64::X9, R64::X10, 0));
    a.push(e::mov_reg64(R64::X0, R64::X20));
    a.push(e::ldr64(R64::X1, R64::Sp, 16));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_MEMCPY);
    a.push(e::sub_imm64(R64::X20, R64::X20, 16, false)); // 值 obj
    // pair i 降址：键 Val @ src−32i；值 Val @ 键−16
    a.push(e::ldr64(R64::X9, R64::Sp, 32));
    a.push(e::movz64(R64::X10, 32, 0));
    a.push(e::mul64(R64::X9, R64::X9, R64::X10));
    a.push(e::ldr64(R64::X11, R64::Sp, 48));
    a.push(e::sub_reg64(R64::X11, R64::X11, R64::X9));
    a.push(e::movz64(R64::X10, 3, 0));
    a.push(e::str64(R64::X10, R64::X11, 0));
    a.push(e::str64(R64::X19, R64::X11, 8));
    a.push(e::sub_imm64(R64::X12, R64::X11, 16, false));
    a.push(e::str64(R64::X10, R64::X12, 0));
    a.push(e::str64(R64::X20, R64::X12, 8));
    a.push(e::ldr64(R64::X9, R64::Sp, 32));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::str64(R64::X9, R64::Sp, 32));
    a.b(L_EL_FILL);
    a.place(L_EL_DONE);
    a.push(e::ldr64(R64::X0, R64::Sp, 40));
    a.push(e::ldr64(R64::X1, R64::Sp, 48));
    a.bl(L_DICTNEW);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 8, 0)); // TAG_DICT
    a.push(e::add_imm64(R64::Sp, R64::Sp, 96, false));
    a.b(L_BU_DONE);
    a.place(L_EL_U8BAD);
    a.load_static(R64::X0, SY_EV_UTF8);
    a.push(e::movz64(R64::X1, MSG_EV_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    // ==================== 幕二续 F3b1：出口（D213——id 70） ====================
    // 语义基准＝x86 runtime.rs bu_exit（D213/D201/D214 立法面逐字同判）；只换编码
    // 不换语义。臂终形＝无返回（成功 svc 221 映像替换——POSIX「成功无返回」；
    // 失败各路干净 die——L_BU_DONE 不可达，局部帧不还）。寄存器面：rt_fs_path
    // 覆写 x19–x23（D244 排障③）——args 基址＝X24、argc＝X25（跨 call 存活）；
    // 局部帧 144B（Sp 16 对齐——D235 房规）：0 argv 游标／8 argv 终点／16 argv n
    // （后复用＝环境对数——x86 −120 同法）／24 argv 写游标／32 path 草稿／
    // 40 目录草稿／48 argv 块／56 对游标／64 对终点／72 名 obj／80 名长／
    // 88 草稿 bytes／96 值 obj／104 局部链基址／112 继承项数·已用数／
    // 128 终局 envp／136 目录 fd。
    a.place(L_BU_EX);
    // argc 门（2..4——x86 bu_exiX 同面）
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_EX1);
    a.push(e::cmp_imm64(R64::X1, 3));
    a.bcond(C64::Eq, L_EX1);
    a.push(e::cmp_imm64(R64::X1, 4));
    a.bcond(C64::Eq, L_EX1);
    a.load_static(R64::X0, SY_EXX_ARGC);
    a.push(e::movz64(R64::X1, MSG_EXX_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EX1);
    a.push(e::mov_reg64(R64::X24, R64::X2)); // args 基址（args[0] 在基址本位）
    a.push(e::mov_reg64(R64::X25, R64::X1)); // argc
    a.push(e::ldr64(R64::X9, R64::X24, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_EX2);
    a.load_static(R64::X0, SY_EXX_TYPE);
    a.push(e::movz64(R64::X1, MSG_EXX_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_EX2);
    // args[1]（参数表）tag——A64 uimm 禁负偏移：sub 算址再读（D243 同款）
    a.push(e::sub_imm64(R64::X9, R64::X24, 16, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X9, 7)); // TAG_ARR（曾 6＝TAG_FN——D249/D213 夹具同错）
    a.bcond(C64::Eq, L_EX3);
    a.load_static(R64::X0, SY_EXX_ATYPE);
    a.push(e::movz64(R64::X1, MSG_EXX_ATYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_EX3);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 144, false));
    // 参数表快照（ArrObj：len@8／elems@24——x86 bu_exi3 同位）
    a.push(e::sub_imm64(R64::X9, R64::X24, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 8)); // args[1] obj
    a.push(e::ldr64(R64::X11, R64::X10, 8)); // n
    a.push(e::str64(R64::X11, R64::Sp, 16));
    a.push(e::ldr64(R64::X12, R64::X10, 24)); // elems
    a.push(e::str64(R64::X12, R64::Sp, 0));
    a.push(e::movz64(R64::X13, 16, 0));
    a.push(e::mul64(R64::X13, R64::X11, R64::X13));
    a.push(e::add_reg64(R64::X13, R64::X12, R64::X13));
    a.push(e::str64(R64::X13, R64::Sp, 8)); // 终点
    // path NUL 检查＋NUL 草稿（rt_fs_path fused——x86 bu_exi4 同面）
    a.push(e::ldr64(R64::X19, R64::X24, 8)); // path hdr（args[0].pay@基址+8）
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::str64(R64::X0, R64::Sp, 32)); // path 草稿
    // D201 目录面（argc==4）：tag→NUL 草稿（x86 bu_exi4d 同序）
    a.push(e::cmp_imm64(R64::X25, 4));
    a.bcond(C64::Ne, L_EX4);
    a.push(e::sub_imm64(R64::X9, R64::X24, 48, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0)); // args[3].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_EX3D1);
    a.load_static(R64::X0, SY_EXX_DTYPE);
    a.push(e::movz64(R64::X1, MSG_EXX_DTYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_EX3D1);
    a.push(e::sub_imm64(R64::X9, R64::X24, 48, false));
    a.push(e::ldr64(R64::X19, R64::X9, 8)); // 目录 hdr
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::str64(R64::X0, R64::Sp, 40)); // 目录草稿
    a.place(L_EX4);
    // argv 块 (n+2)×8（新地恒零；尾 NULL 显式写防御——x86 bu_exi5 同面）
    a.push(e::ldr64(R64::X0, R64::Sp, 16));
    a.push(e::add_imm64(R64::X0, R64::X0, 2, false));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X0, R64::X0, R64::X14));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 48)); // 块基
    a.push(e::str64(R64::X0, R64::Sp, 24)); // 写游标
    // argv[0] = path 草稿
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::ldr64(R64::X10, R64::Sp, 32));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::add_imm64(R64::X9, R64::X9, 8, false));
    a.push(e::str64(R64::X9, R64::Sp, 24));
    a.place(L_EX6); // 逐参数环（x86 bu_exi7）：类型→NUL 草稿→写 argv
    a.push(e::ldr64(R64::X9, R64::Sp, 0));
    a.push(e::ldr64(R64::X10, R64::Sp, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_EX7); // 游标 ≥ 终点（无符号）
    a.push(e::ldr64(R64::X11, R64::X9, 0)); // elem tag
    a.push(e::cmp_imm64(R64::X11, 3));
    a.bcond(C64::Eq, L_EX6S);
    a.load_static(R64::X0, SY_EXX_ETYP);
    a.push(e::movz64(R64::X1, MSG_EXX_ETYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.bl(L_DIETYP);
    a.place(L_EX6S);
    a.push(e::ldr64(R64::X19, R64::X9, 8)); // elem hdr
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH); // NUL 草稿
    a.push(e::ldr64(R64::X12, R64::Sp, 24));
    a.push(e::str64(R64::X0, R64::X12, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 8, false));
    a.push(e::str64(R64::X12, R64::Sp, 24));
    a.push(e::ldr64(R64::X9, R64::Sp, 0));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 0));
    a.b(L_EX6);
    a.place(L_EX7);
    // NULL 终结（显式防御——execve 内核走链直到 NULL）
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::str64(R64::X10, R64::X9, 0));
    // —— D201 环境表（第 3 参）：继承＋覆盖合并——局部链，父进程环境零变动 ——
    // （x86 bu_exie0..e9 同构：继承表复制进局部链 → 名值对逐条「名=值\0」草稿：
    // 扫局部链同名 → 命中覆盖保位置／未中追加末尾；重复名后者胜——Go last-wins）
    a.push(e::cmp_imm64(R64::X25, 3));
    a.bcond(C64::Cs, L_EXE_G); // argc ≥ 3
    a.b(L_EXEZ);
    a.place(L_EXE_G);
    a.push(e::sub_imm64(R64::X9, R64::X24, 32, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // args[2].tag
    a.push(e::cmp_imm64(R64::X10, 5)); // TAG_NULL＝纯继承
    a.bcond(C64::Eq, L_EXEZ);
    a.push(e::cmp_imm64(R64::X10, 7)); // TAG_ARR（曾 6＝TAG_FN——D249/D213 同类误判补修）
    a.bcond(C64::Eq, L_EXE1);
    a.load_static(R64::X0, SY_EXX_PTYP);
    a.push(e::movz64(R64::X1, MSG_EXX_PTYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP);
    a.place(L_EXEZ); // envp＝[Envp]（继承）
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::str64(R64::X9, R64::Sp, 128));
    a.b(L_EX8);
    a.place(L_EXE1);
    // 对表快照（argv n 槽死后复用＝对数）
    a.push(e::sub_imm64(R64::X9, R64::X24, 32, false));
    a.push(e::ldr64(R64::X10, R64::X9, 8)); // args[2] obj
    a.push(e::ldr64(R64::X11, R64::X10, 8)); // 对数
    a.push(e::str64(R64::X11, R64::Sp, 16));
    a.push(e::ldr64(R64::X12, R64::X10, 24));
    a.push(e::str64(R64::X12, R64::Sp, 56)); // 对游标
    a.push(e::movz64(R64::X13, 16, 0));
    a.push(e::mul64(R64::X13, R64::X11, R64::X13));
    a.push(e::add_reg64(R64::X13, R64::X12, R64::X13));
    a.push(e::str64(R64::X13, R64::Sp, 64)); // 对终点
    // 继承项数（envp 走链至 NULL——x86 bu_exie2 同环）
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X15, R64::X9, 0)); // 表基
    a.push(e::movz64(R64::X14, 0, 0)); // 计数
    a.place(L_EXE2);
    a.push(e::ldr64(R64::X16, R64::X15, 0));
    a.push(e::add_imm64(R64::X15, R64::X15, 8, false));
    a.cbz(R64::X16, L_EXE3);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.b(L_EXE2);
    a.place(L_EXE3);
    a.push(e::str64(R64::X14, R64::Sp, 112)); // 继承项数
    // 局部链 (继承+对数+2)×8 → 复制继承表（x86 bu_exie3 同面）
    a.push(e::ldr64(R64::X0, R64::Sp, 112));
    a.push(e::ldr64(R64::X16, R64::Sp, 16));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X16));
    a.push(e::add_imm64(R64::X0, R64::X0, 2, false));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X0, R64::X0, R64::X14));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 104)); // 链基
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X1, R64::X9, 0)); // 继承表
    a.push(e::ldr64(R64::X2, R64::Sp, 112));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X2, R64::X2, R64::X14));
    a.bl(L_MEMCPY);
    a.place(L_EXE4); // 对环（x86 bu_exie4）
    a.push(e::ldr64(R64::X9, R64::Sp, 56));
    a.push(e::ldr64(R64::X10, R64::Sp, 64));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_EXEH); // 对尽
    a.push(e::ldr64(R64::X11, R64::X9, 0)); // item tag
    a.push(e::cmp_imm64(R64::X11, 7)); // TAG_ARR（曾 6＝TAG_FN——D249/D213 同类误判补修）
    a.bcond(C64::Eq, L_EXE5);
    a.load_static(R64::X0, SY_EXX_PITYP);
    a.push(e::movz64(R64::X1, MSG_EXX_PITYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.bl(L_DIETYP);
    a.place(L_EXE5);
    a.push(e::ldr64(R64::X26, R64::X9, 8)); // 对 obj
    a.push(e::ldr64(R64::X12, R64::X26, 8)); // 元素数
    a.push(e::cmp_imm64(R64::X12, 2));
    a.bcond(C64::Eq, L_EXE6);
    a.load_static(R64::X0, SY_EXX_PITEM);
    a.push(e::movz64(R64::X1, MSG_EXX_PITEM.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EXE6);
    a.push(e::ldr64(R64::X27, R64::X26, 24)); // 对元素块
    a.push(e::ldr64(R64::X12, R64::X27, 0)); // 名 tag（元素块 +0）
    a.push(e::cmp_imm64(R64::X12, 3));
    a.bcond(C64::Eq, L_EXE7);
    a.load_static(R64::X0, SY_EXX_PNTYP);
    a.push(e::movz64(R64::X1, MSG_EXX_PNTYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X12));
    a.bl(L_DIETYP);
    a.place(L_EXE7);
    a.push(e::ldr64(R64::X11, R64::X27, 8)); // 名 hdr（元素块 +8）
    a.push(e::str64(R64::X11, R64::Sp, 72));
    a.push(e::ldr64(R64::X12, R64::X27, 16)); // 值 tag（元素块 +16）
    a.push(e::cmp_imm64(R64::X12, 3));
    a.bcond(C64::Eq, L_EXE7A);
    a.load_static(R64::X0, SY_EXX_PVTYP);
    a.push(e::movz64(R64::X1, MSG_EXX_PVTYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X12));
    a.bl(L_DIETYP);
    a.place(L_EXE7A);
    a.push(e::ldr64(R64::X26, R64::X27, 24)); // 值 hdr（元素块 +24）
    a.push(e::str64(R64::X26, R64::Sp, 96));
    // 名验三面：非空／无 NUL／无 =（D200 同律同文——x86 bu_exie7b..f 同环）
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X13, R64::X26, 8)); // 名长
    a.push(e::str64(R64::X13, R64::Sp, 80));
    a.cbnz(R64::X13, L_EXE7D0);
    // die 名空（fallthrough——x86 MSG_ENV_EMPTY 同文）
    a.load_static(R64::X0, SY_ENV_EMPTY);
    a.push(e::movz64(R64::X1, MSG_ENV_EMPTY.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EXE7D0);
    a.push(e::add_imm64(R64::X14, R64::X26, 16, false)); // 名 content
    a.place(L_EXE7D); // NUL＋'=' 逐字节环
    a.cbz(R64::X13, L_EXE7F); // 名字节尽 → 值验
    a.push(e::ldrb32(R64::X15, R64::X14, 0));
    a.cbnz(R64::X15, L_EXE7D1);
    // die 名含 NUL（fallthrough）
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EXE7D1);
    a.push(e::cmp_imm64(R64::X15, 61));
    a.bcond(C64::Ne, L_EXE7D2);
    // die 名含 =（fallthrough）
    a.load_static(R64::X0, SY_ENV_EQ);
    a.push(e::movz64(R64::X1, MSG_ENV_EQ.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EXE7D2);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_EXE7D);
    a.place(L_EXE7F); // 值验 NUL（空值合法——POSIX「NAME=」条目）
    a.push(e::ldr64(R64::X26, R64::Sp, 96));
    a.push(e::ldr64(R64::X13, R64::X26, 8));
    a.push(e::add_imm64(R64::X14, R64::X26, 16, false));
    a.place(L_EXE7G);
    a.cbz(R64::X13, L_EXE8);
    a.push(e::ldrb32(R64::X15, R64::X14, 0));
    a.cbnz(R64::X15, L_EXE7G1);
    // die 值含 NUL（fallthrough）
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EXE7G1);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_EXE7G);
    a.place(L_EXE8); // 草稿「名=值\0」（x86 bu_exie8 同手法：rt_str_new(名长+值长+2)）
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X27, R64::Sp, 96));
    a.push(e::ldr64(R64::X0, R64::X26, 8));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::ldr64(R64::X14, R64::X27, 8));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X14));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 88)); // 草稿 content
    // memcpy 名
    a.push(e::add_imm64(R64::X1, R64::X26, 16, false));
    a.push(e::ldr64(R64::X2, R64::X26, 8));
    a.bl(L_MEMCPY);
    // '=' ＠ 草稿+名长
    a.push(e::ldr64(R64::X9, R64::Sp, 88));
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X10, R64::X26, 8));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::movz64(R64::X10, 61, 0));
    a.push(e::strb32(R64::X10, R64::X9, 0));
    // memcpy 值 ＠ 草稿+名长+1
    a.push(e::add_imm64(R64::X0, R64::X9, 1, false));
    a.push(e::ldr64(R64::X27, R64::Sp, 96));
    a.push(e::add_imm64(R64::X1, R64::X27, 16, false));
    a.push(e::ldr64(R64::X2, R64::X27, 8));
    a.bl(L_MEMCPY);
    // NUL ＠ 草稿+名长+1+值长
    a.push(e::ldr64(R64::X9, R64::Sp, 88));
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X10, R64::X26, 8));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::ldr64(R64::X27, R64::Sp, 96));
    a.push(e::ldr64(R64::X10, R64::X27, 8));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::strb32(R64::X10, R64::X9, 0));
    // 扫局部链（无 call——寄存器游走——x86 bu_exief 同环）：项名前缀＝草稿名 →
    // 覆盖保位置；游尽 → 追加；项名先尽（遇 =）→ 未中
    a.push(e::ldr64(R64::X9, R64::Sp, 104)); // 项游标（链基起）
    a.push(e::ldr64(R64::X10, R64::Sp, 112)); // 剩余项数
    a.place(L_EXEA);
    a.cbz(R64::X10, L_EXEF);
    a.push(e::ldr64(R64::X11, R64::X9, 0)); // 项 char*
    a.push(e::ldr64(R64::X12, R64::Sp, 88)); // 草稿 bytes（＝名头）
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X13, R64::X26, 8)); // 名长
    a.place(L_EXEB);
    a.cbz(R64::X13, L_EXEC); // 名字节尽
    a.push(e::ldrb32(R64::X14, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X14, 61));
    a.bcond(C64::Eq, L_EXEE); // 项名先尽 → 未中
    a.push(e::ldrb32(R64::X15, R64::X12, 0));
    a.push(e::cmp_reg64(R64::X14, R64::X15));
    a.bcond(C64::Ne, L_EXEE);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_EXEB);
    a.place(L_EXEC); // 名字节尽：项此位须 '='（项名长于名 → 未中）
    a.push(e::ldrb32(R64::X14, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X14, 61));
    a.bcond(C64::Eq, L_EXED);
    a.b(L_EXEE);
    a.place(L_EXED); // 命中：覆盖保位置
    a.push(e::ldr64(R64::X12, R64::Sp, 88));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.b(L_EXEG);
    a.place(L_EXEE); // 未中 → 下项
    a.push(e::add_imm64(R64::X9, R64::X9, 8, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_EXEA);
    a.place(L_EXEF); // 游尽：追加末尾（X9 已指首空槽）
    a.push(e::ldr64(R64::X12, R64::Sp, 88));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.push(e::ldr64(R64::X14, R64::Sp, 112));
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::str64(R64::X14, R64::Sp, 112));
    a.place(L_EXEG); // 下一条目
    a.push(e::ldr64(R64::X9, R64::Sp, 56));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 56));
    a.b(L_EXE4);
    a.place(L_EXEH); // 对尽：NULL 收尾＋终局 envp（x86 bu_exie9）
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.push(e::ldr64(R64::X10, R64::Sp, 112));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X10, R64::X10, R64::X14));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.push(e::str64(R64::X9, R64::Sp, 128));
    // —— D214 预检后置（x86 bu_exi6）：先验纯输入后 OS 操作（宿主 spawn_args
    // 同序——D214 三端同文）。目录给出＝openat(O_DIRECTORY)→失败 die 目录无效；
    // faccessat(fd, path, X_OK) 裸 svc（带 fd 相对形——rt_fs_access 钉死 AT_FDCWD）
    // → close → 非零 die 出口失败；否则 faccessat(AT_FDCWD, path, X_OK, 0)。
    a.place(L_EX8);
    a.push(e::cmp_imm64(R64::X25, 4));
    a.bcond(C64::Ne, L_EX8N);
    a.push(e::ldr64(R64::X0, R64::Sp, 40)); // 目录草稿
    a.push(e::movz64(R64::X1, 0x4000, 0)); // O_RDONLY|O_DIRECTORY（arm64＝0x4000；x86 为 0x10000）
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_OPEN);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_EX8D);
    // die 目录无效（fallthrough）
    a.load_static(R64::X0, SY_EXX_DIR);
    a.push(e::movz64(R64::X1, MSG_EXX_DIR.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EX8D);
    a.push(e::str64(R64::X0, R64::Sp, 136)); // 目录 fd
    a.push(e::ldr64(R64::X0, R64::Sp, 136));
    a.push(e::ldr64(R64::X1, R64::Sp, 32)); // path 草稿
    a.push(e::movz64(R64::X2, 1, 0)); // X_OK
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X8, 48, 0)); // faccessat
    a.push(e::svc(0));
    a.push(e::mov_reg64(R64::X20, R64::X0)); // 结果越 close 存活
    a.push(e::ldr64(R64::X0, R64::Sp, 136));
    a.bl(L_FS_CLOSE);
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Eq, L_EX9);
    // die 出口失败（fallthrough）
    a.load_static(R64::X0, SY_EXX_FAIL);
    a.push(e::movz64(R64::X1, MSG_EXX_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EX8N);
    load_addr(&mut a, R64::X0, (-100i64) as u64); // AT_FDCWD
    a.push(e::ldr64(R64::X1, R64::Sp, 32));
    a.push(e::movz64(R64::X2, 1, 0));
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X8, 48, 0));
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_EX9);
    a.load_static(R64::X0, SY_EXX_FAIL);
    a.push(e::movz64(R64::X1, MSG_EXX_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EX9);
    // 直连执行：目录给出 → chdir（TOCTOU 残面失败＝出口失败——预检已过）；
    // execve 成功＝映像覆盖（不归——POSIX「成功无返回」）
    a.push(e::cmp_imm64(R64::X25, 4));
    a.bcond(C64::Ne, L_EXGO);
    a.push(e::ldr64(R64::X0, R64::Sp, 40));
    a.bl(L_FS_CHDIR);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_EXGO);
    a.load_static(R64::X0, SY_EXX_FAIL);
    a.push(e::movz64(R64::X1, MSG_EXX_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_EXGO);
    a.push(e::ldr64(R64::X0, R64::Sp, 32)); // 程序草稿原文——相对者随 cwd 解析
    a.push(e::ldr64(R64::X1, R64::Sp, 48)); // argv 块
    a.push(e::ldr64(R64::X2, R64::Sp, 128)); // envp（继承或合并局部链）
    a.push(e::movz64(R64::X8, 221, 0)); // execve（arm64 号——D244 表第一手）
    a.push(e::svc(0));
    // 返回＝失败（x0 负 errno）→ 干净 die（可接住）
    a.load_static(R64::X0, SY_EXX_FAIL);
    a.push(e::movz64(R64::X1, MSG_EXX_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // ==================== 幕二续 F3b2：运行（D196/D201——id 67） ====================
    // 语义基准＝x86 runtime.rs bu_run（D196/D201/D213/D214/D198 立法面逐字同判）；
    // 校验区＝出口臂同构转录（消息名 运行）；尾＝stdout pipe(2)＋error pipe2
    // (O_CLOEXEC)＋clone(SIGCHLD)＋子 dup3/close/chdir/execve＋父读环/wait4/
    // errpipe 裁决/信号负码/UTF-8 验/[码, 输出] 数组。局部帧 256B：0 argv 游标／
    // 8 argv 终点／16 argv n（复用＝对数）／24 argv 写游标／32 path 草稿／
    // 40 目录草稿／48 argv 块／56 对游标／64 对终点／72 名 obj／80 名长／
    // 88 草稿 bytes／96 值 obj／104 链基址／112 继承项数·已用数／128 终局 envp／
    // 136 目录 fd／144 stdout 管道 buf→读端／152 stdout 写端／160 err buf→读端／
    // 168 err 写端／176 pid／184 status·errno／192 out obj／200 buf 64KB／
    // 208 chunk len（后＝codeVal tag）／216 chunk obj／224 code／232 输入 fd／240 名草稿。
    a.place(L_BU_RUN);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_RUN1);
    a.push(e::cmp_imm64(R64::X1, 3));
    a.bcond(C64::Eq, L_RUN1);
    a.push(e::cmp_imm64(R64::X1, 4));
    a.bcond(C64::Eq, L_RUN1);
    a.push(e::cmp_imm64(R64::X1, 5));
    a.bcond(C64::Eq, L_RUN1);
    a.load_static(R64::X0, SY_RUN_ARGC);
    a.push(e::movz64(R64::X1, MSG_RUN_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUN1);
    a.push(e::mov_reg64(R64::X24, R64::X2)); // args 基址
    a.push(e::mov_reg64(R64::X25, R64::X1)); // argc
    a.push(e::ldr64(R64::X9, R64::X24, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RUN2);
    a.load_static(R64::X0, SY_RUN_TYPE);
    a.push(e::movz64(R64::X1, MSG_RUN_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_RUN2);
    a.push(e::sub_imm64(R64::X9, R64::X24, 16, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X9, 7)); // TAG_ARR（曾 6＝TAG_FN——D249/D213 夹具同错）
    a.bcond(C64::Eq, L_RUN3);
    a.load_static(R64::X0, SY_RUN_ATYPE);
    a.push(e::movz64(R64::X1, MSG_RUN_ATYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_RUN3);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 256, false));
    a.push(e::movz64(R64::X9, 0, 0));
    a.push(e::str64(R64::X9, R64::Sp, 232)); // 输入 fd 槽（0＝未喂料）
    // 参数表快照（x86 bu_run3 同位）
    a.push(e::sub_imm64(R64::X9, R64::X24, 16, false));
    a.push(e::ldr64(R64::X10, R64::X9, 8));
    a.push(e::ldr64(R64::X11, R64::X10, 8)); // n
    a.push(e::str64(R64::X11, R64::Sp, 16));
    a.push(e::ldr64(R64::X12, R64::X10, 24)); // elems
    a.push(e::str64(R64::X12, R64::Sp, 0));
    a.push(e::movz64(R64::X13, 16, 0));
    a.push(e::mul64(R64::X13, R64::X11, R64::X13));
    a.push(e::add_reg64(R64::X13, R64::X12, R64::X13));
    a.push(e::str64(R64::X13, R64::Sp, 8));
    // path NUL 草稿
    a.push(e::ldr64(R64::X19, R64::X24, 8));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::str64(R64::X0, R64::Sp, 32));
    // D201 目录面（argc>=4——5 参可带输入仍须解析目录）
    a.push(e::cmp_imm64(R64::X25, 4));
    a.bcond(C64::Lt, L_RUN4);
    a.push(e::sub_imm64(R64::X9, R64::X24, 48, false));
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_RUN3D1);
    a.load_static(R64::X0, SY_RUN_DTYPE);
    a.push(e::movz64(R64::X1, MSG_RUN_DTYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_RUN3D1);
    a.push(e::sub_imm64(R64::X9, R64::X24, 48, false));
    a.push(e::ldr64(R64::X19, R64::X9, 8));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::str64(R64::X0, R64::Sp, 40));
    a.place(L_RUN4);
    // argv 块 (n+2)×8（尾 NULL 显式写防御）
    a.push(e::ldr64(R64::X0, R64::Sp, 16));
    a.push(e::add_imm64(R64::X0, R64::X0, 2, false));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X0, R64::X0, R64::X14));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 48));
    a.push(e::str64(R64::X0, R64::Sp, 24));
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::ldr64(R64::X10, R64::Sp, 32));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::add_imm64(R64::X9, R64::X9, 8, false));
    a.push(e::str64(R64::X9, R64::Sp, 24));
    a.place(L_RUN6); // 逐参数环（x86 bu_run7）
    a.push(e::ldr64(R64::X9, R64::Sp, 0));
    a.push(e::ldr64(R64::X10, R64::Sp, 8));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_RUN7);
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X11, 3));
    a.bcond(C64::Eq, L_RUN6S);
    a.load_static(R64::X0, SY_RUN_ETYP);
    a.push(e::movz64(R64::X1, MSG_RUN_ETYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.bl(L_DIETYP);
    a.place(L_RUN6S);
    a.push(e::ldr64(R64::X19, R64::X9, 8));
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_FS_PATH);
    a.push(e::ldr64(R64::X12, R64::Sp, 24));
    a.push(e::str64(R64::X0, R64::X12, 0));
    a.push(e::add_imm64(R64::X12, R64::X12, 8, false));
    a.push(e::str64(R64::X12, R64::Sp, 24));
    a.push(e::ldr64(R64::X9, R64::Sp, 0));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 0));
    a.b(L_RUN6);
    a.place(L_RUN7);
    a.push(e::ldr64(R64::X9, R64::Sp, 24));
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::str64(R64::X10, R64::X9, 0));
    // —— D201 环境表：继承＋覆盖合并（出口臂同构——RUN 消息面） ——
    a.push(e::cmp_imm64(R64::X25, 3));
    a.bcond(C64::Cs, L_RUNE_G);
    a.b(L_RUNEZ);
    a.place(L_RUNE_G);
    a.push(e::sub_imm64(R64::X9, R64::X24, 32, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, 5));
    a.bcond(C64::Eq, L_RUNEZ);
    a.push(e::cmp_imm64(R64::X10, 7)); // TAG_ARR（曾 6＝TAG_FN——D249/D213 同类误判补修）
    a.bcond(C64::Eq, L_RUNE1);
    a.load_static(R64::X0, SY_RUN_PTYP);
    a.push(e::movz64(R64::X1, MSG_RUN_PTYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP);
    a.place(L_RUNEZ);
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X9, R64::X9, 0));
    a.push(e::str64(R64::X9, R64::Sp, 128));
    a.b(L_RUNPC);
    a.place(L_RUNE1);
    a.push(e::sub_imm64(R64::X9, R64::X24, 32, false));
    a.push(e::ldr64(R64::X10, R64::X9, 8));
    a.push(e::ldr64(R64::X11, R64::X10, 8));
    a.push(e::str64(R64::X11, R64::Sp, 16));
    a.push(e::ldr64(R64::X12, R64::X10, 24));
    a.push(e::str64(R64::X12, R64::Sp, 56));
    a.push(e::movz64(R64::X13, 16, 0));
    a.push(e::mul64(R64::X13, R64::X11, R64::X13));
    a.push(e::add_reg64(R64::X13, R64::X12, R64::X13));
    a.push(e::str64(R64::X13, R64::Sp, 64));
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X15, R64::X9, 0));
    a.push(e::movz64(R64::X14, 0, 0));
    a.place(L_RUNE2);
    a.push(e::ldr64(R64::X16, R64::X15, 0));
    a.push(e::add_imm64(R64::X15, R64::X15, 8, false));
    a.cbz(R64::X16, L_RUNE3);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.b(L_RUNE2);
    a.place(L_RUNE3);
    a.push(e::str64(R64::X14, R64::Sp, 112));
    a.push(e::ldr64(R64::X0, R64::Sp, 112));
    a.push(e::ldr64(R64::X16, R64::Sp, 16));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X16));
    a.push(e::add_imm64(R64::X0, R64::X0, 2, false));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X0, R64::X0, R64::X14));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 104));
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X1, R64::X9, 0));
    a.push(e::ldr64(R64::X2, R64::Sp, 112));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X2, R64::X2, R64::X14));
    a.bl(L_MEMCPY);
    a.place(L_RUNE4);
    a.push(e::ldr64(R64::X9, R64::Sp, 56));
    a.push(e::ldr64(R64::X10, R64::Sp, 64));
    a.push(e::cmp_reg64(R64::X9, R64::X10));
    a.bcond(C64::Cs, L_RUNEH);
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X11, 7)); // TAG_ARR（曾 6＝TAG_FN——D249/D213 同类误判补修）
    a.bcond(C64::Eq, L_RUNE5);
    a.load_static(R64::X0, SY_RUN_PITYP);
    a.push(e::movz64(R64::X1, MSG_RUN_PITYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X11));
    a.bl(L_DIETYP);
    a.place(L_RUNE5);
    a.push(e::ldr64(R64::X26, R64::X9, 8));
    a.push(e::ldr64(R64::X12, R64::X26, 8));
    a.push(e::cmp_imm64(R64::X12, 2));
    a.bcond(C64::Eq, L_RUNE6);
    a.load_static(R64::X0, SY_RUN_PITEM);
    a.push(e::movz64(R64::X1, MSG_RUN_PITEM.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNE6);
    a.push(e::ldr64(R64::X27, R64::X26, 24));
    a.push(e::ldr64(R64::X12, R64::X27, 0));
    a.push(e::cmp_imm64(R64::X12, 3));
    a.bcond(C64::Eq, L_RUNE7);
    a.load_static(R64::X0, SY_RUN_PNTYP);
    a.push(e::movz64(R64::X1, MSG_RUN_PNTYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X12));
    a.bl(L_DIETYP);
    a.place(L_RUNE7);
    a.push(e::ldr64(R64::X11, R64::X27, 8));
    a.push(e::str64(R64::X11, R64::Sp, 72));
    a.push(e::ldr64(R64::X12, R64::X27, 16));
    a.push(e::cmp_imm64(R64::X12, 3));
    a.bcond(C64::Eq, L_RUNE7A);
    a.load_static(R64::X0, SY_RUN_PVTYP);
    a.push(e::movz64(R64::X1, MSG_RUN_PVTYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X12));
    a.bl(L_DIETYP);
    a.place(L_RUNE7A);
    a.push(e::ldr64(R64::X26, R64::X27, 24));
    a.push(e::str64(R64::X26, R64::Sp, 96));
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X13, R64::X26, 8));
    a.push(e::str64(R64::X13, R64::Sp, 80));
    a.cbnz(R64::X13, L_RUNE7D0);
    a.load_static(R64::X0, SY_ENV_EMPTY);
    a.push(e::movz64(R64::X1, MSG_ENV_EMPTY.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNE7D0);
    a.push(e::add_imm64(R64::X14, R64::X26, 16, false));
    a.place(L_RUNE7D);
    a.cbz(R64::X13, L_RUNE7F);
    a.push(e::ldrb32(R64::X15, R64::X14, 0));
    a.cbnz(R64::X15, L_RUNE7D1);
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNE7D1);
    a.push(e::cmp_imm64(R64::X15, 61));
    a.bcond(C64::Ne, L_RUNE7D2);
    a.load_static(R64::X0, SY_ENV_EQ);
    a.push(e::movz64(R64::X1, MSG_ENV_EQ.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNE7D2);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_RUNE7D);
    a.place(L_RUNE7F);
    a.push(e::ldr64(R64::X26, R64::Sp, 96));
    a.push(e::ldr64(R64::X13, R64::X26, 8));
    a.push(e::add_imm64(R64::X14, R64::X26, 16, false));
    a.place(L_RUNE7G);
    a.cbz(R64::X13, L_RUNE8);
    a.push(e::ldrb32(R64::X15, R64::X14, 0));
    a.cbnz(R64::X15, L_RUNE7G1);
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNE7G1);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_RUNE7G);
    a.place(L_RUNE8);
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X27, R64::Sp, 96));
    a.push(e::ldr64(R64::X0, R64::X26, 8));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.push(e::ldr64(R64::X14, R64::X27, 8));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X14));
    a.push(e::add_imm64(R64::X0, R64::X0, 1, false));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 88));
    a.push(e::add_imm64(R64::X1, R64::X26, 16, false));
    a.push(e::ldr64(R64::X2, R64::X26, 8));
    a.bl(L_MEMCPY);
    a.push(e::ldr64(R64::X9, R64::Sp, 88));
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X10, R64::X26, 8));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::movz64(R64::X10, 61, 0));
    a.push(e::strb32(R64::X10, R64::X9, 0));
    a.push(e::add_imm64(R64::X0, R64::X9, 1, false));
    a.push(e::ldr64(R64::X27, R64::Sp, 96));
    a.push(e::add_imm64(R64::X1, R64::X27, 16, false));
    a.push(e::ldr64(R64::X2, R64::X27, 8));
    a.bl(L_MEMCPY);
    a.push(e::ldr64(R64::X9, R64::Sp, 88));
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X10, R64::X26, 8));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::ldr64(R64::X27, R64::Sp, 96));
    a.push(e::ldr64(R64::X10, R64::X27, 8));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::strb32(R64::X10, R64::X9, 0));
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.push(e::ldr64(R64::X10, R64::Sp, 112));
    a.place(L_RUNEA);
    a.cbz(R64::X10, L_RUNEF);
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::ldr64(R64::X12, R64::Sp, 88));
    a.push(e::ldr64(R64::X26, R64::Sp, 72));
    a.push(e::ldr64(R64::X13, R64::X26, 8));
    a.place(L_RUNEB);
    a.cbz(R64::X13, L_RUNEC);
    a.push(e::ldrb32(R64::X14, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X14, 61));
    a.bcond(C64::Eq, L_RUNEE);
    a.push(e::ldrb32(R64::X15, R64::X12, 0));
    a.push(e::cmp_reg64(R64::X14, R64::X15));
    a.bcond(C64::Ne, L_RUNEE);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_RUNEB);
    a.place(L_RUNEC);
    a.push(e::ldrb32(R64::X14, R64::X11, 0));
    a.push(e::cmp_imm64(R64::X14, 61));
    a.bcond(C64::Eq, L_RUNED);
    a.b(L_RUNEE);
    a.place(L_RUNED);
    a.push(e::ldr64(R64::X12, R64::Sp, 88));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.b(L_RUNEG);
    a.place(L_RUNEE);
    a.push(e::add_imm64(R64::X9, R64::X9, 8, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_RUNEA);
    a.place(L_RUNEF);
    a.push(e::ldr64(R64::X12, R64::Sp, 88));
    a.push(e::str64(R64::X12, R64::X9, 0));
    a.push(e::ldr64(R64::X14, R64::Sp, 112));
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::str64(R64::X14, R64::Sp, 112));
    a.place(L_RUNEG);
    a.push(e::ldr64(R64::X9, R64::Sp, 56));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::str64(R64::X9, R64::Sp, 56));
    a.b(L_RUNE4);
    a.place(L_RUNEH);
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.push(e::ldr64(R64::X10, R64::Sp, 112));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X10, R64::X10, R64::X14));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::movz64(R64::X10, 0, 0));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::ldr64(R64::X9, R64::Sp, 104));
    a.push(e::str64(R64::X9, R64::Sp, 128));
    // —— D214 预检后置（出口臂同构——RUN 文案面） ——
    a.place(L_RUNPC);
    // 之二十一：第 5 参 输入（文字/空）——纯输入校验后 memfd_create(279)+写全+lseek(62,0)
    a.push(e::cmp_imm64(R64::X25, 5));
    a.bcond(C64::Lt, L_RUNID);
    a.push(e::sub_imm64(R64::X9, R64::X24, 64, false));
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // args[4] tag
    a.push(e::cmp_imm64(R64::X10, 5)); // TAG_NULL
    a.bcond(C64::Eq, L_RUNID);
    a.push(e::cmp_imm64(R64::X10, 3)); // TAG_STR
    a.bcond(C64::Eq, L_RUNIS0);
    a.load_static(R64::X0, SY_RUN_ITYP);
    a.push(e::movz64(R64::X1, MSG_RUN_ITYP.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X10));
    a.bl(L_DIETYP);
    a.place(L_RUNIS0);
    // name "i\0" 写 Sp+240（8B 存 105）→ memfd_create(name, 0)
    a.push(e::movz64(R64::X9, 105, 0));
    a.push(e::str64(R64::X9, R64::Sp, 240));
    a.push(e::add_imm64(R64::X0, R64::Sp, 240, false));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X8, 279, 0));
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_RUNIM);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNIM);
    a.push(e::str64(R64::X0, R64::Sp, 232));
    // 源串 StrObj*（[X24-56]）→ X19；len X20；bytes X21
    a.push(e::sub_imm64(R64::X19, R64::X24, 56, false));
    a.push(e::ldr64(R64::X19, R64::X19, 0));
    a.push(e::ldr64(R64::X20, R64::X19, 8));
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false));
    a.place(L_RUNIW);
    a.cbz(R64::X20, L_RUNIS);
    a.push(e::ldr64(R64::X0, R64::Sp, 232));
    a.push(e::mov_reg64(R64::X1, R64::X21));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.push(e::movz64(R64::X8, 64, 0)); // write
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Lt, L_RUNIF);
    a.bcond(C64::Eq, L_RUNIF);
    a.push(e::add_reg64(R64::X21, R64::X21, R64::X0));
    a.push(e::sub_reg64(R64::X20, R64::X20, R64::X0));
    a.b(L_RUNIW);
    a.place(L_RUNIS);
    a.push(e::ldr64(R64::X0, R64::Sp, 232));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::movz64(R64::X8, 62, 0)); // lseek SEEK_SET 0
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_RUNID);
    a.place(L_RUNIF);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNID);
    a.push(e::cmp_imm64(R64::X25, 4));
    a.bcond(C64::Lt, L_RUN6N);
    a.push(e::ldr64(R64::X0, R64::Sp, 40));
    a.push(e::movz64(R64::X1, 0x4000, 0)); // O_RDONLY|O_DIRECTORY（arm64＝0x4000；x86 为 0x10000）
    a.push(e::movz64(R64::X2, 0, 0));
    a.bl(L_FS_OPEN);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_RUN6D);
    a.load_static(R64::X0, SY_RUN_DIR);
    a.push(e::movz64(R64::X1, MSG_RUN_DIR.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUN6D);
    a.push(e::str64(R64::X0, R64::Sp, 136));
    a.push(e::ldr64(R64::X0, R64::Sp, 136));
    a.push(e::ldr64(R64::X1, R64::Sp, 32));
    a.push(e::movz64(R64::X2, 1, 0));
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X8, 48, 0));
    a.push(e::svc(0));
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.push(e::ldr64(R64::X0, R64::Sp, 136));
    a.bl(L_FS_CLOSE);
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Eq, L_RUNP);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUN6N);
    load_addr(&mut a, R64::X0, (-100i64) as u64);
    a.push(e::ldr64(R64::X1, R64::Sp, 32));
    a.push(e::movz64(R64::X2, 1, 0));
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X8, 48, 0));
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_RUNP);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // —— pipe 入口（D213 error pipe＋stdout 管道＋clone——x86 bu_runp 同序） ——
    a.place(L_RUNP);
    // stdout pipe：rt_str_new(8)→pipe2(buf, 0)（arm64 无裸 pipe——pipe2 零旗同形）
    a.push(e::movz64(R64::X0, 8, 0));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 144));
    a.push(e::mov_reg64(R64::X0, R64::X0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X8, 59, 0)); // pipe2
    a.push(e::svc(0));
    a.cbz(R64::X0, L_RUN9);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUN9);
    // 拆 fd 对：低 32＝读端、高 32＝写端（ubfx——x86 shl32+shr32 同法）
    a.push(e::ldr64(R64::X9, R64::Sp, 144));
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::ubfx64(R64::X11, R64::X10, 0, 32));
    a.push(e::ubfx64(R64::X12, R64::X10, 32, 32));
    a.push(e::str64(R64::X11, R64::Sp, 144));
    a.push(e::str64(R64::X12, R64::Sp, 152));
    // error pipe：pipe2(buf, O_CLOEXEC＝0x80000)——execve 成功两端随 exec 自闭
    a.push(e::movz64(R64::X0, 8, 0));
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 160));
    a.push(e::mov_reg64(R64::X0, R64::X0));
    a.push(e::movz64(R64::X1, 8, 1)); // O_CLOEXEC＝0x80000（imm16=8 hw=1）
    a.push(e::movz64(R64::X8, 59, 0));
    a.push(e::svc(0));
    a.cbz(R64::X0, L_RUN9E);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUN9E);
    a.push(e::ldr64(R64::X10, R64::Sp, 160));
    a.push(e::ldr64(R64::X10, R64::X10, 0));
    a.push(e::ubfx64(R64::X11, R64::X10, 0, 32));
    a.push(e::ubfx64(R64::X12, R64::X10, 32, 32));
    a.push(e::str64(R64::X11, R64::Sp, 160));
    a.push(e::str64(R64::X12, R64::Sp, 168));
    // clone(SIGCHLD＝17)——arm64 无 fork（D244 纠错）；man7：末两参倒序但全
    // 指针 NULL 无碍；返回 0＝子／pid＝父
    a.push(e::movz64(R64::X0, 17, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X4, 0, 0));
    a.push(e::movz64(R64::X8, 220, 0));
    a.push(e::svc(0));
    a.cbz(R64::X0, L_RUNC);
    a.push(e::mov_reg64(R64::X10, R64::X0));
    a.push(e::str64(R64::X10, R64::Sp, 176)); // pid 入槽（D200 修——wait4 精确等）
    a.push(e::cmp_imm64(R64::X10, 0));
    a.bcond(C64::Ge, L_RUNP1);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    // —— 子：dup3(写端,1)→close 读端/写端/err读端→（目录）chdir→execve——
    //（失败）errno 写 error pipe→exit 126/127（arm64 exit 93）
    a.place(L_RUNC);
    a.push(e::ldr64(R64::X0, R64::Sp, 152));
    a.push(e::movz64(R64::X1, 1, 0));
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::movz64(R64::X8, 24, 0)); // dup3（arm64 无裸 dup2——flags=0 同形）
    a.push(e::svc(0));
    a.push(e::ldr64(R64::X0, R64::Sp, 144));
    a.bl(L_FS_CLOSE);
    a.push(e::ldr64(R64::X0, R64::Sp, 152));
    a.bl(L_FS_CLOSE);
    a.push(e::ldr64(R64::X0, R64::Sp, 160));
    a.bl(L_FS_CLOSE);
    // 输入 memfd → fd0（dup3）＋关原 fd（0 哨兵跳过）
    a.push(e::ldr64(R64::X9, R64::Sp, 232));
    a.cbz(R64::X9, L_RUNCI_SKIP);
    a.push(e::ldr64(R64::X0, R64::Sp, 232));
    a.push(e::movz64(R64::X1, 0, 0));
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::movz64(R64::X8, 24, 0)); // dup3
    a.push(e::svc(0));
    a.push(e::ldr64(R64::X0, R64::Sp, 232));
    a.bl(L_FS_CLOSE);
    a.place(L_RUNCI_SKIP);
    a.push(e::cmp_imm64(R64::X25, 4));
    a.bcond(C64::Lt, L_RUNCX);
    a.push(e::ldr64(R64::X0, R64::Sp, 40));
    a.bl(L_FS_CHDIR);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_RUNCX);
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0)); // neg errno
    a.push(e::str64(R64::X0, R64::Sp, 184));
    a.push(e::ldr64(R64::X0, R64::Sp, 168));
    a.push(e::add_imm64(R64::X1, R64::Sp, 184, false));
    a.push(e::movz64(R64::X2, 4, 0));
    a.push(e::movz64(R64::X8, 64, 0)); // write
    a.push(e::svc(0));
    a.push(e::movz64(R64::X0, 126, 0));
    a.push(e::movz64(R64::X8, 93, 0)); // exit
    a.push(e::svc(0));
    a.place(L_RUNCX);
    a.push(e::ldr64(R64::X0, R64::Sp, 32)); // 程序原文——相对者随子 cwd 解析
    a.push(e::ldr64(R64::X1, R64::Sp, 48));
    a.push(e::ldr64(R64::X2, R64::Sp, 128));
    a.push(e::movz64(R64::X8, 221, 0)); // execve
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_RUNP1); // 不可达防御（真内核成功＝映像替换）
    a.push(e::sub_reg64(R64::X0, R64::Zr, R64::X0));
    a.push(e::str64(R64::X0, R64::Sp, 184));
    a.push(e::ldr64(R64::X0, R64::Sp, 168));
    a.push(e::add_imm64(R64::X1, R64::Sp, 184, false));
    a.push(e::movz64(R64::X2, 4, 0));
    a.push(e::movz64(R64::X8, 64, 0));
    a.push(e::svc(0));
    a.push(e::movz64(R64::X0, 127, 0));
    a.push(e::movz64(R64::X8, 93, 0));
    a.push(e::svc(0));
    // —— 父：close err写端/写端→out＝空串→buf 64KB→读至 EOF（rt_str_cat 逐段）
    // →wait4→errpipe 裁决→信号负码→close 读端→UTF-8 验→[码, 输出] 数组 ——
    a.place(L_RUNP1);
    a.push(e::ldr64(R64::X0, R64::Sp, 168));
    a.bl(L_FS_CLOSE);
    a.push(e::ldr64(R64::X0, R64::Sp, 152));
    a.bl(L_FS_CLOSE);
    // 父 close 输入 fd（若有）
    a.push(e::ldr64(R64::X9, R64::Sp, 232));
    a.cbz(R64::X9, L_RUNPI_SKIP);
    a.push(e::ldr64(R64::X0, R64::Sp, 232));
    a.bl(L_FS_CLOSE);
    a.place(L_RUNPI_SKIP);
    a.push(e::movz64(R64::X0, 0, 0));
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X10, R64::X0, 16, false));
    a.push(e::str64(R64::X10, R64::Sp, 192)); // out obj
    a.push(e::movz64(R64::X0, 1, 1)); // 65536（D245 教训：imm16=0 且 hw≠0 仍零）
    a.bl(L_STRNEW);
    a.push(e::str64(R64::X0, R64::Sp, 200)); // buf
    a.place(L_RUNR1);
    a.push(e::ldr64(R64::X0, R64::Sp, 144));
    a.push(e::ldr64(R64::X1, R64::Sp, 200));
    a.push(e::movz64(R64::X2, 1, 1)); // 65536
    a.push(e::movz64(R64::X8, 63, 0)); // read
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Lt, L_RUNRF);
    a.bcond(C64::Eq, L_RUNW);
    a.push(e::str64(R64::X0, R64::Sp, 208)); // chunk len
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X10, R64::X0, 16, false));
    a.push(e::str64(R64::X10, R64::Sp, 216)); // chunk obj
    a.push(e::ldr64(R64::X9, R64::Sp, 216));
    a.push(e::add_imm64(R64::X0, R64::X9, 16, false));
    a.push(e::ldr64(R64::X1, R64::Sp, 200));
    a.push(e::ldr64(R64::X2, R64::Sp, 208));
    a.bl(L_MEMCPY);
    a.push(e::ldr64(R64::X0, R64::Sp, 192));
    a.push(e::ldr64(R64::X1, R64::Sp, 216));
    a.bl(L_STRCAT);
    a.push(e::str64(R64::X0, R64::Sp, 192));
    a.b(L_RUNR1);
    a.place(L_RUNRF);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNW);
    // wait4(pid, &status, 0, NULL)
    a.push(e::ldr64(R64::X0, R64::Sp, 176));
    a.push(e::add_imm64(R64::X1, R64::Sp, 184, false));
    a.push(e::movz64(R64::X2, 0, 0));
    a.push(e::movz64(R64::X3, 0, 0));
    a.push(e::movz64(R64::X8, 260, 0));
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Ge, L_RUNW1);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNW1);
    // D213 error pipe 裁决：EOF(0)＝exec 成功真出口；4B（errno 面）＝失败
    a.push(e::ldr64(R64::X0, R64::Sp, 160));
    a.push(e::add_imm64(R64::X1, R64::Sp, 184, false));
    a.push(e::movz64(R64::X2, 4, 0));
    a.push(e::movz64(R64::X8, 63, 0)); // read
    a.push(e::svc(0));
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_RUNEP);
    a.push(e::ldr64(R64::X0, R64::Sp, 160));
    a.bl(L_FS_CLOSE);
    a.load_static(R64::X0, SY_RUN_FAIL);
    a.push(e::movz64(R64::X1, MSG_RUN_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNEP);
    a.push(e::ldr64(R64::X0, R64::Sp, 160));
    a.bl(L_FS_CLOSE);
    // status 低 16 位两次 ldrb（帧栈垃圾免疫——免 and 全宽掩码形）
    a.push(e::ldrb32(R64::X9, R64::Sp, 184)); // 低字节＝信号域
    a.cbnz(R64::X9, L_RUNSIG);
    a.push(e::ldrb32(R64::X9, R64::Sp, 185)); // 第二字节＝WEXITSTATUS
    a.b(L_RUNCD);
    a.place(L_RUNSIG);
    // 信号终止 → -(信号号)（Python 前例）
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X9));
    a.place(L_RUNCD);
    a.push(e::str64(R64::X9, R64::Sp, 224)); // code
    a.push(e::ldr64(R64::X0, R64::Sp, 144));
    a.bl(L_FS_CLOSE); // close 读端
    // D198：输出严格 UTF-8（D090 家族——子回收读端关后验最稳）
    a.push(e::ldr64(R64::X9, R64::Sp, 192));
    a.push(e::ldr64(R64::X1, R64::X9, 8));
    a.push(e::add_imm64(R64::X0, R64::X9, 16, false));
    a.bl(L_UTF8OK);
    a.cbnz(R64::X0, L_RUNUTF8);
    a.load_static(R64::X0, SY_RUN_UTF8);
    a.push(e::movz64(R64::X1, MSG_RUN_UTF8.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RUNUTF8);
    // 结果 Vals 降序（rt_arr_new 契约：src＝末元素＝codeVal；elem0＝{INT, code}、
    // elem1＝{STR, out}——成品 [码, 输出]；槽复用：128/136＝outVal（envp/目录
    // fd 死后）、144/152＝codeVal（读端/写端死后））
    a.push(e::movz64(R64::X10, 3, 0));
    a.push(e::str64(R64::X10, R64::Sp, 128));
    a.push(e::ldr64(R64::X10, R64::Sp, 192));
    a.push(e::str64(R64::X10, R64::Sp, 136));
    a.push(e::movz64(R64::X10, 1, 0));
    a.push(e::str64(R64::X10, R64::Sp, 144));
    a.push(e::ldr64(R64::X10, R64::Sp, 224));
    a.push(e::str64(R64::X10, R64::Sp, 152));
    a.push(e::movz64(R64::X0, 2, 0));
    a.push(e::add_imm64(R64::X1, R64::Sp, 144, false));
    a.bl(L_ARRNEW);
    // 还局部帧（运行臂经 BU_DONE 返回——出口臂终形无返回故无此步；
    // 曾 sub 240 未还即 ret＝跳进 RW 区——尾迹回溯父驱动环擒获）
    a.push(e::add_imm64(R64::Sp, R64::Sp, 256, false));
    a.push(e::mov_reg64(R64::X1, R64::X0)); // payload＝ArrObj
    a.push(e::movz64(R64::X0, 7, 0)); // TAG_ARR（曾 6＝TAG_FN——选择器消费 r【0】 即 die；夹具同错本批修正）
    a.place(L_BU_DONE);
    a.push(e::ldp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    a.push(e::ldp64(R64::X25, R64::X26, R64::Sp, 64, PairMode::Off));
    a.push(e::ldp64(R64::X23, R64::X24, R64::Sp, 48, PairMode::Off));
    a.push(e::ldp64(R64::X21, R64::X22, R64::Sp, 32, PairMode::Off));
    a.push(e::ldp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    a.push(e::ldp64(R64::X29, R64::X30, R64::Sp, 96, PairMode::Post));
    a.push(e::ret());
    // ==================== D283：数值 10／时钟 13／写错流 47 ====================
    // 语义基准＝x86 runtime.rs bu_va/bu_ck/bu_ws（逐字同判）；只换编码不换语义。
    // 三臂置于 L_BU_DONE 的 ret 之后：不可落入（分派直达），尾随段无 fall-through。
    // —— 数值：单字符 ASCII 数位文字 → 0..9 整数（x86 审计修：多字符曾静默
    //    取首字节；单字符契约三端对齐——先验 argc、类型、字节长，再验数位）——
    a.place(L_BU_VA);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_VA_1);
    a.load_static(R64::X0, SY_VAL_ARGC);
    a.push(e::movz64(R64::X1, MSG_VAL_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_VA_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_VA_2);
    a.load_static(R64::X0, SY_VAL_TYPE);
    a.push(e::movz64(R64::X1, MSG_VAL_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_VA_2);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X10, R64::X19, 8)); // 字节长
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Eq, L_VA_3);
    a.load_static(R64::X0, SY_VAL_DIGIT);
    a.push(e::movz64(R64::X1, MSG_VAL_DIGIT.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_VA_3);
    a.push(e::ldrb32(R64::X1, R64::X19, 16)); // 首字节
    a.push(e::sub_imm64(R64::X1, R64::X1, b'0' as u16, false));
    a.push(e::cmp_imm64(R64::X1, 9));
    a.bcond(C64::Hi, L_VA_BAD); // 无符号 >9（含 <'0' 下溢）→ 非数位
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    a.place(L_VA_BAD);
    a.load_static(R64::X0, SY_VAL_DIGIT);
    a.push(e::movz64(R64::X1, MSG_VAL_DIGIT.len() as u16, 0));
    a.bl(L_DIE);
    // —— 时钟：epoch 秒浮点（clock_gettime(CLOCK_REALTIME)＝113；timespec 双 i64）
    //    secs + nsec/1e9；VM secs_f64 同式（x86 bu_ck 逐字同）——
    a.place(L_BU_CK);
    a.push(e::cmp_imm64(R64::X1, 0));
    a.bcond(C64::Eq, L_CK_0);
    a.load_static(R64::X0, SY_CK_ARGC);
    a.push(e::movz64(R64::X1, MSG_CK_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_CK_0);
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 32, false)); // 16 对齐 timespec 槽
    a.push(e::mov_sp64(R64::X1)); // ADD x1, sp, #0（ORR 形把 31 读作 XZR——房规）
    a.push(e::movz64(R64::X0, 0, 0)); // CLOCK_REALTIME
    a.push(e::movz64(R64::X8, 113, 0)); // clock_gettime
    a.push(e::svc(0));
    a.push(e::ldr64(R64::X9, R64::Sp, 0)); // tv_sec
    a.push(e::scvtf_d(0, R64::X9));
    a.push(e::ldr64(R64::X9, R64::Sp, 8)); // tv_nsec
    a.push(e::scvtf_d(1, R64::X9));
    load_addr(&mut a, R64::X10, 1e9f64.to_bits());
    a.push(e::fmov_d_gpr(2, R64::X10)); // d2 = 1e9
    a.push(e::fdiv_d(1, 1, 2));
    a.push(e::fadd_d(0, 0, 1));
    a.push(e::fmov_gpr_d(R64::X1, 0));
    a.push(e::add_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::movz64(R64::X0, 2, 0)); // TAG_FLT
    a.b(L_BU_DONE);
    // —— 写错流（D170 第 47 对）：文字原样写 stderr（不补 \n）；返回 空 ——
    // rt_write 自身对不可恢复写失败 exit(127)——stderr 恒开 fd2，无独立错误码。
    a.place(L_BU_WS);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_WS_1);
    a.load_static(R64::X0, SY_WS_ARGC);
    a.push(e::movz64(R64::X1, MSG_WS_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_WS_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_WS_2);
    a.load_static(R64::X0, SY_WS_TYPE);
    a.push(e::movz64(R64::X1, MSG_WS_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_WS_2);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X2, R64::X19, 8)); // 字节长
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::movz64(R64::X0, 2, 0)); // fd 2 stderr
    a.bl(L_WRITE);
    a.push(e::movz64(R64::X0, 5, 0)); // TAG_NULL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // ==================== D284：拆行 11／修改时间 62 ====================
    // 语义基准＝x86 runtime.rs bu_ln/bu_mt（逐字同判）；只换编码不换语义。
    // —— 拆行：\n 切分；空串→空数组；尾终止符不产空行（D065 行界律）。
    //    两相：数行→bump 写排（降址）→rt_arr_new（src＝末槽，M4-13 契约）。
    //    X19=StrObj*／X20=总长／X21=字节基址／X22=段数／X23=写排基址／
    //    X24=写游标（排他顶，逐段 −16）／X25=段起点／X26=扫描游标／X27=剩余 ——
    a.place(L_BU_LN);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_LN_1);
    a.load_static(R64::X0, SY_LINES_ARGC);
    a.push(e::movz64(R64::X1, MSG_LINES_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_LN_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_LN_2);
    a.load_static(R64::X0, SY_LINES_TYPE);
    a.push(e::movz64(R64::X1, MSG_LINES_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_LN_2);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // 总长
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // 字节基址
    a.cbnz(R64::X20, L_LN_3);
    // 空串 → 空数组（x86 bu_ln2 同判）
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::mov_reg64(R64::X1, R64::X2));
    a.bl(L_ARRNEW);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 7, 0));
    a.b(L_BU_DONE);
    a.place(L_LN_3);
    a.push(e::movz64(R64::X22, 0, 0)); // 段数
    a.push(e::mov_reg64(R64::X9, R64::X21));
    a.push(e::mov_reg64(R64::X10, R64::X20));
    a.place(L_LN_CLP); // 数换行
    a.cbz(R64::X10, L_LN_CDN);
    a.push(e::ldrb32(R64::X11, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X11, b'\n' as u16));
    a.bcond(C64::Ne, L_LN_CS);
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false));
    a.place(L_LN_CS);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_LN_CLP);
    a.place(L_LN_CDN);
    a.push(e::add_imm64(R64::X22, R64::X22, 1, false)); // 段数＝换行数＋1
    // D065：末字节为 \n 时段数减一（尾终止符不产空行）
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X20));
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::ldrb32(R64::X10, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X10, b'\n' as u16));
    a.bcond(C64::Ne, L_LN_NT);
    a.push(e::sub_imm64(R64::X22, R64::X22, 1, false));
    a.place(L_LN_NT);
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X0, R64::X22, R64::X10));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // 写排基址
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X24, R64::X22, R64::X10));
    a.push(e::add_reg64(R64::X24, R64::X23, R64::X24)); // 排他顶
    a.push(e::mov_reg64(R64::X25, R64::X21)); // 段起点
    a.push(e::mov_reg64(R64::X26, R64::X21)); // 扫描游标
    a.push(e::mov_reg64(R64::X27, R64::X20)); // 剩余
    a.place(L_LN_LP);
    a.cbz(R64::X27, L_LN_LAST);
    a.push(e::ldrb32(R64::X9, R64::X26, 0));
    a.push(e::cmp_imm64(R64::X9, b'\n' as u16));
    a.bcond(C64::Eq, L_LN_CUT);
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.push(e::sub_imm64(R64::X27, R64::X27, 1, false));
    a.b(L_LN_LP);
    a.place(L_LN_CUT);
    a.push(e::sub_reg64(R64::X9, R64::X26, R64::X25)); // 段长
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X24, R64::X24, 16, false));
    a.push(e::movz64(R64::X10, 3, 0));
    a.push(e::str64(R64::X10, R64::X24, 0)); // TAG_STR
    a.push(e::sub_imm64(R64::X12, R64::X0, 16, false));
    a.push(e::str64(R64::X12, R64::X24, 8)); // pay
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.push(e::sub_reg64(R64::X2, R64::X26, R64::X25));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X25, R64::X26, 1, false)); // 越过 \n
    a.push(e::add_imm64(R64::X26, R64::X26, 1, false));
    a.push(e::sub_imm64(R64::X27, R64::X27, 1, false));
    a.b(L_LN_LP);
    a.place(L_LN_LAST);
    a.push(e::add_reg64(R64::X9, R64::X21, R64::X20)); // 源尾
    a.push(e::sub_reg64(R64::X19, R64::X9, R64::X25)); // 末段长
    a.cbz(R64::X19, L_LN_ARR);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_STRNEW);
    a.push(e::sub_imm64(R64::X24, R64::X24, 16, false));
    a.push(e::movz64(R64::X10, 3, 0));
    a.push(e::str64(R64::X10, R64::X24, 0));
    a.push(e::sub_imm64(R64::X12, R64::X0, 16, false));
    a.push(e::str64(R64::X12, R64::X24, 8));
    a.push(e::mov_reg64(R64::X1, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X19));
    a.bl(L_MEMCPY);
    a.place(L_LN_ARR);
    a.push(e::mov_reg64(R64::X0, R64::X22)); // 段数
    a.push(e::movz64(R64::X10, 16, 0));
    a.push(e::mul64(R64::X1, R64::X22, R64::X10));
    a.push(e::sub_imm64(R64::X1, R64::X1, 16, false));
    a.push(e::add_reg64(R64::X1, R64::X23, R64::X1)); // src＝末槽
    a.bl(L_ARRNEW);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 7, 0)); // TAG_ARR
    a.b(L_BU_DONE);
    // —— 修改时间：newfstatat flags=0（跟随链）→ st_mtim@88/96 → 亚秒浮点秒。
    //    1970 前 sec 可负、nsec 恒非负——sec + nsec/1e9 仍正确（x86 bu_mt 同式）；
    //    asm-generic stat 的 st_mtim 偏移与 x86-64 同为 88/96（D245 布局锚）。——
    a.place(L_BU_MT);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_MT_1);
    a.load_static(R64::X0, SY_MT_ARGC);
    a.push(e::movz64(R64::X1, MSG_MT_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_MT_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_MT_2);
    a.load_static(R64::X0, SY_MT_TYPE);
    a.push(e::movz64(R64::X1, MSG_MT_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_MT_2);
    a.push(e::mov_reg64(R64::X24, R64::X2));
    a.push(e::ldr64(R64::X25, R64::X24, 8)); // StrObj*
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.bl(L_FS_PATH); // NUL 验＋NUL 终结草稿
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X0, 128, 0));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X20, R64::X0)); // stat 缓冲
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::mov_reg64(R64::X1, R64::X20));
    a.push(e::movz64(R64::X2, 0, 0)); // flags=0 跟随链
    a.bl(L_FS_STAT);
    a.push(e::cmp_imm64(R64::X0, 0));
    a.bcond(C64::Eq, L_MT_OK);
    a.load_static(R64::X0, SY_MT_FAIL);
    a.push(e::movz64(R64::X1, MSG_MT_FAIL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_MT_OK);
    a.push(e::ldr64(R64::X9, R64::X20, 88)); // st_mtim.tv_sec
    a.push(e::scvtf_d(0, R64::X9));
    a.push(e::ldr64(R64::X9, R64::X20, 96)); // tv_nsec
    a.push(e::scvtf_d(1, R64::X9));
    load_addr(&mut a, R64::X10, 1e9f64.to_bits());
    a.push(e::fmov_d_gpr(2, R64::X10));
    a.push(e::fdiv_d(1, 1, 2));
    a.push(e::fadd_d(0, 0, 1));
    a.push(e::fmov_gpr_d(R64::X1, 0));
    a.push(e::movz64(R64::X0, 2, 0)); // TAG_FLT
    a.b(L_BU_DONE);
    // ==================== D285：引 8／设种子 18／随机 19 ====================
    // 语义基准＝x86 runtime.rs bu_qt/bu_sd/bu_rd（逐字同判）；只换编码不换语义。
    // —— 引：文字加半角引号＋转义（\n \t \r → \\n \\t \\r；" 与 \ → 反斜线原样）。
    //    D065 壳律两遍：先数需转义字节，再照表落字节。UTF-8 多字节逐字节原样拷。 ——
    a.place(L_BU_QT);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_QT_1);
    a.load_static(R64::X0, SY_QUOTE_ARGC);
    a.push(e::movz64(R64::X1, MSG_QUOTE_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_QT_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_QT_2);
    a.load_static(R64::X0, SY_QUOTE_TYPE);
    a.push(e::movz64(R64::X1, MSG_QUOTE_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_QT_2);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // StrObj*
    a.push(e::ldr64(R64::X20, R64::X19, 8)); // len
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // 源游标
    a.push(e::add_reg64(R64::X22, R64::X21, R64::X20)); // 源尾
    a.push(e::movz64(R64::X23, 0, 0)); // 额外字节数
    a.place(L_QT_C1);
    a.push(e::cmp_reg64(R64::X21, R64::X22));
    a.bcond(C64::Cs, L_QT_C9);
    a.push(e::ldrb32(R64::X9, R64::X21, 0));
    a.push(e::cmp_imm64(R64::X9, 0x0A));
    a.bcond(C64::Eq, L_QT_CX);
    a.push(e::cmp_imm64(R64::X9, 0x09));
    a.bcond(C64::Eq, L_QT_CX);
    a.push(e::cmp_imm64(R64::X9, 0x0D));
    a.bcond(C64::Eq, L_QT_CX);
    a.push(e::cmp_imm64(R64::X9, 0x22));
    a.bcond(C64::Eq, L_QT_CX);
    a.push(e::cmp_imm64(R64::X9, 0x5C));
    a.bcond(C64::Ne, L_QT_CN);
    a.place(L_QT_CX);
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.place(L_QT_CN);
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_QT_C1);
    a.place(L_QT_C9);
    a.push(e::add_reg64(R64::X0, R64::X20, R64::X23));
    a.push(e::add_imm64(R64::X0, R64::X0, 2, false)); // len+额外+两引号
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0)); // 目标基址
    a.push(e::mov_reg64(R64::X25, R64::X24)); // 目标游标
    a.push(e::movz64(R64::X9, 0x22, 0));
    a.push(e::strb32(R64::X9, R64::X25, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.push(e::add_imm64(R64::X21, R64::X19, 16, false)); // 源游标重置
    a.place(L_QT_W1);
    a.push(e::cmp_reg64(R64::X21, R64::X22));
    a.bcond(C64::Cs, L_QT_W9);
    a.push(e::ldrb32(R64::X9, R64::X21, 0));
    a.push(e::cmp_imm64(R64::X9, 0x0A));
    a.bcond(C64::Eq, L_QT_EN);
    a.push(e::cmp_imm64(R64::X9, 0x09));
    a.bcond(C64::Eq, L_QT_ET);
    a.push(e::cmp_imm64(R64::X9, 0x0D));
    a.bcond(C64::Eq, L_QT_ER);
    a.push(e::cmp_imm64(R64::X9, 0x22));
    a.bcond(C64::Eq, L_QT_ES);
    a.push(e::cmp_imm64(R64::X9, 0x5C));
    a.bcond(C64::Eq, L_QT_ES);
    a.push(e::strb32(R64::X9, R64::X25, 0)); // 普通字节
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_QT_W1);
    a.place(L_QT_EN);
    a.push(e::movz64(R64::X10, 0x6E, 0)); // 'n'
    a.b(L_QT_WW);
    a.place(L_QT_ET);
    a.push(e::movz64(R64::X10, 0x74, 0)); // 't'
    a.b(L_QT_WW);
    a.place(L_QT_ER);
    a.push(e::movz64(R64::X10, 0x72, 0)); // 'r'
    a.b(L_QT_WW);
    a.place(L_QT_ES);
    a.push(e::mov_reg64(R64::X10, R64::X9)); // " 与 \ 原样保留
    a.place(L_QT_WW);
    a.push(e::movz64(R64::X9, 0x5C, 0));
    a.push(e::strb32(R64::X9, R64::X25, 0));
    a.push(e::strb32(R64::X10, R64::X25, 1));
    a.push(e::add_imm64(R64::X25, R64::X25, 2, false));
    a.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    a.b(L_QT_W1);
    a.place(L_QT_W9);
    a.push(e::movz64(R64::X9, 0x22, 0));
    a.push(e::strb32(R64::X9, R64::X25, 0));
    a.push(e::sub_imm64(R64::X1, R64::X24, 16, false)); // StrObj*
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    // —— 设种子：整数；0 → 1（builtins.rs 同形）。BIG 按 to_u64 语义：非负且
    //    nlimbs≤2（u64 域）即受；负/更大 → die「设种子 需要整数」。——
    a.place(L_BU_SD);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_SD_1);
    a.load_static(R64::X0, SY_SEED_ARGC);
    a.push(e::movz64(R64::X1, MSG_SEED_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SD_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_SD_INT);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_SD_BIG);
    a.load_static(R64::X0, SY_SEED_TYPE);
    a.push(e::movz64(R64::X1, MSG_SEED_TYPE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SD_INT);
    a.push(e::ldr64(R64::X1, R64::X2, 8)); // s
    a.b(L_SD_Z);
    a.place(L_SD_BIG);
    a.push(e::ldr64(R64::X9, R64::X2, 8)); // BigObj*
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // sign
    a.cbz(R64::X10, L_SD_BP);
    a.load_static(R64::X0, SY_SEED_TYPE);
    a.push(e::movz64(R64::X1, MSG_SEED_TYPE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SD_BP);
    a.push(e::ldr64(R64::X10, R64::X9, 8)); // n
    a.push(e::cmp_imm64(R64::X10, 2));
    a.bcond(C64::Ls, L_SD_BV);
    a.load_static(R64::X0, SY_SEED_TYPE);
    a.push(e::movz64(R64::X1, MSG_SEED_TYPE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SD_BV);
    a.push(e::ldrw32(R64::X11, R64::X9, 16)); // limb0
    a.push(e::cmp_imm64(R64::X10, 2));
    a.bcond(C64::Ne, L_SD_GO);
    a.push(e::ldrw32(R64::X12, R64::X9, 20)); // limb1
    a.push(e::lsl64(R64::X12, R64::X12, 32));
    a.push(e::orr_reg64(R64::X11, R64::X11, R64::X12));
    a.place(L_SD_GO);
    a.push(e::mov_reg64(R64::X1, R64::X11));
    a.place(L_SD_Z);
    a.cbnz(R64::X1, L_SD_ST);
    a.push(e::movz64(R64::X1, 1, 0)); // 0 → 1
    a.place(L_SD_ST);
    load_addr(&mut a, R64::X9, lay.rw_vaddr + 104); // D285 种子槽（表内空位）
    a.push(e::str64(R64::X1, R64::X9, 0));
    a.push(e::movz64(R64::X0, 5, 0)); // TAG_NULL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // —— 随机：LCG 逐位复刻（s==0→金种子；wrapping 乘加；D215 拒绝采样消模偏置）。
    //    帧外无帧槽——range/bias/limit 住 X21/X22/X23（跨调用被调者保存集）。——
    a.place(L_BU_RD);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_RD_1);
    a.load_static(R64::X0, SY_RND_ARGC);
    a.push(e::movz64(R64::X1, MSG_RND_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RD_1);
    a.push(e::mov_reg64(R64::X26, R64::X2)); // args 基址（跨 bl 保活）
    a.push(e::sub_imm64(R64::X27, R64::X26, 16, false)); // args[1] 基址
    a.push(e::ldr64(R64::X9, R64::X26, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_RD_LOK);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_RD_LB);
    a.load_static(R64::X0, SY_RND_LO);
    a.push(e::movz64(R64::X1, MSG_RND_LO.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RD_LB);
    a.push(e::ldr64(R64::X0, R64::X26, 8)); // BigObj*
    a.bl(L_TO_I64);
    a.cbz(R64::X1, L_RD_LD);
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_RD_HI);
    a.place(L_RD_LOK);
    a.push(e::ldr64(R64::X19, R64::X26, 8)); // lo
    a.place(L_RD_HI);
    a.push(e::ldr64(R64::X9, R64::X27, 0)); // args[1].tag
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_RD_HOK);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_RD_HB);
    a.load_static(R64::X0, SY_RND_HI);
    a.push(e::movz64(R64::X1, MSG_RND_HI.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RD_HB);
    a.push(e::ldr64(R64::X0, R64::X27, 8)); // BigObj*
    a.bl(L_TO_I64);
    a.cbz(R64::X1, L_RD_HD);
    a.push(e::mov_reg64(R64::X20, R64::X0));
    a.b(L_RD_RNG);
    a.place(L_RD_HOK);
    a.push(e::ldr64(R64::X20, R64::X27, 8)); // hi
    a.place(L_RD_RNG);
    a.push(e::cmp_reg64(R64::X19, R64::X20));
    a.bcond(C64::Le, L_RD_SPAN);
    a.load_static(R64::X0, SY_RND_RANGE);
    a.push(e::movz64(R64::X1, MSG_RND_RANGE.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RD_SPAN);
    a.push(e::subs64(R64::X21, R64::X20, R64::X19)); // span = hi−lo
    a.bcond(C64::Vs, L_RD_SP);
    a.push(e::movz64(R64::X9, 1, 0));
    a.push(e::adds64(R64::X21, R64::X21, R64::X9)); // range = span+1
    a.bcond(C64::Vs, L_RD_SP);
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X21)); // 2^64 − range
    a.push(e::udiv64(R64::X10, R64::X9, R64::X21));
    a.push(e::msub64(R64::X22, R64::X10, R64::X21, R64::X9)); // bias
    a.push(e::sub_reg64(R64::X23, R64::Zr, R64::X22)); // limit = 2^64 − bias
    a.place(L_RD_LOOP);
    load_addr(&mut a, R64::X9, lay.rw_vaddr + 104);
    a.push(e::ldr64(R64::X24, R64::X9, 0)); // s
    a.cbnz(R64::X24, L_RD_SEED);
    load_addr(&mut a, R64::X24, LCG_GOLDEN);
    a.place(L_RD_SEED);
    load_addr(&mut a, R64::X10, LCG_MUL);
    a.push(e::mul64(R64::X24, R64::X24, R64::X10));
    load_addr(&mut a, R64::X10, LCG_ADD);
    a.push(e::add_reg64(R64::X24, R64::X24, R64::X10));
    load_addr(&mut a, R64::X9, lay.rw_vaddr + 104);
    a.push(e::str64(R64::X24, R64::X9, 0));
    a.cbz(R64::X22, L_RD_MOD); // bias==0（2 的幂）不拒绝
    a.push(e::cmp_reg64(R64::X24, R64::X23));
    a.bcond(C64::Cs, L_RD_LOOP); // x≥limit（无符号）→ 重抽
    a.place(L_RD_MOD);
    a.push(e::udiv64(R64::X10, R64::X24, R64::X21));
    a.push(e::msub64(R64::X25, R64::X10, R64::X21, R64::X24)); // rem
    a.push(e::add_reg64(R64::X1, R64::X19, R64::X25)); // lo + rem
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    a.place(L_RD_LD);
    a.load_static(R64::X0, SY_RND_LO);
    a.push(e::movz64(R64::X1, MSG_RND_LO.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RD_HD);
    a.load_static(R64::X0, SY_RND_HI);
    a.push(e::movz64(R64::X1, MSG_RND_HI.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_RD_SP);
    a.load_static(R64::X0, SY_RND_SPAN);
    a.push(e::movz64(R64::X1, MSG_RND_SPAN.len() as u16, 0));
    a.bl(L_DIE);
    // ==================== D286：取整（44——roundTiesToEven） ====================
    // 语义基准＝x86 runtime.rs bu_rn/rt_round_te/rt_big_from_f64（逐字同判）；
    // 只换编码不换语义。INT/BIG 原样；FLT 先半偶取整，|v| < 2^63 走 INT
    // （FCVTZS 截断——输入已整故精确），否则精确转 BIG（m×2^e 肢移位）。
    a.place(L_BU_RN);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_RN_1);
    a.load_static(R64::X0, SY_RN_ARGC);
    a.push(e::movz64(R64::X1, MSG_RN_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_RN_1);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // tag
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Eq, L_RN_F);
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_RN_ID);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_RN_ID);
    a.load_static(R64::X0, SY_RN_TYPE);
    a.push(e::movz64(R64::X1, MSG_RN_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_RN_ID);
    a.push(e::ldr64(R64::X1, R64::X2, 8)); // payload 原样
    a.push(e::mov_reg64(R64::X0, R64::X9)); // 原 tag（INT/BIG）
    a.b(L_BU_DONE);
    a.place(L_RN_F);
    a.push(e::ldr64(R64::X19, R64::X2, 8)); // 位形
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_RN_TE); // x0 = 取整位形
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::fmov_d_gpr(0, R64::X19));
    // v ≥ 2^63 → BIG；v < −2^63 → BIG（NaN 落后者——同 x86 ucomisd 旗序）
    load_addr(&mut a, R64::X9, 0x43E0_0000_0000_0000);
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Ge, L_RN_BIG);
    load_addr(&mut a, R64::X9, 0xC3E0_0000_0000_0000);
    a.push(e::fmov_d_gpr(1, R64::X9));
    a.push(e::fcmp_d(0, 1));
    a.bcond(C64::Lt, L_RN_BIG);
    a.push(e::fcvtzs64(R64::X0, 0)); // cvttsd2si 同判（已整域内）
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 1, 0)); // TAG_INT
    a.b(L_BU_DONE);
    a.place(L_RN_BIG);
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_RN_BF);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 10, 0)); // TAG_BIG
    a.b(L_BU_DONE);
    // —— roundTiesToEven（x86 rt_round_te；fltspec::round_te_spec 同构）——
    // |x| ≥ 2^52 已整原样；域内 FCVTZS 截断、frac Sterbenz 精确、tie 按整侧
    // 偶性；负号位翻转（−(+r) 同 spec 的 -r，含 ±0）。叶——x9–x13＋d0–d4。
    a.place(L_RN_TE);
    a.push(e::lsr64(R64::X9, R64::X0, 63)); // neg 位
    a.push(e::ubfx64(R64::X10, R64::X0, 52, 11)); // eb
    a.push(e::cmp_imm64(R64::X10, 0x7FF));
    a.bcond(C64::Eq, L_RN_TE_OUT); // inf/NaN 原样（D042 防御）
    a.push(e::cmp_imm64(R64::X10, 1075)); // 1023+52
    a.bcond(C64::Ge, L_RN_TE_OUT);
    load_addr(&mut a, R64::X11, 0x7FFF_FFFF_FFFF_FFFF);
    a.push(e::and_reg64(R64::X11, R64::X0, R64::X11)); // |x| 位形
    a.push(e::fmov_d_gpr(0, R64::X11));
    a.push(e::fcvtzs64(R64::X12, 0)); // ai = trunc(|x|)
    a.push(e::scvtf_d(1, R64::X12));
    a.push(e::fsub_d(2, 0, 1)); // frac（Sterbenz 精确）
    load_addr(&mut a, R64::X13, 0x3FE0_0000_0000_0000);
    a.push(e::fmov_d_gpr(3, R64::X13));
    a.push(e::fcmp_d(2, 3));
    a.bcond(C64::Mi, L_RN_TE_KEEP); // frac < 0.5
    a.bcond(C64::Eq, L_RN_TE_TIE);
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false)); // frac > 0.5
    a.b(L_RN_TE_MK);
    a.place(L_RN_TE_TIE);
    a.tbz(R64::X12, 0, L_RN_TE_KEEP); // 整侧偶 → 保持
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.place(L_RN_TE_KEEP);
    a.place(L_RN_TE_MK);
    a.push(e::scvtf_d(4, R64::X12));
    a.push(e::fmov_gpr_d(R64::X0, 4));
    a.cbz(R64::X9, L_RN_TE_OUT);
    load_addr(&mut a, R64::X11, 0x8000_0000_0000_0000);
    a.push(e::eor_reg64(R64::X0, R64::X0, R64::X11)); // 负号翻转（含 −0）
    a.place(L_RN_TE_OUT);
    a.push(e::ret());
    // —— 整值 f64 → BigObj（x86 rt_big_from_f64 精确形；本臂输入已取整，
    //    有限域恒 e ≥ 11）。m＝frac|1^52，e＝eb−1075，精确肢数
    //    nb＝((e+52)>>5)+1（顶肢必非零——免 norm）。字移 ws＝e>>5 后低 ws
    //    肢清零，再按 k＝e&31 单遍进位链左移（同 x86）。全量存 x19–x28＋x30。
    a.place(L_RN_BF);
    a.push(e::stp64(R64::X19, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X20, R64::X21, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X22, R64::X23, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X24, R64::X25, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X26, R64::X27, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X28, R64::Zr, R64::Sp, -16, PairMode::Pre));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // 位形
    a.push(e::ubfx64(R64::X20, R64::X19, 52, 11)); // eb
    a.cbz(R64::X20, L_RN_BF_Z); // ±0（整值次正规仅 ±0）
    load_addr(&mut a, R64::X9, 0x000F_FFFF_FFFF_FFFF);
    a.push(e::and_reg64(R64::X21, R64::X19, R64::X9));
    load_addr(&mut a, R64::X9, 1u64 << 52);
    a.push(e::orr_reg64(R64::X21, R64::X21, R64::X9)); // m
    a.push(e::sub_imm64(R64::X22, R64::X20, 1075, false)); // e
    a.push(e::add_imm64(R64::X9, R64::X22, 52, false));
    a.push(e::lsr64(R64::X9, R64::X9, 5));
    a.push(e::add_imm64(R64::X24, R64::X9, 1, false)); // nb
    a.push(e::lsl64(R64::X0, R64::X24, 2));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // bytes
    a.push(e::lsr64(R64::X27, R64::X19, 63));
    a.push(e::sub_imm64(R64::X9, R64::X23, 16, false));
    a.push(e::str64(R64::X27, R64::X9, 0)); // sign
    a.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    a.push(e::str64(R64::X24, R64::X9, 0)); // n
    // 清零 nb 肢
    a.push(e::mov_reg64(R64::X25, R64::Zr));
    a.place(L_RN_BF_ZL);
    a.push(e::cmp_reg64(R64::X25, R64::X24));
    a.bcond(C64::Ge, L_RN_BF_ZD);
    a.push(e::lsl64(R64::X9, R64::X25, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X23));
    a.push(e::strw32(R64::Zr, R64::X9, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_RN_BF_ZL);
    a.place(L_RN_BF_ZD);
    a.push(e::strw32(R64::X21, R64::X23, 0)); // limb0 = m 低 32
    a.push(e::lsr64(R64::X27, R64::X21, 32));
    a.push(e::strw32(R64::X27, R64::X23, 4)); // limb1 = m 高 32
    a.push(e::lsr64(R64::X20, R64::X22, 5)); // ws
    a.push(e::ubfx64(R64::X28, R64::X22, 0, 5)); // k
    // 字移：j 自高向低（limb[j] = limb[j−ws]——降址无重叠）
    a.push(e::mov_reg64(R64::X26, R64::X24)); // j = nb
    a.place(L_RN_BF_WS);
    a.push(e::cmp_reg64(R64::X26, R64::X20));
    a.bcond(C64::Le, L_RN_BF_WSD);
    a.push(e::sub_imm64(R64::X26, R64::X26, 1, false));
    a.push(e::sub_reg64(R64::X27, R64::X26, R64::X20));
    a.push(e::lsl64(R64::X9, R64::X27, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X23));
    a.push(e::ldrw32(R64::X10, R64::X9, 0));
    a.push(e::lsl64(R64::X9, R64::X26, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X23));
    a.push(e::strw32(R64::X10, R64::X9, 0));
    a.b(L_RN_BF_WS);
    a.place(L_RN_BF_WSD);
    // 低 ws 肢归零（m 原位残留）
    a.push(e::mov_reg64(R64::X25, R64::Zr));
    a.place(L_RN_BF_WZ);
    a.push(e::cmp_reg64(R64::X25, R64::X20));
    a.bcond(C64::Ge, L_RN_BF_WZD);
    a.push(e::lsl64(R64::X9, R64::X25, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X23));
    a.push(e::strw32(R64::Zr, R64::X9, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_RN_BF_WZ);
    a.place(L_RN_BF_WZD);
    // 位移 k：单遍进位链（k=0 直通；lslv/lsrv 变量形）
    a.cbz(R64::X28, L_RN_BF_DONE);
    a.push(e::mov_reg64(R64::X26, R64::Zr)); // carry
    a.push(e::mov_reg64(R64::X25, R64::Zr)); // i
    a.place(L_RN_BF_BS);
    a.push(e::cmp_reg64(R64::X25, R64::X24));
    a.bcond(C64::Ge, L_RN_BF_DONE);
    a.push(e::lsl64(R64::X9, R64::X25, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X23));
    a.push(e::ldrw32(R64::X11, R64::X9, 0)); // t（zext）
    a.push(e::lslv64(R64::X12, R64::X11, R64::X28)); // t<<k
    a.push(e::orr_reg64(R64::X12, R64::X12, R64::X26)); // |carry
    a.push(e::strw32(R64::X12, R64::X9, 0));
    a.push(e::movz64(R64::X27, 32, 0));
    a.push(e::sub_reg64(R64::X27, R64::X27, R64::X28));
    a.push(e::lsrv64(R64::X26, R64::X11, R64::X27)); // 新 carry = t>>(32−k)
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_RN_BF_BS);
    a.place(L_RN_BF_DONE);
    a.push(e::sub_imm64(R64::X0, R64::X23, 16, false)); // obj＝bytes−16
    a.push(e::ldp64(R64::X28, R64::Zr, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X26, R64::X27, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X24, R64::X25, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X22, R64::X23, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X20, R64::X21, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X19, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // 零对象（防御——取整臂不可达：±0 走 INT 路）
    a.place(L_RN_BF_Z);
    a.push(e::movz64(R64::X0, 0, 0));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0));
    a.push(e::sub_imm64(R64::X9, R64::X23, 16, false));
    a.push(e::str64(R64::Zr, R64::X9, 0)); // sign=0
    a.push(e::sub_imm64(R64::X9, R64::X23, 8, false));
    a.push(e::str64(R64::Zr, R64::X9, 0)); // n=0
    a.b(L_RN_BF_DONE);
    // ==================== D287：保留（43——定点 N 位半偶） ====================
    // 语义基准＝x86 bu_ke/rt_fixed_flt/rt_fixed_place（逐字同判）；只换编码不换语义。
    // n：INT 直取／BIG 经 L_TO_I64（收不得→NDOM）；域 0..=1000。FLT 走 L_KE_FLT
    // （m×5^n 肢进位环→t≥0 左移／t<0 对 2^s 半偶肢除→L_BIGTS→插点）；INT/BIG 走
    // L_KE_SH10（×10^n 肢进位环→L_BIGTS→插点）。工作缓冲经 bump（str_new——
    // 16 对齐），臂寄存器 x19–x28 住 rt_builtin 帧。
    a.place(L_BU_KE);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_KE_2);
    a.load_static(R64::X0, SY_KE_ARGC);
    a.push(e::movz64(R64::X1, MSG_KE_ARGC.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_KE_2);
    a.push(e::sub_imm64(R64::X9, R64::X2, 16, false)); // args[1] 基址
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // tag
    a.push(e::cmp_imm64(R64::X10, 1));
    a.bcond(C64::Eq, L_KE_N1);
    a.push(e::cmp_imm64(R64::X10, 10));
    a.bcond(C64::Eq, L_KE_NB);
    a.load_static(R64::X0, SY_KE_NTYPE);
    a.push(e::movz64(R64::X1, MSG_KE_NTYPE.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_KE_NB);
    a.push(e::ldr64(R64::X0, R64::X9, 8)); // BigObj*
    a.bl(L_TO_I64); // x0=值 x1=ok
    a.cbz(R64::X1, L_KE_ND); // 收不得 → NDOM（x86 rt_big_to_i64 fail 同判）
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.b(L_KE_N3);
    a.place(L_KE_N1);
    a.push(e::ldr64(R64::X19, R64::X9, 8)); // n
    a.place(L_KE_N3);
    a.push(e::cmp_imm64(R64::X19, 0));
    a.bcond(C64::Lt, L_KE_ND);
    a.push(e::cmp_imm64(R64::X19, 1000));
    a.bcond(C64::Gt, L_KE_ND);
    a.push(e::ldr64(R64::X9, R64::X2, 0)); // args[0].tag
    a.push(e::cmp_imm64(R64::X9, 2));
    a.bcond(C64::Eq, L_KE_F);
    a.push(e::cmp_imm64(R64::X9, 1));
    a.bcond(C64::Eq, L_KE_I);
    a.push(e::cmp_imm64(R64::X9, 10));
    a.bcond(C64::Eq, L_KE_B);
    a.load_static(R64::X0, SY_KE_TYPE);
    a.push(e::movz64(R64::X1, MSG_KE_TYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP); // 不返回
    a.place(L_KE_ND);
    a.load_static(R64::X0, SY_KE_NDOM);
    a.push(e::movz64(R64::X1, MSG_KE_NDOM.len() as u16, 0));
    a.bl(L_DIE); // 不返回
    a.place(L_KE_F);
    a.push(e::ldr64(R64::X0, R64::X2, 8)); // 位形
    a.push(e::mov_reg64(R64::X1, R64::X19)); // n
    a.bl(L_KE_FLT); // → 终串 StrObj*
    a.b(L_KE_OUT);
    a.place(L_KE_I);
    a.push(e::ldr64(R64::X20, R64::X2, 8)); // i
    a.push(e::movz64(R64::X21, 0, 0)); // neg
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Ge, L_KE_I0);
    a.push(e::movz64(R64::X21, 1, 0));
    a.push(e::sub_reg64(R64::X20, R64::Zr, R64::X20)); // mag（mod 2^64——MIN→2^63 位形）
    a.place(L_KE_I0);
    // cap = 4 + (n>>3)（INT 幅值 ≤ 2 肢；×10 每 4 位 → n/8 肢 + 余）
    a.push(e::lsr64(R64::X9, R64::X19, 3));
    a.push(e::add_imm64(R64::X9, R64::X9, 4, false));
    a.push(e::lsl64(R64::X0, R64::X9, 2));
    a.push(e::add_imm64(R64::X0, R64::X0, 16, false));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0)); // B
    a.push(e::add_imm64(R64::X23, R64::X0, 16, false)); // limbs
    a.push(e::ubfx64(R64::X9, R64::X20, 0, 32));
    a.push(e::strw32(R64::X9, R64::X23, 0)); // limb0 恒写
    a.push(e::lsr64(R64::X10, R64::X20, 32));
    a.cbz(R64::X10, L_KE_I2);
    a.push(e::strw32(R64::X10, R64::X23, 4));
    a.push(e::movz64(R64::X24, 2, 0));
    a.b(L_KE_I3);
    a.place(L_KE_I2);
    a.cbz(R64::X9, L_KE_I4); // limb0=0 且无高肢 → 值 0
    a.push(e::movz64(R64::X24, 1, 0));
    a.b(L_KE_I3);
    a.place(L_KE_I4);
    a.push(e::movz64(R64::X24, 0, 0));
    a.place(L_KE_I3);
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.push(e::mov_reg64(R64::X2, R64::X19));
    a.bl(L_KE_SH10); // → 数字串 StrObj*
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X21));
    a.bl(L_KE_PLACE); // → 终串
    a.b(L_KE_OUT);
    a.place(L_KE_B);
    a.push(e::ldr64(R64::X20, R64::X2, 8)); // BigObj*（驻被调保存寄存器——跨 STRNEW）
    a.push(e::ldr64(R64::X21, R64::X20, 0)); // sign → neg
    a.push(e::ldr64(R64::X24, R64::X20, 8)); // n（cur 初值）
    a.push(e::lsr64(R64::X10, R64::X19, 3));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X24));
    a.push(e::add_imm64(R64::X10, R64::X10, 2, false)); // cap = n + (位数值>>3) + 2
    a.push(e::lsl64(R64::X0, R64::X10, 2));
    a.push(e::add_imm64(R64::X0, R64::X0, 16, false));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X22, R64::X0));
    a.push(e::add_imm64(R64::X23, R64::X0, 16, false));
    a.push(e::add_imm64(R64::X0, R64::X22, 16, false));
    a.push(e::add_imm64(R64::X1, R64::X20, 16, false));
    a.push(e::lsl64(R64::X2, R64::X24, 2));
    a.bl(L_MEMCPY); // 拷源肢
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::mov_reg64(R64::X1, R64::X24));
    a.push(e::mov_reg64(R64::X2, R64::X19));
    a.bl(L_KE_SH10);
    a.push(e::mov_reg64(R64::X1, R64::X19));
    a.push(e::mov_reg64(R64::X2, R64::X21));
    a.bl(L_KE_PLACE);
    a.place(L_KE_OUT);
    a.push(e::mov_reg64(R64::X1, R64::X0));
    a.push(e::movz64(R64::X0, 3, 0)); // TAG_STR
    a.b(L_BU_DONE);
    // —— FLT 定点例程：x0=位形, x1=n → x0=终串 StrObj* ——
    // m＝frac|1^52（eb≠0）／frac（eb=0），e＝eb−1075／−1074；m×5^n 肢进位环
    // （×5 每步 ≤3 位——m5 ≤ 53+3n 位）；t＝e+n：≥0 左移 t 位（字移＋位移），
    // <0 对 2^s 半偶肢除（guard 位＋低位 sticky＋tie 偶判）。NaN/±inf（eb=0x7FF、
    // e=972）同 formal 路精确处理——与 VM fixed_spec 无特判同判（D042 防御面）。
    // 寄存器：x19=bits(后转 lownz) x20=n x21=neg x22=e(后转 bit) x23=B x24=limbs
    // x25=cur x26=t x28=carry/orig-cur；速写 x9–x17。
    a.place(L_KE_FLT);
    a.push(e::stp64(R64::X19, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X20, R64::X21, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X22, R64::X23, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X24, R64::X25, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X26, R64::X27, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X28, R64::Zr, R64::Sp, -16, PairMode::Pre));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::lsr64(R64::X21, R64::X19, 63)); // neg
    a.push(e::ubfx64(R64::X22, R64::X19, 52, 11)); // eb
    load_addr(&mut a, R64::X9, 4503599627370495); // frac 掩码
    a.push(e::and_reg64(R64::X10, R64::X19, R64::X9));
    a.push(e::cmp_imm64(R64::X22, 0));
    a.bcond(C64::Eq, L_KE_MN);
    load_addr(&mut a, R64::X9, 4503599627370496); // 1<<52
    a.push(e::orr_reg64(R64::X10, R64::X10, R64::X9)); // m
    a.push(e::mov_reg64(R64::X19, R64::X10)); // m 驻 x19（x10 随 bump 死——跨 bl 持被调保存寄存器）
    a.push(e::sub_imm64(R64::X22, R64::X22, 1075, false)); // e
    a.b(L_KE_MH);
    a.place(L_KE_MN);
    a.push(e::movz64(R64::X9, 1074, 0));
    a.push(e::sub_reg64(R64::X22, R64::Zr, R64::X9)); // e = −1074
    a.place(L_KE_MH);
    a.push(e::lsr64(R64::X9, R64::X20, 3));
    a.push(e::add_imm64(R64::X9, R64::X9, 40, false)); // cap = 40 + n/8
    a.push(e::lsl64(R64::X0, R64::X9, 2));
    a.push(e::add_imm64(R64::X0, R64::X0, 16, false));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X23, R64::X0)); // B
    a.push(e::add_imm64(R64::X24, R64::X0, 16, false)); // limbs
    a.push(e::strw32(R64::X19, R64::X24, 0)); // limb0 恒写
    a.push(e::lsr64(R64::X9, R64::X19, 32));
    a.cbz(R64::X9, L_KE_ML);
    a.push(e::strw32(R64::X9, R64::X24, 4));
    a.push(e::movz64(R64::X25, 2, 0));
    a.b(L_KE_ML1);
    a.place(L_KE_ML);
    a.push(e::cmp_imm64(R64::X10, 0));
    a.bcond(C64::Eq, L_KE_MLZ);
    a.push(e::movz64(R64::X25, 1, 0));
    a.b(L_KE_ML1);
    a.place(L_KE_MLZ);
    a.push(e::movz64(R64::X25, 0, 0));
    a.place(L_KE_ML1);
    // ×5 外环（m5 = m × 5^n）——内环**升址**（低位→高位）：肢×5＋低进位，
    // 进位向高位传播（降址则 limb0 的进位丢失——1e19 类 limb0≠0 案假绿实证）
    a.push(e::mov_reg64(R64::X9, R64::X20)); // iter
    a.push(e::movz64(R64::X13, 5, 0));
    a.place(L_KE_F5);
    a.cbz(R64::X9, L_KE_F5D);
    a.push(e::movz64(R64::X28, 0, 0)); // carry
    a.push(e::movz64(R64::X10, 0, 0)); // i（升址）
    a.place(L_KE_F5I);
    a.push(e::cmp_reg64(R64::X10, R64::X25));
    a.bcond(C64::Ge, L_KE_F5D2);
    a.push(e::lsl64(R64::X11, R64::X10, 2));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X24));
    a.push(e::ldrw32(R64::X12, R64::X11, 0));
    a.push(e::mul64(R64::X12, R64::X12, R64::X13));
    a.push(e::add_reg64(R64::X12, R64::X12, R64::X28));
    a.push(e::ubfx64(R64::X14, R64::X12, 0, 32));
    a.push(e::strw32(R64::X14, R64::X11, 0));
    a.push(e::lsr64(R64::X28, R64::X12, 32)); // carry
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_KE_F5I);
    a.place(L_KE_F5D2);
    a.cbz(R64::X28, L_KE_F5D3);
    a.push(e::lsl64(R64::X11, R64::X25, 2));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X24));
    a.push(e::strw32(R64::X28, R64::X11, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.place(L_KE_F5D3);
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_KE_F5);
    a.place(L_KE_F5D);
    a.push(e::add_reg64(R64::X26, R64::X22, R64::X20)); // t = e + n
    a.push(e::cmp_imm64(R64::X26, 0));
    a.bcond(C64::Lt, L_KE_FNEG);
    // t ≥ 0：左移 t 位（字移＋位移）
    a.cbz(R64::X25, L_KE_FGO); // 防御：值 0
    a.push(e::lsr64(R64::X9, R64::X26, 5)); // w
    a.push(e::ubfx64(R64::X10, R64::X26, 0, 5)); // b
    a.push(e::add_reg64(R64::X11, R64::X25, R64::X9));
    a.cbz(R64::X10, L_KE_FMV0);
    a.push(e::add_imm64(R64::X11, R64::X11, 1, false));
    a.place(L_KE_FMV0);
    a.push(e::mov_reg64(R64::X25, R64::X11)); // cur = cur2
    a.push(e::mov_reg64(R64::X12, R64::X25));
    a.place(L_KE_FMV); // 降址搬 limb[i] = limb[i−w]
    a.push(e::cmp_reg64(R64::X12, R64::X9));
    a.bcond(C64::Le, L_KE_FMZ);
    a.push(e::sub_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::lsl64(R64::X13, R64::X12, 2));
    a.push(e::add_reg64(R64::X13, R64::X13, R64::X24));
    a.push(e::sub_reg64(R64::X14, R64::X12, R64::X9));
    a.push(e::lsl64(R64::X15, R64::X14, 2));
    a.push(e::add_reg64(R64::X15, R64::X15, R64::X24));
    a.push(e::ldrw32(R64::X16, R64::X15, 0));
    a.push(e::strw32(R64::X16, R64::X13, 0));
    a.b(L_KE_FMV);
    a.place(L_KE_FMZ); // 低 w 字清零
    a.push(e::mov_reg64(R64::X12, R64::X9));
    a.place(L_KE_FMZL);
    a.cbz(R64::X12, L_KE_FCL);
    a.push(e::sub_imm64(R64::X12, R64::X12, 1, false));
    a.push(e::lsl64(R64::X13, R64::X12, 2));
    a.push(e::add_reg64(R64::X13, R64::X13, R64::X24));
    a.push(e::strw32(R64::Zr, R64::X13, 0));
    a.b(L_KE_FMZL);
    a.place(L_KE_FCL);
    a.cbz(R64::X10, L_KE_FTR); // b==0 无位移
    a.push(e::sub_imm64(R64::X11, R64::X25, 1, false)); // 清顶肢（位移环读它）
    a.push(e::lsl64(R64::X11, R64::X11, 2));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X24));
    a.push(e::strw32(R64::Zr, R64::X11, 0));
    a.push(e::movz64(R64::X28, 0, 0)); // carry
    a.push(e::movz64(R64::X14, 32, 0));
    a.push(e::sub_reg64(R64::X14, R64::X14, R64::X10)); // 32−b
    a.push(e::movz64(R64::X12, 0, 0));
    a.place(L_KE_FSB); // 位左移升址（读旧值入临时再写）
    a.push(e::cmp_reg64(R64::X12, R64::X25));
    a.bcond(C64::Ge, L_KE_FTR);
    a.push(e::lsl64(R64::X13, R64::X12, 2));
    a.push(e::add_reg64(R64::X13, R64::X13, R64::X24));
    a.push(e::ldrw32(R64::X15, R64::X13, 0)); // old
    a.push(e::lslv64(R64::X16, R64::X15, R64::X10));
    a.push(e::orr_reg64(R64::X16, R64::X16, R64::X28));
    a.push(e::ubfx64(R64::X17, R64::X16, 0, 32));
    a.push(e::strw32(R64::X17, R64::X13, 0));
    a.push(e::lsrv64(R64::X28, R64::X15, R64::X14)); // carry＝old>>(32−b)（x86 对未移位旧肢取——v 高位脏）
    a.push(e::add_imm64(R64::X12, R64::X12, 1, false));
    a.b(L_KE_FSB);
    a.place(L_KE_FTR); // 剔高零
    a.place(L_KE_FTR2);
    a.cbz(R64::X25, L_KE_FGO);
    a.push(e::sub_imm64(R64::X9, R64::X25, 1, false));
    a.push(e::lsl64(R64::X10, R64::X9, 2));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X24));
    a.push(e::ldrw32(R64::X11, R64::X10, 0));
    a.cbnz(R64::X11, L_KE_FGO);
    a.push(e::sub_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_KE_FTR2);
    a.place(L_KE_FNEG);
    // t < 0：s = −t；半偶除 2^s（guard 位＋sticky＋tie 偶判——位级精确）
    a.push(e::sub_reg64(R64::X9, R64::Zr, R64::X26)); // s
    a.push(e::sub_imm64(R64::X10, R64::X9, 1, false)); // sm1
    a.push(e::lsr64(R64::X11, R64::X10, 5)); // w1
    a.push(e::ubfx64(R64::X12, R64::X10, 0, 5)); // b1
    a.push(e::movz64(R64::X22, 0, 0)); // bit
    a.push(e::cmp_reg64(R64::X11, R64::X25));
    a.bcond(C64::Cs, L_KE_FNBIT);
    a.push(e::lsl64(R64::X13, R64::X11, 2));
    a.push(e::add_reg64(R64::X13, R64::X13, R64::X24));
    a.push(e::ldrw32(R64::X13, R64::X13, 0));
    a.push(e::lsrv64(R64::X13, R64::X13, R64::X12));
    a.push(e::ubfx64(R64::X22, R64::X13, 0, 1)); // guard 位
    a.place(L_KE_FNBIT);
    a.push(e::movz64(R64::X19, 0, 0)); // lownz（sticky）
    a.push(e::movz64(R64::X13, 0, 0));
    a.place(L_KE_FNL); // 肢 [0, w1) 全零查
    a.push(e::cmp_reg64(R64::X13, R64::X11));
    a.bcond(C64::Ge, L_KE_FNL2);
    a.push(e::lsl64(R64::X14, R64::X13, 2));
    a.push(e::add_reg64(R64::X14, R64::X14, R64::X24));
    a.push(e::ldrw32(R64::X14, R64::X14, 0));
    a.cbnz(R64::X14, L_KE_FNY);
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_KE_FNL);
    a.place(L_KE_FNL2);
    a.push(e::cmp_reg64(R64::X11, R64::X25));
    a.bcond(C64::Cs, L_KE_FND);
    a.cbz(R64::X12, L_KE_FND); // b1==0 无部分肢
    a.push(e::lsl64(R64::X14, R64::X11, 2));
    a.push(e::add_reg64(R64::X14, R64::X14, R64::X24));
    a.push(e::ldrw32(R64::X14, R64::X14, 0));
    a.push(e::movz64(R64::X15, 1, 0));
    a.push(e::lslv64(R64::X15, R64::X15, R64::X12));
    a.push(e::sub_imm64(R64::X15, R64::X15, 1, false)); // (1<<b1)−1
    a.push(e::and_reg64(R64::X14, R64::X14, R64::X15));
    a.cbnz(R64::X14, L_KE_FNY);
    a.b(L_KE_FND);
    a.place(L_KE_FNY);
    a.push(e::movz64(R64::X19, 1, 0));
    a.place(L_KE_FND);
    a.push(e::mov_reg64(R64::X28, R64::X25)); // 原 cur（hi 界）
    a.push(e::lsr64(R64::X16, R64::X9, 5)); // sw
    a.push(e::ubfx64(R64::X17, R64::X9, 0, 5)); // sb
    a.push(e::cmp_reg64(R64::X16, R64::X25));
    a.bcond(C64::Cs, L_KE_FQ0);
    a.push(e::sub_reg64(R64::X25, R64::X25, R64::X16)); // cur_q
    a.cbz(R64::X17, L_KE_FQSB);
    a.push(e::movz64(R64::X12, 32, 0));
    a.push(e::sub_reg64(R64::X12, R64::X12, R64::X17)); // 32−sb
    a.push(e::mov_reg64(R64::X13, R64::X25));
    a.place(L_KE_FQLP); // q 右移（降址——读 i+sw/i+sw+1 高址未覆写）
    a.cbz(R64::X13, L_KE_FQTR);
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.push(e::add_reg64(R64::X14, R64::X13, R64::X16)); // idx = i+sw
    a.push(e::lsl64(R64::X15, R64::X14, 2));
    a.push(e::add_reg64(R64::X15, R64::X15, R64::X24));
    a.push(e::ldrw32(R64::X15, R64::X15, 0));
    a.push(e::lsrv64(R64::X15, R64::X15, R64::X17));
    a.push(e::add_imm64(R64::X9, R64::X14, 1, false)); // idx+1
    a.push(e::cmp_reg64(R64::X9, R64::X28));
    a.bcond(C64::Cs, L_KE_FQLP0);
    a.push(e::lsl64(R64::X10, R64::X9, 2));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X24));
    a.push(e::ldrw32(R64::X10, R64::X10, 0));
    a.push(e::lslv64(R64::X10, R64::X10, R64::X12));
    a.b(L_KE_FQLP1);
    a.place(L_KE_FQLP0);
    a.push(e::movz64(R64::X10, 0, 0));
    a.place(L_KE_FQLP1);
    a.push(e::orr_reg64(R64::X10, R64::X10, R64::X15));
    a.push(e::ubfx64(R64::X10, R64::X10, 0, 32));
    a.push(e::lsl64(R64::X15, R64::X13, 2));
    a.push(e::add_reg64(R64::X15, R64::X15, R64::X24));
    a.push(e::strw32(R64::X10, R64::X15, 0));
    a.b(L_KE_FQLP);
    a.place(L_KE_FQSB); // sb==0 整字搬
    a.push(e::mov_reg64(R64::X13, R64::X25));
    a.place(L_KE_FQSB2);
    a.cbz(R64::X13, L_KE_FQTR);
    a.push(e::sub_imm64(R64::X13, R64::X13, 1, false));
    a.push(e::add_reg64(R64::X14, R64::X13, R64::X16));
    a.push(e::lsl64(R64::X15, R64::X14, 2));
    a.push(e::add_reg64(R64::X15, R64::X15, R64::X24));
    a.push(e::ldrw32(R64::X15, R64::X15, 0));
    a.push(e::lsl64(R64::X10, R64::X13, 2));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X24));
    a.push(e::strw32(R64::X15, R64::X10, 0));
    a.b(L_KE_FQSB2);
    a.place(L_KE_FQ0);
    a.push(e::movz64(R64::X25, 0, 0));
    a.b(L_KE_FROK);
    a.place(L_KE_FQTR); // q 剔高零
    a.place(L_KE_FQTR2);
    a.cbz(R64::X25, L_KE_FROK);
    a.push(e::sub_imm64(R64::X9, R64::X25, 1, false));
    a.push(e::lsl64(R64::X10, R64::X9, 2));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X24));
    a.push(e::ldrw32(R64::X11, R64::X10, 0));
    a.cbnz(R64::X11, L_KE_FROK);
    a.push(e::sub_imm64(R64::X25, R64::X25, 1, false));
    a.b(L_KE_FQTR2);
    a.place(L_KE_FROK); // 舍入：bit=0 → q；sticky → q+1；tie 按偶
    a.cbz(R64::X22, L_KE_FGO);
    a.cbnz(R64::X19, L_KE_FADD);
    a.cbz(R64::X25, L_KE_FGO); // q=0 偶
    a.push(e::ldrw32(R64::X9, R64::X24, 0));
    a.tbz(R64::X9, 0, L_KE_FGO); // q 偶 → 保持
    a.place(L_KE_FADD); // q+1（进位升址；顶出肢append）
    a.push(e::movz64(R64::X17, 1, 0));
    a.push(e::movz64(R64::X13, 0, 0));
    a.place(L_KE_FADD2);
    a.push(e::cmp_reg64(R64::X13, R64::X25));
    a.bcond(C64::Ge, L_KE_FADD3);
    a.push(e::lsl64(R64::X9, R64::X13, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X24));
    a.push(e::ldrw32(R64::X10, R64::X9, 0));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X17));
    a.push(e::ubfx64(R64::X11, R64::X10, 0, 32));
    a.push(e::strw32(R64::X11, R64::X9, 0));
    a.push(e::lsr64(R64::X17, R64::X10, 32));
    a.cbz(R64::X17, L_KE_FGO); // 进位吸收
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_KE_FADD2);
    a.place(L_KE_FADD3);
    a.push(e::lsl64(R64::X9, R64::X25, 2));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X24));
    a.push(e::strw32(R64::X17, R64::X9, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.place(L_KE_FGO);
    a.push(e::str64(R64::Zr, R64::X23, 0)); // sign=0
    a.push(e::str64(R64::X25, R64::X23, 8)); // n=cur
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.bl(L_BIGTS); // → 数字串 StrObj*
    a.push(e::mov_reg64(R64::X1, R64::X20)); // n
    a.push(e::mov_reg64(R64::X2, R64::X21)); // neg
    a.bl(L_KE_PLACE); // → 终串
    a.push(e::ldp64(R64::X28, R64::Zr, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X26, R64::X27, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X24, R64::X25, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X22, R64::X23, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X20, R64::X21, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X19, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // —— ×10^n 缩放例程：x0=B（肢空间 B+16）, x1=cur, x2=n → x0=数字串 ——
    // 每轮 ×10 肢进位环（肢 <2^32 → 肢×10+进位 <2^36，进位 <16）；终填 BigObj
    // 头（sign=0/n=cur）尾跳 L_BIGTS。
    a.place(L_KE_SH10);
    a.push(e::stp64(R64::X19, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X20, R64::X21, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X22, R64::X23, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X24, R64::X25, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X26, R64::X27, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X28, R64::Zr, R64::Sp, -16, PairMode::Pre));
    a.push(e::mov_reg64(R64::X19, R64::X0)); // B
    a.push(e::mov_reg64(R64::X20, R64::X1)); // cur
    a.push(e::mov_reg64(R64::X21, R64::X2)); // n
    a.push(e::add_imm64(R64::X24, R64::X19, 16, false)); // limbs
    a.push(e::mov_reg64(R64::X9, R64::X21)); // iter
    a.push(e::movz64(R64::X13, 10, 0));
    a.place(L_KE_S10);
    a.cbz(R64::X9, L_KE_S10D);
    a.push(e::movz64(R64::X28, 0, 0));
    a.push(e::movz64(R64::X10, 0, 0)); // i（升址——进位向高位传播）
    a.place(L_KE_S10I);
    a.push(e::cmp_reg64(R64::X10, R64::X20));
    a.bcond(C64::Ge, L_KE_S10D2);
    a.push(e::lsl64(R64::X11, R64::X10, 2));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X24));
    a.push(e::ldrw32(R64::X12, R64::X11, 0));
    a.push(e::mul64(R64::X12, R64::X12, R64::X13));
    a.push(e::add_reg64(R64::X12, R64::X12, R64::X28));
    a.push(e::ubfx64(R64::X14, R64::X12, 0, 32));
    a.push(e::strw32(R64::X14, R64::X11, 0));
    a.push(e::lsr64(R64::X28, R64::X12, 32));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_KE_S10I);
    a.place(L_KE_S10D2);
    a.cbz(R64::X28, L_KE_S10D3);
    a.push(e::lsl64(R64::X11, R64::X20, 2));
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X24));
    a.push(e::strw32(R64::X28, R64::X11, 0));
    a.push(e::add_imm64(R64::X20, R64::X20, 1, false));
    a.place(L_KE_S10D3);
    a.push(e::sub_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_KE_S10);
    a.place(L_KE_S10D);
    a.push(e::str64(R64::Zr, R64::X19, 0)); // sign=0
    a.push(e::str64(R64::X20, R64::X19, 8)); // n=cur
    a.push(e::mov_reg64(R64::X0, R64::X19));
    a.bl(L_BIGTS);
    a.push(e::ldp64(R64::X28, R64::Zr, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X26, R64::X27, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X24, R64::X25, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X22, R64::X23, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X20, R64::X21, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X19, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // —— 插点例程：x0=数字串 StrObj*, x1=n, x2=neg → x0=终串 StrObj* ——
    // （x86 rt_fixed_place 同构：n==0 原样；len ≤ n → 0.零×(n−len)数字；
    // len > n → 前len−n.后n；neg 落 '-'。）
    a.place(L_KE_PLACE);
    a.push(e::stp64(R64::X19, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X20, R64::X21, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X22, R64::X23, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X24, R64::X25, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X26, R64::X27, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X28, R64::Zr, R64::Sp, -16, PairMode::Pre));
    a.push(e::mov_reg64(R64::X19, R64::X0));
    a.push(e::mov_reg64(R64::X20, R64::X1));
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::ldr64(R64::X22, R64::X19, 8)); // len
    a.push(e::mov_reg64(R64::X23, R64::X22)); // total
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Eq, L_KE_PHAVE);
    a.push(e::add_imm64(R64::X23, R64::X20, 2, false)); // len ≤ n → n+2
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Le, L_KE_PHAVE);
    a.push(e::add_imm64(R64::X23, R64::X22, 1, false)); // len > n → len+1
    a.place(L_KE_PHAVE);
    a.cbz(R64::X21, L_KE_PNOAN);
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.place(L_KE_PNOAN);
    a.push(e::mov_reg64(R64::X0, R64::X23));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X24, R64::X0)); // bytes
    a.push(e::mov_reg64(R64::X25, R64::X0)); // dst 游标
    a.cbz(R64::X21, L_KE_PSIGND);
    a.push(e::movz64(R64::X9, 45, 0)); // '-'
    a.push(e::strb32(R64::X9, R64::X25, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.place(L_KE_PSIGND);
    a.push(e::add_imm64(R64::X26, R64::X19, 16, false)); // src bytes
    a.push(e::cmp_imm64(R64::X20, 0));
    a.bcond(C64::Eq, L_KE_PN0);
    a.push(e::cmp_reg64(R64::X22, R64::X20));
    a.bcond(C64::Le, L_KE_PLE);
    // len > n：前段 memcpy + '.' + 后段 memcpy（cut 驻 x27——x9 随 memcpy 死）
    a.push(e::sub_reg64(R64::X27, R64::X22, R64::X20)); // cut
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.push(e::mov_reg64(R64::X2, R64::X27));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X25, R64::X25, R64::X27));
    a.push(e::movz64(R64::X10, 46, 0)); // '.'
    a.push(e::strb32(R64::X10, R64::X25, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.push(e::add_reg64(R64::X1, R64::X26, R64::X27));
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X2, R64::X20));
    a.bl(L_MEMCPY);
    a.b(L_KE_POUT);
    a.place(L_KE_PLE); // "0." + 补零 + 整串
    a.push(e::movz64(R64::X9, 48, 0)); // '0'
    a.push(e::strb32(R64::X9, R64::X25, 0));
    a.push(e::movz64(R64::X9, 46, 0)); // '.'
    a.push(e::strb32(R64::X9, R64::X25, 1));
    a.push(e::add_imm64(R64::X25, R64::X25, 2, false));
    a.push(e::sub_reg64(R64::X10, R64::X20, R64::X22)); // n−len
    a.push(e::movz64(R64::X11, 48, 0));
    a.place(L_KE_PZL);
    a.cbz(R64::X10, L_KE_PZLD);
    a.push(e::strb32(R64::X11, R64::X25, 0));
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_KE_PZL);
    a.place(L_KE_PZLD);
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_MEMCPY);
    a.b(L_KE_POUT);
    a.place(L_KE_PN0); // n==0 整串
    a.push(e::mov_reg64(R64::X0, R64::X25));
    a.push(e::mov_reg64(R64::X1, R64::X26));
    a.push(e::mov_reg64(R64::X2, R64::X22));
    a.bl(L_MEMCPY);
    a.place(L_KE_POUT);
    a.push(e::sub_imm64(R64::X0, R64::X24, 16, false)); // StrObj*
    a.push(e::ldp64(R64::X28, R64::Zr, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X26, R64::X27, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X24, R64::X25, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X22, R64::X23, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X20, R64::X21, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X19, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());
    // ==================== D251：环境写面（D200 第 68/69 对） ====================
    // 语义基准＝x86 runtime.rs bu_se/bu_ue（D200 立法面逐字同判）；只换编码不换语义。
    // 名先验（非空／无 NUL／无 '='）、值只验 NUL；空文字＝在场空值（不删除）。
    // 条目串「名=值\0」落 bump 堆；链上同名覆盖**保位置**，否则复制整链到新数组
    // （n+2 指针）追加并更新 Envp 槽——环境变量／环境列／运行／出口 同源可见。
    // 删：链上摘除**全部同名项**（D282——每轮摘首个后回查至无同名；后续指针
    // 左移、NULL 前移），缺失幂等。D251 记债「只摘首个」由 D282 三端统一清偿：
    // glibc/musl 的 unsetenv 全删；Go syscall/env_unix.go 注释点名的安全面
    // （摘下首个会翻出后者）在此结构上不再可达。
    //
    // rt_env_slot：x0=名 bytes, x1=名长 → x0=槽址（链中该指针的地址）／0=缺名。
    // 与 rt_env_find 同匹配规则（名逐字节＋'='），但交槽址。叶函数——x9–x16 速写。
    a.place(L_ENVSLOT);
    a.push(e::mov_reg64(R64::X9, R64::X0)); // 名 ptr
    a.push(e::mov_reg64(R64::X10, R64::X1)); // 名长
    load_addr(&mut a, R64::X11, lay.envp);
    a.push(e::ldr64(R64::X11, R64::X11, 0)); // envp 表
    a.place(L_ESL_NEXT);
    a.push(e::ldr64(R64::X12, R64::X11, 0)); // 项
    a.cbz(R64::X12, L_ESL_MISS);
    a.push(e::add_imm64(R64::X11, R64::X11, 8, false)); // 槽址游标（下一轮即当前项槽）
    a.push(e::mov_reg64(R64::X13, R64::X12)); // 项游标
    a.push(e::movz64(R64::X14, 0, 0)); // 名下标
    a.place(L_ESL_CMP);
    a.push(e::ldrb32(R64::X15, R64::X13, 0));
    a.push(e::cmp_imm64(R64::X15, 61)); // '='
    a.bcond(C64::Eq, L_ESL_SEP);
    a.cbz(R64::X15, L_ESL_NEXT); // 项短于名（无 '='）
    a.push(e::cmp_reg64(R64::X14, R64::X10));
    a.bcond(C64::Cs, L_ESL_NEXT); // i ≥ 名长
    a.push(e::add_reg64(R64::X16, R64::X9, R64::X14));
    a.push(e::ldrb32(R64::X16, R64::X16, 0));
    a.push(e::cmp_reg64(R64::X15, R64::X16));
    a.bcond(C64::Ne, L_ESL_NEXT);
    a.push(e::add_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::add_imm64(R64::X13, R64::X13, 1, false));
    a.b(L_ESL_CMP);
    a.place(L_ESL_SEP);
    a.push(e::cmp_reg64(R64::X14, R64::X10));
    a.bcond(C64::Ne, L_ESL_NEXT); // 名长不等
    a.push(e::sub_imm64(R64::X0, R64::X11, 8, false)); // 槽址＝当前项指针地址
    a.push(e::ret());
    a.place(L_ESL_MISS);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // ---- rt_nul_free：x0=ptr, x1=len → x0=1 无 NUL／0 含 NUL（叶；x9–x11 速写）----
    a.place(L_NULFREE);
    a.push(e::mov_reg64(R64::X9, R64::X0));
    a.push(e::mov_reg64(R64::X10, R64::X1));
    a.place(L_NF_LOOP);
    a.cbz(R64::X10, L_NF_OK);
    a.push(e::ldrb32(R64::X11, R64::X9, 0));
    a.cbz(R64::X11, L_NF_BAD);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_NF_LOOP);
    a.place(L_NF_OK);
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::ret());
    a.place(L_NF_BAD);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::ret());
    // ---- 设环境变量(名, 值)——x86 bu_se 逐句同构 ----
    // 寄存器面（跨 call 存活）：X19 名 obj／X20 值 obj／X21 args 基址／
    // X22 条目串 bytes／X23 旧链项数 n／X24 新数组基。
    a.place(L_BU_SE);
    a.push(e::cmp_imm64(R64::X1, 2));
    a.bcond(C64::Eq, L_SEN0);
    a.load_static(R64::X0, SY_SE_ARGC);
    a.push(e::movz64(R64::X1, MSG_SE_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SEN0);
    a.push(e::mov_reg64(R64::X21, R64::X2)); // args 基址
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // 名 tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_SEN1);
    a.load_static(R64::X0, SY_SE_NTYPE);
    a.push(e::movz64(R64::X1, MSG_SE_NTYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_SEN1);
    a.push(e::sub_imm64(R64::X9, R64::X21, 16, false)); // args[1] 降址
    a.push(e::ldr64(R64::X9, R64::X9, 0)); // 值 tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_SEN2);
    a.load_static(R64::X0, SY_SE_VTYPE);
    a.push(e::movz64(R64::X1, MSG_SE_VTYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_SEN2);
    a.push(e::ldr64(R64::X19, R64::X21, 8)); // 名 obj
    a.push(e::sub_imm64(R64::X9, R64::X21, 8, false));
    a.push(e::ldr64(R64::X20, R64::X9, 0)); // 值 obj
    // 名非空
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.cbnz(R64::X9, L_SEN3);
    a.load_static(R64::X0, SY_ENV_EMPTY);
    a.push(e::movz64(R64::X1, MSG_ENV_EMPTY.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SEN3);
    // 名无 NUL
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_NULFREE);
    a.cbnz(R64::X0, L_SEN4);
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SEN4);
    // 名无 '='
    a.push(e::add_imm64(R64::X9, R64::X19, 16, false));
    a.push(e::ldr64(R64::X10, R64::X19, 8));
    a.place(L_SEN5);
    a.cbz(R64::X10, L_SEN6);
    a.push(e::ldrb32(R64::X11, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X11, 61));
    a.bcond(C64::Eq, L_SEN_EQ);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_SEN5);
    a.place(L_SEN_EQ);
    a.load_static(R64::X0, SY_ENV_EQ);
    a.push(e::movz64(R64::X1, MSG_ENV_EQ.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SEN6);
    // 值无 NUL
    a.push(e::add_imm64(R64::X0, R64::X20, 16, false));
    a.push(e::ldr64(R64::X1, R64::X20, 8));
    a.bl(L_NULFREE);
    a.cbnz(R64::X0, L_SEN7);
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_SEN7);
    // 条目串：名 + '=' + 值 + NUL
    a.push(e::ldr64(R64::X9, R64::X19, 8)); // 名长
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::ldr64(R64::X10, R64::X20, 8)); // 值长
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false)); // + NUL
    a.push(e::mov_reg64(R64::X0, R64::X9));
    a.bl(L_STRNEW); // x0=bytes（len 域已由 STRNEW 落总长）
    a.push(e::mov_reg64(R64::X22, R64::X0));
    // 拷名
    a.push(e::mov_reg64(R64::X0, R64::X22));
    a.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    a.push(e::ldr64(R64::X2, R64::X19, 8));
    a.bl(L_MEMCPY);
    // '=' 落 名长处
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X9));
    a.push(e::movz64(R64::X11, 61, 0));
    a.push(e::strb32(R64::X11, R64::X10, 0));
    // 拷值（'=' 后一字节）
    a.push(e::add_imm64(R64::X0, R64::X10, 1, false));
    a.push(e::add_imm64(R64::X1, R64::X20, 16, false));
    a.push(e::ldr64(R64::X2, R64::X20, 8));
    a.bl(L_MEMCPY);
    // NUL 落 值末
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.push(e::add_reg64(R64::X10, R64::X22, R64::X9));
    a.push(e::add_imm64(R64::X10, R64::X10, 1, false));
    a.push(e::ldr64(R64::X11, R64::X20, 8));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X11));
    a.push(e::movz64(R64::X12, 0, 0));
    a.push(e::strb32(R64::X12, R64::X10, 0));
    // 链上找同名槽
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_ENVSLOT);
    a.cbz(R64::X0, L_SEN_APPEND);
    a.push(e::str64(R64::X22, R64::X0, 0)); // 覆盖保位置
    a.b(L_SEN_DONE);
    a.place(L_SEN_APPEND);
    // 数旧链项数 n
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X11, R64::X9, 0));
    a.push(e::movz64(R64::X23, 0, 0));
    a.place(L_SEN_CNT);
    a.push(e::ldr64(R64::X13, R64::X11, 0));
    a.cbz(R64::X13, L_SEN_CNTD);
    a.push(e::add_imm64(R64::X11, R64::X11, 8, false));
    a.push(e::add_imm64(R64::X23, R64::X23, 1, false));
    a.b(L_SEN_CNT);
    a.place(L_SEN_CNTD);
    // 新数组 (n+2)*8（16 对齐——bump 契约）
    a.push(e::add_imm64(R64::X13, R64::X23, 2, false));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X13, R64::X13, R64::X14));
    a.push(e::and_align16(R64::X13, R64::X13));
    a.push(e::mov_reg64(R64::X0, R64::X13));
    a.bl(L_BUMP);
    a.push(e::mov_reg64(R64::X24, R64::X0));
    // 拷旧 n 指针
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::ldr64(R64::X1, R64::X9, 0));
    a.push(e::mov_reg64(R64::X0, R64::X24));
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X2, R64::X23, R64::X14));
    a.bl(L_MEMCPY);
    // 新条目落 n*8，NULL 落 +8
    a.push(e::movz64(R64::X14, 8, 0));
    a.push(e::mul64(R64::X13, R64::X23, R64::X14));
    a.push(e::add_reg64(R64::X13, R64::X24, R64::X13));
    a.push(e::str64(R64::X22, R64::X13, 0));
    a.push(e::movz64(R64::X14, 0, 0));
    a.push(e::str64(R64::X14, R64::X13, 8));
    // 更新 Envp 槽
    load_addr(&mut a, R64::X9, lay.envp);
    a.push(e::str64(R64::X24, R64::X9, 0));
    a.place(L_SEN_DONE);
    a.push(e::movz64(R64::X0, 0, 0)); // TAG_NULL
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);
    // ---- 删环境变量(名)——x86 bu_ue 逐句同构（名先验同设；D282 全删同名项；缺失幂等）----
    a.place(L_BU_UE);
    a.push(e::cmp_imm64(R64::X1, 1));
    a.bcond(C64::Eq, L_UEN0);
    a.load_static(R64::X0, SY_UE_ARGC);
    a.push(e::movz64(R64::X1, MSG_UE_ARGC.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_UEN0);
    a.push(e::mov_reg64(R64::X21, R64::X2));
    a.push(e::ldr64(R64::X9, R64::X21, 0)); // 名 tag
    a.push(e::cmp_imm64(R64::X9, 3));
    a.bcond(C64::Eq, L_UEN1);
    a.load_static(R64::X0, SY_UE_NTYPE);
    a.push(e::movz64(R64::X1, MSG_UE_NTYPE.len() as u16, 0));
    a.push(e::mov_reg64(R64::X2, R64::X9));
    a.bl(L_DIETYP);
    a.place(L_UEN1);
    a.push(e::ldr64(R64::X19, R64::X21, 8)); // 名 obj
    // 名非空
    a.push(e::ldr64(R64::X9, R64::X19, 8));
    a.cbnz(R64::X9, L_UEN2);
    a.load_static(R64::X0, SY_ENV_EMPTY);
    a.push(e::movz64(R64::X1, MSG_ENV_EMPTY.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_UEN2);
    // 名无 NUL
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_NULFREE);
    a.cbnz(R64::X0, L_UEN3);
    a.load_static(R64::X0, SY_ENV_NUL);
    a.push(e::movz64(R64::X1, MSG_ENV_NUL.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_UEN3);
    // 名无 '='（命中即 die，不返回——直接落 die 块）
    a.push(e::add_imm64(R64::X9, R64::X19, 16, false));
    a.push(e::ldr64(R64::X10, R64::X19, 8));
    a.place(L_UEN4);
    a.cbz(R64::X10, L_UEN5);
    a.push(e::ldrb32(R64::X11, R64::X9, 0));
    a.push(e::cmp_imm64(R64::X11, 61));
    a.bcond(C64::Ne, L_UEN6);
    a.load_static(R64::X0, SY_ENV_EQ);
    a.push(e::movz64(R64::X1, MSG_ENV_EQ.len() as u16, 0));
    a.bl(L_DIE);
    a.place(L_UEN6);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.push(e::sub_imm64(R64::X10, R64::X10, 1, false));
    a.b(L_UEN4);
    a.place(L_UEN5);
    // 链上找槽
    a.push(e::add_imm64(R64::X0, R64::X19, 16, false));
    a.push(e::ldr64(R64::X1, R64::X19, 8));
    a.bl(L_ENVSLOT);
    a.cbz(R64::X0, L_UEN_DONE); // 缺失幂等
    a.push(e::mov_reg64(R64::X9, R64::X0)); // 写游标
    a.push(e::add_imm64(R64::X10, R64::X0, 8, false)); // 读游标
    a.place(L_UEN_SHIFT);
    a.push(e::ldr64(R64::X11, R64::X10, 0));
    a.push(e::str64(R64::X11, R64::X9, 0));
    // D282：摘除一项后回到 L_UEN5 重新查找——同名重复项全删（x86 bu_ue 同律）。
    a.cbz(R64::X11, L_UEN5);
    a.push(e::add_imm64(R64::X9, R64::X9, 8, false));
    a.push(e::add_imm64(R64::X10, R64::X10, 8, false));
    a.b(L_UEN_SHIFT);
    a.place(L_UEN_DONE);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X1, 0, 0));
    a.b(L_BU_DONE);

    // ---- rt_try_push：x0＝catch 绝对址（D257-2b——叶子只碰 x0-x17；
    //      记录 {sp,x29,catch,depth}＝32 B；溢出＝MSG_TRYSO die——x86 emit_try 同律；
    //      bl 不压栈故记录 sp＝调用方 sp 现值，无需 x86 的 +8 补偿）----
    a.place(L_TRYPUSH);
    load_addr(&mut a, R64::X9, lay.try_sp);
    a.push(e::ldr64(R64::X10, R64::X9, 0)); // 游标
    load_addr(&mut a, R64::X11, lay.try_base);
    a.push(e::ldr64(R64::X11, R64::X11, 0)); // TryBuf
    a.push(e::movz64(R64::X12, (TRY_CAP_A64 * TRY_REC_A64) as u16, 0));
    a.push(e::cmp_reg64(R64::X10, R64::X12));
    a.bcond(C64::Cs, L_TRYFULL); // 游标 ≥ 容量 → 溢出
    a.push(e::add_reg64(R64::X11, R64::X11, R64::X10)); // 记录基
    a.push(e::mov_sp64(R64::X12));
    a.push(e::str64(R64::X12, R64::X11, 0)); // sp
    a.push(e::str64(R64::X29, R64::X11, 8)); // x29
    a.push(e::str64(R64::X0, R64::X11, 16)); // catch
    load_addr(&mut a, R64::X13, lay.depth);
    a.push(e::ldr64(R64::X13, R64::X13, 0));
    a.push(e::str64(R64::X13, R64::X11, 24)); // depth
    load_addr(&mut a, R64::X14, lay.cur_info);
    a.push(e::ldr64(R64::X14, R64::X14, 0));
    a.push(e::str64(R64::X14, R64::X11, 32)); // curinfo（D316）
    a.push(e::add_imm64(R64::X10, R64::X10, TRY_REC_A64 as u16, false));
    a.push(e::str64(R64::X10, R64::X9, 0)); // 游标进
    a.push(e::ret());
    a.place(L_TRYFULL);
    a.load_static(R64::X0, SY_TRYSO);
    a.push(e::movz64(R64::X1, MSG_TRYSO.len() as u16, 0));
    a.b(L_DIE); // 不返回
    // ---- rt_try_pop：弹记录（TryPop 只随 TryPush 成对发射——x86 同律不判空）----
    a.place(L_TRYPOP);
    load_addr(&mut a, R64::X9, lay.try_sp);
    a.push(e::ldr64(R64::X10, R64::X9, 0));
    a.push(e::sub_imm64(R64::X10, R64::X10, TRY_REC_A64 as u16, false));
    a.push(e::str64(R64::X10, R64::X9, 0));
    a.push(e::ret());

    // ---- D259-6：rt_flt_to_buf（x0=f64 位形, x1=目标缓冲 ≥768B）→ x0=len
    //      u384 最短往返机＝选择器 bg_flt_to_buf 的 u384 通道同构转录
    //      （fltspec::fmt_float_spec 逐步——＝value::fmt_float＝dump 词文规范形）。
    //      窗外（k>142：值 ≲1e-27 含全部次正规；|k|>127：整值 ≳2^180）明 die
    //      MSG_TS_FLT_EXT——BigObj 通道随文转数全域批后置。全程整数位操作，
    //      零 FP 指令（fcvtzs 旧臂退役——其整值 ≥1e15 面与 shortest 有
    //      全精度/补零分歧，由本机 k<0 路径统一清偿）。----
    // D304：旧 L_FLT 全量臂退役——完整映像经 L_FLT_SVC 跳选择器 bg_flt_to_buf
    // （BigObj 全域单源）；runtime-only 镜像保留显式 die，不静默、不重复实现。
    a.place(L_FLT);
    die_s(&mut a, SY_TS_FLT_EXT, MSG_TS_FLT_EXT.len());

    // ---- D304：浮点打印服务跳板 ----
    // 完整映像由 compile_sel 改写为 bg_flt_to_buf（选择器侧 BigObj 全域单源）；
    // runtime-only 镜像保持指向 L_FLT（--a64运行时 镜像基准，不执行语言面转字）。
    a.place(L_FLT_SVC);
    let flt_svc_jump = a.words.len();
    a.b(L_FLT);

    // ════ D260-1：rt_big_to_str——BIG 十进制现转（x86 emit_big_to_str 同构：
    //      短除 10^9 收组＋itob 拼装；零快速路；工作缓冲 4*(2.5n+16)——D069
    //      上界律）。x0=BigObj* → x0=StrObj*（obj＝bytes−16，STR 臂同约定）。
    //      寄存器：x19=obj x20=buf x21=n x22=组游标 x23=rem x24=1e9 x25=组数
    //      x26=输出 x27=游标 x28=首组位→转役剩余组（bump 踩 x15——caller-saved）。
    //      L_STRNEW/L_MEMCPY/L_ITOB 全族保全 x19–x28（D259 会话 ABI 审计）。════
    a.place(L_BIGTS);
    // x30（LR）随 x19–x28 全存——本例程非叶（bl STRNEW/MEMCPY/ITOB 覆写 LR），
    // ret 弹的是最后一条 bl 的返回址＝自跳回体内（D260-1 排障②）
    a.push(e::stp64(R64::X19, R64::X30, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X20, R64::X21, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X22, R64::X23, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X24, R64::X25, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X26, R64::X27, R64::Sp, -16, PairMode::Pre));
    a.push(e::stp64(R64::X28, R64::Zr, R64::Sp, -16, PairMode::Pre));
    a.push(e::sub_imm64(R64::Sp, R64::Sp, 32, false)); // itob 草稿 32B（尾=sp+32）
    a.push(e::mov_reg64(R64::X19, R64::X0)); // obj
    a.push(e::ldr64(R64::X21, R64::X19, 8)); // n（BIG_N=8）
    a.cbnz(R64::X21, L_BTS_WB);
    // 零快速路："0"（n=0 与全零活动肢共用——L_BTS_ZERO 跳此，不再读越界游标）
    a.place(L_BTS_Z0);
    a.push(e::movz64(R64::X0, 1, 0));
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X26, R64::X0));
    a.push(e::movz64(R64::X9, 48, 0)); // '0'
    a.push(e::strb32(R64::X9, R64::X26, 0));
    a.push(e::sub_imm64(R64::X0, R64::X26, 16, false));
    a.b(L_BTS_OUT);
    // 工作缓冲＝str_new(4*(2.5n+16))——D069 上界律（旧 4*(2n+8) 于 n>114 肢
    // 分组区下沉踩被除肢体＝静默错值）
    a.place(L_BTS_WB);
    a.push(e::lsl64(R64::X9, R64::X21, 1)); // 2n
    a.push(e::lsr64(R64::X10, R64::X21, 1)); // n/2
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10)); // 2.5n
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::lsl64(R64::X0, R64::X9, 2)); // 字节
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X20, R64::X0)); // buf
    flt_cst_a(&mut a, R64::X24, 1_000_000_000); // 10^9
    // 拷 limbs（u32 逐肢：obj+16+4i → buf+4i——基址寄存器形，i 无缩放域上界）
    a.push(e::mov_reg64(R64::X9, R64::Zr)); // i = 0
    a.place(L_BTS_CP);
    a.push(e::cmp_reg64(R64::X9, R64::X21));
    a.bcond(C64::Ge, L_BTS_CPD);
    a.push(e::lsl64(R64::X10, R64::X9, 2)); // 4i
    a.push(e::add_reg64(R64::X11, R64::X10, R64::X19));
    a.push(e::ldrw32(R64::X11, R64::X11, 16)); // limb[i]（BIG_LIMBS=16）
    a.push(e::add_reg64(R64::X12, R64::X10, R64::X20));
    a.push(e::strw32(R64::X11, R64::X12, 0));
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_BTS_CP);
    a.place(L_BTS_CPD);
    // 组游标＝buf + 4*(2.5n+16)（排他尾）
    a.push(e::lsl64(R64::X9, R64::X21, 1));
    a.push(e::lsr64(R64::X10, R64::X21, 1));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::add_imm64(R64::X9, R64::X9, 16, false));
    a.push(e::lsl64(R64::X9, R64::X9, 2));
    a.push(e::add_reg64(R64::X22, R64::X20, R64::X9));
    a.push(e::mov_reg64(R64::X25, R64::Zr)); // 组数 = 0
    a.place(L_BTS_RD);
    // 全零检查（活动宽内）——全零即收组毕
    a.push(e::mov_reg64(R64::X9, R64::Zr));
    a.place(L_BTS_CK);
    a.push(e::cmp_reg64(R64::X9, R64::X21));
    a.bcond(C64::Ge, L_BTS_ZERO);
    a.push(e::lsl64(R64::X10, R64::X9, 2));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X20));
    a.push(e::ldrw32(R64::X11, R64::X10, 0));
    a.cbnz(R64::X11, L_BTS_DV);
    a.push(e::add_imm64(R64::X9, R64::X9, 1, false));
    a.b(L_BTS_CK);
    a.place(L_BTS_ZERO);
    // 已收组（x25>0）→ ASM 装配；零组（初态全零肢）→ 零快路（不再读越界游标）
    a.cbnz(R64::X25, L_BTS_ASM);
    a.b(L_BTS_Z0);
    // 除环：rem=0；i 高→低（cur = rem<<32|limb ÷ 10^9——cur<2^62 安全）
    a.place(L_BTS_DV);
    a.push(e::mov_reg64(R64::X23, R64::Zr)); // rem
    a.push(e::mov_reg64(R64::X14, R64::X21)); // i
    a.place(L_BTS_DL);
    a.cbz(R64::X14, L_BTS_DD);
    a.push(e::sub_imm64(R64::X14, R64::X14, 1, false));
    a.push(e::lsl64(R64::X10, R64::X14, 2));
    a.push(e::add_reg64(R64::X10, R64::X10, R64::X20));
    a.push(e::ldrw32(R64::X11, R64::X10, 0)); // limb[i]
    a.push(e::lsl64(R64::X9, R64::X23, 32)); // rem<<32
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X11)); // cur
    a.push(e::udiv64(R64::X15, R64::X9, R64::X24)); // q
    a.push(e::msub64(R64::X23, R64::X15, R64::X24, R64::X9)); // rem = cur − q×1e9
    a.push(e::strw32(R64::X15, R64::X10, 0)); // 商回写 limb[i]（下一轮除商——漏此则环不收敛）
    a.b(L_BTS_DL);
    a.place(L_BTS_DD);
    a.push(e::sub_imm64(R64::X22, R64::X22, 4, false));
    a.push(e::strw32(R64::X23, R64::X22, 0)); // 存组＝末肢余数（x86 rax=rdx 出环同律）
    a.push(e::add_imm64(R64::X25, R64::X25, 1, false)); // 组数++
    a.b(L_BTS_RD);
    a.place(L_BTS_ASM);
    // 首组位：itob(首组)——组游标所指即最高组
    a.push(e::ldrw32(R64::X0, R64::X22, 0));
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false));
    a.bl(L_ITOB); // x0 = 首组位
    a.push(e::mov_reg64(R64::X28, R64::X0)); // 首组位驻 x28（bump 踩 x15——
    // D260-1 排障：A64 bump 的堆界装载走 x15＝caller-saved，跨 STRNEW 持活值
    // 被覆写成堆界槽址⇒memcpy 源址飞出；x86 bump 不踩 r12-r15 故无此雷）
    // 总长 = sign + 首组位 + 9×(组数−1)
    a.push(e::ldr64(R64::X9, R64::X19, 0)); // sign（BIG_SIGN=0）
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X28));
    a.push(e::sub_imm64(R64::X10, R64::X25, 1, false));
    a.push(e::movz64(R64::X11, 9, 0));
    a.push(e::mul64(R64::X10, R64::X10, R64::X11));
    a.push(e::add_reg64(R64::X9, R64::X9, R64::X10));
    a.push(e::mov_reg64(R64::X0, R64::X9)); // 总长
    a.bl(L_STRNEW);
    a.push(e::mov_reg64(R64::X26, R64::X0)); // 输出 bytes
    a.push(e::ldr64(R64::X27, R64::X19, 0)); // 游标 = sign（0/1）
    // 负号：无条件落 [输出+0]——正数时首组 memcpy 从游标=0 恰好覆盖之
    // （免分支；sign∈{0,1} 构造器归一）
    a.push(e::movz64(R64::X9, 45, 0)); // '-'
    a.push(e::strb32(R64::X9, R64::X26, 0));
    // 首组拷：memcpy(输出+游标, 草稿尾−首组位, 首组位)
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X27));
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false));
    a.push(e::sub_reg64(R64::X1, R64::X1, R64::X28));
    a.push(e::mov_reg64(R64::X2, R64::X28));
    a.bl(L_MEMCPY);
    a.push(e::add_reg64(R64::X27, R64::X27, R64::X28)); // 游标 += 首组位
    // 后续组：剩余 = 组数−1；组游标先步进再读（跳过首组）——v+1e9 经 itob 成
    // 10 位（含 '1'），拷 尾−9 起 9 位（M5b-11 同律）——x28 自此转役剩余计数
    a.push(e::sub_imm64(R64::X28, R64::X25, 1, false));
    a.place(L_BTS_G);
    a.cbz(R64::X28, L_BTS_GD);
    a.push(e::add_imm64(R64::X22, R64::X22, 4, false)); // 跳过首组
    a.push(e::ldrw32(R64::X0, R64::X22, 0)); // v
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X24)); // v + 1e9
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false));
    a.bl(L_ITOB); // 10 位
    a.push(e::mov_reg64(R64::X0, R64::X26));
    a.push(e::add_reg64(R64::X0, R64::X0, R64::X27));
    a.push(e::add_imm64(R64::X1, R64::Sp, 32, false));
    a.push(e::sub_imm64(R64::X1, R64::X1, 9, false));
    a.push(e::movz64(R64::X2, 9, 0));
    a.bl(L_MEMCPY);
    a.push(e::add_imm64(R64::X27, R64::X27, 9, false));
    a.push(e::sub_imm64(R64::X28, R64::X28, 1, false));
    a.b(L_BTS_G);
    a.place(L_BTS_GD);
    a.push(e::sub_imm64(R64::X0, R64::X26, 16, false)); // obj＝bytes−16
    a.place(L_BTS_OUT);
    // 尾声：草稿弃＋x19–x28 全还（AAPCS64）
    a.push(e::add_imm64(R64::Sp, R64::Sp, 32, false));
    a.push(e::ldp64(R64::X28, R64::Zr, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X26, R64::X27, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X24, R64::X25, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X22, R64::X23, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X20, R64::X21, R64::Sp, 16, PairMode::Post));
    a.push(e::ldp64(R64::X19, R64::X30, R64::Sp, 16, PairMode::Post));
    a.push(e::ret());

    // ---- MAIN 标签＝静态区之后一字（程序体由链接器附加即恰落 MAIN；
    //      静态地址在 finish 补钉——恒发三字，槽值无关性不破）----
    let statics_words = a.statics_words();
    a.set_label(L_MAIN, a.words.len() + statics_words);
    // 标签字下标快照（place 已定）——RtTabs 须是「字下标」不是标签 ID（D235 排障⑤：
    // 曾发 ID 使程序内 bl 落回 _start——程序与内核边界循环互跳，燃料护栏当场擒）
    let mut tabs = RtTabs {
        main: a.labels[L_MAIN].unwrap(),
        exit: a.labels[L_EXIT].unwrap(),
        print: a.labels[L_PRINT].unwrap(),
        bump: a.labels[L_BUMP].unwrap(),
        memcpy: a.labels[L_MEMCPY].unwrap(),
        strnew: a.labels[L_STRNEW].unwrap(),
        streq: a.labels[L_STREQ].unwrap(),
        strcat: a.labels[L_STRCAT].unwrap(),
        cpcount: a.labels[L_CPCOUNT].unwrap(),
        cpstep: a.labels[L_CPSTEP].unwrap(),
        write: a.labels[L_WRITE].unwrap(),
        inttobuf: a.labels[L_ITOB].unwrap(),
        printint: a.labels[L_PRINTINT].unwrap(),
        printval: a.labels[L_PRINTVAL].unwrap(),
        arrnew: a.labels[L_ARRNEW].unwrap(),
        arrpush: a.labels[L_ARRPUSH].unwrap(),
        arrpop: a.labels[L_ARRPOP].unwrap(),
        die: a.labels[L_DIE].unwrap(),
        dietyp: a.labels[L_DIETYP].unwrap(),
        dieix: a.labels[L_DIEIX].unwrap(),
        diedkey: a.labels[L_DIE_DKEY].unwrap(),
        indexget: a.labels[L_IXGET].unwrap(),
        indexset: a.labels[L_IXSET].unwrap(),
        dictset: a.labels[L_DICTSET].unwrap(),
        dictnew: a.labels[L_DICTNEW].unwrap(),
        iternew: a.labels[L_ITERNEW].unwrap(),
        iternext: a.labels[L_ITERNEXT].unwrap(),
        builtin: a.labels[L_BUILTIN].unwrap(),
        trypush: a.labels[L_TRYPUSH].unwrap(),
        trypop: a.labels[L_TRYPOP].unwrap(),
        strcmp: a.labels[L_STRCMP].unwrap(),
        die_keep: a.labels[L_DIE_KEEP].unwrap(),
        die_deep: a.labels[L_DIE_DEEP].unwrap(),
        deeq: a.labels[L_DEEQ].unwrap(),
        bff: a.labels[L_STC_BFF].unwrap(),
        flt_svc_jump,
        rtcall_ret,
        slug_addrs: Vec::new(),
        slug_lens: Vec::new(),
    };
    let (words, static_addrs) = a.finish(IMG_BASE + HDR_A64);
    tabs.slug_addrs = (0..slugs.len()).map(|i| static_addrs[slug_start + i]).collect();
    tabs.slug_lens = slugs.iter().map(|s| s.len()).collect();
    (words, tabs)
}

/// 仅产字（MAIN 链接在静态区尾）——围栏与幕三链接器共用
pub fn emit(lay: &A64Layout) -> Vec<u32> {
    emit_tabs(lay).0
}
