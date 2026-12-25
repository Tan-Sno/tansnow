//! 产码账本（D310）：双语产码差分的**单一事实源**。
//!
//! ## 为什么需要它
//!
//! D307/D308/D309 逐批把「产码账本」铺开时，可译性判定与归一逻辑被复制了三份
//! （`RefKind::translatable`／`A64RefKind::translatable`／`A64RoKind::translatable`
//! 各写一遍 `matches!`，`sym_view`／`sym_view_a64` 各写一遍归一）。这违背项目宪法
//! 的「不靠补丁」（D049/D017）：判据散落则改一处忘两处，且新增后端要再复制一份。
//!
//! ## 设计（取他山之石）
//!
//! - **LLVM ProgrammersManual**：「不变量应被明确记录」+「`reportFatalInternalError`
//!   可在非断言构建中报告不变量违规」——不变量不该靠各处置信散落判断。
//! - **rustc compiletest**：归一集中在**一处**（`normalize_output`），路径/行号等
//!   各有明确规则，不散落在各测试里。
//!
//! 故本模块把两件事各收一处：
//! 1. [`Translatable`] trait —— **可译性判据的单一事实源**；三个 kind 各实现一次，
//!    归一引擎与测试侧都只问 trait，不自己 `matches!`。
//! 2. [`Scrub`] trait —— **归一动作的单一事实源**；x86 清字节、A64 清位域，
//!    差异由实现各自承担，引擎只管「按站点列表清」。
//!
//! ## 语义（判据本身，勿在此处放宽）
//!
//! 「可译」＝该立即数随双语形态而变，账本归一时**允许**清零。
//! - 标识符名（变量名/函数名/参数名/重定义诊断）——**可译**：名字本就该译；
//! - 字面量——**不可译**：题集第 11 条规定双语两形态「字符串字面量序列必须逐项相同」；
//! - 静态诊断文案——**不可译**：两形态共用同一 runtime 常量；
//! - 错误码 slug——**不可译**：封闭码表；
//! - 二进制块（INFO 表/幂表）——**不可译**，但其内可嵌可译字段（见 `ro_name_fields`）。
//!
//! **放宽即失守**：把不可译站点一并清零＝无谓放宽口径，掩掉本该擒的分裂
//! （D308 实测锚：收窄至只清可译站点后 117 题仍全绿，证明原清零确系放宽）。

/// **可译性判据**：本账本元素是否随双语形态而变。
///
/// 实现者只回答「是/否」，不回答「怎么清」——后者是 [`Scrub`] 的事。
/// 判据集中于此：新增 kind 必须在此实现，不得在归一处另写 `matches!`。
pub trait Translatable {
    /// 是否可译（`true`＝两形态可不同，账本归一时允许清零）。
    fn translatable(&self) -> bool;

    /// 账本标记（「译」/「同」）——refs 序列的可读面，判据同源。
    fn mark(&self) -> &'static str {
        if self.translatable() {
            "译"
        } else {
            "同"
        }
    }
}

/// **归一动作**：按站点清掉「允许不同」的位。
///
/// x86 与 A64 的立即数形态不同——x86 是独立字节（`mov rsi, imm32` 占 4B），
/// A64 嵌在 `MOVZ`/`MOVK` 的 imm16 位域（bit5..20）。差异由实现承担，
/// 引擎只管遍历站点，故新增后端不必复制引擎。
pub trait Scrub {
    /// 站点下标类型（x86＝字节偏移，A64＝字下标）。
    type Index;
    /// 清掉 `at` 处的可译位；越界须静默跳过（站点表可能含用户区外项）。
    fn scrub_at(&mut self, at: Self::Index);
}

/// 账本元素的可译性标记串——供 refs/roles 序列复用，保证判据同源。
pub fn mark_of<T: Translatable>(k: &T) -> &'static str {
    k.mark()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct K(bool);
    impl Translatable for K {
        fn translatable(&self) -> bool {
            self.0
        }
    }

    #[test]
    fn d310_mark_follows_translatable() {
        assert_eq!(K(true).mark(), "译");
        assert_eq!(K(false).mark(), "同");
        assert_eq!(mark_of(&K(true)), "译");
        assert_eq!(mark_of(&K(false)), "同");
    }

    /// 判据单一事实源：mark 不得独立于 translatable 另写判断。
    #[test]
    fn d310_mark_is_derived_not_independent() {
        for b in [true, false] {
            assert_eq!(K(b).mark(), if K(b).translatable() { "译" } else { "同" });
        }
    }

    /// FNV-1a 64 官方测试向量（FNV 规范）：空串与 "a" 的已知值。
    /// 锚＝规范本身，非自证——防「实现写错但自洽」。
    #[test]
    fn d311_fnv1a64_official_vectors() {
        let mut h = Fnv1a64::new();
        h.feed(b"");
        assert_eq!(h.finish(), 0xcbf2_9ce4_8422_2325, "空串＝offset basis");
        let mut h = Fnv1a64::new();
        h.feed(b"a");
        assert_eq!(h.finish(), 0xaf63_dc4c_8601_ec8c, "FNV-1a(\"a\") 规范值");
        let mut h = Fnv1a64::new();
        h.feed(b"foobar");
        assert_eq!(h.finish(), 0x8594_4171_f739_67e8, "FNV-1a(\"foobar\") 规范值");
    }

    /// 指纹判据：内容不同 ⇒ 指纹不同；内容相同 ⇒ 指纹相同。
    #[test]
    fn d311_fnv_distinguishes() {
        let mk = |b: &[u8]| {
            let mut h = Fnv1a64::new();
            h.feed(b);
            h.finish()
        };
        assert_eq!(mk(b"abc"), mk(b"abc"), "同内容同指纹");
        assert_ne!(mk(b"abc"), mk(b"abd"), "异内容异指纹");
        assert_ne!(mk(b"ab"), mk(b"ba"), "序不同指纹不同");
    }
}

//  ─────────────────────────────────────────────────────────────────────────
//  ## 账本视图（D311）：把账本从「测试私有」升为「用户可观察面」
//
//  借 Clang 之精华：**阶段可选 + 表示可选**——`-E`/`-fsyntax-only`/`-S`/`-c`
//  让用户停在任一阶段观察，`-S` 与 `-emit-llvm` 组合让用户选「目标汇编」还是
//  「LLVM IR」。昙雪已有 `--code`（产码之眼），但账本此前只在 `tests/` 里可见——
//  判据不可复核，出分歧只能改测试代码才能看。D051「机器裁决、永不人裁」的前提
//  是**判据可被人复核**，故账本应是用户面。
//
//  **不碰 `--code`**：`code_eye_v2` 是宿主↔自举的 twin 契约（`phase5_bootstrap`
//  逐字节对拍），账本走**独立旗标**，两者互不干扰。
//
//  **不造第三份归一**（房规 56）：视图与测试侧 `sym_view`/`sym_view_a64` 共用
//  同一套归一（都问 [`Translatable`]／[`Scrub`]），测试侧改为调用本模块。

use crate::native::cgen_a64::A64SelImg;
use crate::native::Stage;

/// 账本条目：一条可复核的判据记录。
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// 站点（x86＝用户区内字节偏移；A64＝用户区内字下标）
    pub at: usize,
    /// 分类（Debug 形，如 `RawLen(0)`／`LitLen(2)`／`StaticLen(..)`）
    pub kind: String,
    /// 可译性标记（`译`／`同`）——由 [`Translatable::mark`] 派生，不独立判断
    pub mark: &'static str,
}

/// 账本：归一后的产码视图——**可 diff、可哈希、可人工复核**。
#[derive(Clone, Debug, PartialEq)]
pub struct Ledger {
    /// 后端名（`x86-64`／`aarch64`）
    pub target: &'static str,
    /// 归一后的指令流（x86＝字节；A64＝字）
    pub code: Vec<u32>,
    /// 立即数站点序列（按站点序）
    pub refs: Vec<Entry>,
    /// rodata 项角色序列（仅 A64；x86 走 `lits`/`raws` 表故为空）
    pub roles: Vec<String>,
    /// rodata **不可译**项内容（仅 A64；`Name` 项为 `None`）
    pub invariant: Vec<Option<Vec<u8>>>,
    /// **D311 补漏**：字面量表（**不可译**——题集第 11 条：双语字面量序列
    /// 必须逐项相同）。x86 顶层字面量走 `DataSym::Lit` 入 rodata，**不经
    /// `LitLen` 立即数站点**（经 `LitLen` 的只有模板拼接路），故单看 refs
    /// 会漏掉字面量变化——首版账本因此放过「`【小语】`→`【小语X】`」（围栏擒获）。
    pub lits: Vec<Vec<u8>>,
    /// raw 串表的**项数**（**可译**——名字本就该译，故**既不记内容也不记长度**；
    /// 只记「有几个 raw 项」这一结构面）。x86 侧专用（A64 无独立 raw 表，
    /// 名字内联进文案）。
    ///
    /// 首版曾记长度 → 改名后指纹即不同（围栏擒获）：**长度随译名变，属可译面**。
    pub raw_count: usize,
}

impl Ledger {
    /// 文本形（每条一行，可 diff）——人读面与机器面同源。
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("== 账本 {} ==\n", self.target));
        s.push_str(&format!("code_len {}\n", self.code.len()));
        s.push_str(&format!("refs {}\n", self.refs.len()));
        s.push_str(&format!("roles {}\n", self.roles.len()));
        s.push_str("== code ==\n");
        for (i, w) in self.code.iter().enumerate() {
            s.push_str(&format!("{:06}  {:08X}\n", i, w));
        }
        s.push_str("== refs ==\n");
        for e in &self.refs {
            s.push_str(&format!("{} {} {}\n", e.at, e.kind, e.mark));
        }
        if !self.roles.is_empty() {
            s.push_str("== roles ==\n");
            for (i, r) in self.roles.iter().enumerate() {
                s.push_str(&format!("{} {}\n", i, r));
            }
        }
        if !self.lits.is_empty() {
            s.push_str("== lits ==\n");
            for (i, l) in self.lits.iter().enumerate() {
                s.push_str(&format!("{} {}\n", i, l.len()));
            }
        }
        // D318：raws 是 x86 专用结构面（A64 名字内联进文案、无独立 raw 表）。
        // 不对 A64 印「raws 0」——那会被误读为「有 0 个 raw 项」而非「此面无此项」。
        if self.target == "x86-64" {
            s.push_str(&format!("== raws（项数，可译面）==\n{}\n", self.raw_count));
        }
        s
    }

    /// **账本指纹**（FNV-1a 64）——同点同序同符号 ⇒ 指纹相等；任何一条不同 ⇒ 指纹不同。
    ///
    /// **为何不用 SHA-256**：宿主是**零依赖**（`Cargo.toml` 只三项：num-bigint /
    /// num-traits / unicode-normalization），引入 `sha2` 会破「零依赖洁癖」——而
    /// 自举链的整个立论就是「只靠 sh + busybox 重建自身，不依赖外部」。
    /// 账本指纹只需「**不同即不同**」的判据强度，不需要密码学强度（不防碰撞攻击）。
    ///
    /// **诚实标注**：本指纹**不是**密码学哈希，不可用于安全场景；
    /// 项目的密码学哈希在 `库/哈希.tsnow`（SHA-256，FIPS 180-4）。
    ///
    /// 借 reproducible-builds 之纪律：指纹覆盖**归一后**的全部面，
    /// **不含任何可译内容**——故两形态指纹相等即「除译名外产码完全同构」。
    pub fn digest(&self) -> String {
        let mut h = Fnv1a64::new();
        h.feed(self.target.as_bytes());
        h.feed(&(self.code.len() as u64).to_le_bytes());
        for w in &self.code {
            h.feed(&w.to_le_bytes());
        }
        h.feed(&(self.refs.len() as u64).to_le_bytes());
        for e in &self.refs {
            h.feed(&(e.at as u64).to_le_bytes());
            h.feed(e.kind.as_bytes());
            h.feed(e.mark.as_bytes());
        }
        for r in &self.roles {
            h.feed(r.as_bytes());
        }
        for v in &self.invariant {
            match v {
                None => h.feed(b"\x00"),
                Some(b) => {
                    h.feed(b"\x01");
                    h.feed(&(b.len() as u64).to_le_bytes());
                    h.feed(b);
                }
            }
        }
        // **D311 补漏**：字面量内容（不可译面）必须进指纹
        h.feed(&(self.lits.len() as u64).to_le_bytes());
        for l in &self.lits {
            h.feed(&(l.len() as u64).to_le_bytes());
            h.feed(l);
        }
        // raw 项数（可译面——只记结构，不记内容与长度）
        h.feed(&(self.raw_count as u64).to_le_bytes());
        format!("{:016x}", h.finish())
    }
}

/// **FNV-1a 64 位**（Fowler–Noll–Vo，offset basis `0xcbf29ce484222325`、
/// prime `0x100000001b3`）——无依赖、确定性、实现极简。
///
/// 取舍：1a 变体（先异或后乘）比 1（先乘后异或）雪崩更好，故取 1a。
/// 判据用途：账本指纹（同点同序同符号 ⇒ 相等）。**非密码学强度**。
pub struct Fnv1a64(u64);

impl Fnv1a64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    pub fn new() -> Self {
        Fnv1a64(Self::OFFSET)
    }
    pub fn feed(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= *b as u64;
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }
    pub fn finish(self) -> u64 {
        self.0
    }
}

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

/// **x86 账本视图**：清 `data_fix`／`fix_abs`（布局相关）与**可译**站点。
pub fn x86_ledger(st: &Stage) -> Ledger {
    let rt = st.rt_len as usize;
    let mut b = st.m.e.b[rt..].to_vec();
    for (at, _) in &st.m.data_fix {
        zero_at(&mut b, rt, *at, 8);
    }
    for (at, _) in &st.fix_abs {
        zero_at(&mut b, rt, *at, 8);
    }
    let mut refs = vec![];
    for r in &st.m.ref_sites {
        let a = r.at as usize;
        if a >= rt {
            if r.kind.translatable() {
                zero_at(&mut b, rt, r.at, r.width as usize);
            }
            refs.push(Entry {
                at: a - rt,
                kind: format!("{:?}", r.kind),
                mark: r.kind.mark(),
            });
        }
    }
    Ledger {
        target: "x86-64",
        lits: st.cg.lits.iter().map(|s| s.as_bytes().to_vec()).collect(),
        raw_count: st.cg.raws.len(),
        code: b.chunks(4)
            .map(|c| {
                let mut v = [0u8; 4];
                v[..c.len()].copy_from_slice(c);
                u32::from_le_bytes(v)
            })
            .collect(),
        refs,
        roles: vec![],
        invariant: vec![],
    }
}

/// **A64 账本视图**：清 `addr_fixes`／`label_fixes` 位域与**可译**站点；
/// rodata 只比角色＋不可译内容。
pub fn a64_ledger(img: &A64SelImg) -> Ledger {
    use crate::native::elf::HDR_A64;
    let base = img.main_imgw;
    let mut w: Vec<u32> = img.bytes[base * 4..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let n = w.len();
    let hdr_words = HDR_A64 as usize / 4;
    let to_user = |idx: usize| -> Option<usize> {
        let imgw = hdr_words + img.sel_base + idx;
        if imgw >= base && imgw - base < n {
            Some(imgw - base)
        } else {
            None
        }
    };
    let mut scrubs: Vec<usize> = vec![];
    for (at, _hw, _item) in &img.addr_fixes {
        scrubs.extend(to_user(*at));
    }
    for (at, _hw, _name) in &img.label_fixes {
        scrubs.extend(to_user(*at));
    }
    let mut refs = vec![];
    for r in &img.ref_sites {
        if let Some(u) = to_user(r.at) {
            if r.kind.translatable() {
                scrubs.push(u);
            }
            refs.push(Entry {
                at: u,
                kind: format!("{:?}", r.kind),
                mark: r.kind.mark(),
            });
        }
    }
    for u in scrubs {
        w.scrub_at(u);
    }
    let code_len = (hdr_words + img.sel_base + img.sel_words_len).saturating_sub(base);
    Ledger {
        target: "aarch64",
        lits: vec![],
        raw_count: 0,
        code: w[..code_len.min(w.len())].to_vec(),
        refs,
        roles: img
            .ro_kinds
            .iter()
            .map(|k| format!("{:?}:{}", k, k.mark()))
            .collect(),
        invariant: img.ro_invariant.clone(),
    }
}

/// 用户区内清零（x86 字节流；站点表可能含用户区外项，须静默跳过）。
fn zero_at(b: &mut [u8], rt: usize, at: u32, width: usize) {
    let a = at as usize;
    if a >= rt {
        let s = a - rt;
        if s + width <= b.len() {
            b[s..s + width].fill(0);
        }
    }
}

/// 供测试侧复用：x86 账本的 `(归一字节, refs 文本序列)` 形。
pub fn x86_view(st: &Stage) -> (Vec<u8>, Vec<String>) {
    let rt = st.rt_len as usize;
    let l = x86_ledger(st);
    let mut b = st.m.e.b[rt..].to_vec();
    for (at, _) in &st.m.data_fix {
        zero_at(&mut b, rt, *at, 8);
    }
    for (at, _) in &st.fix_abs {
        zero_at(&mut b, rt, *at, 8);
    }
    for r in &st.m.ref_sites {
        let a = r.at as usize;
        if a >= rt && r.kind.translatable() {
            zero_at(&mut b, rt, r.at, r.width as usize);
        }
    }
    let refs = l
        .refs
        .iter()
        .map(|e| format!("{}:{}:{}", e.at, e.kind, e.mark))
        .collect();
    (b, refs)
}

/// 供测试侧复用：A64 账本四元组。
pub type A64View = (Vec<u32>, Vec<String>, Vec<String>, Vec<Option<Vec<u8>>>);

pub fn a64_view(img: &A64SelImg) -> A64View {
    let l = a64_ledger(img);
    let refs = l
        .refs
        .iter()
        .map(|e| format!("{}:{}:{}", e.at, e.kind, e.mark))
        .collect();
    (l.code, refs, l.roles, l.invariant)
}
