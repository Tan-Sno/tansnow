//! Ins → x86-64（M3 子集）——第三个 Ins 消费者（前两个：interp / vm）。
//!
//! 帧形（M3 双形）：push rbp; mov rbp, rsp; sub rsp, FRAME。
//! 语言寄存器 r 的 Val 在 [rbp − 16×(r+1)]：tag@+0、payload@+8。
//! 平铺帧（uses_cells=false）局部槽 l 为 16B Val：[rbp − 16×(nregs+l+1)]；
//! cell 帧（uses_cells=true，闭包捕获的帧）局部槽 l 为 8B CellObj*：
//! [rbp − 16×nregs − 8×(l+1)]。upvalue 指针（两种帧皆可有）在局部区后：
//! [rbp + upoff − 8×(u+1)]。再后：argc/argsbase 溢出槽、FuseBin 双暂存。
//! 全局槽 g 在 [Globals + g×16]，tag==0 即未定义（.bss 零初始化哨兵）。
//!
//! 函数与闭包（M3）：Call → rt_call（tag 分派/帧深护栏/参数过多/upvalue 预写）；
//! 被调方序言装参（r9=argc r10=实参基址——缺省块就地执行）、cell 帧先造全 Null cell；
//! Closure → rt_closure_new + 就地填 ups；Ret → (rax,rdx) 返回约定；
//! LoopBindVar（D032 每轮新绑定）cell 帧换新 cell、平铺帧直写。
//!
//! 语义对齐（ops.rs 为法律层）：/ 恒真除（int/int 亦产 Float）、// 与 % 按
//! Guido 恒等式（截断商 + 异号调整）、Add/Sub/Mul 溢出 → 显式诊断（任意精度 M5）、
//! 除零/浮点溢出/严格布尔条件（D025）全部显式 die、NaN 比较序 = VM 的
//! partial_cmp().unwrap_or(Equal)（Le/Ge 真、Lt/Gt 假）、整浮判等精确逐位
//! （含 VM 的 |y|<2^63 严格守卫）、Flt 的 // 走 rt_floordiv（D394，CPython
//! `_float_div_mod` 同判）、Flt 的 % 走 rt_fmod（M9a）、
//! 函数判等按同一性（D055）、空（D037）与函数可打印可判空。
//!
//! 白名单外的 Ins → 编译期显式诊断（Err），绝不静默错译。

use super::encode::*;
use super::runtime::{self, DataSym, Em};
use crate::bytecode::{Const, Ins, Proto, StrSlot, UpvalDesc};
use num_traits::ToPrimitive;
use std::collections::HashSet;

/// 每 proto 的布局元信息（mod.rs 据此写 rodata 的 ProtoInfo）
pub struct ProtoMeta {
    pub nparams: i32,
    pub nregs: i32,
    pub upoff: i32,
    pub nups: i32,
    pub cells: bool,
    pub toomany_raw: Option<usize>,
    pub name_raw: Option<usize>,
    /// D212：语句锚表——(u32 ip_offset, u32 行) 有序对（ip_offset 相对 proto
    /// 首字节；Ins::Line 站点零成本拼装——「span 表＝调用栈表的列扩展」的原生
    /// 物化形：原生面无源无 caret，列不嵌＝D207 诚实边界）
    pub anchors: Vec<(u32, u32)>,
    /// D357 方案 A：宿主 `--span-map` 侧车用——(ip_offset, 行, 列) 三元组；
    /// 只进内存侧车，不进 ELF 的 8B 锚表（生产字节不变，D357 裁决 1/2）。
    pub spans: Vec<(u32, u32, u32)>,
}

pub struct Cgen {
    pub lits: Vec<String>, // DataSym::Lit 的内容表（StrObj 形态入 rodata）
    pub raws: Vec<String>, // DataSym::Raw 的内容表（原样字节：诊断/函数名）
    pub metas: Vec<ProtoMeta>,
    globals: Vec<String>, // 全局槽 → 名（M4c：未定义变量带名诊断——VM「未定义的变量：X」逐字）
    pid: usize,
    nregs: i32,
    nlocals: i32,
    nups: i32,
    cells: bool,
    upoff: i32,
    argc_off: i32,
    argsb_off: i32,
    /// D212：当前 proto 代码首字节偏移（锚 ip_offset 的基——m.label 后即定）
    code_start: usize,
}

fn lcl(off: i32) -> OpRm {
    OpRm::Mem(Mem::disp(R::rbp, off))
}
fn mem(r: R, d: i32) -> OpRm {
    OpRm::Mem(Mem::disp(r, d))
}

/// 语言寄存器 r 的 tag/payload 栈偏移
fn tag_off(r: u16) -> i32 {
    -16 * (r as i32 + 1)
}
fn pay_off(r: u16) -> i32 {
    tag_off(r) + 8
}

/// cgen 内部二元运算种（Ins::Add 族与 FuseBin 的公共形态）
#[derive(Clone, Copy, PartialEq)]
enum BinK {
    Add,
    Sub,
    Mul,
    Div,
    IntDiv,
    Mod,
}

/// cgen 内部比较种
#[derive(Clone, Copy, PartialEq)]
enum CmpK {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpK {
    /// 整数载荷比较（cmp 后带符号条件码）
    fn jcc(self) -> Cc {
        match self {
            CmpK::Eq => Cc::Eq,
            CmpK::Ne => Cc::Ne,
            CmpK::Lt => Cc::Lt,
            CmpK::Le => Cc::Le,
            CmpK::Gt => Cc::Gt,
            CmpK::Ge => Cc::Ge,
        }
    }
    /// ucomisd 后（OF/SF 未定义——只用无符号族；NaN 由 jp 先行分流）
    fn jcc_flt(self) -> Cc {
        match self {
            CmpK::Lt => Cc::B,
            CmpK::Le => Cc::Be,
            CmpK::Gt => Cc::A,
            CmpK::Ge => Cc::Ae,
            CmpK::Eq | CmpK::Ne => unreachable!(),
        }
    }
}

enum ConstVal {
    Int(u64),
    Flt(u64),    // f64 位形
    Big(String), // M5b：i64 外整数（十进制串——rt_big_from_dec 源）
}

/// 常量求值：Int 落 i64（超界 → 编译期诊断，大整数 M5）；Float 取位形
fn const_val(consts: &[Const], c: u16) -> Result<ConstVal, String> {
    match &consts[c as usize] {
        Const::Int(n) => match n.to_i64() {
            Some(v) => Ok(ConstVal::Int(v as u64)),
            None => Ok(ConstVal::Big(n.to_string())), // M5b：BIG 字面量（VM 同形接受）
        },
        Const::Float(f) => Ok(ConstVal::Flt(f.to_bits())),
    }
}

/// 编译期扫描：本 proto 的 upvalue 槽位数（max 索引 + 1）。
/// 仅覆盖本帧代码直用（LoadUpval/StoreUpval）的下界——
/// 透传型 upvalue（本帧不直用、只被内层 Closure 转捕）在此不可见，
/// 槽位总数必须以 nups_by_pid（实例化本 proto 的 Closure descs.len()）为准。
fn count_ups(ins: &[Ins]) -> i32 {
    let mut n = 0i32;
    for i in ins {
        match i {
            Ins::LoadUpval(_, u) | Ins::StoreUpval(u, _) => n = n.max(*u as i32 + 1),
            _ => {}
        }
    }
    n
}

/// 全程序扫描：proto pid 的 upvalue 槽位总数 = 实例化它的 Closure(r, pid, descs)
/// 的 descs.len()（每个函数 proto 恰被一条 Closure 实例化；main 为 0）。
/// 与 VM 的 f.upvals = c.upvals 同构——rt_call 预写的权威计数源。
pub fn nups_by_pid(protos: &[Proto]) -> Vec<i32> {
    let mut v = vec![0i32; protos.len()];
    for p in protos {
        for i in &p.ins {
            if let Ins::Closure(_, pid, descs) = i {
                v[*pid as usize] = descs.len() as i32;
            }
        }
    }
    v
}

impl Cgen {
    pub fn new() -> Self {
        Cgen {
            lits: vec![],
            raws: vec![],
            metas: vec![],
            globals: vec![],
            pid: 0,
            nregs: 0,
            nlocals: 0,
            nups: 0,
            cells: false,
            upoff: 0,
            argc_off: 0,
            argsb_off: 0,
            code_start: 0,
        }
    }

    /// 全局槽 → 名注入（compile_native 调——未定义变量带名诊断用）
    pub fn set_globals(&mut self, names: &[String]) {
        self.globals = names.to_vec();
    }

    /// 已定义守卫：未定义 → 带名直死（VM「未定义的变量：X」逐字——M4c）；
    /// 通过后 r10 仍持全局槽地址（调用点的后续装载直接用）
    fn guard_defined(&mut self, m: &mut Em, g: u16) {
        Self::global_addr(m, g);
        m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r10, 0), 0);
        let u = m.uid();
        let ok = format!("gu_ok{}", u);
        m.jcc(Cc::Ne, &ok);
        let name = self
            .globals
            .get(g as usize)
            .cloned()
            .unwrap_or_else(|| "?".to_string());
        let msg = format!(
            "原生运行时：未定义的变量：{}{}",
            name,
            crate::builtins::suggest_suffix(&name)
        );
        let len = msg.len();
        let idx = self.raw_idx(&msg);
        Self::die_raw_len(m, idx, len, "未定义变量"); // D107
        m.label(&ok);
    }

    // ---- 帧内偏移（按当前 proto 上下文） ----

    /// 平铺帧局部槽 tag 偏移（16B Val）
    fn loc_tag(&self, l: u16) -> i32 {
        -16 * (self.nregs + l as i32 + 1)
    }
    /// cell 帧局部槽指针偏移（8B）
    fn loc_cell(&self, l: u16) -> i32 {
        -16 * self.nregs - 8 * (l as i32 + 1)
    }
    fn up_off(&self, u: u16) -> i32 {
        self.upoff - 8 * (u as i32 + 1)
    }
    /// FuseBin 暂存 Val 槽 i（0/1，溢出槽之后）
    fn scr_tag(&self, i: i32) -> i32 {
        self.argsb_off - 16 * (i + 1)
    }

    fn raw_idx(&mut self, s: &str) -> usize {
        self.raws.iter().position(|x| x == s).unwrap_or_else(|| {
            self.raws.push(s.to_string());
            self.raws.len() - 1
        })
    }

    fn lit_idx(&mut self, s: &str) -> usize {
        self.lits.iter().position(|x| x == s).unwrap_or_else(|| {
            self.lits.push(s.to_string());
            self.lits.len() - 1
        })
    }

    /// 发射一个 proto（pid 0 = main；多 proto 依次发射，函数族指令跨 proto 生效）
    /// nups = nups_by_pid[pid]（透传型 upvalue 只在实例化方可见——见 nups_by_pid）
    pub fn emit_fn(&mut self, m: &mut Em, pid: usize, p: &Proto, nups: i32) -> Result<(), String> {
        self.pid = pid;
        self.nregs = p.nregs as i32;
        self.nlocals = p.nlocals as i32;
        let used = count_ups(&p.ins);
        if used > nups {
            return Err(format!(
                "proto {pid}（{}）直用 upvalue {used} 个 > 捕获链 {nups} 个——编译器不一致",
                p.name.as_deref().unwrap_or("主")
            ));
        }
        self.nups = nups;
        self.cells = p.uses_cells;
        self.upoff = -16 * self.nregs
            - if self.cells {
                8 * self.nlocals
            } else {
                16 * self.nlocals
            };
        self.argc_off = self.upoff - 8 * self.nups - 8;
        self.argsb_off = self.argc_off - 8;
        let frame = {
            let need = -self.scr_tag(1);
            (need + 15) / 16 * 16
        };
        // D126（fuzz 实锤）：toomany 消息曾只在 nparams>0 时登记——零参函数被
        // 多传实参时 rc_argc die 的核心文为空（rdi/rsi=0/0），只剩行号尾
        // （VM/树报「参数过多（需要 0 个）」——三端同文破）。0 个的消息形
        // 本就合法，无条件登记。
        let toomany_raw =
            Some(self.raw_idx(&format!("原生运行时：参数过多（需要 {} 个）", p.nparams)));
        let name_raw = p.name.as_ref().map(|n| self.raw_idx(n));
        self.metas.push(ProtoMeta {
            nparams: p.nparams as i32,
            nregs: self.nregs,
            upoff: self.upoff,
            nups: self.nups,
            cells: self.cells,
            toomany_raw,
            name_raw,
            anchors: vec![],
            spans: vec![],
        });

        let label = if pid == 0 {
            "main".to_string()
        } else {
            format!("fn{}", pid)
        };
        let end_label = format!("fn{}_end", pid);
        m.label(&label);
        self.code_start = m.e.len() as usize;
        m.e.push_r(R::rbp);
        m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
        m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), frame);
        // D291 栈字节护栏：帧分配后立即验界（rsp < [StackLimit] → 显式 die）。
        // 帧数护栏只管层数——大帧×浅递归曾绕过全部计数护栏直达 SIGSEGV；
        // 界＝初始 rsp−4 MiB（_start 存），低于界仍有 ≥3 MiB 给最大单帧与 helper。
        // r11 为 caller-saved 且入口无活值（r9/r10 载 argc/argsb，不得碰）。
        m.mov_r_sym(R::r11, DataSym::StackLimit);
        m.e.mov_r(R::r11, mem(R::r11, 0));
        m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rsp), R::r11);
        let sk_ok = format!("sk_ok{pid}");
        m.jcc(Cc::Ae, &sk_ok);
        Self::die(m, runtime::MSG_STACK);
        m.label(&sk_ok);

        // 跳转目标全集（含缺省块内部——就地重发射时同位立标）
        let mut targets = HashSet::new();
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

        // —— 序言：溢出 argc/实参基址（缺省块可含调用——r9/r10 不可跨调用依赖） ——
        if p.nparams > 0 {
            m.e.mov_rm_r(lcl(self.argc_off), R::r9);
            m.e.mov_rm_r(lcl(self.argsb_off), R::r10);
        }
        // —— cell 帧：先造全 Null cell（VM mk_frame 同构——缺省块写穿、参数覆写） ——
        if self.cells {
            for l in 0..p.nlocals {
                m.mov_r_sym(R::rdi, DataSym::NullVal);
                m.call("rt_cell_new");
                m.e.mov_rm_r(lcl(self.loc_cell(l)), R::rax);
            }
        } else {
            // D075：平铺帧局部量同样以 空 起步（VM mk_frame 同构）——曾不初始化，
            // 块级提升的函数槽在声明行执行前可读，读到的是栈上残值（原生独有）。
            // 只初始化 tag/payload 两字；参数分派随后覆盖，语义与 VM 一致。
            for l in 0..p.nlocals {
                m.e.mov_r_imm32(R::rax, runtime::TAG_NULL as i32);
                m.e.mov_rm_r(lcl(self.loc_tag(l)), R::rax);
                m.e.mov_r_imm32(R::rax, 0);
                m.e.mov_rm_r(lcl(self.loc_tag(l) + 8), R::rax);
            }
        }
        // —— 参数分派：argc > i → 装参；缺 → 缺省块 / 诊断（VM fill_defaults 同构） ——
        for i in 0..p.nparams as usize {
            m.e.mov_r(R::rax, lcl(self.argc_off));
            m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), i as i32);
            m.jcc(Cc::A, &format!("fn{pid}_have{i}"));
            match p.default_ips.get(i).copied().flatten() {
                Some(ip) => {
                    // 缺省块的真实边界：下一个缺省入口或 body_ip。
                    // 表达式内部的 Jump（比较/且/或）目标在块内，不能当块尾。
                    let end = p
                        .default_ips
                        .iter()
                        .skip(i + 1)
                        .filter_map(|x| *x)
                        .next()
                        .map(|x| x as usize)
                        .unwrap_or(p.body_ip as usize);
                    self.emit_default_block(m, p, ip as usize, end, &targets)?;
                    m.jmp(&format!("fn{pid}_next{i}"));
                }
                None => {
                    let pname = p
                        .param_names
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| format!("第 {} 个参数", i + 1));
                    let msg = format!("原生运行时：缺少参数：{}", pname);
                    let len = msg.len();
                    let idx = self.raw_idx(&msg);
                    Self::die_raw_len(m, idx, len, "参数个数"); // D107
                }
            }
            m.label(&format!("fn{pid}_have{i}"));
            m.e.mov_r(R::r11, lcl(self.argsb_off));
            // 实参槽随寄存器编号降址（arg_i 在基址 −16i）——升序读只在 n≤2 时
            // 靠搬移源旧值侥幸（M4-7：n≥3 尾两参对调）
            if self.cells {
                m.e.lea_r_m(R::rdi, Mem::disp(R::r11, -16 * i as i32));
                m.call("rt_cell_new");
                m.e.mov_rm_r(lcl(self.loc_cell(i as u16)), R::rax);
            } else {
                m.e.mov_r(R::rax, mem(R::r11, -16 * i as i32));
                m.e.mov_rm_r(lcl(self.loc_tag(i as u16)), R::rax);
                m.e.mov_r(R::rax, mem(R::r11, -16 * i as i32 + 8));
                m.e.mov_rm_r(lcl(self.loc_tag(i as u16) + 8), R::rax);
            }
            m.label(&format!("fn{pid}_next{i}"));
        }

        // —— 函数体（自 body_ip 起——缺省块已就地重发射，跳过原区） ——
        for (idx, ins) in p.ins.iter().enumerate().skip(p.body_ip as usize) {
            if targets.contains(&(idx as u32)) {
                m.label(&format!("L{}_{}", pid, idx));
            }
            self.emit_ins(m, ins, &p.consts)?;
        }
        // 目标 == len（跳到末尾）的合法形态
        if targets.contains(&(p.ins.len() as u32)) {
            m.label(&format!("L{}_{}", pid, p.ins.len()));
        }
        // 直落尾：函数 → 空（编译器已补 LoadNull+Ret，此为防御同构）；main → 结束
        if pid > 0 {
            m.e.mov_r_imm32(R::rax, runtime::TAG_NULL as i32);
            m.e.mov_r_imm32(R::rdx, 0);
        }
        m.label(&end_label);
        m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), frame);
        m.e.pop_r(R::rbp);
        m.e.ret();
        Ok(())
    }

    /// 缺省块就地重发射：[ip, end) 内的全部指令；只把「跳出本块」的
    /// 终止 Jump 当块尾（表达式内部的短跳目标 < end，照常发射）。
    /// VM fill_defaults 直接执行到该终止 Jump；两者边界一致。
    fn emit_default_block(
        &mut self,
        m: &mut Em,
        p: &Proto,
        ip: usize,
        end: usize,
        targets: &HashSet<u32>,
    ) -> Result<(), String> {
        let mut cur = ip;
        while cur < end {
            match p.ins.get(cur) {
                Some(Ins::Jump(t)) if *t as usize >= end => break,
                Some(other) => {
                    if targets.contains(&(cur as u32)) {
                        m.label(&format!("L{}_{}", self.pid, cur));
                    }
                    self.emit_ins(m, other, &p.consts)?;
                }
                None => break,
            }
            cur += 1;
        }
        Ok(())
    }

    /// 全 proto 共用的诊断死码（rel32 全程可达——仅经跳转抵达）。
    /// 严查 2026-10-28 退役：cg_redef/cg_cond/cg_addtype/cg_numtype/cg_cmptype/
    /// cg_loopvar/cg_limnum 七条静态短文案死码——全部改线为 per-site 动态对名
    /// （三端同文），常量随 cgen 引用清零在 runtime.rs 一并退役。
    pub fn emit_shared_dies(m: &mut Em) {
        m.label("cg_powexp");
        Self::die(m, runtime::MSG_POW_EXP);
        m.label("cg_powfexp");
        Self::die(m, runtime::MSG_POW_FEXP);
        m.label("cg_div0");
        Self::die(m, runtime::MSG_DIV0);
        m.label("cg_fltovf");
        Self::die(m, runtime::MSG_FLTOVF);
        m.label("cg_booleq");
        Self::die(m, runtime::MSG_BOOLEQ);
        m.label("cg_nulleq");
        Self::die(m, runtime::MSG_NULLEQ);
    }

    fn die(m: &mut Em, s: &'static str) {
        m.mov_r_sym(R::rdi, DataSym::Static(s));
        m.mov_r_ref32(R::rsi, runtime::RefKind::StaticLen(s), s.len() as i32);
        runtime::emit_code(m, crate::errcode::classify(s)); // D107：setup→装码→call（镜像同序）
        m.call("rt_die");
    }

    /// 动态串诊断（raws 表；长度发射期已知）——D107：码由站点显式给出
    /// （raw 文本为动态拼装，classify 不可靠——站点即分类点）
    fn die_raw_len(m: &mut Em, idx: usize, len: usize, slug: &str) {
        m.mov_r_sym(R::rdi, DataSym::Raw(idx));
        m.mov_r_ref32(R::rsi, runtime::RefKind::RawLen(idx), len as i32);
        runtime::emit_code(m, slug); // D107：setup→装码→call（镜像同序）
        m.call("rt_die");
    }

    /// 「…，得到 X」族（rt_die_typ 拼装；tag 在寄存器——严查 2026-10-28 三端同文）
    fn die_typ(m: &mut Em, s: &'static str, tag: R) {
        m.mov_r_sym(R::rdi, DataSym::Static(s));
        m.mov_r_ref32(R::rsi, runtime::RefKind::StaticLen(s), s.len() as i32);
        m.e.mov_r(R::rdx, tag);
        runtime::emit_code(m, crate::errcode::classify(s)); // D107：setup→装码→call
        m.call("rt_die_typ");
    }

    /// 二元类型对诊断（rt_die_pair——ops.rs「X 与 Y」族动态文案；a/b 为 tag 槽偏移）
    /// D107：pre 多为共享短前缀（「原生运行时：」），classify 不可靠——码由调用方
    /// 显式传入（同判多处房规：不留隐式默认）
    fn die_pair(m: &mut Em, pre: &'static str, suf: &'static str, a: i32, b: i32, slug: &str) {
        m.mov_r_sym(R::rdi, DataSym::Static(pre));
        m.mov_r_ref32(R::rsi, runtime::RefKind::StaticLen(pre), pre.len() as i32);
        m.e.mov_r(R::rdx, lcl(a));
        m.e.mov_r(R::rcx, lcl(b));
        m.mov_r_sym(R::r8, DataSym::Static(suf));
        m.mov_r_ref32(R::r9, runtime::RefKind::StaticLen(suf), suf.len() as i32);
        runtime::emit_code(m, slug); // D107：setup→装码→call
        m.call("rt_die_pair");
    }

    /// 前缀+名+后缀诊断（rt_die_suf——as_bool「（得到 X）——…」族；tag 在寄存器）
    fn die_typ_suf(m: &mut Em, pre: &'static str, suf: &'static str, tag: R) {
        m.mov_r_sym(R::rdi, DataSym::Static(pre));
        m.mov_r_ref32(R::rsi, runtime::RefKind::StaticLen(pre), pre.len() as i32);
        m.e.mov_r(R::rdx, tag);
        m.mov_r_sym(R::rcx, DataSym::Static(suf));
        m.mov_r_ref32(R::r8, runtime::RefKind::StaticLen(suf), suf.len() as i32);
        runtime::emit_code(m, crate::errcode::classify(pre)); // D107：setup→装码→call
        m.call("rt_die_suf");
    }

    /// 全局槽 g 的地址 → r10
    fn global_addr(m: &mut Em, g: u16) {
        m.mov_r_sym(R::r10, DataSym::Globals);
        if g != 0 {
            m.e.mov_r_imm32(R::r11, (g as i32) * 16);
            m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r11);
        }
    }

    /// 16B Val 槽拷贝（rbp 相对）
    fn copy16(m: &mut Em, dst: i32, src: i32) {
        m.e.mov_r(R::rax, lcl(src));
        m.e.mov_rm_r(lcl(dst), R::rax);
        m.e.mov_r(R::rax, lcl(src + 8));
        m.e.mov_rm_r(lcl(dst + 8), R::rax);
    }

    /// 局部槽值 → rbp 相对槽 dst（cell 帧穿 cell 解引）——FuseBin 装源/装参共用
    fn load_local_slot(m: &mut Em, cells: bool, nregs: i32, dst: i32, l: u16) {
        if !cells {
            Self::copy16(m, dst, -16 * (nregs + l as i32 + 1));
        } else {
            let c = -16 * nregs - 8 * (l as i32 + 1);
            m.e.mov_r(R::r10, lcl(c));
            m.e.mov_r(R::rax, mem(R::r10, runtime::CELL_TAG));
            m.e.mov_rm_r(lcl(dst), R::rax);
            m.e.mov_r(R::rax, mem(R::r10, runtime::CELL_PAY));
            m.e.mov_rm_r(lcl(dst + 8), R::rax);
        }
    }

    /// rbp 相对槽 src 的值 → 局部槽（cell 帧写穿——捕获方立见）——FuseBin 写回共用
    fn store_local_slot(m: &mut Em, cells: bool, nregs: i32, src: i32, l: u16) {
        if !cells {
            Self::copy16(m, -16 * (nregs + l as i32 + 1), src);
        } else {
            let c = -16 * nregs - 8 * (l as i32 + 1);
            m.e.mov_r(R::r10, lcl(c));
            m.e.mov_r(R::rax, lcl(src));
            m.e.mov_rm_r(mem(R::r10, runtime::CELL_TAG), R::rax);
            m.e.mov_r(R::rax, lcl(src + 8));
            m.e.mov_rm_r(mem(R::r10, runtime::CELL_PAY), R::rax);
        }
    }

    /// 局部槽 → 寄存器 r（cell 帧穿 cell 解引）
    fn load_local(m: &mut Em, cells: bool, nregs: i32, r: u16, l: u16) {
        Self::load_local_slot(m, cells, nregs, tag_off(r), l);
    }

    /// 寄存器 r → 局部槽（cell 帧写穿——捕获方立见）
    fn store_local(m: &mut Em, cells: bool, nregs: i32, l: u16, r: u16) {
        Self::store_local_slot(m, cells, nregs, tag_off(r), l);
    }

    /// 数值 Val 槽 → xmm（FLT 直取位形；INT 经 cvtsi2sd；BIG 经 rt_big_to_f64——
    /// num-bigint 同式，域外 die 同文；非数 → die）
    fn num_to_xmm(m: &mut Em, off: i32, x: X, die: &str, tg: &str) {
        m.e.mov_r(R::rax, lcl(off));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
        m.jcc(Cc::Eq, &format!("nx_f{}", tg));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &format!("nx_g{}", tg));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, die);
        m.e.mov_r(R::r10, lcl(off + 8));
        m.e.cvtsi2sd(x, R::r10);
        m.jmp(&format!("nx_d{}", tg));
        m.label(&format!("nx_g{}", tg));
        // 0.x 台账（审计 v2）：rt_big_to_f64 用 xmm0/xmm1 作草稿并在 xmm0 返回。
        // 当本槽是「右操作数」（x=x1）时，xmm0 正存着左操作数；不保存就会被覆盖，
        // 于是 1.5+10^30 被算成 b+b。xmm3 在本发射器所有调用点都空闲（仅 x0/x1）。
        let keep = x != X::x0;
        if keep {
            m.e.movq_r_x(R::r10, X::x0);
            m.e.movq_x_r(X::x3, R::r10);
        }
        m.e.mov_r(R::rdi, lcl(off + 8));
        m.call("rt_big_to_f64");
        m.e.mov_r(R::r10, R::rax);
        m.e.movq_x_r(x, R::r10);
        if keep {
            m.e.movq_r_x(R::r10, X::x3);
            m.e.movq_x_r(X::x0, R::r10);
        }
        m.jmp(&format!("nx_d{}", tg));
        m.label(&format!("nx_f{}", tg));
        m.e.mov_r(R::r10, lcl(off + 8));
        m.e.movq_x_r(x, R::r10);
        m.label(&format!("nx_d{}", tg));
    }

    /// VM 除法族除零序（ops.rs Div/IntDiv|Mod 各臂首查 y 为零——先于被除数转换）：
    /// a 为数值时查 b 为 ±0（INT 载荷 / FLT 位形掩符号 / BIG n==0）；
    /// a 非数值（如 STR）则跳过——VM 走类型错，不得先死除零
    fn div0_chk_val(m: &mut Em, a: i32, b: i32, die: &str) {
        let u = m.uid();
        m.e.mov_r(R::rax, lcl(a));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Eq, &format!("dz_go{}", u));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
        m.jcc(Cc::Eq, &format!("dz_go{}", u));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &format!("dz_go{}", u));
        m.jmp(&format!("dz_skip{}", u));
        m.label(&format!("dz_go{}", u));
        m.e.mov_r(R::rax, lcl(b));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &format!("dz_f{}", u));
        m.e.mov_r(R::rcx, lcl(b + 8));
        m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
        m.jcc(Cc::Eq, die);
        m.jmp(&format!("dz_skip{}", u));
        m.label(&format!("dz_f{}", u));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
        m.jcc(Cc::Ne, &format!("dz_g{}", u));
        m.e.mov_r(R::rcx, lcl(b + 8));
        m.e.mov_r_imm64(R::r10, 0x7FFF_FFFF_FFFF_FFFF);
        m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
        m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
        m.jcc(Cc::Eq, die);
        m.jmp(&format!("dz_skip{}", u));
        m.label(&format!("dz_g{}", u));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Ne, &format!("dz_skip{}", u));
        m.e.mov_r(R::rcx, lcl(b + 8));
        m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rcx, runtime::BIG_N), 0);
        m.jcc(Cc::Eq, die);
        m.label(&format!("dz_skip{}", u));
    }

    /// xmm0 的 f64 位形溢出检查（exp 场 == 0x7FF → die；NaN 不可能时成立）
    fn flt_chk_inf(m: &mut Em, die: &str) {
        m.e.movq_r_x(R::r10, X::x0);
        m.e.mov_r(R::rax, R::r10);
        m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
        m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
        m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
        m.jcc(Cc::Eq, die);
    }

    /// 二元运算发射（语义对齐 ops::arith；dst/a/b 均 tag 偏移，payload = +8）
    fn emit_bin(m: &mut Em, k: BinK, dst: i32, a: i32, b: i32, grow: bool) {
        let u = m.uid(); // 唯一后缀
        let s = |n: &str| format!("{}{}", n, u);
        // —— 分派：int×int / 文字+文字 / BIG 域 / 数值浮点 ——
        m.e.mov_r(R::rax, lcl(a));
        m.e.mov_r(R::rcx, lcl(b));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &s("bn_f"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &s("bn_f"));
        m.jmp(&s("bn_int"));
        m.label(&s("bn_f"));
        if k == BinK::Add {
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_STR as i8);
            m.jcc(Cc::Ne, &s("bn_num"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_STR as i8);
            m.jcc(Cc::Ne, &s("bn_num"));
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.e.mov_r(R::rsi, lcl(b + 8));
            // D202：FuseBin 同槽 grow 形走热延伸（快臂回拨只拷 b 段；慢臂同 rt_str_cat
            // 语义）——别名安全由编译面清洁体闸保证，双闸 HotPtr/HotEnd 兜对象同一性
            if grow {
                m.call("rt_str_grow");
            } else {
                m.call("rt_str_cat");
            }
            m.e.mov_r_imm32(R::r10, runtime::TAG_STR as i32);
            m.e.mov_rm_r(lcl(dst), R::r10);
            m.e.mov_rm_r(lcl(dst + 8), R::rax);
            m.jmp(&s("bn_done"));
            m.label(&s("bn_num"));
        }
        // —— M5b BIG 域分派：Add/Sub/Mul/IntDiv/Mod 任一为 BIG **且对方非 FLT**
        //    → 大整数算术（BIG×FLT 是浮点混合——VM (Int,Float) 升 f64，M5b-28：
        //    曾让 BIG 优先进大整数臂，FLT 侧被类型死）；
        //    Div 例外——VM 真除转浮点：num_to_xmm 的 BIG 臂经 to_f64 同式 ——
        if k != BinK::Div {
            let u2 = m.uid();
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
            m.jcc(Cc::Ne, &format!("nb2_{}", u2));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
            m.jcc(Cc::Ne, &s("bn_big"));
            m.jmp(&format!("nb2_{}", u2));
            m.label(&format!("nb2_{}", u2));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
            m.jcc(Cc::Ne, &format!("nb3_{}", u2));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
            m.jcc(Cc::Ne, &s("bn_big"));
            m.label(&format!("nb3_{}", u2));
        }
        // —— 浮点路径：双方须 INT/FLT/BIG（混排/非数 → 严查动态对名诊断 bn_dy）——
        let arith_die = s("bn_dy");
        // VM 除法族序：先查除数为 ±0（INT/FLT/BIG 三形），再行转换
        if matches!(k, BinK::Div | BinK::IntDiv | BinK::Mod) {
            Self::div0_chk_val(m, a, b, "cg_div0");
        }
        let dv_done = if k == BinK::Div {
            // D395：双方皆整数（INT/BIG）→ rt_div_exact（按精确商半偶舍入）。曾恒「先各自
            // 转 f64 再相除」（双舍入）：`9007199254740993 / 3` 得 3002399751580330.5
            // （应 …331）、`2^1100 / 2^1100` 先报数值过大。任一 FLT 或非数走原路——混合
            // 整浮 Python 亦先转浮点；非数由数值化报对名诊断。
            let t = s("dv_flt");
            m.e.mov_r(R::rax, lcl(a));
            m.e.mov_r(R::rcx, lcl(b));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
            m.jcc(Cc::Eq, &s("dv_ai"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
            m.jcc(Cc::Ne, &t);
            m.label(&s("dv_ai"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
            m.jcc(Cc::Eq, &s("dv_ex"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
            m.jcc(Cc::Ne, &t);
            m.label(&s("dv_ex"));
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.e.mov_r(R::rsi, R::rax);
            m.e.mov_r(R::rdx, lcl(b + 8)); // rcx 仍持 b 的 tag——直接作第 4 参
            m.call("rt_div_exact");
            m.jmp(&s("dv_done"));
            m.label(&t);
            Some(s("dv_done"))
        } else {
            None
        };
        Self::num_to_xmm(m, a, X::x0, &arith_die, &format!("a{}", u));
        Self::num_to_xmm(m, b, X::x1, &arith_die, &format!("b{}", u));
        match k {
            BinK::Add => m.e.addsd(X::x0, X::x1),
            BinK::Sub => m.e.subsd(X::x0, X::x1),
            BinK::Mul => m.e.mulsd(X::x0, X::x1),
            BinK::Div => {
                m.e.divsd(X::x0, X::x1);
            }
            BinK::IntDiv => {
                // D394：浮点整除走 rt_floordiv（ops::float_floor_div 逐位——蓝本
                // CPython _float_div_mod；孪生 fltspec::floordiv_spec）。曾内联
                // divsd＋floor：`1.0 // 0.1` 的 x/y=10.000000000000002 取整得 10
                // （应 9.0）。
                // D042 勘误批（2026-10-31）：// 溢出与 / 同判 die（VM chk 同构）——
                // 商上溢时 rt_floordiv 原样出 inf，下方 chk 即哨
                m.e.movq_r_x(R::rdi, X::x0);
                m.e.movq_r_x(R::rsi, X::x1);
                m.call("rt_floordiv");
                m.e.movq_x_r(X::x0, R::rax);
            }
            BinK::Mod => {
                // M9a：浮点取余实装——rt_fmod（ops::floor_op 取余臂逐位；
                // 孪生 fltspec::fmod_floor_spec 同构，含异号 +y 调整）
                m.e.movq_r_x(R::rdi, X::x0);
                m.e.movq_r_x(R::rsi, X::x1);
                m.call("rt_fmod");
                m.e.movq_x_r(X::x0, R::rax);
            }
        }
        if let Some(done) = dv_done {
            m.label(&done);
        }
        if k != BinK::Mod {
            // VM ops::arith 的 chk：+ − × / 与 // 的浮点结果溢出（inf）显式诊断
            // （D042 勘误批 2026-10-31：// 入哨；% 走 rt_fmod 数学界内有界，恒不溢）
            Self::flt_chk_inf(m, "cg_fltovf");
        }
        m.e.movq_r_x(R::r10, X::x0);
        m.e.mov_r_imm32(R::r11, runtime::TAG_FLT as i32);
        m.e.mov_rm_r(lcl(dst), R::r11);
        m.e.mov_rm_r(lcl(dst + 8), R::r10);
        m.jmp(&s("bn_done"));
        // —— 整数路径 ——
        m.label(&s("bn_int"));
        match k {
            BinK::Add | BinK::Sub | BinK::Mul => {
                m.e.mov_r(R::rax, lcl(a + 8));
                m.e.mov_r(R::rcx, lcl(b + 8));
                match k {
                    BinK::Add => m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx),
                    BinK::Sub => m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx),
                    _ => m.e.imul_r_rm(R::rax, OpRm::Reg(R::rcx)),
                }
                m.jcc(Cc::O, &s("bn_big")); // M5b：溢出 → bignum 升格
                m.e.mov_r_imm32(R::r10, runtime::TAG_INT as i32);
                m.e.mov_rm_r(lcl(dst), R::r10);
                m.e.mov_rm_r(lcl(dst + 8), R::rax);
                m.jmp(&s("bn_done"));
            }
            BinK::Div => {
                // 真除：int/int 亦产 Float（PEP 238）。D395：|a|、|b| ≤ 2^53 时两端可被 f64
                // 精确表示，IEEE 除法即正确舍入——内联快路保留；否则 rt_div_exact 按精确
                // 商舍入（曾先各自转 f64 再相除：双舍入——`9007199254740993 / 3` 得
                // 3002399751580330.5，应 …331）
                m.e.mov_r(R::rax, lcl(a + 8));
                m.e.mov_r(R::rcx, lcl(b + 8));
                m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
                m.jcc(Cc::Eq, "cg_div0");
                m.e.mov_r(R::r10, R::rax);
                m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
                m.jcc(Cc::Ge, &s("dv_ap"));
                m.e.neg_rm(OpRm::Reg(R::r10)); // MIN 幅值回绕成 2^63——恒出快路
                m.label(&s("dv_ap"));
                m.e.mov_r(R::r11, R::rcx);
                m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
                m.jcc(Cc::Ge, &s("dv_bp"));
                m.e.neg_rm(OpRm::Reg(R::r11));
                m.label(&s("dv_bp"));
                m.e.mov_r_imm64(R::r9, (1u64 << 53) + 1);
                m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r9);
                m.jcc(Cc::Ae, &s("dv_big"));
                m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r9);
                m.jcc(Cc::Ae, &s("dv_big"));
                m.e.cvtsi2sd(X::x0, R::rax);
                m.e.cvtsi2sd(X::x1, R::rcx);
                m.e.divsd(X::x0, X::x1);
                m.jmp(&s("dv_chk"));
                m.label(&s("dv_big"));
                m.e.mov_r(R::rdi, R::rax);
                m.e.mov_r_imm32(R::rsi, runtime::TAG_INT as i32);
                m.e.mov_r(R::rdx, R::rcx);
                m.e.mov_r_imm32(R::rcx, runtime::TAG_INT as i32);
                m.call("rt_div_exact");
                m.label(&s("dv_chk"));
                Self::flt_chk_inf(m, "cg_fltovf");
                m.e.movq_r_x(R::r10, X::x0);
                m.e.mov_r_imm32(R::r11, runtime::TAG_FLT as i32);
                m.e.mov_rm_r(lcl(dst), R::r11);
                m.e.mov_rm_r(lcl(dst + 8), R::r10);
                m.jmp(&s("bn_done"));
            }
            BinK::IntDiv | BinK::Mod => {
                m.e.mov_r(R::rax, lcl(a + 8));
                m.e.mov_r(R::rcx, lcl(b + 8));
                m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
                m.jcc(Cc::Eq, "cg_div0");
                // MIN ÷ −1 硬件 #DE → 先护（VM BigInt 域精确 2^63——M5b 升格块承接）
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), -1);
                m.jcc(Cc::Ne, &s("bn_guard"));
                m.e.mov_r_imm64(R::r10, i64::MIN as u64);
                m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
                m.jcc(Cc::Eq, &s("bn_big"));
                m.label(&s("bn_guard"));
                m.e.cqo();
                m.e.idiv_rm(OpRm::Reg(R::rcx));
                // Guido 恒等式调整：余非零且与除数异号 → // 减一、% 加除数
                m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
                m.jcc(Cc::Eq, &s("bn_adj_out"));
                m.e.mov_r(R::r10, R::rdx);
                m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::r10), R::rcx);
                m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
                m.jcc(Cc::S, &s("bn_adj"));
                m.jmp(&s("bn_adj_out"));
                m.label(&s("bn_adj"));
                if k == BinK::IntDiv {
                    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
                } else {
                    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rcx);
                }
                m.label(&s("bn_adj_out"));
                m.e.mov_r_imm32(R::r10, runtime::TAG_INT as i32);
                m.e.mov_rm_r(lcl(dst), R::r10);
                if k == BinK::IntDiv {
                    m.e.mov_rm_r(lcl(dst + 8), R::rax);
                } else {
                    m.e.mov_rm_r(lcl(dst + 8), R::rdx);
                }
                m.jmp(&s("bn_done"));
            }
        }
        // —— M5b BIG 算术块（BIG 分派与 int 溢出 jo 两路汇聚；Div 永不至此）——
        // 两侧物化：INT → from_i64 / BIG → 直取；余类（STR 等）→ 类型诊断。
        // rax/rcx 在 bn_int 已被 payload 覆写——入口必重载 tag（M5b-4）
        m.label(&s("bn_big"));
        let arith_die2 = s("bn_dy");
        m.e.mov_r(R::rax, lcl(a));
        m.e.mov_r(R::rcx, lcl(b));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("bn_ba"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &arith_die2);
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.call("rt_big_from_i64");
        m.e.mov_r(R::r12, R::rax);
        m.jmp(&s("bn_bb"));
        m.label(&s("bn_ba"));
        m.e.mov_r(R::r12, lcl(a + 8));
        m.label(&s("bn_bb"));
        // b 侧（rcx 已被 a 侧 from_i64 clobber——重载；M5b-5）
        m.e.mov_r(R::rcx, lcl(b));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("bn_bc"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &arith_die2);
        m.e.mov_r(R::rdi, lcl(b + 8));
        m.call("rt_big_from_i64");
        m.e.mov_r(R::r13, R::rax);
        m.jmp(&s("bn_bd"));
        m.label(&s("bn_bc"));
        m.e.mov_r(R::r13, lcl(b + 8));
        m.label(&s("bn_bd"));
        m.e.mov_r(R::rdi, R::r12);
        m.e.mov_r(R::rsi, R::r13);
        match k {
            BinK::IntDiv | BinK::Mod => m.call("rt_big_divmod"), // rax=商, rdx=余（floor 已调）
            BinK::Add => m.call("rt_big_add"),
            BinK::Sub => m.call("rt_big_sub"),
            _ => m.call("rt_big_mul"), // 带符号（零规范 sign=0）
        }
        m.e.mov_r_imm32(R::r10, runtime::TAG_BIG as i32);
        m.e.mov_rm_r(lcl(dst), R::r10);
        if matches!(k, BinK::Mod) {
            m.e.mov_rm_r(lcl(dst + 8), R::rdx);
        } else {
            m.e.mov_rm_r(lcl(dst + 8), R::rax);
        }
        m.jmp(&s("bn_done"));
        // —— 非数二元诊断（严查 2026-10-28：静态短文案 → VM「X 与 Y」动态对名同文；
        // 只经跳转抵达——die_pair 恒死，无直落面）——
        m.label(&s("bn_dy"));
        let (bn_pre, bn_suf): (&'static str, &'static str) = match k {
            BinK::Add => (runtime::PAIR_ADD_A, runtime::PAIR_ADD_B),
            BinK::Sub => (runtime::PAIR_SUB_A, "）"),
            BinK::Mul => (runtime::PAIR_MUL_A, "）"),
            BinK::Div => (runtime::PAIR_DIV_A, "）"),
            BinK::IntDiv | BinK::Mod => (runtime::PAIR_IDIV_A, "）"),
        };
        Self::die_pair(m, bn_pre, bn_suf, a, b, "类型不符"); // D107：运算符操作数族
                                                             // —— 汇聚（居升格块之后——一切路径以显式跳转抵达，无直落）——
        m.label(&s("bn_done"));
    }

    /// 乘方发射（M5a/M5b/M7）：a/b 均 tag 偏移——FLT 参与 → 浮点共享臂 pwf（M7 实装：
    /// rt_powf_int 与 VM powf_int 同构逐位）；Int^Int → rt_pow（负指数在 rt_pow 内联
    /// 浮点产出）；BIG 底^INT → rt_pow_b（负臂内联浮点）；指数 BIG → rt_pow_eb。
    /// 指数界：FLT 臂 |exp| < 2^63（cvttsd2si 安全域）；非整值 → cg_powfexp——
    /// 均与 VM ops::pow 逐字（M7 语义收窄台账）。非数类型 → 严查动态对名（pw_dy）；
    /// BIG 指数：|exp| ≤ 2^63 照算（浮点底 powf/倒数——VM (Float,Int) 同判，
    /// 严查 2026-10-28：曾无条件 die「指数过大」而 VM 算到 inf 再 chk）。
    fn emit_pow_val(m: &mut Em, dst: i32, a: i32, b: i32) {
        let u = m.uid();
        let s = |n: &str| format!("{}{}", n, u);
        m.e.mov_r(R::rax, lcl(a)); // a.tag
        m.e.mov_r(R::rcx, lcl(b)); // b.tag
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
        m.jcc(Cc::Eq, &s("pwf"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
        m.jcc(Cc::Eq, &s("pwf"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("pwe"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &s("pw_dy")); // 指数非数（M7 顺带修：原误报「浮点乘方缓付」）
                                    // a 侧类型守卫（M7 顺带修：原 a=STR 会把串指针当 i64 进快速幂）
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("pwb"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &s("pw_dy"));
        // Int^Int → rt_pow
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.e.mov_r(R::rsi, lcl(b + 8));
        m.call("rt_pow");
        m.e.mov_rm_r(lcl(dst), R::rax);
        m.e.mov_rm_r(lcl(dst + 8), R::rdx);
        m.jmp(&s("pwd"));
        m.label(&s("pwb")); // BIG 底 ^ INT
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.e.mov_r(R::rsi, lcl(b + 8));
        m.call("rt_pow_b");
        m.e.mov_rm_r(lcl(dst), R::rax);
        m.e.mov_rm_r(lcl(dst + 8), R::rdx);
        m.jmp(&s("pwd"));
        m.label(&s("pwe")); // 指数 BIG（底 INT 现转 / BIG 直取）
                            // D126（fuzz 实锤，H 级静默错值）：底非数（真假值/文字/…）曾直落
                            // rt_big_from_i64 把载荷当底数——真^BIG 得 1、假^BIG 得 0（VM/树
                            // die「^ 只能用于数（X 与 Y）」）；底须 INT（现转）或 BIG（直取）
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Eq, &s("pwei"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Ne, &s("pw_dy"));
        m.jmp(&s("pwea"));
        m.label(&s("pwei"));
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.call("rt_big_from_i64");
        m.e.mov_r(R::rdi, R::rax);
        m.jmp(&s("pweb"));
        m.label(&s("pwea"));
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.label(&s("pweb"));
        m.e.mov_r(R::rsi, lcl(b + 8));
        m.call("rt_pow_eb");
        m.e.mov_rm_r(lcl(dst), R::rax);
        m.e.mov_rm_r(lcl(dst + 8), R::rdx);
        m.jmp(&s("pwd"));
        // —— M7 浮点共享臂：底 → rdi 位形；指数 → rsi 幅值 + r8d 负标志 ——
        m.label(&s("pwf"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
        m.jcc(Cc::Eq, &s("pwf_af"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Eq, &s("pwf_ai"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("pwf_ab"));
        m.jmp(&s("pw_dy")); // 底非数
        m.label(&s("pwf_af"));
        m.e.mov_r(R::rdi, lcl(a + 8)); // FLT 底位形直取
        m.jmp(&s("pwf_b"));
        m.label(&s("pwf_ai"));
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.e.cvtsi2sd(X::x2, R::rdi); // i64 → f64
        m.e.movq_r_x(R::rdi, X::x2);
        m.jmp(&s("pwf_b"));
        m.label(&s("pwf_ab"));
        m.e.mov_r(R::rdi, lcl(a + 8)); // BigObj*
        m.call("rt_big_to_f64"); // rax = f64 位形
        m.e.mov_r(R::rdi, R::rax);
        m.label(&s("pwf_b"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("pwf_bb")); // BIG 指数——|exp| ≤ 2^63 照算（VM (Float,Int) 同判）
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
        m.jcc(Cc::Eq, &s("pwf_bi"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
        m.jcc(Cc::Ne, &s("pw_dy")); // 指数非数
                                    // —— FLT 指数：整值判定＋界＋幅值 ——
        m.e.mov_r(R::r10, lcl(b + 8));
        m.e.movq_x_r(X::x2, R::r10); // exp
        m.e.cvttsd2si(R::r10, X::x2); // i64（超域/NaN → i64::MIN 哨兵）
        m.e.mov_r_imm64(R::r11, 0x8000_0000_0000_0000u64);
        m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r11);
        m.jcc(Cc::Eq, "cg_powexp"); // 哨兵/真 ±2^63 超界（FLT 臂界 <2^63，与 VM 逐字）
        m.e.cvtsi2sd(X::x3, R::r10);
        m.e.ucomisd(X::x2, X::x3);
        m.jcc(Cc::Par, "cg_powfexp"); // NaN → 非整
        m.jcc(Cc::Ne, "cg_powfexp"); // 非整 → die
        m.e.mov_r(R::rsi, R::r10);
        m.jmp(&s("pwf_sign"));
        m.label(&s("pwf_bi"));
        m.e.mov_r(R::rsi, lcl(b + 8));
        m.label(&s("pwf_sign")); // rsi = 有符号指数
        m.e.test_rm_r(OpRm::Reg(R::rsi), R::rsi);
        m.jcc(Cc::S, &s("pwf_neg"));
        m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8)); // 负标志 = 0
        m.jmp(&s("pwf_go"));
        m.label(&s("pwf_neg"));
        m.e.neg_rm(OpRm::Reg(R::rsi)); // 幅值（i64::MIN → 2^63，已验）
        m.e.mov_r_imm32(R::r8, 1);
        m.label(&s("pwf_go"));
        // 负标志先行分流（D393）：正 → rt_powf_int；负 → rt_powf_neg（全幅幂上溢时
        // 改走半指数——此前「全幅幂＋内联倒数」把 2^-1074 这类次正规结果静默归零）
        m.e.test_rm_r(OpRm::Reg(R::r8), R::r8);
        m.jcc(Cc::Ne, &s("pwf_ng"));
        m.call("rt_powf_int"); // xmm0 = base^|e|
        m.jmp(&s("pwf_st"));
        m.label(&s("pwf_ng"));
        m.call("rt_powf_neg"); // xmm0 = base^(−|e|)
        m.label(&s("pwf_st"));
        Self::flt_chk_inf(m, "cg_fltovf"); // chk：inf/NaN → 浮点结果溢出（VM 同构）
        m.e.mov_r_imm32(R::r10, runtime::TAG_FLT as i32);
        m.e.mov_rm_r(lcl(dst), R::r10);
        m.e.movq_r_x(R::r10, X::x0);
        m.e.mov_rm_r(lcl(dst + 8), R::r10);
        m.jmp(&s("pwd")); // 常规浮点路径出线（BIG 指数/对名死块插于其下）
                          // —— BIG 指数（浮点底）：norm 形 nlimbs≤2 → 幅值 u64；≤2^63 即受——
                          // VM (Float,Int) to_u64+界同判（含 2^63：powf→inf→chk 与 VM 逐字）；
                          // 符号自裁绕过 pwf_sign 的位形判（mag=2^63 位形为 i64::MIN 会误判负）
        m.label(&s("pwf_bb"));
        m.e.mov_r(R::r10, lcl(b + 8)); // BigObj*
        m.e.mov_r(R::r11, mem(R::r10, runtime::BIG_SIGN));
        m.e.mov_r(R::rcx, mem(R::r10, runtime::BIG_N));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
        m.jcc(Cc::Be, &s("pwf_bbv"));
        m.jmp("cg_powexp"); // nlimbs>2 → |exp| > 2^63 → 指数过大（VM 逐字）
        m.label(&s("pwf_bbv"));
        m.e.mov_r32_rm32(R::rsi, mem(R::r10, 16)); // limb0（清高 32——房规）
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
        m.jcc(Cc::B, &s("pwf_bbs"));
        m.e.mov_r32_rm32(R::rcx, mem(R::r10, 20)); // limb1
        m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 32);
        m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rsi), R::rcx);
        m.label(&s("pwf_bbs"));
        m.e.mov_r_imm64(R::rcx, 1u64 << 63);
        m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rsi), R::rcx);
        m.jcc(Cc::Be, &s("pwf_bbn"));
        m.jmp("cg_powexp"); // |exp| > 2^63 → 指数过大（VM 逐字）
        m.label(&s("pwf_bbn"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), 0);
        m.jcc(Cc::Eq, &s("pwf_bbp"));
        m.e.mov_r_imm32(R::r8, 1); // 负指数 → 倒数（rsi 已是幅值——pwf_neg 同效）
        m.jmp(&s("pwf_go"));
        m.label(&s("pwf_bbp"));
        m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8)); // 正标志 = 0
        m.jmp(&s("pwf_go"));
        // —— 非数对名诊断（严查 2026-10-28——「^ 只能用于数（X 与 Y）」动态）——
        m.label(&s("pw_dy"));
        Self::die_pair(m, runtime::PAIR_POW_A, "）", a, b, "类型不符"); // D107：乘方操作数族
        m.label(&s("pwd"));
    }

    /// 比较发射（语义对齐 ops::cmp/eq；结果 Bool 存 dst）
    fn emit_cmp(m: &mut Em, k: CmpK, dst: i32, a: i32, b: i32) {
        let u = m.uid();
        let s = |n: &str| format!("{}{}", n, u);
        let eq_like = k == CmpK::Eq || k == CmpK::Ne;
        let store_bool = |m: &mut Em| {
            m.e.mov_r_imm32(R::r11, runtime::TAG_BOOL as i32);
            m.e.mov_rm_r(lcl(dst), R::r11);
            m.e.mov_rm_r(lcl(dst + 8), R::r10);
        };
        // —— int×int：载荷直比 ——
        m.e.mov_r(R::rax, lcl(a));
        m.e.mov_r(R::rcx, lcl(b));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &s("cbig"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &s("cbig"));
        let cc_set = if matches!(k, CmpK::Eq | CmpK::Ne) {
            Cc::Eq
        } else {
            k.jcc()
        };
        m.e.mov_r(R::rax, lcl(a + 8));
        m.e.alu_r_rm(AluOp::Cmp, R::rax, lcl(b + 8));
        m.e.mov_r_imm32(R::r10, 0);
        m.jcc(cc_set, &s("cs_set")); // Eq/Ne 收敛相等语义（Ne 出口翻转）；排序各取其 jcc
        m.jmp(&s("cs_st"));
        // —— M5b 入口：空 参与比较即诊断（D037——ops cmp/eq 的 Null 首臂查两侧；
        //    b 侧漏网系 M5b-3 修）＋ BIG 组合路由 ——
        m.label(&s("cbig"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_NULL as i8);
        m.jcc(Cc::Eq, "cg_nulleq");
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_NULL as i8);
        m.jcc(Cc::Eq, "cg_nulleq");
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("cb_a"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
        m.jcc(Cc::Ne, &s("cs"));
        // b=BIG（a 非 INT/BIG）：FLT → 判等组合（排序交 cf 统一——num_to_xmm BIG 臂）；
        // INT → 转换；余 → 跨类
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
        let flt_a_target = if eq_like { s("cb_fmb") } else { s("cf") };
        m.jcc(Cc::Eq, &flt_a_target);
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &if eq_like { s("cx") } else { s("cf") });
        m.jmp(&s("cb_conv"));
        m.label(&s("cb_a")); // a=BIG
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("cb_conv"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
        let flt_b_target = if eq_like { s("cb_fma") } else { s("cf") };
        m.jcc(Cc::Eq, &flt_b_target);
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
        m.jcc(Cc::Ne, &if eq_like { s("cx") } else { s("cf") });
        m.jmp(&s("cb_conv"));
        // —— BIG×FLT 判等（ops int_eq_f64：from_f64 精确组合；非整值/域外恒不等）——
        // 仅判等发射（排序臂走 cf 统一；M5b-16：曾无条件发射致排序时引用不存在的 cx）
        if eq_like {
            m.label(&s("cb_fma")); // a=BIG b=FLT
            m.e.mov_r(R::rdi, lcl(b + 8));
            m.call("rt_big_from_f64");
            m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
            m.jcc(Cc::Eq, &s("cx"));
            m.e.mov_r(R::r13, R::rax);
            m.e.mov_r(R::r12, lcl(a + 8));
            m.jmp(&s("cb_go"));
            m.label(&s("cb_fmb")); // a=FLT b=BIG
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.call("rt_big_from_f64");
            m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
            m.jcc(Cc::Eq, &s("cx"));
            m.e.mov_r(R::r12, R::rax);
            m.e.mov_r(R::r13, lcl(b + 8));
            m.jmp(&s("cb_go"));
        }
        // —— BIG×BIG / BIG×INT：INT 侧现转 → r12/r13 ——
        m.label(&s("cb_conv"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("cb_ca"));
        m.e.mov_r(R::rdi, lcl(a + 8));
        m.call("rt_big_from_i64");
        m.e.mov_r(R::r12, R::rax);
        m.jmp(&s("cb_cb"));
        m.label(&s("cb_ca"));
        m.e.mov_r(R::r12, lcl(a + 8));
        m.label(&s("cb_cb"));
        // b 侧（rcx 已被 a 侧 from_i64 clobber——重载；M5b-5 同型）
        m.e.mov_r(R::rcx, lcl(b));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
        m.jcc(Cc::Eq, &s("cb_cc"));
        m.e.mov_r(R::rdi, lcl(b + 8));
        m.call("rt_big_from_i64");
        m.e.mov_r(R::r13, R::rax);
        m.jmp(&s("cb_go"));
        m.label(&s("cb_cc"));
        m.e.mov_r(R::r13, lcl(b + 8));
        m.label(&s("cb_go"));
        m.e.mov_r(R::rdi, R::r12);
        m.e.mov_r(R::rsi, R::r13);
        m.call("rt_big_cmp"); // rax=−1/0/1
        if matches!(k, CmpK::Eq | CmpK::Ne) {
            m.e.mov_r_imm32(R::r10, 0);
            m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
            m.jcc(Cc::Ne, &s("cs_st"));
            m.jmp(&s("cs_set")); // Ne 翻转在 cs_st 统一
        } else {
            m.e.mov_r_imm32(R::r10, 0);
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
            m.jcc(k.jcc(), &s("cs_set"));
            m.jmp(&s("cs_st"));
        }
        // —— 文字×文字 ——
        m.label(&s("cs"));
        if k == CmpK::Eq || k == CmpK::Ne {
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_STR as i8);
            m.jcc(Cc::Ne, &s("cb"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_STR as i8);
            m.jcc(Cc::Ne, &s("cb"));
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.e.mov_r(R::rsi, lcl(b + 8));
            m.call("rt_streq");
            m.e.mov_r(R::r10, R::rax);
            m.jmp(&s("cs_st"));
        } else {
            // 审计修复：文字比大小曾 die「M2 缓付」（树/VM 码点序已实现）——
            // rt_strcmp 逐字节（UTF-8 字节序＝码点序，M2 台账清偿）
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_STR as i8);
            m.jcc(Cc::Ne, &s("cb"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_STR as i8);
            m.jcc(Cc::Ne, &s("cb"));
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.e.mov_r(R::rsi, lcl(b + 8));
            m.call("rt_strcmp");
            m.e.mov_r_imm32(R::r10, 0);
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
            m.jcc(k.jcc(), &s("cs_set"));
            m.jmp(&s("cs_st"));
        }
        // —— 真假×真假 ——
        m.label(&s("cb"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BOOL as i8);
        if k == CmpK::Eq || k == CmpK::Ne {
            m.jcc(Cc::Ne, &s("cnz"));
        } else {
            m.jcc(Cc::Ne, &s("cf"));
        }
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BOOL as i8);
        if k == CmpK::Eq || k == CmpK::Ne {
            m.jcc(Cc::Ne, &s("cnz"));
        } else {
            m.jcc(Cc::Ne, &s("cf"));
        }
        if k == CmpK::Eq || k == CmpK::Ne {
            m.e.mov_r(R::rax, lcl(a + 8));
            m.e.alu_r_rm(AluOp::Cmp, R::rax, lcl(b + 8));
            m.e.mov_r_imm32(R::r10, 0);
            m.jcc(Cc::Eq, &s("cs_set")); // 相等语义收敛（Ne 出口统一翻转）
            m.jmp(&s("cs_st"));
        } else {
            m.jmp("cg_booleq");
        }
        // —— 空/函数（M3，D055/D037）：空=空；函数按同一性；与余类恒不等 ——
        // （cnz 链仅相等语义可达；排序类此链为死码，跨类跳转落 cf 即可——cx 只在相等分支定义）
        let cx_target = if eq_like { s("cx") } else { s("cf") };
        let cn2_next = if eq_like { s("cn3") } else { s("cf") };
        m.label(&s("cnz"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_NULL as i8);
        m.jcc(Cc::Ne, &s("cn2"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_NULL as i8);
        m.jcc(Cc::Ne, &cx_target);
        m.e.mov_r_imm32(R::r10, 1);
        m.jmp(&s("cs_st"));
        m.label(&s("cn2"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FN as i8);
        m.jcc(Cc::Ne, &cn2_next);
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FN as i8);
        m.jcc(Cc::Ne, &cx_target);
        m.e.mov_r(R::rax, lcl(a + 8));
        m.e.alu_r_rm(AluOp::Cmp, R::rax, lcl(b + 8));
        m.e.mov_r_imm32(R::r10, 0);
        m.jcc(Cc::Eq, &s("cs_set"));
        m.jmp(&s("cs_st"));
        // —— 容器（M4a，D043）：同类 ARR/DICT → rt_deep_eq（别名首查、防环护栏）；
        //    内置按 ID 同一性（契约第 1 条）；余类落 cf/cx 维持原链 ——
        m.label(&s("cn3"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_ARR as i8);
        m.jcc(Cc::Eq, &s("cca"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_DICT as i8);
        m.jcc(Cc::Eq, &s("ccd"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BUILTIN as i8);
        m.jcc(Cc::Eq, &s("ccb"));
        m.jmp(&s("cf"));
        m.label(&s("cca"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_ARR as i8);
        m.jcc(Cc::Ne, &cx_target);
        m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, a));
        m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, b));
        m.call("rt_deep_eq");
        m.e.mov_r(R::r10, R::rax);
        m.jmp(&s("cs_st"));
        m.label(&s("ccd"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_DICT as i8);
        m.jcc(Cc::Ne, &cx_target);
        m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, a));
        m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, b));
        m.call("rt_deep_eq");
        m.e.mov_r(R::r10, R::rax);
        m.jmp(&s("cs_st"));
        m.label(&s("ccb"));
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BUILTIN as i8);
        m.jcc(Cc::Ne, &cx_target);
        m.e.mov_r(R::rax, lcl(a + 8));
        m.e.alu_r_rm(AluOp::Cmp, R::rax, lcl(b + 8));
        m.e.mov_r_imm32(R::r10, 0);
        m.jcc(Cc::Eq, &s("cs_set"));
        m.jmp(&s("cs_st"));
        // —— 浮点/混合 ——
        m.label(&s("cf"));
        if k == CmpK::Eq || k == CmpK::Ne {
            // 精确判等（ops::int_eq_small_f64 逐条对齐，含 |y|<2^63 严格守卫）
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
            m.jcc(Cc::Eq, &s("ce_aflt"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
            m.jcc(Cc::Ne, &s("cx"));
            // a 整、b 浮
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
            m.jcc(Cc::Ne, &s("cx"));
            m.e.mov_r(R::r11, lcl(a + 8)); // 整值侧
            m.e.mov_r(R::r10, lcl(b + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.jmp(&s("ce_ex"));
            m.label(&s("ce_aflt"));
            m.e.mov_r(R::r10, lcl(a + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
            m.jcc(Cc::Eq, &s("ce_ff"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
            m.jcc(Cc::Ne, &s("cx"));
            m.e.mov_r(R::r11, lcl(b + 8)); // 整值侧
            m.jmp(&s("ce_ex"));
            m.label(&s("ce_ff"));
            // 浮×浮：NaN 不等、±0 相等（ucomisd 语义恰合）
            m.e.mov_r(R::r10, lcl(b + 8));
            m.e.movq_x_r(X::x1, R::r10);
            m.e.ucomisd(X::x0, X::x1);
            m.e.mov_r_imm32(R::r10, 0);
            m.jcc(Cc::Par, &s("cs_st")); // NaN → 不等
            m.jcc(Cc::Ne, &s("cs_st"));
            m.e.mov_r_imm32(R::r10, 1);
            m.jmp(&s("cs_st"));
            m.label(&s("ce_ex"));
            // xmm0 = 浮侧、r11 = 整侧：截断往返等值 ⇔ 整值且域内
            m.e.cvttsd2si(R::rax, X::x0);
            m.e.cvtsi2sd(X::x1, R::rax);
            m.e.ucomisd(X::x1, X::x0);
            m.e.mov_r_imm32(R::r10, 0);
            m.jcc(Cc::Par, &s("cs_st"));
            m.jcc(Cc::Ne, &s("cs_st"));
            // VM 守卫：下界含 −2^63（D101；曾 |y|<2^63 严格，与 <=/>= 自相矛盾）
            m.e.mov_r_imm64(R::r10, 0x43E0_0000_0000_0000); // +2^63
            m.e.movq_x_r(X::x2, R::r10);
            m.e.ucomisd(X::x0, X::x2);
            m.jcc(Cc::Ae, &s("ce_no"));
            m.e.mov_r_imm64(R::r10, 0xC3E0_0000_0000_0000); // −2^63
            m.e.movq_x_r(X::x2, R::r10);
            m.e.ucomisd(X::x0, X::x2);
            m.jcc(Cc::B, &s("ce_no")); // 严格小于才拒；等于交给 i64 比对
            m.e.alu_r_rm(AluOp::Cmp, R::rax, OpRm::Reg(R::r11));
            m.e.mov_r_imm32(R::r10, 0);
            m.jcc(Cc::Eq, &s("cs_set"));
            m.jmp(&s("cs_st"));
            m.label(&s("ce_no"));
            m.e.mov_r_imm32(R::r10, 0);
            m.jmp(&s("cs_st"));
            // 跨类：恒不等
            m.label(&s("cx"));
            m.e.mov_r_imm32(R::r10, 0);
            m.jmp(&s("cs_st"));
        } else {
            // 排序（A5-B 精确比较）：INT/BIG 对 FLT 走 rt_cmp_*_f64——整数与浮点按
            // 精确有理数比序（不再经 f64 舍入、不再因超界 die）；FLT×FLT 仍 ucomisd。
            // 参照 CPython「No Silent Precision Sacrifices」；与 VM ops::cmp 同判。
            // 严查 2026-10-28：非数 → VM「X 与 Y 不能比大小」动态对名（曾静态短文案）
            let dy = s("cn_dy");
            // D106：同类容器排序与树/VM 教学文案同文（曾 die_pair 通用对名）；
            // 混型仍走 dy 对名（「数组 与 字典 不能比大小」）
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_ARR as i8);
            m.jcc(Cc::Eq, &s("cf_aa"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_DICT as i8);
            m.jcc(Cc::Eq, &s("cf_dd"));
            m.jmp(&s("cf_go"));
            m.label(&s("cf_aa"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_ARR as i8);
            m.jcc(Cc::Ne, &s("cf_go"));
            Self::die(m, runtime::MSG_ARR_CMP);
            m.label(&s("cf_dd"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_DICT as i8);
            m.jcc(Cc::Ne, &s("cf_go"));
            Self::die(m, runtime::MSG_DICT_CMP);
            m.label(&s("cf_go"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
            m.jcc(Cc::Eq, &s("cf_a"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
            m.jcc(Cc::Eq, &s("cf_b"));
            // 两侧非浮点：数值化兜底（纯整数域已在前段处理；非数 → dy die）
            Self::num_to_xmm(m, a, X::x0, &dy, &format!("o{}", u));
            Self::num_to_xmm(m, b, X::x1, &dy, &format!("p{}", u));
            m.e.ucomisd(X::x0, X::x1);
            m.jcc(Cc::Par, &s("cn_nan"));
            m.e.mov_r_imm32(R::r10, 0);
            m.jcc(k.jcc_flt(), &s("cs_set"));
            m.jmp(&s("cs_st"));
            m.label(&s("cf_a")); // a=FLT
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_FLT as i8);
            m.jcc(Cc::Eq, &s("cf_ff"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_INT as i8);
            m.jcc(Cc::Eq, &s("cf_ai"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), runtime::TAG_BIG as i8);
            m.jcc(Cc::Eq, &s("cf_ab"));
            m.jmp(&dy);
            m.label(&s("cf_ai")); // a=FLT b=INT：−cmp(b, a)
            m.e.mov_r(R::rdi, lcl(b + 8));
            m.e.mov_r(R::r10, lcl(a + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.call("rt_cmp_i64_f64");
            m.e.neg_rm(OpRm::Reg(R::rax));
            m.jmp(&s("cf_res"));
            m.label(&s("cf_ab")); // a=FLT b=BIG：−cmp(b, a)
            m.e.mov_r(R::rdi, lcl(b + 8));
            m.e.mov_r(R::r10, lcl(a + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.call("rt_cmp_big_f64");
            m.e.neg_rm(OpRm::Reg(R::rax));
            m.jmp(&s("cf_res"));
            m.label(&s("cf_b")); // b=FLT
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
            m.jcc(Cc::Eq, &s("cf_bi"));
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
            m.jcc(Cc::Eq, &s("cf_bb"));
            m.jmp(&dy);
            m.label(&s("cf_bi")); // a=INT b=FLT
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.e.mov_r(R::r10, lcl(b + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.call("rt_cmp_i64_f64");
            m.jmp(&s("cf_res"));
            m.label(&s("cf_bb")); // a=BIG b=FLT
            m.e.mov_r(R::rdi, lcl(a + 8));
            m.e.mov_r(R::r10, lcl(b + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.call("rt_cmp_big_f64");
            m.jmp(&s("cf_res"));
            m.label(&s("cf_res")); // rax=−1/0/1：有符号条件码收口
            m.e.mov_r_imm32(R::r10, 0);
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
            m.jcc(k.jcc(), &s("cs_set"));
            m.jmp(&s("cs_st"));
            m.label(&s("cf_ff"));
            m.e.mov_r(R::r10, lcl(a + 8));
            m.e.movq_x_r(X::x0, R::r10);
            m.e.mov_r(R::r10, lcl(b + 8));
            m.e.movq_x_r(X::x1, R::r10);
            m.e.ucomisd(X::x0, X::x1);
            m.jcc(Cc::Par, &s("cn_nan"));
            m.e.mov_r_imm32(R::r10, 0);
            m.jcc(k.jcc_flt(), &s("cs_set"));
            m.jmp(&s("cs_st"));
            m.label(&s("cn_nan"));
            m.e.mov_r_imm32(R::r10, if k == CmpK::Le || k == CmpK::Ge { 1 } else { 0 });
            m.jmp(&s("cs_st"));
            m.label(&dy);
            Self::die_pair(m, runtime::PAIR_CMP_A, runtime::PAIR_CMP_B, a, b, "不可比");
            // D107：比较混型
        }
        m.label(&s("cs_set"));
        m.e.mov_r_imm32(R::r10, 1);
        m.label(&s("cs_st"));
        if k == CmpK::Ne {
            m.e.mov_r_imm32(R::r11, 1);
            m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::r10), R::r11);
        }
        store_bool(m);
    }

    fn emit_ins(&mut self, m: &mut Em, ins: &Ins, consts: &[Const]) -> Result<(), String> {
        match ins {
            // D064：行号落 CurLine（bss 单槽，写 = mov r11,CurLine；mov eax,n；mov [r11],rax）。
            // VM 的 cur_line 语义同构：只在此处更新，诊断出口（die_hard）单点读取。
            Ins::Line(l, c) => {
                // D212：锚记录（ip_offset 相对 proto 首——发射前记＝锚覆盖自本
                // 站点起；列不入原生面——无源无 caret，D207 诚实边界）
                let off = m.e.len() - self.code_start as u32;
                self.metas[self.pid].anchors.push((off, *l));
                self.metas[self.pid].spans.push((off, *l, *c));
                m.mov_r_sym(R::r11, DataSym::CurLine);
                m.e.mov_r_imm32(R::rax, *l as i32);
                m.e.mov_rm_r(mem(R::r11, 0), R::rax);
                Ok(())
            }
            Ins::LoadConst(r, c) => {
                match const_val(consts, *c)? {
                    ConstVal::Int(v) => {
                        m.e.mov_r_imm32(R::rax, runtime::TAG_INT as i32);
                        m.e.mov_rm_r(lcl(tag_off(*r)), R::rax);
                        m.e.mov_r_imm64(R::rax, v);
                        m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                    }
                    ConstVal::Big(txt) => {
                        // M5b：BIG 字面量 → raws 表 → rt_big_from_dec
                        let idx = self.raw_idx(&txt);
                        m.mov_r_sym(R::rdi, DataSym::Raw(idx));
                        m.mov_r_ref32(R::rsi, runtime::RefKind::RawLen(idx), txt.len() as i32);
                        m.call("rt_big_from_dec");
                        m.e.mov_r_imm32(R::r10, runtime::TAG_BIG as i32);
                        m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                        m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                    }
                    ConstVal::Flt(bits) => {
                        m.e.mov_r_imm32(R::rax, runtime::TAG_FLT as i32);
                        m.e.mov_rm_r(lcl(tag_off(*r)), R::rax);
                        m.e.mov_r_imm64(R::rax, bits);
                        m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                    }
                }
                Ok(())
            }
            Ins::LoadNull(r) => {
                m.e.mov_r_imm32(R::rax, runtime::TAG_NULL as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::rax);
                m.e.mov_r_imm32(R::rax, 0);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                Ok(())
            }
            Ins::LoadBool(r, v) => {
                m.e.mov_r_imm32(R::rax, runtime::TAG_BOOL as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::rax);
                m.e.mov_r_imm32(R::rax, *v as i32);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                Ok(())
            }
            Ins::Move(r, src) => {
                Self::copy16(m, tag_off(*r), tag_off(*src));
                Ok(())
            }
            Ins::Neg(r, s) => {
                let u = m.uid(); // 唯一后缀
                m.e.mov_r(R::rax, lcl(tag_off(*s)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
                m.jcc(Cc::Eq, &format!("ngf{}", u));
                // M5b：BIG → rt_big_neg（新对象值语义）
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
                m.jcc(Cc::Ne, &format!("ngb{}", u));
                m.e.mov_r(R::rdi, lcl(pay_off(*s)));
                m.call("rt_big_neg");
                m.e.mov_r_imm32(R::r10, runtime::TAG_BIG as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                m.jmp(&format!("nge{}", u));
                m.label(&format!("ngb{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
                m.jcc(Cc::Ne, &format!("ngd{}", u));
                // Int：checked_neg——MIN 升格 +2^63（VM -BigInt::from(MIN) 同值，M5b）
                m.e.mov_r(R::rax, lcl(pay_off(*s)));
                m.e.mov_r_imm64(R::r10, i64::MIN as u64);
                m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
                m.jcc(Cc::Ne, &format!("ngm{}", u));
                m.e.mov_r(R::rdi, R::rax); // MIN
                m.call("rt_big_from_i64"); // → −2^63
                m.e.mov_r(R::rdi, R::rax);
                m.call("rt_big_neg"); // → +2^63
                m.e.mov_r_imm32(R::r10, runtime::TAG_BIG as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                m.jmp(&format!("nge{}", u));
                m.label(&format!("ngm{}", u));
                m.e.neg_rm(OpRm::Reg(R::rax));
                m.e.mov_r_imm32(R::r10, runtime::TAG_INT as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                m.jmp(&format!("nge{}", u));
                // Float：翻转符号位
                m.label(&format!("ngf{}", u));
                m.e.mov_r(R::rax, lcl(pay_off(*s)));
                m.e.mov_r_imm64(R::r10, 1u64 << 63);
                m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::r10);
                m.e.mov_r_imm32(R::r10, runtime::TAG_FLT as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                m.jmp(&format!("nge{}", u));
                // 严查三端同文（2026-10-28）：「负号只能用于数，得到 X」动态对名
                // （居汇聚点之前——只经 ngd 跳转抵达；die 恒死无直落面）
                m.label(&format!("ngd{}", u));
                Self::die_typ(m, runtime::MSG_NEG_T, R::rax);
                m.label(&format!("nge{}", u));
                Ok(())
            }
            Ins::Add(r, a, b) => {
                Self::emit_bin(m, BinK::Add, tag_off(*r), tag_off(*a), tag_off(*b), false);
                Ok(())
            }
            Ins::Sub(r, a, b) => {
                Self::emit_bin(m, BinK::Sub, tag_off(*r), tag_off(*a), tag_off(*b), false);
                Ok(())
            }
            Ins::Mul(r, a, b) => {
                Self::emit_bin(m, BinK::Mul, tag_off(*r), tag_off(*a), tag_off(*b), false);
                Ok(())
            }
            Ins::Div(r, a, b) => {
                Self::emit_bin(m, BinK::Div, tag_off(*r), tag_off(*a), tag_off(*b), false);
                Ok(())
            }
            Ins::IntDiv(r, a, b) => {
                Self::emit_bin(m, BinK::IntDiv, tag_off(*r), tag_off(*a), tag_off(*b), false);
                Ok(())
            }
            Ins::Mod(r, a, b) => {
                Self::emit_bin(m, BinK::Mod, tag_off(*r), tag_off(*a), tag_off(*b), false);
                Ok(())
            }
            Ins::CmpEq(r, a, b) => {
                Self::emit_cmp(m, CmpK::Eq, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            Ins::CmpNe(r, a, b) => {
                Self::emit_cmp(m, CmpK::Ne, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            Ins::CmpLt(r, a, b) => {
                Self::emit_cmp(m, CmpK::Lt, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            Ins::CmpLe(r, a, b) => {
                Self::emit_cmp(m, CmpK::Le, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            Ins::CmpGt(r, a, b) => {
                Self::emit_cmp(m, CmpK::Gt, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            Ins::CmpGe(r, a, b) => {
                Self::emit_cmp(m, CmpK::Ge, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            Ins::Not(r, s) => {
                // 严格布尔（D025）：非 Bool 显式诊断（严查 2026-10-28：动态对名）
                let u = m.uid();
                m.e.mov_r(R::rax, lcl(tag_off(*s)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BOOL as i8);
                m.jcc(Cc::Ne, &format!("nd{}", u));
                m.e.mov_r(R::rax, lcl(pay_off(*s)));
                m.e.mov_r_imm32(R::r10, 1);
                m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::r10);
                m.e.mov_r_imm32(R::r10, runtime::TAG_BOOL as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                m.jmp(&format!("ndn{}", u));
                m.label(&format!("nd{}", u));
                Self::die_typ(m, runtime::MSG_NOT_T, R::rax);
                m.label(&format!("ndn{}", u));
                Ok(())
            }
            Ins::Jump(t) => {
                m.jmp(&format!("L{}_{}", self.pid, t));
                Ok(())
            }
            Ins::JumpIfFalse(r, t) => {
                let u = m.uid();
                m.e.mov_r(R::rax, lcl(tag_off(*r)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BOOL as i8);
                m.jcc(Cc::Ne, &format!("jd{}", u));
                m.e.mov_r(R::rcx, lcl(pay_off(*r)));
                m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
                m.jcc(Cc::Eq, &format!("L{}_{}", self.pid, t));
                m.jmp(&format!("jdn{}", u));
                // 严查三端同文（2026-10-28）：as_bool「条件 …（得到 X）——…」动态
                m.label(&format!("jd{}", u));
                Self::die_typ_suf(m, runtime::MSG_COND_A, runtime::MSG_COND_B, R::rax);
                m.label(&format!("jdn{}", u));
                Ok(())
            }
            Ins::JumpIfTrue(r, t) => {
                let u = m.uid();
                m.e.mov_r(R::rax, lcl(tag_off(*r)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BOOL as i8);
                m.jcc(Cc::Ne, &format!("jt{}", u));
                m.e.mov_r(R::rcx, lcl(pay_off(*r)));
                m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
                m.jcc(Cc::Ne, &format!("L{}_{}", self.pid, t));
                m.jmp(&format!("jtn{}", u));
                m.label(&format!("jt{}", u));
                Self::die_typ_suf(m, runtime::MSG_COND_A, runtime::MSG_COND_B, R::rax);
                m.label(&format!("jtn{}", u));
                Ok(())
            }
            Ins::LoopBindVar(l, r) => {
                if self.cells {
                    // D032：换新 cell——先前的闭包持有旧绑定
                    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*r)));
                    m.call("rt_cell_new");
                    m.e.mov_rm_r(lcl(self.loc_cell(*l)), R::rax);
                } else {
                    Self::copy16(m, self.loc_tag(*l), tag_off(*r));
                }
                Ok(())
            }
            Ins::LoopStep {
                i,
                limit,
                body,
                exit,
            } => {
                let u = m.uid();
                // 步进：INT 快路（OF → 升格 +2^63）；BIG → rt_big_add_i64（VM BigInt 域同构）
                m.e.mov_r(R::rax, lcl(tag_off(*i)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
                m.jcc(Cc::Ne, &format!("ls_big{}", u));
                m.e.mov_r(R::rcx, lcl(pay_off(*i)));
                m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
                m.jcc(Cc::O, &format!("ls_ovf{}", u));
                m.e.mov_rm_r(lcl(pay_off(*i)), R::rcx);
                m.jmp(&format!("ls_lim{}", u));
                // i == i64::MAX：+1 → +2^63（回绕值−1 复原 MAX → from_i64 → add_i64(1)）
                m.label(&format!("ls_ovf{}", u));
                m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
                m.e.mov_r(R::rdi, R::rcx);
                m.call("rt_big_from_i64");
                m.e.mov_r(R::rdi, R::rax);
                m.e.mov_r_imm32(R::rsi, 1);
                m.call("rt_big_add_i64");
                m.e.mov_r(R::r12, R::rax);
                m.e.mov_r_imm32(R::r10, runtime::TAG_BIG as i32);
                m.e.mov_rm_r(lcl(tag_off(*i)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*i)), R::r12);
                m.jmp(&format!("ls_lbig{}", u));
                m.label(&format!("ls_big{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
                m.jcc(Cc::Ne, &format!("lsd{}", u));
                m.e.mov_r(R::rdi, lcl(pay_off(*i)));
                m.e.mov_r_imm32(R::rsi, 1);
                m.call("rt_big_add_i64");
                m.e.mov_r(R::r12, R::rax);
                m.e.mov_rm_r(lcl(pay_off(*i)), R::r12);
                // BIG 步进值（r12）比界走 ls_lbig 专块（M5b-35：曾直落 ls_lim——
                // 该块读 rcx（INT 步进寄存器），BIG 路径 rcx 为陈值 ⇒ from_i64(0)
                // 恒 < 界，循环永不退出；打印值取自槽位故仍逐 1 递增，迷向）
                m.jmp(&format!("ls_lbig{}", u));
                // —— INT 步进值（rcx）比界：INT / BIG / FLT ——
                m.label(&format!("ls_lim{}", u));
                m.e.mov_r(R::rax, lcl(tag_off(*limit)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
                m.jcc(Cc::Eq, &format!("ls_i{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
                m.jcc(Cc::Eq, &format!("ls_ibig{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
                m.jcc(Cc::Ne, &format!("lsda{}", u));
                // 浮界限（A5-B 精确）：i 与 f 按有理数比 Le（NaN 视作等号序 → 续环——VM 同形）
                m.e.mov_r(R::rdi, R::rcx);
                m.e.mov_r(R::r10, lcl(pay_off(*limit)));
                m.e.movq_x_r(X::x0, R::r10);
                m.call("rt_cmp_i64_f64");
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
                m.jcc(Cc::Le, &format!("ls_body{}", u));
                m.jmp(&format!("ls_exit{}", u));
                m.label(&format!("ls_i{}", u));
                m.e.mov_r(R::r10, lcl(pay_off(*limit)));
                m.e.alu_r_rm(AluOp::Cmp, R::rcx, OpRm::Reg(R::r10));
                m.jcc(Cc::Le, &format!("ls_body{}", u));
                m.jmp(&format!("ls_exit{}", u));
                // INT 步进值 vs BIG 界（VM (Int,Int) promote → BigInt cmp）
                m.label(&format!("ls_ibig{}", u));
                m.e.mov_r(R::rdi, R::rcx);
                m.call("rt_big_from_i64");
                m.e.mov_r(R::rsi, lcl(pay_off(*limit)));
                m.e.mov_r(R::rdi, R::rax);
                m.call("rt_big_cmp");
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
                m.jcc(Cc::Le, &format!("ls_body{}", u));
                m.jmp(&format!("ls_exit{}", u));
                // —— BIG 步进值（r12）比界：INT / BIG / FLT ——
                m.label(&format!("ls_lbig{}", u));
                m.e.mov_r(R::rax, lcl(tag_off(*limit)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
                m.jcc(Cc::Eq, &format!("ls_bi{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
                m.jcc(Cc::Eq, &format!("ls_bb{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_FLT as i8);
                m.jcc(Cc::Ne, &format!("lsdb{}", u));
                // BIG vs FLT（A5-B 精确）：有理数比 Le（NaN=Equal→续环）
                m.e.mov_r(R::rdi, R::r12);
                m.e.mov_r(R::r10, lcl(pay_off(*limit)));
                m.e.movq_x_r(X::x0, R::r10);
                m.call("rt_cmp_big_f64");
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
                m.jcc(Cc::Le, &format!("ls_body{}", u));
                m.jmp(&format!("ls_exit{}", u));
                m.label(&format!("ls_bi{}", u));
                m.e.mov_r(R::rdi, lcl(pay_off(*limit)));
                m.call("rt_big_from_i64");
                m.e.mov_r(R::rsi, R::rax);
                m.e.mov_r(R::rdi, R::r12);
                m.call("rt_big_cmp");
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
                m.jcc(Cc::Le, &format!("ls_body{}", u));
                m.jmp(&format!("ls_exit{}", u));
                m.label(&format!("ls_bb{}", u));
                m.e.mov_r(R::rdi, R::r12);
                m.e.mov_r(R::rsi, lcl(pay_off(*limit)));
                m.call("rt_big_cmp");
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
                m.jcc(Cc::Le, &format!("ls_body{}", u));
                m.label(&format!("ls_exit{}", u));
                m.jmp(&format!("L{}_{}", self.pid, exit));
                m.label(&format!("ls_body{}", u));
                m.jmp(&format!("L{}_{}", self.pid, body));
                // 严查三端同文（2026-10-28）：动态对名死块（只经 lsd* 跳转抵达——
                // RangeChk 前置使 i/界 非数在现行语义不可达，防御位与 VM ops::cmp 同文）
                m.label(&format!("lsd{}", u));
                Self::die_typ(m, runtime::MSG_LOOPVAR_T, R::rax);
                m.label(&format!("lsda{}", u));
                Self::die_pair(
                    m,
                    runtime::PAIR_CMP_A,
                    runtime::PAIR_CMP_B,
                    tag_off(*i),
                    tag_off(*limit),
                    "不可比",
                ); // D107
                m.label(&format!("lsdb{}", u));
                Self::die_pair(
                    m,
                    runtime::PAIR_CMP_A,
                    runtime::PAIR_CMP_B,
                    tag_off(*i),
                    tag_off(*limit),
                    "不可比",
                ); // D107
                Ok(())
            }
            Ins::FuseBin { op, dst, a, b, grow } => {
                let s0 = self.scr_tag(0);
                let s1 = self.scr_tag(1);
                // 装源（全局须已定义——与 fuse_load 同时机）
                match a {
                    crate::bytecode::FuseSrc::Reg(r) => Self::copy16(m, s0, tag_off(*r)),
                    crate::bytecode::FuseSrc::Global(g) => {
                        self.guard_defined(m, *g);
                        m.e.mov_r(R::rax, mem(R::r10, 0));
                        m.e.mov_rm_r(lcl(s0), R::rax);
                        m.e.mov_r(R::rax, mem(R::r10, 8));
                        m.e.mov_rm_r(lcl(s0 + 8), R::rax);
                    }
                    crate::bytecode::FuseSrc::Local(l) => {
                        Self::load_local_slot(m, self.cells, self.nregs, s0, *l);
                    }
                }
                match b {
                    crate::bytecode::FuseSrc::Reg(r) => Self::copy16(m, s1, tag_off(*r)),
                    crate::bytecode::FuseSrc::Global(g) => {
                        self.guard_defined(m, *g);
                        m.e.mov_r(R::rax, mem(R::r10, 0));
                        m.e.mov_rm_r(lcl(s1), R::rax);
                        m.e.mov_r(R::rax, mem(R::r10, 8));
                        m.e.mov_rm_r(lcl(s1 + 8), R::rax);
                    }
                    crate::bytecode::FuseSrc::Local(l) => {
                        Self::load_local_slot(m, self.cells, self.nregs, s1, *l);
                    }
                }
                if *op == crate::ast::BinOp::Pow {
                    // M5b 接线：x ^= y 双名字形（与 Ins::Pow 同一发射器——此前编译期拒绝）
                    Self::emit_pow_val(m, s0, s0, s1);
                } else {
                    let k = match op {
                        crate::ast::BinOp::Add => BinK::Add,
                        crate::ast::BinOp::Sub => BinK::Sub,
                        crate::ast::BinOp::Mul => BinK::Mul,
                        crate::ast::BinOp::Div => BinK::Div,
                        crate::ast::BinOp::IntDiv => BinK::IntDiv,
                        crate::ast::BinOp::Mod => BinK::Mod,
                        _ => return Err(format!("未实现指令：FuseBin {:?}", op)),
                    };
                    // D202：清洁循环体闸放行的 Add 同槽形走热延伸（grow 仅 Add 有义）
                    Self::emit_bin(m, k, s0, s0, s1, *grow && *op == crate::ast::BinOp::Add);
                }
                // 写回（全局须已定义——与 VM FuseBin 同形）
                match dst {
                    crate::bytecode::FuseDst::Global(g) => {
                        self.guard_defined(m, *g);
                        m.e.mov_r(R::rax, lcl(s0));
                        m.e.mov_rm_r(mem(R::r10, 0), R::rax);
                        m.e.mov_r(R::rax, lcl(s0 + 8));
                        m.e.mov_rm_r(mem(R::r10, 8), R::rax);
                    }
                    crate::bytecode::FuseDst::Local(l) => {
                        Self::store_local_slot(m, self.cells, self.nregs, s0, *l);
                    }
                }
                Ok(())
            }
            Ins::BuildStr(r, slots) => self.build_str(m, *r, slots),
            Ins::DefGlobal(g, r) => {
                Self::global_addr(m, *g);
                m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r10, 0), 0);
                let u = m.uid();
                m.jcc(Cc::Eq, &format!("dg_ok{}", u));
                // 严查对齐（2026-10-28）：VM「{名} 已定义，改值请写 {名} = …」带名动态
                // （曾静态「改值请写 名 = …」漏名——guard_defined 带名机制同款复用）
                let name = self
                    .globals
                    .get(*g as usize)
                    .cloned()
                    .unwrap_or_else(|| "?".to_string());
                let msg = format!("原生运行时：{} 已定义，改值请写 {} = …", name, name);
                let len = msg.len();
                let idx = self.raw_idx(&msg);
                Self::die_raw_len(m, idx, len, "重定义"); // D107
                m.label(&format!("dg_ok{}", u));
                m.e.mov_r(R::rax, lcl(tag_off(*r)));
                m.e.mov_rm_r(mem(R::r10, 0), R::rax);
                m.e.mov_r(R::rax, lcl(pay_off(*r)));
                m.e.mov_rm_r(mem(R::r10, 8), R::rax);
                Ok(())
            }
            Ins::LoadGlobal(r, g) => {
                self.guard_defined(m, *g);
                m.e.mov_r(R::rax, mem(R::r10, 0));
                m.e.mov_rm_r(lcl(tag_off(*r)), R::rax);
                m.e.mov_r(R::rax, mem(R::r10, 8));
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                Ok(())
            }
            Ins::LoadBuiltin(r, name) => {
                // bytecode 已存 canonical 规范名 → 静态 ID；IO/随机族归 M4d——编译期显式诊断
                let id = runtime::builtin_id(name).ok_or_else(|| {
                    format!(
                        "未实现内置：{}（内置注册表有而 cgen 产码缺臂——两表脱节）",
                        name
                    )
                })?;
                m.e.mov_r_imm32(R::r10, runtime::TAG_BUILTIN as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_r_imm32(R::r10, id as i32);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::r10);
                Ok(())
            }
            Ins::StoreGlobal(g, r) => {
                self.guard_defined(m, *g);
                m.e.mov_r(R::rax, lcl(tag_off(*r)));
                m.e.mov_rm_r(mem(R::r10, 0), R::rax);
                m.e.mov_r(R::rax, lcl(pay_off(*r)));
                m.e.mov_rm_r(mem(R::r10, 8), R::rax);
                Ok(())
            }
            Ins::LoadLocal(r, l) => {
                Self::load_local(m, self.cells, self.nregs, *r, *l);
                Ok(())
            }
            Ins::StoreLocal(l, r) => {
                Self::store_local(m, self.cells, self.nregs, *l, *r);
                Ok(())
            }
            Ins::LoadUpval(r, u) => {
                m.e.mov_r(R::r10, lcl(self.up_off(*u)));
                m.e.mov_r(R::rax, mem(R::r10, runtime::CELL_TAG));
                m.e.mov_rm_r(lcl(tag_off(*r)), R::rax);
                m.e.mov_r(R::rax, mem(R::r10, runtime::CELL_PAY));
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                Ok(())
            }
            Ins::StoreUpval(u, r) => {
                m.e.mov_r(R::r10, lcl(self.up_off(*u)));
                m.e.mov_r(R::rax, lcl(tag_off(*r)));
                m.e.mov_rm_r(mem(R::r10, runtime::CELL_TAG), R::rax);
                m.e.mov_r(R::rax, lcl(pay_off(*r)));
                m.e.mov_rm_r(mem(R::r10, runtime::CELL_PAY), R::rax);
                Ok(())
            }
            Ins::BuildArr(r, start, count) => {
                m.e.mov_r_imm32(R::rdi, *count as i32);
                m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, tag_off(*start)));
                m.call("rt_arr_new");
                m.e.mov_r_imm32(R::r10, runtime::TAG_ARR as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                Ok(())
            }
            Ins::BuildDict(r, start, count) => {
                m.e.mov_r_imm32(R::rdi, *count as i32);
                m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, tag_off(*start)));
                m.call("rt_dict_new");
                m.e.mov_r_imm32(R::r10, runtime::TAG_DICT as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                Ok(())
            }
            Ins::IndexGet(r, t, i) => {
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*r)));
                m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, tag_off(*t)));
                m.e.lea_r_m(R::rdx, Mem::disp(R::rbp, tag_off(*i)));
                m.call("rt_index_get");
                Ok(())
            }
            Ins::IndexSet(t, i, v) => {
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*t)));
                m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, tag_off(*i)));
                m.e.lea_r_m(R::rdx, Mem::disp(R::rbp, tag_off(*v)));
                m.call("rt_index_set");
                Ok(())
            }
            Ins::IterNew(it, sr) => {
                // rt_iter_new(src Val*) → rax=IterObj*；it 槽以 TAG_NULL 暂存（迭代器不参与打印/比较）
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*sr)));
                m.call("rt_iter_new");
                m.e.mov_r_imm32(R::r10, runtime::TAG_NULL as i32);
                m.e.mov_rm_r(lcl(tag_off(*it)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*it)), R::rax);
                Ok(())
            }
            Ins::IterNext(it, cur, ok) => {
                m.e.mov_r(R::rdi, lcl(pay_off(*it)));
                m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, tag_off(*cur)));
                m.e.lea_r_m(R::rdx, Mem::disp(R::rbp, tag_off(*ok)));
                m.call("rt_iter_next");
                Ok(())
            }
            Ins::Call(dst, cr, start, argc) => {
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*cr)));
                m.e.mov_r(R::rsi, OpRm::Reg(R::rbp));
                m.e.mov_r_imm32(R::rdx, tag_off(*start));
                m.e.mov_r_imm32(R::rcx, *argc as i32);
                m.e.mov_r_imm32(R::r8, tag_off(*dst));
                m.call("rt_call");
                m.e.mov_rm_r(lcl(tag_off(*dst)), R::rax);
                m.e.mov_rm_r(lcl(pay_off(*dst)), R::rdx);
                Ok(())
            }
            Ins::Closure(r, pid, descs) => {
                m.mov_r_sym(R::rdi, DataSym::ProtoInfo(*pid as usize));
                m.e.mov_r_imm32(R::rsi, descs.len() as i32);
                m.call("rt_closure_new");
                m.e.mov_r_imm32(R::r10, runtime::TAG_FN as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(*r)), R::rax);
                for (
                    i,
                    UpvalDesc {
                        from_parent_local,
                        index,
                    },
                ) in descs.iter().enumerate()
                {
                    if *from_parent_local {
                        m.e.mov_r(R::r10, lcl(self.loc_cell(*index)));
                    } else {
                        m.e.mov_r(R::r10, lcl(self.up_off(*index)));
                    }
                    m.e.mov_rm_r(mem(R::rax, runtime::CLOS_UPS + 8 * i as i32), R::r10);
                }
                Ok(())
            }
            Ins::Ret(r) => {
                if self.pid > 0 {
                    m.e.mov_r(R::rax, lcl(tag_off(*r)));
                    m.e.mov_r(R::rdx, lcl(pay_off(*r)));
                } else {
                    // 审计修复：main 帧 Ret 曾静默 exit 0（VM/interp 报错）——三后端同形
                    let msg = "原生运行时：结果 不在函数内";
                    let idx = self.raw_idx(msg);
                    Self::die_raw_len(m, idx, msg.len(), "函数外"); // D107
                }
                m.jmp(&format!("fn{}_end", self.pid));
                Ok(())
            }
            Ins::PrintTop(r) => {
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*r)));
                m.call("rt_print_val");
                Ok(())
            }
            // D202：循环出口热环失效——HotPtr/HotEnd 清零（内联两存；0 与任何
            // StrObj* 不等 ⇒ 快臂必不命中；重进循环首轮必走慢臂重新注册）
            Ins::HotReset => {
                m.mov_r_sym(R::r10, DataSym::HotPtr);
                m.e.mov_r_imm32(R::rax, 0);
                m.e.mov_rm_r(mem(R::r10, 0), R::rax);
                m.mov_r_sym(R::r10, DataSym::HotEnd);
                m.e.mov_rm_r(mem(R::r10, 0), R::rax);
                Ok(())
            }
            // —— 审计修复：循环起止整数护栏（interp 同文同位；INT/BIG 通过，余者 die）——
            Ins::RangeChk(r) => {
                let u = m.uid();
                m.e.mov_r(R::rax, lcl(tag_off(*r)));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_INT as i8);
                m.jcc(Cc::Eq, &format!("rg_ok{}", u));
                m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), runtime::TAG_BIG as i8);
                m.jcc(Cc::Eq, &format!("rg_ok{}", u));
                Self::die(m, runtime::MSG_RANGETYP);
                m.label(&format!("rg_ok{}", u));
                Ok(())
            }
            // —— M5a/M5b 乘方：emit_pow_val（i64 域 + 溢升/big 底/big 指数；浮点缓付）——
            Ins::Pow(r, a, b) => {
                Self::emit_pow_val(m, tag_off(*r), tag_off(*a), tag_off(*b));
                Ok(())
            }
            // —— M4c 尝试/接住（§六之八）——
            Ins::TryPush(t) => {
                m.addr_of(R::rdi, &format!("L{}_{}", self.pid, t));
                m.call("rt_try_push");
                Ok(())
            }
            Ins::TryPop => {
                m.call("rt_try_pop");
                Ok(())
            }
            Ins::ErrLoad(r) => {
                // pending_err（bss）→ 新 StrObj → Val{STR}（D023：绑定即消息文字）
                m.mov_r_sym(R::r10, runtime::DataSym::ErrLen);
                m.e.mov_r(R::rdi, mem(R::r10, 0));
                m.call("rt_str_new");
                m.e.mov_r(R::r9, R::rax); // bytes——rt_memcpy 不碰 r9
                m.mov_r_sym(R::r10, runtime::DataSym::ErrPtr);
                m.e.mov_r(R::rsi, mem(R::r10, 0));
                m.e.mov_r(R::rdi, R::r9);
                m.mov_r_sym(R::r10, runtime::DataSym::ErrLen);
                m.e.mov_r(R::rdx, mem(R::r10, 0));
                m.call("rt_memcpy");
                m.e.mov_r_imm32(R::r10, runtime::TAG_STR as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_r(R::r10, R::r9);
                m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 16); // StrObj*
                m.e.mov_rm_r(lcl(pay_off(*r)), R::r10);
                Ok(())
            }
            // D107：接住 (e, 码) 双形态——[ErrCode]（码描述符 {bytes*, len}）→
            // 新 StrObj → Val{STR}（ErrLoad 同构＋一重间接；rt_str_new 后重取 DESC）
            Ins::ErrCodeLoad(r) => {
                m.mov_r_sym(R::r10, runtime::DataSym::ErrCode);
                m.e.mov_r(R::r11, mem(R::r10, 0)); // DESC*
                m.e.mov_r(R::rdi, mem(R::r11, 8)); // len
                m.call("rt_str_new");
                m.e.mov_r(R::r9, R::rax); // bytes——rt_memcpy 不碰 r9
                m.mov_r_sym(R::r10, runtime::DataSym::ErrCode);
                m.e.mov_r(R::r11, mem(R::r10, 0)); // DESC*（重取——不信赖寄存器跨调用）
                m.e.mov_r(R::rsi, mem(R::r11, 0)); // bytes*
                m.e.mov_r(R::rdx, mem(R::r11, 8)); // len
                m.e.mov_r(R::rdi, R::r9);
                m.call("rt_memcpy");
                m.e.mov_r_imm32(R::r10, runtime::TAG_STR as i32);
                m.e.mov_rm_r(lcl(tag_off(*r)), R::r10);
                m.e.mov_r(R::r10, R::r9);
                m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 16); // StrObj*
                m.e.mov_rm_r(lcl(pay_off(*r)), R::r10);
                Ok(())
            }
            // D107：内部诊断重抛（孤儿 跳出/继续、容量守卫）——码随指令；
            // rt_throw 前装 [ErrCode]（进 catch 的唯一通道必经此处或 rt_die 族）
            Ins::ThrowDiag(r, code) => {
                runtime::emit_code(m, code);
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*r)));
                m.call("rt_throw");
                Ok(())
            }
            Ins::Throw(r) => {
                // D107：用户 错： 专用——码＝自定（rt_throw 前装 [ErrCode]）。
                // 接住则跳 catch、未接住则直死——均不返回（rt_throw 尾走 rt_die）
                runtime::emit_code(m, crate::errcode::USER);
                m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*r)));
                m.call("rt_throw");
                Ok(())
            } // Incr 死指令退役（2026-10-29）后 match 恰好穷尽——不再设兜底臂：
              // 未来新指令将在此处编译期报缺失（强制先写产码再入指令，纪律更硬）
        }
    }

    fn build_str(&mut self, m: &mut Em, r: u16, slots: &[StrSlot]) -> Result<(), String> {
        // 单 Lit：直接指向静态 StrObj（零分配）
        if slots.len() == 1 {
            if let StrSlot::Lit(s) = &slots[0] {
                let idx = self.lit_idx(s);
                m.mov_r_sym(R::rax, DataSym::Lit(idx));
                m.e.mov_r_imm32(R::r10, runtime::TAG_STR as i32);
                m.e.mov_rm_r(lcl(tag_off(r)), R::r10);
                m.e.mov_rm_r(lcl(pay_off(r)), R::rax);
                return Ok(());
            }
        }
        // 多段：求总长（Reg 槽经 rt_val_to_str 现量）→ rt_str_new → 逐段 rt_memcpy。
        // r11 = 累计/游标：跨 rt_val_to_str 调用必须落槽保存（其内部 rt_flt_to_buf
        // 以 r11 为草稿——易失寄存器契约）；跨 rt_memcpy 则安全（后者只碰 rax/rdx/rsi/rdi）
        let keep = self.scr_tag(0) + 8; // 暂存槽 pay 半格
        m.e.mov_r_imm32(R::r11, 0); // total
        for s in slots {
            match s {
                StrSlot::Lit(t) => {
                    let idx = self.lit_idx(t);
                    m.mov_r_ref32(R::r10, runtime::RefKind::LitLen(idx), t.len() as i32);
                    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
                }
                StrSlot::Reg(sr) => {
                    m.e.mov_rm_r(lcl(keep), R::r11);
                    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*sr)));
                    m.call("rt_val_to_str");
                    m.e.mov_r(R::r11, lcl(keep));
                    m.e.mov_r(R::r10, mem(R::rax, 8)); // len
                    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
                }
            }
        }
        m.e.mov_r(R::rdi, R::r11);
        m.call("rt_str_new"); // rax = bytes
        m.e.mov_r_imm32(R::r10, runtime::TAG_STR as i32);
        m.e.mov_rm_r(lcl(tag_off(r)), R::r10);
        m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 16);
        m.e.mov_rm_r(lcl(pay_off(r)), R::rax); // obj 基址
        m.e.mov_r(R::r11, R::rax);
        m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 16); // cur = bytes
        for s in slots {
            match s {
                StrSlot::Lit(t) => {
                    let idx = self.lit_idx(t);
                    m.mov_r_sym(R::rsi, DataSym::Lit(idx));
                    m.e.mov_r(R::rdx, mem(R::rsi, 8));
                    m.e.lea_r_m(R::rsi, Mem::disp(R::rsi, 16));
                    m.e.mov_r(R::rdi, R::r11);
                    m.call("rt_memcpy");
                    m.mov_r_sym(R::rsi, DataSym::Lit(idx));
                    m.e.mov_r(R::r10, mem(R::rsi, 8));
                    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
                }
                StrSlot::Reg(sr) => {
                    m.e.mov_rm_r(lcl(keep), R::r11);
                    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, tag_off(*sr)));
                    m.call("rt_val_to_str");
                    m.e.mov_r(R::r11, lcl(keep));
                    m.e.mov_r(R::r9, mem(R::rax, 8)); // len（rt_memcpy 不碰 r9）
                    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16));
                    m.e.mov_r(R::rdx, R::r9);
                    m.e.mov_r(R::rdi, R::r11);
                    m.call("rt_memcpy");
                    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r9);
                }
            }
        }
        Ok(())
    }
}

impl Default for Cgen {
    fn default() -> Self {
        Self::new()
    }
}
