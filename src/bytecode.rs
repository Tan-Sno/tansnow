use crate::ast::*;
use num_bigint::BigInt;
use std::collections::{HashMap, HashSet};

/// 字节码（阶段 3）：AST → 线性指令；寄存器制临时、槽位制变量
#[derive(Debug, Clone)]
pub enum Ins {
    Line(u32, u32),
    LoadConst(u16, u16),
    LoadNull(u16),
    LoadBool(u16, bool),
    Move(u16, u16),
    LoadLocal(u16, u16),
    StoreLocal(u16, u16),
    LoadUpval(u16, u16),
    StoreUpval(u16, u16),
    LoadGlobal(u16, u16),
    LoadBuiltin(u16, String),
    DefGlobal(u16, u16),
    StoreGlobal(u16, u16),
    Add(u16, u16, u16),
    Sub(u16, u16, u16),
    Mul(u16, u16, u16),
    Div(u16, u16, u16),
    IntDiv(u16, u16, u16),
    Mod(u16, u16, u16),
    Pow(u16, u16, u16),
    CmpEq(u16, u16, u16),
    CmpNe(u16, u16, u16),
    CmpLt(u16, u16, u16),
    CmpLe(u16, u16, u16),
    CmpGt(u16, u16, u16),
    CmpGe(u16, u16, u16),
    Not(u16, u16),
    Neg(u16, u16),
    JumpIfFalse(u16, u32),
    JumpIfTrue(u16, u32),
    Jump(u32),
    BuildStr(u16, Vec<StrSlot>),
    BuildArr(u16, u16, u16),
    BuildDict(u16, u16, u16),
    IndexGet(u16, u16, u16),
    IndexSet(u16, u16, u16),
    Call(u16, u16, u16, u16),
    Closure(u16, u16, Vec<UpvalDesc>),
    Ret(u16),
    PrintTop(u16),
    IterNew(u16, u16),
    IterNext(u16, u16, u16),
    LoopBindVar(u16, u16), // 每轮新绑定（D032）：locals[slot] = 新 cell(reg)
    TryPush(u32),
    TryPop,
    ErrLoad(u16),
    /// D107：接住 (e, 码) 双形态——读稳定错误码 slug（封闭文字集）入寄存器
    ErrCodeLoad(u16),
    /// D107：内部诊断重抛（孤儿 跳出/继续、容量守卫）——码随指令（slug 文本）；
    /// `Throw` 自此专指用户 `错：`（码＝自定，显式不经 classify）
    ThrowDiag(u16, &'static str),
    Throw(u16),
    /// v3a 超指令：循环尾一步——i+1、比界（两端含，D015），未越界跳回循环体、越界跳出
    LoopStep {
        i: u16,
        limit: u16,
        body: u32,
        exit: u32,
    },
    /// v3a 超指令：x = x op y（含 x op= y 的脱糖同形）——源/目标直取，免三级装卸
    /// D202：grow=true 时原生侧文字分支走 rt_str_grow（自拼热延伸）；VM 忽略（v3b 已原地）。
    /// grow 只在「清洁循环体闸」（体唯一语句＋当 形条件零调用）下发出——别名安全闸。
    FuseBin {
        op: crate::ast::BinOp,
        dst: FuseDst,
        a: FuseSrc,
        b: FuseSrc,
        grow: bool,
    },
    /// D202：循环出口热环失效——出口后建立的别名永不被后续快臂变异；
    /// 重进循环首轮必走慢臂（HotPtr 已清）。VM no-op（v3b 不用热环）。
    HotReset,
    /// 审计修复：循环起止整数护栏——interp 在求值处拒绝、VM/原生在此显式 die。
    /// 曾让「循环 i 从 1.5 到 2」先跑一轮 body 才死于 LoopStep（副作用跨后端泄漏）
    RangeChk(u16),
}

/// FuseBin 的写回目标
#[derive(Debug, Clone)]
pub enum FuseDst {
    Global(u16),
    Local(u16),
}

/// FuseBin 的取值来源（寄存器 / 全局槽 / 局部槽）
#[derive(Debug, Clone)]
pub enum FuseSrc {
    Reg(u16),
    Global(u16),
    Local(u16),
}

/// --dump 转储形（调优之眼：超指令融合以实测序列为据——D051 以执行为准）
impl std::fmt::Display for Ins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        let mut b = String::new();
        match self {
            Ins::Line(l, c) => write!(b, "Line {}:{}", l, c)?,
            Ins::LoadConst(r, c) => write!(b, "LoadConst r{}, k{}", r, c)?,
            Ins::LoadNull(r) => write!(b, "LoadNull r{}", r)?,
            Ins::LoadBool(r, v) => write!(b, "LoadBool r{}, {}", r, v)?,
            Ins::Move(r, s) => write!(b, "Move r{}, r{}", r, s)?,
            Ins::LoadLocal(r, s) => write!(b, "LoadLocal r{}, l{}", r, s)?,
            Ins::StoreLocal(s, r) => write!(b, "StoreLocal l{}, r{}", s, r)?,
            Ins::LoadUpval(r, u) => write!(b, "LoadUpval r{}, u{}", r, u)?,
            Ins::StoreUpval(u, r) => write!(b, "StoreUpval u{}, r{}", u, r)?,
            Ins::LoadGlobal(r, g) => write!(b, "LoadGlobal r{}, g{}", r, g)?,
            Ins::LoadBuiltin(r, n) => write!(b, "LoadBuiltin r{}, {}", r, n)?,
            Ins::DefGlobal(g, r) => write!(b, "DefGlobal g{}, r{}", g, r)?,
            Ins::StoreGlobal(g, r) => write!(b, "StoreGlobal g{}, r{}", g, r)?,
            Ins::Add(r, a, b2) => write!(b, "Add r{}, r{}, r{}", r, a, b2)?,
            Ins::Sub(r, a, b2) => write!(b, "Sub r{}, r{}, r{}", r, a, b2)?,
            Ins::Mul(r, a, b2) => write!(b, "Mul r{}, r{}, r{}", r, a, b2)?,
            Ins::Div(r, a, b2) => write!(b, "Div r{}, r{}, r{}", r, a, b2)?,
            Ins::IntDiv(r, a, b2) => write!(b, "IntDiv r{}, r{}, r{}", r, a, b2)?,
            Ins::Mod(r, a, b2) => write!(b, "Mod r{}, r{}, r{}", r, a, b2)?,
            Ins::Pow(r, a, b2) => write!(b, "Pow r{}, r{}, r{}", r, a, b2)?,
            Ins::CmpEq(r, a, b2) => write!(b, "CmpEq r{}, r{}, r{}", r, a, b2)?,
            Ins::CmpNe(r, a, b2) => write!(b, "CmpNe r{}, r{}, r{}", r, a, b2)?,
            Ins::CmpLt(r, a, b2) => write!(b, "CmpLt r{}, r{}, r{}", r, a, b2)?,
            Ins::CmpLe(r, a, b2) => write!(b, "CmpLe r{}, r{}, r{}", r, a, b2)?,
            Ins::CmpGt(r, a, b2) => write!(b, "CmpGt r{}, r{}, r{}", r, a, b2)?,
            Ins::CmpGe(r, a, b2) => write!(b, "CmpGe r{}, r{}, r{}", r, a, b2)?,
            Ins::Not(r, s) => write!(b, "Not r{}, r{}", r, s)?,
            Ins::Neg(r, s) => write!(b, "Neg r{}, r{}", r, s)?,
            Ins::JumpIfFalse(r, t) => write!(b, "JumpIfFalse r{}, ->{}", r, t)?,
            Ins::JumpIfTrue(r, t) => write!(b, "JumpIfTrue r{}, ->{}", r, t)?,
            Ins::Jump(t) => write!(b, "Jump ->{}", t)?,
            Ins::BuildStr(r, slots) => {
                write!(b, "BuildStr r{},", r)?;
                for s in slots {
                    match s {
                        StrSlot::Lit(l) => {
                            // 协议 v2.1：字面量转义 \ 与 」——否则含 」 的字面量
                            // 使行协议不可逆（「」」 三引号歧义，片 5 实锤）
                            write!(b, " 「{}」", l.replace('\\', "\\\\").replace('」', "\\」"))?
                        }
                        StrSlot::Reg(sr) => write!(b, " {{r{}}}", sr)?,
                    }
                }
            }
            Ins::BuildArr(r, s, n) => write!(b, "BuildArr r{}, r{}..{}", r, s, s + n)?,
            Ins::BuildDict(r, s, n) => write!(b, "BuildDict r{}, r{}..{}", r, s, s + 2 * n)?,
            Ins::IndexGet(r, t, i) => write!(b, "IndexGet r{}, r{}, r{}", r, t, i)?,
            Ins::IndexSet(t, i, v) => write!(b, "IndexSet r{}, r{}, r{}", t, i, v)?,
            Ins::Call(d, c, s, n) => write!(b, "Call r{}, r{}, r{}..{}, n{}", d, c, s, s + n, n)?,
            Ins::Closure(r, p, d) => {
                // P7（2026-10-30）：捕获描述符入 dump——仅非空时追加（零捕获行字节不变，
                // 既有围栏零扰动）。片 3 对拍若无此面，描述符错而文本同＝假绿。
                write!(b, "Closure r{}, proto{} ({} captures", r, p, d.len())?;
                for (i, desc) in d.iter().enumerate() {
                    if i == 0 {
                        write!(b, ":")?;
                    }
                    if desc.from_parent_local {
                        write!(b, "{} local {}", if i == 0 { "" } else { "," }, desc.index)?;
                    } else {
                        write!(b, "{} upval {}", if i == 0 { "" } else { "," }, desc.index)?;
                    }
                }
                write!(b, ")")?;
            }
            Ins::Ret(r) => write!(b, "Ret r{}", r)?,
            Ins::PrintTop(r) => write!(b, "PrintTop r{}", r)?,
            Ins::IterNew(i, s) => write!(b, "IterNew i{}, r{}", i, s)?,
            Ins::IterNext(i, c, o) => write!(b, "IterNext i{}, r{}, r{}", i, c, o)?,
            Ins::LoopBindVar(s, r) => write!(b, "LoopBindVar l{}, r{}", s, r)?,
            Ins::TryPush(t) => write!(b, "TryPush ->{}", t)?,
            Ins::TryPop => write!(b, "TryPop")?,
            Ins::ErrLoad(r) => write!(b, "ErrLoad r{}", r)?,
            Ins::ErrCodeLoad(r) => write!(b, "ErrCodeLoad r{}", r)?,
            Ins::ThrowDiag(r, c) => write!(b, "ThrowDiag r{}, {}", r, c)?,
            Ins::Throw(r) => write!(b, "Throw r{}", r)?,
            Ins::LoopStep {
                i,
                limit,
                body,
                exit,
            } => write!(
                b,
                "LoopStep r{},limit r{},body->{},exit->{}",
                i, limit, body, exit
            )?,
            Ins::FuseBin { op, dst, a, b: bs, grow } => {
                write!(b, "FuseBin {:?} {:?} <- {:?},{:?}", op, dst, a, bs)?;
                if *grow {
                    write!(b, " grow")?
                }
            }
            Ins::HotReset => write!(b, "HotReset")?,
            Ins::RangeChk(r) => write!(b, "RangeChk r{}", r)?,
        }
        f.write_str(&b)
    }
}

#[derive(Debug, Clone)]
pub enum StrSlot {
    Lit(String),
    Reg(u16),
}

#[derive(Debug, Clone)]
pub struct UpvalDesc {
    pub from_parent_local: bool,
    pub index: u16,
}

#[derive(Debug, Clone)]
pub enum Const {
    Int(BigInt),
    Float(f64),
}

pub struct Proto {
    pub ins: Vec<Ins>,
    pub consts: Vec<Const>,
    pub nregs: u16,
    pub nparams: u16,
    pub nlocals: u16,
    pub param_names: Vec<String>,
    pub default_ips: Vec<Option<u32>>, // 缺省参数的缺位代码入口
    pub body_ip: u32,
    pub name: Option<String>,
    /// 本体是否创建捕获父局部量的闭包——false 时运行时局部量免 cell 直访（dispatch 优化）
    pub uses_cells: bool,
}

/// 编译期判定：帧内是否存在「捕获父局部量」的 Closure 指令
fn uses_cells(ins: &[Ins]) -> bool {
    ins.iter().any(|i| match i {
        Ins::Closure(_, _, descs) => descs.iter().any(|d| d.from_parent_local),
        _ => false,
    })
}

pub struct FnProto {
    pub protos: Vec<Proto>,
    pub globals: Vec<String>, // 槽位 → 名字（VM 建 名→槽 映射）
}

// ---------------- 编译器 ----------------

struct LoopCtx {
    break_jumps: Vec<usize>,
    continue_jumps: Vec<usize>, // 循环尾统一回填到「步进处」（While 回填到条件处）
    /// 进入循环时的 try 深度：跳出/继续只收「循环体内新开」的 try，
    /// 循环外层的 try 不能收（跳转目标仍在它保护范围内）
    try_depth: usize,
}

#[derive(Default)]
struct Cur {
    ins: Vec<Ins>,
    consts: Vec<Const>,
    locals: Vec<(String, u16, usize)>, // (名, 局部槽, 声明深度)——深度用于 D010 同层判定
    nlocals: u16,
    nlocals_max: u16, // 历史最大（块的恢复不能缩水运行时容量）
    depth: usize,     // 块深度：0=顶层（名→全局），>0=块内（名→局部）
    /// 本帧参数个数（参数占局部槽 0..nparams——先声明先占槽）
    nparams: u16,
    /// 缺省块求值时的参数可见界：参数序号 ≥ 此者**不可见**（D182）。
    /// u16::MAX ＝全部可见（函数体与顶层）。
    param_vis: u16,
    nregs: u16,
    upvals: Vec<UpvalDesc>,
    loops: Vec<LoopCtx>,
    /// 寄存器水位溢出已发过 Throw（一次性）
    reg_overflow: bool,
    /// 当前函数内活跃的 尝试 层数：非局部出口（结果/跳出/继续）必须补发 TryPop。
    /// 0.x 台账：VM 的 try 栈是整机共享且按 frames_len 匹配，返回后残留的处理器
    /// 会接住调用方的错误（n15：除零被 42 吞掉）。
    try_depth: usize,
    /// 块内 `函数` 名 → 预扫槽（D070：与 Rust item 同规——块内声明可供前后任意位置引用）。
    /// 块入口一次性登记，块出口随 locals 一并复原。
    hoisted: HashMap<String, u16>,
    /// D205 判据⑤：静态文字槽集——槽的现行值可证为文字（Let 文字初值标入；
    /// 非文字/非自拼直接赋值、下赋目标、循环变量重绑除名）。片段化仅认文字
    /// 累加器（数累加器语义＝算术和，连接 不可替——compile 期线性序即程序序）。
    str_slots: HashSet<u16>,
}

pub struct Compiler {
    frames: Vec<Cur>,
    globals: HashMap<String, usize>,
    nglobals: usize,
    protos: Vec<Proto>,
    /// 顶层定义名集（预扫——0.x 台账清偿 2026-11-01：前向引用的同名内置遮蔽。
    /// 集内名字的加载一律 LoadGlobal（调用时运行期解析，用户定义胜内置）——
    /// 与树后端动态解析一致；集外名字才允许内置短路）
    ever_defined: HashSet<String>,
    /// D202 清洁循环体闸：预扫判定「循环体唯一语句＝x = x + 裸名」时暂记目标名，
    /// D204：循环域 grow 闸——闸通过的体里每个 acc 自拼都熔 grow
    /// （pending_grow 单次消费的扩面替代——多语句体/嵌套如果共享）。
    loop_grow_acc: Option<String>,
    /// D204：本帧被闭包捕获的名集（保守超集）——acc ∈ 集 ⇒ 闸拒（闭包可延迟逃逸）。
    captured: std::collections::HashSet<String>,
    /// D202：热环在环（hot-active）——grow FuseBin 已发出且其循环尚未出口。
    /// 循环出口消费此旗标发 HotReset（内层先消费——嵌套外层不误触发）。
    hot_active: bool,
    /// D205：片段化隐藏名计数器（@片N——@ 非 XID 词法级不可产（U06 实证）；
    /// 编译序确定 ⇒ 镜像同名）
    frag_count: usize,
}

/// D202 清洁循环体闸（别名安全闸——取证见 build/取证/D202原生字符串拼接取证.md §四）：
/// 循环体恰为一条 `x = x + 裸名` 赋值 → 热延伸合法（迭代间无别名逃逸；出口 HotReset
/// 清偿跨轮/出口后别名）。任何其他形态一律不发 grow——语义不变，只少加速。
/// 循环前的别名（t = s）安全：首轮必走慢臂产新对象，旧对象永不被变异。
/// D204：体级微逃逸闸（两遍）——D202 单语句形的扩面。遍一＝自拼累加器集恰一
/// （本层体＋嵌套如果；嵌套循环体除外——其自拼由其自身入口闸定）；遍二＝存储位
/// 扫描（全深度含嵌套循环体）：裸右值/调实参/容器字面量成员/下标赋值右值/闭包体
/// 含 acc——其余皆读＝安（Rust 读分治律同形；Go 逃逸传递律＋C2 ArgEscape 的
/// 保守化——callee 归总记账不做）。全局累加器＋体/条件有调用 ⇒ 拒（被调方可读
/// 全局存储）；acc 被本帧闭包捕获 ⇒ 拒（入口预扫 captured）。
fn clean_grow_target(c: &Compiler, body: &[Stmt]) -> Option<String> {
    let mut set: Vec<String> = Vec::new();
    collect_accs(body, &mut set);
    if set.len() != 1 {
        return None;
    }
    let acc = set.pop().unwrap();
    if body_stores(c, body, &acc) {
        return None;
    }
    Some(acc)
}

/// 闸通过后的帧级复核（循环臂调）：全局 acc＋有危险调用 → 拒；acc 被闭包捕获 → 拒
/// D227：调用面收窄——「危险」＝非真内置（未遮蔽判定与 Ident 臂同源）或 acc 直落
/// 存位（BUILTIN_READ_ARGS 未列位默认存）；真内置的读位调用不构成危险（内置只见
/// 实参、不读全局；读位恒新分配或零分配零留存——两闸正交，见 expr_acc_danger 注）
fn gate_frame_ok(c: &Compiler, acc: &str, cond_danger: bool, body: &[Stmt]) -> bool {
    if c.captured.contains(acc) {
        return false;
    }
    if c.resolve_local(acc).is_none() && (cond_danger || body_acc_danger(c, body, acc)) {
        return false; // 全局累加器——被调方可读全局并存储（D202 围栏③面；D227 收窄）
    }
    true
}

// ── D205 交错形片段化（取证见 build/取证/D205交错形片段化取证.md）──
// 交错形（拼接余式含调用——迭代间被调方分配使 rt_str_grow 快臂惰性，
// D204 真机边界）→ 编译期改写：拼接位→追加(隐藏片组, 余式)，循环尾
// 若 长度>1 { acc = 连接(片, 【】) } 一次成串——bu_jn 一遍量长一次分配
// 一遍拷贝（CPython join/Go concatstrings 同式）＝交错形 O(总长) 兑现。
// 判据：D204 闸基座（或链式独占形副路）＋acc 零他现（写位/裸 结果/闭包体/
// 嵌套循环/条件序列件皆他现）＋≥1 拼接位且 ≥1 余式含调＋内置未遮蔽。
// 零新指令零新 slug——合成语句走既有 定/语 调/若 路径，四路同得
// （原生后端吃字节码——native/cgen.rs 零改动）。

/// D205：acc 恰现一次且位于 + 链最左叶 → 去头余式（None＝非此形）。
/// 剥出路径上余式内任何 acc 现即 None（既非最左亦不可片段化）。
fn concat_rest(e: &Expr, acc: &str) -> Option<Expr> {
    match e {
        Expr::Binary(BinOp::Add, l, r) => {
            if expr_contains(r, acc) {
                return None; // 余式含 acc——非最左叶（r = a + r 形）
            }
            match l.as_ref() {
                Expr::Ident(a) if a == acc => Some((**r).clone()),
                Expr::Binary(BinOp::Add, _, _) => {
                    let inner = concat_rest(l, acc)?;
                    Some(Expr::Binary(BinOp::Add, Box::new(inner), r.clone()))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// D205 链式独占形副路：顶层自拼（最左裸名）缺席时收集链式左叶自拼名
/// （r = r + f(x) + c 形——引/序列化链；嵌套循环体除外，同 collect_accs 纪律）
fn collect_chain_accs(body: &[Stmt], set: &mut Vec<String>) {
    for st in body {
        match st {
            // D206 回审：限 赋——定＝遮蔽声明不收（与主判据同律）
            Stmt::Assign(n, e, _) => {
                if concat_rest(e, n).is_some() && !set.iter().any(|a| a == n) {
                    set.push(n.clone());
                }
            }
            Stmt::If { arms, els, .. } => {
                for (_, b) in arms {
                    collect_chain_accs(b, set);
                }
                if let Some(b) = els {
                    collect_chain_accs(b, set);
                }
            }
            Stmt::Try { body, handler, .. } => {
                collect_chain_accs(body, set);
                collect_chain_accs(handler, set);
            }
            _ => {}
        }
    }
}

/// D205 扫描账：拼接位数／交错旗（≥1 余式含调）／他现旗
#[derive(Default)]
struct FragScan {
    concats: usize,
    interleaved: bool,
    other: bool,
}

fn place_contains(p: &Place, name: &str) -> bool {
    match p {
        Place::Var(n) => n == name,
        Place::Index(inner, e) => place_contains(inner, name) || expr_contains(e, name),
    }
}

/// D205 零他现扫描（rewrite=真：拼接位识别于本层体＋嵌套如果/尝试；
/// 嵌套循环体/闭包体恒 plain——其 acc 现皆他现）。片段化专用：裸 结果 acc
/// 亦他现（grow 的安全豁免在此不成立——片段化下 acc 中途为陈值）。
fn frag_body(body: &[Stmt], acc: &str, out: &mut FragScan, rewrite: bool) {
    for st in body {
        frag_stmt(st, acc, out, rewrite);
    }
}

fn frag_stmt(st: &Stmt, acc: &str, out: &mut FragScan, rewrite: bool) {
    match st {
        Stmt::Assign(n, e, _) => {
            if rewrite && n == acc {
                if let Some(rest) = concat_rest(e, acc) {
                    out.concats += 1;
                    if expr_has_call(&rest) {
                        out.interleaved = true;
                    }
                    return;
                }
            }
            if n == acc || expr_contains(e, acc) {
                out.other = true; // 写位或值内任何现＝他现（片段化下 acc 中途陈值）
            }
            if n == "追加" || n == "连接" || n == "长度" {
                out.other = true; // 合成调用不可被体内部名劫持（D205 判据④）
            }
        }
        Stmt::Let(n, e, _) => {
            // D206 回审：定＝遮蔽声明，不作拼接位——acc 的 定 一律他现
            // （定-acc 混合形曾令收尾在块出口解析到外层 acc＝写坏外层值——audit 实锤）
            if n == acc || expr_contains(e, acc) {
                out.other = true;
            }
            if n == "追加" || n == "连接" || n == "长度" {
                out.other = true;
            }
        }
        Stmt::AssignIdx { place, value, .. } => {
            if place_contains(place, acc) || expr_contains(value, acc) {
                out.other = true;
            }
        }
        Stmt::If { arms, els, .. } => {
            for (c, b) in arms {
                if expr_contains(c, acc) {
                    out.other = true;
                }
                frag_body(b, acc, out, rewrite);
            }
            if let Some(b) = els {
                frag_body(b, acc, out, rewrite);
            }
        }
        Stmt::Try { body, handler, .. } => {
            frag_body(body, acc, out, rewrite);
            frag_body(handler, acc, out, rewrite);
        }
        Stmt::While { cond, body, .. } => {
            if expr_contains(cond, acc) {
                out.other = true;
            }
            frag_body(body, acc, out, false); // 嵌套循环——恒 plain
        }
        Stmt::LoopRange { from, to, body, .. } => {
            if expr_contains(from, acc) || expr_contains(to, acc) {
                out.other = true;
            }
            frag_body(body, acc, out, false);
        }
        Stmt::LoopIn { seq, body, .. } => {
            if expr_contains(seq, acc) {
                out.other = true;
            }
            frag_body(body, acc, out, false);
        }
        Stmt::FnDef { params, body, .. } => {
            // 保守超集：参数遮蔽或体内任何现（存储位⑤同门）
            if params.iter().any(|p| p.name == acc) || stmts_contain_ident(body, acc) {
                out.other = true;
            }
            if params.iter().any(|p| p.name == "追加" || p.name == "连接" || p.name == "长度") {
                out.other = true;
            }
        }
        Stmt::Result(e, _) | Stmt::Print(e, _) | Stmt::ExprStmt(e, _) | Stmt::ErrThrow(e, _) => {
            if expr_contains(e, acc) {
                out.other = true;
            }
        }
        Stmt::Break(_) | Stmt::Continue(_) => {}
    }
}

/// D205 改写器：拼接位→语 追加(片, 余式)；嵌套如果/尝试体递归；其余克隆
fn frag_rewrite(body: &[Stmt], acc: &str, frag: &str) -> Vec<Stmt> {
    body.iter().map(|st| frag_rewrite_stmt(st, acc, frag)).collect()
}

fn frag_rewrite_stmt(st: &Stmt, acc: &str, frag: &str) -> Stmt {
    match st {
        Stmt::Assign(n, e, p) if n == acc => match concat_rest(e, acc) {
            Some(rest) => Stmt::ExprStmt(
                Expr::Call(
                    Box::new(Expr::Ident("追加".to_string())),
                    vec![Expr::Ident(frag.to_string()), rest],
                    p.line,
                ),
                *p,
            ),
            None => st.clone(),
        },
        Stmt::If { arms, els, pos } => Stmt::If {
            arms: arms
                .iter()
                .map(|(c, b)| (c.clone(), frag_rewrite(b, acc, frag)))
                .collect(),
            els: els.as_ref().map(|b| frag_rewrite(b, acc, frag)),
            pos: *pos,
        },
        Stmt::Try { body, err_var, code_var, handler, pos } => Stmt::Try {
            body: frag_rewrite(body, acc, frag),
            err_var: err_var.clone(),
            code_var: code_var.clone(),
            handler: frag_rewrite(handler, acc, frag),
            pos: *pos,
        },
        _ => st.clone(),
    }
}

/// D205 合成三件（与镜像同形——走既有 定/语 调/若 编译路径，零新指令）；
/// D212：合成语句锚随宿主语句（行,列 同位——片段化不引入新位置）
fn frag_prologue(acc: &str, frag: &str, pos: crate::ast::Pos) -> Stmt {
    Stmt::Let(
        frag.to_string(),
        Expr::ArrayLit(vec![Expr::Ident(acc.to_string())], pos.line),
        pos,
    )
}

fn frag_epilogue(acc: &str, frag: &str, pos: crate::ast::Pos) -> Stmt {
    // 如果 长度(片) > 1 { acc = 连接(片, 【】) }——零拼接保护：片【0】＝入口值，
    // 无追加则跳过赋值＝零迭代/非文字初值语义逐字节同（D205 判据面⑤）
    Stmt::If {
        arms: vec![(
            Expr::Compare {
                first: Box::new(Expr::Call(
                    Box::new(Expr::Ident("长度".to_string())),
                    vec![Expr::Ident(frag.to_string())],
                    pos.line,
                )),
                chain: vec![(CmpOp::Gt, Box::new(Expr::Int(num_bigint::BigInt::from(1))))],
            },
            vec![Stmt::Assign(
                acc.to_string(),
                Expr::Call(
                    Box::new(Expr::Ident("连接".to_string())),
                    vec![Expr::Ident(frag.to_string()), Expr::Str(vec![])],
                    pos.line,
                ),
                pos,
            )],
        )],
        els: None,
        pos,
    }
}

fn self_concat(n: &str, e: &Expr) -> bool {
    matches!(e, Expr::Binary(BinOp::Add, l, _) if matches!(l.as_ref(), Expr::Ident(a) if a == n))
}

/// 遍一：自拼累加器收集（本层体＋嵌套如果＋尝试体；嵌套循环体除外）
fn collect_accs(body: &[Stmt], set: &mut Vec<String>) {
    for st in body {
        match st {
            Stmt::Let(n, e, _) | Stmt::Assign(n, e, _) => {
                if self_concat(n, e) && !set.iter().any(|a| a == n) {
                    set.push(n.clone());
                }
            }
            Stmt::If { arms, els, .. } => {
                for (_, b) in arms {
                    collect_accs(b, set);
                }
                if let Some(b) = els {
                    collect_accs(b, set);
                }
            }
            Stmt::Try { body, handler, .. } => {
                collect_accs(body, set);
                collect_accs(handler, set);
            }
            _ => {}
        }
    }
}

/// 遍二：存储位扫描（全深度）——D227 起带编译器上下文（真内置判定）
fn body_stores(c: &Compiler, body: &[Stmt], acc: &str) -> bool {
    body.iter().any(|st| stmt_stores(c, st, acc))
}

fn stmt_stores(c: &Compiler, st: &Stmt, acc: &str) -> bool {
    match st {
        Stmt::Let(_, e, _) | Stmt::Assign(_, e, _) => {
            // 存储位①：右值≡裸 acc
            if let Expr::Ident(a) = e {
                if a == acc {
                    return true;
                }
            }
            expr_stores_acc(c, e, acc)
        }
        Stmt::AssignIdx { value, .. } => {
            // 存储位④：下标赋值右值≡裸 acc／其表达式内调实参/容器字面量
            if let Expr::Ident(a) = value {
                if a == acc {
                    return true;
                }
            }
            expr_stores_acc(c, value, acc)
        }
        Stmt::If { arms, els, .. } => {
            arms.iter()
                .any(|(cc, b)| expr_stores_acc(c, cc, acc) || body_stores(c, b, acc))
                || els.iter().any(|b| body_stores(c, b, acc))
        }
        Stmt::While { cond, body, .. } => {
            expr_stores_acc(c, cond, acc) || body_stores(c, body, acc)
        }
        Stmt::LoopRange { body, .. } => body_stores(c, body, acc),
        Stmt::LoopIn { body, .. } => body_stores(c, body, acc),
        Stmt::Try { body, handler, .. } => {
            body_stores(c, body, acc) || body_stores(c, handler, acc)
        }
        Stmt::FnDef { body, .. } => {
            // 存储位⑤：闭包体（循环内定义）含 acc——延迟逃逸保守禁
            stmts_contain_ident(body, acc)
        }
        Stmt::Result(e, _) => {
            // 裸 结果 acc ＝函数出口——循环不再迭代、对象永不再伸——安全
            if let Expr::Ident(a) = e {
                if a == acc {
                    return false;
                }
            }
            expr_stores_acc(c, e, acc)
        }
        Stmt::Print(e, _) | Stmt::ExprStmt(e, _) | Stmt::ErrThrow(e, _) => {
            expr_stores_acc(c, e, acc)
        }
        Stmt::Break(_) | Stmt::Continue(_) => false,
    }
}

/// 存储位②③：acc 出现在调实参（任意深度）或容器字面量成员内。
/// D227 收窄：真内置（未遮蔽三查与 Ident 臂同源——name_shadowed＋未注册全局＋
/// 顶定义集外）的调用，acc **直落**位按 BUILTIN_READ_ARGS 分类——读位＝派生值
/// 过界（缓冲指针不跨调用边界），存位＝留存面照拒；acc 嵌套（非直落）＝派生
/// 值过界，递归另查。非真内置保持按名含吞（用户被调方可读全局并存储——
/// D202 围栏③面）。
fn expr_stores_acc(c: &Compiler, e: &Expr, name: &str) -> bool {
    match e {
        Expr::Call(f, args, _) => {
            let builtin_read = match f.as_ref() {
                Expr::Ident(n)
                    if !name_shadowed(c, n)
                        && !c.globals.contains_key(n)
                        && !c.ever_defined.contains(n) =>
                {
                    crate::builtins::canonical(n)
                        .map(|_| crate::builtins::builtin_read_args(n))
                }
                _ => None,
            };
            match builtin_read {
                Some(read) => {
                    expr_stores_acc(c, f, name)
                        || args.iter().enumerate().any(|(i, a)| match a {
                            Expr::Ident(x) if x == name => !read.contains(&i),
                            _ => expr_stores_acc(c, a, name),
                        })
                }
                None => {
                    expr_stores_acc(c, f, name)
                        || args.iter().any(|a| expr_contains(a, name))
                        || args.iter().any(|a| expr_stores_acc(c, a, name))
                }
            }
        }
        Expr::ArrayLit(xs, _) => {
            xs.iter().any(|x| expr_contains(x, name)) || xs.iter().any(|x| expr_stores_acc(c, x, name))
        }
        Expr::DictLit(pairs, _) => pairs.iter().any(|(k, v)| {
            expr_contains(k, name)
                || expr_contains(v, name)
                || expr_stores_acc(c, k, name)
                || expr_stores_acc(c, v, name)
        }),
        Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => expr_stores_acc(c, x, name),
        Expr::Binary(_, l, r) => expr_stores_acc(c, l, name) || expr_stores_acc(c, r, name),
        Expr::Compare { first, chain } => {
            expr_stores_acc(c, first, name) || chain.iter().any(|(_, x)| expr_stores_acc(c, x, name))
        }
        Expr::Index(a, i, _) => expr_stores_acc(c, a, name) || expr_stores_acc(c, i, name),
        Expr::Str(parts) => parts.iter().any(|p| match p {
            StrPartE::Lit(_) => false,
            StrPartE::Slot(x) => expr_stores_acc(c, x, name),
        }),
        Expr::FnLit(_, body, _) => stmts_contain_ident(body, name),
        _ => false, // Int/Float/Bool/Null/Ident——拼接/打印/下标读＝皆安
    }
}

fn expr_contains(e: &Expr, name: &str) -> bool {
    match e {
        Expr::Ident(a) => a == name,
        Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => expr_contains(x, name),
        Expr::Binary(_, l, r) => expr_contains(l, name) || expr_contains(r, name),
        Expr::Compare { first, chain } => {
            expr_contains(first, name) || chain.iter().any(|(_, x)| expr_contains(x, name))
        }
        Expr::ArrayLit(xs, _) => xs.iter().any(|x| expr_contains(x, name)),
        Expr::DictLit(pairs, _) => {
            pairs.iter().any(|(k, v)| expr_contains(k, name) || expr_contains(v, name))
        }
        Expr::Call(f, args, _) => expr_contains(f, name) || args.iter().any(|a| expr_contains(a, name)),
        Expr::Index(a, i, _) => expr_contains(a, name) || expr_contains(i, name),
        Expr::Str(parts) => parts.iter().any(|p| match p {
            StrPartE::Lit(_) => false,
            StrPartE::Slot(x) => expr_contains(x, name),
        }),
        Expr::FnLit(_, body, _) => stmts_contain_ident(body, name),
        _ => false,
    }
}

fn stmts_contain_ident(body: &[Stmt], name: &str) -> bool {
    body.iter().any(|st| stmt_contains_ident(st, name))
}

fn stmt_contains_ident(st: &Stmt, name: &str) -> bool {
    match st {
        Stmt::Print(e, _) | Stmt::ErrThrow(e, _) | Stmt::ExprStmt(e, _) | Stmt::Result(e, _) => {
            expr_contains(e, name)
        }
        Stmt::Let(_, e, _) | Stmt::Assign(_, e, _) => expr_contains(e, name),
        Stmt::AssignIdx { value, .. } => expr_contains(value, name),
        Stmt::If { arms, els, .. } => {
            arms.iter().any(|(c, b)| expr_contains(c, name) || stmts_contain_ident(b, name))
                || els.iter().any(|b| stmts_contain_ident(b, name))
        }
        Stmt::While { cond, body, .. } => expr_contains(cond, name) || stmts_contain_ident(body, name),
        Stmt::LoopRange { from, to, body, .. } => {
            expr_contains(from, name) || expr_contains(to, name) || stmts_contain_ident(body, name)
        }
        Stmt::LoopIn { seq, body, .. } => expr_contains(seq, name) || stmts_contain_ident(body, name),
        Stmt::Try { body, handler, .. } => {
            stmts_contain_ident(body, name) || stmts_contain_ident(handler, name)
        }
        Stmt::FnDef { body, .. } => stmts_contain_ident(body, name),
        Stmt::Break(_) | Stmt::Continue(_) => false,
    }
}

/// D204：本帧闭包捕获名集——嵌套 函数/匿名函数 体内引用的任意名（保守超集）
fn scan_captured(body: &[Stmt]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    // D204：只收嵌套闭包（FnDef/FnLit）子树引用的任意名——本帧自有标识符不入集
    // （体内无嵌套闭包 ⇒ captured 恒空——闸畅行）
    fn closures_stmts(body: &[Stmt], out: &mut std::collections::HashSet<String>) {
        for st in body {
            closures_stmt(st, out);
        }
    }
    fn closures_stmt(st: &Stmt, out: &mut std::collections::HashSet<String>) {
        match st {
            Stmt::FnDef { body, .. } => idents_stmts(body, out),
            Stmt::Print(e, _) | Stmt::ErrThrow(e, _) | Stmt::ExprStmt(e, _) | Stmt::Result(e, _) => {
                closures_expr(e, out)
            }
            Stmt::Let(_, e, _) | Stmt::Assign(_, e, _) => closures_expr(e, out),
            Stmt::AssignIdx { value, .. } => closures_expr(value, out),
            Stmt::If { arms, els, .. } => {
                for (c, b) in arms {
                    closures_expr(c, out);
                    closures_stmts(b, out);
                }
                if let Some(b) = els {
                    closures_stmts(b, out);
                }
            }
            Stmt::While { cond, body, .. } => {
                closures_expr(cond, out);
                closures_stmts(body, out);
            }
            Stmt::LoopRange { from, to, body, .. } => {
                closures_expr(from, out);
                closures_expr(to, out);
                closures_stmts(body, out);
            }
            Stmt::LoopIn { seq, body, .. } => {
                closures_expr(seq, out);
                closures_stmts(body, out);
            }
            Stmt::Try { body, handler, .. } => {
                closures_stmts(body, out);
                closures_stmts(handler, out);
            }
            Stmt::Break(_) | Stmt::Continue(_) => {}
        }
    }
    fn closures_expr(e: &Expr, out: &mut std::collections::HashSet<String>) {
        match e {
            Expr::FnLit(_, body, _) => idents_stmts(body, out),
            Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => closures_expr(x, out),
            Expr::Binary(_, l, r) => {
                closures_expr(l, out);
                closures_expr(r, out);
            }
            Expr::Compare { first, chain } => {
                closures_expr(first, out);
                for (_, x) in chain {
                    closures_expr(x, out);
                }
            }
            Expr::ArrayLit(xs, _) => xs.iter().for_each(|x| closures_expr(x, out)),
            Expr::DictLit(pairs, _) => pairs.iter().for_each(|(k, v)| {
                closures_expr(k, out);
                closures_expr(v, out);
            }),
            Expr::Call(f, args, _) => {
                closures_expr(f, out);
                args.iter().for_each(|a| closures_expr(a, out));
            }
            Expr::Index(a, i, _) => {
                closures_expr(a, out);
                closures_expr(i, out);
            }
            Expr::Str(parts) => parts.iter().for_each(|p| match p {
                StrPartE::Lit(_) => {}
                StrPartE::Slot(x) => closures_expr(x, out),
            }),
            _ => {}
        }
    }
    fn idents_stmts(body: &[Stmt], out: &mut std::collections::HashSet<String>) {
        for st in body {
            idents_stmt(st, out);
        }
    }
    fn idents_stmt(st: &Stmt, out: &mut std::collections::HashSet<String>) {
        match st {
            Stmt::Print(e, _) | Stmt::ErrThrow(e, _) | Stmt::ExprStmt(e, _) | Stmt::Result(e, _) => {
                idents(e, out)
            }
            Stmt::Let(_, e, _) | Stmt::Assign(_, e, _) => idents(e, out),
            Stmt::AssignIdx { value, .. } => idents(value, out),
            Stmt::If { arms, els, .. } => {
                for (c, b) in arms {
                    idents(c, out);
                    idents_stmts(b, out);
                }
                if let Some(b) = els {
                    idents_stmts(b, out);
                }
            }
            Stmt::While { cond, body, .. } => {
                idents(cond, out);
                idents_stmts(body, out);
            }
            Stmt::LoopRange { from, to, body, .. } => {
                idents(from, out);
                idents(to, out);
                idents_stmts(body, out);
            }
            Stmt::LoopIn { seq, body, .. } => {
                idents(seq, out);
                idents_stmts(body, out);
            }
            Stmt::Try { body, handler, .. } => {
                idents_stmts(body, out);
                idents_stmts(handler, out);
            }
            Stmt::FnDef { body, .. } => idents_stmts(body, out),
            Stmt::Break(_) | Stmt::Continue(_) => {}
        }
    }
    fn idents(e: &Expr, out: &mut std::collections::HashSet<String>) {
        match e {
            Expr::Ident(a) => {
                out.insert(a.clone());
            }
            Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => idents(x, out),
            Expr::Binary(_, l, r) => {
                idents(l, out);
                idents(r, out);
            }
            Expr::Compare { first, chain } => {
                idents(first, out);
                for (_, x) in chain {
                    idents(x, out);
                }
            }
            Expr::ArrayLit(xs, _) => xs.iter().for_each(|x| idents(x, out)),
            Expr::DictLit(pairs, _) => pairs.iter().for_each(|(k, v)| {
                idents(k, out);
                idents(v, out);
            }),
            Expr::Call(f, args, _) => {
                idents(f, out);
                args.iter().for_each(|a| idents(a, out));
            }
            Expr::Index(a, i, _) => {
                idents(a, out);
                idents(i, out);
            }
            Expr::Str(parts) => parts.iter().for_each(|p| match p {
                StrPartE::Lit(_) => {}
                StrPartE::Slot(x) => idents(x, out),
            }),
            Expr::FnLit(_, body, _) => idents_stmts(body, out),
            _ => {}
        }
    }
    closures_stmts(body, &mut out);
    out
}

/// D204：体/条件内是否存在任意调用（呈现面碎片判据用——闸面已由 D227
/// body_acc_danger 收窄接管）。
fn expr_has_call(e: &Expr) -> bool {
    match e {
        Expr::Call(..) => true,
        Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => expr_has_call(x),
        Expr::Binary(_, l, r) => expr_has_call(l) || expr_has_call(r),
        Expr::Compare { first, chain } => {
            expr_has_call(first) || chain.iter().any(|(_, x)| expr_has_call(x))
        }
        Expr::ArrayLit(xs, _) => xs.iter().any(expr_has_call),
        Expr::DictLit(pairs, _) => pairs.iter().any(|(k, v)| expr_has_call(k) || expr_has_call(v)),
        Expr::Index(a, i, _) => expr_has_call(a) || expr_has_call(i),
        Expr::Str(parts) => parts.iter().any(|p| match p {
            StrPartE::Lit(_) => false,
            StrPartE::Slot(x) => expr_has_call(x),
        }),
        _ => false, // Int/Float/Bool/Null/Ident/FnLit
    }
}

/// D227：只读遮蔽探针——与 resolve 同判定但不创建上值（扫描面零变异）：
/// 本帧局部（D182 门同位）＋祖先帧可见局部（D186 后参隐藏窗同位——窗内名字
/// 跳过继续外溯）。未注册全局/顶定义集外由调用方另查（Ident 臂同源三查）。
fn name_shadowed(c: &Compiler, name: &str) -> bool {
    if c.resolve_local(name).is_some() {
        return true;
    }
    for fi in 1..c.frames.len() {
        let parent = &c.frames[fi - 1];
        if let Some(i) = parent.locals.iter().rposition(|(n, _, _)| n == name) {
            if i < parent.nparams as usize && i >= parent.param_vis as usize {
                continue; // 后参隐藏窗——不可捕获（D186），继续外溯
            }
            return true;
        }
    }
    false
}

/// D227：危险调用判定（全局累加器闸面——expr_has_call 的 acc 收窄）。
/// 调用危险 ⟺ 受体非真内置（未遮蔽判定与 Ident 臂同源：resolve 空＋未注册全局＋
/// 顶定义集外＋canonical 命中——集内名字 LoadGlobal 运行期解析，可能任何值）或
/// acc 直落实参位任意一位 ∈ 存（BUILTIN_READ_ARGS 未列位默认存——identity 返回
/// 与留存面：`名 x = 内置(acc)` 原样返回即环内别名，grow 回拨悬垂；环境变量
/// 缺省位 原值返回故其位＝存）。**两闸正交**：读位调用要么恒新分配（运行时
/// Bump>HotEnd 快臂自动失效——活局部安全），要么零分配零留存（回拨无涉）；
/// 存位静态拒——运行时 HotEnd 闸对「不分配的留存」（rt_arr 容量内 push）不设防。
/// 嵌套递归；FnLit 不计（未求值——捕获面由 captured 闸另拒，D204 同律）。
fn expr_acc_danger(c: &Compiler, e: &Expr, acc: &str) -> bool {
    match e {
        Expr::Call(f, args, _) => {
            let self_danger = match f.as_ref() {
                Expr::Ident(n)
                    if !name_shadowed(c, n)
                        && !c.globals.contains_key(n)
                        && !c.ever_defined.contains(n) =>
                {
                    match crate::builtins::canonical(n) {
                        Some(_) => {
                            let read = crate::builtins::builtin_read_args(n);
                            args.iter().enumerate().any(|(i, a)| match a {
                                Expr::Ident(x) if x == acc => !read.contains(&i),
                                _ => false, // acc 不直落此位——位本身无涉（嵌套递归另查）
                            })
                        }
                        // 非内置名——用户可调用对象（可能读全局并存储——D202 围栏③面）
                        None => true,
                    }
                }
                _ => true, // 受体非裸名（表达式调用）——保守
            };
            self_danger
                || expr_acc_danger(c, f, acc)
                || args.iter().any(|a| expr_acc_danger(c, a, acc))
        }
        Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => expr_acc_danger(c, x, acc),
        Expr::Binary(_, l, r) => expr_acc_danger(c, l, acc) || expr_acc_danger(c, r, acc),
        Expr::Compare { first, chain } => {
            expr_acc_danger(c, first, acc)
                || chain.iter().any(|(_, x)| expr_acc_danger(c, x, acc))
        }
        Expr::ArrayLit(xs, _) => xs.iter().any(|x| expr_acc_danger(c, x, acc)),
        Expr::DictLit(pairs, _) => pairs.iter().any(|(k, v)| {
            expr_acc_danger(c, k, acc) || expr_acc_danger(c, v, acc)
        }),
        Expr::Index(a, i, _) => expr_acc_danger(c, a, acc) || expr_acc_danger(c, i, acc),
        Expr::Str(parts) => parts.iter().any(|p| match p {
            StrPartE::Lit(_) => false,
            StrPartE::Slot(x) => expr_acc_danger(c, x, acc),
        }),
        _ => false, // Int/Float/Bool/Null/Ident/FnLit
    }
}

fn stmt_acc_danger(c: &Compiler, st: &Stmt, acc: &str) -> bool {
    match st {
        Stmt::Print(e, _) | Stmt::ErrThrow(e, _) | Stmt::ExprStmt(e, _) | Stmt::Result(e, _) => {
            expr_acc_danger(c, e, acc)
        }
        Stmt::Let(_, e, _) | Stmt::Assign(_, e, _) => expr_acc_danger(c, e, acc),
        Stmt::AssignIdx { value, .. } => expr_acc_danger(c, value, acc),
        Stmt::If { arms, els, .. } => {
            arms.iter()
                .any(|(cc, b)| expr_acc_danger(c, cc, acc) || body_acc_danger(c, b, acc))
                || els.iter().any(|b| body_acc_danger(c, b, acc))
        }
        Stmt::While { cond, body, .. } => {
            expr_acc_danger(c, cond, acc) || body_acc_danger(c, body, acc)
        }
        Stmt::LoopRange { from, to, body, .. } => {
            expr_acc_danger(c, from, acc)
                || expr_acc_danger(c, to, acc)
                || body_acc_danger(c, body, acc)
        }
        Stmt::LoopIn { seq, body, .. } => {
            expr_acc_danger(c, seq, acc) || body_acc_danger(c, body, acc)
        }
        Stmt::Try { body, handler, .. } => {
            body_acc_danger(c, body, acc) || body_acc_danger(c, handler, acc)
        }
        Stmt::FnDef { .. } => false,
        Stmt::Break(_) | Stmt::Continue(_) => false,
    }
}

fn body_acc_danger(c: &Compiler, body: &[Stmt], acc: &str) -> bool {
    body.iter().any(|st| stmt_acc_danger(c, st, acc))
}

/// 顶层（深度 0）定义名预扫：Stmt::Let／Stmt::FnDef 即全局定义形；块内 名 为
/// 局部（片2block 既定语义），不参与
fn ever_defined_names(prog: &[Stmt]) -> HashSet<String> {
    let mut set = HashSet::new();
    for s in prog {
        match s {
            Stmt::Let(n, ..) | Stmt::FnDef { name: n, .. } => {
                set.insert(n.clone());
            }
            _ => {}
        }
    }
    set
}

pub fn compile(prog: &[Stmt]) -> FnProto {
    let mut c = Compiler {
        frames: vec![Cur::default()],
        globals: HashMap::new(),
        nglobals: 0,
        protos: vec![Proto::empty()],
        ever_defined: ever_defined_names(prog),
        loop_grow_acc: None,
        captured: std::collections::HashSet::new(),
        hot_active: false,
        frag_count: 0,
    };
    // D204：顶层帧无局部可捕——captured 恒空；函数帧的捕获集由 compile_fn 自扫
    // （顶层 函数 定义的体内标识符＝其自有局部/全局访问，非本帧捕获）
    c.stmts(prog);
    let cur = c.frames.pop().unwrap();
    let main = Proto {
        ins: cur.ins,
        consts: cur.consts,
        nregs: cur.nregs.max(1),
        nparams: 0,
        nlocals: cur.nlocals_max,
        param_names: vec![],
        default_ips: vec![],
        body_ip: 0,
        name: None,
        uses_cells: false, // 下方按实际指令覆写
    };
    let main = Proto {
        uses_cells: uses_cells(&main.ins),
        ..main
    };
    c.protos[0] = main;
    let mut globals: Vec<(usize, String)> = c.globals.into_iter().map(|(k, v)| (v, k)).collect();
    globals.sort();
    FnProto {
        protos: c.protos,
        globals: globals.into_iter().map(|(_, n)| n).collect(),
    }
}

impl Proto {
    fn empty() -> Proto {
        Proto {
            ins: vec![],
            consts: vec![],
            nregs: 1,
            nparams: 0,
            nlocals: 0,
            param_names: vec![],
            default_ips: vec![],
            body_ip: 0,
            name: None,
            uses_cells: false,
        }
    }
}

impl Compiler {
    fn cur(&mut self) -> &mut Cur {
        self.frames.last_mut().unwrap()
    }
    fn emit(&mut self, i: Ins) -> usize {
        self.cur().ins.push(i);
        self.cur().ins.len() - 1
    }
    /// 压入循环上下文：记录进入时的 try 深度（跳出/继续只收循环体内新开的 try）
    fn push_loop(&mut self) {
        let td = self.cur().try_depth;
        self.cur().loops.push(LoopCtx {
            break_jumps: vec![],
            continue_jumps: vec![],
            try_depth: td,
        });
    }
    /// D212：语句锚（行,列）按语句发射——v3a 去重泛化到 (行,列) 全等（同位不可
    /// 两语句，去重只吃真重复；跳转目标＝语句界，锚在目标处恒在场——回边正确性
    /// 保持：去重触发时跳转目标之后的锚即同位锚）
    fn emit_line(&mut self, pos: crate::ast::Pos) {
        if let Some(Ins::Line(l, c)) = self.cur().ins.last() {
            if *l as usize == pos.line && *c as usize == pos.col {
                return;
            }
        }
        self.emit(Ins::Line(pos.line as u32, pos.col as u32));
    }
    fn here(&self) -> usize {
        self.frames.last().unwrap().ins.len()
    }
    fn patch(&mut self, at: usize, to: usize) {
        let to = to as u32;
        match &mut self.frames.last_mut().unwrap().ins[at] {
            Ins::Jump(t) | Ins::JumpIfFalse(_, t) | Ins::JumpIfTrue(_, t) | Ins::TryPush(t) => {
                *t = to
            }
            Ins::LoopStep { exit, .. } => *exit = to,
            _ => unreachable!(),
        }
    }
    fn new_reg(&mut self) -> u16 {
        let c = self.cur();
        if c.nregs == 65535 {
            // 0.x 台账（审计 S1）：free_to 为水标记空操作，nregs u16 回绕曾让
            // 超长程序 regs 越界 panic。按 D042 显式停：只发一次 Throw，后续不可达。
            if !c.reg_overflow {
                c.reg_overflow = true;
                c.ins.push(Ins::BuildStr(
                    0,
                    vec![StrSlot::Lit("寄存器超出上限 65535（程序过长）".into())],
                ));
                c.ins.push(Ins::ThrowDiag(
                    0,
                    crate::errcode::classify("寄存器超出上限 65535"),
                ));
            }
            return 0;
        }
        c.nregs += 1;
        c.nregs - 1
    }
    fn free_to(&mut self, _r: u16) {
        // 水标记法：nregs 只增不减（栈式回收与实际分配纪律不符，Q025 教训；
        // 浪费的几个寄存器槽换绝对正确，优化留给字节码重排）
    }
    fn add_const(&mut self, c: Const) -> usize {
        let cur = self.cur();
        cur.consts.push(c);
        cur.consts.len() - 1
    }

    fn global_slot(&mut self, name: &str) -> usize {
        if let Some(&g) = self.globals.get(name) {
            return g;
        }
        let g = self.nglobals;
        self.nglobals += 1;
        self.globals.insert(name.to_string(), g);
        g
    }
    /// 0.x 台账（审计 S1）：全局槽 > 65535 曾静默回绕——显式停
    fn global_guard(&mut self, g: usize) -> bool {
        if g > 65535 {
            self.emit_orphan_throw("全局名超出上限 65535");
            return true;
        }
        false
    }

    /// D205：隐藏片名 @片N（编译序确定——镜像同计数同名；@ 非 XID 词法级不可产）
    fn fresh_frag(&mut self) -> String {
        self.frag_count += 1;
        format!("@片{}", self.frag_count)
    }

    /// D205 判据④：追加/连接/长度 未被本地/上值/全局/顶定义遮蔽——
    /// 合成调用不可被劫持（用户重定义内置时保守放弃片段化）
    fn frag_builtins_ok(&self) -> bool {
        ["追加", "连接", "长度"].iter().all(|n| {
            // D206 回审：帧栈全帧局部查（上值链——合成调用可经 upval 解析到
            // 外层函数的同名局部；仅查本帧曾漏该面）
            !self.frames.iter().any(|f| f.locals.iter().any(|(nm, _, _)| nm == *n))
                && !self.globals.contains_key(*n)
                && !self.ever_defined.contains(*n)
        })
    }

    /// D205 片段预案：判据深检（零他现＋≥1 拼接位＋≥1 余式含调）→
    /// (隐藏名, 改写体)。None＝回落既有流（零扰动）。
    fn frag_plan(
        &mut self,
        acc: &str,
        body: &[Stmt],
        parts: &[&Expr],
    ) -> Option<(String, Vec<Stmt>)> {
        if !self.frag_builtins_ok() {
            return None;
        }
        // D205 判据⑤：文字累加器——acc 槽须静态文字。全局/未定义即拒
        // （全局 acc 交错形已被帧级拒；数累加器语义＝算术和，连接 不可替）。
        let slot = self.resolve_local(acc)?;
        if !self.frames.last().unwrap().str_slots.contains(&slot) {
            return None;
        }
        for p in parts {
            if expr_contains(p, acc) {
                return None; // 条件/起止/序列件 acc 现——陈值面即拒
            }
        }
        let mut out = FragScan::default();
        frag_body(body, acc, &mut out, true);
        if out.other || out.concats == 0 || !out.interleaved {
            return None;
        }
        let name = self.fresh_frag();
        let nb = frag_rewrite(body, acc, &name);
        Some((name, nb))
    }

    /// D205 入口：目标裁定（闸 acc／链式独占副路）＋预案。
    /// raw＝clean_grow_target 结果；frame＝帧级复核结果（失败即全拒——副路同门）。
    /// D227：cond 改传表达式本体（None＝一次性求值域）——危险面按各候选 acc 分别计
    /// （链式副路的 acc 与主闸 acc 可不同——cond 直落谁存位谁的闸收紧）。
    fn frag_maybe(
        &mut self,
        raw: Option<&String>,
        frame: bool,
        body: &[Stmt],
        parts: &[&Expr],
        cond: Option<&Expr>,
    ) -> Option<(String, String, Vec<Stmt>)> {
        if !frame {
            return None; // 帧级失败——grow 与片段化同拒（全局 acc/闭包捕获面）
        }
        if let Some(a) = raw {
            let (name, nb) = self.frag_plan(a, body, parts)?;
            return Some((a.clone(), name, nb));
        }
        // 链式独占形副路：顶层自拼缺席且链式左叶自拼恰一名
        let mut set: Vec<String> = Vec::new();
        collect_accs(body, &mut set);
        if !set.is_empty() {
            return None;
        }
        let mut ch: Vec<String> = Vec::new();
        collect_chain_accs(body, &mut ch);
        if ch.len() != 1 {
            return None;
        }
        let a = ch.pop().unwrap();
        let cond_danger = cond.map(|e| expr_acc_danger(self, e, &a)).unwrap_or(false);
        if body_stores(self, body, &a) || !gate_frame_ok(self, &a, cond_danger, body) {
            return None;
        }
        let (name, nb) = self.frag_plan(&a, body, parts)?;
        Some((a, name, nb))
    }

    /// 编译期词法作用域解析：局部 → upvalue 链 → 全局
    fn resolve_local(&self, name: &str) -> Option<u16> {
        let cur = self.frames.last().unwrap();
        let i = cur.locals.iter().rposition(|(n, _, _)| n == name)?;
        let slot = cur.locals[i].1;
        // D182：缺省块内的后参**不可见**——求值时它尚未绑定（树端逐个绑定，
        // 只有前参已入 callee 帧）。名字回落定义域（Python 模型：默认值在
        // 定义域求值；JS 的 TDZ 报错与 Ruby 的 nil 皆不采——后者是静默错值）。
        // 前参（序号 < param_vis）照常可见；函数体（param_vis＝MAX）全可见。
        if slot < cur.nparams && slot >= cur.param_vis {
            return None;
        }
        Some(slot)
    }

    /// v3a：名字的静态取值来源（局部/全局槽；upval 不融合，走通用路径）
    fn fuse_src(&mut self, n: &str) -> Option<FuseSrc> {
        match self.resolve(n) {
            Some(Sym::Local(l)) => Some(FuseSrc::Local(l)),
            None => {
                let g = self.global_slot(n);
                if g > 65535 {
                    None
                } else {
                    Some(FuseSrc::Global(g as u16))
                }
            }
            _ => None,
        }
    }

    /// v3a：赋值目标的静态定址
    fn fuse_dst(&mut self, n: &str) -> Option<FuseDst> {
        match self.resolve(n) {
            Some(Sym::Local(l)) => Some(FuseDst::Local(l)),
            None => {
                let g = self.global_slot(n);
                if g > 65535 {
                    None
                } else {
                    Some(FuseDst::Global(g as u16))
                }
            }
            _ => None,
        }
    }
    fn resolve(&mut self, name: &str) -> Option<Sym> {
        if let Some(l) = self.resolve_local(name) {
            return Some(Sym::Local(l));
        }
        if self.frames.len() > 1 {
            if let Some(u) = self.resolve_upval(self.frames.len() - 1, name) {
                return Some(Sym::Upval(u));
            }
        }
        None
    }
    /// Lua 式 upvalue 递归：fi 为帧下标；把沿途帧都补上透传项
    fn resolve_upval(&mut self, fi: usize, name: &str) -> Option<u16> {
        if fi == 0 {
            return None;
        }
        // 上一层是否是局部？（D186：缺省块内的后参不可见——捕获同样过可见界。
        // 曾直扫父帧局部，把未绑定的后参槽捕获成「空」，与树端回落定义域分裂；
        // 与 resolve_local 的 D182 门同位同义。）
        let hit = {
            let parent = &self.frames[fi - 1];
            parent
                .locals
                .iter()
                .rposition(|(n, _, _)| n == name)
                .map(|i| {
                    let l = i as u16;
                    (l, l < parent.nparams && l >= parent.param_vis)
                })
        };
        if let Some((l, false)) = hit {
            return Some(self.add_upval(fi, true, l));
        }
        // 再往外递归
        if let Some(u) = self.resolve_upval(fi - 1, name) {
            return Some(self.add_upval(fi, false, u));
        }
        None
    }
    fn add_upval(&mut self, fi: usize, from_parent_local: bool, index: u16) -> u16 {
        let up = &mut self.frames[fi];
        for (i, d) in up.upvals.iter().enumerate() {
            if d.from_parent_local == from_parent_local && d.index == index {
                return i as u16;
            }
        }
        up.upvals.push(UpvalDesc {
            from_parent_local,
            index,
        });
        (up.upvals.len() - 1) as u16
    }

    fn declare_local(&mut self, name: String) -> u16 {
        let cur = self.cur();
        // D063 残债清偿（D064 批）：原比较式 `> 65535` 对 u16 恒假（编译器自报
        // unused_comparisons）——假护栏。改 `==` 与 new_reg 同式。层级事实：每个
        // 局部声明至少消耗一个寄存器且 free_to 不回收，故 nlocals ≤ nregs 恒成立，
        // 本守卫实际不可达——真护栏是寄存器水位（:357），此条留作纵深防御。
        if cur.nlocals == 65535 {
            self.emit_orphan_throw("局部变量个数超出上限 65535");
            return 0;
        }
        let slot = cur.nlocals;
        let depth = cur.depth;
        cur.locals.push((name, slot, depth));
        cur.nlocals += 1;
        if cur.nlocals > cur.nlocals_max {
            cur.nlocals_max = cur.nlocals;
        }
        slot
    }

    fn stmts(&mut self, ss: &[Stmt]) {
        for s in ss {
            self.stmt(s);
        }
    }

    /// 块体：编译期局部截断 + 块深度（块内 名 → 局部）
    fn block(&mut self, ss: &[Stmt]) {
        let saved = self.cur().locals.len();
        let savedn = self.cur().nlocals;
        let saved_h = self.cur().hoisted.clone();
        self.cur().depth += 1;
        // D070：块内 `函数` 名先登记再编译——与 Rust item 同规（任意顺序、前后可引）
        self.predeclare_fns(ss);
        // D125（fuzz 实锤）：块级提升槽复位——块可重复执行（循环体/分支体），
        // 提升槽若住帧内则跨轮泄漏（第二轮「声明行执行前」的前向引用读到上一轮
        // 的函数＝时间旅行，违反 D070 已知边界「声明行执行前调用＝空」的程序序
        // 语义；树端每块执行新作用域，天然无此病）。块执行入口将**本块新登记**
        // 的提升槽复位为空——每次执行从「已声明未执行」状态起步（与树同律）。
        // 继承自外层块的提升槽不复位（其生命周期归外层块的 FnDef 执行序——
        // 首版复位把继承槽一并抹空，try 体内的外层函数调用被误杀＝fuzzer
        // 当场反咬）。函数体（compile_fn）不经此路：每次调用新帧，零初始化已保证。
        let mut reset: Vec<u16> = self
            .cur()
            .hoisted
            .iter()
            .filter(|(n, _)| !saved_h.contains_key(*n))
            .map(|(_, s)| *s)
            .collect();
        reset.sort(); // 槽号序＝登记序（HashMap 遍历序不可复现——镜像按登记序）
        for slot in reset {
            let r = self.new_reg();
            self.emit(Ins::LoadNull(r));
            self.emit(Ins::StoreLocal(slot, r));
            self.free_to(r);
        }
        self.stmts(ss);
        let cur = self.cur();
        cur.depth -= 1;
        cur.locals.truncate(saved);
        cur.nlocals = savedn;
        cur.hoisted = saved_h;
    }

    /// 块内函数名预扫：同名取首次登记（重复声明复用同一槽＝后赋值者胜，与顺序遮蔽终态一致）
    fn predeclare_fns(&mut self, ss: &[Stmt]) {
        for s in ss {
            if let Stmt::FnDef { name, .. } = s {
                if !self.cur().hoisted.contains_key(name.as_str()) {
                    let slot = self.declare_local(name.clone());
                    self.cur().hoisted.insert(name.clone(), slot);
                }
            }
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Print(e, pos) => {
                self.emit_line(*pos);
                let r = self.reg_for(e);
                self.emit(Ins::PrintTop(r));
                self.free_to(r);
            }
            Stmt::Let(n, e, pos) => {
                self.emit_line(*pos);
                if self.cur().depth > 0 {
                    // D010：同层重名先于求值报错（与树同文）；内层同名则遮蔽
                    let depth = self.cur().depth;
                    let same_depth = self
                        .cur()
                        .locals
                        .iter()
                        .rev()
                        .find(|(nm, _, _)| nm == n)
                        .map(|(_, _, d)| *d == depth);
                    if same_depth == Some(true) {
                        self.emit_orphan_throw(&format!("{} 已定义，改值请写 {} = …", n, n));
                        return;
                    }
                    let r = self.reg_for(e);
                    // 新槽 + 新 cell：块内 名 每次执行都是新绑定（D032 每轮迭代语义）
                    let l = self.declare_local(n.clone());
                    // D205 判据⑤记账：文字初值标入，余者除名（槽号块出口复用——
                    // 每个直接声明都刷新标记，陈标不可达）
                    if matches!(e, crate::ast::Expr::Str(_)) {
                        self.cur().str_slots.insert(l);
                    } else {
                        self.cur().str_slots.remove(&l);
                    }
                    self.emit(Ins::LoopBindVar(l, r));
                    self.free_to(r);
                    return;
                }
                let r = self.reg_for(e);
                let g = self.global_slot(n);
                if self.global_guard(g) {
                    self.free_to(r);
                    return;
                }
                self.emit(Ins::DefGlobal(g as u16, r)); // 顶层已定义则 VM 报错（D010）
                self.free_to(r);
            }
            Stmt::Assign(n, e, pos) => {
                self.emit_line(*pos);
                // D205 判据⑤记账：文字赋值标入；自拼保型不动；余者除名
                if let Some(sl) = self.resolve_local(n) {
                    if matches!(e, crate::ast::Expr::Str(_)) {
                        self.cur().str_slots.insert(sl);
                    } else if concat_rest(e, n).is_none() {
                        self.cur().str_slots.remove(&sl);
                    }
                }
                // v3a 超指令：x = x op y（x op= y 脱糖后同形）——目标与右源皆为可静态定址的名字时直取
                // D204 熔合扩层：闸通过的体里，acc 自拼右参可为任意表达式——
                // Ident 右参保旧 b 形（dump 零扰动）；非 Ident 右参 b=Reg(rhs 求值寄存器)
                if let crate::ast::Expr::Binary(op, l, r) = e {
                    if *op == crate::ast::BinOp::Add && !matches!(op, crate::ast::BinOp::And | crate::ast::BinOp::Or) {
                        if let crate::ast::Expr::Ident(acc) = l.as_ref() {
                            if acc == n && self.loop_grow_acc.as_deref() == Some(n.as_str()) {
                                if let (Some(a), Some(dst)) = (self.fuse_src(acc), self.fuse_dst(n)) {
                                    if let crate::ast::Expr::Ident(src) = r.as_ref() {
                                        if let Some(b) = self.fuse_src(src) {
                                            self.hot_active = true;
                                            self.emit(Ins::FuseBin { op: *op, dst, a, b, grow: true });
                                            return;
                                        }
                                    }
                                    // D280：复合赋值从左到右——先把左值旧读进寄存器，再求右源。
                                    // 旧序先 reg_for(r) 会让「左值未定义＋右值也 die」报错顺序与树端分裂。
                                    let ar = self.reg_for(&crate::ast::Expr::Ident(acc.clone()));
                                    let rb = self.reg_for(r);
                                    self.hot_active = true;
                                    self.emit(Ins::FuseBin {
                                        op: *op,
                                        dst,
                                        a: FuseSrc::Reg(ar),
                                        b: FuseSrc::Reg(rb),
                                        grow: true,
                                    });
                                    return;
                                }
                            }
                        }
                    }
                }
                if let crate::ast::Expr::Binary(op, l, r) = e {
                    // D230：位符号不在 v3a 直发域（bin_ins 不可达——镜像 算名()
                    // 同律：算名(位词)=空 ⇒ 镜像天然不走此路）——落 reg_for 的
                    // LoadBuiltin+Call 拦截臂（D229 语义恒等）
                    if !matches!(
                        op,
                        crate::ast::BinOp::And
                            | crate::ast::BinOp::Or
                            | crate::ast::BinOp::BitAnd
                            | crate::ast::BinOp::BitOr
                            | crate::ast::BinOp::Shl
                            | crate::ast::BinOp::Shr
                    ) {
                        if let (crate::ast::Expr::Ident(acc), crate::ast::Expr::Ident(src)) =
                            (l.as_ref(), r.as_ref())
                        {
                            if acc == n {
                                if let (Some(a), Some(b), Some(dst)) =
                                    (self.fuse_src(acc), self.fuse_src(src), self.fuse_dst(n))
                                {
                                    self.emit(Ins::FuseBin { op: *op, dst, a, b, grow: false });
                                    return;
                                }
                            }
                        }
                    }
                }
                let r = self.reg_for(e);
                match self.resolve(n) {
                    Some(Sym::Local(l)) => {
                        self.emit(Ins::StoreLocal(l, r));
                    }
                    Some(Sym::Upval(u)) => {
                        self.emit(Ins::StoreUpval(u, r));
                    }
                    None => {
                        let g = self.global_slot(n);
                        if self.global_guard(g) {
                            self.free_to(r);
                            return;
                        }
                        self.emit(Ins::StoreGlobal(g as u16, r)); // 未定义则 VM 报错
                    }
                }
                self.free_to(r);
            }
            Stmt::AssignIdx {
                place,
                op,
                value,
                pos,
            } => {
                self.emit_line(*pos);
                // D205 判据⑤记账：下赋目标为裸名（元素写）——槽型不可证，除名
                if let Place::Var(nv) = place {
                    if let Some(sl) = self.resolve_local(nv) {
                        self.cur().str_slots.remove(&sl);
                    }
                }
                let (tgt_r, key_r) = self.compile_place(place);
                let vr: u16;
                let fin = match op {
                    Some(o) => {
                        // D114：求值序＝从左到右（D098 立法）——place 求值后即读旧值，
                        // 再求右值。曾右值先发（reg_for 在 IndexGet 之前），右值含副作用
                        // 时树/VM 分裂：a【0】+=f()（f 内改 a[0]）树得 [2]、VM 得 [101]。
                        // 寄存器为水标记单调分配，调序不影响配额。
                        let cur_r = self.new_reg();
                        self.emit(Ins::IndexGet(cur_r, tgt_r, key_r));
                        vr = self.reg_for(value);
                        // D230：位符号复合下标直落内置臂（LoadBuiltin+Call——
                        // 旧值/新值 Move 入相邻双槽——语义＝内置逐字同）
                        if matches!(
                            o,
                            BinOp::BitAnd | BinOp::BitOr | BinOp::Shl | BinOp::Shr
                        ) {
                            let name = match o {
                                BinOp::BitAnd => "位与",
                                BinOp::BitOr => "位或",
                                BinOp::Shl => "左移",
                                _ => "右移",
                            };
                            let cr = self.new_reg();
                            self.emit(Ins::LoadBuiltin(cr, name.into()));
                            let t1 = self.new_reg();
                            let t2 = self.new_reg();
                            self.emit(Ins::Move(t1, cur_r));
                            self.emit(Ins::Move(t2, vr));
                            let out = self.new_reg();
                            self.emit(Ins::Call(out, cr, t1, 2));
                            self.free_to(cur_r);
                            out
                        } else {
                            let out = self.new_reg();
                            self.emit(bin_ins(*o, out, cur_r, vr));
                            self.free_to(cur_r);
                            out
                        }
                    }
                    None => {
                        vr = self.reg_for(value);
                        vr
                    }
                };
                self.emit(Ins::IndexSet(tgt_r, key_r, fin));
                let base = tgt_r.min(key_r).min(vr);
                self.free_to(base);
            }
            Stmt::ExprStmt(e, pos) => {
                self.emit_line(*pos);
                let r = self.reg_for(e);
                self.free_to(r);
            }
            Stmt::FnDef {
                name,
                params,
                body,
                pos,
            } => {
                self.emit_line(*pos);
                // 块内：槽由块入口预扫登记（D070）——自身与**后声明**的兄弟函数皆可见；
                // 顶层（depth 0）仍走全局定义（LoadGlobal 运行期解析）
                let slot = if self.cur().depth > 0 {
                    match self.cur().hoisted.get(name.as_str()).copied() {
                        Some(l) => Some(l),
                        None => Some(self.declare_local(name.clone())),
                    }
                } else {
                    None
                };
                let (pid, descs) = self.compile_fn(params, body, Some(name.clone()));
                let r = self.new_reg();
                self.emit(Ins::Closure(r, pid as u16, descs));
                match slot {
                    // 块内函数名：写帧入口 cell（闭包在创建时已捕获该 cell，
                    // 自递归经上值读到它；树对函数名同为晚绑定，同判）
                    Some(l) => {
                        self.emit(Ins::StoreLocal(l, r));
                    }
                    None => {
                        let g = self.global_slot(name);
                        if self.global_guard(g) {
                            self.free_to(r);
                            return;
                        }
                        self.emit(Ins::DefGlobal(g as u16, r));
                    }
                }
                self.free_to(r);
            }
            Stmt::Result(e, pos) => {
                self.emit_line(*pos);
                let r = self.reg_for(e);
                // 0.x 台账：返回前补收本函数内所有 try 处理器（跨帧残留会吞调用方错误）
                let d = self.cur().try_depth;
                for _ in 0..d {
                    self.emit(Ins::TryPop);
                }
                self.emit(Ins::Ret(r));
                self.free_to(r);
            }
            Stmt::Break(pos) => {
                self.emit_line(*pos);
                if self.cur().loops.is_empty() {
                    // 审计修复：孤儿 跳出 曾 unwrap panic——转运行时显式诊断（与 interp 同文）
                    self.emit_orphan_throw("跳出 不在循环内");
                } else {
                    // 跳出目标在循环外：循环体内新开的 try 必须全部收栈，
                    // 否则处理器残留到循环之后。循环外层的 try 深度不减。
                    let now = self.cur().try_depth;
                    let at_entry = self.cur().loops.last().unwrap().try_depth;
                    for _ in at_entry..now {
                        self.emit(Ins::TryPop);
                    }
                    let j = self.emit(Ins::Jump(0));
                    self.cur().loops.last_mut().unwrap().break_jumps.push(j);
                }
            }
            Stmt::Continue(pos) => {
                self.emit_line(*pos);
                if self.cur().loops.is_empty() {
                    self.emit_orphan_throw("继续 不在循环内");
                } else {
                    let now = self.cur().try_depth;
                    let at_entry = self.cur().loops.last().unwrap().try_depth;
                    for _ in at_entry..now {
                        self.emit(Ins::TryPop);
                    }
                    let j = self.emit(Ins::Jump(0));
                    self.cur().loops.last_mut().unwrap().continue_jumps.push(j);
                }
            }
            Stmt::If { arms, els, pos } => {
                self.emit_line(*pos);
                let mut out_jumps = vec![];
                for (cond, body) in arms {
                    let cr = self.reg_for(cond);
                    let j = self.emit(Ins::JumpIfFalse(cr, 0));
                    self.free_to(cr);
                    self.block(body);
                    out_jumps.push(self.emit(Ins::Jump(0)));
                    self.patch(j, self.here());
                }
                if let Some(b) = els {
                    self.block(b);
                }
                let end = self.here();
                for j in out_jumps {
                    self.patch(j, end);
                }
            }
            Stmt::While { cond, body, pos } => {
                self.emit_line(*pos);
                // D205 交错形片段化：预案先于一切（前导须活到出口收尾）
                let raw = clean_grow_target(self, body);
                let frame = raw.as_ref().map(|a| {
                    gate_frame_ok(self, a, expr_acc_danger(self, cond, a), body)
                }).unwrap_or(true);
                let plan = self.frag_maybe(raw.as_ref(), frame, body, &[cond], Some(cond));
                let (mut pro, mut epi, mut owned) = (None, None, None);
                if let Some((acc, name, nb)) = plan {
                    pro = Some(frag_prologue(&acc, &name, *pos));
                    epi = Some(frag_epilogue(&acc, &name, *pos));
                    owned = Some(nb);
                }
                if let Some(pr) = &pro {
                    self.stmt(pr);
                }
                let body_use: &[Stmt] = match &owned {
                    Some(v) => v,
                    None => body,
                };
                let start = self.here() as u32;
                let cr = self.reg_for(cond);
                let exit = self.emit(Ins::JumpIfFalse(cr, 0));
                self.free_to(cr);
                self.push_loop();
                // D204 体级微逃逸闸：自拼累加器集恰一＋体无存储位＋帧级复核
                // （全局 acc 须体/条件零调用；acc 被闭包捕获即拒）→ 循环域 grow 旗
                // D205 片段化循环不发 grow（改写体无拼接位；闸零扰动只在未片段化时走）
                self.loop_grow_acc = if owned.is_some() {
                    None
                } else if frame {
                    raw
                } else {
                    None
                };
                self.block(body_use);
                self.loop_grow_acc = None;
                let ctx = self.cur().loops.pop().unwrap();
                self.emit(Ins::Jump(start));
                self.patch(exit, self.here());
                if self.hot_active {
                    self.hot_active = false;
                    self.emit(Ins::HotReset);
                }
                let end = self.here();
                for j in ctx.break_jumps {
                    self.patch(j, end);
                }
                for j in ctx.continue_jumps {
                    self.patch(j, start as usize); // While 的继续 = 重判条件
                }
                if let Some(ep) = &epi {
                    self.stmt(ep);
                }
            }
            Stmt::LoopRange {
                var,
                from,
                to,
                body,
                pos,
            } => {
                self.emit_line(*pos);
                // D205 交错形片段化：预案先于起止求值与作用域快照（前导须活到收尾）
                let raw = clean_grow_target(self, body);
                let frame = raw
                    .as_ref()
                    .map(|a| gate_frame_ok(self, a, false, body))
                    .unwrap_or(true);
                let plan = self
                    .frag_maybe(raw.as_ref(), frame, body, &[from, to], None)
                    .filter(|(acc, _, _)| *acc != *var); // 循环变量每轮重绑——acc≠var 才可片段化
                let (mut pro, mut epi, mut owned) = (None, None, None);
                if let Some((acc, name, nb)) = plan {
                    pro = Some(frag_prologue(&acc, &name, *pos));
                    epi = Some(frag_epilogue(&acc, &name, *pos));
                    owned = Some(nb);
                }
                if let Some(pr) = &pro {
                    self.stmt(pr);
                }
                let body_use: &[Stmt] = match &owned {
                    Some(v) => v,
                    None => body,
                };
                let fr = self.reg_for(from);
                let tr = self.reg_for(to);
                self.emit(Ins::RangeChk(fr));
                self.emit(Ins::RangeChk(tr));
                let iv = self.new_reg();
                self.emit(Ins::Move(iv, fr));
                // 入口测试（from > to 时不进循环——D015；此后由 LoopStep 接管比界）
                let c = self.new_reg();
                self.emit(Ins::CmpLe(c, iv, tr));
                let exit = self.emit(Ins::JumpIfFalse(c, 0));
                self.free_to(c);
                // 绑定循环变量（槽位固定，每轮 LoopBindVar 换新绑定 → D032）
                // 作用域包裹：循环变量出体即不可见（D036）
                let sv_locals = self.cur().locals.len();
                let sv_nlocals = self.cur().nlocals;
                let slot = self.declare_local(var.clone());
                // v3a：循环体起点（直接绑 iv，省一搬一寄存器）
                let body_ip = self.here();
                self.emit(Ins::LoopBindVar(slot, iv));
                self.push_loop();
                // D204 体级微逃逸闸（环从——无逐轮条件；起止一次性求值）
                // D205 片段化循环不发 grow（改写体无拼接位）
                self.loop_grow_acc = if owned.is_some() {
                    None
                } else if frame {
                    raw
                } else {
                    None
                };
                self.block(body_use);
                self.loop_grow_acc = None;
                let ctx = self.cur().loops.pop().unwrap();
                // v3a 超指令：步进+比界+回体一步（continue 落此处——Q024 语义不变）
                let step_ip = self.here();
                let step_idx = self.emit(Ins::LoopStep {
                    i: iv,
                    limit: tr,
                    body: body_ip as u32,
                    exit: 0,
                });
                self.patch(exit, self.here());
                self.patch(step_idx, self.here()); // LoopStep 自身的越界出口
                if self.hot_active {
                    self.hot_active = false;
                    self.emit(Ins::HotReset); // D202：出口失效（跳出/自然出口同落此点）
                }
                let end = self.here();
                for j in ctx.break_jumps {
                    self.patch(j, end);
                }
                for j in ctx.continue_jumps {
                    self.patch(j, step_ip);
                }
                let cur = self.cur();
                cur.locals.truncate(sv_locals);
                cur.nlocals = sv_nlocals;
                self.free_to(fr.min(tr));
                if let Some(ep) = &epi {
                    self.stmt(ep);
                }
            }
            Stmt::LoopIn {
                var,
                seq,
                body,
                pos,
            } => {
                self.emit_line(*pos);
                // D205 交错形片段化：预案先于序列求值与作用域快照（前导须活到收尾）
                let raw = clean_grow_target(self, body);
                let frame = raw
                    .as_ref()
                    .map(|a| gate_frame_ok(self, a, false, body))
                    .unwrap_or(true);
                let plan = self
                    .frag_maybe(raw.as_ref(), frame, body, &[seq], None)
                    .filter(|(acc, _, _)| *acc != *var); // 循环变量每轮重绑——acc≠var 才可片段化
                let (mut pro, mut epi, mut owned) = (None, None, None);
                if let Some((acc, name, nb)) = plan {
                    pro = Some(frag_prologue(&acc, &name, *pos));
                    epi = Some(frag_epilogue(&acc, &name, *pos));
                    owned = Some(nb);
                }
                if let Some(pr) = &pro {
                    self.stmt(pr);
                }
                let body_use: &[Stmt] = match &owned {
                    Some(v) => v,
                    None => body,
                };
                let sr = self.reg_for(seq);
                let it = self.new_reg();
                let cur = self.new_reg();
                self.emit(Ins::IterNew(it, sr));
                let next_ip = self.here();
                let ok = self.new_reg();
                self.emit(Ins::IterNext(it, cur, ok));
                let exit = self.emit(Ins::JumpIfFalse(ok, 0));
                self.free_to(ok);
                // 作用域包裹：循环变量出体即不可见（D036）
                let sv_locals = self.cur().locals.len();
                let sv_nlocals = self.cur().nlocals;
                let slot = self.declare_local(var.clone());
                self.emit(Ins::LoopBindVar(slot, cur));
                self.push_loop();
                // D204 体级微逃逸闸（环于——序列入口快照，无逐轮条件）
                // D205 片段化循环不发 grow（改写体无拼接位）
                self.loop_grow_acc = if owned.is_some() {
                    None
                } else if frame {
                    raw
                } else {
                    None
                };
                self.block(body_use);
                self.loop_grow_acc = None;
                let ctx = self.cur().loops.pop().unwrap();
                self.emit(Ins::Jump(next_ip as u32));
                self.patch(exit, self.here());
                if self.hot_active {
                    self.hot_active = false;
                    self.emit(Ins::HotReset); // D202：出口失效
                }
                let end = self.here();
                for j in ctx.break_jumps {
                    self.patch(j, end);
                }
                // 于循环的继续 = 取下一元素
                for j in ctx.continue_jumps {
                    self.patch(j, next_ip);
                }
                let cur2 = self.cur();
                cur2.locals.truncate(sv_locals);
                cur2.nlocals = sv_nlocals;
                self.free_to(sr);
                if let Some(ep) = &epi {
                    self.stmt(ep);
                }
            }
            Stmt::Try {
                body,
                err_var,
                code_var,
                handler,
                pos,
            } => {
                self.emit_line(*pos);
                let catch = self.emit(Ins::TryPush(0));
                self.cur().try_depth += 1;
                self.block(body);
                self.cur().try_depth -= 1;
                self.emit(Ins::TryPop);
                let skip = self.emit(Ins::Jump(0));
                self.patch(catch, self.here());
                // 0.x 台账：错误变量只属于 接住 处理体（D023 的作用域形）。
                // 旧实现声明在函数作用域，try 之后仍可见（n06：接住后仍能读 e）。
                let sv_locals = self.cur().locals.len();
                let sv_nlocals = self.cur().nlocals;
                let slot = self.declare_local(err_var.clone());
                let vr = self.new_reg();
                self.emit(Ins::ErrLoad(vr));
                self.emit(Ins::LoopBindVar(slot, vr)); // 复用：建新 cell 绑定错误变量
                self.free_to(vr);
                // D107 双形态：接住 (e, 码)——码 绑定为稳定 slug 文字（ErrCodeLoad）
                if let Some(cv) = code_var {
                    let slot2 = self.declare_local(cv.clone());
                    let vr2 = self.new_reg();
                    self.emit(Ins::ErrCodeLoad(vr2));
                    self.emit(Ins::LoopBindVar(slot2, vr2));
                    self.free_to(vr2);
                }
                self.block(handler);
                let cur = self.cur();
                cur.locals.truncate(sv_locals);
                cur.nlocals = sv_nlocals;
                self.patch(skip, self.here());
            }
            Stmt::ErrThrow(e, pos) => {
                self.emit_line(*pos);
                let r = self.reg_for(e);
                self.emit(Ins::Throw(r));
                self.free_to(r);
            }
        }
    }

    /// 孤儿 跳出/继续 的运行时诊断（单 Lit BuildStr + ThrowDiag——VM/原生同 die 形）。
    /// D107：内部诊断走 ThrowDiag（码随指令——classify 按消息定）；Throw 专指用户 错：
    fn emit_orphan_throw(&mut self, msg: &str) {
        let r = self.new_reg();
        self.emit(Ins::BuildStr(r, vec![StrSlot::Lit(msg.to_string())]));
        let code = crate::errcode::classify(msg);
        self.emit(Ins::ThrowDiag(r, code));
        self.free_to(r);
    }

    fn compile_place(&mut self, p: &Place) -> (u16, u16) {
        match p {
            Place::Var(_) => unreachable!("AssignIdx 至少一级下标"),
            Place::Index(base, idx) => {
                let base_r = match base.as_ref() {
                    Place::Var(n) => {
                        let r = self.new_reg();
                        match self.resolve(n) {
                            Some(Sym::Local(l)) => {
                                self.emit(Ins::LoadLocal(r, l));
                            }
                            Some(Sym::Upval(u)) => {
                                self.emit(Ins::LoadUpval(r, u));
                            }
                            None => {
                                let g = self.global_slot(n);
                                if g > 65535 {
                                    self.emit_orphan_throw("全局名超出上限 65535");
                                    return (r, r);
                                }
                                self.emit(Ins::LoadGlobal(r, g as u16));
                            }
                        }
                        r
                    }
                    Place::Index(..) => {
                        // 链式：先算里层 place 的容器值
                        let (bt, bk) = self.compile_place(base);
                        let r = self.new_reg();
                        self.emit(Ins::IndexGet(r, bt, bk));
                        self.free_to(bt.min(bk));
                        r
                    }
                };
                let kr = self.reg_for(idx);
                (base_r, kr)
            }
        }
    }

    fn compile_fn(
        &mut self,
        params: &[Param],
        body: &[Stmt],
        name: Option<String>,
    ) -> (usize, Vec<UpvalDesc>) {
        let pid = self.protos.len();
        self.protos.push(Proto::empty()); // 占位：嵌套函数不再撞号
        let fcur = Cur {
            depth: 1,
            nparams: params.len() as u16,
            param_vis: u16::MAX,
            ..Default::default()
        }; // 函数体即块：体内 名 → 局部
        self.frames.push(fcur);
        // D321：每帧状态成对保存恢复（D319 ②）。宿主此前只赋值不还原，
        // 嵌套函数编完后外层 captured/loop_grow_acc/hot_active 见内层值；
        // 镜像 编译器.tsnow 同疣。新增每帧字段必须在此登记。
        let saved_captured = std::mem::take(&mut self.captured);
        let saved_loop_grow = self.loop_grow_acc.take();
        let saved_hot = self.hot_active;
        self.hot_active = false;
        self.captured = scan_captured(body); // D204：本帧闭包捕获名集（保守超集）
        for p in params {
            self.declare_local(p.name.clone());
            self.cur().nregs += 1; // 参数占寄存器 0..n
        }
        // D092（D070 补完）：函数体即块——体内 `函数` 名同样块级预扫
        // （此前只落 block()，函数体内兄弟后向引用 LoadGlobal 而树端 fn_names
        // 可见——三端两派；Rust item 同规下函数体内亦顺序无关）
        self.predeclare_fns(body);
        let nparams = params.len() as u16;
        // 缺省参数：先编译为缺位代码块（DefaultRet 收尾），body 另起
        let mut default_ips: Vec<Option<u32>> = vec![];
        // 先声明所有参数（body 里可见），default 块在 body 前面、body_ip 之后由 VM 按需跳转
        // 布局：[default 块 0..n] [body] —— default_ips[i] = 块入口
        let mut block_jumps: Vec<(usize, usize)> = vec![]; // (Jump 下标, 参数序号 i)
        for (i, p) in params.iter().enumerate() {
            match &p.default {
                Some(d) => {
                    let ip = self.here();
                    // D182：缺省块求值时，只有前参（序号 < i）已绑定——后参不可见，
                    // 名字回落定义域（与树端 call_closure 的逐个绑定同序）。
                    self.cur().param_vis = i as u16;
                    let r = self.reg_for(d);
                    self.cur().param_vis = u16::MAX;
                    self.emit(Ins::StoreLocal(i as u16, r));
                    // 块终止符：目标后补——链到下一个带缺省的参数块（位置序）或 body。
                    // 实参左对齐 ⇒ 缺失参数恒为尾部连续段，从首缺块入链逐块下传至 body；
                    // 含 Call 的块由执行方主循环挂起/恢复（终止符必须真跳转，不再无意义）
                    let j = self.emit(Ins::Jump(0));
                    block_jumps.push((j, i));
                    self.free_to(r);
                    default_ips.push(Some(ip as u32));
                }
                None => default_ips.push(None),
            }
        }
        let body_ip = self.here() as u32;
        for (j, i) in block_jumps {
            let next = default_ips[i + 1..]
                .iter()
                .flatten()
                .next()
                .copied()
                .unwrap_or(body_ip);
            self.patch(j, next as usize);
        }
        self.stmts(body);
        let nr = self.cur().nregs;
        self.emit(Ins::LoadNull(nr));
        self.emit(Ins::Ret(nr)); // 无 结果 → 空（D037）
        let cur = self.frames.pop().unwrap();
        // D321：嵌套函数返回，外层每帧状态复位（与入口保存成对）。
        self.captured = saved_captured;
        self.loop_grow_acc = saved_loop_grow;
        self.hot_active = saved_hot;
        let descs = cur.upvals.clone();
        let param_names: Vec<String> = params.iter().map(|p| p.name.clone()).collect();
        let nlocals = cur.nlocals_max;
        self.protos[pid] = Proto {
            // 原位覆盖占位（push 会让 pid 错位）
            uses_cells: uses_cells(&cur.ins),
            ins: cur.ins,
            consts: cur.consts,
            nregs: cur.nregs.max(1),
            nparams,
            nlocals: nlocals.max(nparams),
            param_names,
            default_ips,
            body_ip,
            name,
        };
        (pid, descs)
    }

    /// D113：流式入槽——元素/实参直落连续块固定槽，省双发寄存器（free_to 为
    /// 水标记空操作，nregs=全程分配总数；双发曾使数组 2n/字典 4n/实参 2k，
    /// 32,767 元素即触栏——与树端 [32767,65535] 交叠窗同源）。简单臂
    /// （常量/布尔/空/名字装载）直写 slot；复杂臂临时求值后 Move（槽区在
    /// 预留块下方，临时区恒在其上，绝不互踩）。
    fn reg_for_into(&mut self, e: &Expr, slot: u16) {
        match e {
            Expr::Int(n) => {
                let c = self.add_const(Const::Int(n.clone()));
                if c > 65535 {
                    self.emit_orphan_throw("常量池超出上限 65535");
                    return;
                }
                self.emit(Ins::LoadConst(slot, c as u16));
            }
            Expr::Float(f) => {
                let c = self.add_const(Const::Float(*f));
                if c > 65535 {
                    self.emit_orphan_throw("常量池超出上限 65535");
                    return;
                }
                self.emit(Ins::LoadConst(slot, c as u16));
            }
            Expr::Bool(b) => {
                self.emit(Ins::LoadBool(slot, *b));
            }
            Expr::Null => {
                self.emit(Ins::LoadNull(slot));
            }
            Expr::Str(parts) => {
                let slots = self.str_parts(parts);
                self.emit(Ins::BuildStr(slot, slots));
            }
            Expr::Ident(n) => match self.resolve(n) {
                Some(Sym::Local(l)) => {
                    self.emit(Ins::LoadLocal(slot, l));
                }
                Some(Sym::Upval(u)) => {
                    self.emit(Ins::LoadUpval(slot, u));
                }
                None if !self.globals.contains_key(n)
                    && !self.ever_defined.contains(n)
                    && crate::builtins::canonical(n).is_some() =>
                {
                    let cn = crate::builtins::canonical(n).unwrap();
                    self.emit(Ins::LoadBuiltin(slot, cn.to_string()));
                }
                None => {
                    let g = self.global_slot(n);
                    if g > 65535 {
                        self.emit_orphan_throw("全局名超出上限 65535");
                        return;
                    }
                    self.emit(Ins::LoadGlobal(slot, g as u16));
                }
            },
            _ => {
                let r = self.reg_for(e);
                self.emit(Ins::Move(slot, r));
            }
        }
    }

    /// D113：预留 n 个连续槽（容器元素/键值、调用实参的直落区）。
    /// 返回起始槽；`start+n` 已无余量给结果槽时显式停（u16 回绕会让直落写穿低区）。
    fn reserve_block(&mut self, n: usize) -> Option<u16> {
        let start = self.cur().nregs as usize;
        // 结果槽 dst 在块尾再占一格：末槽号须 ≤65534
        if start + n >= 65535 {
            self.emit_orphan_throw("寄存器超出上限 65535（程序过长）");
            return None;
        }
        for _ in 0..n {
            self.new_reg();
        }
        Some(start as u16)
    }

    fn reg_for(&mut self, e: &Expr) -> u16 {
        match e {
            Expr::Int(n) => {
                let c = self.add_const(Const::Int(n.clone()));
                let r = self.new_reg();
                if c > 65535 {
                    // 0.x 台账（审计 S1）：常量序号 > 65535 曾静默回绕——显式停
                    self.emit_orphan_throw("常量池超出上限 65535");
                    return r;
                }
                self.emit(Ins::LoadConst(r, c as u16));
                r
            }
            Expr::Float(f) => {
                let c = self.add_const(Const::Float(*f));
                let r = self.new_reg();
                if c > 65535 {
                    self.emit_orphan_throw("常量池超出上限 65535");
                    return r;
                }
                self.emit(Ins::LoadConst(r, c as u16));
                r
            }
            Expr::Bool(b) => {
                let r = self.new_reg();
                self.emit(Ins::LoadBool(r, *b));
                r
            }
            Expr::Null => {
                let r = self.new_reg();
                self.emit(Ins::LoadNull(r));
                r
            }
            Expr::Str(parts) => self.compile_str(parts),
            Expr::Ident(n) => {
                let r = self.new_reg();
                match self.resolve(n) {
                    Some(Sym::Local(l)) => {
                        self.emit(Ins::LoadLocal(r, l));
                    }
                    Some(Sym::Upval(u)) => {
                        self.emit(Ins::LoadUpval(r, u));
                    }
                    // 审计修复：已注册全局槽的同名名字不得被内置短路（用户函数遮蔽
                    // 内置曾只在树后端生效——VM 编译期 LoadBuiltin 恒胜）
                    // 0.x 台账清偿（2026-11-01）：顶层预扫集内名字（文件某处有顶层
                    // 定义——含前向）同样不得短路——LoadGlobal 运行期解析
                    None if !self.globals.contains_key(n)
                        && !self.ever_defined.contains(n)
                        && crate::builtins::canonical(n).is_some() =>
                    {
                        // 内置：仅当不是被用户遮蔽的全局名（用户定义优先）；
                        // 名字经 canonical 规范化——英文别名与中文名同票（双后端一致性修复）
                        let cn = crate::builtins::canonical(n).unwrap();
                        self.emit(Ins::LoadBuiltin(r, cn.to_string()));
                    }
                    None => {
                        let g = self.global_slot(n);
                        if g > 65535 {
                            self.emit_orphan_throw("全局名超出上限 65535");
                            return r;
                        }
                        self.emit(Ins::LoadGlobal(r, g as u16));
                    }
                }
                r
            }
            Expr::UnaryNeg(a) => {
                let ar = self.reg_for(a);
                let r = self.new_reg();
                self.emit(Ins::Neg(r, ar));
                self.free_to(ar);
                r
            }
            Expr::UnaryNot(a) => {
                let ar = self.reg_for(a);
                let r = self.new_reg();
                self.emit(Ins::Not(r, ar));
                self.free_to(ar);
                r
            }
            Expr::BitNot(a) => {
                // D229：位反符号直落内置臂（LoadBuiltin 规范名直发——符号恒为
                // 运算符不经用户遮蔽；语义＝位反 逐字同——镜像编译器 同形）
                let cr = self.new_reg();
                self.emit(Ins::LoadBuiltin(cr, "位反".into()));
                let Some(start) = self.reserve_block(1) else {
                    return 0;
                };
                self.reg_for_into(a, start);
                let r = self.new_reg();
                self.emit(Ins::Call(r, cr, start, 1));
                r
            }
            Expr::Binary(op, a, b) => match op {
                // 且/或：操作数严格布尔（D025），结果恒为 Bool → 短路即取值
                // 严查补严（2026-10-28）：右操作数同样过 JumpIfFalse/True 布尔闸——
                // 曾只查左值，「真 且 1」在 VM/原生得 1 而树 die（三端分裂；左值
                // 短路序不变——闸插在右值求值之后）
                BinOp::And => {
                    let ar = self.reg_for(a);
                    let jf = self.emit(Ins::JumpIfFalse(ar, 0));
                    self.free_to(ar);
                    let br = self.reg_for(b);
                    let jf2 = self.emit(Ins::JumpIfFalse(br, 0));
                    self.free_to(br);
                    let r = self.new_reg();
                    self.emit(Ins::Move(r, br));
                    let end = self.emit(Ins::Jump(0));
                    self.patch(jf, self.here());
                    self.patch(jf2, self.here());
                    self.emit(Ins::LoadBool(r, false));
                    self.patch(end, self.here());
                    r
                }
                BinOp::Or => {
                    let ar = self.reg_for(a);
                    let jt = self.emit(Ins::JumpIfTrue(ar, 0));
                    self.free_to(ar);
                    let br = self.reg_for(b);
                    let jt2 = self.emit(Ins::JumpIfTrue(br, 0));
                    self.free_to(br);
                    let r = self.new_reg();
                    self.emit(Ins::Move(r, br));
                    let end = self.emit(Ins::Jump(0));
                    self.patch(jt, self.here());
                    self.patch(jt2, self.here());
                    self.emit(Ins::LoadBool(r, true));
                    self.patch(end, self.here());
                    r
                }
                BinOp::BitAnd | BinOp::BitOr | BinOp::Shl | BinOp::Shr => {
                    // D229：位符号直落内置臂（LoadBuiltin 规范名直发——符号恒为
                    // 运算符不经用户遮蔽；语义＝对应内置逐字同——镜像编译器同形；
                    // 指令序＝未遮蔽内置调用逐字同——零新指令零新 slug）
                    let name = match op {
                        BinOp::BitAnd => "位与",
                        BinOp::BitOr => "位或",
                        BinOp::Shl => "左移",
                        _ => "右移",
                    };
                    let cr = self.new_reg();
                    self.emit(Ins::LoadBuiltin(cr, name.into()));
                    let Some(start) = self.reserve_block(2) else {
                        return 0;
                    };
                    self.reg_for_into(a, start);
                    self.reg_for_into(b, start + 1);
                    let r = self.new_reg();
                    self.emit(Ins::Call(r, cr, start, 2));
                    r
                }
                _ => {
                    let ar = self.reg_for(a);
                    let br = self.reg_for(b);
                    let r = self.new_reg();
                    self.emit(bin_ins(*op, r, ar, br));
                    let base = ar.min(br);
                    self.free_to(base);
                    r
                }
            },
            Expr::Compare { first, chain } => {
                // D098：链式比较短路求值（Python 官方语义「z is not evaluated at
                // all when x < y is found to be false」；对齐树端 interp）——
                // 曾全操作数预求值，后续操作数含副作用时与树端行为分裂。
                let mut prev = self.reg_for(first);
                let mut pushed = vec![prev];
                let out = self.new_reg();
                let mut fails = vec![];
                for (op, rhs_e) in chain {
                    let rhs = self.reg_for(rhs_e);
                    pushed.push(rhs);
                    let c = self.new_reg();
                    self.emit(cmp_ins(*op, c, prev, rhs));
                    fails.push(self.emit(Ins::JumpIfFalse(c, 0)));
                    self.free_to(c);
                    prev = rhs;
                }
                self.emit(Ins::LoadBool(out, true));
                let end = self.emit(Ins::Jump(0));
                let fail_ip = self.here();
                self.emit(Ins::LoadBool(out, false));
                // fail 块是代码末尾，无后续跳转（死占位 Jump(0) 会跳回程序开头造成死循环）
                for j in fails {
                    self.patch(j, fail_ip);
                }
                self.patch(end, self.here());
                let base = pushed.iter().min().unwrap();
                let base_all = (*base).min(out);
                self.free_to(base_all);
                out
            }
            Expr::ArrayLit(items, _line) => {
                // 0.x 台账（审计 S1）：元素数 > 65535 曾静默回绕（长度变 0、exit 0）——
                // 按 D042 显式停：先于元素求值发 Throw
                if items.len() > 65535 {
                    self.emit_orphan_throw("数组元素个数超出上限 65535");
                    return self.new_reg();
                }
                // D113：流式——先备 n 连续槽，元素左→右各直落己槽（2n→n+临时）
                let Some(start) = self.reserve_block(items.len()) else {
                    return 0;
                };
                for (i, it) in items.iter().enumerate() {
                    let slot = start + i as u16;
                    self.reg_for_into(it, slot);
                }
                let count = items.len() as u16;
                let dst = self.new_reg();
                self.emit(Ins::BuildArr(dst, start, count));
                dst
            }
            Expr::DictLit(pairs, _line) => {
                // 0.x 台账：同上——键值对数 > 65535 显式停
                if pairs.len() > 65535 {
                    self.emit_orphan_throw("字典键值对个数超出上限 65535");
                    return self.new_reg();
                }
                // D113：流式——2n 槽，键/值交替各落己槽（4n→2n+临时）
                let Some(start) = self.reserve_block(pairs.len() * 2) else {
                    return 0;
                };
                for (i, (k, v)) in pairs.iter().enumerate() {
                    self.reg_for_into(k, start + (i * 2) as u16);
                    self.reg_for_into(v, start + (i * 2 + 1) as u16);
                }
                let count = pairs.len() as u16;
                let dst = self.new_reg();
                self.emit(Ins::BuildDict(dst, start, count));
                dst
            }
            Expr::Index(t, i, _line) => {
                let tr = self.reg_for(t);
                let ir = self.reg_for(i);
                let r = self.new_reg();
                self.emit(Ins::IndexGet(r, tr, ir));
                self.free_to(tr.min(ir));
                r
            }
            Expr::Call(callee, args, _line) => {
                let cr = self.reg_for(callee);
                // D113：流式——k 槽各落己槽，求值序仍左→右（2k→k+临时）
                let Some(start) = self.reserve_block(args.len()) else {
                    return 0;
                };
                for (i, a) in args.iter().enumerate() {
                    let slot = start + i as u16;
                    self.reg_for_into(a, slot);
                }
                let dst = self.new_reg();
                self.emit(Ins::Call(dst, cr, start, args.len() as u16));
                dst
            }
            Expr::FnLit(params, body, _line) => {
                let (pid, descs) = self.compile_fn(params, body, None);
                let r = self.new_reg();
                self.emit(Ins::Closure(r, pid as u16, descs));
                r
            }
        }
    }

    fn compile_str(&mut self, parts: &[StrPartE]) -> u16 {
        let slots = self.str_parts(parts);
        let r = self.new_reg();
        self.emit(Ins::BuildStr(r, slots));
        r
    }

    /// D113：串 parts 编译（槽引用可指向临时寄存器）——与发射分离，
    /// 供 reg_for_into 直落指定槽（字面量串键免双发）。
    fn str_parts(&mut self, parts: &[StrPartE]) -> Vec<StrSlot> {
        let mut slots: Vec<StrSlot> = vec![];
        for p in parts {
            match p {
                StrPartE::Lit(l) => slots.push(StrSlot::Lit(l.clone())),
                StrPartE::Slot(e) => {
                    let r = self.reg_for(e);
                    slots.push(StrSlot::Reg(r));
                }
            }
        }
        slots
    }
}

#[derive(Debug, Clone, Copy)]
enum Sym {
    Local(u16),
    Upval(u16),
}

fn bin_ins(op: BinOp, r: u16, a: u16, b: u16) -> Ins {
    match op {
        BinOp::Add => Ins::Add(r, a, b),
        BinOp::Sub => Ins::Sub(r, a, b),
        BinOp::Mul => Ins::Mul(r, a, b),
        BinOp::Div => Ins::Div(r, a, b),
        BinOp::IntDiv => Ins::IntDiv(r, a, b),
        BinOp::Mod => Ins::Mod(r, a, b),
        BinOp::Pow => Ins::Pow(r, a, b),
        BinOp::And | BinOp::Or => unreachable!(),
        BinOp::BitAnd | BinOp::BitOr | BinOp::Shl | BinOp::Shr => {
            // D229：位符号在编译层直落内置臂（LoadBuiltin+Call）——不经 bin_ins
            unreachable!("位符号不经 bin_ins——编译层已拦截直落内置臂")
        }
    }
}

fn cmp_ins(op: CmpOp, r: u16, a: u16, b: u16) -> Ins {
    match op {
        CmpOp::Eq => Ins::CmpEq(r, a, b),
        CmpOp::Ne => Ins::CmpNe(r, a, b),
        CmpOp::Lt => Ins::CmpLt(r, a, b),
        CmpOp::Le => Ins::CmpLe(r, a, b),
        CmpOp::Gt => Ins::CmpGt(r, a, b),
        CmpOp::Ge => Ins::CmpGe(r, a, b),
    }
}
