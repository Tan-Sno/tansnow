use crate::ast::BinOp;
use crate::builtins;
use crate::bytecode::{Const, FnProto, FuseDst, FuseSrc, Ins, StrSlot, UpvalDesc};
use crate::diag::{Diag, Res};
use crate::ops;
use crate::value::{fmt_top, type_name, DictInner, Value};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

type Cell = Rc<RefCell<Value>>;

/// 帧局部量存储：捕获帧用 cell（闭包按引用捕获），非捕获帧平铺直访（dispatch 优化）
enum Locals {
    Cells(Vec<Cell>),
    Flat(Vec<Value>),
}

struct Frame {
    proto_id: usize,
    ip: usize,
    regs: Vec<Value>,
    locals: Locals,
    upvals: Vec<Cell>,
    ret_dst: Option<u16>, // 返回到调用者的寄存器
    /// 迭代器表（本帧私有——寄存器号 → 迭代器）。曾为 Vm 级全局表：
    /// 跨帧同号互踩、外层迭代被内层覆写而静默少跑（审计实锤 t1d）
    iters: HashMap<u16, IterState>,
    /// 当前行（D125：随帧走——被调函数的 Line 不得污染调用方。曾为 Vm 级
    /// 全局游标：调用返回后语句中段的 die 报成被调函数体末行——fuzz 实锤
    /// seed 3349；D064「错误发生语句的物理行」的帧级兑现）
    cur_line: usize,
    /// 当前列（D212 per-op 锚流：语句起列随帧走——caret 语句跨度的起列源；
    /// 0＝未供（空帧/池化复位前）。止列不存——由下一锚推出（PEP 657 同款省法）
    cur_col: usize,
}

enum IterState {
    Arr(std::vec::IntoIter<Value>),
    Str(std::vec::IntoIter<Value>),
    Keys(std::vec::IntoIter<Value>),
}

struct TryEntry {
    catch_ip: usize,
    frames_len: usize,
}

pub struct Vm {
    frames: Vec<Frame>,
    /// 帧池（v3c）：Ret 归还、Call 复用——调用密集场景免每帧双 Vec 分配；
    /// 深度上界即递归护栏 2000，池容量天然有界
    frame_pool: Vec<Frame>,
    globals: Vec<Option<Value>>,
    out: Vec<String>,
    try_stack: Vec<TryEntry>,
    pending_err: Option<String>,
    /// D107：与 pending_err 同落同取的稳定错误码 slug（unwind 落、ErrCodeLoad 取）
    pending_code: Option<&'static str>,
    steps: u64, // 燃料计：任何死循环都会干净报错而非吃光内存（2026-10-24 事故护栏）
}

/// 燃料上限（与 `interp::STEP_LIMIT` 同值——两端同限由围栏机器核）
pub const STEP_LIMIT: u64 = 2_000_000_000;

pub fn run(prog: &FnProto, out: &mut Vec<String>) -> Res<()> {
    let mut vm = Vm {
        frames: vec![],
        frame_pool: vec![],
        globals: vec![None; prog.globals.len()],
        out: std::mem::take(out),
        try_stack: vec![],
        pending_err: None,
        pending_code: None,
        steps: 0,
    };
    let mut r = vm.exec(prog, 0);
    // D208 调用栈（数据面）：未捕 die 时帧栈完好（unwind 只在捕获面回滚）——
    // 内→外全帧直映；die 帧行＝cur_line（＝die 行，D125 帧级行）；主 pid0→主；
    // 匿名（FnLit 无名 proto）→匿名。呈现面消费（render 调用栈块）；Display 零染。
    if let Err(d) = &mut r {
        d.trace = vm
            .frames
            .iter()
            .rev()
            .map(|f| {
                let name = if f.proto_id == 0 {
                    "主".to_string()
                } else {
                    prog.protos[f.proto_id]
                        .name
                        .clone()
                        .unwrap_or_else(|| "匿名".to_string())
                };
                (name, f.cur_line)
            })
            .collect();
    }
    *out = vm.out;
    r
}

impl Vm {
    fn exec(&mut self, prog: &FnProto, main_pid: usize) -> Res<()> {
        let main = self.mk_frame(prog, main_pid, &[], None, 0, 0)?;
        self.frames.push(main);
        self.run_until(prog, 0)
    }

    /// D108b：跑 dispatch 直到帧栈回落到 base。exec 传 0（跑完整个程序）；
    /// 内置回调（排序键形）传压帧前深度——子帧 Ret 后即返回。
    /// 错误分流：catch 在 base **之上**（子调用内部）才就地 unwind；
    /// 跨过 base 的错误回滚帧栈并冒泡给调用方（由其 try 或上层处理）。
    fn run_until(&mut self, prog: &FnProto, base: usize) -> Res<()> {
        loop {
            if self.frames.len() <= base {
                return Ok(());
            }
            self.steps += 1;
            if self.steps > STEP_LIMIT {
                // D119：行号取当前行（曾硬编码 0）；D125：当前行随帧走
                let ln = self.frames.last().map(|f| f.cur_line).unwrap_or(0);
                let mut d = Diag::run(ln, "程序步数超限（可能死循环）");
                self.stamp_span(prog, self.frames.len().saturating_sub(1), &mut d);
                return Err(d);
            }
            let fid = self.frames.len() - 1;
            let ip = self.frames[fid].ip;
            // dispatch 优化（2026-10-25）：按引用取指令，零克隆执行——
            // Ins 借自 prog（与 self 无别名），主循环不再每步深拷贝胖枚举
            let ins = prog.protos[self.frames[fid].proto_id].ins.get(ip);
            let ins = match ins {
                Some(i) => i,
                None => {
                    // 函数体走完 → 空（D037）
                    let f = self.frames.pop().unwrap();
                    self.ret_to(prog, f.ret_dst, Value::Null);
                    self.frame_pool.push(f); // v3c：归还帧池
                    continue;
                }
            };
            self.frames[fid].ip += 1;
            match self.step(prog, fid, ins) {
                Ok(true) => {}  // 继续
                Ok(false) => {} // Ret 已处理
                Err(mut d) => {
                    // D212：per-op 锚落诊断（unwind 前——当前帧仍携 (行,列)）。
                    // 止列＝下一锚推出（同行取下锚列、异行/无锚→None＝行尾）；
                    // 被捕路径字段即弃——接住 零染（D093 冻结面不变）
                    self.stamp_span(prog, fid, &mut d);
                    match self.try_stack.last() {
                    Some(te) if te.frames_len > base && te.frames_len <= self.frames.len() => {
                        self.unwind(prog, d)?;
                    }
                    _ if base > 0 => {
                        // D212：跨 base 传播不再截帧——截帧归捕获面（unwind 按
                        // te.frames_len 重截）与 run() 的 trace 构建（D208 律：
                        // 未捕 die 帧栈须完好）。invoke_sync 的回调 die 曾在此
                        // 丢回调帧（差分 fuzz 实锤——原生走链照真栈记帧、树面
                        // calls 链同真，VM 独缺＝旧伤反转）
                        return Err(d);
                    }
                    _ => self.unwind(prog, d)?,
                    }
                },
            }
        }
    }

    /// D212：per-op 锚落诊断——col=当前帧语句起列；col_end=下一锚推出（探勘
    /// 当前 proto 的 ins 流，首个 Line 锚同行取其列，异行/无锚→None＝行尾）。
    /// 步数超限等 run_until 直造 Err 同走此路（先 stamp 后返回）。
    fn stamp_span(&self, prog: &FnProto, fid: usize, d: &mut Diag) {
        let f = match self.frames.get(fid) {
            Some(f) => f,
            None => return,
        };
        if f.cur_col == 0 || d.col.is_some() {
            return; // 未供列/已落锚（编译面等）——不覆写
        }
        d.col = Some(f.cur_col);
        let ins2 = &prog.protos[f.proto_id].ins;
        for x in ins2.get(f.ip..).unwrap_or(&[]) {
            if let Ins::Line(l2, c2) = x {
                if *l2 as usize == f.cur_line {
                    d.col_end = Some(*c2 as usize);
                }
                break;
            }
        }
    }

    /// D108b：同步调用一个可调用值并取回结果（内置体内回调用）。
    /// 帧池/闭包上值/默认参数与原 Call 路径同规；返回值经调用方帧的临时寄存器回收。
    fn invoke_sync(
        &mut self,
        prog: &FnProto,
        f: &Value,
        args: Vec<Value>,
        line: usize,
        col: usize,
    ) -> Res<Value> {
        match f {
            // 内置作键（D075 一等值）：不再注入回调，避免无限递归的第二层
            Value::Builtin(name) => builtins::call(name, args, line),
            Value::ByteFn(c) => {
                if self.frames.len() > 2000 {
                    // D182：与 Ins::Call 护栏同形（树/原生亦同）——层数取真实栈深、
                    // 带顶层名；曾硬编码「栈 2000 层」且缺顶层名，与另两端分裂。
                    let top = prog.protos[self.frames.last().unwrap().proto_id]
                        .name
                        .clone()
                        .unwrap_or_else(|| "?".into());
                    return Err(Diag::run(
                        line,
                        format!("递归过深（栈 {} 层，顶层 {}）", self.frames.len(), top),
                    ));
                }
                let base = self.frames.len();
                let tmp = match self.frames.last_mut() {
                    Some(caller) => {
                        let t = caller.regs.len() as u16;
                        caller.regs.push(Value::Null); // 返回值槽（Ret 写 ret_dst）
                        t
                    }
                    None => return Err(Diag::run(line, "无法回调：没有调用帧")),
                };
                let mut fr = self.mk_frame(prog, c.proto_id, &args, Some(tmp), line, col)?;
                fr.upvals = c.upvals.clone();
                self.frames.push(fr);
                self.fill_defaults(prog, c.proto_id, args.len(), line)?;
                if let Err(d) = self.run_until(prog, base) {
                    if let Some(caller) = self.frames.get_mut(base.saturating_sub(1)) {
                        caller.regs.truncate(tmp as usize);
                    }
                    return Err(d);
                }
                let v = self.frames[base - 1].regs[tmp as usize].clone();
                self.frames[base - 1].regs.truncate(tmp as usize);
                Ok(v)
            }
            v => Err(Diag::run(
                line,
                format!("只能调用函数，得到 {}", type_name(v)),
            )),
        }
    }

    fn ret_to(&mut self, _prog: &FnProto, dst: Option<u16>, v: Value) {
        if let (Some(dst), Some(f)) = (dst, self.frames.last_mut()) {
            f.regs[dst as usize] = v;
        }
    }

    fn unwind(&mut self, prog: &FnProto, d: Diag) -> Res<()> {
        // 有 尝试 且错误发生在这帧内 → 接住
        match self.try_stack.last() {
            Some(te) if te.frames_len <= self.frames.len() => {
                let te = self.try_stack.pop().unwrap();
                self.frames.truncate(te.frames_len);
                self.pending_err = Some(d.msg);
                self.pending_code = Some(d.code); // D107：码随错误落槽
                if let Some(f) = self.frames.last_mut() {
                    f.ip = te.catch_ip;
                }
                Ok(())
            }
            _ => {
                let _ = prog;
                Err(d)
            }
        }
    }

    fn mk_frame(
        &mut self,
        prog: &FnProto,
        pid: usize,
        args: &[Value],
        ret_dst: Option<u16>,
        line: usize,
        col: usize,
    ) -> Res<Frame> {
        let p = &prog.protos[pid];
        if args.len() > p.nparams as usize {
            // D064：行号随调用语句（D125：调用方帧的当前行——参数过多发生在
            // 压帧前，属调用方语句）
            return Err(Diag::run(
                line,
                format!("参数过多（需要 {} 个）", p.nparams),
            ));
        }
        // v3c 帧池化：优先复用归还帧（regs/Flat 局部缓冲免分配）
        let mut f = self.frame_pool.pop().unwrap_or_else(|| Frame {
            proto_id: 0,
            ip: 0,
            regs: Vec::new(),
            locals: Locals::Flat(Vec::new()),
            upvals: Vec::new(),
            ret_dst: None,
            iters: HashMap::new(),
            cur_line: 0,
            cur_col: 0,
        });
        f.proto_id = pid;
        f.iters.clear(); // 池化复用：上一次调用的迭代器不得跨调用存活
        f.cur_line = line; // D125：新帧自调用语句行起步（帧体首条 Line 随即接管）
        f.cur_col = col; // D212：语句起列同律起步（帧体首条 Line(行,列) 随即接管）
        f.ip = p.body_ip as usize;
        f.regs.clear();
        f.regs.resize(p.nregs as usize + 8, Value::Null);
        if p.uses_cells {
            // Cells 必须全新 Rc（闭包别名安全）；旧 cell 随替换丢弃，持有者各存其引用
            let mut ls: Vec<Cell> = (0..p.nparams)
                .map(|i| {
                    Rc::new(RefCell::new(
                        args.get(i as usize).cloned().unwrap_or(Value::Null),
                    ))
                })
                .collect();
            while (ls.len() as u16) < p.nlocals {
                ls.push(Rc::new(RefCell::new(Value::Null)));
            }
            f.locals = Locals::Cells(ls);
        } else {
            // Flat 复用缓冲（池中若为 Cells 形则重建）
            let mut ls = match std::mem::replace(&mut f.locals, Locals::Flat(Vec::new())) {
                Locals::Flat(v) => v,
                Locals::Cells(_) => Vec::new(),
            };
            ls.clear();
            for i in 0..p.nparams as usize {
                ls.push(args.get(i).cloned().unwrap_or(Value::Null));
            }
            while (ls.len() as u16) < p.nlocals {
                ls.push(Value::Null);
            }
            f.locals = Locals::Flat(ls);
        }
        f.upvals.clear();
        f.ret_dst = ret_dst;
        Ok(f)
    }

    fn fill_defaults(&mut self, prog: &FnProto, pid: usize, argc: usize, line: usize) -> Res<()> {
        let p = &prog.protos[pid];
        if argc >= p.nparams as usize {
            return Ok(());
        }
        for (i, d) in p.default_ips.iter().enumerate().skip(argc) {
            if d.is_none() {
                let pname = prog.protos[pid]
                    .param_names
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| format!("第 {} 个参数", i + 1));
                // D125：行号＝调用语句行（调用方帧——压帧前已捕获）
                return Err(Diag::run(line, format!("缺少参数：{}", pname)));
            }
        }
        // 进缺省块链：块终止符 Jump 链到下一缺省块（或 body_ip），由主循环执行——
        // 含 Call 的块天然挂起/恢复（被调方返回后从 Call 的下一条继续）。
        // 不可内联单步执行：Call 挂起时块内剩余指令会落错帧（2026-10-25 M3 事故）
        let entry = p.default_ips[argc].unwrap() as usize;
        self.frames.last_mut().unwrap().ip = entry;
        Ok(())
    }

    fn step(&mut self, prog: &FnProto, fid: usize, ins: &Ins) -> Res<bool> {
        // D125：当前行随帧走（被调函数的 Line 不得污染调用方——fuzz 实锤）
        // D212：语句起列同律（per-op 锚流——caret 语句跨度起列源）
        let line = self.frames[fid].cur_line;
        let col = self.frames[fid].cur_col;
        match ins {
            Ins::Line(l, c) => {
                // dispatch 优化：位未变则零开销跳过（循环体每轮的重发 Line 不再计数）
                let f = self.frames.get_mut(fid).unwrap();
                if *l as usize != f.cur_line || *c as usize != f.cur_col {
                    f.cur_line = *l as usize;
                    f.cur_col = *c as usize;
                }
                Ok(true)
            }
            Ins::LoadConst(r, c) => {
                let v = match &prog.protos[self.frames[fid].proto_id].consts[*c as usize] {
                    Const::Int(n) => match n.to_i64() {
                        Some(s) => Value::Small(s),
                        None => Value::Int(n.clone()),
                    },
                    Const::Float(f) => Value::Float(*f),
                };
                self.frames[fid].regs[*r as usize] = v;
                Ok(true)
            }
            Ins::LoadNull(r) => {
                self.frames[fid].regs[*r as usize] = Value::Null;
                Ok(true)
            }
            Ins::LoadBool(r, b) => {
                self.frames[fid].regs[*r as usize] = Value::Bool(*b);
                Ok(true)
            }
            Ins::Move(r, s) => {
                let v = self.frames[fid].regs[*s as usize].clone();
                self.frames[fid].regs[*r as usize] = v;
                Ok(true)
            }
            Ins::LoadLocal(r, slot) => {
                let v = match &self.frames[fid].locals {
                    Locals::Cells(c) => c[*slot as usize].borrow().clone(),
                    Locals::Flat(f) => f[*slot as usize].clone(),
                };
                self.frames[fid].regs[*r as usize] = v;
                Ok(true)
            }
            Ins::StoreLocal(slot, r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                match &mut self.frames[fid].locals {
                    Locals::Cells(c) => *c[*slot as usize].borrow_mut() = v,
                    Locals::Flat(f) => f[*slot as usize] = v,
                }
                Ok(true)
            }
            Ins::LoadUpval(r, u) => {
                let v = self.frames[fid].upvals[*u as usize].borrow().clone();
                self.frames[fid].regs[*r as usize] = v;
                Ok(true)
            }
            Ins::StoreUpval(u, r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                *self.frames[fid].upvals[*u as usize].borrow_mut() = v;
                Ok(true)
            }
            Ins::LoadGlobal(r, slot) => match self.globals.get(*slot as usize) {
                Some(Some(v)) => {
                    self.frames[fid].regs[*r as usize] = v.clone();
                    Ok(true)
                }
                _ => {
                    let name = prog
                        .globals
                        .get(*slot as usize)
                        .cloned()
                        .unwrap_or_default();
                    Err(Diag::run(
                        line,
                        format!("未定义的变量：{}{}", name, builtins::suggest_suffix(&name)),
                    ))
                }
            },
            Ins::DefGlobal(slot, r) => {
                if matches!(self.globals.get(*slot as usize), Some(Some(_))) {
                    let name = prog
                        .globals
                        .get(*slot as usize)
                        .cloned()
                        .unwrap_or_default();
                    return Err(Diag::run(
                        line,
                        format!("{} 已定义，改值请写 {} = …", name, name),
                    ));
                }
                let v = self.frames[fid].regs[*r as usize].clone();
                self.globals[*slot as usize] = Some(v);
                Ok(true)
            }
            Ins::StoreGlobal(slot, r) => {
                if !matches!(self.globals.get(*slot as usize), Some(Some(_))) {
                    let name = prog
                        .globals
                        .get(*slot as usize)
                        .cloned()
                        .unwrap_or_default();
                    return Err(Diag::run(
                        line,
                        format!("未定义的变量：{}{}", name, builtins::suggest_suffix(&name)),
                    ));
                }
                let v = self.frames[fid].regs[*r as usize].clone();
                self.globals[*slot as usize] = Some(v);
                Ok(true)
            }
            Ins::Add(r, a, b) => self.bin_arith(BinOp::Add, *r, *a, *b, line),
            Ins::Sub(r, a, b) => self.bin_arith(BinOp::Sub, *r, *a, *b, line),
            Ins::Mul(r, a, b) => self.bin_arith(BinOp::Mul, *r, *a, *b, line),
            Ins::Div(r, a, b) => self.bin_arith(BinOp::Div, *r, *a, *b, line),
            Ins::IntDiv(r, a, b) => self.bin_arith(BinOp::IntDiv, *r, *a, *b, line),
            Ins::Mod(r, a, b) => self.bin_arith(BinOp::Mod, *r, *a, *b, line),
            Ins::Pow(r, a, b) => self.bin_arith(BinOp::Pow, *r, *a, *b, line),
            Ins::CmpEq(r, a, b) => self.bin_cmp(crate::ast::CmpOp::Eq, *r, *a, *b, line),
            Ins::CmpNe(r, a, b) => self.bin_cmp(crate::ast::CmpOp::Ne, *r, *a, *b, line),
            Ins::CmpLt(r, a, b) => self.bin_cmp(crate::ast::CmpOp::Lt, *r, *a, *b, line),
            Ins::CmpLe(r, a, b) => self.bin_cmp(crate::ast::CmpOp::Le, *r, *a, *b, line),
            Ins::CmpGt(r, a, b) => self.bin_cmp(crate::ast::CmpOp::Gt, *r, *a, *b, line),
            Ins::CmpGe(r, a, b) => self.bin_cmp(crate::ast::CmpOp::Ge, *r, *a, *b, line),
            Ins::Not(r, s) => {
                let v = self.frames[fid].regs[*s as usize].clone();
                match v {
                    Value::Bool(b) => {
                        self.frames[fid].regs[*r as usize] = Value::Bool(!b);
                        Ok(true)
                    }
                    v => Err(Diag::run(
                        line,
                        format!("非 只能用于真假值，得到 {}", type_name(&v)),
                    )),
                }
            }
            Ins::Neg(r, s) => {
                let v = self.frames[fid].regs[*s as usize].clone();
                match v {
                    Value::Small(n) => {
                        self.frames[fid].regs[*r as usize] = match n.checked_neg() {
                            Some(s) => Value::Small(s),
                            None => crate::value::norm_bigint(-BigInt::from(n)),
                        };
                        Ok(true)
                    }
                    Value::Int(n) => {
                        self.frames[fid].regs[*r as usize] = crate::value::norm_bigint(-n);
                        Ok(true)
                    }
                    Value::Float(f) => {
                        self.frames[fid].regs[*r as usize] = Value::Float(-f);
                        Ok(true)
                    }
                    v => Err(Diag::run(
                        line,
                        format!("负号只能用于数，得到 {}", type_name(&v)),
                    )),
                }
            }
            Ins::JumpIfFalse(r, t) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                match ops::as_bool(v, line, "条件")? {
                    false => {
                        self.frames[fid].ip = *t as usize;
                        Ok(true)
                    }
                    true => Ok(true),
                }
            }
            Ins::JumpIfTrue(r, t) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                match ops::as_bool(v, line, "条件")? {
                    true => {
                        self.frames[fid].ip = *t as usize;
                        Ok(true)
                    }
                    false => Ok(true),
                }
            }
            Ins::Jump(t) => {
                self.frames[fid].ip = *t as usize;
                Ok(true)
            }
            Ins::BuildStr(r, slots) => {
                let mut s = String::new();
                for sl in slots {
                    match sl {
                        StrSlot::Lit(l) => s.push_str(l),
                        StrSlot::Reg(sr) => {
                            let v = self.frames[fid].regs[*sr as usize].clone();
                            s.push_str(&fmt_top(&v));
                        }
                    }
                }
                self.frames[fid].regs[*r as usize] = Value::Str(Rc::new(s));
                Ok(true)
            }
            Ins::BuildArr(r, start, count) => {
                let items: Vec<Value> =
                    self.frames[fid].regs[*start as usize..(*start + *count) as usize].to_vec();
                self.frames[fid].regs[*r as usize] = Value::Array(Rc::new(RefCell::new(items)));
                Ok(true)
            }
            Ins::BuildDict(r, start, count) => {
                let mut d = DictInner::new();
                let mut w = *start;
                for _ in 0..*count {
                    let k = self.frames[fid].regs[w as usize].clone();
                    let v = self.frames[fid].regs[(w + 1) as usize].clone();
                    let key = match k {
                        Value::Str(s) => s.as_str().to_owned(),
                        v => return Err(crate::ops::err_key_text(line, type_name(&v))),
                    };
                    d.set(key, v);
                    w += 2;
                }
                self.frames[fid].regs[*r as usize] = Value::Dict(Rc::new(RefCell::new(d)));
                Ok(true)
            }
            Ins::IndexGet(r, t, i) => {
                let tv = self.frames[fid].regs[*t as usize].clone();
                let iv = self.frames[fid].regs[*i as usize].clone();
                let v = index_get(&tv, &iv, line)?;
                self.frames[fid].regs[*r as usize] = v;
                Ok(true)
            }
            Ins::IndexSet(t, i, v) => {
                let tv = self.frames[fid].regs[*t as usize].clone();
                let iv = self.frames[fid].regs[*i as usize].clone();
                let vv = self.frames[fid].regs[*v as usize].clone();
                index_set(&tv, &iv, vv, line)?;
                Ok(true)
            }
            Ins::Call(dst, cr, start, argc) => {
                let callee = self.frames[fid].regs[*cr as usize].clone();
                let args: Vec<Value> =
                    self.frames[fid].regs[*start as usize..(*start + *argc) as usize].to_vec();
                match callee {
                    Value::ByteFn(c) => {
                        // 护栏：按真实栈深判（frames.len() 在 Ret 弹帧时自然回落，无计数器漂移）
                        if self.frames.len() > 2000 {
                            let top = prog.protos[self.frames.last().unwrap().proto_id]
                                .name
                                .clone()
                                .unwrap_or_else(|| "?".into());
                            return Err(Diag::run(
                                line,
                                format!("递归过深（栈 {} 层，顶层 {}）", self.frames.len(), top),
                            ));
                        }
                        let mut f = self.mk_frame(prog, c.proto_id, &args, Some(*dst), line, col)?;
                        f.upvals = c.upvals.clone(); // 闭包捕获链（事故：护栏重写时丢失）
                        self.frames.push(f);
                        self.fill_defaults(prog, c.proto_id, args.len(), line)?;
                        Ok(true)
                    }
                    Value::Builtin(name) => {
                        // D108b：注入求值上下文（排序键形回调用户函数）。
                        // 块作用域限定闭包对 self 的可变借用，结束后再写 dst。
                        let bv = {
                            let mut ap = |f: &Value, a: Vec<Value>, ln: usize| {
                                self.invoke_sync(prog, f, a, ln, col)
                            };
                            builtins::call_with(&name, args, line, Some(&mut ap))?
                        };
                        self.frames[fid].regs[*dst as usize] = bv;
                        Ok(true)
                    }
                    v => Err(Diag::run(
                        line,
                        format!("只能调用函数，得到 {}", type_name(&v)),
                    )),
                }
            }
            Ins::LoadBuiltin(r, name) => {
                self.frames[fid].regs[*r as usize] = Value::Builtin(name.clone());
                Ok(true)
            }
            Ins::Closure(r, pid, descs) => {
                // 捕获自当前帧
                let mut upvals = vec![];
                for UpvalDesc {
                    from_parent_local,
                    index,
                } in descs
                {
                    let cell = if *from_parent_local {
                        match &self.frames[fid].locals {
                            // 编译期保证：捕获父局部量的帧必为 Cells（uses_cells 标志）
                            Locals::Cells(c) => c[*index as usize].clone(),
                            Locals::Flat(_) => unreachable!("捕获帧的局部量必为 cell"),
                        }
                    } else {
                        self.frames[fid].upvals[*index as usize].clone()
                    };
                    upvals.push(cell);
                }
                self.frames[fid].regs[*r as usize] = Value::ByteFn(Rc::new(ByteClosure {
                    proto_id: *pid as usize,
                    upvals,
                    name: prog.protos[*pid as usize].name.clone(),
                }));
                Ok(true)
            }
            Ins::Ret(r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                // 审计修复：main 帧 Ret 曾静默退出（interp 报「结果 不在函数内」）——
                // 三后端同形诊断
                if self.frames.len() == 1 {
                    return Err(Diag::run(line, "结果 不在函数内"));
                }
                let f = self.frames.pop().unwrap();
                self.ret_to(prog, f.ret_dst, v);
                self.frame_pool.push(f); // v3c：归还帧池
                Ok(false)
            }
            Ins::PrintTop(r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                self.out.push(fmt_top(&v));
                Ok(true)
            }
            Ins::IterNew(it, sr) => {
                let seq = self.frames[fid].regs[*sr as usize].clone();
                let st = match seq {
                    Value::Str(s) => IterState::Str(
                        s.chars()
                            .map(|c| Value::Str(Rc::new(c.to_string())))
                            .collect::<Vec<_>>()
                            .into_iter(),
                    ),
                    Value::Array(a) => IterState::Arr(a.borrow().clone().into_iter()),
                    Value::Dict(d) => IterState::Keys(
                        d.borrow()
                            .keys()
                            .into_iter()
                            .map(|k| Value::Str(Rc::new(k)))
                            .collect::<Vec<_>>()
                            .into_iter(),
                    ),
                    v => {
                        return Err(Diag::run(
                            line,
                            format!("于 只能遍历文字/数组/字典，得到 {}", type_name(&v)),
                        ))
                    }
                };
                self.frames[fid].iters.insert(*it, st);
                Ok(true)
            }
            Ins::IterNext(it, cur, ok) => {
                let next = match self.frames[fid].iters.get_mut(it) {
                    Some(st) => match st {
                        IterState::Arr(i) => i.next(),
                        IterState::Str(i) => i.next(),
                        IterState::Keys(i) => i.next(),
                    },
                    None => None,
                };
                match next {
                    Some(v) => {
                        self.frames[fid].regs[*cur as usize] = v;
                        self.frames[fid].regs[*ok as usize] = Value::Bool(true);
                    }
                    None => {
                        self.frames[fid].regs[*ok as usize] = Value::Bool(false);
                    }
                }
                Ok(true)
            }
            Ins::LoopBindVar(slot, r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                match &mut self.frames[fid].locals {
                    Locals::Cells(c) => c[*slot as usize] = Rc::new(RefCell::new(v)),
                    // 平铺帧无捕获：新绑定＝直接换值（D032 语义不变）
                    Locals::Flat(f) => f[*slot as usize] = v,
                }
                Ok(true)
            }
            Ins::TryPush(t) => {
                // D073：与原生 rt_try_push 同护栏——曾仅原生有界，VM 无界增长
                if self.try_stack.len() >= 1024 {
                    return Err(Diag::run(line, "尝试嵌套过深（护栏 1024）"));
                }
                self.try_stack.push(TryEntry {
                    catch_ip: *t as usize,
                    frames_len: self.frames.len(),
                });
                Ok(true)
            }
            Ins::TryPop => {
                self.try_stack.pop();
                Ok(true)
            }
            // v3a 超指令：步进+比界+回体一步（与 Incr→CmpLe→JumpIfFalse 展开形语义恒同）
            Ins::LoopStep {
                i,
                limit,
                body,
                exit,
            } => {
                let v = self.frames[fid].regs[*i as usize].clone();
                let nv = match v {
                    Value::Small(n) => match n.checked_add(1) {
                        Some(s) => Value::Small(s),
                        None => crate::value::norm_bigint(BigInt::from(n) + 1),
                    },
                    Value::Int(n) => crate::value::norm_bigint(n + 1),
                    v => {
                        return Err(Diag::run(
                            line,
                            format!("循环变量需要整数，得到 {}", type_name(&v)),
                        ))
                    }
                };
                let cont = match (&nv, &self.frames[fid].regs[*limit as usize]) {
                    (Value::Small(a), Value::Small(b)) => a <= b,
                    (a, b) => ops::cmp(crate::ast::CmpOp::Le, a, b, line)?,
                };
                self.frames[fid].regs[*i as usize] = nv;
                self.frames[fid].ip = if cont { *body as usize } else { *exit as usize };
                Ok(true)
            }
            // v3a 超指令：复合赋值一步（语义序与展开形一致：装目标→装源→运算→写回）
            // v3b 提取式装载：Add 且双方皆文字时把目标槽值换出（窗口内无并发观察者）——
            // 唯一持有使 ops::arith 的 Str 分支原地拼接（Y04 的 O(n²) → 摊销 O(n)）；
            // 有别名（D043）时计数 >1 → get_mut 失败 → 复制路径，别名持有者永不见变异
            Ins::FuseBin { op, dst, a, b, grow: _ } => {
                let same_slot = match (dst, a) {
                    (FuseDst::Global(g1), FuseSrc::Global(g2)) => g1 == g2,
                    (FuseDst::Local(l1), FuseSrc::Local(l2)) => l1 == l2,
                    _ => false,
                };
                let b_same = match (dst, b) {
                    (FuseDst::Global(g1), FuseSrc::Global(g2)) => g1 == g2,
                    (FuseDst::Local(l1), FuseSrc::Local(l2)) => l1 == l2,
                    _ => false,
                };
                if same_slot
                    && *op == BinOp::Add
                    && self.fuse_is_str_dst(fid, dst)
                    && (b_same || self.fuse_is_str_src(fid, b))
                {
                    let va = self
                        .fuse_take(fid, dst)
                        .expect("快路径已窥视证明槽位为文字");
                    let vb = if b_same {
                        va.clone()
                    } else {
                        self.fuse_load(prog, fid, b, line)?
                    };
                    // Str×Str 的 Add 不可能失败（窥视已证类型）
                    let v = ops::arith(BinOp::Add, va, vb, line)?;
                    match dst {
                        FuseDst::Global(g) => self.globals[*g as usize] = Some(v),
                        FuseDst::Local(l) => match &mut self.frames[fid].locals {
                            Locals::Cells(c) => *c[*l as usize].borrow_mut() = v,
                            Locals::Flat(f) => f[*l as usize] = v,
                        },
                    }
                    return Ok(true);
                }
                let va = self.fuse_load(prog, fid, a, line)?;
                let vb = self.fuse_load(prog, fid, b, line)?;
                let v = ops::arith(*op, va, vb, line)?;
                match dst {
                    FuseDst::Global(g) => {
                        if !matches!(self.globals.get(*g as usize), Some(Some(_))) {
                            let name = prog.globals.get(*g as usize).cloned().unwrap_or_default();
                            return Err(Diag::run(
                                line,
                                format!(
                                    "未定义的变量：{}{}",
                                    name,
                                    builtins::suggest_suffix(&name)
                                ),
                            ));
                        }
                        self.globals[*g as usize] = Some(v);
                    }
                    FuseDst::Local(l) => match &mut self.frames[fid].locals {
                        Locals::Cells(c) => *c[*l as usize].borrow_mut() = v,
                        Locals::Flat(f) => f[*l as usize] = v,
                    },
                }
                Ok(true)
            }
            // D202：循环出口热环失效——VM 无热环（v3b 不用），no-op
            Ins::HotReset => Ok(true),
            // 审计修复：循环起止整数护栏（interp 同文同位——VM 曾让浮点界先跑一轮 body）
            Ins::RangeChk(r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                match v {
                    Value::Small(_) | Value::Int(_) => Ok(true),
                    _ => Err(Diag::run(line, "循环的起止必须是整数")),
                }
            }
            Ins::ErrLoad(r) => {
                let msg = self.pending_err.take().unwrap_or_default();
                self.frames[fid].regs[*r as usize] = Value::Str(Rc::new(msg));
                Ok(true)
            }
            // D107：接住 (e, 码) 双形态——读稳定错误码 slug（与 pending_err 同落同取；
            // 单形态程序不发本指令，ErrLoad 已取走消息）
            Ins::ErrCodeLoad(r) => {
                let code = self.pending_code.take().unwrap_or(crate::errcode::OTHER);
                self.frames[fid].regs[*r as usize] = Value::Str(Rc::new(code.to_string()));
                Ok(true)
            }
            // D107：用户 错： 专用（码＝自定，显式不经 classify——码按来源定）
            Ins::Throw(r) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                let msg = match v {
                    Value::Str(s) => s.as_str().to_owned(),
                    other => fmt_top(&other),
                };
                Err(Diag::with_code(line, msg, crate::errcode::USER))
            }
            // D107：内部诊断重抛（孤儿 跳出/继续、容量守卫）——码随指令
            Ins::ThrowDiag(r, code) => {
                let v = self.frames[fid].regs[*r as usize].clone();
                let msg = match v {
                    Value::Str(s) => s.as_str().to_owned(),
                    other => fmt_top(&other),
                };
                Err(Diag::with_code(line, msg, code))
            }
        }
    }

    fn bin_arith(&mut self, op: BinOp, r: u16, a: u16, b: u16, line: usize) -> Res<bool> {
        let va = self.cur_reg(a);
        let vb = self.cur_reg(b);
        let v = ops::arith(op, va, vb, line)?;
        self.set_reg(r, v);
        Ok(true)
    }

    fn bin_cmp(&mut self, op: crate::ast::CmpOp, r: u16, a: u16, b: u16, line: usize) -> Res<bool> {
        let va = self.cur_reg(a);
        let vb = self.cur_reg(b);
        let v = ops::cmp(op, &va, &vb, line)?;
        self.set_reg(r, Value::Bool(v));
        Ok(true)
    }

    fn cur_reg(&self, r: u16) -> Value {
        let f = self.frames.last().unwrap();
        f.regs[r as usize].clone()
    }
    fn set_reg(&mut self, r: u16, v: Value) {
        let f = self.frames.last_mut().unwrap();
        f.regs[r as usize] = v;
    }

    /// v3b 快路径窥视：目标/源当前是否为文字（不取走、不报错）
    fn fuse_is_str_dst(&self, fid: usize, d: &FuseDst) -> bool {
        match d {
            FuseDst::Global(g) => {
                matches!(self.globals.get(*g as usize), Some(Some(Value::Str(_))))
            }
            FuseDst::Local(l) => match &self.frames[fid].locals {
                Locals::Cells(c) => matches!(&*c[*l as usize].borrow(), Value::Str(_)),
                Locals::Flat(f) => matches!(f[*l as usize], Value::Str(_)),
            },
        }
    }

    fn fuse_is_str_src(&self, fid: usize, s: &FuseSrc) -> bool {
        match s {
            FuseSrc::Reg(r) => matches!(self.frames[fid].regs[*r as usize], Value::Str(_)),
            FuseSrc::Global(g) => {
                matches!(self.globals.get(*g as usize), Some(Some(Value::Str(_))))
            }
            FuseSrc::Local(l) => match &self.frames[fid].locals {
                Locals::Cells(c) => matches!(&*c[*l as usize].borrow(), Value::Str(_)),
                Locals::Flat(f) => matches!(f[*l as usize], Value::Str(_)),
            },
        }
    }

    /// v3b 提取式装载：把槽位值换出（调用方已窥视证明非空；窗口内无并发观察者）
    fn fuse_take(&mut self, fid: usize, d: &FuseDst) -> Option<Value> {
        match d {
            FuseDst::Global(g) => self.globals.get_mut(*g as usize).and_then(|s| s.take()),
            FuseDst::Local(l) => match &mut self.frames[fid].locals {
                Locals::Cells(c) => Some(std::mem::replace(
                    &mut *c[*l as usize].borrow_mut(),
                    Value::Null,
                )),
                Locals::Flat(f) => Some(std::mem::replace(&mut f[*l as usize], Value::Null)),
            },
        }
    }

    /// FuseBin 取源：寄存器 / 全局槽（未定义报错，与 LoadGlobal 同时机）/ 局部槽
    fn fuse_load(&self, prog: &FnProto, fid: usize, s: &FuseSrc, line: usize) -> Res<Value> {
        Ok(match s {
            FuseSrc::Reg(r) => self.frames[fid].regs[*r as usize].clone(),
            FuseSrc::Global(g) => match self.globals.get(*g as usize) {
                Some(Some(v)) => v.clone(),
                _ => {
                    let name = prog.globals.get(*g as usize).cloned().unwrap_or_default();
                    return Err(Diag::run(
                        line,
                        format!("未定义的变量：{}{}", name, builtins::suggest_suffix(&name)),
                    ));
                }
            },
            FuseSrc::Local(l) => match &self.frames[fid].locals {
                Locals::Cells(c) => c[*l as usize].borrow().clone(),
                Locals::Flat(f) => f[*l as usize].clone(),
            },
        })
    }
}

fn index_get(tv: &Value, iv: &Value, line: usize) -> Res<Value> {
    match (tv, iv) {
        (Value::Array(a), Value::Small(i)) => {
            let len = a.borrow().len();
            let ii = crate::ops::norm_index_i64(*i, len, line)?;
            Ok(a.borrow()[ii].clone())
        }
        (Value::Array(a), Value::Int(i)) => {
            let len = a.borrow().len();
            let ii = crate::ops::norm_index(i, len, line)?;
            Ok(a.borrow()[ii].clone())
        }
        (Value::Dict(d), Value::Str(k)) => match d.borrow().get(k) {
            Some(v) => Ok(v),
            None => Err(crate::ops::err_dict_missing(line, k)),
        },
        (Value::Array(_), v) => Err(crate::ops::err_idx_int(line, type_name(v))),
        (Value::Dict(_), v) => Err(crate::ops::err_key_text(line, type_name(v))),
        (v, _) => Err(crate::ops::err_only_idx(line, type_name(v))),
    }
}

fn index_set(tv: &Value, iv: &Value, v: Value, line: usize) -> Res<()> {
    match (tv, iv) {
        (Value::Array(a), Value::Small(i)) => {
            let len = a.borrow().len();
            let ii = crate::ops::norm_index_i64(*i, len, line)?;
            a.borrow_mut()[ii] = v;
            Ok(())
        }
        (Value::Array(a), Value::Int(i)) => {
            let len = a.borrow().len();
            let ii = crate::ops::norm_index(i, len, line)?;
            a.borrow_mut()[ii] = v;
            Ok(())
        }
        (Value::Dict(d), Value::Str(k)) => {
            d.borrow_mut().set(k.as_str().to_owned(), v);
            Ok(())
        }
        (Value::Array(_), _) => Err(crate::ops::err_idx_int_set(line)),
        (Value::Dict(_), _) => Err(crate::ops::err_key_text_set(line)),
        _ => Err(crate::ops::err_only_idx_set(line)),
    }
}

pub struct ByteClosure {
    pub proto_id: usize,
    pub upvals: Vec<Cell>,
    pub name: Option<String>,
}
