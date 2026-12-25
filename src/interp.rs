use crate::ast::*;
use crate::builtins;
use crate::diag::{Diag, Res};
use crate::ops;
use crate::value::{fmt_top, type_name, Closure, DictInner, Scope, Value};
use num_bigint::BigInt;
use std::cell::RefCell;
use std::rc::Rc;

/// 控制流信号：块/循环/调用各自拦截关心的成员
pub enum Ctrl {
    Normal,
    /// 携带语句锚——顶层逃逸的诊断与 VM 同形（审计修复：曾恒第 0 行）；
    /// D212：锚扩 (行,列)——列只入 caret 面（trace 帧行仍 行 only，D208 冻结）
    Break(crate::ast::Pos),
    Continue(crate::ast::Pos),
    Ret(Value, crate::ast::Pos),
    /// 错误对象（消息，锚，码）——M4 接住，未捕获则终止。
    /// D107：码随错误走（错： → 自定；Diag 路径 → classify）
    Throw(String, crate::ast::Pos, &'static str),
}

/// 燃料上限（与 `vm::STEP_LIMIT` 同值——两端同限由围栏机器核）
pub const STEP_LIMIT: u64 = 2_000_000_000;

pub struct Interp {
    pub root: Rc<Scope>,
    pub out: Vec<String>,
    depth: usize,
    /// D073：尝试嵌套护栏——与 VM/原生的 1024 同限（曾仅原生有界）
    try_depth: usize,
    /// D105：词法循环深度——跳出/继续在语句点判定是否在循环内（0＝不在），
    /// 使「不在循环内」成为可被尝试接住的运行期错误（与 VM/原生同判）
    loop_depth: usize,
    /// 燃料计（与 VM `steps` 同限同文案——树遍历曾无闸，死循环永久挂起）
    steps: u64,
    /// 燃料上限（缺省 `STEP_LIMIT`；`with_step_limit` 供围栏改写）
    step_limit: u64,
    /// 顶层定义名集（预扫——0.x 台账清偿 2026-11-01：前向引用的同名内置遮蔽。
    /// 调用位名字在集内而运行期未定义 → die「未定义的变量」——与 VM 编译期
    /// LoadGlobal 化一致；集外名字才允许内置回退）
    ever_defined: std::collections::HashSet<String>,
    /// D186：缺省表达式求值期间的**定义帧**与隐藏参数名（当前参数及其后参）——
    /// 只有捕获作用域恰为该帧的闭包字面量才装过滤视图；函数体/顶层为 None
    /// （词法闭合，D182 捕获面补完）。D188 回审：曾只带名字不带帧，凡在缺省
    /// 求值动态期内创建的闭包（含被调函数体内的 lambda）都被过滤——被调函数
    /// 的局部与隐藏参数同名时被误跳过（树独有分裂）。
    default_gate: Option<(Rc<Scope>, Vec<String>)>,
    /// D208 调用栈（数据面）：活跃调用帧（内→外序＝push 序尾为最内）——
    /// (函数名, 调用位行)；匿名（FnLit 无名）→匿名。未捕 die 时映为 Diag.trace
    /// （呈现面消费；Display/接住 零染）。die 帧行＝die 行（trace_chain 特形）。
    calls: Vec<(String, usize)>,
    /// D208：顶层现行语句行（主帧的 trace 行——与 VM 帧级 cur_line 同义）
    cur_line: usize,
    /// D212：顶层现行语句列（与 VM 帧级 cur_col 同义——caret 起列源）
    cur_col: usize,
}

/// 顶层（深度 0）定义名预扫：Stmt::Let／Stmt::FnDef 即全局定义形；块内 名 为
/// 局部（片2block 既定语义），不参与
fn ever_defined_names(prog: &[Stmt]) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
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

/// D212：语句锚（行,列）——主帧 trace 行与 caret 起列同源（与 VM Line(行,列) 同义）
fn stmt_pos(s: &Stmt) -> crate::ast::Pos {
    match s {
        Stmt::Print(_, p)
        | Stmt::Let(_, _, p)
        | Stmt::Assign(_, _, p)
        | Stmt::ErrThrow(_, p)
        | Stmt::ExprStmt(_, p)
        | Stmt::Result(_, p)
        | Stmt::Break(p)
        | Stmt::Continue(p) => *p,
        Stmt::AssignIdx { pos, .. }
        | Stmt::Try { pos, .. }
        | Stmt::FnDef { pos, .. }
        | Stmt::If { pos, .. }
        | Stmt::While { pos, .. }
        | Stmt::LoopRange { pos, .. }
        | Stmt::LoopIn { pos, .. } => *pos,
    }
}

/// D212：运行面带锚 die（col=语句起列；col_end 留 None——render 运行面兜底
/// 跨到行尾。trace 帧面零染——D208 行 only 冻结）
fn die_pos(pos: crate::ast::Pos, msg: impl Into<String>) -> Diag {
    let mut d = Diag::run(pos.line, msg);
    d.col = Some(pos.col);
    d
}

/// D073：解释器执行统一进大栈线程——尝试护栏 1024 层须能真实到达
/// （默认线程 8MB 栈实测天花板 ≈700 层；曾以栈溢出 abort 代替干净诊断）。
/// D208：256MB→512MB——Diag.trace 字段增重递归路径每层 Result 槽位，
/// 2001 层深度测试 d182 曾在 256MB 边缘溢出（余量理论探针实证）。
pub fn with_big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|sc| {
        std::thread::Builder::new()
            .stack_size(512 << 20)
            .spawn_scoped(sc, f)
            .expect("大栈线程启动失败")
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

impl Interp {
    pub fn new() -> Self {
        Interp {
            root: Scope::root(),
            out: vec![],
            depth: 0,
            try_depth: 0,
            loop_depth: 0,
            ever_defined: Default::default(),
            default_gate: None,
            calls: Vec::new(),
            cur_line: 0,
            cur_col: 0,
            steps: 0,
            step_limit: STEP_LIMIT,
        }
    }

    /// 燃料计（与 VM `steps` 同律同限同文案——D119 族）：树遍历曾无闸，
    /// `循环 i 从 1 到 10^30 { }` 在 `--tree`（语义基准）下永久挂起，而 VM 干净
    /// die。粒度＝语句＋循环轮（VM 粒度＝指令），故阈值命中点不逐字对齐——
    /// 燃料是**活性护栏**不是语义面，两端同限同码即可。
    fn tick(&mut self, pos: crate::ast::Pos) -> Res<()> {
        self.steps += 1;
        if self.steps > self.step_limit {
            return Err(die_pos(pos, "程序步数超限（可能死循环）"));
        }
        Ok(())
    }

    /// 围栏用：改写燃料上限（生产路径恒走 `STEP_LIMIT` 缺省，与 VM 同限）。
    /// 真烧 2e9 步的围栏在树端要数百秒，故以小限值证机制、以常量等值证同限。
    pub fn with_step_limit(mut self, n: u64) -> Self {
        self.step_limit = n;
        self
    }

    /// D208 调用栈直映（内→外全帧）：die 帧＝calls 尾（行＝die 行——与 VM 帧级
    /// cur_line 同义）；调用方＝calls 其余反序；主帧垫尾（行＝顶层现行语句）。
    /// die 在主帧（calls 空）→ 单 主 帧。
    fn trace_chain(&self, die_line: usize) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = Vec::new();
        match self.calls.last() {
            Some((name, _)) => {
                out.push((name.clone(), die_line));
                for (name, ln) in self.calls[..self.calls.len() - 1].iter().rev() {
                    out.push((name.clone(), *ln));
                }
                out.push(("主".to_string(), self.cur_line));
            }
            None => out.push(("主".to_string(), die_line)),
        }
        out
    }

    pub fn run(&mut self, stmts: &[Stmt]) -> Res<()> {
        self.ever_defined = ever_defined_names(stmts);
        let root = self.root.clone();
        let mut r = match self.exec_block(stmts, &root) {
            Ok(Ctrl::Normal) => Ok(()),
            Ok(Ctrl::Break(pos)) => Err(die_pos(pos, "跳出 不在循环内")),
            Ok(Ctrl::Continue(pos)) => Err(die_pos(pos, "继续 不在循环内")),
            Ok(Ctrl::Ret(_, pos)) => Err(die_pos(pos, "结果 不在函数内")),
            Ok(Ctrl::Throw(msg, pos, code)) => {
                let mut d = Diag::with_code(pos.line, msg, code);
                d.col = Some(pos.col);
                Err(d)
            }
            Err(d) => Err(d),
        };
        // D208：未捕 die → 调用栈入数据面（呈现面消费）——`?` 会绕过填充，全捕获
        if let Err(d) = &mut r {
            d.trace = self.trace_chain(d.line);
        }
        r
    }

    pub fn eval_expr(&mut self, e: &Expr, line: usize) -> Res<Value> {
        let root = self.root.clone();
        self.eval(e, &root, line)
    }

    fn exec_block(&mut self, stmts: &[Stmt], sc: &Rc<Scope>) -> Res<Ctrl> {
        // D075：块内 `函数` 名先登记（非根作用域）——声明未执行时读作 空，
        // 与 VM 的提升槽同判；根作用域不登（顶层是全局槽，未赋值即 die）。
        if sc.parent.is_some() {
            for s in stmts {
                if let Stmt::FnDef { name, .. } = s {
                    sc.declare_fn(name);
                }
            }
        }
        for (idx, s) in stmts.iter().enumerate() {
            // D208：现行语句行——活跃调用帧尾帧随行更新（与 VM 帧级 cur_line 同义；
            // 主帧＝cur_line）。D212：列随行（cur_col——caret 起列源）
            let p = stmt_pos(s);
            let ln = p.line;
            if let Some(top) = self.calls.last_mut() {
                top.1 = ln;
            } else {
                self.cur_line = ln;
            }
            self.cur_col = p.col;
            match self.exec(s, sc) {
                Ok(Ctrl::Normal) => {}
                Ok(other) => return Ok(other),
                Err(mut d) => {
                    // D212：per-op 锚落诊断——内层块先落（首落不覆写＝最内语句）；
                    // 止列＝同块下一语句锚推出（同行取其列；异行/无下一条→None，
                    // render 运行面兜底跨到行尾）。被捕路径字段即弃（D093 零染）
                    if d.col.is_none() {
                        d.col = Some(p.col);
                        if let Some(next) = stmts.get(idx + 1) {
                            let np = stmt_pos(next);
                            if np.line == p.line && np.col > p.col {
                                d.col_end = Some(np.col);
                            }
                        }
                    }
                    return Err(d);
                }
            }
        }
        Ok(Ctrl::Normal)
    }

    fn exec(&mut self, s: &Stmt, sc: &Rc<Scope>) -> Res<Ctrl> {
        self.tick(stmt_pos(s))?;
        match s {
            Stmt::Print(e, pos) => {
                let line = pos.line;
                let v = self.eval(e, sc, line)?;
                self.out.push(fmt_top(&v));
                Ok(Ctrl::Normal)
            }
            Stmt::Let(n, e, pos) => {
                let line = pos.line;
                // D010：仅同层重名报错；内层 名 允许遮蔽外层。
                // D075：块内提升的函数名同属本层绑定——声明行之前也不得再 名 同字。
                if sc.vars.borrow().contains_key(n) || sc.declares_fn(n) {
                    return Err(Diag::run(
                        line,
                        format!("{} 已定义，改值请写 {} = …", n, n),
                    ));
                }
                let v = self.eval(e, sc, line)?;
                sc.define(n.clone(), v);
                Ok(Ctrl::Normal)
            }
            Stmt::Assign(n, e, pos) => {
                let line = pos.line;
                // v3b：s = s + 文字变量 的提取式装载（与 VM FuseBin 对称）——
                // 换出后唯一持有 → ops::arith 原地拼接（Y04 树侧同免 O(n²)）
                if let crate::ast::Expr::Binary(crate::ast::BinOp::Add, l, r) = e {
                    if let (crate::ast::Expr::Ident(acc), crate::ast::Expr::Ident(src)) =
                        (l.as_ref(), r.as_ref())
                    {
                        if acc == n {
                            let lhs = sc.get(n);
                            let rhs = sc.get(src);
                            if let (
                                Some(crate::value::Value::Str(_)),
                                Some(crate::value::Value::Str(_)),
                            ) = (&lhs, &rhs)
                            {
                                let va = sc.take_var(n).expect("上面 get 已证存在");
                                drop(lhs); // 释放窥视副本——累加方唯一性成立，原地拼接才可能
                                           // 右源只克隆即可——唯一性只关乎累加方；提取右源会丢其原值
                                let vb = if src == n {
                                    va.clone()
                                } else {
                                    rhs.expect("已证存在")
                                };
                                // Str×Str 的 Add 不可能失败
                                let v = self.arith(crate::ast::BinOp::Add, va, vb, line)?;
                                sc.assign(n, v);
                                return Ok(Ctrl::Normal);
                            }
                        }
                    }
                }
                let v = self.eval(e, sc, line)?;
                if !sc.assign(n, v) {
                    return Err(Diag::run(
                        line,
                        format!("未定义的变量：{}{}", n, builtins::suggest_suffix(n)),
                    ));
                }
                Ok(Ctrl::Normal)
            }
            Stmt::AssignIdx {
                place,
                op,
                value,
                pos,
            } => {
                let line = pos.line;
                match op {
                    Some(o) => {
                        // 复合下标赋值：place 求值＋读旧值（容器性检查随读——
                        // 先于右值，D114 H3 同律）；文案＝直读路径同形（D125）
                        let (tgt, key) = self.eval_place(place, sc, line)?;
                        let cur = read_elem(&tgt, &key, line)?;
                        let val = self.eval(value, sc, line)?;
                        // D230：位符号直落内置臂（语义＝内置逐字同——VM/原生
                        // 经 LoadBuiltin+Call 同达同一臂）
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
                            let nv = builtins::call(name, vec![cur, val], line)?;
                            write_elem(&tgt, &key, nv, line)?;
                        } else {
                            let nv = self.arith(*o, cur, val, line)?;
                            write_elem(&tgt, &key, nv, line)?;
                        }
                    }
                    None => {
                        // 纯下标赋值（D124 fuzz 实锤的时机分裂修正）：place 子
                        // 表达式（基座、下标）从左到右求值——基座未定义仍在此
                        // 处 die（装载期错误，与 VM LoadGlobal 同时机）；容器性
                        // 检查随写执行（右值求值之后——VM/原生 IndexSet 同律）。
                        let (base_v, kv) = self.eval_place_vals(place, sc, line)?;
                        let nv = self.eval(value, sc, line)?;
                        // D125 时机：容器性/键类型检查随写执行——RHS 求值之后
                        let key = Self::norm_key_for_val(&base_v, kv, line)?;
                        write_elem_val(&base_v, &key, nv, line)?;
                    }
                }
                Ok(Ctrl::Normal)
            }
            Stmt::ExprStmt(e, pos) => {
                let line = pos.line;
                self.eval(e, sc, line)?;
                Ok(Ctrl::Normal)
            }
            Stmt::FnDef {
                name,
                params,
                body,
                pos,
            } => {
                let line = pos.line;
                // D098：顶层函数重定义与 VM DefGlobal 同判报错（曾树端静默覆盖，
                // 同程序树/VM 行为分裂）；块内保持「后者胜」（与提升槽复用同判）
                if sc.parent.is_none() && sc.vars.borrow().contains_key(name) {
                    return Err(Diag::run(
                        line,
                        format!("{} 已定义，改值请写 {} = …", name, name),
                    ));
                }
                let c = Rc::new(Closure {
                    name: Some(name.clone()),
                    params: params.clone(),
                    body: body.clone(),
                    scope: sc.clone(),
                });
                sc.define(name.clone(), Value::Func(c));
                Ok(Ctrl::Normal)
            }
            Stmt::Result(e, pos) => {
                let line = pos.line;
                let v = self.eval(e, sc, line)?;
                Ok(Ctrl::Ret(v, *pos))
            }
            Stmt::Try {
                body,
                err_var,
                code_var,
                handler,
                pos,
            } => {
                let line = pos.line;
                if self.try_depth >= 1024 {
                    return Err(Diag::run(line, "尝试嵌套过深（护栏 1024）"));
                }
                self.try_depth += 1;
                let calls_mark = self.calls.len(); // D208：捕获面截断回调用链（VM te.frames_len 同位）
                let child = Scope::child(sc);
                // D023：同帧 错： 也是「可捕获错误」，不能只捕 Err。
                // 旧实现只 match Err，同帧 Throw 原样穿透，树/REPL 与 VM/原生成两套语义。
                // D107：捕获物＝(消息, 码)——Ctrl 携带码、Diag 自带码
                let caught = match self.exec_block(body, &child) {
                    Ok(Ctrl::Throw(msg, _p, code)) => Some((msg, code)),
                    Ok(ctrl) => {
                        self.try_depth -= 1;
                        return Ok(ctrl);
                    } // Ret/Break/Continue 穿透尝试体
                    Err(d) => Some((d.msg, d.code)),
                };
                self.try_depth -= 1;
                self.calls.truncate(calls_mark); // D208：被捕帧链回滚（Err 路不弹栈——链须完整传播至 run）
                if let Some((msg, code)) = caught {
                    // 错误被接住：绑定为消息文字（D023：打印形=消息），程序继续；
                    // D107：双形态时 码 绑定稳定 slug 文字
                    let hs = Scope::child(sc);
                    hs.define(err_var.clone(), Value::Str(std::rc::Rc::new(msg)));
                    if let Some(cv) = code_var {
                        hs.define(cv.clone(), Value::Str(std::rc::Rc::new(code.to_string())));
                    }
                    self.exec_block(handler, &hs)
                } else {
                    Ok(Ctrl::Normal)
                }
            }
            Stmt::ErrThrow(e, pos) => {
                let line = pos.line;
                let v = self.eval(e, sc, line)?;
                let msg = match v {
                    Value::Str(s) => s.as_str().to_owned(),
                    other => fmt_top(&other),
                };
                // D107：用户抛出 → 自定（封闭集内；不经 classify——码按来源定，
                // 不被消息内容劫持）
                Ok(Ctrl::Throw(msg, *pos, crate::errcode::USER))
            }
            Stmt::Break(pos) => {
                if self.loop_depth == 0 {
                    return Err(die_pos(*pos, "跳出 不在循环内"));
                }
                Ok(Ctrl::Break(*pos))
            }
            Stmt::Continue(pos) => {
                if self.loop_depth == 0 {
                    return Err(die_pos(*pos, "继续 不在循环内"));
                }
                Ok(Ctrl::Continue(*pos))
            }
            Stmt::If { arms, els, pos } => {
                let line = pos.line;
                for (cond, body) in arms {
                    let c = self.eval(cond, sc, line)?;
                    // kw 与 VM JumpIfFalse 同为「条件」（严查 2026-10-28 三端同文）
                    let b = self.as_bool(c, line, "条件")?;
                    if b {
                        let child = Scope::child(sc);
                        return self.exec_block(body, &child);
                    }
                }
                if let Some(body) = els {
                    let child = Scope::child(sc);
                    return self.exec_block(body, &child);
                }
                Ok(Ctrl::Normal)
            }
            Stmt::While { cond, body, pos } => {
                let line = pos.line;
                loop {
                    self.tick(*pos)?;
                    let c = self.eval(cond, sc, line)?;
                    if !self.as_bool(c, line, "条件")? {
                        break;
                    }
                    let child = Scope::child(sc);
                    match self.exec_loop_body(body, &child)? {
                        Ctrl::Break(_) => break,
                        Ctrl::Continue(_) | Ctrl::Normal => continue,
                        other => return Ok(other),
                    }
                }
                Ok(Ctrl::Normal)
            }
            Stmt::LoopRange {
                var,
                from,
                to,
                body,
                pos,
            } => {
                let line = pos.line;
                let f = self.eval(from, sc, line)?;
                let t = self.eval(to, sc, line)?;
                let (fi, ti) = match (f, t) {
                    (Value::Int(a), Value::Int(b)) => (a, b),
                    (Value::Small(a), Value::Small(b)) => (BigInt::from(a), BigInt::from(b)),
                    (Value::Small(a), Value::Int(b)) => (BigInt::from(a), b),
                    (Value::Int(a), Value::Small(b)) => (a, BigInt::from(b)),
                    _ => return Err(Diag::run(line, "循环的起止必须是整数")),
                };
                let mut cur = fi;
                while cur <= ti {
                    self.tick(*pos)?;
                    // 每轮新绑定（D032）：本轮作用域是外层的新子域
                    let it = Scope::child(sc);
                    it.define(var.clone(), crate::value::norm_bigint(cur.clone()));
                    match self.exec_loop_body(body, &it)? {
                        Ctrl::Break(_) => break,
                        Ctrl::Continue(_) | Ctrl::Normal => {}
                        other => return Ok(other),
                    }
                    cur += 1;
                }
                Ok(Ctrl::Normal)
            }
            Stmt::LoopIn {
                var,
                seq,
                body,
                pos,
            } => {
                let line = pos.line;
                let sv = self.eval(seq, sc, line)?;
                let items: Vec<Value> = match &sv {
                    Value::Str(s) => s
                        .chars()
                        .map(|c| Value::Str(std::rc::Rc::new(c.to_string())))
                        .collect(),
                    Value::Array(a) => a.borrow().clone(),
                    Value::Dict(d) => {
                        // 遍历键（D015），插入序
                        d.borrow()
                            .keys()
                            .into_iter()
                            .map(|k| Value::Str(std::rc::Rc::new(k)))
                            .collect()
                    }
                    v => {
                        return Err(Diag::run(
                            line,
                            format!("于 只能遍历文字/数组/字典，得到 {}", type_name(v)),
                        ))
                    }
                };
                for item in items {
                    self.tick(*pos)?;
                    let it = Scope::child(sc);
                    it.define(var.clone(), item);
                    match self.exec_loop_body(body, &it)? {
                        Ctrl::Break(_) => break,
                        Ctrl::Continue(_) | Ctrl::Normal => {}
                        other => return Ok(other),
                    }
                }
                Ok(Ctrl::Normal)
            }
        }
    }

    /// 解析赋值目标链的终点：容器 + 最后一级键（D035；复合赋值专用——容器性
    /// 检查随此处的读发生，先于右值；文案＝直读路径同形，D125 统一）
    fn eval_place(&mut self, p: &Place, sc: &Rc<Scope>, line: usize) -> Res<(Tgt, Key)> {
        match p {
            Place::Var(_) => unreachable!("AssignIdx 由解析器保证至少一级下标"),
            Place::Index(base, idxe) => {
                let base_tgt: Tgt = match base.as_ref() {
                    Place::Var(n) => match sc.get(n) {
                        Some(Value::Array(a)) => Tgt::Arr(a),
                        Some(Value::Dict(d)) => Tgt::Dct(d),
                        Some(v) => return Err(ops::err_only_idx(line, type_name(&v))),
                        None => {
                            return Err(Diag::run(
                                line,
                                format!("未定义的变量：{}{}", n, builtins::suggest_suffix(n)),
                            ))
                        }
                    },
                    Place::Index(..) => {
                        let (t, k) = self.eval_place(base, sc, line)?;
                        let v = read_elem(&t, &k, line)?;
                        match v {
                            Value::Array(a) => Tgt::Arr(a),
                            Value::Dict(d) => Tgt::Dct(d),
                            v => return Err(ops::err_only_idx(line, type_name(&v))),
                        }
                    }
                };
                let kv = self.eval(idxe, sc, line)?;
                let key = Self::norm_key_for_tgt(&base_tgt, kv, line)?;
                Ok((base_tgt, key))
            }
        }
    }

    /// 纯下标赋值的 place 求值（D125）：返回（基座值, 键）——**不做**容器性
    /// 检查（检查随写执行，与 VM/原生 IndexSet 时机同律）；基座未定义仍在
    /// 此处 die（装载期错误）；链式基座的中间读＝直读语义（检查随读）。
    fn eval_place_vals(&mut self, p: &Place, sc: &Rc<Scope>, line: usize) -> Res<(Value, Value)> {
        match p {
            Place::Var(_) => unreachable!("AssignIdx 由解析器保证至少一级下标"),
            Place::Index(base, idxe) => {
                let base_v: Value = match base.as_ref() {
                    Place::Var(n) => match sc.get(n) {
                        Some(v) => v,
                        None => {
                            return Err(Diag::run(
                                line,
                                format!("未定义的变量：{}{}", n, builtins::suggest_suffix(n)),
                            ))
                        }
                    },
                    Place::Index(..) => {
                        let (bv, raw_bk) = self.eval_place_vals(base, sc, line)?;
                        let bk = Self::norm_key_for_val(&bv, raw_bk, line)?;
                        read_elem_val(&bv, &bk, line)?
                    }
                };
                let kv = self.eval(idxe, sc, line)?;
                Ok((base_v, kv))
            }
        }
    }

    /// 写路径键归一：按目标容器类型选择 ops 报错构造器，与 VM／原生 index_set 同族；
    /// 非容器基座把容器性错误延后到 RHS 求值后的 write_elem_val（D125 时机不变）。
    fn norm_key_for_tgt(t: &Tgt, kv: Value, line: usize) -> Res<Key> {
        match (t, kv) {
            (Tgt::Arr(_), Value::Small(i)) => Ok(Key::Idx(BigInt::from(i))),
            (Tgt::Arr(_), Value::Int(i)) => Ok(Key::Idx(i)),
            (Tgt::Arr(_), _) => Err(ops::err_idx_int_set(line)),
            (Tgt::Dct(_), Value::Str(s)) => Ok(Key::Key(s.as_str().to_owned())),
            (Tgt::Dct(_), _) => Err(ops::err_key_text_set(line)),
        }
    }

    fn norm_key_for_val(v: &Value, kv: Value, line: usize) -> Res<Key> {
        match v {
            Value::Array(_) => match kv {
                Value::Small(i) => Ok(Key::Idx(BigInt::from(i))),
                Value::Int(i) => Ok(Key::Idx(i)),
                _ => Err(ops::err_idx_int_set(line)),
            },
            Value::Dict(_) => match kv {
                Value::Str(s) => Ok(Key::Key(s.as_str().to_owned())),
                _ => Err(ops::err_key_text_set(line)),
            },
            _ => Err(ops::err_only_idx_set(line)),
        }
    }

    /// D025：条件严格布尔（共享 ops）
    fn as_bool(&mut self, v: Value, line: usize, kw: &str) -> Res<bool> {
        ops::as_bool(v, line, kw)
    }

    /// D105：循环体执行——loop_depth 在体执行期间＋1（跳出/继续据此判定词法环境）
    fn exec_loop_body(&mut self, body: &[Stmt], sc: &Rc<Scope>) -> Res<Ctrl> {
        self.loop_depth += 1;
        let r = self.exec_block(body, sc);
        self.loop_depth -= 1;
        r
    }

    fn call_closure(&mut self, c: &Rc<Closure>, args: &[Value], line: usize) -> Res<Value> {
        self.depth += 1;
        if self.depth > 2000 {
            let n = self.depth;
            self.depth -= 1;
            // D105：与 VM/原生同形（栈层数＋顶层名；匿名/无名 → ?）
            return Err(Diag::run(
                line,
                format!(
                    "递归过深（栈 {} 层，顶层 {}）",
                    n,
                    c.name.as_deref().unwrap_or("?")
                ),
            ));
        }
        if args.len() > c.params.len() {
            self.depth -= 1;
            return Err(Diag::run(
                line,
                format!("参数过多（需要 {} 个）", c.params.len()),
            ));
        }
        // D208 调用栈帧（内→外序——尾为最内）：(函数名, 调用位行)；匿名→匿名。
        // 三出口对称弹栈（缺省 Err／缺参 Err／尾）。
        self.calls
            .push((c.name.clone().unwrap_or_else(|| "匿名".to_string()), line));
        let frame = Scope::child(&c.scope);
        for (i, p) in c.params.iter().enumerate() {
            let v = if i < args.len() {
                args[i].clone()
            } else if let Some(d) = &p.default {
                // D101：默认参数在 callee 帧求值（D016 Ruby 模型）——前参已绑定、
                // 定义域可见、不泄漏调用方局部；曾按 caller 作用域求值，形成动态作用域
                // （f(a,b=a+1) 在树端取调用方的 a）。D098：提前返回须递减 depth。
                // D186：缺省式内创建的闭包＝词法闭合——捕获视图隐藏「当前参数及其
                // 后参」（D182 已立法不可见）；曾按引用捕获后参槽，晚绑定形三方＝2。
                let saved = self.default_gate.take();
                self.default_gate = Some((
                    frame.clone(),
                    c.params[i..].iter().map(|q| q.name.clone()).collect(),
                ));
                let r = self.eval(d, &frame, line);
                self.default_gate = saved;
                match r {
                    Ok(v) => v,
                    Err(e) => {
                        self.depth -= 1;
                        self.calls.pop();
                        return Err(e);
                    }
                }
            } else {
                self.depth -= 1;
                self.calls.pop();
                return Err(Diag::run(line, format!("缺少参数：{}", p.name)));
            };
            frame.define(p.name.clone(), v);
        }
        let saved_loop = self.loop_depth;
        self.loop_depth = 0; // 函数体是新的词法循环环境（调用方的循环不算）
        let r = self.exec_block(&c.body, &frame);
        self.loop_depth = saved_loop;
        self.depth -= 1;
        // D208：Err 路不弹栈——调用链须完整传播至 run（Try 捕获面按 calls_mark 截断）
        if r.is_ok() {
            self.calls.pop();
        }
        match r? {
            Ctrl::Ret(v, _) => Ok(v),
            // D114：码随来源穿透（Ctrl 自带码——曾丢弃后按消息重分类，
            // 用户 `错：【除以零了】` 跨帧被劫持成「除零」，与 VM/原生分裂，
            // 违 D107「码按来源定」与 W01 第四案立法）
            Ctrl::Throw(msg, pos, code) => {
                let mut d = Diag::with_code(pos.line, msg, code);
                d.col = Some(pos.col);
                Err(d)
            } // 错：穿透调用帧（D212 列入 caret 面）
            _ => Ok(Value::Null),                                            // 无 结果 → 空（D037）
        }
    }

    pub fn eval(&mut self, e: &Expr, sc: &Rc<Scope>, line: usize) -> Res<Value> {
        match e {
            Expr::Int(n) => Ok(crate::value::norm_bigint(n.clone())),
            Expr::Float(f) => Ok(Value::Float(*f)),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::Null => Ok(Value::Null),
            Expr::Str(parts) => {
                let mut s = String::new();
                for p in parts {
                    match p {
                        StrPartE::Lit(l) => s.push_str(l),
                        StrPartE::Slot(e2) => {
                            let v = self.eval(e2, sc, line)?;
                            s.push_str(&fmt_top(&v));
                        }
                    }
                }
                Ok(Value::Str(std::rc::Rc::new(s)))
            }
            Expr::Ident(n) => match sc.get(n) {
                Some(v) => Ok(v),
                None => {
                    // D075（?008 裁定 B）：内置是一等值——裸名/实参位与调用位同权。
                    // 用户定义优先（顶层预扫集内未定义 → die，与 VM LoadGlobal 同文）。
                    if self.ever_defined.contains(n) {
                        return Err(Diag::run(
                            line,
                            format!("未定义的变量：{}{}", n, builtins::suggest_suffix(n)),
                        ));
                    }
                    match builtins::canonical(n) {
                        Some(cn) => Ok(Value::Builtin(cn.to_string())),
                        None => Err(Diag::run(
                            line,
                            format!("未定义的变量：{}{}", n, builtins::suggest_suffix(n)),
                        )),
                    }
                }
            },
            Expr::ArrayLit(items, l2) => {
                // D112：>65535 先于元素求值显式停——VM/原生自 0.x 台账即有此栏
                // （bytecode emit_orphan_throw 先于元素求值），树端曾独收，跨后端分歧
                if items.len() > 65535 {
                    return Err(Diag::run(*l2, "数组元素个数超出上限 65535"));
                }
                let mut vs = vec![];
                for it in items {
                    vs.push(self.eval(it, sc, *l2)?);
                }
                Ok(Value::Array(Rc::new(RefCell::new(vs))))
            }
            Expr::DictLit(pairs, l2) => {
                // D112：同上——字典键值对 >65535 树端同罚（VM bytecode.rs 同文同位）
                if pairs.len() > 65535 {
                    return Err(Diag::run(*l2, "字典键值对个数超出上限 65535"));
                }
                let mut d = DictInner::new();
                for (ke, ve) in pairs {
                    let kv = self.eval(ke, sc, *l2)?;
                    let key = match kv {
                        Value::Str(s) => s.as_str().to_owned(),
                        v => return Err(ops::err_key_text(*l2, type_name(&v))),
                    };
                    let vv = self.eval(ve, sc, *l2)?;
                    d.set(key, vv);
                }
                Ok(Value::Dict(Rc::new(RefCell::new(d))))
            }
            Expr::UnaryNeg(e2) => {
                let v = self.eval(e2, sc, line)?;
                match v {
                    Value::Small(n) => match n.checked_neg() {
                        Some(neg) => Ok(Value::Small(neg)),
                        // D098：i64::MIN 取负——曾 debug panic/release 回绕，升 BigInt 与 Int 路径同判
                        None => Ok(crate::value::norm_bigint(-BigInt::from(n))),
                    },
                    Value::Int(n) => Ok(crate::value::norm_bigint(-n)),
                    Value::Float(f) => Ok(Value::Float(-f)),
                    v => Err(Diag::run(
                        line,
                        format!("负号只能用于数，得到 {}", type_name(&v)),
                    )),
                }
            }
            Expr::BitNot(e2) => {
                // D229：位反符号直落内置臂（builtins::call——语义＝位反 逐字同；
                // VM/原生经 LoadBuiltin+Call 同达同一臂——三端单一实现）
                let v = self.eval(e2, sc, line)?;
                builtins::call("位反", vec![v], line)
            }
            Expr::UnaryNot(e2) => {
                let v = self.eval(e2, sc, line)?;
                match v {
                    Value::Bool(b) => Ok(Value::Bool(!b)),
                    v => Err(Diag::run(
                        line,
                        format!("非 只能用于真假值，得到 {}", type_name(&v)),
                    )),
                }
            }
            Expr::Binary(op, a, b) => {
                // 且/或：操作数严格布尔（D025）——kw 与 VM JumpIfFalse/True 同为
                // 「条件」（严查 2026-10-28 三端同文：曾「且 的左边/右边」分文）
                if *op == BinOp::And {
                    let l = self.eval(a, sc, line)?;
                    if !ops::as_bool(l, line, "条件")? {
                        return Ok(Value::Bool(false));
                    }
                    let r = self.eval(b, sc, line)?;
                    return Ok(Value::Bool(ops::as_bool(r, line, "条件")?));
                }
                if *op == BinOp::Or {
                    let l = self.eval(a, sc, line)?;
                    if ops::as_bool(l, line, "条件")? {
                        return Ok(Value::Bool(true));
                    }
                    let r = self.eval(b, sc, line)?;
                    return Ok(Value::Bool(ops::as_bool(r, line, "条件")?));
                }
                if matches!(
                    *op,
                    BinOp::BitAnd | BinOp::BitOr | BinOp::Shl | BinOp::Shr
                ) {
                    // D229：位符号直落内置臂（语义＝对应内置逐字同——VM/原生经
                    // LoadBuiltin+Call 同达同一臂；树端此处构造恒等）
                    let va = self.eval(a, sc, line)?;
                    let vb = self.eval(b, sc, line)?;
                    let name = match op {
                        BinOp::BitAnd => "位与",
                        BinOp::BitOr => "位或",
                        BinOp::Shl => "左移",
                        _ => "右移",
                    };
                    return builtins::call(name, vec![va, vb], line);
                }
                let va = self.eval(a, sc, line)?;
                let vb = self.eval(b, sc, line)?;
                self.arith(*op, va, vb, line)
            }
            Expr::Compare { first, chain } => {
                let mut cur = self.eval(first, sc, line)?;
                for (op, rhs) in chain {
                    let rv = self.eval(rhs, sc, line)?;
                    let ok = self.cmp_pair(*op, &cur, &rv, line)?;
                    if !ok {
                        return Ok(Value::Bool(false));
                    }
                    cur = rv;
                }
                Ok(Value::Bool(true))
            }
            Expr::Call(callee, args, l2) => {
                // D098：求值顺序立法＝从左到右（Rust Reference「left to right as
                // written」/Python 同）——被调表达式先于实参求值；曾实参先，副作用
                // 观察顺序与 VM/原生分裂。Ident 直查与 eval(Ident) 分支语义等价
                // （变量→预扫 die→内置回退→未定义 die 同文），统一走 eval 消除特判。
                let cv = self.eval(callee, sc, *l2)?;
                let mut vs = vec![];
                for a in args {
                    vs.push(self.eval(a, sc, *l2)?);
                }
                self.call_value(cv, &vs, *l2)
            }
            Expr::Index(target, idx, l2) => {
                let tv = self.eval(target, sc, *l2)?;
                let iv = self.eval(idx, sc, *l2)?;
                match (&tv, &iv) {
                    (Value::Array(a), Value::Small(i)) => {
                        let len = a.borrow().len();
                        let ii = ops::norm_index_i64(*i, len, *l2)?;
                        Ok(a.borrow()[ii].clone())
                    }
                    (Value::Array(a), Value::Int(i)) => {
                        let len = a.borrow().len();
                        let ii = ops::norm_index(i, len, *l2)?;
                        Ok(a.borrow()[ii].clone())
                    }
                    (Value::Dict(d), Value::Str(k)) => match d.borrow().get(k) {
                        Some(v) => Ok(v),
                        None => Err(ops::err_dict_missing(*l2, k)),
                    },
                    (Value::Array(_), v) => Err(ops::err_idx_int(*l2, type_name(v))),
                    // D320：文案单源（ops）——原为 VM index_get 的第三份副本。
                    (Value::Dict(_), v) => Err(ops::err_key_text(*l2, type_name(v))),
                    (v, _) => Err(ops::err_only_idx(*l2, type_name(v))),
                }
            }
            Expr::FnLit(params, body, l2) => {
                let _ = l2;
                // D186：缺省式内的闭包捕获过滤视图——后参即使稍后绑定也不可见。
                // D188：只有捕获作用域**就是**缺省求值帧时才装视图（词法站位）；
                // 缺省期被调函数体内的 lambda（帧不同）不受影响——曾按动态期
                // 一律过滤，把被调函数局部误跳过定义帧（树独有分裂）。
                let scope = match &self.default_gate {
                    Some((gate, hidden)) if Rc::ptr_eq(sc, gate) => Scope::filtered(sc, hidden),
                    _ => sc.clone(),
                };
                Ok(Value::Func(Rc::new(Closure {
                    name: None,
                    params: params.clone(),
                    body: body.clone(),
                    scope,
                })))
            }
        }
    }

    fn call_value(&mut self, v: Value, args: &[Value], line: usize) -> Res<Value> {
        match v {
            Value::Func(c) => self.call_closure(&c, args, line),
            // D075：内置一等值——变量/数组/闭包捕获里的内置名在此统一调用
            // D108b：注入求值上下文（排序键形回调用户函数；其余内置不消费）
            Value::Builtin(name) => {
                let mut ap =
                    |f: &Value, a: Vec<Value>, ln: usize| self.call_value(f.clone(), &a, ln);
                builtins::call_with(&name, args.to_vec(), line, Some(&mut ap))
            }
            v => Err(Diag::run(
                line,
                format!("只能调用函数，得到 {}", type_name(&v)),
            )),
        }
    }

    fn arith(&mut self, op: BinOp, a: Value, b: Value, line: usize) -> Res<Value> {
        ops::arith(op, a, b, line)
    }

    fn cmp_pair(&mut self, op: CmpOp, a: &Value, b: &Value, line: usize) -> Res<bool> {
        ops::cmp(op, a, b, line)
    }
}

impl Default for Interp {
    fn default() -> Self {
        Self::new()
    }
}

/// 赋值目标容器与键
pub enum Tgt {
    Arr(Rc<RefCell<Vec<Value>>>),
    Dct(Rc<RefCell<DictInner>>),
}
pub enum Key {
    Idx(BigInt),
    Key(String),
}

fn read_elem(t: &Tgt, k: &Key, line: usize) -> Res<Value> {
    match (t, k) {
        (Tgt::Arr(a), Key::Idx(i)) => {
            let len = a.borrow().len();
            let ii = ops::norm_index(i, len, line)?;
            Ok(a.borrow()[ii].clone())
        }
        // D320：文案单源（ops）；此处键必为 Key::Key ⇒ 类型名恒「文字」。
        (Tgt::Arr(_), _) => Err(ops::err_idx_int(line, "文字")),
        (Tgt::Dct(d), Key::Key(s)) => match d.borrow().get(s) {
            Some(v) => Ok(v),
            None => Err(ops::err_dict_missing(line, s)),
        },
        // 此处键必为 Key::Idx ⇒ 类型名恒「数」。
        (Tgt::Dct(_), _) => Err(ops::err_key_text(line, "数")),
    }
}

fn write_elem(t: &Tgt, k: &Key, v: Value, line: usize) -> Res<()> {
    match (t, k) {
        (Tgt::Arr(a), Key::Idx(i)) => {
            let len = a.borrow().len();
            let ii = ops::norm_index(i, len, line)?;
            a.borrow_mut()[ii] = v;
            Ok(())
        }
        (Tgt::Arr(_), _) => Err(ops::err_idx_int_set(line)),
        (Tgt::Dct(d), Key::Key(s)) => {
            d.borrow_mut().set(s.clone(), v);
            Ok(())
        }
        (Tgt::Dct(_), _) => Err(ops::err_key_text_set(line)),
    }
}

/// 值版读（D125：纯下标赋值的链式中间读）——vm.rs index_get 逐臂同文
fn read_elem_val(v: &Value, k: &Key, line: usize) -> Res<Value> {
    match (v, k) {
        (Value::Array(a), Key::Idx(i)) => {
            let len = a.borrow().len();
            let ii = ops::norm_index(i, len, line)?;
            Ok(a.borrow()[ii].clone())
        }
        (Value::Array(_), Key::Key(s)) => {
            Err(ops::err_idx_int(line, type_name(&Value::Str(s.clone().into()))))
        }
        (Value::Dict(d), Key::Key(s)) => match d.borrow().get(s) {
            Some(v) => Ok(v),
            None => Err(ops::err_dict_missing(line, s)),
        },
        (Value::Dict(_), _) => Err(ops::err_key_text(line, "数")),
        (v, _) => Err(ops::err_only_idx(line, type_name(v))),
    }
}

/// 值版写（D125：纯下标赋值的写执行处检查）——vm.rs index_set 逐臂同文
fn write_elem_val(v: &Value, k: &Key, val: Value, line: usize) -> Res<()> {
    match (v, k) {
        (Value::Array(a), Key::Idx(i)) => {
            let len = a.borrow().len();
            let ii = ops::norm_index(i, len, line)?;
            a.borrow_mut()[ii] = val;
            Ok(())
        }
        (Value::Array(_), _) => Err(ops::err_idx_int_set(line)),
        (Value::Dict(d), Key::Key(s)) => {
            d.borrow_mut().set(s.clone(), val);
            Ok(())
        }
        (Value::Dict(_), _) => Err(ops::err_key_text_set(line)),
        (_, _) => Err(ops::err_only_idx_set(line)),
    }
}
