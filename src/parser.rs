use crate::ast::*;
use crate::diag::{Diag, Res};
use crate::token::{StrPart, Tok};
use num_bigint::BigInt;
use std::sync::atomic::{AtomicBool, Ordering};

/// D386 2a：parser 直降开关。**2b-5 起命令行翻默认开**（`set_direct(true)`）；
/// 静态缺省仍为 false——库内 `parse()` 的旧行为逐字不动，只有要直降的入口显式置位。
/// 关时 `类型` 声明仍按普通标识符解析（随后由编译器报未定义，等同旧行为）。
static DIRECT: AtomicBool = AtomicBool::new(false);

pub fn set_direct(v: bool) {
    DIRECT.store(v, Ordering::Relaxed);
}

fn direct_on() -> bool {
    DIRECT.load(Ordering::Relaxed)
}

/// D386 2d：跨文件契约（`--契`／`--契表`）——与同文件 `类型`/`记录` 声明同形的
/// 契约表条目；`record` 仅 `记录` 声明为真（契约表 v2 第 5 列「录」承载，1 记录／0 普通）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractType {
    pub name: String,
    pub ctors: Vec<(String, Vec<String>)>,
    pub record: bool,
}

static CONTRACTS: std::sync::Mutex<Vec<ContractType>> = std::sync::Mutex::new(Vec::new());
static CONTRACTS_PINNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// CLI 入口装载显式 `--契`／`--契表`（或库调用方显式注入）后设置：同时置「钉住」
/// 标记，后续 `.tansnowlint` 自动发现不再覆盖（显式旗标恒优先，同 `--配置` 律）。
pub fn set_contracts(v: Vec<ContractType>) {
    if let Ok(mut g) = CONTRACTS.lock() {
        *g = v;
        CONTRACTS_PINNED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// 显式契约是否已钉住（仅 `set_contracts` 置位；进程内默认 false）。
pub fn contracts_pinned() -> bool {
    CONTRACTS_PINNED.load(std::sync::atomic::Ordering::SeqCst)
}

/// 按 `.tansnowlint` `契约` 自动发现的契约注入：仅在未钉住时生效；空表表示当前
/// 文档未声明契约（防止同进程连续处理多文档时把上一文档的契约串到下一文档）。
pub fn set_contracts_auto(v: Vec<ContractType>) {
    if !contracts_pinned() {
        if let Ok(mut g) = CONTRACTS.lock() {
            if !CONTRACTS_PINNED.load(std::sync::atomic::Ordering::SeqCst) {
                *g = v;
            }
        }
    }
}

fn global_contracts() -> Vec<ContractType> {
    CONTRACTS.lock().map(|g| g.clone()).unwrap_or_default()
}

fn type_defs_with(contracts: &[ContractType]) -> Vec<TypeDef> {
    contracts
        .iter()
        .map(|c| TypeDef {
            name: c.name.clone(),
            record: c.record,
            ctors: c
                .ctors
                .iter()
                .map(|(n, fs)| CtorDef {
                    name: n.clone(),
                    fields: fs.clone(),
                })
                .collect(),
        })
        .collect()
}

fn contract_types_of(defs: &[TypeDef]) -> Vec<ContractType> {
    defs.iter()
        .map(|t| ContractType {
            name: t.name.clone(),
            record: t.record,
            ctors: t
                .ctors
                .iter()
                .map(|c| (c.name.clone(), c.fields.clone()))
                .collect(),
        })
        .collect()
}

/// BT 弧：英文软关键字孪生（`类型/type`、`匹配/match`、`则/then`、`穷尽/exhaustive`、
/// `视/view`、`作/as`、`剩/rest`、`开/open`、`随/with`）。只在语法位经本判定识别；词法零改动，
/// 其余位置仍是普通标识符（规划稿 2026-12-15 §5.1）。
fn soft_kw(n: &str, zh: &str, en: &str) -> bool {
    n == zh || n == en
}

pub struct Parser<'a> {
    t: &'a [Tok],
    ln: &'a [usize],
    /// D203：每 token 行内码点列（1 起）——与 ln 平行
    cl: &'a [usize],
    i: usize,
    /// D074：表达式嵌套深度——解析期单点拦截，下游永不见深嵌套
    depth: usize,
    /// D098：深度峰值——槽内解析共享外层预算后写回（与自举「同一解析器累计」同语义）
    peak: usize,
    /// D095：语句嵌套深度（块体递归）——与表达式计数独立，避免互扰
    depth_stmt: usize,
    /// D112：链节预算——单表达式内二元/比较链节累计数（min==0.0 复位），
    /// 堵 D074 对 `1+1+…` 长链的盲区（cont 循环迭代不增 depth）
    links: u32,
    /// D139 容忍模式（仅诊断驱动消费——parse() 契约一字不动）：
    /// 语句级恢复＋多诊断收集。执行路径永不见此模式。
    tol: bool,
    diags: Vec<Diag>,
    capped: bool,
    err_lines: Vec<usize>,
    /// D386 2a：parser 直降（顶层 `类型` 声明）——仅顶层解析循环使用；
    /// 槽内子解析器恒关（模板槽不属直降面）。
    direct: bool,
    /// D386 2a-2：同文件类型表（短构造名 → 类型/字段序）；声明先于匹配。
    type_defs: Vec<TypeDef>,
    /// D386 2a-2：匹配块编号（`_匹配N_主`/`_匹配N_臂`，与 `库/匹配` 同基）。
    match_seq: usize,
    /// D386 2a-2b：视图编号（`_视N`，与 `库/匹配` 同基；按源码出现序递增）。
    view_seq: usize,
    /// D 弧 P3 续作第 5 批：直降面的值匹配静态告警旁路（W1–W3；不改 AST）。
    warns: Vec<ParseWarn>,
}

/// 直降面旁路告警（D 弧 P3 续作第 5 批）：W1 臂未交值／W2 跳出穿臂／
/// W3 占用保留前缀。码为 `lint.rs` 稳定 slug；只供 `--check`/LSP 诊断汇流。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseWarn {
    pub line: usize,
    pub col: Option<usize>,
    pub code: &'static str,
    pub msg: String,
}

pub fn parse(toks: &[Tok], lines: &[usize], cols: &[usize]) -> Res<Vec<Stmt>> {
    let cs = global_contracts();
    parse_with_contracts(toks, lines, cols, direct_on(), &cs)
}

pub fn parse_with(toks: &[Tok], lines: &[usize], cols: &[usize], direct: bool) -> Res<Vec<Stmt>> {
    let cs = global_contracts();
    parse_with_contracts(toks, lines, cols, direct, &cs)
}

/// D386 2d：显式契约表入口（不读全局；测试/嵌入方用）。
pub fn parse_with_contracts(
    toks: &[Tok],
    lines: &[usize],
    cols: &[usize],
    direct: bool,
    contracts: &[ContractType],
) -> Res<Vec<Stmt>> {
    let mut p = Parser {
        t: toks,
        ln: lines,
        cl: cols,
        i: 0,
        depth: 0,
        peak: 0,
        depth_stmt: 0,
        links: 0,
        tol: false,
        diags: vec![],
        capped: false,
        err_lines: vec![],
        direct,
        type_defs: type_defs_with(contracts),
        match_seq: 0,
        view_seq: 0,
        warns: vec![],
    };
    let mut out = vec![];
    p.skip_nl();
    while p.i < p.t.len() {
        if p.direct && p.record_decl_start() {
            out.push(p.record_decl()?);
        } else if p.direct && p.type_decl_start() {
            out.push(p.type_decl()?);
        } else {
            out.extend(p.stmt_multi()?);
        }
        p.skip_nl();
    }
    Ok(out)
}

/// D139 容忍解析：多诊断收集（语句级恢复——Go partial AST 精华、Bad 节点
/// 糟粕裁弃；上限＝不同行 10——Go 同判）。只供诊断驱动（--check/--lsp）；
/// 执行路径恒走 parse()（首错即止——rustc 同轨）。
pub fn parse_tolerant(toks: &[Tok], lines: &[usize], cols: &[usize]) -> (Vec<Stmt>, Vec<Diag>) {
    let cs = global_contracts();
    parse_tolerant_contracts(toks, lines, cols, &cs)
}

/// D 弧 P3 续作第 5 批：容忍解析＋直降旁路告警（W1–W3）三元出口；
/// `parse_tolerant` 保持原二元签名（既有调用零改）。
pub fn parse_tolerant_with_warnings(
    toks: &[Tok],
    lines: &[usize],
    cols: &[usize],
) -> (Vec<Stmt>, Vec<Diag>, Vec<ParseWarn>) {
    let cs = global_contracts();
    parse_tolerant_contracts_warnings(toks, lines, cols, &cs)
}

pub fn parse_tolerant_contracts(
    toks: &[Tok],
    lines: &[usize],
    cols: &[usize],
    contracts: &[ContractType],
) -> (Vec<Stmt>, Vec<Diag>) {
    let (stmts, diags, _) = parse_tolerant_contracts_warnings(toks, lines, cols, contracts);
    (stmts, diags)
}

pub fn parse_tolerant_contracts_warnings(
    toks: &[Tok],
    lines: &[usize],
    cols: &[usize],
    contracts: &[ContractType],
) -> (Vec<Stmt>, Vec<Diag>, Vec<ParseWarn>) {
    let mut p = Parser {
        t: toks,
        ln: lines,
        cl: cols,
        i: 0,
        depth: 0,
        peak: 0,
        depth_stmt: 0,
        links: 0,
        tol: true,
        diags: vec![],
        capped: false,
        err_lines: vec![],
        direct: direct_on(),
        type_defs: type_defs_with(contracts),
        match_seq: 0,
        view_seq: 0,
        warns: vec![],
    };
    let mut out = vec![];
    p.skip_nl();
    while p.i < p.t.len() {
        if p.capped {
            break;
        }
        if matches!(p.peek(), Some(Tok::RBrace)) {
            let line = p.line();
            p.note_diag(Diag::parse(line, format!("此处不应出现 {}", crate::lexer::tok_label(&Tok::RBrace))).at(p.col()));
            p.i += 1;
            p.skip_nl();
            continue;
        }
        // 2c：容忍路径同走直降面——顶层 `类型` 与 parse() 同判（--check／--lsp
        // 须与执行路径同语法；从前此处恒按非直降解析，直降源在编辑器面整片假红）
        if p.direct && p.record_decl_start() {
            match p.record_decl() {
                Ok(s) => out.push(s),
                Err(d) => {
                    let el = d.line;
                    p.note_diag(d);
                    if p.capped {
                        break;
                    }
                    p.recover(el, false);
                }
            }
            p.skip_nl();
            continue;
        }
        if p.direct && p.type_decl_start() {
            match p.type_decl() {
                Ok(s) => out.push(s),
                Err(d) => {
                    let el = d.line;
                    p.note_diag(d);
                    if p.capped {
                        break;
                    }
                    p.recover(el, false);
                }
            }
            p.skip_nl();
            continue;
        }
        match p.stmt_multi() {
            Ok(mut ss) => out.append(&mut ss),
            Err(d) => {
                let el = d.line;
                p.note_diag(d);
                if p.capped {
                    break;
                }
                p.recover(el, false);
            }
        }
        p.skip_nl();
    }
    (out, p.diags, p.warns)
}

/// D 弧 P3 续作第 5 批：脱糖保留前缀 `_匹配N` / `_契N` / `_视N`（N 一位以上 ASCII 数字）。
fn is_reserved_match_prefix(w: &str) -> bool {
    let rest = w
        .strip_prefix("_匹配")
        .or_else(|| w.strip_prefix("_契"))
        .or_else(|| w.strip_prefix("_视"));
    matches!(rest, Some(r) if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
}

/// 语句首词集（恢复同步集——ASI 法律使行界即天然同步点）
fn is_stmt_start(t: &Tok) -> bool {
    matches!(
        t,
        Tok::KwName
            | Tok::KwIf
            | Tok::KwWhile
            | Tok::KwLoop
            | Tok::KwTry
            | Tok::KwFn
            | Tok::KwText
            | Tok::KwBreak
            | Tok::KwContinue
            | Tok::KwError
            | Tok::KwResult
            | Tok::Ident(_)
    )
}

/// 续行首集（行首二元运算符/逗号＝上句残尾——继续吞行）
fn is_cont_start(t: &Tok) -> bool {
    matches!(
        t,
        Tok::Plus
            | Tok::Minus
            | Tok::Star
            | Tok::Slash
            | Tok::SlashSlash
            | Tok::Percent
            | Tok::Caret
            | Tok::EqEq
            | Tok::NotEq
            | Tok::Lt
            | Tok::Le
            | Tok::Gt
            | Tok::Ge
            | Tok::KwAnd
            | Tok::KwOr
            | Tok::Comma
    )
}

fn is_compound(t: &Tok) -> bool {
    matches!(
        t,
        Tok::PlusEq
            | Tok::MinusEq
            | Tok::StarEq
            | Tok::SlashEq
            | Tok::IntDivEq
            | Tok::PercentEq
            | Tok::PowEq
            | Tok::AmpEq
            | Tok::PipeEq
            | Tok::ShlEq
            | Tok::ShrEq
            | Tok::AmpBitClrEq
    )
}

fn compound_op(t: &Tok) -> Option<BinOp> {
    Some(match t {
        Tok::PlusEq => BinOp::Add,
        Tok::MinusEq => BinOp::Sub,
        Tok::StarEq => BinOp::Mul,
        Tok::SlashEq => BinOp::Div,
        Tok::IntDivEq => BinOp::IntDiv,
        Tok::PercentEq => BinOp::Mod,
        Tok::PowEq => BinOp::Pow,
        Tok::AmpEq => BinOp::BitAnd,
        Tok::AmpBitClrEq => BinOp::BitAnd,
        Tok::PipeEq => BinOp::BitOr,
        Tok::ShlEq => BinOp::Shl,
        Tok::ShrEq => BinOp::Shr,
        _ => return None,
    })
}

fn is_cmp(t: &Tok) -> bool {
    matches!(
        t,
        Tok::EqEq | Tok::NotEq | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge
    )
}

fn cmp_op(t: &Tok) -> Option<CmpOp> {
    Some(match t {
        Tok::EqEq => CmpOp::Eq,
        Tok::NotEq => CmpOp::Ne,
        Tok::Lt => CmpOp::Lt,
        Tok::Le => CmpOp::Le,
        Tok::Gt => CmpOp::Gt,
        Tok::Ge => CmpOp::Ge,
        _ => return None,
    })
}

fn place_to_expr(p: Place, line: usize) -> Expr {
    match p {
        Place::Var(n) => Expr::Ident(n),
        Place::Index(base, idx) => Expr::Index(Box::new(place_to_expr(*base, line)), idx, line),
    }
}

/// D386 2a：文字字面量（契约表标签/字段名用）——与 `文` 字面量同表示。
fn str_lit(s: &str) -> Expr {
    Expr::Str(vec![StrPartE::Lit(s.to_string())])
}

/// D386 2a-2：直降面的最小类型表（同文件、声明先于匹配）。
#[derive(Clone)]
struct CtorDef {
    name: String,
    fields: Vec<String>,
}

#[derive(Clone)]
struct TypeDef {
    name: String,
    ctors: Vec<CtorDef>,
    /// R 弧：`记录 名 { 字段… }` 声明（单构造且构造名＝类型名；字段选择器/短构造糖只认它）。
    record: bool,
}

/// D386 2a-2：语句位匹配的直降模式——核心形＋2a-2b（或/剩/开/视）。
/// 不认识的形显式报错，不静默错编译。
#[derive(Clone)]
enum Pat {
    Wild,
    Bind(String),
    Num(Expr),
    Range {
        lo: Expr,
        hi: Expr,
        lo_open: bool,
        hi_open: bool,
    },
    Str(Expr),
    Bool(bool),
    Null,
    Ctor {
        ty: String,
        name: String,
        subs: Vec<Pat>,
    },
    Array(Vec<Pat>),
    /// D386 2a-2b：数组 rest——至多一处，只能出现在数组项位。
    Rest(Option<String>),
    Dict(Vec<(Expr, Pat)>),
    /// D386 2a-2b：`或` 支；解析后由 `expand_or` 展成同层候选。
    Or(Vec<Pat>),
    /// D386 2a-2b：`视 f(子模式)`；`id` 与脱糖 `_视N` 同基。
    View {
        id: usize,
        name: Expr,
        sub: Box<Pat>,
    },
    As(Box<Pat>, Option<String>),
}

/// D386 2a-2b：视图位点——`视 f(子)` 的一次调用；形状闸与残余条件分开，
/// 对齐 `库/匹配._推臂` 的「父结构→视图调用→形状闸→同层值条件」。
#[derive(Clone)]
struct ViewSite {
    id: usize,
    name: Expr,
    input: Expr,
    shape: Option<Expr>,
    residual: Option<Expr>,
}

fn p_call1(name: &str, arg: Expr, line: usize) -> Expr {
    Expr::Call(Box::new(Expr::Ident(name.to_string())), vec![arg], line)
}

fn p_member_call(obj: &str, name: &str, args: Vec<Expr>, line: usize) -> Expr {
    Expr::Call(
        Box::new(Expr::Index(
            Box::new(Expr::Ident(obj.to_string())),
            Box::new(str_lit(name)),
            line,
        )),
        args,
        line,
    )
}

fn p_eq(a: Expr, b: Expr) -> Expr {
    Expr::Compare {
        first: Box::new(a),
        chain: vec![(CmpOp::Eq, Box::new(b))],
    }
}

fn p_cmp(a: Expr, op: CmpOp, b: Expr) -> Expr {
    Expr::Compare {
        first: Box::new(a),
        chain: vec![(op, Box::new(b))],
    }
}

fn p_and(a: Expr, b: Expr) -> Expr {
    Expr::Binary(BinOp::And, Box::new(a), Box::new(b))
}

fn fold_and(parts: Vec<Expr>) -> Option<Expr> {
    parts.into_iter().reduce(p_and)
}

fn p_idx(base: &Expr, i: usize, line: usize) -> Expr {
    Expr::Index(
        Box::new(base.clone()),
        Box::new(Expr::Int(BigInt::from(i))),
        line,
    )
}

fn p_index(base: &Expr, idx: Expr, line: usize) -> Expr {
    Expr::Index(Box::new(base.clone()), Box::new(idx), line)
}

fn p_type_is(path: &Expr, tag: &str, line: usize) -> Expr {
    p_eq(p_call1("类型", path.clone(), line), str_lit(tag))
}

fn p_int(i: usize) -> Expr {
    Expr::Int(BigInt::from(i))
}

fn p_len(path: &Expr, line: usize) -> Expr {
    p_call1("长度", path.clone(), line)
}

fn p_sub(a: Expr, b: Expr) -> Expr {
    Expr::Binary(BinOp::Sub, Box::new(a), Box::new(b))
}

fn p_view_val(id: usize, line: usize) -> Expr {
    p_idx(&Expr::Ident(format!("_视{}", id)), 1, line)
}

/// D386 2a-2b：`_叉表` 同旨——把各子模式的或候选做笛卡尔积；空表一组空。
fn pat_cartesian(parts: &[Pat]) -> Vec<Vec<Pat>> {
    if parts.is_empty() {
        return vec![vec![]];
    }
    let first = expand_or(&parts[0]);
    let tail = pat_cartesian(&parts[1..]);
    let mut out = vec![];
    for a in first {
        for b in &tail {
            let mut group = vec![a.clone()];
            group.extend(b.iter().cloned());
            out.push(group);
        }
    }
    out
}

/// D386 2a-2b：`库/匹配._展或` 的直降镜像——任意深度 `或` 展成同层候选，
/// 构造/数组/字典做叉积，`作`/`视` 递归分配；支序保持。
fn expand_or(p: &Pat) -> Vec<Pat> {
    match p {
        Pat::Or(bs) => bs.iter().flat_map(expand_or).collect(),
        Pat::As(inner, name) => expand_or(inner)
            .into_iter()
            .map(|v| Pat::As(Box::new(v), name.clone()))
            .collect(),
        Pat::View { id, name, sub } => expand_or(sub)
            .into_iter()
            .map(|v| Pat::View {
                id: *id,
                name: name.clone(),
                sub: Box::new(v),
            })
            .collect(),
        Pat::Ctor { ty, name, subs } => pat_cartesian(subs)
            .into_iter()
            .map(|group| Pat::Ctor {
                ty: ty.clone(),
                name: name.clone(),
                subs: group,
            })
            .collect(),
        Pat::Array(subs) => pat_cartesian(subs)
            .into_iter()
            .map(Pat::Array)
            .collect(),
        Pat::Dict(pairs) => {
            let subs: Vec<Pat> = pairs.iter().map(|(_, p)| p.clone()).collect();
            pat_cartesian(&subs)
                .into_iter()
                .map(|group| {
                    Pat::Dict(
                        pairs
                            .iter()
                            .zip(group)
                            .map(|((k, _), p)| (k.clone(), p))
                            .collect(),
                    )
                })
                .collect()
        }
        _ => vec![p.clone()],
    }
}

/// 顶层构造标签（`作` 递归其内；与 `库/匹配._收标` 同界——嵌套载荷不参与穷尽）。
fn pat_top_ctor(p: &Pat) -> Option<(&str, &str)> {
    match p {
        Pat::Ctor { ty, name, .. } => Some((ty, name)),
        Pat::As(inner, _) => pat_top_ctor(inner),
        _ => None,
    }
}

/// D386 2a-2b：一条展开臂的终段——无卫 `臂=序；绑定；体`；有卫 `绑定；如果 卫 { 臂=序；体 }`。
fn arm_terminal(
    arm: &str,
    seq: usize,
    guard: Option<Expr>,
    body: Vec<Stmt>,
    bindings: Vec<Stmt>,
    pos: crate::ast::Pos,
) -> Vec<Stmt> {
    if let Some(g) = guard {
        let mut inner = bindings;
        let mut gbody = vec![Stmt::Assign(arm.to_string(), p_int(seq), pos)];
        gbody.extend(body);
        inner.push(Stmt::If {
            arms: vec![(g, gbody)],
            els: None,
            pos,
        });
        inner
    } else {
        let mut inner = vec![Stmt::Assign(arm.to_string(), p_int(seq), pos)];
        inner.extend(bindings);
        inner.extend(body);
        inner
    }
}



impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }

    /// D386 2a：顶层 `类型 名 {` 的软关键字识别——必须同行三连
    /// （`类型` 仍是 Ident，`类型 = 1` / `类型(…)` 都不拦）。
    fn type_decl_start(&self) -> bool {
        matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "类型", "type"))
            && matches!(self.t.get(self.i + 1), Some(Tok::Ident(_)))
            && matches!(self.t.get(self.i + 2), Some(Tok::LBrace))
    }

    /// D386 2a：顶层类型声明 → `名 名 = 契.立(【名】, [[【构】, 【字段】…], …])`。
    /// 与 `库/匹配` 的 `类型` 脱糖产物同形；本幕只认 ASCII 逗号与括号，
    /// 不做构造糖／字段糖／跨文件契约（2a-2/2d 再抬）。
    fn type_decl(&mut self) -> Res<Stmt> {
        let pos = crate::ast::Pos {
            line: self.line(),
            col: self.col(),
        };
        let line = pos.line;
        self.i += 1; // 类型
        let name = match self.peek() {
            Some(Tok::Ident(n)) => n.clone(),
            _ => return Err(Diag::parse(line, "「类型」后缺类型名").at(self.col())),
        };
        self.i += 1;
        if !matches!(self.peek(), Some(Tok::LBrace)) {
            return Err(Diag::parse(line, format!("类型「{}」缺「{{」", name)).at(self.col()));
        }
        self.i += 1;
        let mut ctors: Vec<(String, Vec<String>)> = vec![];
        let mut ctor_seen = std::collections::HashSet::new();
        loop {
            self.skip_nl();
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.i += 1;
                    break;
                }
                None => {
                    return Err(
                        Diag::parse(self.line(), format!("类型「{}」的块未闭合", name)).at(self.col()),
                    )
                }
                _ => {}
            }
            // `|` 前缀（类型块的竖线分隔形；全角 `｜` 词法层暂不认）
            if matches!(self.peek(), Some(Tok::Pipe)) {
                self.i += 1;
            }
            let ctor = match self.bump() {
                Some(Tok::Ident(n)) => n,
                _ => {
                    return Err(Diag::parse(self.line(), "类型块内需要构造名").at(self.col()))
                }
            };
            if !ctor_seen.insert(ctor.clone()) {
                return Err(Diag::parse(
                    self.line(),
                    format!("类型块内构造「{}」重复", ctor),
                )
                .at(self.col()));
            }
            let mut fields = vec![];
            if matches!(self.peek(), Some(Tok::LParen)) {
                self.i += 1;
                if matches!(self.peek(), Some(Tok::RParen)) {
                    self.i += 1;
                } else {
                    loop {
                        let f = match self.bump() {
                            Some(Tok::Ident(n)) => n,
                            _ => {
                                return Err(Diag::parse(
                                    self.line(),
                                    format!("构造「{}」的字段名须是标识符", ctor),
                                )
                                .at(self.col()))
                            }
                        };
                        if f == "_" {
                            return Err(Diag::parse(
                                self.line(),
                                format!("构造「{}」的字段名不得为「_」", ctor),
                            )
                            .at(self.col()));
                        }
                        if fields.contains(&f) {
                            return Err(Diag::parse(
                                self.line(),
                                format!("构造「{}」的字段「{}」重复", ctor, f),
                            )
                            .at(self.col()));
                        }
                        fields.push(f);
                        match self.bump() {
                            Some(Tok::Comma) => continue,
                            Some(Tok::RParen) => break,
                            _ => {
                                return Err(Diag::parse(
                                    self.line(),
                                    format!("构造「{}」的字段表需要 , 或 )", ctor),
                                )
                                .at(self.col()))
                            }
                        }
                    }
                }
            }
            match self.peek() {
                Some(Tok::Newline) | Some(Tok::RBrace) => {}
                _ => {
                    return Err(Diag::parse(
                        self.line(),
                        format!("构造「{}」后只能跟「(字段…)」或行尾", ctor),
                    )
                    .at(self.col()))
                }
            }
            ctors.push((ctor, fields));
        }
        if ctors.is_empty() {
            return Err(Diag::parse(line, "类型块无构造").at(self.col()));
        }
        Ok(self.finish_type_decl(name, ctors, false, pos))
    }

    /// R 弧（规划稿 2026-12-15 §5.2）：顶层 `记录 名 { 字段, … }` 的软关键字识别。
    fn record_decl_start(&self) -> bool {
        matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "记录", "record"))
            && matches!(self.t.get(self.i + 1), Some(Tok::Ident(_)))
            && matches!(self.t.get(self.i + 2), Some(Tok::LBrace))
    }

    /// R 弧：记录声明 → 单构造契约声明（构造名＝类型名，字段声明序）。
    fn record_decl(&mut self) -> Res<Stmt> {
        let pos = crate::ast::Pos {
            line: self.line(),
            col: self.col(),
        };
        let line = pos.line;
        self.i += 1; // 记录
        let name = match self.peek() {
            Some(Tok::Ident(n)) => n.clone(),
            _ => return Err(Diag::parse(line, "「记录」后缺记录名").at(self.col())),
        };
        self.i += 1;
        if !matches!(self.peek(), Some(Tok::LBrace)) {
            return Err(Diag::parse(line, format!("记录「{}」缺「{{」", name)).at(self.col()));
        }
        self.i += 1;
        let mut fields: Vec<String> = vec![];
        loop {
            self.skip_nl();
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.i += 1;
                    break;
                }
                None => {
                    return Err(Diag::parse(
                        self.line(),
                        format!("记录「{}」的块未闭合", name),
                    )
                    .at(self.col()))
                }
                _ => {}
            }
            let f = match self.bump() {
                Some(Tok::Ident(n)) => n,
                _ => return Err(Diag::parse(self.line(), "记录块内字段名须是标识符").at(self.col())),
            };
            if f == "_" {
                return Err(Diag::parse(self.line(), "记录块内字段名不得为「_」").at(self.col()));
            }
            if fields.contains(&f) {
                return Err(Diag::parse(
                    self.line(),
                    format!("记录「{}」的字段「{}」重复", name, f),
                )
                .at(self.col()));
            }
            fields.push(f);
            self.skip_nl();
            match self.peek() {
                Some(Tok::Comma) => {
                    self.i += 1;
                    continue;
                }
                Some(Tok::RBrace) => {
                    self.i += 1;
                    break;
                }
                _ => {
                    return Err(Diag::parse(
                        self.line(),
                        format!("记录「{}」的字段表需要 , 或 }}", name),
                    )
                    .at(self.col()))
                }
            }
        }
        if fields.is_empty() {
            return Err(Diag::parse(line, "记录块无字段").at(self.col()));
        }
        Ok(self.finish_type_decl(name.clone(), vec![(name, fields)], true, pos))
    }

    fn finish_type_decl(
        &mut self,
        name: String,
        ctors: Vec<(String, Vec<String>)>,
        record: bool,
        pos: crate::ast::Pos,
    ) -> Stmt {
        let line = pos.line;
        self.type_defs.push(TypeDef {
            name: name.clone(),
            record,
            ctors: ctors
                .iter()
                .map(|(c, fs)| CtorDef {
                    name: c.clone(),
                    fields: fs.clone(),
                })
                .collect(),
        });
        let mut ctor_exprs = vec![];
        for (ctor, fields) in ctors {
            let mut row = vec![str_lit(&ctor)];
            for f in fields {
                row.push(str_lit(&f));
            }
            ctor_exprs.push(Expr::ArrayLit(row, line));
        }
        let callee = Expr::Index(
            Box::new(Expr::Ident("契".to_string())),
            Box::new(str_lit("立")),
            line,
        );
        let call = Expr::Call(
            Box::new(callee),
            vec![str_lit(&name), Expr::ArrayLit(ctor_exprs, line)],
            line,
        );
        Stmt::Let(name, call, pos)
    }

    /// R 弧：记录类型字段表（仅 `记录` 声明；普通单构造 `类型` 不启用字段选择器）。
    fn record_fields(&self, ty: &str) -> Option<Vec<String>> {
        for t in self.type_defs.iter().rev() {
            if t.name == ty {
                if t.record && t.ctors.len() == 1 {
                    return Some(t.ctors[0].fields.clone());
                }
                return None;
            }
        }
        None
    }

    fn record_field(&self, ty: &str, field: &str) -> Option<Vec<String>> {
        let fields = self.record_fields(ty)?;
        if fields.iter().any(|f| f == field) {
            Some(fields)
        } else {
            None
        }
    }
    fn line(&self) -> usize {
        // D190：越界（EOF）落到末记号行——曾回退 0，残缺输入报「第 0 行」，
        // LSP 端再经 saturating_sub(1) 落到文件首行（诊断错位）。行号 1 起
        // （Go token.Position／Python SyntaxError 同基）。
        *self
            .ln
            .get(self.i)
            .or_else(|| self.ln.last())
            .unwrap_or(&1)
    }
    /// D203：当前记号行内码点列（1 起；EOF 落末记号列——line() 同基）
    fn col(&self) -> usize {
        *self
            .cl
            .get(self.i)
            .or_else(|| self.cl.last())
            .unwrap_or(&1)
    }
    fn bump(&mut self) -> Option<Tok> {
        let t = self.t.get(self.i).cloned();
        self.i += 1;
        t
    }
    fn skip_nl(&mut self) {
        while matches!(self.peek(), Some(Tok::Newline)) {
            self.i += 1;
        }
    }

    /// 块体：已吃掉 {，解析到配对的 }
    fn block(&mut self) -> Res<Vec<Stmt>> {
        // D095：语句嵌套护栏（256）——块体是语句递归唯一入口，D074 同式。
        // 与表达式计数独立；三端同文（自举解析器.tsnow 块体 同位）。
        self.depth_stmt += 1;
        if self.depth_stmt > 256 {
            self.depth_stmt -= 1;
            let line = self.line();
            return Err(Diag::parse(line, "语句嵌套过深（护栏 256）").at(self.col()));
        }
        let r = self.block_inner();
        self.depth_stmt -= 1;
        r
    }

    fn block_inner(&mut self) -> Res<Vec<Stmt>> {
        let mut stmts = vec![];
        self.skip_nl();
        loop {
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.i += 1;
                    return Ok(stmts);
                }
                None => {
                    if self.tol {
                        let line = self.line();
                        self.note_diag(Diag::parse(line, "缺少 }").at(self.col()));
                        return Ok(stmts);
                    }
                    return Err(Diag::parse(self.line(), "缺少 }").at(self.col()));
                }
                _ => {
                    match self.stmt_multi() {
                        Ok(mut ss) => stmts.append(&mut ss),
                        Err(d) if self.tol => {
                            let el = d.line;
                            self.note_diag(d);
                            if self.capped {
                                return Ok(stmts);
                            }
                            self.recover(el, true);
                        }
                        Err(d) => return Err(d),
                    }
                    self.skip_nl();
                }
            }
        }
    }

    /// D139 恢复：弃坏语句余部，行界优先停位——rel 计花括号（自己的块闭
    /// RBrace 留给 block_inner 收）；续行首（运算符/逗号开头）继续吞。
    /// 坏语句未配对的 { 会让 rel 提前回零——结构偏移但不死循环（台账记）。
    fn recover(&mut self, err_line: usize, in_block: bool) {
        let mut rel: i32 = 0;
        loop {
            match self.peek() {
                None => return,
                Some(Tok::RBrace) if rel <= 0 => {
                    if in_block {
                        return; // 我的块闭——block_inner peek 收
                    }
                    self.i += 1; // 顶层散 }——顶层循环已记
                    return;
                }
                Some(Tok::LBrace) => {
                    rel += 1;
                    self.i += 1;
                }
                Some(Tok::RBrace) => {
                    rel -= 1;
                    self.i += 1;
                }
                Some(Tok::Newline) => {
                    self.i += 1;
                    if rel == 0 {
                        while matches!(self.peek(), Some(Tok::Newline)) {
                            self.i += 1;
                        }
                        if let Some(t) = self.peek() {
                            if self.line() > err_line && is_stmt_start(t) && !is_cont_start(t) {
                                return;
                            }
                        } else {
                            return;
                        }
                    }
                }
                Some(_) => {
                    self.i += 1;
                }
            }
        }
    }

    /// 诊断记入：同线仅记首错（Go「不同行前 10」同判）；达限记尾注断流
    fn note_diag(&mut self, d: Diag) {
        if self.capped {
            return;
        }
        if self.err_lines.contains(&d.line) {
            return;
        }
        if self.err_lines.len() >= 10 {
            self.capped = true;
            let n = d.line;
            self.diags
                .push(Diag::parse(n, "错误过多，余者从略（不同行上限 10）"));
            return;
        }
        self.err_lines.push(d.line);
        self.diags.push(d);
    }

    /// 参数表：(a, b = 默认值)
    fn params(&mut self) -> Res<Vec<Param>> {
        let line = self.line();
        let mut ps = vec![];
        if matches!(self.peek(), Some(Tok::RParen)) {
            self.i += 1;
            return Ok(ps);
        }
        // D385：重名查表用集合——旧 `ps.iter().any` 是 O(n²)，六万形参要 5 秒
        let mut seen = std::collections::HashSet::new();
        loop {
            let ppos = Pos {
                line: self.line(),
                col: self.col(),
            };
            let name = match self.bump() {
                Some(Tok::Ident(n)) => n,
                _ => return Err(Diag::parse(line, "参数需要是变量名").at(self.col())),
            };
            // D104：同名参数＝同层重名（与 名 同规）——曾静默取末值
            if !seen.insert(name.clone()) {
                return Err(Diag::parse(line, format!("参数名重复：{}", name)).at(self.col()));
            }
            let default = if matches!(self.peek(), Some(Tok::Eq)) {
                self.i += 1;
                Some(self.expr(0.0)?)
            } else {
                None
            };
            ps.push(Param { name, default, pos: ppos });
            // D385：形参个数上限 65535——Proto.nparams 是 u16：70000 个形参曾回绕成
            // 4464，调用少传 62536 个实参时 VM 静默接受（树端正确报「缺少参数」）。
            // 解析期显式停，三端同文（与 自举/解析器.tsnow 形参表 同位同文）。
            if ps.len() > 65535 {
                return Err(Diag::parse(self.line(), "函数参数个数超出上限 65535").at(self.col()));
            }
            // D385：诊断落点取越栏记号自身（与 args() 同律——旧取「(」行配下一记号列）
            match self.peek() {
                Some(Tok::Comma) => {
                    self.i += 1;
                    continue;
                }
                Some(Tok::RParen) => {
                    self.i += 1;
                    break;
                }
                _ => return Err(Diag::parse(self.line(), "参数表需要 , 或 )").at(self.col())),
            }
        }
        Ok(ps)
    }

    /// 调用实参表：吃掉 ( … )
    fn args(&mut self) -> Res<Vec<Expr>> {
        self.i += 1; // 吃 (
        let mut as_ = vec![];
        if matches!(self.peek(), Some(Tok::RParen)) {
            self.i += 1;
            return Ok(as_);
        }
        loop {
            as_.push(self.expr(0.0)?);
            // D385：诊断落点取越栏记号自身（旧取「(」所在行配下一记号的列——多行
            // 实参表里行列分属两个记号，caret 画错行；自举解析器 看行() 本就是本记号）
            match self.peek() {
                Some(Tok::Comma) => {
                    self.i += 1;
                    continue;
                }
                Some(Tok::RParen) => {
                    self.i += 1;
                    break;
                }
                _ => return Err(Diag::parse(self.line(), "参数表需要 , 或 )").at(self.col())),
            }
        }
        Ok(as_)
    }

    /// D386 2a-2：语句位 `匹配` 展开成多条语句；非匹配仍走 `stmt()`。
    fn stmt_multi(&mut self) -> Res<Vec<Stmt>> {
        if self.direct && self.match_stmt_start() {
            self.match_stmt(false)
        } else {
            Ok(vec![self.stmt()?])
        }
    }

    /// D386 2a-2：`匹配 (主体) {` 的行首识别——软关键字，只有“匹配＋(…)+{”
    /// 才算语句位匹配；普通函数调用 `匹配(x)` 不受影响。
    fn match_stmt_start(&self) -> bool {
        if !matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "匹配", "match")) {
            return false;
        }
        if !matches!(self.t.get(self.i + 1), Some(Tok::LParen)) {
            return false;
        }
        let mut depth = 0i32;
        let mut j = self.i + 1;
        while j < self.t.len() {
            match self.t[j] {
                Tok::LParen | Tok::LBracket | Tok::LBrace => depth += 1,
                Tok::RParen | Tok::RBracket | Tok::RBrace => {
                    depth -= 1;
                    if depth == 0 {
                        let mut k = j + 1;
                        while matches!(self.t.get(k), Some(Tok::Newline)) {
                            k += 1;
                        }
                        return matches!(self.t.get(k), Some(Tok::LBrace))
                            || matches!(self.t.get(k), Some(Tok::Ident(n)) if soft_kw(n, "穷尽", "exhaustive"));
                    }
                }
                _ => {}
            }
            j += 1;
        }
        false
    }

    /// D 弧 P3 续作第 5 批：直降面匹配臂旁路告警——token 级轻扫，镜像
    /// `库/匹配._臂警`（词法已剥注释/壳；函深/环深栈用 token 括号）；
    /// 只告警不改 AST/运行；W1/W2 仅值匹配（value=true），W3 语句/值皆报。
    fn scan_match_arm_warnings(
        &mut self,
        value: bool,
        arm_line: usize,
        arm_col: usize,
        body_lo: usize,
        body_hi: usize,
        last_err_throw: bool,
    ) {
        let mut has_result = false;
        let mut fn_depth = 0i32;
        let mut loop_depth = 0i32;
        let mut stack: Vec<u8> = vec![];
        let mut pending_fn = false;
        let mut pending_loop = false;
        let hi = body_hi.min(self.t.len());
        for idx in body_lo.min(hi)..hi {
            let line = self.ln.get(idx).copied().unwrap_or(arm_line);
            let col = self.cl.get(idx).copied();
            match &self.t[idx] {
                Tok::KwFn => pending_fn = true,
                Tok::KwLoop | Tok::KwWhile => pending_loop = true,
                Tok::KwResult => {
                    if fn_depth == 0 {
                        has_result = true;
                    }
                }
                Tok::KwBreak | Tok::KwContinue => {
                    if value && fn_depth == 0 && loop_depth == 0 {
                        let kw = if matches!(self.t[idx], Tok::KwBreak) {
                            "跳出"
                        } else {
                            "继续"
                        };
                        self.warns.push(ParseWarn {
                            line,
                            col,
                            code: crate::lint::VALUE_MATCH_JUMP,
                            msg: format!("值匹配臂内 {} 将穿出（未被循环包裹）", kw),
                        });
                    }
                }
                Tok::Ident(w) if is_reserved_match_prefix(w) => {
                    self.warns.push(ParseWarn {
                        line,
                        col,
                        code: crate::lint::VALUE_MATCH_RESERVED_PREFIX,
                        msg: format!("标识符 {} 占用脱糖保留前缀", w),
                    });
                }
                Tok::LBrace => {
                    if pending_fn {
                        stack.push(1);
                        fn_depth += 1;
                        pending_fn = false;
                    } else if pending_loop {
                        stack.push(2);
                        loop_depth += 1;
                        pending_loop = false;
                    } else {
                        stack.push(3);
                    }
                }
                Tok::RBrace => {
                    if let Some(frame) = stack.pop() {
                        if frame == 1 {
                            fn_depth -= 1;
                        } else if frame == 2 {
                            loop_depth -= 1;
                        }
                    }
                }
                _ => {}
            }
        }
        if value && !has_result && !last_err_throw {
            self.warns.push(ParseWarn {
                line: arm_line,
                col: Some(arm_col),
                code: crate::lint::VALUE_MATCH_NO_RESULT,
                msg: "值匹配臂未交值（无 结果／错），运行到该臂将报「值匹配未交值」".to_string(),
            });
        }
    }

    /// D386 2a-2：语句位匹配直降。核心形与 `库/匹配._生` 同骨架：
    /// `名 _匹配N_主 = 主体；名 _匹配N_臂 = 0；各臂 if 臂==0 [且 条件] { … }；
    /// 无否则则末尾 `错：「匹配失败·源第 N 行」`。守卫在绑定之后另起 if。
    fn match_stmt(&mut self, value: bool) -> Res<Vec<Stmt>> {
        let pos = crate::ast::Pos {
            line: self.line(),
            col: self.col(),
        };
        let line = pos.line;
        self.i += 1; // 匹配
        if !matches!(self.peek(), Some(Tok::LParen)) {
            return Err(Diag::parse(line, "匹配 后需要 (主体)").at(self.col()));
        }
        self.i += 1;
        let subject = self.expr(0.0)?;
        match self.bump() {
            Some(Tok::RParen) => {}
            _ => return Err(Diag::parse(line, "匹配 的主体表达式后需要 )").at(self.col())),
        }
        self.skip_nl();
        let exhaust = if matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "穷尽", "exhaustive")) {
            self.i += 1;
            self.skip_nl();
            let ty = match self.bump() {
                Some(Tok::Ident(n)) => n,
                _ => {
                    return Err(Diag::parse(line, "穷尽 后需要类型名").at(self.col()));
                }
            };
            if self.type_ctors(&ty).is_none() {
                return Err(Diag::parse(
                    line,
                    format!("穷尽 的类型「{}」未声明（同文件类型须先声明）", ty),
                )
                .at(self.col()));
            }
            self.skip_nl();
            Some(ty)
        } else {
            None
        };
        if !matches!(self.peek(), Some(Tok::LBrace)) {
            return Err(Diag::parse(line, "匹配 主体后需要 {").at(self.col()));
        }
        self.i += 1;
        self.match_seq += 1;
        let id = self.match_seq;
        let main = format!("_匹配{}_主", id);
        let arm = format!("_匹配{}_臂", id);
        let mut out = vec![Stmt::Let(main.clone(), subject, pos)];
        if let Some(ty) = &exhaust {
            let is_call = p_member_call(
                "契",
                "是",
                vec![Expr::Ident(ty.clone()), Expr::Ident(main.clone())],
                line,
            );
            let msg = format!("匹配 无效：第 {} 行：主体不是 {}", line, ty);
            out.push(Stmt::If {
                arms: vec![(
                    Expr::UnaryNot(Box::new(is_call)),
                    vec![Stmt::ErrThrow(str_lit(&msg), pos)],
                )],
                els: None,
                pos,
            });
        }
        out.push(Stmt::Let(arm.clone(), p_int(0), pos));
        let mut seq = 0usize;
        let mut has_else = false;
        let mut seen_ctors = std::collections::HashSet::new();
        // 查契 lint（与 `库/匹配.查契` 同口径）：收集顶层构造模式标签（跨臂全量）。
        let mut top_ctors: Vec<(String, String)> = Vec::new();
        loop {
            self.skip_nl();
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.i += 1;
                    break;
                }
                None => {
                    return Err(Diag::parse(self.line(), "匹配块未闭合").at(self.col()));
                }
                _ => {}
            }
            let arm_pos = crate::ast::Pos {
                line: self.line(),
                col: self.col(),
            };
            if matches!(self.peek(), Some(Tok::KwElse)) {
                if exhaust.is_some() {
                    return Err(Diag::parse(arm_pos.line, "穷尽匹配不得有否则").at(self.col()));
                }
                self.i += 1;
                has_else = true;
                seq += 1;
                self.skip_nl();
                if !matches!(self.peek(), Some(Tok::LBrace)) {
                    return Err(Diag::parse(arm_pos.line, "否则 后需要 {").at(self.col()));
                }
                self.i += 1;
                let body_lo = self.i;
                let body = self.block()?;
                let body_hi = if matches!(self.t.get(self.i.wrapping_sub(1)), Some(Tok::RBrace)) {
                    self.i - 1
                } else {
                    self.i
                };
                self.scan_match_arm_warnings(
                    value,
                    arm_pos.line,
                    arm_pos.col,
                    body_lo,
                    body_hi,
                    matches!(body.last(), Some(Stmt::ErrThrow(..))),
                );
                let mut inner = vec![Stmt::Assign(
                    arm.clone(),
                    p_int(seq),
                    arm_pos,
                )];
                inner.extend(body);
                out.push(Stmt::If {
                    arms: vec![(p_eq(Expr::Ident(arm.clone()), p_int(0)), inner)],
                    els: None,
                    pos: arm_pos,
                });
                continue;
            }
            let pat = self.parse_pattern()?;
            let variants = expand_or(&pat);
            for v in &variants {
                if let Some((ty, name)) = pat_top_ctor(v) {
                    if !top_ctors.iter().any(|(t, n)| t == ty && n == name) {
                        top_ctors.push((ty.to_string(), name.to_string()));
                    }
                    if let Some(ex) = &exhaust {
                        if ty == ex {
                            seen_ctors.insert(name.to_string());
                        }
                    }
                }
            }
            let guard = if matches!(self.peek(), Some(Tok::KwAnd)) {
                Some(self.parse_guard_until_then()?)
            } else {
                None
            };
            match self.bump() {
                Some(Tok::Ident(n)) if soft_kw(&n, "则", "then") => {}
                _ => return Err(Diag::parse(arm_pos.line, "匹配臂的模式后需要 则").at(self.col())),
            }
            self.skip_nl();
            if !matches!(self.peek(), Some(Tok::LBrace)) {
                return Err(Diag::parse(arm_pos.line, "则 后需要 {").at(self.col()));
            }
            self.i += 1;
            let body_lo = self.i;
            let body = self.block()?;
            let body_hi = if matches!(self.t.get(self.i.wrapping_sub(1)), Some(Tok::RBrace)) {
                self.i - 1
            } else {
                self.i
            };
            self.scan_match_arm_warnings(
                value,
                arm_pos.line,
                arm_pos.col,
                body_lo,
                body_hi,
                matches!(body.last(), Some(Stmt::ErrThrow(..))),
            );
            seq += 1;
            let multi = variants.len() > 1;
            for variant in variants {
                let views = self.collect_views(
                    &variant,
                    &Expr::Ident(main.clone()),
                    line,
                )?;
                let mut shape_parts = vec![];
                self.pat_shape_conds(
                    &variant,
                    &Expr::Ident(main.clone()),
                    line,
                    &mut shape_parts,
                )?;
                let cond = if views.is_empty() {
                    let mut full = vec![];
                    self.pat_conds(
                        &variant,
                        &Expr::Ident(main.clone()),
                        line,
                        &mut full,
                    )?;
                    let arm_eq = p_eq(Expr::Ident(arm.clone()), p_int(0));
                    if multi {
                        match fold_and(full) {
                            Some(f) => p_and(arm_eq, f),
                            None => arm_eq,
                        }
                    } else {
                        let mut parts = vec![arm_eq];
                        parts.extend(full);
                        fold_and(parts).unwrap()
                    }
                } else {
                    let arm_eq = p_eq(Expr::Ident(arm.clone()), p_int(0));
                    if multi {
                        match fold_and(shape_parts) {
                            Some(f) => p_and(arm_eq, f),
                            None => arm_eq,
                        }
                    } else {
                        let mut parts = vec![arm_eq];
                        parts.extend(shape_parts);
                        fold_and(parts).unwrap()
                    }
                };
                let mut bindings = vec![];
                let mut seen = std::collections::HashSet::new();
                self.pat_bind_stmts(
                    &variant,
                    &Expr::Ident(main.clone()),
                    &mut bindings,
                    &mut seen,
                    line,
                    arm_pos,
                )?;
                let terminal = arm_terminal(
                    &arm,
                    seq,
                    guard.clone(),
                    body.clone(),
                    bindings,
                    arm_pos,
                );
                let inner = if views.is_empty() {
                    terminal
                } else {
                    let mut residual = None;
                    let mut parent_res = vec![];
                    self.pat_non_shape_conds(
                        &variant,
                        &Expr::Ident(main.clone()),
                        line,
                        &mut parent_res,
                    )?;
                    if let Some(r) = fold_and(parent_res) {
                        residual = Some(r);
                    }
                    for site in &views {
                        if let Some(r) = &site.residual {
                            residual = Some(match residual {
                                Some(prev) => p_and(prev, r.clone()),
                                None => r.clone(),
                            });
                        }
                    }
                    let body0 = if let Some(r) = residual {
                        vec![Stmt::If {
                            arms: vec![(r, terminal)],
                            els: None,
                            pos: arm_pos,
                        }]
                    } else {
                        terminal
                    };
                    self.view_gates(&views, 0, body0, line, arm_pos)
                };
                out.push(Stmt::If {
                    arms: vec![(cond, inner)],
                    els: None,
                    pos: arm_pos,
                });
            }
        }
        if seq == 0 {
            return Err(Diag::parse(
                line,
                format!("匹配 无效：第 {} 行：匹配 无臂", line),
            )
            .at(self.col()));
        }
        if let Some(ty) = &exhaust {
            let all = self.type_ctors(ty).unwrap_or_default();
            let missing: Vec<String> = all
                .into_iter()
                .filter(|c| !seen_ctors.contains(c))
                .map(|c| format!("「{}」", c))
                .collect();
            if !missing.is_empty() {
                return Err(Diag::parse(
                    line,
                    format!("穷尽匹配缺构造{}", missing.join("")),
                )
                .at(self.col()));
            }
        } else {
            // 查契 lint：涉及恰一个契约类型时按声明集列缺构造（有 否则 亦报——
            // 弃「兜底静默吞新增构造」；嵌套载荷与跨类型混合不报，与 `库/匹配.查契` 同判）。
            let mut tys: Vec<&str> = vec![];
            for (t, _) in &top_ctors {
                if !tys.contains(&t.as_str()) {
                    tys.push(t.as_str());
                }
            }
            if tys.len() == 1 {
                let ty = tys[0];
                if let Some(all) = self.type_ctors(ty) {
                    let missing: Vec<String> = all
                        .into_iter()
                        .filter(|c| !top_ctors.iter().any(|(t, n)| t == ty && n == c))
                        .map(|c| format!("「{}」", c))
                        .collect();
                    if !missing.is_empty() {
                        self.warns.push(ParseWarn {
                            line,
                            col: Some(pos.col),
                            code: crate::lint::NON_EXHAUSTIVE_MATCH,
                            msg: format!(
                                "匹配未穷尽类型「{}」：缺{}",
                                ty,
                                missing.join("")
                            ),
                        });
                    }
                }
            }
        }
        if !has_else {
            let msg = format!("匹配失败·源第 {} 行", line);
            out.push(Stmt::If {
                arms: vec![(
                    p_eq(Expr::Ident(arm), p_int(0)),
                    vec![Stmt::ErrThrow(str_lit(&msg), pos)],
                )],
                els: None,
                pos,
            });
        }
        Ok(out)
    }

    /// D386 2a-2：守卫在 `且` 与 `则` 之间——切出 token 子片交表达式解析器，
    /// 主解析器只推进到 `则`；子片不继承类型表/直降面。
    fn parse_guard_until_then(&mut self) -> Res<Expr> {
        let start = self.i + 1;
        let mut depth = 0i32;
        let mut j = start;
        while j < self.t.len() {
            match self.t[j] {
                Tok::LParen | Tok::LBracket | Tok::LBrace => depth += 1,
                Tok::RParen | Tok::RBracket | Tok::RBrace => depth -= 1,
                Tok::Ident(ref n) if soft_kw(n, "则", "then") && depth == 0 => break,
                _ => {}
            }
            j += 1;
        }
        if j >= self.t.len() || j == start {
            return Err(Diag::parse(self.line(), "匹配守卫需要表达式且以 则 收尾").at(self.col()));
        }
        let mut sp = Parser {
            t: &self.t[start..j],
            ln: &self.ln[start..j],
            cl: &self.cl[start..j],
            i: 0,
            depth: self.depth,
            peak: self.depth,
            depth_stmt: 0,
            links: 0,
            tol: false,
            diags: vec![],
            capped: false,
            err_lines: vec![],
            direct: false,
            type_defs: vec![],
            match_seq: 0,
            view_seq: 0,
            warns: vec![],
        };
        let e = sp.expr(0.0)?;
        self.depth = sp.peak;
        if sp.i < sp.t.len() {
            return Err(Diag::parse(self.line(), "匹配守卫有多余内容").at(self.col()));
        }
        self.i = j;
        Ok(e)
    }

    /// D386 2a-2/2b：模式——`或` 优先级最低（对齐 `库/匹配._剖模` 先切或），
    /// 其下是 `作`，再是单模式。`或` 各支绑定名集须相同。
    fn parse_pattern(&mut self) -> Res<Pat> {
        let line = self.line();
        if self.pattern_missing() {
            return Err(Diag::parse(line, "空模式").at(self.col()));
        }
        let mut branches = vec![self.parse_as_pattern()?];
        while matches!(self.peek(), Some(Tok::KwOr)) {
            self.i += 1;
            if self.pattern_missing() {
                return Err(Diag::parse(
                    line,
                    "或模式有空支（「或」两侧须各有一模式）",
                )
                .at(self.col()));
            }
            branches.push(self.parse_as_pattern()?);
        }
        if branches.len() == 1 {
            return Ok(branches.pop().unwrap());
        }
        let first = self.pat_binding_names(&branches[0], line)?;
        for (k, b) in branches.iter().enumerate().skip(1) {
            let names = self.pat_binding_names(b, line)?;
            if names != first {
                let joiner = "、";
                return Err(Diag::parse(
                    line,
                    format!(
                        "或模式各支须绑定同一组名（第 1 支「{}」；第 {} 支「{}」）",
                        first.join(joiner),
                        k + 1,
                        names.join(joiner)
                    ),
                )
                .at(self.col()));
            }
        }
        Ok(Pat::Or(branches))
    }

    fn pattern_missing(&self) -> bool {
        match self.peek() {
            None => true,
            Some(Tok::Comma)
            | Some(Tok::RBracket)
            | Some(Tok::RBrace)
            | Some(Tok::RParen)
            | Some(Tok::KwElse)
            | Some(Tok::KwAnd)
            | Some(Tok::KwOr) => true,
            Some(Tok::Ident(n)) if soft_kw(n, "则", "then") => true,
            _ => false,
        }
    }

    fn parse_as_pattern(&mut self) -> Res<Pat> {
        let mut p = self.parse_pattern_one()?;
        if matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "作", "as")) {
            self.i += 1;
            let name = if matches!(self.peek(), Some(Tok::KwName)) {
                self.i += 1;
                match self.bump() {
                    Some(Tok::Ident(n)) => Some(n),
                    _ => {
                        return Err(Diag::parse(
                            self.line(),
                            "「作」右侧须是「名 x」或「_」",
                        )
                        .at(self.col()))
                    }
                }
            } else if matches!(self.peek(), Some(Tok::Ident(n)) if n == "_") {
                self.i += 1;
                None
            } else {
                return Err(Diag::parse(
                    self.line(),
                    "「作」右侧须是「名 x」或「_」",
                )
                .at(self.col()));
            };
            p = Pat::As(Box::new(p), name);
        }
        Ok(p)
    }

    fn parse_pattern_one(&mut self) -> Res<Pat> {
        let line = self.line();
        match self.peek().cloned() {
            Some(Tok::Ident(n)) if n == "_" => {
                self.i += 1;
                Ok(Pat::Wild)
            }
            Some(Tok::KwName) => {
                self.i += 1;
                match self.bump() {
                    Some(Tok::Ident(n)) => Ok(Pat::Bind(n)),
                    _ => Err(Diag::parse(line, "捕获「名 」后须是单个标识符").at(self.col())),
                }
            }
            Some(Tok::KwTrue) => {
                self.i += 1;
                Ok(Pat::Bool(true))
            }
            Some(Tok::KwFalse) => {
                self.i += 1;
                Ok(Pat::Bool(false))
            }
            Some(Tok::KwNull) => {
                self.i += 1;
                Ok(Pat::Null)
            }
            Some(Tok::Int(n)) => {
                self.i += 1;
                self.parse_num_pattern(Expr::Int(n), line)
            }
            Some(Tok::Float(f)) => {
                self.i += 1;
                self.parse_num_pattern(Expr::Float(f), line)
            }
            Some(Tok::Str(parts)) => {
                self.i += 1;
                let mut out = vec![];
                for p in parts {
                    match p {
                        StrPart::Lit(s) => out.push(StrPartE::Lit(s)),
                        StrPart::Slot(_) => {
                            return Err(Diag::parse(line, "模式里的文字壳不得含槽").at(self.col()))
                        }
                    }
                }
                Ok(Pat::Str(Expr::Str(out)))
            }
            Some(Tok::Minus) => {
                let lo = self.pattern_num_literal(line)?;
                self.parse_num_pattern(lo, line)
            }
            Some(Tok::Ident(n)) if soft_kw(&n, "视", "view") && matches!(self.t.get(self.i + 1), Some(Tok::Ident(_))) => {
                self.view_pattern(line)
            }
            Some(Tok::Ident(n)) => {
                self.i += 1;
                if let Some(Tok::Member(m)) = self.peek().cloned() {
                    self.i += 1;
                    self.ctor_pattern(n, m, line)
                } else if matches!(self.peek(), Some(Tok::LParen)) {
                    let (ty, _) = self.find_ctor(&n).ok_or_else(|| {
                        Diag::parse(line, format!("构造模式「{}」未声明（请写 类型.构造）", n))
                            .at(self.col())
                    })?;
                    self.ctor_pattern(ty, n, line)
                } else if matches!(self.peek(), Some(Tok::LBrace)) {
                    let (ty, _) = self.find_ctor(&n).ok_or_else(|| {
                        Diag::parse(line, format!("构造模式「{}」未声明（请写 类型.构造）", n))
                            .at(self.col())
                    })?;
                    self.ctor_pattern(ty, n, line)
                } else if soft_kw(&n, "剩", "rest") {
                    Err(Diag::parse(
                        line,
                        "「剩」只能出现在数组模式项内（至多一处）",
                    )
                    .at(self.col()))
                } else if soft_kw(&n, "视", "view") {
                    Err(Diag::parse(
                        line,
                        "视图模式须写「视 函数(子模式)」，函数名须是标识符",
                    )
                    .at(self.col()))
                } else if soft_kw(&n, "作", "as") {
                    Err(Diag::parse(line, "「作」须跟在模式之后").at(self.col()))
                } else {
                    Err(Diag::parse(line, format!("不认识的模式「{}」", n)).at(self.col()))
                }
            }
            Some(Tok::LBracket) => {
                self.i += 1;
                let mut subs = vec![];
                let mut rest_seen = false;
                self.skip_nl();
                if matches!(self.peek(), Some(Tok::RBracket)) {
                    self.i += 1;
                } else {
                    loop {
                        if matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "剩", "rest")) {
                            if rest_seen {
                                return Err(Diag::parse(
                                    line,
                                    "数组模式「剩」至多一处",
                                )
                                .at(self.col()));
                            }
                            rest_seen = true;
                            self.i += 1;
                            let name = if matches!(self.peek(), Some(Tok::KwName)) {
                                self.i += 1;
                                match self.bump() {
                                    Some(Tok::Ident(n)) => Some(n),
                                    _ => {
                                        return Err(Diag::parse(
                                            line,
                                            "「剩」后须是「名 x」或「_」",
                                        )
                                        .at(self.col()))
                                    }
                                }
                            } else if matches!(self.peek(), Some(Tok::Ident(n)) if n == "_") {
                                self.i += 1;
                                None
                            } else {
                                return Err(Diag::parse(
                                    line,
                                    "「剩」后须是「名 x」或「_」",
                                )
                                .at(self.col()));
                            };
                            subs.push(Pat::Rest(name));
                        } else {
                            subs.push(self.parse_pattern()?);
                        }
                        match self.bump() {
                            Some(Tok::Comma) => {
                                self.skip_nl();
                                if matches!(self.peek(), Some(Tok::RBracket)) {
                                    self.i += 1;
                                    break;
                                }
                                continue;
                            }
                            Some(Tok::RBracket) => break,
                            _ => {
                                return Err(Diag::parse(line, "数组模式需要 , 或 ]").at(self.col()))
                            }
                        }
                    }
                }
                Ok(Pat::Array(subs))
            }
            Some(Tok::LBrace) => {
                self.i += 1;
                let mut pairs = vec![];
                let mut seen = std::collections::HashSet::new();
                self.skip_nl();
                if matches!(self.peek(), Some(Tok::RBrace)) {
                    self.i += 1;
                } else {
                    loop {
                        let key = match self.peek().cloned() {
                            Some(Tok::Str(parts)) => {
                                self.i += 1;
                                let mut out = vec![];
                                for p in parts {
                                    match p {
                                        StrPart::Lit(s) => out.push(StrPartE::Lit(s)),
                                        StrPart::Slot(_) => {
                                            return Err(Diag::parse(
                                                line,
                                                "字典模式的键不得含槽",
                                            )
                                            .at(self.col()))
                                        }
                                    }
                                }
                                Expr::Str(out)
                            }
                            _ => {
                                return Err(Diag::parse(
                                    line,
                                    "字典模式的键须是文字壳，得到非文字",
                                )
                                .at(self.col()))
                            }
                        };
                        if !seen.insert(format!("{:?}", key)) {
                            return Err(Diag::parse(line, "字典模式重复键").at(self.col()));
                        }
                        if !matches!(self.bump(), Some(Tok::Colon)) {
                            return Err(Diag::parse(line, "字典模式的键后需要 :").at(self.col()));
                        }
                        let p = self.parse_pattern()?;
                        pairs.push((key, p));
                        match self.bump() {
                            Some(Tok::Comma) => {
                                self.skip_nl();
                                if matches!(self.peek(), Some(Tok::RBrace)) {
                                    self.i += 1;
                                    break;
                                }
                                continue;
                            }
                            Some(Tok::RBrace) => break,
                            _ => {
                                return Err(Diag::parse(line, "字典模式需要 , 或 }").at(self.col()))
                            }
                        }
                    }
                }
                Ok(Pat::Dict(pairs))
            }
            _ => Err(Diag::parse(line, "不认识的模式").at(self.col())),
        }
    }

    fn pattern_num_literal(&mut self, line: usize) -> Res<Expr> {
        let neg = if matches!(self.peek(), Some(Tok::Minus)) {
            self.i += 1;
            true
        } else {
            false
        };
        let e = match self.bump() {
            Some(Tok::Int(n)) => Expr::Int(n),
            Some(Tok::Float(f)) => Expr::Float(f),
            _ => return Err(Diag::parse(line, "范围端点须是数字面量").at(self.col())),
        };
        Ok(if neg {
            Expr::UnaryNeg(Box::new(e))
        } else {
            e
        })
    }

    /// 数字单模式或范围；`开` 是端点后缀（低端 `1 开 到 5`、高端 `1 到 5 开`）。
    fn parse_num_pattern(&mut self, lo: Expr, line: usize) -> Res<Pat> {
        let lo_open = if matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "开", "open")) {
            self.i += 1;
            true
        } else {
            false
        };
        if matches!(self.peek(), Some(Tok::KwTo)) {
            self.i += 1;
            let hi = self.pattern_num_literal(line)?;
            let hi_open = if matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "开", "open")) {
                self.i += 1;
                true
            } else {
                false
            };
            Ok(Pat::Range {
                lo,
                hi,
                lo_open,
                hi_open,
            })
        } else if lo_open {
            Err(Diag::parse(
                line,
                "范围模式的「开」后须有「到 高」",
            )
            .at(self.col()))
        } else {
            Ok(Pat::Num(lo))
        }
    }

    /// `视 函数(子模式)`；函数名可带 `.` 路径，只收一个子模式。
    fn view_pattern(&mut self, line: usize) -> Res<Pat> {
        self.i += 1; // 视
        let mut name = match self.bump() {
            Some(Tok::Ident(n)) => Expr::Ident(n),
            _ => {
                return Err(Diag::parse(
                    line,
                    "视图模式须写「视 函数(子模式)」，函数名须是标识符",
                )
                .at(self.col()))
            }
        };
        while let Some(Tok::Member(m)) = self.peek().cloned() {
            self.i += 1;
            name = Expr::Index(Box::new(name), Box::new(str_lit(&m)), line);
        }
        if !matches!(self.peek(), Some(Tok::LParen)) {
            return Err(Diag::parse(
                line,
                "视图模式后须是「(子模式)」",
            )
            .at(self.col()));
        }
        self.i += 1;
        if matches!(self.peek(), Some(Tok::RParen)) {
            return Err(Diag::parse(
                line,
                "视图模式缺子模式（「视 函数()」不成立）",
            )
            .at(self.col()));
        }
        self.view_seq += 1;
        let id = self.view_seq;
        let sub = self.parse_pattern()?;
        if matches!(self.peek(), Some(Tok::Comma)) {
            return Err(Diag::parse(line, "视图模式只收一个子模式").at(self.col()));
        }
        if !matches!(self.peek(), Some(Tok::RParen)) {
            return Err(Diag::parse(line, "视图模式的子模式后需要 )").at(self.col()));
        }
        self.i += 1;
        Ok(Pat::View {
            id,
            name,
            sub: Box::new(sub),
        })
    }

    fn ctor_pattern(&mut self, ty: String, name: String, line: usize) -> Res<Pat> {
        let field_mode = match self.peek() {
            Some(Tok::LParen) => false,
            Some(Tok::LBrace) => true,
            _ => {
                return Err(Diag::parse(
                    line,
                    format!(
                        "构造模式「{}.{}」后须是「(载荷…)」或「{{字段: 模式…}}」",
                        ty, name
                    ),
                )
                .at(self.col()));
            }
        };
        let declared = self.ctor_fields(&ty, &name);
        let mut subs = vec![];
        if field_mode {
            let fields = declared.as_ref().ok_or_else(|| {
                Diag::parse(
                    line,
                    format!("构造模式「{}.{}」未声明（同文件类型须先声明）", ty, name),
                )
                .at(self.col())
            })?;
            if fields.is_empty() {
                return Err(Diag::parse(
                    line,
                    format!("零元构造「{}.{}」不写字段模式，请写「()」", ty, name),
                )
                .at(self.col()));
            }
            self.i += 1; // {
            let mut seen: std::collections::HashMap<String, Pat> =
                std::collections::HashMap::new();
            self.skip_nl();
            if matches!(self.peek(), Some(Tok::RBrace)) {
                return Err(Diag::parse(
                    line,
                    format!(
                        "构造「{}.{}」的字段模式缺「{}」（须列全；忽略写 _）",
                        ty,
                        name,
                        fields.join("、")
                    ),
                )
                .at(self.col()));
            }
            loop {
                let fline = self.line();
                let field = match self.bump() {
                    Some(Tok::Ident(n)) => n,
                    _ => {
                        return Err(Diag::parse(fline, "字段模式项须是「字段: 模式」").at(self.col()))
                    }
                };
                if !matches!(self.bump(), Some(Tok::Colon)) {
                    return Err(Diag::parse(fline, "字段名后需要 :").at(self.col()));
                }
                if !fields.iter().any(|f| f == &field) {
                    return Err(Diag::parse(
                        fline,
                        format!(
                            "构造「{}.{}」没有字段「{}」（有：{}）",
                            ty,
                            name,
                            field,
                            fields.join("、")
                        ),
                    )
                    .at(self.col()));
                }
                if seen.contains_key(&field) {
                    return Err(Diag::parse(
                        fline,
                        format!("构造「{}.{}」的字段「{}」重复", ty, name, field),
                    )
                    .at(self.col()));
                }
                let p = self.parse_pattern()?;
                seen.insert(field, p);
                match self.bump() {
                    Some(Tok::Comma) => {
                        self.skip_nl();
                        if matches!(self.peek(), Some(Tok::RBrace)) {
                            return Err(Diag::parse(
                                line,
                                format!(
                                    "构造「{}.{}」的字段模式缺「{}」（须列全；忽略写 _）",
                                    ty,
                                    name,
                                    fields
                                        .iter()
                                        .filter(|f| !seen.contains_key(*f))
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join("、")
                                ),
                            )
                            .at(self.col()));
                        }
                        continue;
                    }
                    Some(Tok::RBrace) => break,
                    _ => {
                        return Err(Diag::parse(
                            fline,
                            "字段模式需要 , 或 }".to_string(),
                        )
                        .at(self.col()))
                    }
                }
            }
            let missing: Vec<String> = fields
                .iter()
                .filter(|f| !seen.contains_key(*f))
                .cloned()
                .collect();
            if !missing.is_empty() {
                return Err(Diag::parse(
                    line,
                    format!(
                        "构造「{}.{}」的字段模式缺「{}」（须列全；忽略写 _）",
                        ty,
                        name,
                        missing.join("、")
                    ),
                )
                .at(self.col()));
            }
            for f in fields {
                subs.push(seen.remove(f).unwrap());
            }
        } else {
            self.i += 1;
            if matches!(self.peek(), Some(Tok::RParen)) {
                self.i += 1;
            } else {
                loop {
                    subs.push(self.parse_pattern()?);
                    match self.bump() {
                        Some(Tok::Comma) => continue,
                        Some(Tok::RParen) => break,
                        _ => {
                            return Err(Diag::parse(
                                line,
                                format!("构造模式「{}.{}」的载荷表需要 , 或 )", ty, name),
                            )
                            .at(self.col()))
                        }
                    }
                }
            }
        }
        if let Some(fields) = declared {
            if subs.len() != fields.len() {
                return Err(Diag::parse(
                    line,
                    format!(
                        "契约构造「{}·{}」需要 {} 个载荷，得到 {}",
                        ty,
                        name,
                        fields.len(),
                        subs.len()
                    ),
                )
                .at(self.col()));
            }
        } else {
            return Err(Diag::parse(
                line,
                format!("构造模式「{}.{}」未声明（同文件类型须先声明）", ty, name),
            )
            .at(self.col()));
        }
        Ok(Pat::Ctor { ty, name, subs })
    }

    fn find_ctor(&self, name: &str) -> Option<(String, Vec<String>)> {
        for t in self.type_defs.iter().rev() {
            for c in &t.ctors {
                if c.name == name {
                    return Some((t.name.clone(), c.fields.clone()));
                }
            }
        }
        None
    }

    fn ctor_fields(&self, ty: &str, name: &str) -> Option<Vec<String>> {
        for t in self.type_defs.iter().rev() {
            if t.name == ty {
                for c in &t.ctors {
                    if c.name == name {
                        return Some(c.fields.clone());
                    }
                }
            }
        }
        None
    }

    /// D386 2a-4：`契.名(载荷…)` 调用的最小构造（与 2a-3 直降同形）。
    fn qi_call(&self, name: &str, args: Vec<Expr>, line: usize) -> Expr {
        Expr::Call(
            Box::new(Expr::Index(
                Box::new(Expr::Ident("契".to_string())),
                Box::new(str_lit(name)),
                line,
            )),
            args,
            line,
        )
    }

    /// D386 2a-4：构造字段糖 `形.方{高: e, 边: f}`——值按源码序求值（A7），
    /// 载荷按声明序：同序直造，异序 `函数(_契1…) { 结果 契.造(…) }(源码序值)`。
    /// 与 `库/匹配._字段糖`＋`_糖` 产物逐字同形。
    fn ctor_field_sugar(
        &mut self,
        ty: &str,
        ctor: &str,
        fields: &[String],
        line: usize,
    ) -> Res<Expr> {
        debug_assert!(matches!(self.peek(), Some(Tok::LBrace)));
        self.i += 1; // {
        self.skip_nl();
        // R 弧：记录复制更新 `点{ with 旧, y: 5 }`（中英软词 `随/with`；字段名恰叫 随/with 时看 `:`）。
        let mut base: Option<Expr> = None;
        if matches!(self.peek(), Some(Tok::Ident(n)) if soft_kw(n, "随", "with"))
            && !matches!(self.t.get(self.i + 1), Some(Tok::Colon))
        {
            self.i += 1;
            self.skip_nl();
            let b = self.expr(0.0)?;
            base = Some(b);
            self.skip_nl();
            match self.peek() {
                Some(Tok::Comma) => {
                    self.i += 1;
                    self.skip_nl();
                }
                Some(Tok::RBrace) => {}
                _ => {
                    return Err(Diag::parse(line, "记录更新需要 , 或 }").at(self.col()))
                }
            }
        }
        if fields.is_empty() && base.is_none() {
            return Err(Diag::parse(
                line,
                format!(
                    "零元构造「{}.{}」不写字段，请写「{}.{}()」",
                    ty, ctor, ty, ctor
                ),
            )
            .at(self.col()));
        }
        let mut src_names: Vec<String> = vec![];
        let mut src_vals: Vec<Expr> = vec![];
        if !matches!(self.peek(), Some(Tok::RBrace)) {
            loop {
                let fname = match self.bump() {
                    Some(Tok::Ident(x)) => x,
                    _ => {
                        return Err(Diag::parse(
                            line,
                            format!(
                                "构造「{}.{}」的字段项须是「字段: 值」",
                                ty, ctor
                            ),
                        )
                        .at(self.col()))
                    }
                };
                if fname == "_" {
                    return Err(Diag::parse(line, "字段名不得为「_」").at(self.col()));
                }
                if !fields.iter().any(|f| f == &fname) {
                    return Err(Diag::parse(
                        line,
                        format!(
                            "构造「{}.{}」没有字段「{}」（有：{}）",
                            ty,
                            ctor,
                            fname,
                            fields.join("、")
                        ),
                    )
                    .at(self.col()));
                }
                if src_names.iter().any(|f| f == &fname) {
                    return Err(Diag::parse(
                        line,
                        format!("构造「{}.{}」的字段「{}」重复", ty, ctor, fname),
                    )
                    .at(self.col()));
                }
                match self.bump() {
                    Some(Tok::Colon) => {}
                    _ => {
                        return Err(Diag::parse(
                            line,
                            format!("构造「{}.{}」的字段项须是「字段: 值」", ty, ctor),
                        )
                        .at(self.col()))
                    }
                }
                if matches!(
                    self.peek(),
                    Some(Tok::RBrace | Tok::Comma | Tok::Newline) | None
                ) {
                    return Err(Diag::parse(
                        line,
                        format!("字段「{}」缺值", fname),
                    )
                    .at(self.col()));
                }
                let v = self.expr(0.0)?;
                if matches!(&v, Expr::Ident(x) if x == "_") {
                    return Err(Diag::parse(
                        line,
                        format!("字段「{}」的值不得为「_」（_ 只用于模式）", fname),
                    )
                    .at(self.col()));
                }
                src_names.push(fname);
                src_vals.push(v);
                self.skip_nl();
                match self.bump() {
                    Some(Tok::Comma) => {
                        self.skip_nl();
                        if matches!(self.peek(), Some(Tok::RBrace)) {
                            self.i += 1;
                            break;
                        }
                        continue;
                    }
                    Some(Tok::RBrace) => break,
                    _ => {
                        return Err(Diag::parse(self.line(), "字段表需要 , 或 }").at(self.col()))
                    }
                }
            }
        } else {
            self.i += 1; // }
        }
        let mut missing: Vec<String> = vec![];
        if base.is_none() {
            for f in fields {
                if !src_names.iter().any(|x| x == f) {
                    missing.push(f.clone());
                }
            }
        }
        if !missing.is_empty() {
            return Err(Diag::parse(
                line,
                format!(
                    "构造「{}.{}」的字段缺「{}」（须列全）",
                    ty,
                    ctor,
                    missing.join("、")
                ),
            )
            .at(self.col()));
        }
        if let Some(b) = base {
            let pairs: Vec<(Expr, Expr)> = src_names
                .into_iter()
                .zip(src_vals)
                .map(|(f, v)| (str_lit(&f), v))
                .collect();
            let dict = Expr::DictLit(pairs, line);
            return Ok(self.qi_call(
                "更",
                vec![
                    Expr::Ident(ty.to_string()),
                    str_lit(ctor),
                    b,
                    dict,
                ],
                line,
            ));
        }
        let same = src_names.len() == fields.len()
            && src_names.iter().zip(fields.iter()).all(|(a, b)| a == b);
        if same {
            return Ok(self.qi_call(
                "造",
                vec![
                    Expr::Ident(ty.to_string()),
                    str_lit(ctor),
                    Expr::ArrayLit(src_vals, line),
                ],
                line,
            ));
        }
        let mut params = vec![];
        for k in 1..=fields.len() {
            params.push(Param {
                name: format!("_契{}", k),
                default: None,
                pos: Pos { line, col: 0 },
            });
        }
        let mut order: Vec<Expr> = vec![];
        for f in fields {
            let k = src_names.iter().position(|x| x == f).unwrap();
            order.push(Expr::Ident(format!("_契{}", k + 1)));
        }
        let ret = self.qi_call(
            "造",
            vec![
                Expr::Ident(ty.to_string()),
                str_lit(ctor),
                Expr::ArrayLit(order, line),
            ],
            line,
        );
        let body = vec![Stmt::Result(
            ret,
            crate::ast::Pos {
                line: self.line(),
                col: self.col(),
            },
        )];
        let lam = Expr::FnLit(params, body, line);
        Ok(Expr::Call(Box::new(lam), src_vals, line))
    }

    fn type_ctors(&self, ty: &str) -> Option<Vec<String>> {
        for t in self.type_defs.iter().rev() {
            if t.name == ty {
                return Some(t.ctors.iter().map(|c| c.name.clone()).collect());
            }
        }
        None
    }

    /// 数组项路径——有 `剩` 时，尾项从数组末端倒数取（`长度(路) - 尾项数`）。
    fn array_item_path(&self, path: &Expr, subs: &[Pat], i: usize, line: usize) -> Expr {
        let rest_pos = subs.iter().position(|s| matches!(s, Pat::Rest(_)));
        if let Some(rp) = rest_pos {
            if i > rp {
                return p_index(
                    path,
                    p_sub(p_len(path, line), p_int(subs.len() - i)),
                    line,
                );
            }
        }
        p_idx(path, i, line)
    }

    /// 条件按 `库/匹配._检` 的前序平铺——父条件先于子条件；调用方统一左折
    /// `且`，与脱糖文本 `臂==0 且 类型… 且 长度… 且 标签…` 的 AST 同形。
    fn pat_conds(&self, p: &Pat, path: &Expr, line: usize, out: &mut Vec<Expr>) -> Res<()> {
        match p {
            Pat::Wild | Pat::Bind(_) => {}
            Pat::Num(e) => {
                out.push(p_type_is(path, "数", line));
                out.push(p_eq(path.clone(), e.clone()));
            }
            Pat::Range {
                lo,
                hi,
                lo_open,
                hi_open,
            } => {
                out.push(p_type_is(path, "数", line));
                out.push(p_cmp(
                    path.clone(),
                    if *lo_open { CmpOp::Gt } else { CmpOp::Ge },
                    lo.clone(),
                ));
                out.push(p_cmp(
                    path.clone(),
                    if *hi_open { CmpOp::Lt } else { CmpOp::Le },
                    hi.clone(),
                ));
            }
            Pat::Str(e) => {
                out.push(p_type_is(path, "文字", line));
                out.push(p_eq(path.clone(), e.clone()));
            }
            Pat::Bool(b) => {
                out.push(p_type_is(path, "真假值", line));
                out.push(p_eq(path.clone(), Expr::Bool(*b)));
            }
            Pat::Null => out.push(p_type_is(path, "空", line)),
            Pat::Array(subs) => {
                let rest = subs.iter().any(|s| matches!(s, Pat::Rest(_)));
                out.push(p_type_is(path, "数组", line));
                if rest {
                    out.push(p_cmp(
                        p_len(path, line),
                        CmpOp::Ge,
                        p_int(subs.len() - 1),
                    ));
                } else {
                    out.push(p_eq(p_len(path, line), p_int(subs.len())));
                }
                for (i, sub) in subs.iter().enumerate() {
                    if matches!(sub, Pat::Rest(_)) {
                        continue;
                    }
                    let at = self.array_item_path(path, subs, i, line);
                    self.pat_conds(sub, &at, line, out)?;
                }
            }
            Pat::Rest(_) => {
                return Err(Diag::parse(
                    line,
                    "「剩」只能出现在数组模式项内（至多一处）",
                )
                .at(0));
            }
            Pat::Dict(pairs) => {
                out.push(p_type_is(path, "字典", line));
                for (k, _) in pairs {
                    out.push(Expr::Call(
                        Box::new(Expr::Ident("含".to_string())),
                        vec![path.clone(), k.clone()],
                        line,
                    ));
                }
                for (k, sub) in pairs {
                    let at = Expr::Index(
                        Box::new(path.clone()),
                        Box::new(k.clone()),
                        line,
                    );
                    self.pat_conds(sub, &at, line, out)?;
                }
            }
            Pat::Or(_) => {
                return Err(Diag::parse(line, "或模式未展开（内部错误）").at(0));
            }
            Pat::View { .. } => {}
            Pat::As(inner, _) => self.pat_conds(inner, path, line, out)?,
            Pat::Ctor { ty, name, subs } => {
                out.push(p_type_is(path, "数组", line));
                out.push(p_eq(
                    p_call1("长度", path.clone(), line),
                    p_int(1 + subs.len()),
                ));
                out.push(p_eq(
                    p_idx(path, 0, line),
                    str_lit(&format!("{}·{}", ty, name)),
                ));
                for (i, sub) in subs.iter().enumerate() {
                    self.pat_conds(sub, &p_idx(path, i + 1, line), line, out)?;
                }
            }
        }
        Ok(())
    }

    /// 只发结构闸（类型/长度/判别式/键存在）——`库/匹配._检皮` 的直降镜像。
    fn pat_shape_conds(
        &self,
        p: &Pat,
        path: &Expr,
        line: usize,
        out: &mut Vec<Expr>,
    ) -> Res<()> {
        match p {
            Pat::Array(subs) => {
                let rest = subs.iter().any(|s| matches!(s, Pat::Rest(_)));
                out.push(p_type_is(path, "数组", line));
                if rest {
                    out.push(p_cmp(
                        p_len(path, line),
                        CmpOp::Ge,
                        p_int(subs.len() - 1),
                    ));
                } else {
                    out.push(p_eq(p_len(path, line), p_int(subs.len())));
                }
            }
            Pat::Dict(pairs) => {
                out.push(p_type_is(path, "字典", line));
                for (k, _) in pairs {
                    out.push(Expr::Call(
                        Box::new(Expr::Ident("含".to_string())),
                        vec![path.clone(), k.clone()],
                        line,
                    ));
                }
            }
            Pat::Ctor { ty, name, subs } => {
                out.push(p_type_is(path, "数组", line));
                out.push(p_eq(
                    p_call1("长度", path.clone(), line),
                    p_int(1 + subs.len()),
                ));
                out.push(p_eq(
                    p_idx(path, 0, line),
                    str_lit(&format!("{}·{}", ty, name)),
                ));
            }
            Pat::As(inner, _) => self.pat_shape_conds(inner, path, line, out)?,
            Pat::Or(_) => {
                return Err(Diag::parse(line, "或模式未展开（内部错误）").at(0));
            }
            Pat::Rest(_) => {
                return Err(Diag::parse(
                    line,
                    "「剩」只能出现在数组模式项内（至多一处）",
                )
                .at(0));
            }
            _ => {}
        }
        Ok(())
    }

    /// 去掉**顶层**结构闸后的残余——`_检` 去掉前缀 `_检皮`（只去一层）；
    /// 深层结构闸仍保留，供视图位点后的同层值条件使用。
    fn pat_non_shape_conds(
        &self,
        p: &Pat,
        path: &Expr,
        line: usize,
        out: &mut Vec<Expr>,
    ) -> Res<()> {
        match p {
            Pat::Num(e) => {
                out.push(p_type_is(path, "数", line));
                out.push(p_eq(path.clone(), e.clone()));
            }
            Pat::Range {
                lo,
                hi,
                lo_open,
                hi_open,
            } => {
                out.push(p_type_is(path, "数", line));
                out.push(p_cmp(
                    path.clone(),
                    if *lo_open { CmpOp::Gt } else { CmpOp::Ge },
                    lo.clone(),
                ));
                out.push(p_cmp(
                    path.clone(),
                    if *hi_open { CmpOp::Lt } else { CmpOp::Le },
                    hi.clone(),
                ));
            }
            Pat::Str(e) => {
                out.push(p_type_is(path, "文字", line));
                out.push(p_eq(path.clone(), e.clone()));
            }
            Pat::Bool(b) => {
                out.push(p_type_is(path, "真假值", line));
                out.push(p_eq(path.clone(), Expr::Bool(*b)));
            }
            Pat::Null => out.push(p_type_is(path, "空", line)),
            Pat::Array(subs) => {
                for (i, sub) in subs.iter().enumerate() {
                    if matches!(sub, Pat::Rest(_)) {
                        continue;
                    }
                    let at = self.array_item_path(path, subs, i, line);
                    self.pat_conds(sub, &at, line, out)?;
                }
            }
            Pat::Dict(pairs) => {
                for (k, sub) in pairs {
                    let at = Expr::Index(
                        Box::new(path.clone()),
                        Box::new(k.clone()),
                        line,
                    );
                    self.pat_conds(sub, &at, line, out)?;
                }
            }
            Pat::Ctor { subs, .. } => {
                for (i, sub) in subs.iter().enumerate() {
                    self.pat_conds(sub, &p_idx(path, i + 1, line), line, out)?;
                }
            }
            Pat::As(inner, _) => self.pat_non_shape_conds(inner, path, line, out)?,
            Pat::View { .. } => {}
            Pat::Or(_) => {
                return Err(Diag::parse(line, "或模式未展开（内部错误）").at(0));
            }
            Pat::Rest(_) => {
                return Err(Diag::parse(
                    line,
                    "「剩」只能出现在数组模式项内（至多一处）",
                )
                .at(0));
            }
            _ => {}
        }
        Ok(())
    }

    /// 按 `_视表` 前序收集视图位点；形状闸与残余条件分开保存。
    fn collect_views(&self, p: &Pat, path: &Expr, line: usize) -> Res<Vec<ViewSite>> {
        let mut out = vec![];
        self.collect_views_into(p, path, line, &mut out)?;
        Ok(out)
    }

    fn collect_views_into(
        &self,
        p: &Pat,
        path: &Expr,
        line: usize,
        out: &mut Vec<ViewSite>,
    ) -> Res<()> {
        match p {
            Pat::View { id, name, sub } => {
                let val = p_view_val(*id, line);
                let mut shape_parts = vec![];
                self.pat_shape_conds(sub, &val, line, &mut shape_parts)?;
                let mut residual_parts = vec![];
                self.pat_non_shape_conds(sub, &val, line, &mut residual_parts)?;
                out.push(ViewSite {
                    id: *id,
                    name: name.clone(),
                    input: path.clone(),
                    shape: fold_and(shape_parts),
                    residual: fold_and(residual_parts),
                });
                self.collect_views_into(sub, &val, line, out)?;
            }
            Pat::As(inner, _) => self.collect_views_into(inner, path, line, out)?,
            Pat::Or(bs) => {
                for b in bs {
                    self.collect_views_into(b, path, line, out)?;
                }
            }
            Pat::Array(subs) => {
                for (i, sub) in subs.iter().enumerate() {
                    if matches!(sub, Pat::Rest(_)) {
                        continue;
                    }
                    let at = self.array_item_path(path, subs, i, line);
                    self.collect_views_into(sub, &at, line, out)?;
                }
            }
            Pat::Dict(pairs) => {
                for (k, sub) in pairs {
                    let at = Expr::Index(
                        Box::new(path.clone()),
                        Box::new(k.clone()),
                        line,
                    );
                    self.collect_views_into(sub, &at, line, out)?;
                }
            }
            Pat::Ctor { subs, .. } => {
                for (i, sub) in subs.iter().enumerate() {
                    self.collect_views_into(sub, &p_idx(path, i + 1, line), line, out)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 视图调用链——外层先调用、先过形状闸，内层嵌套；`肉` 统一在全部闸之后。
    fn view_gates(
        &self,
        sites: &[ViewSite],
        idx: usize,
        terminal: Vec<Stmt>,
        line: usize,
        pos: crate::ast::Pos,
    ) -> Vec<Stmt> {
        if idx >= sites.len() {
            return terminal;
        }
        let site = &sites[idx];
        let vname = format!("_视{}", site.id);
        let call = Expr::Call(
            Box::new(site.name.clone()),
            vec![site.input.clone()],
            line,
        );
        let inner = self.view_gates(sites, idx + 1, terminal, line, pos);
        let mut shape_parts = vec![
            p_type_is(&Expr::Ident(vname.clone()), "数组", line),
            p_eq(p_len(&Expr::Ident(vname.clone()), line), p_int(2)),
            p_eq(
                p_idx(&Expr::Ident(vname.clone()), 0, line),
                str_lit("有"),
            ),
        ];
        if let Some(s) = &site.shape {
            shape_parts.push(s.clone());
        }
        let shape = fold_and(shape_parts).unwrap();
        vec![
            Stmt::Let(vname, call, pos),
            Stmt::If {
                arms: vec![(shape, inner)],
                els: None,
                pos,
            },
        ]
    }

    /// 绑定语句（含数组 `剩` 的循环拷贝）——`库/匹配._出绑` 的直降镜像。
    fn pat_bind_stmts(
        &self,
        p: &Pat,
        path: &Expr,
        out: &mut Vec<Stmt>,
        seen: &mut std::collections::HashSet<String>,
        line: usize,
        pos: crate::ast::Pos,
    ) -> Res<()> {
        match p {
            Pat::Bind(n) => {
                if !seen.insert(n.clone()) {
                    return Err(Diag::parse(
                        line,
                        format!("匹配 无效：第 {} 行：同一模式内重复绑定「{}」", line, n),
                    ));
                }
                out.push(Stmt::Let(n.clone(), path.clone(), pos));
            }
            Pat::Ctor { subs, .. } => {
                for (i, sub) in subs.iter().enumerate() {
                    self.pat_bind_stmts(
                        sub,
                        &p_idx(path, i + 1, line),
                        out,
                        seen,
                        line,
                        pos,
                    )?;
                }
            }
            Pat::Array(subs) => {
                for (i, sub) in subs.iter().enumerate() {
                    if let Pat::Rest(name) = sub {
                        if let Some(n) = name {
                            if !seen.insert(n.clone()) {
                                return Err(Diag::parse(
                                    line,
                                    format!(
                                        "匹配 无效：第 {} 行：同一模式内重复绑定「{}」",
                                        line, n
                                    ),
                                ));
                            }
                            let tmp = format!("_匹配R_{}", n);
                            let cut = "_匹配R_切";
                            out.push(Stmt::Let(
                                tmp.clone(),
                                Expr::ArrayLit(vec![], line),
                                pos,
                            ));
                            out.push(Stmt::Let(
                                cut.to_string(),
                                p_int(i),
                                pos,
                            ));
                            let stop = p_sub(p_len(path, line), p_int(subs.len() - i));
                            out.push(Stmt::While {
                                cond: p_cmp(
                                    Expr::Ident(cut.to_string()),
                                    CmpOp::Le,
                                    stop,
                                ),
                                body: vec![
                                    Stmt::ExprStmt(
                                        Expr::Call(
                                            Box::new(Expr::Ident("追加".to_string())),
                                            vec![
                                                Expr::Ident(tmp.clone()),
                                                Expr::Index(
                                                    Box::new(path.clone()),
                                                    Box::new(Expr::Ident(cut.to_string())),
                                                    line,
                                                ),
                                            ],
                                            line,
                                        ),
                                        pos,
                                    ),
                                    Stmt::Assign(
                                        cut.to_string(),
                                        Expr::Binary(
                                            BinOp::Add,
                                            Box::new(Expr::Ident(cut.to_string())),
                                            Box::new(p_int(1)),
                                        ),
                                        pos,
                                    ),
                                ],
                                pos,
                            });
                            out.push(Stmt::Let(n.clone(), Expr::Ident(tmp), pos));
                        }
                    } else {
                        let at = self.array_item_path(path, subs, i, line);
                        self.pat_bind_stmts(sub, &at, out, seen, line, pos)?;
                    }
                }
            }
            Pat::Dict(pairs) => {
                for (k, sub) in pairs {
                    let at = Expr::Index(
                        Box::new(path.clone()),
                        Box::new(k.clone()),
                        line,
                    );
                    self.pat_bind_stmts(sub, &at, out, seen, line, pos)?;
                }
            }
            Pat::View { id, sub, .. } => {
                self.pat_bind_stmts(sub, &p_view_val(*id, line), out, seen, line, pos)?;
            }
            Pat::As(inner, name) => {
                self.pat_bind_stmts(inner, path, out, seen, line, pos)?;
                if let Some(n) = name {
                    if !seen.insert(n.clone()) {
                        return Err(Diag::parse(
                            line,
                            format!("匹配 无效：第 {} 行：同一模式内重复绑定「{}」", line, n),
                        ));
                    }
                    out.push(Stmt::Let(n.clone(), path.clone(), pos));
                }
            }
            Pat::Or(_) => {
                return Err(Diag::parse(line, "或模式未展开（内部错误）").at(0));
            }
            Pat::Rest(_) => {
                return Err(Diag::parse(
                    line,
                    "「剩」只能出现在数组模式项内（至多一处）",
                )
                .at(0));
            }
            _ => {}
        }
        Ok(())
    }

    /// 一支的绑定名集（排序后比较）——`库/匹配._绑名` 同旨。
    fn pat_binding_names(&self, p: &Pat, line: usize) -> Res<Vec<String>> {
        let mut out = vec![];
        let mut seen = std::collections::HashSet::new();
        self.pat_binding_names_into(p, &mut out, &mut seen, line)?;
        out.sort();
        Ok(out)
    }

    fn pat_binding_names_into(
        &self,
        p: &Pat,
        out: &mut Vec<String>,
        seen: &mut std::collections::HashSet<String>,
        line: usize,
    ) -> Res<()> {
        match p {
            Pat::Bind(n) | Pat::Rest(Some(n)) => {
                if !seen.insert(n.clone()) {
                    return Err(Diag::parse(
                        line,
                        format!("匹配 无效：第 {} 行：同一模式内重复绑定「{}」", line, n),
                    ));
                }
                out.push(n.clone());
            }
            Pat::Ctor { subs, .. } => {
                for sub in subs {
                    self.pat_binding_names_into(sub, out, seen, line)?;
                }
            }
            Pat::Array(subs) => {
                for sub in subs {
                    self.pat_binding_names_into(sub, out, seen, line)?;
                }
            }
            Pat::Dict(pairs) => {
                for (_, sub) in pairs {
                    self.pat_binding_names_into(sub, out, seen, line)?;
                }
            }
            Pat::View { sub, .. } => {
                self.pat_binding_names_into(sub, out, seen, line)?;
            }
            Pat::As(inner, name) => {
                self.pat_binding_names_into(inner, out, seen, line)?;
                if let Some(n) = name {
                    if !seen.insert(n.clone()) {
                        return Err(Diag::parse(
                            line,
                            format!("匹配 无效：第 {} 行：同一模式内重复绑定「{}」", line, n),
                        ));
                    }
                    out.push(n.clone());
                }
            }
            Pat::Or(bs) => {
                if let Some(first) = bs.first() {
                    self.pat_binding_names_into(first, out, seen, line)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn stmt(&mut self) -> Res<Stmt> {
        // D212：语句锚（行,码点列）——per-op 锚流源头；line 别名供诊断/表达式
        // 构造沿旧形（期望零漂移），Stmt 构造一律携 pos
        let pos = crate::ast::Pos {
            line: self.line(),
            col: self.col(),
        };
        let line = pos.line;
        match self.peek().cloned() {
            Some(Tok::KwText) => {
                self.i += 1;
                let e = self.expr(0.0)?;
                Ok(Stmt::Print(e, pos))
            }
            Some(Tok::KwName) => {
                self.i += 1;
                let name = match self.bump() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err(Diag::parse(line, "名 后需要变量名").at(self.col())),
                };
                match self.bump() {
                    Some(Tok::Eq) => {
                        let e = self.expr(0.0)?;
                        Ok(Stmt::Let(name, e, pos))
                    }
                    Some(t) if is_compound(&t) => {
                        Err(Diag::parse(line, "新起名不能用复合赋值，请写 名 x = 初值").at(self.col()))
                    }
                    _ => Err(Diag::parse(line, "名 后需要 =").at(self.col())),
                }
            }
            Some(Tok::KwFn) => {
                self.i += 1;
                let name = match self.bump() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err(Diag::parse(line, "函数 后需要函数名").at(self.col())),
                };
                if !matches!(self.peek(), Some(Tok::LParen)) {
                    return Err(Diag::parse(line, "函数名后需要 (").at(self.col()));
                }
                self.i += 1;
                let params = self.params()?;
                self.expect_brace(line)?;
                Ok(Stmt::FnDef {
                    name,
                    params,
                    body: self.block()?,
                    pos,
                })
            }
            Some(Tok::KwResult) => {
                self.i += 1;
                // D053：结果 恒带值
                if matches!(self.peek(), Some(Tok::Newline) | Some(Tok::RBrace) | None) {
                    return Err(Diag::parse(
                        line,
                        "结果 后必须同行跟值（无值返回请写 结果 空）",
                    )
                    .at(self.col()));
                }
                let e = self.expr(0.0)?;
                Ok(Stmt::Result(e, pos))
            }
            Some(Tok::KwTry) => {
                self.i += 1;
                self.expect_brace(line)?;
                let body = self.block()?;
                // 接住 必须与 } 同行
                match self.bump() {
                    Some(Tok::KwCatch) => {}
                    _ => return Err(Diag::parse(line, "尝试 之后必须同行跟 接住").at(self.col())),
                }
                match self.bump() {
                    Some(Tok::LParen) => {}
                    _ => return Err(Diag::parse(line, "接住 后需要 (错误变量名)").at(self.col())),
                }
                let err_var = match self.bump() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err(Diag::parse(line, "接住 的括号里需要变量名").at(self.col())),
                };
                // D107 双形态：接住 (e) 单绑定（旧形一字不改）／接住 (e, 码) 双绑定
                // （码 绑定稳定错误码 slug——errcode 封闭集）；D104 同层重名同规
                let mut code_var = None;
                match self.bump() {
                    Some(Tok::Comma) => {
                        code_var = match self.bump() {
                            Some(Tok::Ident(n)) => Some(n),
                            _ => return Err(Diag::parse(line, "接住 的逗号后需要码变量名").at(self.col())),
                        };
                        if code_var.as_deref() == Some(err_var.as_str()) {
                            return Err(Diag::parse(line, format!("参数名重复：{}", err_var)).at(self.col()));
                        }
                        match self.bump() {
                            Some(Tok::RParen) => {}
                            _ => return Err(Diag::parse(line, "接住 码变量名后需要 )").at(self.col())),
                        }
                    }
                    Some(Tok::RParen) => {}
                    _ => return Err(Diag::parse(line, "接住 变量名后需要 )").at(self.col())),
                }
                self.expect_brace(line)?;
                let handler = self.block()?;
                Ok(Stmt::Try {
                    body,
                    err_var,
                    code_var,
                    handler,
                    pos,
                })
            }
            Some(Tok::KwError) => {
                self.i += 1;
                let e = self.expr(0.0)?;
                Ok(Stmt::ErrThrow(e, pos))
            }
            Some(Tok::KwBreak) => {
                self.i += 1;
                Ok(Stmt::Break(pos))
            }
            Some(Tok::KwContinue) => {
                self.i += 1;
                Ok(Stmt::Continue(pos))
            }
            Some(Tok::KwIf) => {
                self.i += 1;
                let cond = self.expr(0.0)?;
                self.expect_brace(line)?;
                let body = self.block()?;
                let mut arms = vec![(cond, body)];
                let mut els = None;
                // 否则若/否则 必须与 } 同行（D018 推论）
                loop {
                    match self.peek() {
                        Some(Tok::KwElif) => {
                            self.i += 1;
                            let c2 = self.expr(0.0)?;
                            self.expect_brace(line)?;
                            let b2 = self.block()?;
                            arms.push((c2, b2));
                        }
                        Some(Tok::KwElse) => {
                            self.i += 1;
                            self.expect_brace(line)?;
                            els = Some(self.block()?);
                            break;
                        }
                        _ => break,
                    }
                }
                Ok(Stmt::If { arms, els, pos })
            }
            Some(Tok::KwWhile) => {
                self.i += 1;
                let cond = self.expr(0.0)?;
                self.expect_brace(line)?;
                let body = self.block()?;
                Ok(Stmt::While { cond, body, pos })
            }
            Some(Tok::KwLoop) => {
                self.i += 1;
                let var = match self.bump() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err(Diag::parse(line, "循环 后需要循环变量名").at(self.col())),
                };
                match self.bump() {
                    Some(Tok::KwFrom) => {
                        let from = self.expr(0.0)?;
                        match self.bump() {
                            Some(Tok::KwTo) => {}
                            _ => return Err(Diag::parse(line, "循环…从 之后需要 到").at(self.col())),
                        }
                        let to = self.expr(0.0)?;
                        self.expect_brace(line)?;
                        let body = self.block()?;
                        Ok(Stmt::LoopRange {
                            var,
                            from,
                            to,
                            body,
                            pos,
                        })
                    }
                    Some(Tok::KwIn) => {
                        let seq = self.expr(0.0)?;
                        self.expect_brace(line)?;
                        let body = self.block()?;
                        Ok(Stmt::LoopIn {
                            var,
                            seq,
                            body,
                            pos,
                        })
                    }
                    _ => Err(Diag::parse(line, "循环 之后需要 从…到 或 于").at(self.col())),
                }
            }
            Some(Tok::Ident(name)) => {
                // D386 2a-4：语句位以已知构造名 `甲.乙` 起头时，按表达式位
                // 构造糖走（宿主表达式位／脱糖文本层面同判）——旧 place 链会把
                // `形.圆(7)` 当成员调用 `形["圆"]`，与脱糖产物分叉。
                if self.direct {
                    let sugar = match self.t.get(self.i + 1) {
                        Some(Tok::Member(m)) => {
                            self.ctor_fields(&name, m).is_some()
                                || self.record_field(&name, m).is_some()
                        }
                        Some(Tok::LBrace) => self.record_fields(&name).is_some(),
                        _ => false,
                    };
                    if sugar {
                        let e = self.expr(0.0)?;
                        return Ok(Stmt::ExprStmt(e, pos));
                    }
                }
                self.i += 1;
                // 赋值目标链：名字 ( [下标] | .名 )*（D035／D097）
                let mut place = Place::Var(name.clone());
                loop {
                    match self.peek() {
                        Some(Tok::LBracket) => {
                            self.i += 1;
                            let idx = self.expr(0.0)?;
                            match self.bump() {
                                Some(Tok::RBracket) => {}
                                _ => return Err(Diag::parse(line, "下标缺少 ]").at(self.col())),
                            }
                            place = Place::Index(Box::new(place), Box::new(idx));
                        }
                        Some(Tok::Member(_)) => {
                            // D321：m.名 = v 与读同脱糖——文字键下标；容器/键只求值一次，
                            // 复合赋值的旧值读取与右值顺序由既有 AssignIdx 承接。
                            let n = match self.bump() {
                                Some(Tok::Member(n)) => n,
                                _ => unreachable!(),
                            };
                            place = Place::Index(
                                Box::new(place),
                                Box::new(Expr::Str(vec![crate::ast::StrPartE::Lit(n)])),
                            );
                        }
                        _ => break,
                    }
                }
                match self.peek() {
                    Some(Tok::Eq) => {
                        self.i += 1;
                        let e = self.expr(0.0)?;
                        match &place {
                            Place::Var(n) => Ok(Stmt::Assign(n.clone(), e, pos)),
                            _ => Ok(Stmt::AssignIdx {
                                place,
                                op: None,
                                value: e,
                                pos,
                            }),
                        }
                    }
                    Some(t) if is_compound(t) => {
                        let op = compound_op(t).unwrap();
                        let clr = matches!(t, Tok::AmpBitClrEq);
                        self.i += 1;
                        let mut e = self.expr(0.0)?;
                        if clr {
                            // D236：&^= 的值侧位反包裹（x &^= y 等价 x = x & (~y)——
                            // Go 规范等价形；E1 单次求值由既有复合机器承接）
                            e = Expr::BitNot(Box::new(e));
                        }
                        match &place {
                            Place::Var(n) => {
                                let rhs =
                                    Expr::Binary(op, Box::new(Expr::Ident(n.clone())), Box::new(e));
                                Ok(Stmt::Assign(n.clone(), rhs, pos))
                            }
                            _ => Ok(Stmt::AssignIdx {
                                place,
                                op: Some(op),
                                value: e,
                                pos,
                            }),
                        }
                    }
                    _ => {
                        // 裸表达式语句（含函数调用形态）——D169：调用受体＝完整
                        // 后缀链（place 链在此转回表达式形；曾丢回裸名——
                        // `f[0](1)` 实为 `f(1)`，与表达式位分裂且无诊断）。
                        // Rust Reference 同款：调用受体按值求值，`a[0](1)` 即
                        // 调用 `a[0]`（place 表达式在值语境隐式降级）。
                        let base = place_to_expr(place, line);
                        let a = if matches!(self.peek(), Some(Tok::LParen)) {
                            let args = self.args()?;
                            Expr::Call(Box::new(base), args, line)
                        } else {
                            base
                        };
                        let e = self.cont(a, 0.0)?;
                        Ok(Stmt::ExprStmt(e, pos))
                    }
                }
            }
            Some(_) => {
                let e = self.expr(0.0)?;
                Ok(Stmt::ExprStmt(e, pos))
            }
            None => unreachable!(),
        }
    }

    fn expect_brace(&mut self, line: usize) -> Res<()> {
        match self.peek() {
            Some(Tok::LBrace) => {
                self.i += 1;
                Ok(())
            }
            _ => Err(Diag::parse(line, "{ 必须与关键字同行（块从这里开始）").at(self.col())),
        }
    }

    fn expr(&mut self, min: f64) -> Res<Expr> {
        // D074：表达式嵌套护栏（512）——先于一切运行期护栏触发
        self.depth += 1;
        if self.depth > self.peak {
            self.peak = self.depth;
        }
        if self.depth > 512 {
            self.depth -= 1;
            let line = self.line();
            return Err(Diag::parse(line, "表达式嵌套过深（护栏 512）").at(self.col()));
        }
        // D112：链节预算——cont 循环迭代不增 depth（同优先级 RHS 即返），
        // 十万项 `1+1+…` 绕过 D074，树端求值/VM 编译递归在护栏前吃穿大栈
        // （回审 F1 实锤：树 10–20 万项崩、VM 50–100 万项崩）。链节随
        // min==0.0 的新表达式复位；单表达式总链节 ≤8192 ⇒ 求值/编译递归
        // ≤8192+嵌套 512 帧，三后端齐治，且远离 VM 寄存器栏（链 ~1.1 节/寄存器）。
        if min == 0.0 {
            self.links = 0;
        }
        let r = self.expr_inner(min);
        self.depth -= 1;
        r
    }

    fn expr_inner(&mut self, min: f64) -> Res<Expr> {
        let a = self.atom()?;
        self.cont(a, min)
    }

    fn atom(&mut self) -> Res<Expr> {
        let line = self.line();
        // D386 2c：表达式位值匹配直降——与 `库/匹配._剖` 的值形态同骨架：
        // `函数() { <臂链>  错：【值匹配未交值·源第 N 行】 }()`（匿名函数立即调用；
        // 臂体 `结果` 即交值，走到函数体末尾＝没有臂交值）。不再要求先 `脱糖`。
        if self.direct && self.match_stmt_start() {
            let pos = crate::ast::Pos {
                line,
                col: self.col(),
            };
            let mut body = self.match_stmt(true)?;
            body.push(Stmt::ErrThrow(
                str_lit(&format!("值匹配未交值·源第 {} 行", line)),
                pos,
            ));
            return Ok(Expr::Call(
                Box::new(Expr::FnLit(Vec::new(), body, line)),
                Vec::new(),
                line,
            ));
        }
        Ok(match self.peek().cloned() {
            Some(Tok::Int(n)) => {
                self.i += 1;
                Expr::Int(n)
            }
            Some(Tok::Float(f)) => {
                self.i += 1;
                Expr::Float(f)
            }
            Some(Tok::KwTrue) => {
                self.i += 1;
                Expr::Bool(true)
            }
            Some(Tok::KwFalse) => {
                self.i += 1;
                Expr::Bool(false)
            }
            Some(Tok::KwNull) => {
                self.i += 1;
                Expr::Null
            }
            Some(Tok::Str(parts)) => {
                let scol = self.col();
                self.i += 1;
                Expr::Str(self.conv_parts(parts, line, scol)?)
            }
            Some(Tok::Ident(n)) => {
                self.i += 1;
                // D386 2a 补：表达式位契约构造糖——`形.圆(…)` → `契.造(形, 【圆】, […])`，
                // `形.点()` → `契.零(形, 【点】)`。只处理已知同文件类型。
                // D386 2a-4 补余形：值形态 `形.圆` → λ（零元 `函数() { 结果 契.零(…) }`），
                // 字段糖 `形.方{…}` → 同序直造／异序 IIFE——产物与 `库/匹配._糖` 逐字同形。
                if self.direct {
                    if let Some(Tok::Member(m)) = self.peek().cloned() {
                        if let Some(fields) = self.ctor_fields(&n, &m) {
                            match self.t.get(self.i + 1) {
                                Some(Tok::LParen) => {
                                    self.i += 1; // .构造
                                    let args = self.args()?;
                                    if fields.is_empty() {
                                        if !args.is_empty() {
                                            return Err(Diag::parse(
                                                line,
                                                format!(
                                                    "零元构造「{}.{}」不写字段，请写「{}.{}()」",
                                                    n, m, n, m
                                                ),
                                            )
                                            .at(self.col()));
                                        }
                                        return Ok(self.qi_call(
                                            "零",
                                            vec![Expr::Ident(n.clone()), str_lit(&m)],
                                            line,
                                        ));
                                    }
                                    if args.len() != fields.len() {
                                        return Err(Diag::parse(
                                            line,
                                            format!(
                                                "构造「{}.{}」需要 {} 个载荷，得到 {}",
                                                n,
                                                m,
                                                fields.len(),
                                                args.len()
                                            ),
                                        )
                                        .at(self.col()));
                                    }
                                    return Ok(self.qi_call(
                                        "造",
                                        vec![
                                            Expr::Ident(n.clone()),
                                            str_lit(&m),
                                            Expr::ArrayLit(args, line),
                                        ],
                                        line,
                                    ));
                                }
                                Some(Tok::LBrace) => {
                                    self.i += 1; // .构造
                                    return self.ctor_field_sugar(&n, &m, &fields, line);
                                }
                                _ => {
                                    self.i += 1; // .构造
                                    let mut params = vec![];
                                    let mut loads = vec![];
                                    for k in 1..=fields.len() {
                                        let nm = format!("_契{}", k);
                                        params.push(Param {
                                            name: nm.clone(),
                                            default: None,
                                            pos: Pos { line, col: 0 },
                                        });
                                        loads.push(Expr::Ident(nm));
                                    }
                                    let ret = if fields.is_empty() {
                                        self.qi_call(
                                            "零",
                                            vec![Expr::Ident(n.clone()), str_lit(&m)],
                                            line,
                                        )
                                    } else {
                                        self.qi_call(
                                            "造",
                                            vec![
                                                Expr::Ident(n.clone()),
                                                str_lit(&m),
                                                Expr::ArrayLit(loads, line),
                                            ],
                                            line,
                                        )
                                    };
                                    let body = vec![Stmt::Result(
                                        ret,
                                        crate::ast::Pos {
                                            line: self.line(),
                                            col: self.col(),
                                        },
                                    )];
                                    return Ok(Expr::FnLit(params, body, line));
                                }
                            }
                        }
                        // R 弧：记录字段选择器 `点.x` → 访问器闭包 `函数(_契1) { 结果 契.取(点, _契1, 【x】) }`
                        // （作为值可传/可调；`p.x` 动态属性不做）。
                        if let Some(fields) = self.record_fields(&n) {
                            if !fields.iter().any(|f| f == &m) {
                                return Err(Diag::parse(
                                    line,
                                    format!(
                                        "记录「{}」没有字段「{}」（有：{}）",
                                        n,
                                        m,
                                        fields.join("、")
                                    ),
                                )
                                .at(self.col()));
                            }
                            self.i += 1; // .字段
                            let params = vec![Param {
                                name: "_契1".to_string(),
                                default: None,
                                pos: Pos { line, col: 0 },
                            }];
                            let ret = self.qi_call(
                                "取",
                                vec![
                                    Expr::Ident(n.clone()),
                                    Expr::Ident("_契1".to_string()),
                                    str_lit(&m),
                                ],
                                line,
                            );
                            let body = vec![Stmt::Result(
                                ret,
                                crate::ast::Pos {
                                    line: self.line(),
                                    col: self.col(),
                                },
                            )];
                            return Ok(Expr::FnLit(params, body, line));
                        }
                    }
                    // R 弧：记录短构造糖 `点{x: 1, y: 2}`（构造名＝类型名，复用字段糖）。
                    if matches!(self.peek(), Some(Tok::LBrace)) {
                        if let Some(fields) = self.record_fields(&n) {
                            return self.ctor_field_sugar(&n, &n, &fields, line);
                        }
                    }
                }
                if matches!(self.peek(), Some(Tok::LParen)) {
                    let args = self.args()?;
                    Expr::Call(Box::new(Expr::Ident(n)), args, line)
                } else {
                    Expr::Ident(n)
                }
            }
            Some(Tok::LBracket) => {
                self.i += 1;
                let mut items = vec![];
                self.skip_nl();
                if matches!(self.peek(), Some(Tok::RBracket)) {
                    self.i += 1;
                } else {
                    loop {
                        items.push(self.expr(0.0)?);
                        self.skip_nl();
                        match self.bump() {
                            Some(Tok::Comma) => {
                                self.skip_nl();
                                if matches!(self.peek(), Some(Tok::RBracket)) {
                                    self.i += 1;
                                    break;
                                }
                                continue;
                            }
                            Some(Tok::RBracket) => break,
                            _ => return Err(Diag::parse(line, "数组需要 , 或 ]").at(self.col())),
                        }
                    }
                }
                Expr::ArrayLit(items, line)
            }
            Some(Tok::LBrace) => {
                // 表达式位置的 { = 字典字面量（D009 位置类型法；块只跟在关键字后）
                self.i += 1;
                let mut pairs = vec![];
                self.skip_nl();
                if matches!(self.peek(), Some(Tok::RBrace)) {
                    self.i += 1;
                } else {
                    loop {
                        let k = self.expr(0.0)?;
                        self.skip_nl();
                        match self.bump() {
                            Some(Tok::Colon) => {}
                            _ => return Err(Diag::parse(line, "字典的键后需要 :").at(self.col())),
                        }
                        let v = self.expr(0.0)?;
                        pairs.push((k, v));
                        self.skip_nl();
                        match self.bump() {
                            Some(Tok::Comma) => {
                                self.skip_nl();
                                if matches!(self.peek(), Some(Tok::RBrace)) {
                                    self.i += 1;
                                    break;
                                }
                                continue;
                            }
                            Some(Tok::RBrace) => break,
                            _ => return Err(Diag::parse(line, "字典需要 , 或 }").at(self.col())),
                        }
                    }
                }
                Expr::DictLit(pairs, line)
            }
            Some(Tok::LParen) => {
                self.i += 1;
                let e = self.expr(0.0)?;
                match self.bump() {
                    Some(Tok::RParen) => e,
                    _ => return Err(Diag::parse(line, "缺少右括号").at(self.col())),
                }
            }
            Some(Tok::KwFn) => {
                // 匿名函数 = 函数表达式（D016 补）
                self.i += 1;
                if !matches!(self.peek(), Some(Tok::LParen)) {
                    return Err(Diag::parse(line, "函数 表达式需要 (参数)").at(self.col()));
                }
                self.i += 1;
                let params = self.params()?;
                self.expect_brace(line)?;
                let body = self.block()?;
                Expr::FnLit(params, body, line)
            }
            Some(Tok::Minus) => {
                self.i += 1;
                let e = self.expr(6.5)?;
                Expr::UnaryNeg(Box::new(e))
            }
            Some(Tok::Tilde) => {
                self.i += 1;
                let e = self.expr(6.5)?;
                Expr::BitNot(Box::new(e))
            }
            Some(Tok::KwNot) => {
                self.i += 1;
                let e = self.expr(3.0)?;
                Expr::UnaryNot(Box::new(e))
            }
            // D385：`}` 换行再写 `否则` 是最常见的块排版错——给路标，不只说「不应出现」
            Some(t @ (Tok::KwElse | Tok::KwElif)) => {
                return Err(Diag::parse(
                    line,
                    format!("此处不应出现 {}——它须紧跟在上一个 }} 的同一行", crate::lexer::tok_label(&t)),
                )
                .at(self.col()));
            }
            Some(t) => {
                return Err(Diag::parse(line, format!("此处不应出现 {}", crate::lexer::tok_label(&t))).at(self.col()))
            }
            None => return Err(Diag::parse(line, "表达式不完整").at(self.col())),
        })
    }

    fn cont(&mut self, mut lhs: Expr, min: f64) -> Res<Expr> {
        loop {
            // D041 预置：表达式中出现裸 = → 教学式报错
            if matches!(self.peek(), Some(Tok::Eq)) {
                let l = self.line();
                return Err(Diag::parse(l, "表达式中不能赋值——你是不是想写 ==？").at(self.col()));
            }
            // 函数调用后缀（连续调用 adder(10)(32)）
            if matches!(self.peek(), Some(Tok::LParen)) && 9.0 >= min {
                let line = self.line();
                // D114：后缀链同样产生左深 AST（Call(Call(…))），求值/编译/析构
                // 均按深度递归——D112 的链节预算只记二元/比较，此处曾漏网：
                // 20 万层 f()()()… 在树端吃穿大栈（thread overflowed），VM 靠
                // 寄存器栏兜底才未崩。三分支一并入账。
                self.link_budget(line)?;
                let args = self.args()?;
                lhs = Expr::Call(Box::new(lhs), args, line);
                continue;
            }
            // 下标后缀（M3 主力，先就位）
            if matches!(self.peek(), Some(Tok::LBracket)) && 9.0 >= min {
                let line = self.line();
                self.link_budget(line)?;
                self.i += 1;
                let idx = self.expr(0.0)?;
                match self.bump() {
                    Some(Tok::RBracket) => {}
                    _ => return Err(Diag::parse(line, "下标缺少 ]").at(self.col())),
                }
                lhs = Expr::Index(Box::new(lhs), Box::new(idx), line);
                continue;
            }
            // 成员点后缀（D097）：m.名 ＝ 文字键下标 (下 m (文:名))——正典 AST 与
            // 显式下标同形，编译器/VM/原生零改动
            if let Some(Tok::Member(n)) = self.peek().cloned() {
                if 9.0 >= min {
                    let line = self.line();
                    self.link_budget(line)?;
                    self.i += 1;
                    lhs = Expr::Index(
                        Box::new(lhs),
                        Box::new(Expr::Str(vec![crate::ast::StrPartE::Lit(n)])),
                        line,
                    );
                    continue;
                }
            }
            // P 弧：管道 `lhs |> rhs`——复用既有 Pipe + Gt 两记号（零词法新变体、
            // 零 D337 记号种类增长）；仅当 `|` 与 `>` 紧邻同一行才算管道（`| >`
            // 仍是语法错误，不做空白敏感语义）。绑定力 2.5：高于 且/或、低于比较/
            // 位/算术；RHS 只取后缀表达式（不吃二元），避开 Roc 式优先级陷阱。
            if matches!(self.peek(), Some(Tok::Pipe))
                && matches!(self.t.get(self.i + 1), Some(Tok::Gt))
                && 2.5 >= min
                && self.ln.get(self.i) == self.ln.get(self.i + 1)
                && self.cl.get(self.i).map(|c| c + 1) == self.cl.get(self.i + 1).copied()
            {
                let line = self.line();
                self.link_budget(line)?;
                self.i += 2;
                let rline = self.line();
                let rhs = self.expr(9.0)?;
                lhs = pipe_apply(lhs, rhs, rline);
                continue;
            }
            // 链式比较（D033）
            if self.peek().is_some_and(is_cmp) && 4.0 >= min {
                let mut chain = vec![];
                let first = lhs;
                while let Some(op) = self.peek().and_then(cmp_op) {
                    self.link_budget(self.line())?;
                    self.i += 1;
                    let rhs = self.expr(4.3)?;
                    chain.push((op, Box::new(rhs)));
                }
                lhs = Expr::Compare {
                    first: Box::new(first),
                    chain,
                };
                continue;
            }
            // D236：&^ 与 & 同层同结合（AND 族）——desugar＝BitAnd(lhs, BitNot(rhs))
            // （Go 规范 AND NOT 等价形 verbatim；层界检查先行——镜像 左界<min 同位，
            //  曾缺检查使 &^ 绑进移位右域——twin 活体擒获）
            if min <= 4.6 && matches!(self.peek(), Some(Tok::AmpBitClr)) {
                self.i += 1;
                self.link_budget(self.line())?;
                let rhs = self.expr(4.7)?;
                lhs = Expr::Binary(BinOp::BitAnd, Box::new(lhs), Box::new(Expr::BitNot(Box::new(rhs))));
                continue;
            }
            let (l, r, op) = match self.peek() {
                Some(Tok::KwOr) => (1.0, 1.1, BinOp::Or),
                Some(Tok::KwAnd) => (2.0, 2.1, BinOp::And),
                Some(Tok::Plus) => (5.0, 5.1, BinOp::Add),
                Some(Tok::Minus) => (5.0, 5.1, BinOp::Sub),
                Some(Tok::Star) => (6.0, 6.1, BinOp::Mul),
                Some(Tok::Slash) => (6.0, 6.1, BinOp::Div),
                Some(Tok::SlashSlash) => (6.0, 6.1, BinOp::IntDiv),
                Some(Tok::Percent) => (6.0, 6.1, BinOp::Mod),
                Some(Tok::Caret) => (7.0, 6.9, BinOp::Pow),
                // D229：位运算符号层（^ 恒乘方 ⇒ 位异或无符号——D078 verbatim）
                Some(Tok::Pipe) => (4.3, 4.4, BinOp::BitOr),
                Some(Tok::Amp) => (4.6, 4.7, BinOp::BitAnd),
                Some(Tok::Shl) => (4.8, 4.9, BinOp::Shl),
                Some(Tok::Shr) => (4.8, 4.9, BinOp::Shr),
                _ => break,
            };
            if l < min {
                break;
            }
            self.link_budget(self.line())?;
            self.i += 1;
            let rhs = self.expr(r)?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    /// D112：链节入账——每二元/比较链节 +1，累计超 8192 即停。
    /// 求值/编译递归沿链走（树端 eval、VM/原生 codegen 都对左深链逐节递归），
    /// 预算封住任何后端的递归深度；复位点在 expr() 的 min==0.0（新表达式）。
    fn link_budget(&mut self, line: usize) -> Res<()> {
        self.links += 1;
        if self.links > 8192 {
            return Err(Diag::parse(line, "表达式项数超出上限（护栏 8192）").at(self.col()));
        }
        Ok(())
    }

    fn conv_parts(&mut self, parts: Vec<StrPart>, line: usize, col: usize) -> Res<Vec<StrPartE>> {
        let mut out = vec![];
        for p in parts {
            out.push(match p {
                StrPart::Lit(s) => StrPartE::Lit(s),
                StrPart::Slot(toks) => {
                    let lines = vec![line; toks.len() + 1];
                    // D203：槽内合成列＝槽所在 Str token 起点（子解析器锚同点）
                    let cols = vec![col; toks.len() + 1];
                    // D098：槽内解析共享外层深度预算（继承＋峰值写回）——曾每槽归零，
                    // 嵌套槽整体深度可远超 512，且与自举「同一解析器累计」不同判
                    let mut sp = Parser {
                        t: &toks,
                        ln: &lines,
                        cl: &cols,
                        i: 0,
                        depth: self.depth,
                        peak: self.depth,
                        depth_stmt: 0,
                        links: 0,
                        tol: false,
                        diags: vec![],
                        capped: false,
                        err_lines: vec![],
                        direct: false,
                        type_defs: vec![],
                        match_seq: 0,
                        view_seq: 0,
                        warns: vec![],
                    };
                    let e = sp.expr(0.0)?;
                    self.depth = sp.peak;
                    if sp.i < toks.len() {
                        return Err(Diag::parse(line, "槽内表达式有多余内容").at(self.col()));
                    }
                    StrPartE::Slot(Box::new(e))
                }
            });
        }
        Ok(out)
    }
}

// ---- S5-3 对拍契约：AST 正典序列（单一事实源——`--ast` 与 自举对拍架共用）----
// 每语句一行括号单元；原子带标签（数:/浮:/文:/识:；真/假/空 裸写）；节点
// (op ...)；文 的字面沿用 token 编码（\\ \n \t \s），槽为 {expr}；不含行号
// （行号在 token 流，AST 文本只对树形负责）。链式比较＝(比 首 op 尾…)。
pub fn ast_lines(stmts: &[Stmt]) -> Vec<String> {
    stmts.iter().map(stmt_unit).collect()
}

/// 语句单元＝`(@行号:列 (体))`（S5-4 协议 v3——D212 per-op 锚流）：语句起位随语句
/// 走——`Ins::Line(行,列)` 的唯一来源。表达式不带位置：bytecode 只在语句入口发
/// Line，协议与需要精确对齐、不引入冗余。
fn stmt_unit(s: &Stmt) -> String {
    let (pos, body) = match s {
        Stmt::Print(e, p) => (*p, format!("印 {}", expr_s(e))),
        Stmt::Let(n, e, p) => (*p, format!("定 识:{} {}", n, expr_s(e))),
        Stmt::Assign(n, e, p) => (*p, format!("赋 识:{} {}", n, expr_s(e))),
        Stmt::AssignIdx {
            place,
            op,
            value,
            pos,
        } => (
            *pos,
            format!("下赋 {} {} {}", place_s(place), op_s(*op), expr_s(value)),
        ),
        Stmt::Try {
            body,
            err_var,
            code_var,
            handler,
            pos,
        } => (
            *pos,
            match code_var {
                // D107：双形态序列化——两个 识: 原子；读取侧按「识: 原子个数」分形
                Some(c) => format!(
                    "尝试 {} 识:{} 识:{} {}",
                    stmts_join(body),
                    err_var,
                    c,
                    stmts_join(handler)
                ),
                None => format!(
                    "尝试 {} 识:{} {}",
                    stmts_join(body),
                    err_var,
                    stmts_join(handler)
                ),
            },
        ),
        Stmt::ErrThrow(e, p) => (*p, format!("抛 {}", expr_s(e))),
        Stmt::ExprStmt(e, p) => (*p, format!("语 {}", expr_s(e))),
        Stmt::FnDef {
            name,
            params,
            body,
            pos,
        } => (
            *pos,
            format!(
                "函数定 识:{} {} {}",
                name,
                params_s(params),
                stmts_join(body)
            ),
        ),
        Stmt::Result(e, p) => (*p, format!("果 {}", expr_s(e))),
        Stmt::Break(p) => (*p, "断".to_string()),
        Stmt::Continue(p) => (*p, "续".to_string()),
        Stmt::If { arms, els, pos } => {
            let mut s = String::from("若");
            for (cond, body) in arms {
                s.push_str(&format!(" ({} {})", expr_s(cond), stmts_join(body)));
            }
            if let Some(el) = els {
                s.push_str(&format!(" 否则 {}", stmts_join(el)));
            }
            (*pos, s)
        }
        Stmt::While { cond, body, pos } => {
            (*pos, format!("当 {} {}", expr_s(cond), stmts_join(body)))
        }
        Stmt::LoopRange {
            var,
            from,
            to,
            body,
            pos,
        } => (
            *pos,
            format!(
                "环从 识:{} {} {} {}",
                var,
                expr_s(from),
                expr_s(to),
                stmts_join(body)
            ),
        ),
        Stmt::LoopIn {
            var,
            seq,
            body,
            pos,
        } => (
            *pos,
            format!("环于 识:{} {} {}", var, expr_s(seq), stmts_join(body)),
        ),
    };
    format!("(@{}:{} ({}))", pos.line, pos.col, body)
}

fn stmts_join(vs: &[Stmt]) -> String {
    vs.iter().map(stmt_unit).collect::<Vec<_>>().join(" ")
}

fn place_s(p: &Place) -> String {
    match p {
        Place::Var(n) => format!("识:{}", n),
        Place::Index(b, i) => format!("(下位 {} {})", place_s(b), expr_s(i)),
    }
}

fn op_s(op: Option<BinOp>) -> String {
    match op {
        None => "=".into(),
        Some(o) => bin_tag(o).into(),
    }
}

fn bin_tag(op: BinOp) -> &'static str {
    match op {
        BinOp::BitOr => "|",
        BinOp::BitAnd => "&",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::IntDiv => "//",
        BinOp::Mod => "%",
        BinOp::Pow => "^",
        BinOp::And => "且",
        BinOp::Or => "或",
    }
}

fn cmp_tag(op: CmpOp) -> &'static str {
    match op {
        CmpOp::Eq => "==",
        CmpOp::Ne => "!=",
        CmpOp::Lt => "<",
        CmpOp::Le => "<=",
        CmpOp::Gt => ">",
        CmpOp::Ge => ">=",
    }
}

fn params_s(ps: &[Param]) -> String {
    let inner: Vec<String> = ps
        .iter()
        .map(|p| match &p.default {
            // D186：等号后留空格——组缺省（调用/二元等复合表达式）在镜像 提参
            // 里按「首词止于等号、表达式在字段 1」解析；无空格时表达式外壳被
            // 切进首词（`参:a=(调`），自举链无法重组（曾报「缺少参数：b」）。
            Some(d) => "参:".to_string() + &p.name + "= " + &expr_s(d),
            None => format!("参:{}", p.name),
        })
        .collect();
    format!("({})", inner.join(" "))
}

/// P 弧：管道降糖（与自举解析器 `管插` 同形）。
/// `x |> f(a)` → `f(x, a)`；`x |> f` → `f(x)`；`x |> 点.x` → `点.x(x)`。
/// RHS 为后缀链时，左侧插入该后缀链中**第一个**调用（`f(a)(b)` → `f(x, a)(b)`）；
/// 后缀链中无调用（裸函数值/选择器/下标结果）则包成 `rhs(x)`。
fn pipe_apply(lhs: Expr, rhs: Expr, line: usize) -> Expr {
    let (rhs, left) = pipe_fill(lhs, rhs);
    match left {
        Some(l) => Expr::Call(Box::new(rhs), vec![l], line),
        None => rhs,
    }
}

fn pipe_fill(lhs: Expr, e: Expr) -> (Expr, Option<Expr>) {
    match e {
        Expr::Call(callee, args, cl) => {
            let (callee2, left) = pipe_fill_base(lhs, *callee);
            match left {
                Some(l) => {
                    let mut args = args;
                    args.insert(0, l);
                    (Expr::Call(Box::new(callee2), args, cl), None)
                }
                None => (Expr::Call(Box::new(callee2), args, cl), None),
            }
        }
        other => (other, Some(lhs)),
    }
}

fn pipe_fill_base(lhs: Expr, e: Expr) -> (Expr, Option<Expr>) {
    match e {
        Expr::Call(..) => pipe_fill(lhs, e),
        Expr::Index(base, idx, line) => {
            let (base2, left) = pipe_fill_base(lhs, *base);
            (Expr::Index(Box::new(base2), idx, line), left)
        }
        other => (other, Some(lhs)),
    }
}

fn expr_s(e: &Expr) -> String {
    match e {
        Expr::Int(v) => format!("数{}", v),
        Expr::Float(f) => format!("浮{}", crate::value::fmt_float(*f)),
        Expr::Bool(b) => (if *b { "真" } else { "假" }).into(),
        Expr::Null => "空".into(),
        Expr::Str(parts) => {
            let mut s = String::from("文:");
            for p in parts {
                match p {
                    StrPartE::Lit(t) => s.push_str(&crate::lexer::enc_lit_ast(t)),
                    StrPartE::Slot(x) => s.push_str(&format!("{{{}}}", expr_s(x))),
                }
            }
            s
        }
        Expr::Ident(n) => format!("识:{}", n),
        Expr::ArrayLit(items, _) => {
            let inner: Vec<String> = items.iter().map(expr_s).collect();
            if inner.is_empty() {
                "(组)".into()
            } else {
                format!("(组 {})", inner.join(" "))
            }
        }
        Expr::DictLit(pairs, _) => {
            let inner: Vec<String> = pairs
                .iter()
                .flat_map(|(k, v)| [expr_s(k), expr_s(v)])
                .collect();
            if inner.is_empty() {
                "(典)".into()
            } else {
                format!("(典 {})", inner.join(" "))
            }
        }
        Expr::UnaryNeg(x) => format!("(- {})", expr_s(x)),
        Expr::UnaryNot(x) => format!("(非 {})", expr_s(x)),
        Expr::BitNot(x) => format!("(~ {})", expr_s(x)),
        Expr::Binary(op, a, b) => format!("({} {} {})", bin_tag(*op), expr_s(a), expr_s(b)),
        Expr::Compare { first, chain } => {
            let mut s = format!("(比 {}", expr_s(first));
            for (op, r) in chain {
                s.push_str(&format!(" {} {}", cmp_tag(*op), expr_s(r)));
            }
            s.push(')');
            s
        }
        Expr::Call(f, args, _) => {
            let mut s = format!("(调 {}", expr_s(f));
            for a in args {
                s.push_str(&format!(" {}", expr_s(a)));
            }
            s.push(')');
            s
        }
        Expr::Index(b, i, _) => format!("(下 {} {})", expr_s(b), expr_s(i)),
        Expr::FnLit(params, body, _) => format!("(函 {} {})", params_s(params), stmts_join(body)),
    }
}

/// D386 2d：读单个契约源，只取顶层 `类型`/`记录` 声明（忽略其余语句）；
/// 与同文件声明同形的 `ContractType` 向量（顺序＝声明序）。
pub fn parse_contract_types(
    toks: &[Tok],
    lines: &[usize],
    cols: &[usize],
) -> Res<Vec<ContractType>> {
    let mut p = Parser {
        t: toks,
        ln: lines,
        cl: cols,
        i: 0,
        depth: 0,
        peak: 0,
        depth_stmt: 0,
        links: 0,
        tol: false,
        diags: vec![],
        capped: false,
        err_lines: vec![],
        direct: true,
        type_defs: vec![],
        match_seq: 0,
        view_seq: 0,
        warns: vec![],
    };
    p.skip_nl();
    while p.i < p.t.len() {
        if p.record_decl_start() {
            let _ = p.record_decl()?;
        } else if p.type_decl_start() {
            let _ = p.type_decl()?;
        } else {
            let _ = p.stmt_multi()?;
        }
        p.skip_nl();
    }
    Ok(contract_types_of(&p.type_defs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lex(s: &str) -> (Vec<Tok>, Vec<usize>, Vec<usize>) {
        let l = crate::lexer::lex(s).unwrap();
        (l.toks, l.lines, l.cols)
    }

    #[test]
    fn d139_multi_error_and_good_tail() {
        let (t, ln, cl) = lex("文本：1\n名 1 = 2\n如果 y = 5 { }\n名 2 名 3\n文本：ok\n");
        let (stmts, ds) = parse_tolerant(&t, &ln, &cl);
        assert_eq!(ds.len(), 3, "{:?}", ds);
        assert_eq!(ds[0].line, 2);
        assert_eq!(ds[1].line, 3);
        assert_eq!(ds[2].line, 4);
        // 好句不丢：文本：1＋文本：ok 皆在（坏句弃）
        assert_eq!(stmts.len(), 2, "{}", stmts.len());
    }

    #[test]
    fn d139_block_local_recovery_keeps_neighbors() {
        // 块内坏句不吞全块：文本：2（坏句后、同块内）照常解析；外层尾句在
        let src = "如果 x {\n文本：1\n名 1 = 2\n文本：2\n}\n文本：3\n";
        let (t, ln, cl) = lex(src);
        let (stmts, ds) = parse_tolerant(&t, &ln, &cl);
        assert_eq!(ds.len(), 1, "{:?}", ds);
        assert_eq!(ds[0].line, 3);
        assert_eq!(stmts.len(), 2, "{}", stmts.len());
    }

    #[test]
    fn d139_cap_ten_distinct_lines() {
        let mut src = String::new();
        for _ in 0..12 {
            src.push_str("名 1 = 2\n");
        }
        let (t, ln, cl) = lex(&src);
        let (_stmts, ds) = parse_tolerant(&t, &ln, &cl);
        assert_eq!(ds.len(), 11, "{:?}", ds.len()); // 10 错＋1 尾注
        assert!(ds[10].msg.contains("余者从略"), "{}", ds[10].msg);
    }

    #[test]
    fn d139_parse_contract_unchanged() {
        let (t, ln, cl) = lex("文本：1\n名 1 = 2\n如果 y = 5 { }\n");
        assert!(parse(&t, &ln, &cl).is_err(), "parse() 首错契约不变");
    }
}
