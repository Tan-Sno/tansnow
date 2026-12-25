use num_bigint::BigInt;

/// D212：语句位置（行＋行内码点列，1 起）——per-op 锚流的 AST 侧载体。
/// 列＝D203 数据面同源（行内码点列，不随宽度表漂移）；语句级锚（止列由
/// 下一锚推出——PEP 657 同款省法）。表达式不带位置（锚只在语句入口）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone)]
pub enum StrPartE {
    Lit(String),
    Slot(Box<Expr>),
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub default: Option<Expr>,
    /// 形参名源位（仅宿主 lint/工具面消费；ast_lines 与三后端不序列化）
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub enum Place {
    Var(String),
    Index(Box<Place>, Box<Expr>),
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Print(Expr, Pos),
    Let(String, Expr, Pos),
    Assign(String, Expr, Pos),
    /// 下标赋值（含复合）：a[i] = v、d[【k】] = v、积[i][j] += …（D035）
    AssignIdx {
        place: Place,
        op: Option<BinOp>,
        value: Expr,
        pos: Pos,
    },
    /// 尝试 { } 接住 (错误) { }（D023）；D107 双形态：接住 (e, 码)——码 绑定稳定
    /// 错误码 slug（封闭文字集，errcode 单一事实源）；单形态一字不改（D044）
    Try {
        body: Vec<Stmt>,
        err_var: String,
        code_var: Option<String>,
        handler: Vec<Stmt>,
        pos: Pos,
    },
    /// 错：消息（D023/D052 冒号家族）
    ErrThrow(Expr, Pos),
    ExprStmt(Expr, Pos),
    FnDef {
        name: String,
        params: Vec<Param>,
        body: Vec<Stmt>,
        pos: Pos,
    },
    Result(Expr, Pos),
    Break(Pos),
    Continue(Pos),
    If {
        arms: Vec<(Expr, Vec<Stmt>)>,
        els: Option<Vec<Stmt>>,
        pos: Pos,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
        pos: Pos,
    },
    LoopRange {
        var: String,
        from: Expr,
        to: Expr,
        body: Vec<Stmt>,
        pos: Pos,
    },
    LoopIn {
        var: String,
        seq: Expr,
        body: Vec<Stmt>,
        pos: Pos,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    IntDiv,
    Mod,
    Pow,
    And,
    Or,
    /// D229：位运算符号族（语义＝对应内置逐字同；位异或无符号——^ 恒乘方）
    BitAnd,
    BitOr,
    Shl,
    Shr,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int(BigInt),
    Float(f64),
    Bool(bool),
    Null,
    Str(Vec<StrPartE>),
    Ident(String),
    ArrayLit(Vec<Expr>, usize),
    DictLit(Vec<(Expr, Expr)>, usize),
    UnaryNeg(Box<Expr>),
    UnaryNot(Box<Expr>),
    /// D229：位反符号 ~（一元层——与 一元负 同位；语义＝位反 逐字同）
    BitNot(Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    /// 链式比较（D033）
    Compare {
        first: Box<Expr>,
        chain: Vec<(CmpOp, Box<Expr>)>,
    },
    Call(Box<Expr>, Vec<Expr>, usize),
    Index(Box<Expr>, Box<Expr>, usize),
    FnLit(Vec<Param>, Vec<Stmt>, usize),
}
