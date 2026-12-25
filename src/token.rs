use num_bigint::BigInt;

#[derive(Debug, Clone, PartialEq)]
pub enum StrPart {
    Lit(String),
    Slot(Vec<Tok>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Newline,
    Int(BigInt),
    Float(f64),
    Str(Vec<StrPart>),
    Ident(String),
    // 关键字（中英同票，D020/D052）
    KwText,
    KwName,
    KwIf,
    KwElif,
    KwElse,
    KwWhile,
    KwLoop,
    KwFrom,
    KwTo,
    KwIn,
    KwContinue,
    KwBreak,
    KwFn,
    KwResult,
    KwAnd,
    KwOr,
    KwNot,
    KwTrue,
    KwFalse,
    KwTry,
    KwCatch,
    KwError,
    KwNull,
    /// D096：库（mod）——词法期识别后即装载内联，本变体不进 token 流
    KwMod,
    // 运算符与标点
    Plus,
    Minus,
    Star,
    Slash,
    SlashSlash,
    Percent,
    Caret,
    Eq,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    /// D229：位运算符号族（& | << >> ~——位异或无符号，^ 恒乘方 D078）
    Amp,
    Pipe,
    Tilde,
    Shl,
    Shr,
    /// D230：复合赋值位族（位异或无 ^=；~ 一元无复合形——Python 同判）
    AmpEq,
    PipeEq,
    ShlEq,
    ShrEq,
    /// D236：位清除符号（Go 规范 AND NOT 等价形 verbatim：x &^ y == x & ^y——
    /// desugar＝位与∘位反，零新内置）
    AmpBitClr,
    AmpBitClrEq,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    IntDivEq,
    PercentEq,
    PowEq,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    /// D097：成员点 `m.名`——解析期脱糖为文字键下标 (下 m (文:名))
    Member(String),
}
