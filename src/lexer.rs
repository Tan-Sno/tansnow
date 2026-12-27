use crate::diag::{Diag, Res};
use crate::token::{StrPart, Tok};
use num_bigint::BigInt;
use unicode_normalization::UnicodeNormalization;

pub struct Lexed {
    pub toks: Vec<Tok>,
    pub lines: Vec<usize>,
    /// D203：每 token 行内码点列（1 起）——与 lines 平行
    pub cols: Vec<usize>,
    pub warns: Vec<(usize, String)>,
}

/// S5-2 对拍契约（单一事实源——`--tokens` 与 自举对拍架共用）：
/// 每 token 一行「TAG\t词文\t行号\t列」（D203 扩形——列＝行内码点列 1 起）。
/// TAG∈{NL,INT,FLT,STR,ID,KW,P}；
/// 词文取正典形：关键字恒中文、标点恒半角、整数经 BigInt、浮点经最短往返
/// （整值省 .0）、标识符经 NFC、文字按部件转义（槽内 token 以 TAG:词文 内联）。
pub fn token_lines(l: &Lexed) -> Vec<String> {
    l.toks
        .iter()
        .zip(l.lines.iter())
        .zip(l.cols.iter())
        .map(|((t, ln), c)| {
            let (tag, lex) = tok_tag_lex(t);
            format!("{}\t{}\t{}\t{}", tag, lex, ln, c)
        })
        .collect()
}

/// D190：用户面记号显示名——诊断文案专用（不再泄漏 Debug 变体名/类码）。
/// 与自举镜像 `标(类, 文)` 同形：关键字「…」／名字「…」／「…」／换行／文件结束。
pub(crate) fn tok_label(t: &Tok) -> String {
    let (tag, text) = tok_tag_lex(t);
    match tag {
        "NL" => "换行".to_string(),
        "KW" => format!("关键字「{}」", text),
        "ID" => format!("名字「{}」", text),
        "INT" | "FLT" => "数字".to_string(),
        "STR" => "文字".to_string(),
        "MEMBER" => format!("「.{}」", text),
        _ => format!("「{}」", text),
    }
}

pub(crate) fn tok_tag_lex(t: &Tok) -> (&'static str, String) {
    use Tok::*;
    match t {
        Newline => ("NL", String::new()),
        Int(v) => ("INT", v.to_string()),
        Float(v) => ("FLT", crate::value::fmt_float(*v)),
        Str(parts) => ("STR", enc_parts(parts)),
        Ident(s) => ("ID", s.clone()),
        KwText => ("KW", "文本".into()),
        KwName => ("KW", "名".into()),
        KwIf => ("KW", "如果".into()),
        KwElif => ("KW", "否则若".into()),
        KwElse => ("KW", "否则".into()),
        KwWhile => ("KW", "当".into()),
        KwLoop => ("KW", "循环".into()),
        KwFrom => ("KW", "从".into()),
        KwTo => ("KW", "到".into()),
        KwIn => ("KW", "于".into()),
        KwContinue => ("KW", "继续".into()),
        KwBreak => ("KW", "跳出".into()),
        KwFn => ("KW", "函数".into()),
        KwResult => ("KW", "结果".into()),
        KwAnd => ("KW", "且".into()),
        KwOr => ("KW", "或".into()),
        KwNot => ("KW", "非".into()),
        KwTrue => ("KW", "真".into()),
        KwFalse => ("KW", "假".into()),
        KwTry => ("KW", "尝试".into()),
        KwCatch => ("KW", "接住".into()),
        KwError => ("KW", "错".into()),
        KwNull => ("KW", "空".into()),
        // D096：库 不产 token（词法期装载）——防御性臂保穷尽
        KwMod => ("KW", "库".into()),
        // D097：成员点（正典序列——自举词法器同形）
        Member(n) => ("MEMBER", n.clone()),
        Plus => ("P", "+".into()),
        Minus => ("P", "-".into()),
        Star => ("P", "*".into()),
        Slash => ("P", "/".into()),
        SlashSlash => ("P", "//".into()),
        Percent => ("P", "%".into()),
        Caret => ("P", "^".into()),
        Eq => ("P", "=".into()),
        EqEq => ("P", "==".into()),
        NotEq => ("P", "!=".into()),
        Lt => ("P", "<".into()),
        Le => ("P", "<=".into()),
        Gt => ("P", ">".into()),
        Ge => ("P", ">=".into()),
        Amp => ("P", "&".into()),
        Pipe => ("P", "|".into()),
        Tilde => ("P", "~".into()),
        Shl => ("P", "<<".into()),
        Shr => ("P", ">>".into()),
        AmpEq => ("P", "&=".into()),
        AmpBitClr => ("P", "&^".into()),
        AmpBitClrEq => ("P", "&^=".into()),
        PipeEq => ("P", "|=".into()),
        ShlEq => ("P", "<<=".into()),
        ShrEq => ("P", ">>=".into()),
        PlusEq => ("P", "+=".into()),
        MinusEq => ("P", "-=".into()),
        StarEq => ("P", "*=".into()),
        SlashEq => ("P", "/=".into()),
        IntDivEq => ("P", "//=".into()),
        PercentEq => ("P", "%=".into()),
        PowEq => ("P", "^=".into()),
        LParen => ("P", "(".into()),
        RParen => ("P", ")".into()),
        LBracket => ("P", "[".into()),
        RBracket => ("P", "]".into()),
        LBrace => ("P", "{".into()),
        RBrace => ("P", "}".into()),
        Comma => ("P", ",".into()),
        Colon => ("P", ":".into()),
    }
}

fn enc_parts(parts: &[StrPart]) -> String {
    let mut s = String::new();
    for p in parts {
        match p {
            StrPart::Lit(t) => s.push_str(&enc_lit(t)),
            StrPart::Slot(toks) => {
                s.push('{');
                let inner: Vec<String> = toks
                    .iter()
                    .map(|t| {
                        let (tag, lex) = tok_tag_lex(t);
                        format!("{}:{}", tag, lex)
                    })
                    .collect();
                s.push_str(&inner.join(" "));
                s.push('}');
            }
        }
    }
    s
}

/// AST 正典序列专用字面量编码（S5-4 协议 v2）：enc_lit ＋ 半角括号转义。
/// AST 以圆括号为结构骨架，字面量里的 `(` `)` 必须闭在转义对里——否则
/// `文本：【(】` 与结构右括号撞形，协议不可解析（S5-3-1「凡结构字符皆不可裸奔」
/// 在消费侧的补全）。token 契约不动（制表符分栏，括号本无歧义）。
pub fn enc_lit_ast(t: &str) -> String {
    let mut s = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\t' => s.push_str("\\t"),
            ' ' => s.push_str("\\s"),
            '{' => s.push_str("\\{"),
            '}' => s.push_str("\\}"),
            '(' => s.push_str("\\("),
            ')' => s.push_str("\\)"),
            c => s.push(c),
        }
    }
    s
}

fn enc_lit(t: &str) -> String {
    let mut s = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\t' => s.push_str("\\t"),
            ' ' => s.push_str("\\s"),
            '{' => s.push_str("\\{"),
            '}' => s.push_str("\\}"),
            c => s.push(c),
        }
    }
    s
}

fn is_fullwidth_digit(c: char) -> bool {
    ('０'..='９').contains(&c)
}
// S5-2b（D072）：标识符字符集切 UAX #31 XID——与「昙雪」链共用生成表
// （src/lexer_xid.rs，自举/生成词法表.py 单一事实源）。曾用的
// is_alphanumeric（含 No 类如 ²）与手写组合附加符块（仅 U+0300–036F）
// 均由 XID 两表覆盖而退役；行为变更按 D044 记账（No 类收窄出词）。
fn norm_digit(c: char) -> char {
    char::from_u32(c as u32 - 0xFF10 + 0x30).unwrap()
}
fn as_digit(c: char) -> Option<char> {
    if c.is_ascii_digit() {
        Some(c)
    } else if is_fullwidth_digit(c) {
        Some(norm_digit(c))
    } else {
        None
    }
}

// 归一镜像表（D003 v3）——仅代码位置查表；壳内/注释内永不归一
fn norm_code(c: char) -> char {
    match c {
        '：' => ':',
        '，' => ',',
        '（' => '(',
        '）' => ')',
        '；' => ';',
        '？' => '?',
        '！' => '!',
        '。' => '.',
        '《' => '<',
        '》' => '>',
        '％' => '%',
        '｛' => '{',
        '｝' => '}',
        c if is_fullwidth_digit(c) => norm_digit(c),
        c => c,
    }
}

/// D329：双向控制＝Unicode `Bidi_Control` 全集（PropList.txt 15.1.0，12 码点：U+061C、
/// U+200E–200F、U+202A–202E、U+2066–2069）。曾手工只认 11 个——漏 U+061C 阿拉伯字母记号
/// （落入「未知的符号」而非剥离，与 X05「代码位置一律剥离」的承诺不一致）。表由
/// 自举/生成词法表.py 生成，两端同源；夹具 DerivedBidiClass.txt 交叉校验见 regressions。
fn is_bidi(c: char) -> bool {
    crate::lexer_xid::bidi_control(c)
}

/// 诊断意义上的「不可见」（D329）：默认可忽略码点、控制符、以及空格/制表/换行以外的
/// 空白（NBSP/U+3000 在终端里与空格无异——CPython 同样把它们归入 non-printable）。
fn is_invisible(c: char) -> bool {
    crate::lexer_xid::default_ignorable(c)
        || c.is_control()
        || (c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
}

/// D329：不可见字符的类别短标签（两端同文；顺序即优先级）
fn invisible_kind(c: char) -> &'static str {
    match c as u32 {
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => "双向控制",
        0x00AD => "软连字符",
        0x200B..=0x200D | 0x2060 => "零宽字符",
        0x115F | 0x1160 | 0x3164 | 0xFFA0 => "字位填充符",
        0x180B..=0x180D | 0xFE00..=0xFE0F | 0xE0100..=0xE01EF => "变体选择符",
        0xFEFF => "字节序标记",
        0xE0000..=0xE007F => "标签字符",
        0x0085 | 0x2028 | 0x2029 => "行分隔符",
        _ if c.is_whitespace() => "空白字符",
        _ if c.is_control() => "控制字符",
        _ => "不可见格式符",
    }
}

/// D329：诊断中的字符呈现——裸的不可见字符在终端里本就看不见，等于没报；一律改写为
/// 「U+XXXX（类别）」。可见字符照旧原样输出。先例：Go `illegal character %#U`、
/// CPython `invalid non-printable character U+XXXX`（可打印者才附字符本身）。
fn show_char(c: char) -> String {
    if is_invisible(c) {
        format!("U+{:04X}（{}）", c as u32, invisible_kind(c))
    } else {
        c.to_string()
    }
}

fn codepoint(c: char) -> String {
    format!("U+{:04X}", c as u32)
}

/// D144 语义高亮名单源：23 对关键字（与 lexer::keyword 臂序同源——纯
/// 数据表；keyword 本体一字不动）。仅诊断驱动消费（--lsp 语义高亮）。
pub const KEYWORD_PAIRS: &[(&str, &str)] = &[
    ("文本", "text"),
    ("名", "name"),
    ("如果", "if"),
    ("否则若", "elif"),
    ("否则", "else"),
    ("当", "while"),
    ("循环", "loop"),
    ("从", "from"),
    ("到", "to"),
    ("于", "in"),
    ("继续", "continue"),
    ("跳出", "break"),
    ("函数", "fn"),
    ("结果", "result"),
    ("且", "and"),
    ("或", "or"),
    ("非", "not"),
    ("真", "true"),
    ("假", "false"),
    ("尝试", "try"),
    ("接住", "catch"),
    ("空", "null"),
    ("库", "mod"),
];

fn keyword(s: &str) -> Option<Tok> {
    Some(match s {
        "文本" | "text" => Tok::KwText,
        "名" | "name" => Tok::KwName,
        "如果" | "if" => Tok::KwIf,
        "否则若" | "elif" => Tok::KwElif,
        "否则" | "else" => Tok::KwElse,
        "当" | "while" => Tok::KwWhile,
        "循环" | "loop" => Tok::KwLoop,
        "从" | "from" => Tok::KwFrom,
        "到" | "to" => Tok::KwTo,
        "于" | "in" => Tok::KwIn,
        "继续" | "continue" => Tok::KwContinue,
        "跳出" | "break" => Tok::KwBreak,
        "函数" | "fn" => Tok::KwFn,
        "结果" | "result" => Tok::KwResult,
        "且" | "and" => Tok::KwAnd,
        "或" | "or" => Tok::KwOr,
        "非" | "not" => Tok::KwNot,
        "真" | "true" => Tok::KwTrue,
        "假" | "false" => Tok::KwFalse,
        "尝试" | "try" => Tok::KwTry,
        "接住" | "catch" => Tok::KwCatch,
        "空" | "null" => Tok::KwNull,
        // D096：库（mod）——词法期装载内联（read_word 拦截，不产 token）
        "库" | "mod" => Tok::KwMod,
        _ => return None,
    })
}

/// D097：收集模块子流的顶层 名/函数 名——brace 深度 0 的语句首（NL 后），
/// `KW名/KW函数 + ID` 即定义；`_` 前缀私有（不入典，Python 惯例）。
/// D222：模块顶层 `名` 提升——v2 命名空间展开时，把模块面的直接 `名 x = …` 改写成
/// 顶部 `名 x = 空` ＋原位 `x = …`。理由：模块体展开为 IIFE 后，`名` 是函数体内的
/// 局部槽；函数体里**先编译的闭包**只认得已声明的槽，声明在后的名字会退化成全局
/// 读取（tree 动态解析可用、VM/原生/镜像 die——D220 实测三端分歧）。提升后声明恒
/// 在函数定义之前，四路同一（变换在词法器，全后端共享）。
/// 语义代价（有意）：模块面未初始化读得 `空`——与 D125 块级函数名同律（模块面＝
/// 对象面，字段未初始化即空）；函数体内 `名` 不走此路，保持「未定义即 die」。
/// 返回 (提升表, 删去 `名` 记号后的三数组)；非 `名 x =` 形（`名 x` 无初值）不动。
/// D222：提升结果（名/行/列 ＋ 删去 `名` 记号后的三数组）
struct Hoisted {
    names: Vec<(String, usize, usize)>,
    toks: Vec<Tok>,
    lines: Vec<usize>,
    cols: Vec<usize>,
}

fn hoist_module_names(toks: &[Tok], lines: &[usize], cols: &[usize]) -> Hoisted {
    let mut drop = Vec::new();
    let mut hoisted: Vec<(String, usize, usize)> = Vec::new();
    let mut depth = 0i32;
    let mut stmt_start = true;
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::LBrace => {
                depth += 1;
                stmt_start = false;
            }
            Tok::RBrace => {
                depth -= 1;
                stmt_start = false;
            }
            Tok::Newline => {
                if depth == 0 {
                    stmt_start = true;
                }
            }
            _ => {
                if depth == 0 && stmt_start && matches!(t, Tok::KwName) {
                    if let (Some(Tok::Ident(n)), Some(Tok::Eq)) = (toks.get(i + 1), toks.get(i + 2)) {
                        drop.push(i);
                        hoisted.push((n.clone(), lines[i], cols[i]));
                    }
                }
                if depth == 0 {
                    stmt_start = false;
                }
            }
        }
    }
    if drop.is_empty() {
        return Hoisted {
            names: hoisted,
            toks: toks.to_vec(),
            lines: lines.to_vec(),
            cols: cols.to_vec(),
        };
    }
    let mut nt = Vec::with_capacity(toks.len() - drop.len());
    let mut nl = Vec::with_capacity(toks.len() - drop.len());
    let mut nc = Vec::with_capacity(toks.len() - drop.len());
    let mut d = 0usize;
    for i in 0..toks.len() {
        if d < drop.len() && drop[d] == i {
            d += 1;
            continue;
        }
        nt.push(toks[i].clone());
        nl.push(lines[i]);
        nc.push(cols[i]);
    }
    Hoisted {
        names: hoisted,
        toks: nt,
        lines: nl,
        cols: nc,
    }
}

fn collect_top_names(toks: &[Tok], lines: &[usize]) -> Vec<String> {
    let _ = lines;
    let mut out = vec![];
    let mut depth = 0i32;
    let mut stmt_start = true;
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::LBrace => {
                depth += 1;
                stmt_start = false;
            }
            Tok::RBrace => {
                depth -= 1;
                stmt_start = false;
            }
            Tok::Newline => {
                if depth == 0 {
                    stmt_start = true;
                }
            }
            _ => {
                if depth == 0 && stmt_start && matches!(t, Tok::KwName | Tok::KwFn) {
                    if let Some(Tok::Ident(n)) = toks.get(i + 1) {
                        if !n.starts_with('_') {
                            out.push(n.clone());
                        }
                    }
                }
                if depth == 0 {
                    stmt_start = false;
                }
            }
        }
    }
    out
}

// 冒号家族：文本 / 注释 / 错（D052）——`--doc` 的注释行识别同源（doc::comment_rest）
pub(crate) fn colon_family(s: &str) -> Option<&'static str> {
    match s {
        "文本" | "text" => Some("文本"),
        "注释" | "comment" => Some("注释"),
        "错" | "error" => Some("错"),
        _ => None,
    }
}

/// 词法上下文：顶层代码 / 壳内槽 {…} / 后缀位下标括号 【…】（D055）
#[derive(Clone, Copy, PartialEq)]
enum Ctx {
    Top,
    Slot,
    Sub,
}

/// 可结束主表达式的记号——其后同行紧跟的 【 是下标开括号而非壳（D055 后缀位规则）
fn can_end_primary(t: &Tok) -> bool {
    matches!(
        t,
        Tok::Ident(_)
            | Tok::Int(_)
            | Tok::Float(_)
            | Tok::Str(_)
            | Tok::KwTrue
            | Tok::KwFalse
            | Tok::KwNull
            | Tok::RParen
            | Tok::RBracket
            | Tok::Member(_)
    )
}

struct Lexer {
    src: Vec<char>,
    pos: usize,
    line: usize,
    /// D203：当前行首（char 下标）——列＝pos−line_start+1（行内码点列，1 起）
    line_start: usize,
    toks: Vec<Tok>,
    lines: Vec<usize>,
    /// D203：每 token 行内码点列（与 lines 平行——S5-2 对拍契约扩形「TAG\t词文\t行号\t列」）
    cols: Vec<usize>,
    warns: Vec<(usize, String)>,
    /// D074：壳/槽/下标嵌套深度
    nest: usize,
    /// D096：当前文件（库 相对路径基准）；主入口经 lex_in 提供，REPL/内嵌 None 走 cwd
    cur_file: Option<String>,
    /// D096：库装载栈（循环导入判定）
    lib_stack: Vec<String>,
    /// D096：v1 已内联集合（#pragma once 去重）
    lib_seen: std::collections::HashSet<String>,
    /// D328：v2 已命名空间装载集合（跨作用域；与 v1 的 lib_seen 分开）
    lib_v2_seen: std::collections::HashSet<String>,
    /// D328：当前词法作用域的 v2 别名映射（路径 → 本作用域首绑名）。
    /// 模块体进入时换新表、退出恢复父表；嵌套模块的别名不再泄漏到外层。
    lib_path_name: std::collections::HashMap<String, String>,
    /// D098：花括号块深（函数体/块——仅顶层 立法补齐；壳内 { } 走壳路径不计数，
    /// 字典字面量平衡抵消不影响判定）
    brace_depth: usize,
}

/// D096：带文件路径入口——库 的相对路径以此为基准
pub fn lex_in(src: &str, path: &str) -> Res<Lexed> {
    lex_inner(src, Some(path.to_string()))
}

pub fn lex(src: &str) -> Res<Lexed> {
    lex_inner(src, None)
}

/// 源文件头 UTF-8 BOM 剥离（D030——只剥文件头一个）：词法器与 CLI 读源出口的
/// **单一事实源**。词法器剥 BOM 后才计列，故凡按列号回套源码文本的消费者（诊断
/// caret、`--修复` 的跨度换算、`--doc` 抽取、lint 的行内定位）都必须拿剥过 BOM 的
/// 同一份文本——曾：CLI 把带 BOM 的原文交给它们，第 1 行整体错位（caret 左移一格、
/// 修复定位右移一格、首行例块被静默跳过）。
pub fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

fn lex_inner(src: &str, path: Option<String>) -> Res<Lexed> {
    // 源文件卫生（D030/D047）：BOM 剥离、CRLF/CR → LF
    let s = strip_bom(src);
    let raw: Vec<char> = s.chars().collect();
    let mut cleaned: Vec<char> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if c == '\r' {
            cleaned.push('\n');
            if i + 1 < raw.len() && raw[i + 1] == '\n' {
                i += 1;
            }
        } else {
            cleaned.push(c);
        }
        i += 1;
    }
    let mut lx = Lexer {
        src: cleaned,
        pos: 0,
        line: 1,
        line_start: 0,
        toks: vec![],
        lines: vec![],
        cols: vec![],
        warns: vec![],
        nest: 0,
        cur_file: path,
        lib_stack: vec![],
        lib_seen: std::collections::HashSet::new(),
        lib_v2_seen: std::collections::HashSet::new(),
        lib_path_name: std::collections::HashMap::new(),
        brace_depth: 0,
    };
    lx.lex_code(Ctx::Top)?;
    Ok(Lexed {
        toks: lx.toks,
        lines: lx.lines,
        cols: lx.cols,
        warns: lx.warns,
    })
}

/// M5/REPL 多行缓冲判据：行尾悬置（与 ASI 续行同源——行尾是逗号/开括号/运算符等则续读）
pub fn hangs(src: &str) -> bool {
    match lex(src) {
        Ok(l) => matches!(
            l.toks.last(),
            Some(Tok::Comma)
                | Some(Tok::LParen)
                | Some(Tok::LBracket)
                | Some(Tok::LBrace)
                | Some(Tok::Plus)
                | Some(Tok::Minus)
                | Some(Tok::Star)
                | Some(Tok::Slash)
                | Some(Tok::SlashSlash)
                | Some(Tok::Percent)
                | Some(Tok::Caret)
                | Some(Tok::Eq)
                | Some(Tok::EqEq)
                | Some(Tok::NotEq)
                | Some(Tok::Lt)
                | Some(Tok::Le)
                | Some(Tok::Gt)
                | Some(Tok::Ge)
                | Some(Tok::PlusEq)
                | Some(Tok::MinusEq)
                | Some(Tok::StarEq)
                | Some(Tok::SlashEq)
                | Some(Tok::IntDivEq)
                | Some(Tok::PercentEq)
                | Some(Tok::PowEq)
                | Some(Tok::Amp)
                | Some(Tok::Pipe)
                | Some(Tok::Tilde)
                | Some(Tok::Shl)
                | Some(Tok::Shr)
                | Some(Tok::AmpBitClr)
                | Some(Tok::AmpEq)
                | Some(Tok::PipeEq)
                | Some(Tok::ShlEq)
                | Some(Tok::ShrEq)
                | Some(Tok::AmpBitClrEq)
                | Some(Tok::KwAnd)
                | Some(Tok::KwOr)
                | Some(Tok::KwNot)
                | Some(Tok::KwFrom)
                | Some(Tok::KwTo)
        ),
        Err(_) => false, // 词法错误即报（壳单行闭合是法律，未闭合不是续行邀请）
    }
}

impl Lexer {
    fn peek(&self) -> Option<char> {
        self.src.get(self.pos).copied()
    }
    fn push_at(&mut self, t: Tok, line: usize, col: usize) {
        self.toks.push(t);
        self.lines.push(line);
        self.cols.push(col);
    }
    /// D203：当前字符的行内码点列（1 起）——错误锚/词起点共用
    fn col_here(&self) -> usize {
        self.pos - self.line_start + 1
    }
    fn warn(&mut self, line: usize, msg: impl Into<String>) {
        self.warns.push((line, msg.into()));
    }

    /// D329：标识符内的不可见字符——UAX #31 XID 字集本就放行零宽连接符/不连接符、
    /// 变体选择符、字位填充符（它们是 Mn/Lo/Cf 中的合法续/起符），词法不改；但
    /// `名 a<ZWJ>b` 与 `名 ab` 看似同名、实为异名，正是 Trojan Source 同形攻击（CVE-2021-42694）
    /// 的隐形变体——保留并每词报首个（Rust `invisible_characters` lint 同判）。
    fn warn_invisible_ident(&mut self, line: usize, ident: &str) {
        if let Some(c) = ident
            .chars()
            .find(|c| crate::lexer_xid::default_ignorable(*c))
        {
            self.warn(line, format!("标识符含不可见字符 {}", show_char(c)));
        }
    }

    /// D329：壳内（字符串字面量）双向控制——照字面保留（D054：壳内永不剥离，它是数据），
    /// 但 Trojan Source 的「拉伸字符串」正藏身于此，Clang -Wbidi-chars / GCC -Wbidi-chars /
    /// Rust text_direction_codepoint_in_literal（deny）皆在此处报警——逐个警告
    fn warn_bidi_in_data(&mut self, line: usize, where_: &str, c: char) {
        self.warn(
            line,
            format!("{}含双向控制字符 {}", where_, codepoint(c)),
        );
    }

    /// 代码态。返回 true 表示在槽/下标括号内遇到配对闭括号并消耗之。
    fn lex_code(&mut self, ctx: Ctx) -> Res<bool> {
        // D074：壳/槽/下标嵌套护栏（512）——曾无界（Rust 栈溢出 abort）
        self.nest += 1;
        if self.nest > 512 {
            self.nest -= 1;
            return Err(Diag::lex(self.line, "槽嵌套过深（护栏 512）").at(self.col_here()));
        }
        let r = self.lex_code_inner(ctx);
        self.nest -= 1;
        r
    }

    fn lex_code_inner(&mut self, ctx: Ctx) -> Res<bool> {
        loop {
            // 空白与 bidi 剥离（X05；D329 警告带码位——曾无码位，用户无从定位隐形字符）
            loop {
                match self.peek() {
                    Some(' ') | Some('\t') => self.pos += 1,
                    Some(c) if is_bidi(c) => {
                        self.warn(
                            self.line,
                            format!("代码含双向控制字符 {}，已剥离", codepoint(c)),
                        );
                        self.pos += 1;
                    }
                    _ => break,
                }
            }
            let c = match self.peek() {
                Some(c) => c,
                None => return Ok(false),
            };
            let line = self.line;
            let col = self.col_here();
            match c {
                '\n' => {
                    self.pos += 1;
                    self.line += 1;
                    self.line_start = self.pos;
                    if ctx == Ctx::Slot {
                        return Err(Diag::lex(line, "槽内不能换行（壳单行闭合，换行请写 \\n）").at(col));
                    }
                    if self.continues_line() {
                        continue; // ASI：行尾是运算符等 → 续行（D018）
                    }
                    self.push_at(Tok::Newline, line, col);
                }
                '}' if ctx == Ctx::Slot => {
                    self.pos += 1;
                    return Ok(true);
                }
                '{' if ctx == Ctx::Slot => {
                    return Err(Diag::lex(line, "槽内不能嵌套花括号——复杂结构请先存变量").at(col));
                }
                '】' if ctx == Ctx::Sub => {
                    self.pos += 1;
                    return Ok(true);
                }
                '【' => {
                    // D055 后缀位规则：同一行内紧跟「可结束主表达式的记号」→ 下标开括号
                    // （记号层即 [，解析/编译全链路零改动；先例＝D009 注解的 Python () 双职）。
                    // 其余位置（表达式起始/运算符后/逗号后/行首）＝ 字符串壳，D006-bis 不变。
                    if self.toks.last().is_some_and(can_end_primary) {
                        self.pos += 1;
                        self.push_at(Tok::LBracket, line, col);
                        let closed = self.lex_code(Ctx::Sub)?;
                        if !closed {
                            return Err(Diag::lex(line, "下标未闭合（缺 】）").at(col));
                        }
                        self.push_at(Tok::RBracket, line, col);
                    } else {
                        self.pos += 1;
                        let parts = self.read_shell('】')?;
                        self.push_at(Tok::Str(parts), line, col);
                    }
                }
                // D003 勘误（2026-10-25）：启用 IME 符号面板别名（Julia 内建 ≥ ≤ ≠ 先例）
                '≥' => {
                    self.pos += 1;
                    self.push_at(Tok::Ge, line, col);
                }
                '≤' => {
                    self.pos += 1;
                    self.push_at(Tok::Le, line, col);
                }
                '≠' => {
                    self.pos += 1;
                    self.push_at(Tok::NotEq, line, col);
                }
                '`' => {
                    self.pos += 1;
                    let parts = self.read_shell('`')?;
                    self.push_at(Tok::Str(parts), line, col);
                }
                // D003 勘误（2026-10-25）：中文输入法的 …… 是两个 U+2026，
                // 成对折叠为一个乘方符；单个 U+2026 亦按 ^ 归一
                '\u{2026}' => {
                    self.pos += 1;
                    if self.peek() == Some('\u{2026}') {
                        self.pos += 1;
                    }
                    self.push_at(Tok::Caret, line, col);
                }
                _ if as_digit(c).is_some() => {
                    self.read_number(line, col)?;
                }
                '.' => {
                    // D097：成员点——可结束主表达式的记号后跟 .词首符 ＝ m.名
                    // （与浮点 1.5 无歧义：. 前是数字时走 read_number 已消费）
                    let next_ok = self
                        .src
                        .get(self.pos + 1)
                        .is_some_and(|c| crate::lexer_xid::xid_start(*c) || *c == '_');
                    if self.toks.last().is_some_and(can_end_primary) && next_ok {
                        self.pos += 1;
                        let mut n = String::new();
                        if let Some(c1) = self.peek() {
                            if crate::lexer_xid::xid_start(c1) || c1 == '_' {
                                self.pos += 1;
                                n.push(c1);
                                while let Some(c2) = self.peek() {
                                    if crate::lexer_xid::xid_continue(c2) || c2 == '_' {
                                        self.pos += 1;
                                        n.push(c2);
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                        if n.is_empty() {
                            return Err(Diag::lex(line, "成员名需要标识符（如 m.名）").at(col));
                        }
                        // D099：成员名与普通标识符同走 NFC（Rust Reference 同法——
                        // 曾手工收集不归一，分解形与预组合形访问缺键）
                        let n: String = n.chars().nfc().collect();
                        self.warn_invisible_ident(line, &n);
                        self.push_at(Tok::Member(n), line, col);
                    } else {
                        return Err(Diag::lex(line, "数字不能以点开头").at(col));
                    }
                }
                _ if crate::lexer_xid::xid_start(c) || c == '_' => {
                    self.read_word(line, col, ctx)?;
                }
                _ => {
                    self.pos += 1;
                    self.read_punct(norm_code(c), line, col)?;
                }
            }
        }
    }

    fn read_punct(&mut self, c: char, line: usize, col: usize) -> Res<()> {
        use Tok::*;
        let t = match c {
            '+' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    PlusEq
                } else {
                    Plus
                }
            }
            '-' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    MinusEq
                } else {
                    Minus
                }
            }
            '*' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    StarEq
                } else {
                    Star
                }
            }
            '/' => {
                if self.peek() == Some('/') {
                    self.pos += 1;
                    if self.peek() == Some('=') {
                        self.pos += 1;
                        IntDivEq
                    } else {
                        SlashSlash
                    }
                } else if self.peek() == Some('=') {
                    self.pos += 1;
                    SlashEq
                } else {
                    Slash
                }
            }
            '%' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    PercentEq
                } else {
                    Percent
                }
            }
            '^' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    PowEq
                } else {
                    Caret
                }
            }
            '=' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    EqEq
                } else {
                    Eq
                }
            }
            '!' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    NotEq
                } else {
                    return Err(Diag::lex(line, "孤立的 !（逻辑非请写 非）").at(col));
                }
            }
            '<' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    Le
                } else if self.peek() == Some('<') {
                    self.pos += 1;
                    if self.peek() == Some('=') {
                        self.pos += 1;
                        ShlEq
                    } else {
                        Shl
                    }
                } else {
                    Lt
                }
            }
            '>' => {
                if self.peek() == Some('=') {
                    self.pos += 1;
                    Ge
                } else if self.peek() == Some('>') {
                    self.pos += 1;
                    if self.peek() == Some('=') {
                        self.pos += 1;
                        ShrEq
                    } else {
                        Shr
                    }
                } else {
                    Gt
                }
            }
            '&' => {
                if self.peek() == Some('&') {
                    return Err(Diag::lex(line, "&& 不存在——逻辑且请写 且").at(col));
                }
                if self.peek() == Some('^') {
                    // D236：&^ 位清除（Go 规范 AND NOT 等价形 verbatim——desugar＝位与∘位反）
                    self.pos += 1;
                    if self.peek() == Some('=') {
                        self.pos += 1;
                        AmpBitClrEq
                    } else {
                        AmpBitClr
                    }
                } else if self.peek() == Some('=') {
                    self.pos += 1;
                    AmpEq
                } else {
                    Amp
                }
            }
            '|' => {
                if self.peek() == Some('|') {
                    return Err(Diag::lex(line, "|| 不存在——逻辑或请写 或").at(col));
                }
                if self.peek() == Some('=') {
                    self.pos += 1;
                    PipeEq
                } else {
                    Pipe
                }
            }
            '~' => Tilde,
            '(' => LParen,
            ')' => RParen,
            '[' => LBracket,
            ']' => RBracket,
            '{' => {
                self.brace_depth += 1;
                LBrace
            }
            '}' => {
                if self.brace_depth > 0 {
                    self.brace_depth -= 1;
                }
                RBrace
            }
            ',' => Comma,
            ':' => Colon,
            ';' => return Err(Diag::lex(line, "不需要分号（换行即语句结束）").at(col)),
            // D329：不可见字符改写为 U+XXXX（类别）——曾把裸的零宽字符/不换行空格
            // 原样塞进消息，诊断本身隐形（Go %#U / CPython non-printable 先例）
            _ => {
                return Err(Diag::lex(line, format!("未知的符号 {}", show_char(c))).at(col));
            }
        };
        self.push_at(t, line, col);
        Ok(())
    }

    fn read_number(&mut self, line: usize, col: usize) -> Res<()> {
        let mut s = String::new();
        while let Some(c0) = self.peek() {
            if let Some(d) = as_digit(c0) {
                s.push(d);
                self.pos += 1;
            } else if c0 == '_' {
                // 分隔符：仅在数字之间（D027）
                let prev_ok = s.chars().last().is_some_and(|c| c.is_ascii_digit());
                self.pos += 1;
                if !prev_ok || self.peek().is_none_or(|c| as_digit(c).is_none()) {
                    return Err(Diag::lex(line, "下划线只能放在数字之间（如 1_000_000）").at(col));
                }
            } else {
                break;
            }
        }
        let mut is_float = false;
        // 小数点（原文可能是 。→ 归一为 .）
        let dot = self.peek().is_some_and(|c| c == '.' || c == '。');
        if dot {
            self.pos += 1;
            is_float = true;
            s.push('.');
            let mut has = false;
            while let Some(c0) = self.peek() {
                if let Some(d) = as_digit(c0) {
                    s.push(d);
                    self.pos += 1;
                    has = true;
                } else if c0 == '_' {
                    // D115：下划线只在**整数部**数字之间（D027）。小数部曾直接
                    // break 断词，`1.5_0` 裂成 FLT 1.5 + ID `_0`，运行期报「未定义
                    // 的变量：_0」——错误信息与用户意图（数字分隔符）完全脱节；
                    // 且与 文转数（严格拒绝）规则分裂，违 D057「同规则」。
                    return Err(Diag::lex(
                        line,
                        "下划线只能放在整数部的数字之间（如 1_000_000）",
                    )
                    .at(col));
                } else {
                    break;
                }
            }
            if !has {
                return Err(Diag::lex(line, "小数点后需要数字").at(col));
            }
        }
        // 指数（？003：支持 1e6 输入）
        if matches!(self.peek(), Some('e') | Some('E')) {
            let save = self.pos;
            self.pos += 1;
            let mut expo = String::from("e");
            if matches!(self.peek(), Some('+') | Some('-')) {
                expo.push(self.peek().unwrap());
                self.pos += 1;
            }
            let mut has = false;
            while let Some(c0) = self.peek() {
                if let Some(d) = as_digit(c0) {
                    expo.push(d);
                    self.pos += 1;
                    has = true;
                } else if c0 == '_' {
                    // D115：指数部同判（`1e1_0` 曾裂成 FLT 10 + ID `_0`）
                    return Err(Diag::lex(
                        line,
                        "下划线只能放在整数部的数字之间（如 1_000_000）",
                    )
                    .at(col));
                } else {
                    break;
                }
            }
            if has {
                is_float = true;
                s.push_str(&expo);
            } else {
                self.pos = save;
            }
        }
        // 数字后不能直接跟字母（S5-2b：判定切 XID_Start，与链同式）
        if self.peek().is_some_and(crate::lexer_xid::xid_start) {
            return Err(Diag::lex(line, "数字后不能直接跟字母").at(col));
        }
        if is_float {
            let v: f64 = s.parse().map_err(|_| Diag::lex(line, "浮点超出范围").at(col))?;
            if !v.is_finite() {
                // Rust 对 1e999 返回 Ok(inf)——须显式拦截（D042：语言中不存在 Infinity）
                return Err(Diag::lex(line, "浮点超出范围").at(col));
            }
            self.push_at(Tok::Float(v), line, col);
        } else {
            let v = BigInt::parse_bytes(s.as_bytes(), 10)
                .ok_or_else(|| Diag::lex(line, "整数解析失败").at(col))?;
            self.push_at(Tok::Int(v), line, col);
        }
        Ok(())
    }

    fn read_word(&mut self, line: usize, col: usize, ctx: Ctx) -> Res<()> {
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if crate::lexer_xid::xid_continue(c) || c == '_' {
                s.push(c);
                self.pos += 1;
            } else {
                break;
            }
        }
        // 标识符 NFC（X04）；全角数字保留原样（D031：仅数字位归一）
        let nfc: String = s.chars().nfc().collect();
        self.warn_invisible_ident(line, &nfc);
        // 同形字警告（X03）：含西里尔/希腊易混淆文字即提示；与拉丁混用加重为「混用」
        let has_latin = nfc.chars().any(|c| c.is_ascii_alphabetic());
        let has_confusable = nfc.chars().any(|c| {
            ('\u{0400}'..='\u{04FF}').contains(&c)          // 西里尔
                || ('\u{0370}'..='\u{03FF}').contains(&c)    // 希腊
                || ('\u{FF21}'..='\u{FF3A}').contains(&c)    // 全角大写拉丁（D031）
                || ('\u{FF41}'..='\u{FF5A}').contains(&c) // 全角小写拉丁
        });
        if has_confusable {
            if has_latin {
                self.warn(line, "标识符混用易混淆文字");
            } else {
                self.warn(line, "标识符疑似易混淆文字（形似拉丁字母）");
            }
        }
        // 冒号家族
        if let Some(kw) = colon_family(&nfc) {
            while matches!(self.peek(), Some(' ') | Some('\t')) {
                self.pos += 1;
            }
            match self.peek() {
                Some(':') | Some('：') => self.pos += 1,
                _ => return Err(Diag::lex(line, format!("{} 后需要冒号", kw)).at(col)),
            }
            match kw {
                "注释" => {
                    // 到行尾全为自由文本，丢弃（D005）。D329：注释内的 bidi 控制照字面
                    // 保留（注释无数据语义，但也不改写用户文本）——然而 Trojan Source
                    // 「注释掉的其实是代码／早返回」正靠它，Clang/GCC/Rust 皆在注释处报警
                    while let Some(c) = self.peek() {
                        if c == '\n' {
                            break;
                        }
                        if is_bidi(c) {
                            self.warn_bidi_in_data(line, "注释", c);
                        }
                        self.pos += 1;
                    }
                    Ok(())
                }
                "错" => {
                    self.push_at(Tok::KwError, line, col);
                    Ok(())
                }
                _ => {
                    self.push_at(Tok::KwText, line, col);
                    Ok(())
                }
            }
        } else if let Some(t) = keyword(&nfc) {
            if t == Tok::KwMod {
                // D096/D097：库——v1 内联（库 【路径】）／v2 命名空间（库 名 = 【路径】）
                return self.load_lib(line, col, ctx);
            }
            self.push_at(t, line, col);
            Ok(())
        } else {
            self.push_at(Tok::Ident(nfc), line, col);
            Ok(())
        }
    }

    /// D096 库装载 v1：`库 【路径】`（mod `path`）——词法期文本内联（C #include 同构）。
    /// 路径相对当前文件目录；递归装载（嵌套库）；栈判循环；v1 内联去重
    /// （#pragma once 语义）；模块内错误行号＝模块文件行号（宿主诊断不带文件名）。
    /// D097 v2：`库 名 = 【路径】`——命名空间：词法期展开为立即调用的无参函数
    /// （IIFE），模块顶层 名/函数 收进结果典；`名【成员】` 现有下标访问；
    /// `_` 前缀名私有（不入典）；同名路径再次 库 ＝别名（共享实例，副作用一次）。
    fn load_lib(&mut self, line: usize, col: usize, ctx: Ctx) -> Res<()> {
        // D098：块深护栏补齐——库法总则「仅顶层」曾只拦槽/下标上下文，函数体/
        // 块内 库 静默放行（模块绑定变局部，契约形同虚设）；自举词法器同批对齐
        if ctx != Ctx::Top || self.brace_depth > 0 {
            return Err(Diag::lex(line, "库 只能出现在顶层").at(col));
        }
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.pos += 1;
        }
        // v2 分流：`库 名 = 【路径】`——绑名后须紧跟 =（否则回退 v1 内联形态）
        let mut bind: Option<String> = None;
        let save = self.pos;
        let mut s = String::new();
        if let Some(c0) = self.peek() {
            if crate::lexer_xid::xid_start(c0) || c0 == '_' {
                self.pos += 1;
                s.push(c0);
                while let Some(c1) = self.peek() {
                    if crate::lexer_xid::xid_continue(c1) || c1 == '_' {
                        self.pos += 1;
                        s.push(c1);
                    } else {
                        break;
                    }
                }
                // D099：绑名与普通标识符同走 NFC（Rust Reference 同法——曾手工
                // 收集不归一，分解形与预组合形绑定名互不相等）
                let s: String = s.chars().nfc().collect();
                self.warn_invisible_ident(line, &s);
                // 绑名不得撞关键字；且必须 `= 路径` 才算 v2（其余回退 v1）
                if keyword(&s).is_none() {
                    let mut j = self.pos;
                    while matches!(self.src.get(j), Some(' ') | Some('\t')) {
                        j += 1;
                    }
                    if self.src.get(j) == Some(&'=') {
                        bind = Some(s);
                        self.pos = j + 1;
                    }
                }
            }
        }
        if bind.is_none() {
            self.pos = save;
        }
        self.load_lib_common(line, col, bind)
    }

    fn load_lib_common(&mut self, line: usize, col: usize, bind: Option<String>) -> Res<()> {
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.pos += 1;
        }
        let close = match self.peek() {
            Some('【') => '】',
            Some('`') => '`',
            _ => return Err(Diag::lex(line, "库 后需要路径字面量（【…】 或 `…`）").at(col)),
        };
        self.pos += 1;
        // D098：库路径为纯文字字面量（库法总则 D096：槽/转义 die）——曾走通用壳
        // 读取器接受 \n \t \\ 转义，与自举「含 \ 即 die」分叉；逐字符字面读取，
        // 消息与自举词法器同文
        let mut path_s = String::new();
        loop {
            match self.peek() {
                None => return Err(Diag::lex(line, "库路径未闭合").at(col)),
                Some(c) if c == close => {
                    self.pos += 1;
                    break;
                }
                Some('\n') => return Err(Diag::lex(line, "库路径不能换行").at(col)),
                Some('\\') => return Err(Diag::lex(line, "库路径暂不支持转义字符").at(col)),
                Some(c) => {
                    path_s.push(c);
                    self.pos += 1;
                }
            }
        }
        // D199：路径解析＝「两环一默认」——同目录环（当前文件目录，永远第一）
        // → 声明环（TANSNOW_LIB，有序绝对项）→ 默认环由构建配方/安装垫片把
        // 工具链根追加在声明环之后（词法器本身不知道「工具链」概念）。
        // 绝对路径直用、不参与搜索（与 POSIX「含 / 不搜索」同向——绝对即唯一候选）。
        let mut cands: Vec<std::path::PathBuf> = Vec::new();
        if std::path::Path::new(&path_s).is_absolute() {
            cands.push(std::path::PathBuf::from(&path_s));
        } else {
            let base = match &self.cur_file {
                Some(f) => std::path::Path::new(f)
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_default(),
                None => std::env::current_dir().unwrap_or_default(),
            };
            cands.push(base.join(&path_s));
            for d in lib_search_dirs(line)? {
                cands.push(d.join(&path_s));
            }
        }
        // 逐环尝试：命中＝首个可读文件；目录缺失/不可读静默换下一环；
        // 命中但非 UTF-8 立即 die（找到的库坏了，不静默换源）。
        let mut hit: Option<(String, Vec<u8>)> = None;
        for cand in &cands {
            let abs_str = norm_lexical(cand);
            if self.lib_stack.iter().any(|p| p == &abs_str) {
                return Err(Diag::lex(line, format!("循环导入：{}", path_s)).at(col));
            }
            // D097/D328 v2 别名：同路径已在**当前作用域**装载——绑定本作用域
            // 首别名（共享实例）；嵌套模块的别名不在此表，故外层同路径导入会
            // 得到独立实例，而不是自引用。
            if let Some(b) = &bind {
                let first = self.lib_path_name.get(&abs_str).cloned();
                if let Some(f) = first {
                    self.push_at(Tok::KwName, line, col);
                    self.push_at(Tok::Ident(b.clone()), line, col);
                    self.push_at(Tok::Eq, line, col);
                    self.push_at(Tok::Ident(f), line, col);
                    self.push_at(Tok::Newline, line, col);
                    return Ok(());
                }
                // D098：v1 内联先装、v2 命名空间后绑——曾静默整库重装载（副作用×2
                // 无诊断）；统一导入形态显式 die（自举词法器同批对齐）
                if self.lib_seen.contains(&abs_str) {
                    return Err(Diag::lex(
                        line,
                        format!("路径已以内联方式装载，请统一导入形态：{}", path_s),
                    )
                    .at(col));
                }
            } else {
                // D105：v2 命名空间已装载、v1 内联同路径——反向混用同样显式 die
                // （D098 只钉了 v1→v2；曾静默重装载/重复展开）
                if self.lib_v2_seen.contains(&abs_str)
                    || self.lib_path_name.contains_key(&abs_str)
                {
                    return Err(Diag::lex(
                        line,
                        format!("路径已以命名空间方式装载，请统一导入形态：{}", path_s),
                    )
                    .at(col));
                }
                if self.lib_seen.contains(&abs_str) {
                    return Ok(()); // v1 内联去重（#pragma once 语义）
                }
            }
            if let Ok(bytes) = std::fs::read(cand) {
                hit = Some((abs_str, bytes));
                break;
            }
        }
        let (abs_str, bytes) =
            hit.ok_or_else(|| Diag::lex(line, format!("找不到库：{}", path_s)).at(col))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Diag::lex(line, "文件不是 UTF-8，请转存 UTF-8 后重试").at(col))?;
        // D030-bis（2026-11-04）：库文件同规剥 BOM——主入口 lex_inner 静默剥离
        // （X12），库路径曾漏对称：U+FEFF 落到 read_punct「未知的符号」die。
        // BOM 高发场景（Windows 记事本默认）正是 D030 的原始动机。仅剥文件头一个。
        let text = strip_bom(&text);
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        // 同一 Lexer 换源现场：toks/lines/warns/lib_seen 天然共享拼接
        let saved_src = std::mem::replace(&mut self.src, text.chars().collect());
        let saved_pos = self.pos;
        let saved_line = self.line;
        let saved_line_start = self.line_start;
        let saved_file = self.cur_file.clone();
        // D097 v2：命名空间装载把模块 token 收进子流（不进主流）；
        // v1 内联沿用主容器（token 天然拼接——D096 语义）
        let sub_mode = bind.is_some();
        // D328：v2 模块体是独立词法作用域——进入换空别名表，退出恢复父表。
        // 嵌套模块的 `库 别名` 因此只在其模块体内可见，不污染外层。
        let saved_names = if sub_mode {
            Some(std::mem::take(&mut self.lib_path_name))
        } else {
            None
        };
        let saved_toks = if sub_mode {
            Some(std::mem::replace(&mut self.toks, Vec::with_capacity(256)))
        } else {
            None
        };
        let saved_lines = if sub_mode {
            Some(std::mem::replace(&mut self.lines, Vec::with_capacity(256)))
        } else {
            None
        };
        let saved_cols = if sub_mode {
            Some(std::mem::replace(&mut self.cols, Vec::with_capacity(256)))
        } else {
            None
        };
        self.pos = 0;
        self.line = 1;
        self.line_start = 0;
        self.cur_file = Some(abs_str.clone());
        self.lib_stack.push(abs_str.clone());
        let r = self.lex_code(Ctx::Top);
        self.lib_stack.pop();
        // D328：模块体词法作用域结束——别名表恢复父表（模块内的嵌套别名随子流
        // token 固定，不再参与外层解析）。装载失败也恢复，避免污染后续诊断。
        if let Some(names) = saved_names {
            self.lib_path_name = names;
        }
        let (sub_toks, sub_lines, sub_cols) = if sub_mode {
            (
                std::mem::replace(&mut self.toks, saved_toks.unwrap()),
                std::mem::replace(&mut self.lines, saved_lines.unwrap()),
                std::mem::replace(&mut self.cols, saved_cols.unwrap()),
            )
        } else {
            // v1：token 已在主容器（装载期间直接拼接）——不触碰
            (Vec::new(), Vec::new(), Vec::new())
        };
        if sub_mode {
            // D328：v2 装载成功——父作用域记别名（同路径再次导入共享本实例），
            // 全局记 v2 已见（供 v1/v2 混用诊断；不参与本作用域去重）。
            if r.is_ok() {
                self.lib_v2_seen.insert(abs_str.clone());
                self.lib_path_name
                    .insert(abs_str.clone(), bind.clone().unwrap());
            }
        } else if r.is_ok() {
            self.lib_seen.insert(abs_str.clone()); // v1 内联装载完成——后续引用跳过
        }
        self.src = saved_src;
        self.pos = saved_pos;
        self.line = saved_line;
        self.line_start = saved_line_start;
        self.cur_file = saved_file;
        r?;
        if sub_mode {
            // D097：IIFE 展开——`名 绑名 = 函数() { 模块体 结果 { 键: 名, … } }()`
            let names = collect_top_names(&sub_toks, &sub_lines);
            // D222：模块面 名 提升（声明先于函数可见；未初始化读得 空）
            let hoisted = hoist_module_names(&sub_toks, &sub_lines, &sub_cols);
            let (sub_toks, sub_lines, sub_cols) = (hoisted.toks, hoisted.lines, hoisted.cols);
            self.push_at(Tok::KwName, line, col);
            self.push_at(Tok::Ident(bind.clone().unwrap()), line, col);
            self.push_at(Tok::Eq, line, col);
            self.push_at(Tok::KwFn, line, col);
            self.push_at(Tok::LParen, line, col);
            self.push_at(Tok::RParen, line, col);
            self.push_at(Tok::LBrace, line, col);
            for (n, l, c) in &hoisted.names {
                self.push_at(Tok::KwName, *l, *c);
                self.push_at(Tok::Ident(n.clone()), *l, *c);
                self.push_at(Tok::Eq, *l, *c);
                self.push_at(Tok::KwNull, *l, *c);
                self.push_at(Tok::Newline, *l, *c);
            }
            for ((t, l), c) in sub_toks.into_iter().zip(sub_lines).zip(sub_cols) {
                self.push_at(t, l, c);
            }
            self.push_at(Tok::KwResult, line, col);
            self.push_at(Tok::LBrace, line, col);
            for n in &names {
                self.push_at(Tok::Str(vec![StrPart::Lit(n.clone())]), line, col);
                self.push_at(Tok::Colon, line, col);
                self.push_at(Tok::Ident(n.clone()), line, col);
                self.push_at(Tok::Comma, line, col);
            }
            self.push_at(Tok::RBrace, line, col);
            self.push_at(Tok::RBrace, line, col);
            self.push_at(Tok::LParen, line, col);
            self.push_at(Tok::RParen, line, col);
            self.push_at(Tok::Newline, line, col);
        }
        Ok(())
    }

    fn read_shell(&mut self, close: char) -> Res<Vec<StrPart>> {
        let mut parts: Vec<StrPart> = Vec::new();
        let mut lit = String::new();
        loop {
            let c = match self.peek() {
                Some(c) => c,
                None => return Err(Diag::lex(self.line, "壳未闭合").at(self.col_here())),
            };
            if c == close {
                self.pos += 1;
                break;
            }
            if c == '\n' {
                return Err(Diag::lex(
                    self.line,
                    "壳内不能换行（壳单行闭合，换行请写 \\n）",
                )
                .at(self.col_here()));
            }
            if c == '\\' {
                self.pos += 1;
                let e = self
                    .peek()
                    .ok_or_else(|| Diag::lex(self.line, "壳未闭合").at(self.col_here()))?;
                self.pos += 1;
                let ch = match e {
                    'n' => '\n',
                    't' => '\t',
                    '\\' => '\\',
                    '`' => '`',
                    '】' => '】',
                    '{' => '{',
                    '}' => '}',
                    _ => return Err(Diag::lex(self.line, format!("未知转义 \\{}", e)).at(self.col_here())),
                };
                lit.push(ch);
                continue;
            }
            if c == '{' {
                if !lit.is_empty() {
                    parts.push(StrPart::Lit(std::mem::take(&mut lit)));
                }
                self.pos += 1;
                // 槽：递归代码态直到配对 }（壳内可嵌壳、槽内可嵌壳——D026）
                let start_line = self.line;
                let mark = self.toks.len();
                let stopped = self.lex_code(Ctx::Slot)?;
                let slot_toks = self.toks.split_off(mark);
                self.lines.truncate(mark);
                self.cols.truncate(mark);
                if !stopped {
                    return Err(Diag::lex(start_line, "槽未闭合").at(self.col_here()));
                }
                parts.push(StrPart::Slot(slot_toks));
                continue;
            }
            // 普通字符：壳内永不归一（D329：双向控制保留＋警告——值不变，只多一条警告）
            if is_bidi(c) {
                self.warn_bidi_in_data(self.line, "字面量", c);
            }
            lit.push(c);
            self.pos += 1;
        }
        if !lit.is_empty() {
            parts.push(StrPart::Lit(lit));
        }
        Ok(parts)
    }

    /// ASI（D018）：行尾是运算符/逗号/开括号/逻辑词时视为续行
    /// D114：补齐比较六件与复合赋值七件（D018 原文「行末是运算符…自动视为续行」，
    /// 曾只列算术族，`1 ==`（换行）`2` 与 `x +=`（换行）`1` 被误报「此处不应出现 Newline」）；
    /// 并补 于（从/到 已在列，迭代词缺一，`循环 x 于`（换行）`序列` 同病）
    fn continues_line(&self) -> bool {
        use Tok::*;
        matches!(
            self.toks.last(),
            Some(Plus)
                | Some(Minus)
                | Some(Star)
                | Some(Slash)
                | Some(SlashSlash)
                | Some(Percent)
                | Some(Caret)
                | Some(Eq)
                | Some(EqEq)
                | Some(NotEq)
                | Some(Lt)
                | Some(Le)
                | Some(Gt)
                | Some(Ge)
                | Some(PlusEq)
                | Some(MinusEq)
                | Some(StarEq)
                | Some(SlashEq)
                | Some(IntDivEq)
                | Some(PercentEq)
                | Some(PowEq)
                | Some(Amp)
                | Some(Pipe)
                | Some(Tilde)
                | Some(Shl)
                | Some(Shr)
                | Some(AmpBitClr)
                | Some(AmpEq)
                | Some(PipeEq)
                | Some(ShlEq)
                | Some(ShrEq)
                | Some(AmpBitClrEq)
                | Some(Comma)
                | Some(LParen)
                | Some(LBracket)
                | Some(LBrace)
                | Some(KwAnd)
                | Some(KwOr)
                | Some(KwNot)
                | Some(KwFrom)
                | Some(KwTo)
                | Some(KwIn)
        )
    }
}

/// D140 词法容忍：多诊断一次报尽（包装器——词法器内部零改动，归档宿主
/// 零风险）。精华（Go scanner）："Scan will return a valid token if
/// possible even if a syntax error was encountered"——永不中止；
/// RemoveMultiples＝同线仅记首错（D139 同判）。自家地基：壳单行闭合是
/// 法律——词法错误全部行内局部（28 站点核对）→ 删行重扫迭代即可。
/// D096 内联：库内错误行号＝库内行，主文件删行无进展 → 回退删最近的
/// 未删 库 行（无进展检测）。上限＝不同行 10（D139 同判）。
/// 只供诊断驱动（--check/--lsp）；lex_in 契约一字不动。
pub fn lex_in_tolerant(src: &str, path: &str) -> (Lexed, Vec<Diag>) {
    let mut cur = src.to_string();
    let mut diags: Vec<Diag> = vec![];
    let mut seen: Vec<usize> = vec![];
    let mut blanked: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut capped = false;
    loop {
        match lex_in(&cur, path) {
            Ok(l) => return (l, diags),
            Err(d) => {
                let line_no = d.line;
                if !capped {
                    if seen.contains(&line_no) {
                        // 同线仅首错——重复报＝库内错（主文件删行无效）
                    } else if seen.len() >= 10 {
                        capped = true;
                        diags.push(Diag::lex(
                            line_no,
                            "错误过多，余者从略（不同行上限 10）",
                        ));
                    } else {
                        seen.push(line_no);
                        diags.push(d.clone());
                    }
                }
                // 选删行：进展→错误行；无进展→最近的未删 库 行
                let total = cur.lines().count().max(1);
                let mut target: Option<usize> = None;
                if (!seen.contains(&line_no) || capped)
                    && line_no >= 1
                    && line_no <= total
                    && !blanked.contains(&line_no)
                {
                    target = Some(line_no);
                }
                if target.is_none() {
                    for (i, l) in cur.lines().enumerate() {
                        let n = i + 1;
                        let tr = l.trim_start();
                        let is_lib = tr.starts_with("库")
                            && tr["库".len()..]
                                .starts_with([' ', '\t', '　', '【']);
                        if is_lib && !blanked.contains(&n) {
                            target = Some(n);
                        }
                    }
                }
                if target.is_none() {
                    // 仍无：删第一个未删行（全删则空源必 Ok——必终止）
                    for n in 1..=total {
                        if !blanked.contains(&n) {
                            target = Some(n);
                            break;
                        }
                    }
                }
                match target {
                    Some(n) => {
                        blanked.insert(n);
                        let mut out = String::new();
                        for (i, l) in cur.lines().enumerate() {
                            if i + 1 == n {
                                out.push('\n');
                            } else {
                                out.push_str(l);
                                out.push('\n');
                            }
                        }
                        cur = out;
                    }
                    None => {
                        // 理论不可达（空源必 Ok）——防御：清全源
                        cur = String::new();
                    }
                }
            }
        }
    }
}

/// D098：词法层规范化 `.` 与 `..`（Python normpath 同构）——字面不同但语义
/// 相同的路径共享去重与循环判定；符号链接不参与（纯词法处理，文档明示）。
pub(crate) fn norm_lexical(p: &std::path::Path) -> String {
    let absolute = p.is_absolute();
    let mut norm = std::path::PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !norm.pop() && !absolute {
                    norm.push("..");
                }
            }
            c => norm.push(c.as_os_str()),
        }
    }
    norm.to_string_lossy().to_string()
}

/// D199：解析 `TANSNOW_LIB`（声明环）。整值为空＝无声明项（等价未设）；
/// 空项/相对项/非 UTF-8 显式 die（不继承 PATH「空项＝cwd」与「相对项随 cwd」
/// 两条遗留——搜索路径必须可复现）。分隔符随平台：POSIX `:`／Windows `;`。
pub(crate) fn lib_search_dirs(line: usize) -> Res<Vec<std::path::PathBuf>> {
    let raw = match std::env::var("TANSNOW_LIB") {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(Vec::new()),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(Diag::lex(line, "库搜索路径不是 UTF-8（TANSNOW_LIB）"))
        }
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let sep = if cfg!(windows) { ';' } else { ':' };
    let mut out = Vec::new();
    for part in raw.split(sep) {
        if part.is_empty() {
            return Err(Diag::lex(
                line,
                "库搜索路径含空项（TANSNOW_LIB 首尾或连续分隔符）",
            ));
        }
        let p = std::path::Path::new(part);
        if !p.is_absolute() {
            return Err(Diag::lex(
                line,
                format!("库搜索路径必须是绝对路径（TANSNOW_LIB）：{}", part),
            ));
        }
        out.push(p.to_path_buf());
    }
    Ok(out)
}

#[cfg(test)]
mod d140_tests {
    use super::*;

    #[test]
    fn d140_two_lex_errors_and_good_tail() {
        let src = "文本：【好】\n文本：【\\d】\n名 @ = 1\n名 1 = 2\n文本：ok\n";
        let (l, ds) = lex_in_tolerant(src, "build/vm-sandbox/d140/主.tsnow");
        assert_eq!(ds.len(), 2, "{:?}", ds);
        assert!(ds[0].msg.contains("未知转义"), "{}", ds[0].msg);
        assert!(ds[1].msg.contains("未知的符号"), "{}", ds[1].msg);
        // 幸存 token 流可容忍解析——行 4 解析错照报
        let (_st, pds) = crate::parser::parse_tolerant(&l.toks, &l.lines, &l.cols);
        assert_eq!(pds.len(), 1, "{:?}", pds);
        assert_eq!(pds[0].line, 4);
    }

    #[test]
    fn d140_lib_line_fallback() {
        std::fs::create_dir_all("build/vm-sandbox/d140").unwrap();
        std::fs::write("build/vm-sandbox/d140/坏库.tsnow", "名 @ = 1
").unwrap();
        let src = "文本：【好】
库 坏 = 【build/vm-sandbox/d140/坏库.tsnow】
文本：1
";
        let (l, ds) = lex_in_tolerant(src, "build/vm-sandbox/d140/主.tsnow");
        // 库内错误（库内行 1）→ 主文件删行无进展 → 回退删 库 行
        assert_eq!(ds.len(), 1, "{:?}", ds);
        let (_st, pds) = crate::parser::parse_tolerant(&l.toks, &l.lines, &l.cols);
        assert_eq!(pds.len(), 0, "{:?}", pds);
    }

    #[test]
    fn d140_cap_ten() {
        let mut src = String::new();
        for i in 0..12 {
            src.push_str(&format!("名 @{} = 1
", i));
        }
        let (_l, ds) = lex_in_tolerant(&src, "build/vm-sandbox/d140/主.tsnow");
        assert_eq!(ds.len(), 11, "{}", ds.len()); // 10 错＋尾注
        assert!(ds[10].msg.contains("余者从略"));
    }

    #[test]
    fn d140_clean_source_zero_diags() {
        let (l, ds) = lex_in_tolerant("文本：1
", "x.tsnow");
        assert!(ds.is_empty());
        assert!(!l.toks.is_empty());
    }
}
