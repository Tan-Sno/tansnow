//! D 弧 P1/P2（2026-12-15 创新规划 §5.2）：诊断契约与静态 lint。
//!
//! 零换种、零新依赖、纯宿主工具面：在 `--check` 与 LSP 的容忍解析产物上
//! 追加静态告警（默认只警告不改出口；`--严` 严格模式改 exit 1），并把
//! 词法/语法/告警统一成稳定码的 NDJSON 诊断（`--诊断=json`，stderr 一行一对象；
//! 数据面/呈现面分离）。取经 rustc JSON Output 的 code/spans/notes/suggestion
//! 精简形；消息恒为中文规范形（D080），码是稳定契约。

use crate::ast::*;

/// D 弧 P3：精确范围（1 基码点列；end 排他）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

/// 相关位置附注（如控制流终止处）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub line: usize,
    pub col: Option<usize>,
    pub msg: String,
}

/// 建议替换（rustc `suggested_replacement`／`suggestion_applicability` 精简形）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub replacement: String,
    pub applicability: &'static str,
    /// 替换目标精确范围（可定位时给出；LSP codeAction 直接消费）。
    pub span: Option<Span>,
}

/// 一条静态告警（数据面）。`code` 为稳定英文 slug；`message` 为中文规范形。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lint {
    pub line: usize,
    pub col: Option<usize>,
    pub end_line: Option<usize>,
    pub end_col: Option<usize>,
    pub code: &'static str,
    pub msg: String,
    pub notes: Vec<Note>,
    pub suggestion: Option<Suggestion>,
}

pub const UNREACHABLE_CODE: &str = "unreachable-code";
pub const DUPLICATE_KEY: &str = "duplicate-key";
pub const FLOAT_EQUALITY: &str = "float-equality";
pub const SELF_ASSIGNMENT: &str = "self-assignment";
pub const UNUSED_BINDING: &str = "unused-binding";
pub const UNUSED_PARAM: &str = "unused-param";
/// D 弧 P3 续作第 5 批（之二十三）：值匹配直降面旁路 W1–W3 稳定码。
pub const VALUE_MATCH_NO_RESULT: &str = "value-match-no-result";
pub const VALUE_MATCH_JUMP: &str = "value-match-jump";
pub const VALUE_MATCH_RESERVED_PREFIX: &str = "value-match-reserved-prefix";
/// D 弧 P3 续作第 6 批（2026-12-18 之四）：构造模式非穷尽匹配（查契 lint 汇入宿主）。
/// 与 `库/匹配.查契` 同口径：涉及恰一个契约类型时列缺构造；有 `否则` 亦报；
/// `穷尽 类型` 已硬错不重复报。
pub const NON_EXHAUSTIVE_MATCH: &str = "non-exhaustive-match";

/// 稳定告警码表（单一事实源；新增码须同批更新测试/文档）。
pub const LINT_CODES: &[&str] = &[
    UNREACHABLE_CODE,
    DUPLICATE_KEY,
    FLOAT_EQUALITY,
    SELF_ASSIGNMENT,
    UNUSED_BINDING,
    UNUSED_PARAM,
    VALUE_MATCH_NO_RESULT,
    VALUE_MATCH_JUMP,
    VALUE_MATCH_RESERVED_PREFIX,
    NON_EXHAUSTIVE_MATCH,
];

/// Rust 取经（rustfix／cargo fix）：纯内存安全修复编辑。
/// 只由 `machine-applicable` 且带精确跨度的建议生成；排序去重、剔除重叠后
/// 才可交给 `apply_fix_edits`（CLI `--修复` 与 LSP `source.fixAll` 共用单源）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixEdit {
    pub span: Span,
    pub replacement: String,
}

fn span_key(sp: &Span) -> (usize, usize, usize, usize) {
    (sp.line, sp.col, sp.end_line, sp.end_col)
}

/// 从建议流规划安全修复：只认 `machine-applicable`、非空替换、有效 1 基跨度；
/// 按 `(line,col,end_line,end_col)` 排序，同跨度去重保留先到者，与前项重叠者
/// 跳过（相邻边界不算重叠）。不执行 I/O，供 CLI 与 LSP 同源消费。
pub fn plan_fixes_from_suggestions<'a>(
    sugs: impl IntoIterator<Item = &'a Suggestion>,
) -> Vec<FixEdit> {
    let mut raw: Vec<FixEdit> = sugs
        .into_iter()
        .filter_map(|sug| {
            if sug.applicability != "machine-applicable" || sug.replacement.is_empty() {
                return None;
            }
            let sp = sug.span.as_ref()?;
            if sp.line == 0
                || sp.col == 0
                || sp.end_line == 0
                || sp.end_col == 0
                || (sp.end_line, sp.end_col) < (sp.line, sp.col)
            {
                return None;
            }
            Some(FixEdit {
                span: sp.clone(),
                replacement: sug.replacement.clone(),
            })
        })
        .collect();
    raw.sort_by_key(|e| span_key(&e.span));
    let mut seen: std::collections::HashSet<(usize, usize, usize, usize)> =
        std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut last_end: Option<(usize, usize)> = None;
    for e in raw {
        if !seen.insert(span_key(&e.span)) {
            continue;
        }
        if let Some(le) = last_end {
            if (e.span.line, e.span.col) < le {
                continue;
            }
        }
        last_end = Some((e.span.end_line, e.span.end_col));
        out.push(e);
    }
    out
}

/// `Lint` 列表 → 安全修复规划（CLI `--修复` 入口；与 LSP 同源）。
pub fn safe_fix_edits(lints: &[Lint]) -> Vec<FixEdit> {
    plan_fixes_from_suggestions(lints.iter().filter_map(|l| l.suggestion.as_ref()))
}

fn line_starts(src: &str) -> Vec<usize> {
    let mut v = vec![0usize];
    for (i, b) in src.bytes().enumerate() {
        if b == b'\n' {
            v.push(i + 1);
        }
    }
    v
}

/// 1 基码点跨度 → 字节范围 `[start, end)`（end 排他；行尾列可指向末字符之后，
/// 越界/非法返回 None）。UTF-8 多字节列按码点计，与诊断数据面同规。
pub fn span_byte_range(src: &str, sp: &Span) -> Option<(usize, usize)> {
    if sp.line == 0 || sp.end_line == 0 || sp.col == 0 || sp.end_col == 0 {
        return None;
    }
    let starts = line_starts(src);
    let line_part = |line: usize| -> Option<(usize, &str)> {
        let start = *starts.get(line - 1)?;
        let end = if line < starts.len() {
            starts[line] - 1 // 去 '\n'
        } else {
            src.len()
        };
        Some((start, &src[start..end]))
    };
    let cp_off = |line_start: usize, text: &str, col: usize| -> Option<usize> {
        let idx = col - 1;
        if let Some((b, _)) = text.char_indices().nth(idx) {
            return Some(line_start + b);
        }
        if idx == text.chars().count() {
            return Some(line_start + text.len()); // 行末之后（end 排他位置）
        }
        None
    };
    let (s0, sl) = line_part(sp.line)?;
    let (e0, el) = line_part(sp.end_line)?;
    let a = cp_off(s0, sl, sp.col)?;
    let b = cp_off(e0, el, sp.end_col)?;
    if a > b {
        return None;
    }
    Some((a, b))
}

/// 将安全修复应用到内存字符串：重新按字节范围排序并拒绝重叠/越界；
/// 不写盘（rustfix `CodeFix` 同型）。调用方负责落盘前校验新源码。
pub fn apply_fix_edits(src: &str, edits: &[FixEdit]) -> Result<String, String> {
    let mut ranges: Vec<(usize, usize, &str)> = Vec::with_capacity(edits.len());
    for e in edits {
        let (a, b) = span_byte_range(src, &e.span).ok_or_else(|| {
            format!(
                "修复跨度越界或非法：{}:{}..{}:{}",
                e.span.line, e.span.col, e.span.end_line, e.span.end_col
            )
        })?;
        ranges.push((a, b, e.replacement.as_str()));
    }
    ranges.sort_by_key(|(a, b, _)| (*a, *b));
    let mut prev_end = 0usize;
    for (a, b, _) in &ranges {
        if *a < prev_end {
            return Err("修复编辑重叠".to_string());
        }
        if a > b {
            return Err("修复跨度方向非法".to_string());
        }
        prev_end = *b;
    }
    let mut out = String::with_capacity(src.len());
    let mut cursor = 0usize;
    for (a, b, repl) in ranges {
        out.push_str(&src[cursor..a]);
        out.push_str(repl);
        cursor = b;
    }
    out.push_str(&src[cursor..]);
    Ok(out)
}

/// 安全修复的落盘（房规 53「读→临时文件→原子替换」）：目标所在目录下**独占**新建临时件
/// （`create_new`——名字含进程号与时纳秒，已存在即换名重试，绝不写入他人预置的路径）
/// → 整写并落盘 → 继承原文件的权限位 → `rename` 覆盖目标（同一目录即同一文件系统；
/// 标准库文档：Windows 10 1607 起且文件系统支持时与 Unix 同义）。任一步失败即删
/// 临时件、原文件分毫不动。直接整写目标文件的崩溃窗口＝截断——打开的瞬间旧内容已丢
/// （房规 53 的截断事故即此形）。目标是符号链接时改写其指向的实体（`canonicalize`），
/// 链接本身保留。目标只读先行拒绝（不建临时件，无物可清）。
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};
    let target: PathBuf = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir: PathBuf = target.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if let Ok(meta) = std::fs::metadata(&target) {
        if meta.permissions().readonly() {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "目标只读"));
        }
    }
    let mut made: Option<(PathBuf, std::fs::File)> = None;
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..16u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cand = dir.join(format!(
            ".{stem}.tansnow-fix-{}-{nanos}-{attempt}.tmp",
            std::process::id()
        ));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&cand) {
            Ok(file) => {
                made = Some((cand, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let Some((tmp, file)) = made else {
        return Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AlreadyExists, "临时件名反复冲突")
        }));
    };
    if let Err(e) = commit_temp(file, &tmp, &target, data) {
        // 临时件此时不带只读位（只读目标已在建临时件前拒绝），直接删即可——Unix 下不得用
        // `set_readonly(false)` 清位（会把文件置为全局可写）。
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // 写后核对（房规 53）：改名已是原子的，这里只拦「写空／写半截」类逻辑错。
    match std::fs::metadata(&target) {
        Ok(m) if m.len() as usize == data.len() => Ok(()),
        Ok(m) => Err(std::io::Error::other(format!(
            "写回长度不符：{} ≠ {}",
            m.len(),
            data.len()
        ))),
        Err(e) => Err(e),
    }
}

/// 整写临时件 → 落盘 → 继承目标权限位 → 改名覆盖目标。
fn commit_temp(
    file: std::fs::File,
    tmp: &std::path::Path,
    target: &std::path::Path,
    data: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = file;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    if let Ok(meta) = std::fs::metadata(target) {
        std::fs::set_permissions(tmp, meta.permissions())?;
    }
    std::fs::rename(tmp, target)
}

/// C++/C# 取经（2026-12-18 之十三）：源内诊断抑制指令（只静默静态告警；
/// 词法/语法错误不可抑制）。取 clang-tidy `NOLINT*` 的四种作用域＋可选码表，
/// 并取 C# `#pragma warning disable` 的「尽量窄、指明码」纪律；指令写在
/// `注释：`／`comment:` 自由文本开头，未配对、错配、未知码、空码表均不生效。
#[derive(Debug, Clone, PartialEq, Eq)]
enum SuppressKind {
    SameLine,
    NextLine,
    Begin,
    End,
}

#[derive(Debug, Clone)]
struct SuppressDirective {
    line: usize,
    kind: SuppressKind,
    codes: Option<Vec<String>>,
}

#[derive(Debug, Default)]
struct SuppressMask {
    all: bool,
    codes: std::collections::BTreeSet<String>,
}

impl SuppressMask {
    fn add(&mut self, codes: &Option<Vec<String>>) {
        match codes {
            None => self.all = true,
            Some(v) => self.codes.extend(v.iter().cloned()),
        }
    }

    fn hits(&self, code: &str) -> bool {
        self.all || self.codes.contains(code)
    }
}

fn add_suppress_line(
    masks: &mut std::collections::HashMap<usize, SuppressMask>,
    line: usize,
    codes: &Option<Vec<String>>,
) {
    masks.entry(line).or_default().add(codes);
}

/// 解析指令后的可选码表：`(unused-binding, unused-param)`／全角括号逗号；
/// 无括号＝全码；括号未闭合、空表或含未知码一律判无效（防手误误放行）。
fn parse_suppress_codes(rest: &str) -> Result<Option<Vec<String>>, ()> {
    let r = rest.trim_start();
    let Some(first) = r.chars().next() else {
        return Ok(None);
    };
    if first != '(' && first != '（' {
        return Ok(None);
    }
    let body_start = first.len_utf8();
    let mut close_idx = None;
    for (i, ch) in r[body_start..].char_indices() {
        if ch == ')' || ch == '）' {
            close_idx = Some(body_start + i);
            break;
        }
    }
    let Some(ci) = close_idx else {
        return Err(());
    };
    let inner = &r[body_start..ci];
    let mut codes = Vec::new();
    let mut any = false;
    for tok in inner.split(|c: char| c == ',' || c == '，' || c.is_whitespace()) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        any = true;
        let low = t.to_ascii_lowercase();
        if !LINT_CODES.contains(&low.as_str()) {
            return Err(());
        }
        if !codes.contains(&low) {
            codes.push(low);
        }
    }
    if !any {
        return Err(());
    }
    codes.sort();
    Ok(Some(codes))
}

/// 从注释正文（冒号后到行尾）开头识别指令；必须整词命中，后接码表或自由
/// 理由文本（如 `忽略诊断(unused-param)：回调占位`）。
fn parse_suppress_directive(line: usize, body: &str) -> Option<SuppressDirective> {
    let t = body.trim_start();
    let mut matched: Option<(SuppressKind, usize)> = None;
    for (cmd, kind) in [
        ("忽略下一行诊断", SuppressKind::NextLine),
        ("忽略诊断起", SuppressKind::Begin),
        ("忽略诊断止", SuppressKind::End),
        ("忽略诊断", SuppressKind::SameLine),
    ] {
        if let Some(rest) = t.strip_prefix(cmd) {
            let ok = rest
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == '(' || c == '（' || c == ':' || c == '：');
            if ok {
                matched = Some((kind, cmd.len()));
                break;
            }
        }
    }
    if matched.is_none() {
        let head_len: usize = t
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .map(|c| c.len_utf8())
            .sum();
        let head = t[..head_len].to_ascii_lowercase();
        let kind = match head.as_str() {
            "nolint-nextline" => SuppressKind::NextLine,
            "nolint-begin" => SuppressKind::Begin,
            "nolint-end" => SuppressKind::End,
            "nolint" => SuppressKind::SameLine,
            _ => return None,
        };
        matched = Some((kind, head_len));
    }
    let (kind, used) = matched?;
    let codes = parse_suppress_codes(&t[used..]).ok()?;
    Some(SuppressDirective { line, kind, codes })
}

/// 跳过壳（`【…】`／`` `…` ``）、转义与模板槽，返回本行注释正文切片。
/// 壳内／槽内字符串里的「注释：…」只是数据，不认作指令。
fn find_comment_body(line: &str) -> Option<&str> {
    #[derive(Clone, Copy)]
    enum Ctx {
        Outer,
        Slot(usize),
        Shell(char),
    }
    fn is_ident_char_local(c: char) -> bool {
        c == '_' || c.is_alphanumeric()
    }
    fn comment_body_at(line: &str, start: usize) -> Option<&str> {
        if line[..start].chars().next_back().is_some_and(is_ident_char_local) {
            return None;
        }
        let tail = &line[start..];
        let kw_len = if tail.starts_with("注释") {
            "注释".len()
        } else if tail.starts_with("comment") {
            "comment".len()
        } else {
            return None;
        };
        let rest = &tail[kw_len..];
        if rest.chars().next().is_some_and(is_ident_char_local) {
            return None;
        }
        let rest = rest.trim_start();
        rest.strip_prefix(':')
            .or_else(|| rest.strip_prefix('：'))
    }

    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut st = vec![Ctx::Outer];
    let mut i = 0usize;
    while i < chars.len() {
        let (bi, c) = chars[i];
        match *st.last().unwrap() {
            Ctx::Shell(close) => {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == '{' {
                    st.push(Ctx::Slot(1));
                    i += 1;
                    continue;
                }
                if c == close {
                    st.pop();
                }
                i += 1;
            }
            Ctx::Slot(depth) => {
                if c == '{' {
                    if let Some(Ctx::Slot(d)) = st.last_mut() {
                        *d += 1;
                    }
                    i += 1;
                    continue;
                }
                if c == '}' {
                    if depth <= 1 {
                        st.pop();
                    } else if let Some(Ctx::Slot(d)) = st.last_mut() {
                        *d -= 1;
                    }
                    i += 1;
                    continue;
                }
                if c == '【' {
                    st.push(Ctx::Shell('】'));
                    i += 1;
                    continue;
                }
                if c == '`' {
                    st.push(Ctx::Shell('`'));
                    i += 1;
                    continue;
                }
                if let Some(body) = comment_body_at(line, bi) {
                    return Some(body);
                }
                i += 1;
            }
            Ctx::Outer => {
                if c == '【' {
                    st.push(Ctx::Shell('】'));
                    i += 1;
                    continue;
                }
                if c == '`' {
                    st.push(Ctx::Shell('`'));
                    i += 1;
                    continue;
                }
                if let Some(body) = comment_body_at(line, bi) {
                    return Some(body);
                }
                i += 1;
            }
        }
    }
    None
}

fn lint_suppression_masks(src: &str) -> std::collections::HashMap<usize, SuppressMask> {
    let mut dirs = Vec::new();
    for (i, raw_line) in src.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(body) = find_comment_body(line) {
            if let Some(d) = parse_suppress_directive(i + 1, body) {
                dirs.push(d);
            }
        }
    }
    let mut masks: std::collections::HashMap<usize, SuppressMask> =
        std::collections::HashMap::new();
    let mut stack: Vec<(usize, Option<Vec<String>>)> = Vec::new();
    for d in dirs {
        match d.kind {
            SuppressKind::SameLine => add_suppress_line(&mut masks, d.line, &d.codes),
            SuppressKind::NextLine => add_suppress_line(&mut masks, d.line + 1, &d.codes),
            SuppressKind::Begin => stack.push((d.line, d.codes)),
            SuppressKind::End => {
                let top_matches = stack
                    .last()
                    .is_some_and(|(_, codes)| *codes == d.codes);
                if top_matches {
                    if let Some((start, codes)) = stack.pop() {
                        for ln in start..=d.line {
                            add_suppress_line(&mut masks, ln, &codes);
                        }
                    }
                }
            }
        }
    }
    masks
}

/// 用源内注释指令过滤静态告警（单源：CLI／LSP 共用）；不触碰词法/语法错。
pub fn filter_suppressed_lints(lints: Vec<Lint>, src: &str) -> Vec<Lint> {
    let masks = lint_suppression_masks(src);
    if masks.is_empty() {
        return lints;
    }
    lints
        .into_iter()
        .filter(|l| {
            !matches!(masks.get(&l.line), Some(mask) if mask.hits(l.code))
        })
        .collect()
}

/// 对解析后的语句块跑静态 lint；只读 AST、不报错、不阻断。
pub fn lint_stmts(stmts: &[Stmt]) -> Vec<Lint> {
    let mut out = vec![];
    walk_block(stmts, &mut out);
    out
}

/// D 弧 P3-2：无列号的 `unused-binding`（`接住` 捕获绑定）按名回源定位；
/// 有列号的（名/循环）仍走 `locate_binding`。
pub fn lint_stmts_in_src(stmts: &[Stmt], src: &str) -> Vec<Lint> {
    let mut out = lint_stmts(stmts);
    for l in &mut out {
        if l.code == UNUSED_BINDING {
            if let Some(sug) = &mut l.suggestion {
                let name = sug.replacement.strip_prefix('_').unwrap_or(&sug.replacement);
                let hit = if l.col.is_some() {
                    locate_binding(src, l.line, l.col.unwrap_or(0), name)
                        .map(|(sc, ec)| (l.line, sc, ec))
                } else {
                    locate_catch_binding(src, l.line, name)
                };
                if let Some((hl, sc, ec)) = hit {
                    l.line = hl;
                    l.col = Some(sc);
                    l.end_line = Some(hl);
                    l.end_col = Some(ec);
                    sug.span = Some(Span {
                        line: hl,
                        col: sc,
                        end_line: hl,
                        end_col: ec,
                    });
                }
            }
        }
    }
    filter_suppressed_lints(out, src)
}

/// D 弧 P3 续作第 5 批：把直降面旁路告警（parser `ParseWarn`）与 AST lint 合并，
/// 按 (line, col) 源序输出；新告警只警告、无 suggestion（不自动改源）。
/// 合并后再过一次源内抑制指令（可抑制 parser 旁路告警的稳定码）。
pub fn lint_stmts_in_src_with_warnings(
    stmts: &[Stmt],
    src: &str,
    warns: &[crate::parser::ParseWarn],
) -> Vec<Lint> {
    let mut out = lint_stmts_in_src(stmts, src);
    for w in warns {
        out.push(Lint {
            line: w.line,
            col: w.col,
            end_line: None,
            end_col: None,
            code: w.code,
            msg: w.msg.clone(),
            notes: vec![],
            suggestion: None,
        });
    }
    out.sort_by_key(|l| (l.line, l.col.unwrap_or(0)));
    filter_suppressed_lints(out, src)
}

fn is_ident_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// 从 `from_line` 的 `尝试`/`try` 起，按花括号配对找到**它自己的** `接住`/`catch`
/// 子句，在其捕获绑定列表里定位名为 `name` 的标识符（1 基码点列，end 排他）
/// → (行, 起列, 止列)。
/// - 结构配对而非「首个同名 catch」：嵌套同名捕获（内层已用、外层未用）不再指错内层；
/// - 扫描跳过注释与壳/下标跨度（反斜杠转义、槽花括号），字符串里的 `接住 (e, 码)` 不误命中；
/// - 绑定列表允许跨行、全角括号/逗号（与代码位标点归一一致）。
fn locate_catch_binding(src: &str, from_line: usize, name: &str) -> Option<(usize, usize, usize)> {
    let nc: Vec<char> = name.chars().collect();
    if nc.is_empty() {
        return None;
    }
    let chars: Vec<char> = src.chars().collect();
    if chars.is_empty() {
        return None;
    }
    // 每个字符的 1 基行列（码点列）
    let mut line_of = vec![0usize; chars.len()];
    let mut col_of = vec![0usize; chars.len()];
    let (mut ln, mut cl) = (1usize, 1usize);
    for (i, c) in chars.iter().enumerate() {
        line_of[i] = ln;
        col_of[i] = cl;
        if *c == '\n' {
            ln += 1;
            cl = 1;
        } else {
            cl += 1;
        }
    }
    let mut i = 0usize;
    while i < chars.len() && line_of[i] < from_line {
        i += 1;
    }
    let line_end = {
        let mut e = i;
        while e < chars.len() && line_of[e] == from_line {
            e += 1;
        }
        e
    };
    let is_kw = |at: usize, kw: &str| -> bool {
        let kc: Vec<char> = kw.chars().collect();
        if at + kc.len() > chars.len() || chars[at..at + kc.len()] != kc[..] {
            return false;
        }
        let pre = at == 0 || !is_ident_char(chars[at - 1]);
        let post = at + kc.len() >= chars.len() || !is_ident_char(chars[at + kc.len()]);
        pre && post
    };
    // 本行第一个 `尝试`/`try` 关键字
    let mut tp = None;
    let mut tlen = 0usize;
    let mut q = i;
    while q < line_end {
        if is_kw(q, "尝试") {
            tp = Some(q);
            tlen = 2;
            break;
        }
        if is_kw(q, "try") {
            tp = Some(q);
            tlen = 3;
            break;
        }
        q += 1;
    }
    let mut q = tp? + tlen;
    while q < chars.len() && chars[q].is_whitespace() {
        q += 1;
    }
    if !matches!(chars.get(q), Some('{') | Some('｛')) {
        return None;
    }
    // 花括号配对（跳过注释与壳/下标跨度：壳字面量与中文下标均用 `【…】`，
    // 一并按不透明跨度跳过，避免其中内容误配平或误命中关键字）
    let mut depth = 1i32;
    let mut q2 = q + 1;
    while q2 < chars.len() && depth > 0 {
        let c = chars[q2];
        let is_comment = chars[q2..].starts_with(&['注', '释', '：'])
            || chars[q2..].starts_with(&['c', 'o', 'm', 'm', 'e', 'n', 't', ':']);
        if is_comment {
            while q2 < chars.len() && chars[q2] != '\n' {
                q2 += 1;
            }
            continue;
        }
        if c == '【' || c == '`' {
            let close = if c == '【' { '】' } else { '`' };
            q2 += 1;
            let mut slot = 0i32;
            while q2 < chars.len() {
                let d = chars[q2];
                if d == '\\' {
                    q2 += 1;
                    if q2 < chars.len() {
                        q2 += 1;
                    }
                    continue;
                }
                if d == '\n' {
                    break;
                }
                if d == '{' {
                    slot += 1;
                } else if d == '}' && slot > 0 {
                    slot -= 1;
                } else if d == close && slot == 0 {
                    q2 += 1;
                    break;
                }
                q2 += 1;
            }
            continue;
        }
        match c {
            '{' | '｛' => depth += 1,
            '}' | '｝' => depth -= 1,
            _ => {}
        }
        q2 += 1;
    }
    if depth != 0 {
        return None;
    }
    // 跳空白/注释，找紧随的 `接住`/`catch`
    let mut r = q2;
    loop {
        while r < chars.len() && chars[r].is_whitespace() {
            r += 1;
        }
        if r >= chars.len() {
            return None;
        }
        let is_comment = chars[r..].starts_with(&['注', '释', '：'])
            || chars[r..].starts_with(&['c', 'o', 'm', 'm', 'e', 'n', 't', ':']);
        if is_comment {
            while r < chars.len() && chars[r] != '\n' {
                r += 1;
            }
            continue;
        }
        break;
    }
    let kwlen = if is_kw(r, "接住") {
        2
    } else if is_kw(r, "catch") {
        5
    } else {
        return None;
    };
    let mut r = r + kwlen;
    while r < chars.len() && chars[r].is_whitespace() {
        r += 1;
    }
    if !matches!(chars.get(r), Some('(') | Some('（')) {
        return None;
    }
    r += 1;
    loop {
        while r < chars.len() && chars[r].is_whitespace() {
            r += 1;
        }
        let start = r;
        while r < chars.len() && is_ident_char(chars[r]) {
            r += 1;
        }
        if r > start && chars[start..r] == nc[..] {
            let hl = line_of[start];
            let hc = col_of[start];
            return Some((hl, hc, hc + r - start));
        }
        while r < chars.len() && chars[r].is_whitespace() {
            r += 1;
        }
        if matches!(chars.get(r), Some(',') | Some('，')) {
            r += 1;
            continue;
        }
        return None;
    }
}

/// 在 `line` 行从语句起点（`名`/`name`/`循环`/`loop`）后定位绑定名首尾（1 基码点列，end 排他）。
fn locate_binding(src: &str, line: usize, col: usize, name: &str) -> Option<(usize, usize)> {
    let text = src.split('\n').nth(line.checked_sub(1)?)?;
    let chars: Vec<char> = text.chars().collect();
    let mut i = col.checked_sub(1)?;
    if i >= chars.len() {
        return None;
    }
    for kw in ["循环", "loop", "名", "name"] {
        let k: Vec<char> = kw.chars().collect();
        if chars[i..].starts_with(&k) {
            i += k.len();
            break;
        }
    }
    while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
        i += 1;
    }
    let nc: Vec<char> = name.chars().collect();
    if !nc.is_empty() && chars.get(i..i + nc.len()) == Some(&nc[..]) {
        Some((i + 1, i + 1 + nc.len()))
    } else {
        None
    }
}

/// JSON 字符串转义（RFC 8259）：引号/反斜杠/控制字符；其余 UTF-8 原样。
/// 独立于外部依赖，供 NDJSON 诊断与测试共用。
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 语句是否终结所在块的控制流：`结果`／`错`／`跳出`／`继续`，或**各分支都已终结**的
/// `如果` 链——须有 `否则` 臂且每臂的块终结（含嵌套链；Java「cannot complete
/// normally」同判）。无 `否则` 时链本身仍可能落空，不算终结。
fn is_terminal(s: &Stmt) -> bool {
    match s {
        Stmt::Result(_, _) | Stmt::ErrThrow(_, _) | Stmt::Break(_) | Stmt::Continue(_) => true,
        Stmt::If { arms, els, .. } => {
            els.is_some()
                && arms.iter().all(|(_, body)| block_terminal(body))
                && els.iter().all(|body| block_terminal(body))
        }
        _ => false,
    }
}

fn block_terminal(body: &[Stmt]) -> bool {
    body.last().is_some_and(is_terminal)
}

fn pos_of(s: &Stmt) -> (usize, usize) {
    let p = match s {
        Stmt::Print(_, p)
        | Stmt::Let(_, _, p)
        | Stmt::Assign(_, _, p)
        | Stmt::AssignIdx { pos: p, .. }
        | Stmt::Try { pos: p, .. }
        | Stmt::ErrThrow(_, p)
        | Stmt::ExprStmt(_, p)
        | Stmt::FnDef { pos: p, .. }
        | Stmt::Result(_, p)
        | Stmt::Break(p)
        | Stmt::Continue(p)
        | Stmt::If { pos: p, .. }
        | Stmt::While { pos: p, .. }
        | Stmt::LoopRange { pos: p, .. }
        | Stmt::LoopIn { pos: p, .. } => p,
    };
    (p.line, p.col)
}

fn walk_block(stmts: &[Stmt], out: &mut Vec<Lint>) {
    let mut reported = false;
    for (i, s) in stmts.iter().enumerate() {
        if !reported && is_terminal(s) {
            if let Some(next) = stmts.get(i + 1) {
                let (line, col) = pos_of(next);
                let (tl, tc) = pos_of(s);
                let via_if = matches!(s, Stmt::If { .. });
                out.push(Lint {
                    line,
                    col: Some(col),
                    end_line: None,
                    end_col: None,
                    code: UNREACHABLE_CODE,
                    msg: if via_if {
                        "不可达代码：此语句位于 各分支都已终结的如果 之后".to_string()
                    } else {
                        "不可达代码：此语句位于 结果／错／跳出／继续 之后".to_string()
                    },
                    notes: vec![Note {
                        line: tl,
                        col: Some(tc),
                        msg: "控制流在此语句已结束".to_string(),
                    }],
                    suggestion: None,
                });
                reported = true;
            }
        }
        walk_stmt(s, out);
    }
}

fn walk_stmt(s: &Stmt, out: &mut Vec<Lint>) {
    match s {
        Stmt::Print(e, p) => walk_expr(e, out, p.line, p.col),
        Stmt::Let(_, e, p) => walk_expr(e, out, p.line, p.col),
        Stmt::Assign(n, e, p) => {
            if matches!(e, Expr::Ident(m) if m == n) {
                out.push(Lint {
                    line: p.line,
                    col: Some(p.col),
                    end_line: None,
                    end_col: None,
                    code: SELF_ASSIGNMENT,
                    msg: format!("把变量「{}」赋给自身（无效果）", n),
                    notes: vec![],
                    suggestion: None,
                });
            }
            walk_expr(e, out, p.line, p.col)
        }
        Stmt::AssignIdx {
            place,
            value,
            pos,
            ..
        } => {
            walk_place(place, out, pos.line, pos.col);
            walk_expr(value, out, pos.line, pos.col);
        }
        Stmt::Try {
            body,
            handler,
            pos,
            ..
        } => {
            let _ = pos;
            walk_block(body, out);
            walk_block(handler, out);
        }
        Stmt::ErrThrow(e, p) | Stmt::Result(e, p) => walk_expr(e, out, p.line, p.col),
        Stmt::ExprStmt(e, p) => walk_expr(e, out, p.line, p.col),
        Stmt::FnDef {
            params, body, pos, ..
        } => {
            check_unused_function(params, body, pos.line, pos.col, out);
            for prm in params {
                if let Some(d) = &prm.default {
                    walk_expr(d, out, pos.line, pos.col);
                }
            }
            walk_block(body, out);
        }
        Stmt::Break(_) | Stmt::Continue(_) => {}
        Stmt::If { arms, els, pos } => {
            for (cond, body) in arms {
                walk_expr(cond, out, pos.line, pos.col);
                walk_block(body, out);
            }
            if let Some(els) = els {
                walk_block(els, out);
            }
        }
        Stmt::While { cond, body, pos } => {
            walk_expr(cond, out, pos.line, pos.col);
            walk_block(body, out);
        }
        Stmt::LoopRange {
            from,
            to,
            body,
            pos,
            ..
        } => {
            walk_expr(from, out, pos.line, pos.col);
            walk_expr(to, out, pos.line, pos.col);
            walk_block(body, out);
        }
        Stmt::LoopIn { seq, body, pos, .. } => {
            walk_expr(seq, out, pos.line, pos.col);
            walk_block(body, out);
        }
    }
}

fn walk_place(place: &Place, out: &mut Vec<Lint>, line: usize, col: usize) {
    if let Place::Index(base, idx) = place {
        walk_place(base, out, line, col);
        walk_expr(idx, out, line, col);
    }
}

fn const_key(e: &Expr) -> Option<String> {
    match e {
        Expr::Str(parts) => {
            let mut s = String::new();
            for p in parts {
                match p {
                    StrPartE::Lit(t) => s.push_str(t),
                    StrPartE::Slot(_) => return None,
                }
            }
            Some(s)
        }
        _ => None,
    }
}

fn is_float_lit(e: &Expr) -> bool {
    match e {
        Expr::Float(_) => true,
        Expr::UnaryNeg(inner) => matches!(inner.as_ref(), Expr::Float(_)),
        _ => false,
    }
}

fn walk_expr(e: &Expr, out: &mut Vec<Lint>, line: usize, col: usize) {
    match e {
        Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Null | Expr::Ident(_) => {}
        Expr::Str(parts) => {
            for p in parts {
                if let StrPartE::Slot(inner) = p {
                    walk_expr(inner, out, line, col);
                }
            }
        }
        Expr::ArrayLit(items, _) => {
            for it in items {
                walk_expr(it, out, line, col);
            }
        }
        Expr::DictLit(pairs, dict_line) => {
            let mut seen = std::collections::BTreeSet::new();
            let mut dup_reported = false;
            for (k, _) in pairs {
                if let Some(ks) = const_key(k) {
                    if !seen.insert(ks.clone()) && !dup_reported {
                        out.push(Lint {
                            line: *dict_line,
                            col: None,
                            end_line: None,
                            end_col: None,
                            code: DUPLICATE_KEY,
                            msg: format!("字典字面量键「{}」重复（后者覆盖前者）", ks),
                            notes: vec![],
                            suggestion: None,
                        });
                        dup_reported = true;
                    }
                }
            }
            for (k, v) in pairs {
                walk_expr(k, out, line, col);
                walk_expr(v, out, line, col);
            }
        }
        Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => walk_expr(x, out, line, col),
        Expr::Binary(_, a, b) => {
            walk_expr(a, out, line, col);
            walk_expr(b, out, line, col);
        }
        Expr::Compare { first, chain } => {
            let mut prev: &Expr = first;
            let mut float_eq = false;
            for (op, rhs) in chain {
                if matches!(op, CmpOp::Eq | CmpOp::Ne)
                    && (is_float_lit(prev) || is_float_lit(rhs))
                {
                    float_eq = true;
                }
                prev = rhs;
            }
            if float_eq {
                out.push(Lint {
                    line,
                    col: Some(col),
                    end_line: None,
                    end_col: None,
                    code: FLOAT_EQUALITY,
                    msg: "浮点字面量用 ==／!= 判等不可靠；考虑容差或 库/十进制".to_string(),
                    notes: vec![],
                    suggestion: None,
                });
            }
            walk_expr(first, out, line, col);
            for (_, rhs) in chain {
                walk_expr(rhs, out, line, col);
            }
        }
        Expr::Call(f, args, _) => {
            walk_expr(f, out, line, col);
            for a in args {
                walk_expr(a, out, line, col);
            }
        }
        Expr::Index(a, b, _) => {
            walk_expr(a, out, line, col);
            walk_expr(b, out, line, col);
        }
        Expr::FnLit(params, body, fline) => {
            check_unused_function(params, body, *fline, col, out);
            for prm in params {
                if let Some(d) = &prm.default {
                    walk_expr(d, out, line, col);
                }
            }
            walk_block(body, out);
        }
    }
}

/// D 弧 P3 续作第 3 批（之二十一）：词法作用域未使用分析（`unused-binding` /
/// `unused-param`）。取代之九／之二十的「全函数名字并集」保守集：
/// - **词法作用域树**：函数帧（形参＋函数体同域，D010）／如果臂／当体／循环体
///   （含循环变量）／尝试体／接住体（含捕获绑定）各为一层子域；
/// - **声明点生效**（与运行时 `Scope::define` 同序）：`名 x = e` 先求 `e`
///   再绑定 `x`，声明前的同名引用归外层；`循环`起止、`于`序列在外层求值；
///   缺省参数在帧内按前参已绑的顺序求值（D016/D101）；
/// - **遮蔽**：内层同名绑定只遮蔽本域后续引用，外层同名绑定不再被这次引用「顺带」救活；
/// - **闭包捕获**：嵌套 `函数`／`函数(…)` 体内引用跨过函数边界后按「整域任意
///   声明点」归因（环境字典共享，写在后的外层变量在调用时同样可见）；
/// - **只读才算使用**（TS `noUnusedLocals`／ESLint `no-unused-vars` 同判）：
///   `x = e` 的写目标不救活 `x`；复合赋值 `x += e` 由解析器降为
///   `x = x + e` 含读取故计使用；`x[i] = e` 读容器 `x` 计使用；
/// - `_` 前缀一律豁免（Rust／TS／ESLint 同判）；块内 `函数` 名块级提升
///   （D070/D075）以隐藏声明占位，避免同名引用误归外层变量。
///
/// 顶层脚本绑定不在此分析（入口／导出面，非局部作用域；记债）。
#[derive(Clone, Copy, PartialEq)]
enum DeclKind {
    Param,
    Local,
    Catch,
}

struct Decl {
    name: String,
    line: usize,
    col: usize,
    kind: DeclKind,
    /// 在本域内自第几条语句起生效（0＝入口即可见：形参／循环变量／捕获绑定／
    /// 块级提升函数；`名` 在第 i 条语句＝i+1，使本句右值看不到它）。
    activation: usize,
    used: bool,
    report: bool,
}

struct Scope {
    parent: Option<usize>,
    /// 创建本子域时父域正执行到第几条语句（子域内引用回查父域时用）。
    parent_pos: usize,
    /// 最近的函数边界域（跨过它后按闭包捕获免声明点检查）。
    fn_owner: usize,
    decls: Vec<usize>,
}

struct Unused {
    scopes: Vec<Scope>,
    decls: Vec<Decl>,
    /// 当前遍历层是否把声明计入报告（根函数 true；嵌套函数体 false）。
    reporting: bool,
}

impl Unused {
    fn new() -> Self {
        // 0 号哑域：根函数帧的父（无声明）。
        Unused {
            scopes: vec![Scope {
                parent: None,
                parent_pos: 0,
                fn_owner: 0,
                decls: vec![],
            }],
            decls: vec![],
            reporting: false,
        }
    }

    fn child(&mut self, parent: usize, parent_pos: usize) -> usize {
        let fn_owner = self.scopes[parent].fn_owner;
        self.scopes.push(Scope {
            parent: Some(parent),
            parent_pos,
            fn_owner,
            decls: vec![],
        });
        self.scopes.len() - 1
    }

    fn fn_child(&mut self, parent: usize, parent_pos: usize) -> usize {
        let id = self.scopes.len();
        self.scopes.push(Scope {
            parent: Some(parent),
            parent_pos,
            fn_owner: id,
            decls: vec![],
        });
        id
    }

    fn declare(
        &mut self,
        scope: usize,
        name: &str,
        line: usize,
        col: usize,
        kind: DeclKind,
        activation: usize,
    ) {
        if name.starts_with('_') {
            return;
        }
        let report = self.reporting;
        let id = self.decls.len();
        self.decls.push(Decl {
            name: name.to_string(),
            line,
            col,
            kind,
            activation,
            used: false,
            report,
        });
        self.scopes[scope].decls.push(id);
    }

    fn hide(&mut self, scope: usize, name: &str) {
        let id = self.decls.len();
        self.decls.push(Decl {
            name: name.to_string(),
            line: 0,
            col: 0,
            kind: DeclKind::Local,
            activation: 0,
            used: true,
            report: false,
        });
        self.scopes[scope].decls.push(id);
    }

    /// 预扫一域的直接声明：`名`（activation＝i+1）与块级提升 `函数` 名（0，隐藏）。
    fn predeclare(&mut self, stmts: &[Stmt], scope: usize) {
        for (i, s) in stmts.iter().enumerate() {
            match s {
                Stmt::Let(n, _, p) => {
                    self.declare(scope, n, p.line, p.col, DeclKind::Local, i + 1);
                }
                Stmt::FnDef { name, .. } => self.hide(scope, name),
                _ => {}
            }
        }
    }

    /// 读取使用：从当前域向外找首个「此刻可见」的同名声明。
    /// `pos` 为当前域正执行到的语句序号；跨出最近函数边界后按闭包捕获
    /// 忽略 activation（外层写在后的变量在闭包调用时同样可见）。
    fn use_name(&mut self, scope: usize, pos: usize, name: &str) {
        if name.starts_with('_') {
            return;
        }
        let inner_fn = self.scopes[scope].fn_owner;
        let mut s = scope;
        let mut p = pos;
        let mut crossed = false;
        loop {
            let hit = self.scopes[s].decls.iter().rev().find(|&&i| {
                self.decls[i].name == name && (crossed || self.decls[i].activation <= p)
            });
            if let Some(&id) = hit {
                self.decls[id].used = true;
                return;
            }
            if s == inner_fn {
                crossed = true;
            }
            match self.scopes[s].parent {
                Some(par) => {
                    p = self.scopes[s].parent_pos;
                    s = par;
                }
                None => return,
            }
        }
    }

    fn visit_stmts(&mut self, stmts: &[Stmt], scope: usize) {
        for (i, s) in stmts.iter().enumerate() {
            self.visit_stmt(s, scope, i);
        }
    }

    fn visit_stmt(&mut self, s: &Stmt, scope: usize, pos: usize) {
        match s {
            Stmt::Print(e, _)
            | Stmt::ErrThrow(e, _)
            | Stmt::Result(e, _)
            | Stmt::ExprStmt(e, _) => self.visit_expr(e, scope, pos),
            Stmt::Let(_, e, _) => self.visit_expr(e, scope, pos),
            // 写目标不计使用（只写未读＝未使用）；复合赋值已降为含读取的 Binary。
            Stmt::Assign(_, e, _) => self.visit_expr(e, scope, pos),
            Stmt::AssignIdx { place, value, .. } => {
                self.visit_place(place, scope, pos);
                self.visit_expr(value, scope, pos);
            }
            Stmt::Try {
                body,
                err_var,
                code_var,
                handler,
                pos: tp,
            } => {
                let b = self.child(scope, pos);
                self.predeclare(body, b);
                self.visit_stmts(body, b);
                let h = self.child(scope, pos);
                self.declare(h, err_var, tp.line, 0, DeclKind::Catch, 0);
                if let Some(cv) = code_var {
                    self.declare(h, cv, tp.line, 0, DeclKind::Catch, 0);
                }
                self.predeclare(handler, h);
                self.visit_stmts(handler, h);
            }
            Stmt::FnDef {
                params,
                body,
                pos: fp,
                ..
            } => self.visit_fn(params, body, scope, pos, false, fp.line, fp.col),
            Stmt::Break(_) | Stmt::Continue(_) => {}
            Stmt::If { arms, els, .. } => {
                for (cond, body) in arms {
                    self.visit_expr(cond, scope, pos);
                    let b = self.child(scope, pos);
                    self.predeclare(body, b);
                    self.visit_stmts(body, b);
                }
                if let Some(els) = els {
                    let b = self.child(scope, pos);
                    self.predeclare(els, b);
                    self.visit_stmts(els, b);
                }
            }
            Stmt::While { cond, body, .. } => {
                self.visit_expr(cond, scope, pos);
                let b = self.child(scope, pos);
                self.predeclare(body, b);
                self.visit_stmts(body, b);
            }
            Stmt::LoopRange {
                var,
                from,
                to,
                body,
                pos: lp,
            } => {
                self.visit_expr(from, scope, pos);
                self.visit_expr(to, scope, pos);
                let b = self.child(scope, pos);
                self.declare(b, var, lp.line, lp.col, DeclKind::Local, 0);
                self.predeclare(body, b);
                self.visit_stmts(body, b);
            }
            Stmt::LoopIn {
                var,
                seq,
                body,
                pos: lp,
            } => {
                self.visit_expr(seq, scope, pos);
                let b = self.child(scope, pos);
                self.declare(b, var, lp.line, lp.col, DeclKind::Local, 0);
                self.predeclare(body, b);
                self.visit_stmts(body, b);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_fn(
        &mut self,
        params: &[Param],
        body: &[Stmt],
        parent: usize,
        parent_pos: usize,
        report: bool,
        fn_line: usize,
        fn_col: usize,
    ) {
        let saved = self.reporting;
        self.reporting = report;
        let frame = self.fn_child(parent, parent_pos);
        // 形参按序逐个声明：缺省式求值时只有前参已绑定（D016/D101——后参未绑定⇒
        // 名字回落定义域，不得被静态分析当已用）；形参自身也在其缺省式求值后再声明，
        // 故缺省式里的同名自引同样回落外层。体阶段全部形参皆已声明。
        for p in params {
            if let Some(d) = &p.default {
                self.visit_expr(d, frame, 0);
            }
            let pl = if p.pos.line > 0 { p.pos.line } else { fn_line };
            let pc = if p.pos.col > 0 { p.pos.col } else { fn_col };
            self.declare(frame, &p.name, pl, pc, DeclKind::Param, 0);
        }
        self.predeclare(body, frame);
        self.visit_stmts(body, frame);
        self.reporting = saved;
    }

    fn visit_place(&mut self, place: &Place, scope: usize, pos: usize) {
        match place {
            Place::Var(n) => self.use_name(scope, pos, n),
            Place::Index(base, idx) => {
                self.visit_place(base, scope, pos);
                self.visit_expr(idx, scope, pos);
            }
        }
    }

    fn visit_expr(&mut self, e: &Expr, scope: usize, pos: usize) {
        match e {
            Expr::Ident(n) => self.use_name(scope, pos, n),
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Null => {}
            Expr::Str(parts) => {
                for p in parts {
                    if let StrPartE::Slot(inner) = p {
                        self.visit_expr(inner, scope, pos);
                    }
                }
            }
            Expr::ArrayLit(items, _) => {
                for it in items {
                    self.visit_expr(it, scope, pos);
                }
            }
            Expr::DictLit(pairs, _) => {
                for (k, v) in pairs {
                    self.visit_expr(k, scope, pos);
                    self.visit_expr(v, scope, pos);
                }
            }
            Expr::UnaryNeg(x) | Expr::UnaryNot(x) | Expr::BitNot(x) => {
                self.visit_expr(x, scope, pos)
            }
            Expr::Binary(_, a, b) => {
                self.visit_expr(a, scope, pos);
                self.visit_expr(b, scope, pos);
            }
            Expr::Compare { first, chain } => {
                self.visit_expr(first, scope, pos);
                for (_, rhs) in chain {
                    self.visit_expr(rhs, scope, pos);
                }
            }
            Expr::Call(f, args, _) => {
                self.visit_expr(f, scope, pos);
                for a in args {
                    self.visit_expr(a, scope, pos);
                }
            }
            Expr::Index(a, b, _) => {
                self.visit_expr(a, scope, pos);
                self.visit_expr(b, scope, pos);
            }
            Expr::FnLit(params, body, fline) => {
                self.visit_fn(params, body, scope, pos, false, *fline, 1);
            }
        }
    }
}

fn report_unused(u: &Unused, out: &mut Vec<Lint>) {
    let mut dead: Vec<&Decl> = u.decls.iter().filter(|d| d.report && !d.used).collect();
    dead.sort_by_key(|d| (d.line, d.col));
    for d in dead {
        match d.kind {
            DeclKind::Param => {
                let nlen = d.name.chars().count();
                out.push(Lint {
                    line: d.line,
                    col: Some(d.col),
                    end_line: Some(d.line),
                    end_col: Some(d.col + nlen),
                    code: UNUSED_PARAM,
                    msg: format!("未使用的参数「{}」", d.name),
                    notes: vec![],
                    suggestion: Some(Suggestion {
                        replacement: format!("_{}", d.name),
                        applicability: "machine-applicable",
                        span: Some(Span {
                            line: d.line,
                            col: d.col,
                            end_line: d.line,
                            end_col: d.col + nlen,
                        }),
                    }),
                });
            }
            DeclKind::Local | DeclKind::Catch => {
                let is_catch = d.kind == DeclKind::Catch;
                out.push(Lint {
                    line: d.line,
                    col: if is_catch { None } else { Some(d.col) },
                    end_line: None,
                    end_col: None,
                    code: UNUSED_BINDING,
                    msg: if is_catch {
                        format!("未使用的捕获变量「{}」", d.name)
                    } else {
                        format!("未使用的局部变量「{}」", d.name)
                    },
                    notes: vec![],
                    suggestion: Some(Suggestion {
                        replacement: format!("_{}", d.name),
                        applicability: "machine-applicable",
                        span: None,
                    }),
                });
            }
        }
    }
}

/// D 弧 P2／P3-3：函数级未使用分析入口（词法作用域、遮蔽、闭包捕获、只读判使用）。
fn check_unused_function(
    params: &[Param],
    body: &[Stmt],
    line: usize,
    col: usize,
    out: &mut Vec<Lint>,
) {
    let mut u = Unused::new();
    u.visit_fn(params, body, 0, 0, true, line, col);
    report_unused(&u, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_string_escapes_controls_and_keeps_utf8() {
        assert_eq!(json_string("a\"b\\c\n\r\t"), "\"a\\\"b\\\\c\\n\\r\\t\"");
        assert_eq!(json_string("不可达\u{0001}"), "\"不可达\\u0001\"");
        assert_eq!(json_string("「点·点」"), "\"「点·点」\"");
    }

    #[test]
    fn lint_code_table_unique_and_lower_slug() {
        let mut s = std::collections::BTreeSet::new();
        for c in LINT_CODES {
            assert!(
                c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '-'),
                "码非短横线 slug：{c}"
            );
            assert!(s.insert(*c), "码表重复：{c}");
        }
        assert_eq!(LINT_CODES.len(), 10);
    }

    /// 审查修复（2026-12-19 之一）：`write_atomic`——内容替换、同目录无临时件残留、
    /// 只读目标明确失败且原文件不动；Unix 下权限位随目标保留。临时夹具落系统临时目录
    /// （不进仓库跟踪面）。
    #[allow(clippy::permissions_set_readonly_false)] // Windows 专用清只读位（非 Unix 语义）
    #[test]
    fn write_atomic_replaces_and_cleans_up() {
        use std::path::PathBuf;
        let dir: PathBuf = std::env::temp_dir()
            .join(format!("tansnow-write-atomic-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.tsnow");
        let names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            v.sort();
            v
        };
        std::fs::write(&f, "旧内容比新内容长得多得多".as_bytes()).unwrap();
        write_atomic(&f, "新".as_bytes()).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), "新".as_bytes());
        assert_eq!(names(), vec!["a.tsnow".to_string()], "不得留临时件");
        write_atomic(&f, b"").unwrap();
        assert!(std::fs::metadata(&f).unwrap().len() == 0, "空内容也是一次合法替换");
        assert_eq!(names(), vec!["a.tsnow".to_string()], "不得留临时件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
            write_atomic(&f, b"kept").unwrap();
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600,
                "权限位应随目标保留"
            );
        }
        #[cfg(not(unix))]
        write_atomic(&f, b"kept").unwrap();
        // 只读目标：明确失败、内容不动、不留临时件。
        let mut perm = std::fs::metadata(&f).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(&f, perm).unwrap();
        assert!(write_atomic(&f, b"x").is_err());
        assert_eq!(std::fs::read(&f).unwrap(), b"kept");
        assert_eq!(names(), vec!["a.tsnow".to_string()], "失败路径不得留临时件");
        let mut perm = std::fs::metadata(&f).unwrap().permissions();
        perm.set_readonly(false);
        std::fs::set_permissions(&f, perm).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `unreachable-code` 贯通「各分支都已终结」的 `如果` 链：有 `否则` 且每臂块终结
    /// （含嵌套链、`跳出`／`继续`／`错`）时，其后的首句不可达；无 `否则`、有臂落空、
    /// 或链后无语句时不报（曾：只认紧跟在 结果／错／跳出／继续 之后的语句）。
    #[test]
    fn unreachable_after_if_chain_with_all_arms_terminal() {
        let lint_of = |src: &str| -> Vec<(String, usize)> {
            let lexed = crate::lexer::lex_in(src, "t.tsnow").unwrap();
            let stmts = crate::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
            lint_stmts_in_src(&stmts, src)
                .into_iter()
                .filter(|l| l.code == UNREACHABLE_CODE)
                .map(|l| (l.msg.clone(), l.line))
                .collect()
        };
        let both = "函数 f(n) {\n  如果 n { 结果 1 } 否则 { 结果 2 }\n  文本：1\n}\n";
        let got = lint_of(both);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].1, 3, "报在链后首句");
        assert!(got[0].0.contains("如果"), "{}", got[0].0);
        for src in [
            "函数 f(n) {\n  如果 n { 结果 1 } 否则 { 如果 n > 1 { 结果 2 } 否则 { 结果 3 } }\n  文本：1\n}\n",
            "循环 i 从 1 到 3 {\n  如果 i == 2 { 跳出 } 否则 { 继续 }\n  文本：i\n}\n",
            "函数 f(n) {\n  如果 n { 结果 1 } 否则 { 错：【x】 }\n  文本：1\n}\n",
        ] {
            assert_eq!(lint_of(src).len(), 1, "{src}");
        }
        for src in [
            "函数 f(n) {\n  如果 n { 结果 1 }\n  文本：1\n}\n",
            "函数 f(n) {\n  如果 n { } 否则 { 结果 2 }\n  文本：1\n}\n",
            "函数 f(n) {\n  如果 n { 结果 1 } 否则 { 结果 2 }\n}\n",
            "循环 i 从 1 到 3 {\n  如果 i == 2 { 跳出 }\n  文本：i\n}\n",
        ] {
            assert_eq!(lint_of(src).len(), 0, "{src}");
        }
    }

    #[test]
    fn fix_plan_and_apply_safety() {
        let src = "函数 主() {\n    名 孤 = 1\n    名 中文名 = 2\n}\n";
        // 1 基码点列：第 2 行「孤」在 col 7..8；第 3 行「中文名」在 col 7..10。
        let s_gu = Span {
            line: 2,
            col: 7,
            end_line: 2,
            end_col: 8,
        };
        let s_zh = Span {
            line: 3,
            col: 7,
            end_line: 3,
            end_col: 10,
        };
        let suggestions = [
            Suggestion {
                replacement: "_中文名".to_string(),
                applicability: "machine-applicable",
                span: Some(s_zh.clone()),
            },
            Suggestion {
                replacement: "_孤".to_string(),
                applicability: "machine-applicable",
                span: Some(s_gu.clone()),
            },
            Suggestion {
                replacement: "x".to_string(),
                applicability: "maybe-incorrect",
                span: Some(s_gu.clone()),
            },
            Suggestion {
                replacement: String::new(),
                applicability: "machine-applicable",
                span: Some(s_gu.clone()),
            },
            Suggestion {
                replacement: "z".to_string(),
                applicability: "machine-applicable",
                span: None,
            },
            Suggestion {
                replacement: "_重复".to_string(),
                applicability: "machine-applicable",
                span: Some(s_gu.clone()),
            },
            Suggestion {
                replacement: "_重叠".to_string(),
                applicability: "machine-applicable",
                span: Some(Span {
                    line: 2,
                    col: 7,
                    end_line: 2,
                    end_col: 9,
                }),
            },
        ];
        let edits = plan_fixes_from_suggestions(suggestions.iter());
        assert_eq!(edits.len(), 2, "只留两条不重叠安全编辑：{edits:?}");
        assert_eq!(edits[0].span, s_gu);
        assert_eq!(edits[0].replacement, "_孤");
        assert_eq!(edits[1].span, s_zh);
        assert_eq!(edits[1].replacement, "_中文名");

        let out = apply_fix_edits(src, &edits).unwrap();
        assert_eq!(
            out,
            "函数 主() {\n    名 _孤 = 1\n    名 _中文名 = 2\n}\n",
            "多字节码点列按字节精确替换"
        );
        assert_eq!(apply_fix_edits(src, &[]).unwrap(), src);

        let lints = vec![Lint {
            line: 2,
            col: Some(7),
            end_line: Some(2),
            end_col: Some(8),
            code: UNUSED_BINDING,
            msg: "未使用的局部变量「孤」".to_string(),
            notes: vec![],
            suggestion: Some(Suggestion {
                replacement: "_孤".to_string(),
                applicability: "machine-applicable",
                span: Some(s_gu.clone()),
            }),
        }];
        assert_eq!(safe_fix_edits(&lints).len(), 1);

        let bad = vec![FixEdit {
            span: Span {
                line: 99,
                col: 1,
                end_line: 99,
                end_col: 2,
            },
            replacement: "x".to_string(),
        }];
        assert!(apply_fix_edits(src, &bad).is_err(), "越界跨度应拒绝");
        let overlap = vec![
            FixEdit {
                span: s_gu.clone(),
                replacement: "a".to_string(),
            },
            FixEdit {
                span: s_gu,
                replacement: "b".to_string(),
            },
        ];
        assert!(apply_fix_edits(src, &overlap).is_err(), "重叠编辑应拒绝");
    }

    fn lints_of(src: &str) -> Vec<Lint> {
        let lx = crate::lexer::lex_in(src, "lint_suppress.tsnow").unwrap();
        let st = crate::parser::parse_with(&lx.toks, &lx.lines, &lx.cols, true).unwrap();
        lint_stmts_in_src_with_warnings(&st, src, &[])
    }

    #[test]
    fn lint_suppress_directives_scopes_and_bilingual() {
        let src = "函数 算(未用参) { 注释：忽略诊断(unused-param)\n  名 留 = 1 注释：忽略诊断(unused-binding)\n  注释：忽略下一行诊断(unused-binding)\n  名 甲 = 1\n  名 乙 = 2\n  注释：忽略诊断起(unused-binding)\n  名 丙 = 1\n  名 丁 = 2\n  注释：忽略诊断止(unused-binding)\n  名 戊 = 3\n  结果 0\n}\n函数 e(未用参) { comment: nolint(unused-param)\n  名 子 = 1 注释：忽略诊断（unused-binding）：故意保留\n  结果 0\n}\n";
        let lints = lints_of(src);
        let unused: Vec<(usize, &str)> = lints
            .iter()
            .filter(|l| l.code == UNUSED_BINDING || l.code == UNUSED_PARAM)
            .map(|l| (l.line, l.code))
            .collect();
        assert_eq!(unused.len(), 2, "只应剩 2 条未抑制告警：{unused:?}");
        let lines: Vec<usize> = unused.iter().map(|(ln, _)| *ln).collect();
        assert_eq!(lines, vec![5, 10], "剩乙(line5)／戊(line10)：{unused:?}");
        // 第 14 行「子」由同行的全角括号码表指令抑制；第 13 行 e 的未用参由英文指令抑制。
        assert!(lints.iter().all(|l| l.line != 14 && l.line != 13), "{lints:?}");
    }

    #[test]
    fn lint_suppress_directives_invalid_and_string_safe() {
        let src = "函数 f() {\n  文本：【{1} 注释：忽略下一行诊断(unused-binding)】\n  名 甲 = 1\n  注释：忽略诊断(nope)\n  名 乙 = 1\n  注释：忽略诊断()\n  名 丙 = 1\n  注释：忽略诊断(unused-binding\n  名 丁 = 1\n  注释：忽略诊断起(unused-binding)\n  名 戊 = 1\n  注释：忽略诊断止(unused-param)\n  名 己 = 1\n  名 庚 = 1 文本：【注释：忽略诊断(unused-binding)】注释：忽略诊断(unused-binding)\n}\n";
        let lints = lints_of(src);
        let lines: Vec<usize> = lints
            .iter()
            .filter(|l| l.code == UNUSED_BINDING)
            .map(|l| l.line)
            .collect();
        // 甲(3)/乙(5)/丙(7)/丁(9)/戊(11)/己(13) 均不被无效/错配/字符串内指令抑制；
        // 庚(14) 位于壳之后真正注释指令所在行，应被抑制。
        assert_eq!(lines, vec![3, 5, 7, 9, 11, 13], "失效指令与壳内文本不得抑制：{lints:?}");
    }
}
