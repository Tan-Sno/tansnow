use crate::errcode;

#[derive(Debug, Clone)]
pub struct Diag {
    pub line: usize,
    /// D203：行内码点列（1 起；数据面单位＝码点——rustc CharPos/LSP utf-32 同派，
    /// 列不随宽度表版本漂移——3.x 格式化器前置）。None＝运行时面/未供列。
    pub col: Option<usize>,
    pub kind: &'static str,
    pub msg: String,
    /// D107：稳定错误码（封闭文字 slug 集——errcode 单一事实源）。
    /// 码与文案分离（D050/D080）：码经 接住 (e, 码) 消费；未捕获不打印（D108b 裁定）。
    pub code: &'static str,
    /// D208：调用栈（内→外全帧——die 帧行＝die 行；调用方帧行＝调用位行；主帧行＝
    /// 顶层现行语句）。呈现面专用（render 尾附 调用栈 块——Zig error return trace
    /// 同位）；Display/接住 零染（e＝消息文字，D093 冻结面）。编译面恒空。
    pub trace: Vec<(String, usize)>,
    /// D212：语句跨止列（码点列 1 起、止列不含）——per-op 锚流 caret 面载荷。
    /// Some(col)+Some(col_end)＝语句跨度 caret（止列由下一锚推出——PEP 657 同款
    /// 省法）；col_end None＝旧行为（col 单值锚形/整行跨度）。编译面恒 None
    /// （D203 锚形零扰动）。数据面字段——接住 零染（e＝消息文字 D093）。
    pub col_end: Option<usize>,
}

/// D390 诊断码契约：词法/语法阶段的稳定 slug——CLI `--诊断=json` NDJSON 与
/// LSP `publishDiagnostics` 共用（避免同一诊断两套码名：`lex-error`/`syntax-error`）。
pub const CODE_LEX_WARNING: &str = "lex-warning";
pub const CODE_LEX_ERROR: &str = "lex-error";
pub const CODE_SYNTAX_ERROR: &str = "syntax-error";

impl Diag {
    pub fn new(line: usize, kind: &'static str, msg: impl Into<String>) -> Diag {
        let msg = msg.into();
        let code = match kind {
            "词法" => errcode::LEX,
            "语法" => errcode::PARSE,
            _ => errcode::classify(&msg),
        };
        Diag {
            line,
            col: None,
            col_end: None,
            kind,
            msg,
            code,
            trace: Vec::new(),
        }
    }
    pub fn lex(line: usize, msg: impl Into<String>) -> Diag {
        Self::new(line, "词法", msg)
    }
    pub fn parse(line: usize, msg: impl Into<String>) -> Diag {
        Self::new(line, "语法", msg)
    }
    pub fn run(line: usize, msg: impl Into<String>) -> Diag {
        Self::new(line, "运行时", msg)
    }
    /// D203：供列构造器——链尾 `.at(列)` 即成，原构造点零形变。
    pub fn at(mut self, col: usize) -> Diag {
        self.col = Some(col);
        self
    }
/// D107：显式定码构造（用户 `错：` → 自定 等——不经 classify）
    pub fn with_code(line: usize, msg: impl Into<String>, code: &'static str) -> Diag {
        Diag {
            line,
            col: None,
            col_end: None,
            kind: "运行时",
            msg: msg.into(),
            code,
            trace: Vec::new(),
        }
    }
}

impl std::fmt::Display for Diag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}错误：{}（第 {} 行）", self.kind, self.msg, self.line)
    }
}

impl Diag {
    /// D203 呈现面：编译期诊断的 caret 块（CLI 编译失败打印专用）。
    /// 表头＝Display 原样（旧钉全绿——数据面/呈现面分离）；其下两行：
    ///   {行号} | {源行——tab 替换为 4 空格}
    ///   {空位} | {前缀空格×前宽}{caret×锚宽}
    /// 宽度律＝crate::width（UAX #11 子集，与 排版.显示宽/自举/宽表 同源同判；
    /// tab 计 4——替换后渲染行自洽，rustc 同判）。caret 宽＝锚字符显示宽
    /// （全角锚＝`^^`；组合记号锚＝1——caret 指向其基字符位）。
    /// gutter 分隔符用 ASCII `|`（U+2502 属 Ambiguous 宽度族——CJK 终端双列，
    /// rustc 同判）。
    /// D207 运行面补完：col 缺失（运行时诊断）→
    /// **整行语句跨度 caret**（PEP 657 词汇——跨度全 `^`；行首缩进不标，
    /// 前缀空格由 gutter 行承担；尾部空白不入跨；tab 跨度按替换后宽计 4）。
    /// D212 per-op 锚流：col＋col_end 双 Some → **语句跨度 caret**（起列=锚
    /// 起位、止列由下一锚推出——同行取下锚列、异行取行尾；跨度内尾空白不入
    /// 跨——D207 同法）。编译面锚 caret（col 单值形）零扰动。
    pub fn render(&self, src: &str) -> String {
        let head = self.to_string();
        let line_text = match src.split('\n').nth(self.line.saturating_sub(1)) {
            Some(t) => t,
            None => return head,
        };
        let chars: Vec<char> = line_text.chars().collect();
        let mut rendered = String::with_capacity(line_text.len() + 16);
        for &c in &chars {
            if c == '\t' {
                rendered.push_str("    ");
            } else {
                rendered.push(c);
            }
        }
        let (prefix_w, caret_w) = match (self.col, self.col_end) {
            // D212：语句跨度模式（per-op 锚流）——[起列, 止列) 码点跨；跨度内
            // 尾空白不入跨；全空白/越界退化→整行跨度兜底（诊断面绝不空转）
            (Some(sc), Some(ec)) if sc >= 1 && ec > sc => {
                let s = (sc - 1).min(chars.len());
                let e = (ec - 1).min(chars.len());
                let mut tail = e;
                while tail > s && matches!(chars[tail - 1], ' ' | '\t' | '\r') {
                    tail -= 1;
                }
                if tail > s {
                    let pw: usize =
                        chars[..s].iter().map(|&w| crate::width::char_width(w)).sum();
                    let sw: usize = chars[s..tail]
                        .iter()
                        .map(|&w| crate::width::char_width(w))
                        .sum();
                    (pw, sw.max(1))
                } else {
                    match whole_line_span(&chars) {
                        Some(v) => v,
                        None => return head,
                    }
                }
            }
            // D212 运行面兜底：有起列无止列（语句为块末/树面 Ctrl 逃逸形——下一
            // 锚缺位）→ 跨到行尾（尾空白不入跨——D207 同法）；编译面（词法/语法）
            // 不走此臂——锚形 caret 零扰动（D203 钉全保）
            (Some(sc), None) if sc >= 1 && self.kind == "运行时" => {
                let s = (sc - 1).min(chars.len());
                let mut tail = chars.len();
                while tail > s && matches!(chars[tail - 1], ' ' | '\t' | '\r') {
                    tail -= 1;
                }
                if tail > s {
                    let pw: usize =
                        chars[..s].iter().map(|&w| crate::width::char_width(w)).sum();
                    let sw: usize = chars[s..tail]
                        .iter()
                        .map(|&w| crate::width::char_width(w))
                        .sum();
                    (pw, sw.max(1))
                } else {
                    match whole_line_span(&chars) {
                        Some(v) => v,
                        None => return head,
                    }
                }
            }
            (Some(c), _) if c >= 1 => {
                let col = c.min(chars.len() + 1); // 行尾悬置锚
                // 前缀宽：col-1 之前各字符显示宽和（tab=4 与替换后宽度一致——自洽）
                let prefix_w: usize =
                    chars[..col - 1].iter().map(|&c| crate::width::char_width(c)).sum();
                let anchor_w = chars
                    .get(col - 1)
                    .map(|&c| crate::width::char_width(c))
                    .unwrap_or(1)
                    .max(1);
                (prefix_w, anchor_w)
            }
            _ => match whole_line_span(&chars) {
                Some(v) => v,
                None => return head,
            },
        };
        let ln = self.line.to_string();
        let blank = " ".repeat(ln.len());
        let mut out = format!(
            "{}\n  {} | {}\n  {} | {}{}",
            head,
            ln,
            rendered,
            blank,
            " ".repeat(prefix_w),
            "^".repeat(caret_w),
        );
        // D208 调用栈块（呈现面）：内→外全帧；cap 16 帧＋总数省略行
        //（Python traceback 重复缩略词汇——递归正形）
        if !self.trace.is_empty() {
            out.push_str("\n调用栈（内→外）：");
            for (i, (name, tl)) in self.trace.iter().enumerate() {
                if i == 16 {
                    out.push_str(&format!("\n  …（共 {} 帧）", self.trace.len()));
                    break;
                }
                out.push_str(&format!("\n  于 {} 第 {} 行", name, tl));
            }
        }
        out
    }
}

pub type Res<T> = Result<T, Diag>;

/// D207 整行跨度宽算（lead 让过行首空白、尾空白不入跨——D212 提取共用）；
/// 空行/全空白 → None（仅表头，无 caret 行）。
fn whole_line_span(chars: &[char]) -> Option<(usize, usize)> {
    let lead = chars
        .iter()
        .position(|c| !matches!(*c, ' ' | '\t' | '\r'))
        .unwrap_or(chars.len());
    let end = chars
        .iter()
        .rposition(|c| !matches!(*c, ' ' | '\t' | '\r'))
        .map(|i| i + 1)
        .unwrap_or(lead);
    if end <= lead {
        return None;
    }
    let lead_w: usize = chars[..lead].iter().map(|&c| crate::width::char_width(c)).sum();
    let span_w: usize = chars[lead..end]
        .iter()
        .map(|&c| crate::width::char_width(c))
        .sum();
    Some((lead_w, span_w))
}
