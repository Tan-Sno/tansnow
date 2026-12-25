//! D135 LSP 最小面：stdio JSON-RPC 服务器——诊断推送（--check 地基上盖）。
//!
//! 规范依据（LSP 3.17——引证三栏见档案 §八）：
//! - 框架＝`Content-Length: <字节长>\r\n`（可多个头）+ `\r\n\r\n` + UTF-8 正文；
//! - 三态机：未初始化（请求 -32002、通知除 exit 外丢弃）→ 已初始化 →
//!   已关停（请求 -32600、仅 exit 可行）；exit 出口＝先 shutdown 0 否则 1；
//! - `positionEncoding` 协商（3.17 起，D216）：客户端列表含 `utf-8` 则用 utf-8
//!   （列号＝行内字节偏移，零换算）；否则按规范强制后备 **utf-16**（JSON 边界
//!   换算 utf-8 字节↔utf-16 码元——内部数据面恒单一面）；
//! - `textDocumentSync`＝增量（`change: 2`，D225）——didChange 按「from the
//!   current state of the document, one after the other」顺序应用；range 缺省＝
//!   全文替换（向后兼容全量形）；越界按规范钳制（「greater than the line length
//!   it defaults back to the line length」）。
//!   增量同步的补丁合并复杂度全免（糟粕裁弃——v1 精华）；
//! - 诊断＝`textDocument/publishDiagnostics` 服务端推送：词法/语法错
//!   severity 1、警告 severity 2；**code＝D107 稳定 slug**（码与文案分离
//!   在编辑器面的兑现——编辑器可按码过滤/着色）；didClose 推空数组清屏。
//!   D 弧 P3：lint 诊断可带 `data`（quickfix 建议）；P3 续作则按客户端
//!   `textDocument.publishDiagnostics` 能力协商发 `relatedInformation`
//!   （LSP 3.17 `DiagnosticRelatedInformation`）与 `tags`
//!   （`DiagnosticTag.Unnecessary=1`，unused-*／unreachable-code）——
//!   客户端未声明即不发这些扩展字段。
//!
//! 已供：诊断推送／补全／悬停／跳转／语义高亮／签名帮助／文档大纲／折叠／
//! 重命名（D135–D191）／增量同步（D225）／代码操作 quickfix＋安全
//! `source.fixAll`（P3 起，context.only 层级过滤）／inlay hints 参数名（P3
//! 续作，`textDocument/inlayHint`）／全文件格式化（Go 取经批，
//! `textDocument/formatting` 经 `示例/规范.tsnow` 单源执行；语法错拒改）。
//! 未知请求 -32601；未知通知静默丢（规范允许）。
//!
//! 零依赖：JSON 读端为手写最小解析器（对象/数组/串/数/真假/空——串转义
//! 含 \uXXXX 代理对合成）；写端手工拼串（转义与读端对称）。
//! 行号换算：LSP 0 基，`Diag.line` 1 基——减一后按行钳位；区间＝整行
//! （无列号诊断的最小诚实形——词法诊断现无列，1.x 随 Diag 增列再细化）。

use crate::{lexer, parser};
use std::collections::HashMap;
use std::io::Read;

/// 服务器状态（三态——规范生命周期）
#[derive(PartialEq, Clone, Copy)]
enum St {
    PreInit,
    Ready,
    Shutdown,
}

pub struct Server {
    docs: HashMap<String, (String, Option<i64>)>,
    st: St,
    /// D216：位置编码（initialize 协商；缺省 utf-16——LSP 3.17 强制编码）
    enc: Enc,
    /// D 弧 P3-2：客户端 `textDocument.publishDiagnostics.relatedInformation` 能力
    /// （LSP 3.17：仅当客户端声明接受才发 `relatedInformation`；缺省不发）
    rel_info: bool,
    /// D 弧 P3-2：客户端 `textDocument.publishDiagnostics.tagSupport.valueSet` 含
    /// `DiagnosticTag.Unnecessary(1)` 才发 `tags:[1]`（缺省不发）
    tags: bool,
    /// 审查修复：最近一次已向客户端 `window/showMessage` 报过的无效 lint 配置错误；
    /// 同错去重不重复弹窗；配置恢复（discover Ok）清空，再次损坏会重新报。
    config_err_shown: Option<String>,
    /// 审查修复：格式化超时提示已报过（同态去重；任一次成功格式清态）。
    format_timeout_shown: bool,
}

/// D 弧 P3-2：从 initialize 参数读 publishDiagnostics 客户端能力（缺省皆 false）。
fn diag_caps_from_init(params: &json::Json) -> (bool, bool) {
    let pd = params
        .get("capabilities")
        .and_then(|c| c.get("textDocument"))
        .and_then(|t| t.get("publishDiagnostics"));
    let rel = matches!(
        pd.and_then(|p| p.get("relatedInformation")),
        Some(json::Json::Bool(true))
    );
    let tag = matches!(
        pd.and_then(|p| p.get("tagSupport"))
            .and_then(|t| t.get("valueSet")),
        Some(json::Json::Arr(a)) if a.iter().any(|x| json::as_i64(x) == Some(1))
    );
    (rel, tag)
}

/// D216：位置编码协商（LSP 3.17 `general.positionEncodings` verbatim：
/// 「The server can pick one of the encodings offered by the client」；
/// 「the only mandatory encoding is UTF-16」；「If omitted it defaults to
/// ['utf-16']」）。内部数据面**恒 utf-8 字节**（D203 单一面），仅在此边界
/// 换算——不引入第二套内部列号（双列号＝漂移源）。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Enc {
    U8,
    U16,
}

fn enc_from_init(params: &json::Json) -> Enc {
    let list = params
        .get("capabilities")
        .and_then(|c| c.get("general"))
        .and_then(|g| g.get("positionEncodings"));
    if let Some(json::Json::Arr(a)) = list {
        for x in a {
            if let json::Json::Str(s) = x {
                if s.as_str() == "utf-8" {
                    return Enc::U8;
                }
            }
        }
    }
    Enc::U16
}

fn enc_name(e: Enc) -> &'static str {
    match e {
        Enc::U8 => "utf-8",
        Enc::U16 => "utf-16",
    }
}

/// 内部字节列 → 协商编码列（越界钳制、非边界回退到字符边界）
fn enc_col(e: Enc, line: &str, byte: usize) -> usize {
    match e {
        Enc::U8 => byte.min(line.len()),
        Enc::U16 => {
            let mut b = byte.min(line.len());
            while b > 0 && !line.is_char_boundary(b) {
                b -= 1;
            }
            line[..b].encode_utf16().count()
        }
    }
}

/// 1 基码点列（数据面）→ 字节列（考虑行内字符；越界钳制到行尾）。
fn cp_col_to_byte(line: &str, cp: usize) -> usize {
    let idx = cp.saturating_sub(1);
    line.char_indices().nth(idx).map(|(b, _)| b).unwrap_or(line.len())
}

/// 1 基码点列 → 协商编码列（LSP range/data 用）。
fn cp_col_to_enc(e: Enc, line: &str, cp: usize) -> usize {
    enc_col(e, line, cp_col_to_byte(line, cp))
}

/// 协商编码列 → 内部字节列
fn byte_col(e: Enc, line: &str, ch: usize) -> usize {
    match e {
        Enc::U8 => ch.min(line.len()),
        Enc::U16 => {
            let mut u = 0usize;
            for (b, c) in line.char_indices() {
                if u >= ch {
                    return b;
                }
                u += c.len_utf16();
            }
            line.len()
        }
    }
}

/// D225：文档级位置 → 字节偏移（行 0 基；列按协商编码走 byte_col）。规范钳制：
/// 「If the character value is greater than the line length it defaults back to
/// the line length」（byte_col 内已钳）——行号超出文档行数则钳到文末。
fn doc_offset(doc: &str, enc: Enc, line: u64, character: u64) -> usize {
    let mut start = 0usize;
    for (idx, l) in doc.split('\n').enumerate() {
        if idx as u64 == line {
            return start + byte_col(enc, l, character as usize);
        }
        start += l.len() + 1; // 含换行
    }
    doc.len()
}

/// D225：range 顶点取值（缺省/类型错 → 0——非法位置按文档起点钳制，不崩）
fn range_pos(r: &json::Json, key: &str) -> (u64, u64) {
    let p = r.get(key);
    (
        p.and_then(|x| x.get("line")).and_then(json::as_i64).unwrap_or(0).max(0) as u64,
        p.and_then(|x| x.get("character"))
            .and_then(json::as_i64)
            .unwrap_or(0)
            .max(0) as u64,
    )
}

struct DiagOut {
    line: usize,
    msg: String,
    code: &'static str,
    severity: i32,
    suggestion: Option<crate::lint::Suggestion>,
    /// D 弧 P3-2：lint 相关位置（UNREACHABLE_CODE 的终止语句等）——LSP 3.17
    /// `Diagnostic.relatedInformation`（客户端声明 relatedInformation 才发）。
    notes: Vec<crate::lint::Note>,
    /// D 弧 P3-2：诊断标签（LSP 3.17 `DiagnosticTag`；1=Unnecessary）——仅 lint 产，
    /// 客户端 tagSupport.valueSet 含 1 才发。
    tags: Vec<i32>,
}

/// D 弧 P3-2：lint 码 → LSP `DiagnosticTag`。unused-* 与 unreachable-code 属
/// 「未使用/到不了的代码」（规范：客户端可淡化显示而非错误波浪线）；其余不标。
fn lint_tags(code: &str) -> Vec<i32> {
    match code {
        crate::lint::UNUSED_BINDING
        | crate::lint::UNUSED_PARAM
        | crate::lint::UNREACHABLE_CODE => vec![1],
        _ => vec![],
    }
}

/// 服务器主循环：退出码（先 shutdown 0 否则 1——规范 exit 语义）
pub fn serve<R: Read, W: std::io::Write>(mut r: R, mut w: W) -> i32 {
    let mut sv = Server {
        docs: HashMap::new(),
        st: St::PreInit,
        enc: Enc::U16,
        rel_info: false,
        tags: false,
        config_err_shown: None,
        format_timeout_shown: false,
    };
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let body = match read_frame_raw(&mut r, &mut buf) {
            RawFrame::Body(b) => b,
            RawFrame::InvalidUtf8 => {
                eprintln!("lsp：帧正文不是合法 UTF-8，按 JSON-RPC ParseError 响应并继续");
                send_err(&mut w, &json::Json::Null, -32700, "ParseError：帧正文不是合法 UTF-8");
                continue;
            }
            RawFrame::Closed => break,
        };
        // D385：解析也入每帧防护——从前在 catch_unwind 之外，残帧炸在读端即倒服务器
        // （读端现有深度上限与越界检查，本层兜底不倒）。畸形 JSON 按 JSON-RPC
        // ParseError（-32700，id=null）响应并继续，不再静默丢弃。
        let v = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            json::parse_checked(&body)
        })) {
            Ok(Some(v)) => v,
            Ok(None) | Err(_) => {
                eprintln!("lsp：JSON 解析失败，按 JSON-RPC ParseError 响应并继续");
                send_err(&mut w, &json::Json::Null, -32700, "ParseError：JSON 解析失败");
                continue;
            }
        };
        let method = v.get("method").and_then(json::as_str).unwrap_or("");
        let has_id = v.get("id").is_some();
        let id = v.get("id").cloned().unwrap_or(json::Json::Null);
        let params = v.get("params").cloned().unwrap_or(json::Json::Null);
        if has_id {
            // 每请求防护（D138——rust-analyzer 架构取经：panic 不倒服务器）
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sv.on_request(method, &params, &id, &mut w)
            }));
            match r {
                Ok(Some(code)) => return code,
                Ok(None) => continue,
                Err(_) => {
                    send_err(&mut w, &id, -32603, "InternalError：服务器内部错误");
                    continue;
                }
            }
        } else {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sv.on_notify(method, &params, &mut w)
            }));
            if let Ok(Some(code)) = r {
                return code;
            }
        }
    }
    // EOF 无 exit——按未收到 shutdown 出口 1（规范 exit 语义的 EOF 投影）
    1
}

/// 服务器能力（D197 单一事实源）：initialize 响应与围栏共用本函数。
///
/// 取经（LSP 3.17 规范）：`ServerCapabilities` 是**类型化对象**，缺失属性
/// 即「不支持」；客户端只对已声明能力发请求。故能力声明必须与实现同源——
/// 本函数是唯一来源，`d197_capabilities_declared` 逐项断言，任何新增
/// `textDocument/*` 实现漏登记都会在测试里红。
///
/// 弃粕（D192 教训）：不再手拼 JSON 字符串——缺一枚 `}` 的响应能通过
/// 子串烟雾却让真实客户端解析失败；`json::write_val` 结构性消灭括号错位。
fn capabilities(enc: Enc) -> json::Json {
    use json::Json;
    let s = |x: &str| Json::Str(x.to_string());
    let arr = |xs: &[&str]| Json::Arr(xs.iter().map(|x| Json::Str((*x).to_string())).collect());
    let b = Json::Bool(true);
    Json::Obj(vec![
        ("positionEncoding".into(), s(enc_name(enc))),
        (
            "textDocumentSync".into(),
            Json::Obj(vec![
                ("openClose".into(), b.clone()),
                ("change".into(), Json::Num(2.0)),
            ]),
        ),
        (
            "completionProvider".into(),
            Json::Obj(vec![
                // 成员点 `m.名` 是唯一自动弹出场景；其余走显式触发（无输入前缀
                // 语义，不臆造 Go/TS 的 `.` 之外触发字符）。
                ("triggerCharacters".into(), arr(&["."])),
                ("resolveProvider".into(), Json::Bool(false)),
            ]),
        ),
        ("hoverProvider".into(), b.clone()),
        ("definitionProvider".into(), b.clone()),
        ("documentSymbolProvider".into(), b.clone()),
        ("foldingRangeProvider".into(), b.clone()),
        (
            "renameProvider".into(),
            Json::Obj(vec![("prepareProvider".into(), b.clone())]),
        ),
        (
            "signatureHelpProvider".into(),
            Json::Obj(vec![
                ("triggerCharacters".into(), arr(&["(", "（", ",", "，"])),
                ("retriggerCharacters".into(), arr(&[",", "，"])),
            ]),
        ),
        (
            "semanticTokensProvider".into(),
            Json::Obj(vec![
                (
                    "legend".into(),
                    Json::Obj(vec![
                        ("tokenTypes".into(), arr(SEMANTIC_LEGEND)),
                        ("tokenModifiers".into(), Json::Arr(vec![])),
                    ]),
                ),
                ("full".into(), b.clone()),
            ]),
        ),
        (
            "codeActionProvider".into(),
            Json::Obj(vec![(
                "codeActionKinds".into(),
                arr(&["quickfix", "source.fixAll"]),
            )]),
        ),
        // 取经 gofmt/gopls：全文同步格式（复用 库/规范.tsnow 单源；忽略客户端
        // FormattingOptions，与 gopls 忽略 LSP formatting options 同判）。
        ("documentFormattingProvider".into(), b.clone()),
        // D 弧 P3-3：inlay hints（仅参数名，kind=Parameter=2；不做 resolve 惰性补全）
        ("inlayHintProvider".into(), b.clone()),
    ])
}

impl Server {
    fn on_request<W: std::io::Write>(
        &mut self,
        method: &str,
        params: &json::Json,
        id: &json::Json,
        w: &mut W,
    ) -> Option<i32> {
        match (self.st, method) {
            (St::PreInit, "initialize") => {
                // D216：位置编码协商——只从客户端列表挑选（LSP 3.17）；含 utf-8
                // 用 utf-8（零换算），否则按强制后备 utf-16（JSON 边界换算）。
                // 曾无条件声明 utf-8＝协议外私判：utf-16 客户端会把 CJK 行区间算错。
                self.enc = enc_from_init(params);
                // D 弧 P3-2：publishDiagnostics 扩展字段按客户端能力协商（LSP 3.17
                // 「Client support … is signaled …」——未声明即不主动发新字段）。
                let (rel_info, tags) = diag_caps_from_init(params);
                self.rel_info = rel_info;
                self.tags = tags;
                //
                // D197：能力与信封一律由 json::write_val 构造——手拼字符串曾在
                // D192 漏外层 `}`；且 completion/hover/definition 自 D138/D142
                // 实现起从未声明，LSP 3.17「缺失属性即不支持」使真实客户端
                // 从不发请求（能力声明与实现分居两处＝结构性漂移源）。
                let result = json::Json::Obj(vec![
                    ("capabilities".into(), capabilities(self.enc)),
                    (
                        "serverInfo".into(),
                        json::Json::Obj(vec![
                            ("name".into(), json::Json::Str("tansnow".into())),
                            (
                                "version".into(),
                                json::Json::Str(env!("CARGO_PKG_VERSION").into()),
                            ),
                        ]),
                    ),
                ]);
                let body = json::Json::Obj(vec![
                    ("jsonrpc".into(), json::Json::Str("2.0".into())),
                    ("id".into(), id.clone()),
                    ("result".into(), result),
                ]);
                send(w, &json::write_val(&body));
                self.st = St::Ready;
                None
            }
            (St::PreInit, _) => {
                send_err(w, id, -32002, "ServerNotInitialized：服务器尚未完成 initialize");
                None
            }
            (St::Shutdown, _) => {
                send_err(w, id, -32600, "InvalidRequest：服务器已关停（仅余 exit）");
                None
            }
            (St::Ready, "shutdown") => {
                send_ok(w, id, "null");
                self.st = St::Shutdown;
                None
            }
            (St::Ready, "textDocument/completion") => {
                self.completion(params, id, w);
                None
            }
            (St::Ready, "textDocument/signatureHelp") => {
                self.signature_help(params, id, w);
                None
            }
            (St::Ready, "textDocument/semanticTokens/full") => {
                let uri = params
                    .get("textDocument")
                    .and_then(|t| t.get("uri"))
                    .and_then(json::as_str)
                    .unwrap_or("");
                let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
                let toks = semantic_tokens(&text);
                let data = encode_deltas(&toks, &text, self.enc);
                let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
                body.push_str(&json::write_val(id));
                body.push_str(",\"result\":{\"data\":[");
                for (i, n) in data.iter().enumerate() {
                    if i > 0 {
                        body.push(',');
                    }
                    body.push_str(&n.to_string());
                }
                body.push_str("]}}");
                send(w, &body);
                None
            }
            (St::Ready, "textDocument/hover") => {
                self.hover(params, id, w);
                None
            }
            (St::Ready, "textDocument/definition") => {
                self.definition(params, id, w);
                None
            }
            (St::Ready, "textDocument/documentSymbol") => {
                self.document_symbol(params, id, w);
                None
            }
            (St::Ready, "textDocument/foldingRange") => {
                self.folding(params, id, w);
                None
            }
            (St::Ready, "textDocument/prepareRename") => {
                self.prepare_rename(params, id, w);
                None
            }
            (St::Ready, "textDocument/rename") => {
                self.rename(params, id, w);
                None
            }
            (St::Ready, "textDocument/formatting") => {
                self.formatting(params, id, w);
                None
            }
            (St::Ready, "textDocument/codeAction") => {
                self.code_action(params, id, w);
                None
            }
            (St::Ready, "textDocument/inlayHint") => {
                self.inlay_hint(params, id, w);
                None
            }
            (St::Ready, _) => {
                send_err(w, id, -32601, "MethodNotFound");
                None
            }
        }
    }

    fn on_notify<W: std::io::Write>(
        &mut self,
        method: &str,
        params: &json::Json,
        w: &mut W,
    ) -> Option<i32> {
        if method == "exit" {
            return Some(if self.st == St::Shutdown { 0 } else { 1 });
        }
        if self.st != St::Ready {
            // 预初始化/已关停：通知除 exit 外丢弃（规范）
            return None;
        }
        match method {
            "initialized" => {}
            "textDocument/didOpen" => {
                let td = params.get("textDocument");
                let uri = td.and_then(|t| t.get("uri")).and_then(json::as_str).unwrap_or("");
                let text = td.and_then(|t| t.get("text")).and_then(json::as_str).unwrap_or("");
                let ver = td.and_then(|t| t.get("version")).and_then(json::as_i64);
                self.docs
                    .insert(uri.to_string(), (text.to_string(), ver));
                self.publish_with_imports(w, uri);
            }
            "textDocument/didChange" => {
                let td = params.get("textDocument");
                let uri = td.and_then(|t| t.get("uri")).and_then(json::as_str).unwrap_or("");
                // D225 增量同步（change: 2）：contentChanges **顺序**应用——规范
                // 「the changes are applied from the current state of the document,
                // one after the other」，第 n 个 change 的 range 相对第 n-1 应用后
                // 的状态（常见错：拿原始文档算所有 range——d225 围栏 oracle 抓）。
                // range 缺省＝全文替换（TextDocumentContentChangeEvent.range 注释
                // 「omit for full document replacement」——兼容全量形，粘贴/Undo
                // 等场景客户端可能直接发全文）。非法 range（起>止/非字符边界）
                // 丢弃该 change——不崩不半应用（服务端对畸形位置无规范义务，
                // 钳制优先于拒绝）。
                let mut cur = self
                    .docs
                    .get(uri)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_default();
                if let Some(json::Json::Arr(cs)) = params.get("contentChanges") {
                    for c in cs {
                        let text = c.get("text").and_then(json::as_str).unwrap_or("");
                        match c.get("range") {
                            Some(r) => {
                                let (sl, sc) = range_pos(r, "start");
                                let (el, ec) = range_pos(r, "end");
                                let sb = doc_offset(&cur, self.enc, sl, sc);
                                let eb = doc_offset(&cur, self.enc, el, ec);
                                if sb <= eb
                                    && eb <= cur.len()
                                    && cur.is_char_boundary(sb)
                                    && cur.is_char_boundary(eb)
                                {
                                    let mut t2 = String::with_capacity(
                                        cur.len() - (eb - sb) + text.len(),
                                    );
                                    t2.push_str(&cur[..sb]);
                                    t2.push_str(text);
                                    t2.push_str(&cur[eb..]);
                                    cur = t2;
                                }
                            }
                            None => cur = text.to_string(),
                        }
                    }
                }
                let ver = td.and_then(|t| t.get("version")).and_then(json::as_i64);
                self.docs.insert(uri.to_string(), (cur, ver));
                self.publish_with_imports(w, uri);
            }
            "textDocument/didClose" => {
                let td = params.get("textDocument");
                let uri = td.and_then(|t| t.get("uri")).and_then(json::as_str).unwrap_or("");
                let text = self.docs.get(uri).map(|(t, _)| t.clone());
                self.docs.remove(uri);
                // 规范：关闭后应清屏——推空诊断数组；引用树一并清（本服所推）
                self.publish_raw(w, uri, None);
                if let Some(t) = text {
                    let base = uri_to_path(uri)
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_default();
                    let mut visited = std::collections::HashSet::new();
                    self.clear_imports(w, &t, &base, &mut visited);
                }
            }
            _ => {}
        }
        None
    }

    /// 无效 `.tansnowlint` 不再静默回退无配置：经 LSP `window/showMessage`（type=1
    /// Error）向用户说明原因一次（同错去重；配置恢复后清态，再次损坏会再报）。
    /// 只在主文档发布时检查——导入树发布同一错误不重复弹窗；诊断仍按无配置照常给出。
    fn report_config_error<W: std::io::Write>(&mut self, w: &mut W, uri: &str) {
        let pp = uri_to_path(uri);
        let msg = match crate::lintcfg::LintConfig::discover(&pp) {
            Err(m) => Some(m),
            Ok(_) => {
                let ps = pp.to_string_lossy().to_string();
                sync_auto_contracts(Some(&ps))
            }
        };
        match msg {
            Some(m) => {
                if self.config_err_shown.as_deref() != Some(m.as_str()) {
                    let body = json::Json::Obj(vec![
                        ("jsonrpc".into(), json::Json::Str("2.0".into())),
                        ("method".into(), json::Json::Str("window/showMessage".into())),
                        (
                            "params".into(),
                            json::Json::Obj(vec![
                                ("type".into(), json::Json::Num(1.0)),
                                ("message".into(), json::Json::Str(m.clone())),
                            ]),
                        ),
                    ]);
                    send(w, &json::write_val(&body));
                    self.config_err_shown = Some(m);
                }
            }
            None => self.config_err_shown = None,
        }
    }

    /// 推主文档＋其 库 引用树（错误容忍下部分可用——rust-analyzer 取经；
    /// 库内容优先编辑器缓冲（在改草稿），回落磁盘）
    fn publish_with_imports<W: std::io::Write>(&mut self, w: &mut W, uri: &str) {
        let text = self.docs.get(uri).map(|(t, _)| t.clone());
        self.report_config_error(w, uri);
        self.publish_raw(w, uri, text.as_deref());
        if let Some(t) = text {
            let base = uri_to_path(uri)
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default();
            let mut visited = std::collections::HashSet::new();
            self.push_imports(w, &t, &base, &mut visited);
        }
    }

    fn push_imports<W: std::io::Write>(
        &mut self,
        w: &mut W,
        text: &str,
        base: &std::path::Path,
        visited: &mut std::collections::HashSet<String>,
    ) {
        for (_n, path_s, _l) in lib_bindings(text) {
            let p = base.join(&path_s);
            if !visited.insert(p.to_string_lossy().to_string()) {
                continue; // 环路——D096 判重的镜像
            }
            let lib_uri = path_to_uri(&p);
            let buf = self.docs.get(&lib_uri).map(|(t, _)| t.clone());
            let raw = buf.or_else(|| std::fs::read_to_string(&p).ok());
            self.publish_raw(w, &lib_uri, raw.as_deref());
            if let Some(t) = raw {
                if let Some(par) = p.parent() {
                    self.push_imports(w, &t, par, visited);
                }
            }
        }
    }

    fn clear_imports<W: std::io::Write>(
        &mut self,
        w: &mut W,
        text: &str,
        base: &std::path::Path,
        visited: &mut std::collections::HashSet<String>,
    ) {
        for (_n, path_s, _l) in lib_bindings(text) {
            let p = base.join(&path_s);
            if !visited.insert(p.to_string_lossy().to_string()) {
                continue;
            }
            let lib_uri = path_to_uri(&p);
            self.publish_raw(w, &lib_uri, None);
            let raw = self
                .docs
                .get(&lib_uri)
                .map(|(t, _)| t.clone())
                .or_else(|| std::fs::read_to_string(&p).ok());
            if let Some(t) = raw {
                if let Some(par) = p.parent() {
                    self.clear_imports(w, &t, par, visited);
                }
            }
        }
    }

    fn publish_raw<W: std::io::Write>(&self, w: &mut W, uri: &str, raw: Option<&str>) {
        let (src, ver) = match raw {
            Some(t) => (normalize(t), self.docs.get(uri).and_then(|(_, v)| *v)),
            None => (String::new(), None),
        };
        let ds = diags(&src, Some(&uri_to_path(uri).to_string_lossy()));
        let lines: Vec<&str> = src.split('\n').collect();
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":");
        body.push_str(&json::write_str(uri));
        if let Some(v) = ver {
            body.push_str(",\"version\":");
            body.push_str(&v.to_string());
        }
        body.push_str(",\"diagnostics\":[");
        for (i, d) in ds.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            let (l, clen) = line_span(&lines, d.line);
            let clen = enc_col(self.enc, lines.get(l).copied().unwrap_or(""), clen);
            let (sl, sc, el, ec) = if let Some(sp) =
                d.suggestion.as_ref().and_then(|s| s.span.as_ref())
            {
                let sl = sp.line.saturating_sub(1);
                let el = sp.end_line.saturating_sub(1);
                let sline = lines.get(sl).copied().unwrap_or("");
                let eline = lines.get(el).copied().unwrap_or("");
                (
                    sl,
                    cp_col_to_enc(self.enc, sline, sp.col),
                    el,
                    cp_col_to_enc(self.enc, eline, sp.end_col),
                )
            } else {
                (l, 0, l, clen)
            };
            body.push_str("{\"range\":{\"start\":{\"line\":");
            body.push_str(&sl.to_string());
            body.push_str(",\"character\":");
            body.push_str(&sc.to_string());
            body.push_str("},\"end\":{\"line\":");
            body.push_str(&el.to_string());
            body.push_str(",\"character\":");
            body.push_str(&ec.to_string());
            body.push_str("}},\"severity\":");
            body.push_str(&d.severity.to_string());
            body.push_str(",\"code\":");
            body.push_str(&json::write_str(d.code));
            body.push_str(",\"source\":\"tansnow\",\"message\":");
            body.push_str(&json::write_str(&d.msg));
            // D 弧 P3-2：仅当客户端声明能力才发 tags/relatedInformation（LSP 3.17）。
            if self.tags && !d.tags.is_empty() {
                body.push_str(",\"tags\":[");
                for (ti, t) in d.tags.iter().enumerate() {
                    if ti > 0 {
                        body.push(',');
                    }
                    body.push_str(&t.to_string());
                }
                body.push(']');
            }
            if self.rel_info && !d.notes.is_empty() {
                body.push_str(",\"relatedInformation\":[");
                for (ni, n) in d.notes.iter().enumerate() {
                    if ni > 0 {
                        body.push(',');
                    }
                    // Note 仅存 1 基 (line, col) → 零宽定位（沿线钳位、按协商编码换算）。
                    let nl = n.line.saturating_sub(1).min(lines.len().saturating_sub(1));
                    let nline = lines.get(nl).copied().unwrap_or("");
                    let nch = cp_col_to_enc(self.enc, nline, n.col.unwrap_or(1));
                    body.push_str("{\"location\":{\"uri\":");
                    body.push_str(&json::write_str(uri));
                    body.push_str(",\"range\":{\"start\":{\"line\":");
                    body.push_str(&nl.to_string());
                    body.push_str(",\"character\":");
                    body.push_str(&nch.to_string());
                    body.push_str("},\"end\":{\"line\":");
                    body.push_str(&nl.to_string());
                    body.push_str(",\"character\":");
                    body.push_str(&nch.to_string());
                    body.push_str("}}},\"message\":");
                    body.push_str(&json::write_str(&n.msg));
                    body.push('}');
                }
                body.push(']');
            }
            if let Some(sug) = &d.suggestion {
                body.push_str(",\"data\":{\"replacement\":");
                body.push_str(&json::write_str(&sug.replacement));
                body.push_str(",\"applicability\":");
                body.push_str(&json::write_str(sug.applicability));
                body.push('}');
            }
            body.push('}');
        }
        body.push_str("]}}");
        send(w, &body);
    }

    /// 悬停：词 → 内置（canonical 双语）／库绑定（模块←路径）／用户函数
    /// （签名＋D137 文档块）——全文本级，零语义改动
    fn hover<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let (l, c) = pos_of(params, &text, self.enc);
        let hpath = uri_to_path(uri).to_string_lossy().to_string();
        let hit = word_at(&text, l, c).and_then(|(word, s, e)| {
            hover_markdown(&text, &hpath, l, &word).map(|m| (m, s, e))
        });
        match hit {
            Some((m, s, e)) => {
                let hl = text.split('\n').nth(l).unwrap_or("");
                let (s, e) = (enc_col(self.enc, hl, s), enc_col(self.enc, hl, e));
                let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
                body.push_str(&json::write_val(id));
                body.push_str(",\"result\":{\"contents\":{\"kind\":\"markdown\",\"value\":");
                body.push_str(&json::write_str(&m));
                body.push_str("},\"range\":{\"start\":{\"line\":");
                body.push_str(&l.to_string());
                body.push_str(",\"character\":");
                body.push_str(&s.to_string());
                body.push_str("},\"end\":{\"line\":");
                body.push_str(&l.to_string());
                body.push_str(",\"character\":");
                body.push_str(&e.to_string());
                body.push_str("}}}}");
                send(w, &body);
            }
            None => send_ok(w, id, "null"),
        }
    }

    /// 跳转定义：库绑定 → 引用文件（D096 相对主文档目录）；用户函数 →
    /// 本文档声明行；其余 null
    /// D191：文档大纲（层级 DocumentSymbol——函数可嵌套；变量只收顶层）
    fn document_symbol<W: std::io::Write>(
        &self,
        params: &json::Json,
        id: &json::Json,
        w: &mut W,
    ) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let syms = document_symbols(&text);
        let lines: Vec<&str> = text.split('\n').collect();
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
        body.push_str(&json::write_val(id));
        body.push_str(",\"result\":[");
        let mut first = true;
        for (i, s) in syms.iter().enumerate() {
            if s.parent.is_some() {
                continue;
            }
            if !first {
                body.push(',');
            }
            first = false;
            write_sym_json(&mut body, &syms, &lines, i, self.enc);
        }
        body.push_str("]}");
        send(w, &body);
    }

    /// D191：折叠——花括号块／整行注释段（comment）／连续 库·mod 段（imports）
    fn folding<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let fr = folding_ranges(&text);
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
        body.push_str(&json::write_val(id));
        body.push_str(",\"result\":[");
        for (i, f) in fr.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str("{\"startLine\":");
            body.push_str(&f.start.to_string());
            body.push_str(",\"endLine\":");
            body.push_str(&f.end.to_string());
            if let Some(k) = f.kind {
                body.push_str(",\"kind\":");
                body.push_str(&json::write_str(k));
            }
            body.push('}');
        }
        body.push_str("]}");
        send(w, &body);
    }

    /// D191：重命名预检——只对文件内局部绑定给 range＋placeholder，其余 null
    fn prepare_rename<W: std::io::Write>(
        &self,
        params: &json::Json,
        id: &json::Json,
        w: &mut W,
    ) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let (l, c) = pos_of(params, &text, self.enc);
        let path = uri_to_path(uri).to_string_lossy().to_string();
        match rename_target(&text, &path, l, c) {
            Some((name, s, e, _)) => {
                let rl = text.split('\n').nth(l).unwrap_or("");
                let (s, e) = (enc_col(self.enc, rl, s), enc_col(self.enc, rl, e));
                let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
                body.push_str(&json::write_val(id));
                body.push_str(",\"result\":{\"range\":{\"start\":{\"line\":");
                body.push_str(&l.to_string());
                body.push_str(",\"character\":");
                body.push_str(&s.to_string());
                body.push_str("},\"end\":{\"line\":");
                body.push_str(&l.to_string());
                body.push_str(",\"character\":");
                body.push_str(&e.to_string());
                body.push_str("}},\"placeholder\":");
                body.push_str(&json::write_str(&name));
                // 收尾两件：result 对象＋外层信封（D192 回审弧修——原单 `}` 只闭
                // result，prepareRename 响应缺外层 }；与 initialize 同族缺陷）
                body.push_str("}}");
                send(w, &body);
            }
            None => send_ok(w, id, "null"),
        }
    }

    /// D191：重命名——逐代码位词按各自行重解析，只改同一声明（作用域正确；
    /// 壳字面/注释内不改；函数/内置 null）
    fn rename<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let (l, c) = pos_of(params, &text, self.enc);
        let new_name = params
            .get("newName")
            .and_then(json::as_str)
            .unwrap_or("");
        let path = uri_to_path(uri).to_string_lossy().to_string();
        let Some((name, _, _, d)) = rename_target(&text, &path, l, c) else {
            send_ok(w, id, "null");
            return;
        };
        if !valid_new_name(new_name) {
            send_ok(w, id, "null");
            return;
        }
        let edits = rename_edits(&text, &path, &name, d.kind, d.line);
        if edits.is_empty() {
            send_ok(w, id, "null");
            return;
        }
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
        body.push_str(&json::write_val(id));
        body.push_str(",\"result\":{\"changes\":{");
        body.push_str(&json::write_str(uri));
        body.push_str(":[");
        let lines: Vec<&str> = text.split('\n').collect();
        for (i, (li, s, e)) in edits.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            let el = lines.get(*li).copied().unwrap_or("");
            let (s, e) = (enc_col(self.enc, el, *s), enc_col(self.enc, el, *e));
            body.push_str("{\"range\":{\"start\":{\"line\":");
            body.push_str(&li.to_string());
            body.push_str(",\"character\":");
            body.push_str(&s.to_string());
            body.push_str("},\"end\":{\"line\":");
            body.push_str(&li.to_string());
            body.push_str(",\"character\":");
            body.push_str(&e.to_string());
            body.push_str("}},\"newText\":");
            body.push_str(&json::write_str(new_name));
            body.push('}');
        }
        body.push_str("]}}}");
        send(w, &body);
    }

    /// Go 取经（gofmt／gopls）：全文件格式化。规则单源＝`库/规范.tsnow`
    ///（经 `示例/规范.tsnow` CLI 子进程执行，避免在 Rust 重写第二套规范）；
    /// 与 gopls 同判：忽略客户端 `FormattingOptions`，语法错误源码拒改。
    fn formatting<W: std::io::Write>(&mut self, params: &json::Json, id: &json::Json, w: &mut W) {
        use json::Json;
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let Some(text) = self.docs.get(uri).map(|(t, _)| t.clone()) else {
            send_ok(w, id, "null");
            return;
        };
        let path = uri_to_path(uri).to_string_lossy().to_string();
        // 语法错误态不格式化（gofmt 对不完整源码报错；go/format 同）。判据＝词法／语法
        // 是否通过，与 lint 级别无关：之十五起 `.tansnowlint` 的 `错` 级 lint 也是
        // severity 1，按「任一 severity 1」判会把「配置某码为错误级」误当成语法错误。
        if diags_with_parse_state(&text, Some(&path)).1 {
            send_ok(w, id, "null");
            return;
        }
        let formatted = match format_with_canonical(&text) {
            FormatOutcome::Text(s) => s,
            FormatOutcome::Timeout => {
                // 审查修复：超时不再完全静默降级——经 window/showMessage（type=2 Warning，
                // 可恢复降级用 Warning 而非 Error）说明一次；同态去重，成功格式化后清态。
                if !self.format_timeout_shown {
                    let body = Json::Obj(vec![
                        ("jsonrpc".into(), Json::Str("2.0".into())),
                        ("method".into(), Json::Str("window/showMessage".into())),
                        (
                            "params".into(),
                            Json::Obj(vec![
                                ("type".into(), Json::Num(2.0)),
                                (
                                    "message".into(),
                                    Json::Str(format!(
                                        "tansnow：格式化超时（时限 {} 秒）——本次返回 null；可调大 TANSNOW_FORMAT_TIMEOUT 或检查 示例/规范.tsnow",
                                        format_timeout().as_secs()
                                    )),
                                ),
                            ]),
                        ),
                    ]);
                    send(w, &json::write_val(&body));
                    self.format_timeout_shown = true;
                }
                send_ok(w, id, "null");
                return;
            }
            FormatOutcome::Failed => {
                send_ok(w, id, "null");
                return;
            }
        };
        self.format_timeout_shown = false;
        if formatted == text {
            send_ok(w, id, "[]");
            return;
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let end_line = lines.len().saturating_sub(1);
        let last = lines.get(end_line).copied().unwrap_or("");
        let end_char = enc_col(self.enc, last, last.len());
        let range = Json::Obj(vec![
            (
                "start".to_string(),
                Json::Obj(vec![
                    ("line".to_string(), Json::Num(0.0)),
                    ("character".to_string(), Json::Num(0.0)),
                ]),
            ),
            (
                "end".to_string(),
                Json::Obj(vec![
                    ("line".to_string(), Json::Num(end_line as f64)),
                    ("character".to_string(), Json::Num(end_char as f64)),
                ]),
            ),
        ]);
        let edit = Json::Obj(vec![
            ("range".to_string(), range),
            ("newText".to_string(), Json::Str(formatted)),
        ]);
        send_ok(w, id, &json::write_val(&Json::Arr(vec![edit])));
    }

    /// D 弧 P3：quickfix code action——只对 machine-applicable 建议生成编辑，
    /// 不自动应用。优先消费客户端回传的诊断（含 data）；空 context 时按当前
    /// 文档重算（对编辑器保守兼容）。Go 取经批补：`context.only` 层级过滤＋
    /// gopls 式 `source.fixAll`（只合并明确安全修复）。
    fn code_action<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        use json::Json;
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let lines: Vec<&str> = text.split('\n').collect();
        let mut actions: Vec<Json> = vec![];
        let ctx = params
            .get("context")
            .and_then(|c| c.get("diagnostics"))
            .and_then(|d| match d {
                Json::Arr(a) => Some(a),
                _ => None,
            });
        // LSP 3.17 `context.only`：按 CodeActionKind 层级过滤（`source` 含
        // `source.fixAll` 等）。缺省按 gopls 惯例只给 quickfix，不把
        // source.fixAll 塞进普通光标灯泡请求。
        let only: Option<Vec<String>> = params
            .get("context")
            .and_then(|c| c.get("only"))
            .and_then(|v| match v {
                Json::Arr(a) => Some(
                    a.iter()
                        .filter_map(json::as_str)
                        .map(|s| s.to_string())
                        .collect(),
                ),
                _ => None,
            });
        if code_action_kind_allowed("quickfix", only.as_deref()) {
            let mut from_client = false;
            if let Some(items) = ctx {
                if !items.is_empty() {
                    for d in items {
                        let code = d.get("code").and_then(json::as_str).unwrap_or("");
                        if code != crate::lint::UNUSED_BINDING
                            && code != crate::lint::UNUSED_PARAM
                        {
                            continue;
                        }
                        let Some(data) = d.get("data") else { continue };
                        let repl = data
                            .get("replacement")
                            .and_then(json::as_str)
                            .unwrap_or("");
                        let app = data
                            .get("applicability")
                            .and_then(json::as_str)
                            .unwrap_or("");
                        if app != "machine-applicable" || repl.is_empty() {
                            continue;
                        }
                        let Some(range) = d.get("range").cloned() else { continue };
                        actions.push(make_quickfix_action(uri, repl, range, Some(d)));
                    }
                    from_client = true;
                }
            }
            if !from_client {
                let path = uri_to_path(uri).to_string_lossy().to_string();
                for d in diags(&text, Some(&path)) {
                    let Some(sug) = &d.suggestion else { continue };
                    if sug.applicability != "machine-applicable" || sug.replacement.is_empty() {
                        continue;
                    }
                    let Some(sp) = &sug.span else { continue };
                    let range = suggestion_range_json(sp, &lines, self.enc);
                    actions.push(make_quickfix_action(uri, &sug.replacement, range, None));
                }
            }
        }
        // gopls `source.fixAll` 语义：只合并「不容置疑安全」的机器可应用
        // 修复（当前＝unused-* 改 `_` 前缀）；同一 WorkspaceEdit 多编辑不重叠。
        // Rust 取经批：规划/排序/去重/剔重叠与 CLI `--修复` 共用 lint 单源。
        if code_action_kind_allowed("source.fixAll", only.as_deref()) {
            let path = uri_to_path(uri).to_string_lossy().to_string();
            let ds = diags(&text, Some(&path));
            let sugs: Vec<&crate::lint::Suggestion> =
                ds.iter().filter_map(|d| d.suggestion.as_ref()).collect();
            let planned = crate::lint::plan_fixes_from_suggestions(sugs);
            let edits: Vec<Json> = planned
                .iter()
                .map(|f| {
                    let range = suggestion_range_json(&f.span, &lines, self.enc);
                    Json::Obj(vec![
                        ("range".to_string(), range),
                        ("newText".to_string(), Json::Str(f.replacement.clone())),
                    ])
                })
                .collect();
            if !edits.is_empty() {
                actions.push(make_source_fixall_action(uri, edits));
            }
        }
        send_ok(w, id, &json::write_val(&Json::Arr(actions)));
    }

    /// D 弧 P3-3：inlay hints——只发函数调用实参的参数名提示（`InlayHintKind.Parameter=2`）。
    /// 依 LSP 3.17 `textDocument/inlayHint` 按请求 `range` 计算（协商编码列经
    /// `doc_offset` 换字节偏移，只解析可见区内调用的签名）。
    fn inlay_hint<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let items = inlay_hints(&text, uri, params, &self.docs, self.enc);
        let arr: Vec<json::Json> = items
            .iter()
            .map(|h| {
                json::Json::Obj(vec![
                    (
                        "position".into(),
                        json::Json::Obj(vec![
                            ("line".into(), json::Json::Num(h.line as f64)),
                            ("character".into(), json::Json::Num(h.ch as f64)),
                        ]),
                    ),
                    ("label".into(), json::Json::Str(h.label.clone())),
                    ("kind".into(), json::Json::Num(2.0)),
                    ("paddingRight".into(), json::Json::Bool(true)),
                    ("tooltip".into(), json::Json::Str(h.tooltip.clone())),
                ])
            })
            .collect();
        let body = json::write_val(&json::Json::Arr(arr));
        send_ok(w, id, &body);
    }

    /// D142 补全：四源（内置双语/用户函数带 D137 文档/名 绑定/库绑定）
    /// ＋点上下文（库绑定成员＝引用文件的函数）＋词前缀过滤。按需计算
    /// （rust-analyzer 戒律）——全文本级零语义。
    fn completion<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let (l, c) = pos_of(params, &text, self.enc);
        let items = completion_at(&text, uri, l, c, &self.docs);
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
        body.push_str(&json::write_val(id));
        body.push_str(",\"result\":{\"isIncomplete\":false,\"items\":[");
        for (i, it) in items.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str("{\"label\":");
            body.push_str(&json::write_str(&it.label));
            body.push_str(",\"kind\":");
            body.push_str(&it.kind.to_string());
            body.push_str(",\"detail\":");
            body.push_str(&json::write_str(&it.detail));
            if let Some(d) = &it.doc {
                body.push_str(",\"documentation\":{\"kind\":\"markdown\",\"value\":");
                body.push_str(&json::write_str(d));
                body.push('}');
            }
            body.push_str(",\"sortText\":");
            body.push_str(&json::write_str(&it.sort_text));
            body.push('}');
        }
        body.push_str("]}}");
        send(w, &body);
    }

    /// D166 签名帮助：文本级调用上下文 → 被调者解析 → 签名与活动参数。
    /// 无类型系统/无重载：单签名、字符串参数标签（UTF-16 偏移面规避）、
    /// activeParameter clamp；声明/字符串/注释内一律 null。
    fn signature_help<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let (l, c) = pos_of(params, &text, self.enc);
        let sig = signature_help_at(&text, uri, l, c, &self.docs);
        match sig {
            Some(s) => {
                let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
                body.push_str(&json::write_val(id));
                body.push_str(",\"result\":{\"signatures\":[{\"label\":");
                body.push_str(&json::write_str(&s.label));
                if let Some(d) = &s.doc {
                    body.push_str(",\"documentation\":{\"kind\":\"markdown\",\"value\":");
                    body.push_str(&json::write_str(d));
                    body.push('}');
                }
                body.push_str(",\"parameters\":[");
                for (i, p) in s.params.iter().enumerate() {
                    if i > 0 {
                        body.push(',');
                    }
                    body.push_str("{\"label\":");
                    body.push_str(&json::write_str(p));
                    body.push('}');
                }
                body.push(']');
                if let Some(a) = s.active {
                    body.push_str(",\"activeParameter\":");
                    body.push_str(&a.to_string());
                }
                body.push_str("}],\"activeSignature\":0");
                if let Some(a) = s.active {
                    body.push_str(",\"activeParameter\":");
                    body.push_str(&a.to_string());
                }
                body.push_str("}}");
                send(w, &body);
            }
            None => send_ok(w, id, "null"),
        }
    }

    fn definition<W: std::io::Write>(&self, params: &json::Json, id: &json::Json, w: &mut W) {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(json::as_str)
            .unwrap_or("");
        let text = self.docs.get(uri).map(|(t, _)| t.clone()).unwrap_or_default();
        let (l, c) = pos_of(params, &text, self.enc);
        let dpath = uri_to_path(uri).to_string_lossy().to_string();
        let target = word_at(&text, l, c)
            .and_then(|(word, _, _)| def_target(&text, &dpath, uri, l, &word));
        match target {
            Some((turi, tl)) => {
                let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
                body.push_str(&json::write_val(id));
                body.push_str(",\"result\":{\"uri\":");
                body.push_str(&json::write_str(&turi));
                body.push_str(",\"range\":{\"start\":{\"line\":");
                body.push_str(&tl.to_string());
                body.push_str(",\"character\":0},\"end\":{\"line\":");
                body.push_str(&tl.to_string());
                body.push_str(",\"character\":0}}}}");
                send(w, &body);
            }
            None => send_ok(w, id, "null"),
        }
    }
}

/// D142 补全项（诊断驱动专用——纯数据）
#[derive(Debug)]
pub(crate) struct CItem {
    label: String,
    kind: i32,
    detail: String,
    doc: Option<String>,
    /// D158 分级排序键（LSP sortText——字典序）：局部 0〔内层深度小者先〕
    /// ＜函数 1＜模块 2＜内置 3；点成员＝label。缺省 label（spec 同形）。
    sort_text: String,
}

/// D144 语义高亮图例（7 类——服务端 tokenType 索引；modifiers v1 恒空）。
/// initialize 能力声明直接消费本表（单一来源；语义 token ty 索引序与本表一致）。
pub(crate) const SEMANTIC_LEGEND: &[&str] = &[
    "comment", "string", "number", "keyword", "function", "variable", "operator",
];

/// 一个语义 token：行（0 基）／列（内部 utf-8 字节——输出按协商编码换算）／长（字节）／类型
#[derive(Debug, PartialEq)]
pub(crate) struct STok {
    line: usize,
    col: usize,
    len: usize,
    ty: usize,
}

/// 文本级扫描（零词法器改动——壳单行闭合使逐行扫描健全）：注释整行／
/// 字符串（转义＋槽深 0 才闭合）／数／关键字双语／内置＝函数／词＝变量
/// （后随 ( 为函数）／运算符。v1 边界：槽内整体归串。
fn semantic_tokens(text: &str) -> Vec<STok> {
    let mut out: Vec<STok> = vec![];
    let kw = |w: &str| {
        crate::lexer::KEYWORD_PAIRS
            .iter()
            .any(|(a, b)| *a == w || *b == w)
    };
    let builtin = |w: &str| {
        crate::builtins::BUILTIN_PAIRS
            .iter()
            .any(|(a, b)| *a == w || *b == w)
    };
    for (li, line) in text.split('\n').enumerate() {
        let bytes: Vec<char> = line.chars().collect();
        // 行首注释：注释： → 整行
        let tr = line.trim_start();
        if tr.starts_with("注释：") {
            let lead = line.len() - tr.len();
            out.push(STok {
                line: li,
                col: lead,
                len: tr.len(),
                ty: 0,
            });
            continue;
        }
        let mut i = 0usize;
        while i < bytes.len() {
            let c = bytes[i];
            if c == '【' {
                // 串：转义跳字；槽深计花括号；深 0 遇 】 收
                let start = i;
                let mut depth = 0i32;
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        '\\' => i += 2,
                        '{' => {
                            depth += 1;
                            i += 1;
                        }
                        '}' => {
                            depth -= 1;
                            i += 1;
                        }
                        '】' if depth <= 0 => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                out.push(STok {
                    line: li,
                    col: byte_at(&bytes, start),
                    len: byte_at(&bytes, i.min(bytes.len())) - byte_at(&bytes, start),
                    ty: 1,
                });
            } else if c.is_ascii_digit() {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_digit()
                        || bytes[i] == '_'
                        || bytes[i] == '.'
                        || bytes[i] == 'e'
                        || bytes[i] == 'E'
                        || ((bytes[i] == '+' || bytes[i] == '-')
                            && i > start
                            && (bytes[i - 1] == 'e' || bytes[i - 1] == 'E')))
                {
                    i += 1;
                }
                out.push(STok {
                    line: li,
                    col: byte_at(&bytes, start),
                    len: byte_at(&bytes, i) - byte_at(&bytes, start),
                    ty: 2,
                });
            } else if is_word_char(c) {
                let start = i;
                while i < bytes.len() && is_word_char(bytes[i]) {
                    i += 1;
                }
                let w: String = bytes[start..i].iter().collect();
                let ty = if kw(&w) {
                    3
                } else if builtin(&w) {
                    4
                } else {
                    // 后随 ( ＝函数
                    let mut j = i;
                    while j < bytes.len() && bytes[j] == ' ' {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == '(' {
                        4
                    } else {
                        5
                    }
                };
                out.push(STok {
                    line: li,
                    col: byte_at(&bytes, start),
                    len: byte_at(&bytes, i) - byte_at(&bytes, start),
                    ty,
                });
            } else {
                // 运算符：多字先
                let rest: String = bytes[i..].iter().collect();
                const OPS: &[&str] = &[
                    "//=", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "^=",
                    "//", "+", "-", "*", "/", "%", "^", "=", "<", ">",
                ];
                let mut hit = None;
                for op in OPS {
                    if rest.starts_with(op) {
                        hit = Some(*op);
                        break;
                    }
                }
                match hit {
                    Some(op) => {
                        out.push(STok {
                            line: li,
                            col: byte_at(&bytes, i),
                            len: op.len(),
                            ty: 6,
                        });
                        i += op.chars().count();
                    }
                    None => {
                        i += 1;
                    }
                }
            }
        }
    }
    out
}

/// 字符序数 → utf-8 字节偏移
fn byte_at(chars: &[char], k: usize) -> usize {
    chars[..k.min(chars.len())].iter().map(|c| c.len_utf8()).sum()
}

/// 差分编码（规范 5 整数组）：首 token 绝对；同线 deltaStartChar 相对前
/// token、异线 deltaLine 差＋列绝对。D216：内部列恒 utf-8 字节，输出按协商
/// 编码逐 token 换算（起止同源换算后取差——长度不跨字符边界即精确）。
fn encode_deltas(toks: &[STok], text: &str, enc: Enc) -> Vec<u64> {
    let lines: Vec<&str> = text.split('\n').collect();
    let conv = |t: &STok| -> (usize, usize) {
        let l = lines.get(t.line).copied().unwrap_or("");
        let c = enc_col(enc, l, t.col);
        (c, enc_col(enc, l, t.col + t.len) - c)
    };
    let mut data = vec![];
    let mut pl = 0usize;
    let mut pc = 0usize;
    for (i, t) in toks.iter().enumerate() {
        let (col, len) = conv(t);
        let dl = if i == 0 { t.line } else { t.line - pl };
        let dc = if i == 0 || t.line != pl {
            col
        } else {
            col - pc
        };
        data.push(dl as u64);
        data.push(dc as u64);
        data.push(len as u64);
        data.push(t.ty as u64);
        data.push(0u64);
        pl = t.line;
        pc = col;
    }
    data
}

// ═══ D191：文档大纲／折叠／重命名（文本级，零换种）═══
//
// 依据（LSP 3.17 / vscode-languageserver-types 3.17.5）：DocumentSymbol
// {name,detail?,kind,range,selectionRange,children?}；SymbolKind Function=12、
// Variable=13、Module=2；FoldingRange{startLine,endLine,kind?}（0 基，
// kind=comment/imports/region）；rename 返 WorkspaceEdit.changes→TextEdit[]，
// prepareRename 返 Range|{range,placeholder}|null。糟粕不采：跨文件函数重命名
// （v1 无工程索引，改名会漏引用）——只做**文件内局部绑定**（变量/参数/循环变量/
// 接住绑定），函数与内置一律 null（编辑器显示「不可重命名」）。

/// 代码位掩码（逐行，与 chars 同长）——壳字面/注释 false；壳槽与下标内 true。
/// 与 D187 三态机同源；D192 补槽内花括号帧（开槽/收槽括号非代码、槽内字典
/// 字面量的 `{}` 是代码）。壳单行闭合使逐行扫描健全。
fn code_masks(text: &str) -> Vec<Vec<bool>> {
    #[derive(Clone, Copy, PartialEq)]
    enum M {
        Code,
        Shell(char),
        Slot(char),
    }
    let mut out: Vec<Vec<bool>> = vec![];
    for line in text.split('\n') {
        let cs: Vec<char> = line.chars().collect();
        let mut m = vec![true; cs.len()];
        let mut mode = M::Code;
        let mut i = 0usize;
        // D192：槽内花括号帧——开槽 `{` 与收槽 `}` 都是壳语法（非代码），
        // 槽内表达式自己的 `{}`（字典字面量）才是代码。旧实现无帧且收槽 `}`
        // 留 true：模板槽会把一个「无配对的 }」漏进花括号深度，顶层块内的
        // 变量因此被误判为顶层（大纲）——对称标 false＋帧内配对计数。
        let mut slot_depth = 0i32;
        while i < cs.len() {
            match mode {
                M::Shell(close) => {
                    m[i] = false;
                    if cs[i] == '\\' {
                        i += 1;
                        if i < cs.len() {
                            m[i] = false;
                            i += 1;
                        }
                        continue;
                    }
                    if cs[i] == '{' {
                        slot_depth = 0;
                        mode = M::Slot(close);
                    } else if cs[i] == close {
                        mode = M::Code;
                    }
                    i += 1;
                }
                M::Slot(close) => {
                    if cs[i] == '{' {
                        slot_depth += 1;
                        i += 1;
                        continue;
                    }
                    if cs[i] == '}' {
                        if slot_depth > 0 {
                            slot_depth -= 1;
                            i += 1;
                            continue;
                        }
                        m[i] = false;
                        mode = M::Shell(close);
                        i += 1;
                        continue;
                    }
                    if cs[i] == '【' || cs[i] == '`' {
                        // 槽内嵌套壳：整壳非代码（v1 与语义高亮同界）
                        let cl = if cs[i] == '【' { '】' } else { '`' };
                        let mut j = i + 1;
                        let mut depth = 0i32;
                        while j < cs.len() {
                            if cs[j] == '\\' {
                                j += 2;
                                continue;
                            }
                            if cl == '】' && cs[j] == '{' {
                                depth += 1;
                            }
                            if cl == '】' && cs[j] == '}' {
                                depth -= 1;
                            }
                            if cs[j] == cl && depth <= 0 {
                                j += 1;
                                break;
                            }
                            j += 1;
                        }
                        let e = j.min(cs.len());
                        m[i..e].fill(false);
                        i = e;
                        continue;
                    }
                    i += 1;
                }
                M::Code => {
                    if starts_comment(&cs, i) {
                        m[i..].fill(false);
                        break;
                    }
                    if cs[i] == '【' {
                        let idx = prev_nonspace(&cs, i)
                            .map(|c| is_word_char(c) || matches!(c, ')' | '）' | ']' | '】'))
                            .unwrap_or(false);
                        if idx {
                            i += 1;
                            continue;
                        }
                        m[i] = false;
                        mode = M::Shell('】');
                        i += 1;
                        continue;
                    }
                    if cs[i] == '`' {
                        m[i] = false;
                        mode = M::Shell('`');
                        i += 1;
                        continue;
                    }
                    i += 1;
                }
            }
        }
        out.push(m);
    }
    out
}

fn starts_comment(cs: &[char], i: usize) -> bool {
    // D320：须有**前界**。主链按「冒号家族」先分词——`注释` 必须是独立 token，
    // 故它前面只能是行首或非词字符。旧形纯前缀匹配会把标识符内部的
    // `mycomment:` 当注释头，从此把整行余下部分算成非代码（divergence 遗留⑨）。
    if i > 0 && is_word_char(cs[i - 1]) {
        return false;
    }
    let rest: String = cs[i..].iter().take(8).collect();
    rest.starts_with("注释：")
        || rest.starts_with("注释:")
        || rest.starts_with("comment:")
        || rest.starts_with("comment：")
}

fn prev_nonspace(cs: &[char], i: usize) -> Option<char> {
    let mut k = i;
    while k > 0 {
        k -= 1;
        if cs[k] != ' ' && cs[k] != '\t' && cs[k] != '　' {
            return Some(cs[k]);
        }
    }
    None
}

fn first_code(m: &[bool]) -> Option<usize> {
    m.iter().position(|b| *b)
}

/// 跳过代码位空白（遇非代码位即停——注释/壳前不吞）
fn skip_code_space(cs: &[char], m: &[bool], mut i: usize) -> usize {
    while i < cs.len() && m[i] && matches!(cs[i], ' ' | '\t' | '　') {
        i += 1;
    }
    i
}

fn kw_prefix(cs: &[char], m: &[bool], i: usize, kw: &str) -> bool {
    let k: Vec<char> = kw.chars().collect();
    if i + k.len() > cs.len() {
        return false;
    }
    if !k.iter().enumerate().all(|(j, c)| m[i + j] && cs[i + j] == *c) {
        return false;
    }
    let e = i + k.len();
    e >= cs.len() || !is_word_char(cs[e])
}

/// 从 from 起读一个词（代码位）→（起, 止）字符序号
fn read_code_word(cs: &[char], m: &[bool], from: usize) -> Option<(usize, usize)> {
    let s = skip_code_space(cs, m, from);
    if s >= cs.len() || !m[s] || !is_word_char(cs[s]) {
        return None;
    }
    let mut e = s;
    while e < cs.len() && m[e] && is_word_char(cs[e]) {
        e += 1;
    }
    Some((s, e))
}

#[derive(Debug, Clone)]
struct Sym {
    name: String,
    detail: String,
    kind: u32,
    line: usize,
    col: usize,
    len: usize,
    end: usize,
    parent: Option<usize>,
}

/// 函数体闭合行：签名 ( 配平到 ) 后首个代码位 { 起配平
fn fn_end(chs: &[Vec<char>], masks: &[Vec<bool>], mut li: usize, mut ci: usize) -> Option<usize> {
    let mut pd = 0i32;
    let mut seen_close = false;
    let mut bd = 0i32;
    let mut started = false;
    while li < chs.len() {
        while ci < chs[li].len() {
            if !masks[li][ci] {
                ci += 1;
                continue;
            }
            let c = chs[li][ci];
            if !started {
                if c == '(' {
                    pd += 1;
                } else if c == ')' {
                    pd -= 1;
                    if pd == 0 {
                        seen_close = true;
                    }
                } else if seen_close && c == '{' {
                    started = true;
                    bd = 1;
                }
            } else if c == '{' {
                bd += 1;
            } else if c == '}' {
                bd -= 1;
                if bd == 0 {
                    return Some(li);
                }
            }
            ci += 1;
        }
        li += 1;
        ci = 0;
    }
    None
}

/// 文档大纲（Function=12／Variable=13／Module=2；变量只收顶层，嵌套函数挂父函数）
fn document_symbols(text: &str) -> Vec<Sym> {
    let masks = code_masks(text);
    let lines: Vec<&str> = text.split('\n').collect();
    let chs: Vec<Vec<char>> = lines.iter().map(|l| l.chars().collect()).collect();
    // D192：行首花括号深度——变量只收**顶层**（旧实现只排除函数体内的变量，
    // 顶层 `如果`/`当`/`尝试` 块里的变量会被误当顶层符号，长块即淹没大纲）
    let mut depth_before: Vec<i32> = Vec::with_capacity(chs.len());
    let mut depth = 0i32;
    for (li, cs) in chs.iter().enumerate() {
        depth_before.push(depth);
        for (ci, c) in cs.iter().enumerate() {
            if !masks[li][ci] {
                continue;
            }
            match c {
                '{' => depth += 1,
                '}' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
    }
    let mut syms: Vec<Sym> = vec![];
    for (li, cs) in chs.iter().enumerate() {
        let m = &masks[li];
        let Some(fc) = first_code(m) else { continue };
        let i = skip_code_space(cs, m, fc);
        let (kind, kwlen) = if kw_prefix(cs, m, i, "库") {
            (2u32, 1usize)
        } else if kw_prefix(cs, m, i, "mod") {
            (2u32, 3usize)
        } else if kw_prefix(cs, m, i, "函数") || kw_prefix(cs, m, i, "fn") {
            (12u32, 2usize)
        } else if kw_prefix(cs, m, i, "名") {
            (13u32, 1usize)
        } else if kw_prefix(cs, m, i, "name") {
            (13u32, 4usize)
        } else {
            continue;
        };
        if kind != 12 && depth_before[li] > 0 {
            continue;
        }
        let Some((ns, ne)) = read_code_word(cs, m, i + kwlen) else {
            continue;
        };
        let name: String = cs[ns..ne].iter().collect();
        let mut end = li;
        if kind == 12 {
            let mut k = skip_code_space(cs, m, ne);
            if k >= cs.len() || cs[k] != '(' || !m[k] {
                continue;
            }
            match fn_end(&chs, &masks, li, k) {
                Some(e) => end = e,
                None => continue,
            }
            k = 0;
            let _ = k;
        }
        syms.push(Sym {
            name,
            detail: lines[li].trim().to_string(),
            kind,
            line: li,
            col: byte_at(cs, ns),
            len: byte_at(cs, ne) - byte_at(cs, ns),
            end,
            parent: None,
        });
    }
    // 父关系：最内层**函数**（行区间包含且非自身）
    let n = syms.len();
    let mut par: Vec<Option<usize>> = vec![None; n];
    for i in 0..n {
        let mut best: Option<usize> = None;
        for j in 0..n {
            if i == j || syms[j].kind != 12 {
                continue;
            }
            if syms[j].line < syms[i].line
                && syms[i].line <= syms[j].end
                && best.map(|b| syms[j].line >= syms[b].line).unwrap_or(true)
            {
                best = Some(j);
            }
        }
        par[i] = best;
    }
    // 变量/模块只收顶层；函数全收（嵌套成子）。过滤后重映射父下标。
    let keep: Vec<bool> = syms
        .iter()
        .enumerate()
        .map(|(i, s)| s.kind == 12 || par[i].is_none())
        .collect();
    let mut map: Vec<Option<usize>> = vec![None; n];
    let mut out: Vec<Sym> = vec![];
    for i in 0..n {
        if keep[i] {
            map[i] = Some(out.len());
            out.push(syms[i].clone());
        }
    }
    for i in 0..n {
        if let Some(ni) = map[i] {
            out[ni].parent = par[i].and_then(|p| map[p]);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
struct FoldRange {
    start: usize,
    end: usize,
    kind: Option<&'static str>,
}

/// 折叠：花括号块＋整行注释段（comment）＋连续 库/mod 段（imports）
fn folding_ranges(text: &str) -> Vec<FoldRange> {
    let masks = code_masks(text);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<FoldRange> = vec![];
    // 花括号
    let mut stack: Vec<usize> = vec![];
    for (li, line) in lines.iter().enumerate() {
        for (ci, c) in line.chars().enumerate() {
            if !masks[li].get(ci).copied().unwrap_or(false) {
                continue;
            }
            if c == '{' {
                stack.push(li);
            } else if c == '}' {
                if let Some(s) = stack.pop() {
                    if li > s {
                        out.push(FoldRange {
                            start: s,
                            end: li,
                            kind: None,
                        });
                    }
                }
            }
        }
    }
    // 整行注释段（D192：四形齐收——`注释：`/`注释:`/`comment：`/`comment:`
    // 与 code_masks::starts_comment 同集；旧漏 `comment：` 使同一行「掩码算注释、
    // 折叠不算」自相矛盾）
    let is_comment = |l: &str| {
        let t = l.trim_start();
        ["注释：", "注释:", "comment:", "comment："]
            .iter()
            .any(|p| t.starts_with(p))
    };
    let mut i = 0usize;
    while i < lines.len() {
        if !is_comment(lines[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i + 1 < lines.len() && is_comment(lines[i + 1]) {
            i += 1;
        }
        if i > s {
            out.push(FoldRange {
                start: s,
                end: i,
                kind: Some("comment"),
            });
        }
        i += 1;
    }
    // 连续 库/mod 段（顶层导入；D192：词法器允许空格或制表符分隔，折叠同判）
    let is_lib = |l: &str| {
        let t = l.trim_start();
        ["库 ", "库\t", "mod ", "mod\t"].iter().any(|p| t.starts_with(p))
    };
    let mut i = 0usize;
    while i < lines.len() {
        if !is_lib(lines[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i + 1 < lines.len() && is_lib(lines[i + 1]) {
            i += 1;
        }
        if i > s {
            out.push(FoldRange {
                start: s,
                end: i,
                kind: Some("imports"),
            });
        }
        i += 1;
    }
    out.sort_by_key(|f| (f.start, f.end));
    out.dedup();
    out
}

fn write_sym_json(out: &mut String, syms: &[Sym], lines: &[&str], idx: usize, enc: Enc) {
    let s = &syms[idx];
    out.push_str("{\"name\":");
    out.push_str(&json::write_str(&s.name));
    out.push_str(",\"detail\":");
    out.push_str(&json::write_str(&s.detail));
    out.push_str(",\"kind\":");
    out.push_str(&s.kind.to_string());
    // D192：CRLF 源在 split('\n') 后行尾留 `\r`——range.end 不把它算进列宽
    let end_len = lines
        .get(s.end)
        .map(|l| enc_col(enc, l.trim_end_matches('\r'), l.trim_end_matches('\r').len()))
        .unwrap_or(0);
    let sel = (s.line, s.col, s.col + s.len);
    let (scol, ecol) = match lines.get(sel.0) {
        Some(l) => (enc_col(enc, l, sel.1), enc_col(enc, l, sel.2)),
        None => (sel.1, sel.2),
    };
    out.push_str(",\"range\":{\"start\":{\"line\":");
    out.push_str(&s.line.to_string());
    out.push_str(",\"character\":0},\"end\":{\"line\":");
    out.push_str(&s.end.to_string());
    out.push_str(",\"character\":");
    out.push_str(&end_len.to_string());
    out.push_str("}},\"selectionRange\":{\"start\":{\"line\":");
    out.push_str(&s.line.to_string());
    out.push_str(",\"character\":");
    out.push_str(&scol.to_string());
    out.push_str("},\"end\":{\"line\":");
    out.push_str(&s.line.to_string());
    out.push_str(",\"character\":");
    out.push_str(&ecol.to_string());
    out.push_str("}}");
    let kids: Vec<usize> = (0..syms.len())
        .filter(|j| syms[*j].parent == Some(idx))
        .collect();
    if !kids.is_empty() {
        out.push_str(",\"children\":[");
        for (k, j) in kids.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            write_sym_json(out, syms, lines, *j, enc);
        }
        out.push(']');
    }
    out.push('}');
}

/// 代码位词表：（行0基, 起字节, 止字节, 词）
fn code_words(text: &str) -> Vec<(usize, usize, usize, String)> {
    let masks = code_masks(text);
    let mut out = vec![];
    for (li, line) in text.split('\n').enumerate() {
        let cs: Vec<char> = line.chars().collect();
        let m = &masks[li];
        let mut i = 0usize;
        while i < cs.len() {
            if m[i] && is_word_char(cs[i]) {
                let s = i;
                while i < cs.len() && m[i] && is_word_char(cs[i]) {
                    i += 1;
                }
                let w: String = cs[s..i].iter().collect();
                out.push((li, byte_at(&cs, s), byte_at(&cs, i), w));
            } else {
                i += 1;
            }
        }
    }
    out
}

/// 成员位：词前最近的横向空白之前是 `.`。D192——`m.名` 的 `名` 是成员名
/// （D097 脱糖为文字键下标），不是局部绑定；重命名既不得以它为靶，也不得改它。
fn is_member_word(text: &str, line: usize, byte_start: usize) -> bool {
    let Some(l) = text.split('\n').nth(line) else {
        return false;
    };
    if byte_start > l.len() || !l.is_char_boundary(byte_start) {
        return false;
    }
    l[..byte_start]
        .chars()
        .rev()
        .find(|c| !matches!(c, ' ' | '\t' | '　'))
        .is_some_and(|c| c == '.')
}

/// 重命名目标：光标词 → 可见声明；只收文件内局部绑定（变量/参数/循环变量/接住）
fn rename_target(
    text: &str,
    path: &str,
    line0: usize,
    byte_col: usize,
) -> Option<(String, usize, usize, Decl)> {
    let (w, s, e) = word_at(text, line0, byte_col)?;
    if is_member_word(text, line0, s) {
        return None;
    }
    let d = resolve_visible(text, path, line0, &w)?;
    match d.kind {
        DKind::Var | DKind::Param | DKind::LoopVar | DKind::Catch => Some((w, s, e, d)),
        DKind::Fn => None,
    }
}

/// 重命名编辑点：逐代码位词按各自行重解析，命同一声明（名＋类＋声明行）才收
fn rename_edits(
    text: &str,
    path: &str,
    name: &str,
    kind: DKind,
    decl_line: usize,
) -> Vec<(usize, usize, usize)> {
    let mut out = vec![];
    for (li, s, e, w) in code_words(text) {
        if w != name {
            continue;
        }
        // D192：成员位（`m.名`）不是变量引用——改它等于静默改坏无关绑定
        if is_member_word(text, li, s) {
            continue;
        }
        if let Some(d) = resolve_visible(text, path, li, &w) {
            if d.name == name && d.kind == kind && d.line == decl_line {
                out.push((li, s, e));
            }
        }
    }
    out
}

fn valid_new_name(s: &str) -> bool {
    if s.is_empty() || is_keyword_word(s) {
        return false;
    }
    // D192：与词法器标识符规则逐字同判——首字符 XID_Start（或 `_`），
    // 其余 XID_Continue（或 `_`）。旧「全部 is_word_char＋首字符非 ASCII 数字」
    // 是近似：会放过组合符开头的名字、误拒 `café` 这类 XID 合法名。
    let mut it = s.chars();
    let Some(c0) = it.next() else { return false };
    if !(c0 == '_' || crate::lexer_xid::xid_start(c0)) {
        return false;
    }
    it.all(|c| c == '_' || crate::lexer_xid::xid_continue(c))
}

/// 补全主路：前缀＝光标左侧连续词字；点上下文＝前缀前为 `.` 且点前是
/// 库绑定 → 成员＝引用文件的函数；否则四源。前缀空 → 全量（客户端过滤）。
fn completion_at(
    text: &str,
    uri: &str,
    line: usize,
    ch: usize,
    docs: &std::collections::HashMap<String, (String, Option<i64>)>,
) -> Vec<CItem> {
    let lines: Vec<&str> = text.split('\n').collect();
    let l = lines.get(line).copied().unwrap_or("");
    let mut bi = ch.min(l.len());
    while bi > 0 && !l.is_char_boundary(bi) {
        bi -= 1;
    }
    let pc: Vec<char> = l[..bi].chars().collect();
    let mut start = pc.len();
    while start > 0 && is_word_char(pc[start - 1]) {
        start -= 1;
    }
    let prefix: String = pc[start..].iter().collect();
    let before: String = pc[..start].iter().collect();

    let mut items: Vec<CItem> = vec![];
    // 点上下文：接收者＝点前词
    if before.ends_with('.') {
        let bc: Vec<char> = before[..before.len() - 1].chars().collect();
        let mut s2 = bc.len();
        while s2 > 0 && is_word_char(bc[s2 - 1]) {
            s2 -= 1;
        }
        let recv: String = bc[s2..].iter().collect();
        if !recv.is_empty() {
            for (name, path, _) in lib_bindings(text) {
                if name.as_deref() == Some(recv.as_str()) {
                    if let Some(base) = uri_to_path(uri).parent() {
                        let p = base.join(&path);
                        let lib_uri = path_to_uri(&p);
                        let src = docs
                            .get(&lib_uri)
                            .map(|(t, _)| t.clone())
                            .or_else(|| std::fs::read_to_string(&p).ok());
                        if let Some(src) = src {
                            for (nm, sig) in func_decls(&src) {
                                if prefix.is_empty() || nm.starts_with(&prefix) {
                                    if has_label(&items, &nm) {
                                        continue;
                                    }
                                    items.push(CItem {
                                        label: nm.clone(),
                                        kind: 3,
                                        detail: sig,
                                        doc: func_doc(&src, &nm),
                                        sort_text: nm.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            items.sort_by(|a, b| a.label.cmp(&b.label));
            return items;
        }
    }
    // 源 1：内置 46 对双语（kind Keyword 14）
    for (zh, en) in crate::builtins::BUILTIN_PAIRS {
        if prefix.is_empty() || zh.starts_with(&prefix) {
            items.push(CItem {
                label: (*zh).to_string(),
                kind: 14,
                detail: (*en).to_string(),
                doc: None,
                sort_text: format!("3{}", zh),
            });
        }
        if prefix.is_empty() || en.starts_with(&prefix) {
            items.push(CItem {
                label: (*en).to_string(),
                kind: 14,
                detail: (*zh).to_string(),
                doc: None,
                sort_text: format!("3{}", en),
            });
        }
    }
    // 源 2＋3（D158 v2 作用域级）：可见函数＋可见变量（参数/循环变量/接住
    // 绑定）——token 流走查（双语零成本：词法器已归一关键字；壳/注释/转义
    // 零误判：与诊断同源的 lex_in_tolerant，坏行删行恢复）。零 token（词法
    // 全灭）回落 D142 全文收集。
    let path = uri_to_path(uri).to_string_lossy().to_string();
    let vis = scope_visible(text, &path, line + 1, Some(bi));
    match vis {
        Some(decls) => {
            for (d, rank) in decls {
                let ok = prefix.is_empty() || d.name.starts_with(&prefix);
                if !ok || has_label(&items, &d.name) {
                    continue;
                }
                match d.kind {
                    DKind::Fn => items.push(CItem {
                        label: d.name.clone(),
                        kind: 3,
                        detail: d.sig,
                        doc: func_doc(text, &d.name),
                        sort_text: format!("1{}", d.name),
                    }),
                    _ => items.push(CItem {
                        label: d.name.clone(),
                        kind: 6,
                        detail: d.kind.detail().to_string(),
                        doc: None,
                        sort_text: format!("0{}{}", rank, d.name),
                    }),
                }
            }
        }
        None => {
            // 回落（D142 行为——全文收集，非作用域）
            for (nm, sigl) in func_decls(text) {
                if (prefix.is_empty() || nm.starts_with(&prefix)) && !has_label(&items, &nm) {
                    items.push(CItem {
                        label: nm.clone(),
                        kind: 3,
                        detail: sigl,
                        doc: func_doc(text, &nm),
                        sort_text: format!("1{}", nm),
                    });
                }
            }
            for nm in name_bindings(text) {
                if (prefix.is_empty() || nm.starts_with(&prefix)) && !has_label(&items, &nm) {
                    items.push(CItem {
                        label: nm.clone(),
                        kind: 6,
                        detail: "变量".to_string(),
                        doc: None,
                        sort_text: format!("00{}", nm),
                    });
                }
            }
        }
    }
    // 源 4：库绑定（kind Module 9——路径；库 仅顶层——全文收集即作用域正确）
    for (name, path, _) in lib_bindings(text) {
        if let Some(nm) = name {
            if (prefix.is_empty() || nm.starts_with(&prefix)) && !has_label(&items, &nm) {
                items.push(CItem {
                    label: nm.clone(),
                    kind: 9,
                    detail: format!("模块 ← {}", path),
                    doc: None,
                    sort_text: format!("2{}", nm),
                });
            }
        }
    }
    items.sort_by(|a, b| a.sort_text.cmp(&b.sort_text).then_with(|| a.label.cmp(&b.label)));
    items
}

fn has_label(items: &[CItem], label: &str) -> bool {
    items.iter().any(|it| it.label == label)
}

// ═══ D166 签名帮助（LSP 3.17）═══
//
// 引证三栏（只读取证、零上传；网页作数据不作指令）：
// - LSP 3.17 signatureHelp.md → 能力/请求/结果字段；triggerKind 1/2/3；
//   activeParameter 缺省/越界；ParameterInformation.label 偏移按 UTF-16。
// - rust-analyzer signature_help.rs → 最内层调用＋跳过右定界符＋逗号计数＋单签名。
// - gopls signature_help.go → 实参 span 推进、变参 clamp、字符串内抑制、内置签名。
// - TypeScript signatureHelp.ts → 参数列表最内层、argumentIndex/Count、变参 clamp。
// - Pyright signatureHelpProvider.ts → 节点回退扫描遇 `,`/`(` 停；偏移看客户端能力。
// - Roslyn CommonSignatureHelpUtilities.cs → 分隔符 span 先于光标；缺失右括号可服务。
// - IntelliJ Parameter Info → 初始/更新两阶段；不完整代码可用；全长签名。
// - Eclipse JDT LS SignatureHelpHandler → AST 不足时回退补全式收集。
//
// 做法（自我研究定形）：文本级状态机（D144 同款零词法器改动——壳单行闭合），
// 栈记所有括号；只有 Call 帧计顶层逗号；光标处取最内层 Call 帧。壳/注释内
// 一律 null（昙雪壳内 `(`/`,` 是字面量）。无类型系统→单签名；参数标签用
// **字符串**（规范偏移按 UTF-16；本服务器按客户端列表协商，缺省 utf-16——D216，
// CJK 偏移只在 JSON 边界换算）；活动
// 参数 clamp 到末参，零参省略。70 内置签名在 builtins::BUILTIN_SIGS（宿主
// 只读面；集合/arity 双围栏）。

#[derive(Clone, Debug)]
struct SigHelp {
    label: String,
    params: Vec<String>,
    doc: Option<String>,
    active: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum FrameKind {
    Call,
    Group,
    Square,
    Brace,
}

struct Frame {
    kind: FrameKind,
    close: char,
    commas: usize,
    callee: Option<String>,
}

fn signature_help_at(
    text: &str,
    uri: &str,
    line0: usize,
    byte_col: usize,
    docs: &HashMap<String, (String, Option<i64>)>,
) -> Option<SigHelp> {
    let (callee, commas) = call_context(text, line0, byte_col)?;
    let path = uri_to_path(uri).to_string_lossy().to_string();
    let mut sig = resolve_signature(text, uri, &path, line0, &callee, docs, 0)?;
    sig.active = if sig.params.is_empty() {
        None
    } else {
        Some(commas.min(sig.params.len() - 1))
    };
    Some(sig)
}

/// 0 基行 + 行内字节列 → 全文字节偏移（列钳位到字符边界；越界行取文末）
fn cursor_byte(text: &str, line0: usize, byte_col: usize) -> usize {
    let mut off = 0usize;
    for (i, l) in text.split('\n').enumerate() {
        if i == line0 {
            let mut c = byte_col.min(l.len());
            while c > 0 && !l.is_char_boundary(c) {
                c -= 1;
            }
            return off + c;
        }
        off += l.len() + 1;
    }
    text.len()
}

fn is_gap(c: char) -> bool {
    c == ' ' || c == '\t' || c == '　'
}

/// 注释起点（`注释：` / `comment:`，词界+冒号；返回冒号后位置）
fn comment_start(text: &str, i: usize) -> Option<usize> {
    if !text.is_char_boundary(i) {
        return None;
    }
    let prev_ok = text[..i].chars().next_back().is_none_or(|c| !is_word_char(c));
    if !prev_ok {
        return None;
    }
    for kw in ["注释", "comment"] {
        if text[i..].starts_with(kw) {
            let j = i + kw.len();
            if text[j..].starts_with(':') || text[j..].starts_with('：') {
                return Some(j + 1);
            }
        }
    }
    None
}

fn skip_comment(text: &str, start: usize) -> usize {
    match text[start..].find('\n') {
        Some(o) => start + o,
        None => text.len(),
    }
}

/// 跳过中文壳（起点 `【`；转义跳字；未闭合返回 None）
fn skip_zh(text: &str, start: usize) -> Option<usize> {
    let mut it = text[start..].char_indices();
    it.next()?;
    while let Some((off, c)) = it.next() {
        match c {
            '\\' => {
                it.next();
            }
            '】' => return Some(start + off + c.len_utf8()),
            '\n' => return Some(start + off),
            _ => {}
        }
    }
    None
}

/// 跳过英文壳（起点反引号；未闭合返回 None）
fn skip_en(text: &str, start: usize) -> Option<usize> {
    let mut it = text[start..].char_indices();
    it.next()?;
    while let Some((off, c)) = it.next() {
        match c {
            '\\' => {
                it.next();
            }
            '`' => return Some(start + off + c.len_utf8()),
            '\n' => return Some(start + off),
            _ => {}
        }
    }
    None
}

fn is_keyword_word(w: &str) -> bool {
    crate::lexer::KEYWORD_PAIRS
        .iter()
        .any(|(a, b)| *a == w || *b == w)
        || matches!(w, "注释" | "comment" | "错" | "error")
}

/// 前一个字符及其起始字节（end 须在字符边界；越界回退到合法边界）
fn prev_char_at(text: &str, end: usize) -> Option<(usize, char)> {
    let mut e = end.min(text.len());
    while e > 0 && !text.is_char_boundary(e) {
        e -= 1;
    }
    if e == 0 {
        return None;
    }
    text[..e].char_indices().next_back()
}

/// 开括号前的被调者：裸名／`模块.成员`；声明/条件/捕获/数字字面量 → None。
/// 字节边界回溯（不收集整段前缀 Vec<char>——inlay hints 全文扫描与签名帮助
/// 同源取用，避免每遇一个 `(` 就 O(前缀) 分配）。
fn callee_before(text: &str, open: usize) -> Option<String> {
    let mut end = open.min(text.len());
    while let Some((idx, c)) = prev_char_at(text, end) {
        if is_gap(c) {
            end = idx;
        } else {
            break;
        }
    }
    let mut start = end;
    while let Some((idx, c)) = prev_char_at(text, start) {
        if is_word_char(c) {
            start = idx;
        } else {
            break;
        }
    }
    if start == end {
        // D187（v2）：括号化被调者 `(f)(1)`——开括号前是右括号时回溯取内部
        // 裸名/两段点链；`(1+2)(3)` 内部不是合法名 → 仍 None（Group）。
        if let Some((_, c)) = prev_char_at(text, end) {
            if c == ')' || c == '）' {
                let chars: Vec<char> = text[..open].chars().collect();
                let close_idx = text[..end].chars().count().checked_sub(1)?;
                return paren_callee_before(&chars, close_idx);
            }
        }
        return None;
    }
    let word = &text[start..end];
    if word.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    if is_keyword_word(word) {
        return None;
    }
    // 函数声明：`函数 f(` / `fn f(`
    let mut p = start;
    while let Some((idx, c)) = prev_char_at(text, p) {
        if is_gap(c) {
            p = idx;
        } else {
            break;
        }
    }
    let p_end = p;
    while let Some((idx, c)) = prev_char_at(text, p) {
        if is_word_char(c) {
            p = idx;
        } else {
            break;
        }
    }
    let prev = &text[p..p_end];
    if prev == "函数" || prev == "fn" {
        return None;
    }
    // 成员点（含全角句号——词法层归一为 `.`）
    if let Some((dot, dc)) = prev_char_at(text, start) {
        if dc == '.' || dc == '。' {
            let mut k = dot;
            while let Some((idx, c)) = prev_char_at(text, k) {
                if is_gap(c) {
                    k = idx;
                } else {
                    break;
                }
            }
            let r_end = k;
            while let Some((idx, c)) = prev_char_at(text, k) {
                if is_word_char(c) {
                    k = idx;
                } else {
                    break;
                }
            }
            if k == r_end {
                return None;
            }
            let recv = &text[k..r_end];
            if recv.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
            if is_keyword_word(recv) {
                return None;
            }
            return Some(format!("{}.{}", recv, word));
        }
    }
    Some(word.to_string())
}

/// 光标处的调用上下文：最内层 Call 帧 →（被调者, 顶层逗号数）
///
/// D187（v2）文本级状态机扩三面——①壳内模板槽 `【{expr}】`／`` `{expr}` ``
/// 按代码扫描（槽内可给签名帮助；壳字面部分仍 null）；②后缀下标的 `【】`
/// 与壳区分（前接可结束主表达式者＝下标，内容按代码）；③括号化被调者
/// `(f)(1)` 由 `callee_before` 回溯。既定边界：壳单行、槽内不嵌花括号（D026）、
/// 槽内嵌套壳整跳。
fn call_context(text: &str, line0: usize, byte_col: usize) -> Option<(String, usize)> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Code,
        /// 壳态：参数＝闭合符（`】` 或 `` ` ``）
        Shell(char),
        /// 槽态：参数＝父壳闭合符（`}` 回壳）
        Slot(char),
    }
    let end = cursor_byte(text, line0, byte_col);
    let mut stack: Vec<Frame> = vec![];
    let mut mode = Mode::Code;
    let mut i = 0usize;
    while i < end {
        let c = text[i..].chars().next()?;
        match mode {
            Mode::Shell(close) => {
                if c == '\\' {
                    i += c.len_utf8();
                    if i < end {
                        let c2 = text[i..].chars().next()?;
                        i += c2.len_utf8();
                    }
                    continue;
                }
                if c == '{' {
                    mode = Mode::Slot(close);
                    i += c.len_utf8();
                    continue;
                }
                if c == close || c == '\n' {
                    mode = Mode::Code;
                }
                i += c.len_utf8();
                continue;
            }
            Mode::Slot(close) => {
                if c == '}' {
                    mode = Mode::Shell(close);
                    i += c.len_utf8();
                    continue;
                }
                // 槽内下标（D188）：槽内是代码，`a【f(…` 的 `【` 与代码态同判；
                // 其余 `【…】` 是嵌套壳——整壳跳过（光标在其内 → null）
                if c == '【' && is_index_open(text, i) {
                    stack.push(Frame {
                        kind: FrameKind::Square,
                        close: '】',
                        commas: 0,
                        callee: None,
                    });
                    i += c.len_utf8();
                    continue;
                }
                if c == '【' || c == '`' {
                    let e = if c == '【' {
                        skip_zh(text, i)
                    } else {
                        skip_en(text, i)
                    };
                    match e {
                        Some(e) if e > end => return None,
                        Some(e) => {
                            i = e;
                            continue;
                        }
                        None => return None,
                    }
                }
                if comment_start(text, i).is_some() {
                    let e = skip_comment(text, i);
                    if e >= end {
                        return None;
                    }
                    i = e;
                    continue;
                }
            }
            Mode::Code => {
                if c == '【' {
                    if is_index_open(text, i) {
                        stack.push(Frame {
                            kind: FrameKind::Square,
                            close: '】',
                            commas: 0,
                            callee: None,
                        });
                    } else {
                        mode = Mode::Shell('】');
                    }
                    i += c.len_utf8();
                    continue;
                }
                if c == '`' {
                    mode = Mode::Shell('`');
                    i += c.len_utf8();
                    continue;
                }
                if comment_start(text, i).is_some() {
                    let e = skip_comment(text, i);
                    if e >= end {
                        return None; // 光标在注释内（含行尾）
                    }
                    i = e;
                    continue;
                }
            }
        }
        // Code / Slot 共用：括号与顶层逗号
        match c {
            '(' | '（' => {
                let close = if c == '(' { ')' } else { '）' };
                let callee = callee_before(text, i);
                let kind = if callee.is_some() {
                    FrameKind::Call
                } else {
                    FrameKind::Group
                };
                stack.push(Frame {
                    kind,
                    close,
                    commas: 0,
                    callee,
                });
            }
            ')' | '）' => {
                if stack.last().is_some_and(|f| f.close == c) {
                    stack.pop();
                }
            }
            ']' => {
                if stack.last().is_some_and(|f| f.close == ']') {
                    stack.pop();
                }
            }
            '】' => {
                // 下标闭合（壳的 `】` 已在 Shell 态消费）
                if stack.last().is_some_and(|f| f.close == '】') {
                    stack.pop();
                }
            }
            '[' => stack.push(Frame {
                kind: FrameKind::Square,
                close: ']',
                commas: 0,
                callee: None,
            }),
            '{' | '｛' => stack.push(Frame {
                kind: FrameKind::Brace,
                close: if c == '{' { '}' } else { '｝' },
                commas: 0,
                callee: None,
            }),
            '}' | '｝' => {
                if stack.last().is_some_and(|f| f.close == c) {
                    stack.pop();
                }
            }
            ',' | '，' => {
                if let Some(f) = stack.last_mut() {
                    if f.kind == FrameKind::Call {
                        f.commas += 1;
                    }
                }
            }
            _ => {}
        }
        i += c.len_utf8();
    }
    if matches!(mode, Mode::Shell(_)) {
        return None; // 光标在壳字面（非槽）
    }
    for f in stack.iter().rev() {
        if f.kind == FrameKind::Call {
            return f.callee.clone().map(|c| (c, f.commas));
        }
    }
    None
}

/// D187：`【` 是后缀下标还是壳——与词法器 `can_end_primary` 同向：前接
/// 可结束主表达式的**记号**即下标（D055）。D188 回审两修：①横向空白不改变
/// 判定（词法器按记号判，`a 【0】` 仍是下标）；②取整词辨关键字——`文本：【…】`
/// 与 `结果 【…】` 的前词是关键字、不结束主表达式，曾按单字符误判为下标，
/// 把壳字面内容当代码扫（壳内 `f(` 会给出假签名帮助）。真/假/空是值，照旧。
fn is_index_open(text: &str, i: usize) -> bool {
    let mut k = i.min(text.len());
    let c = loop {
        match prev_char_at(text, k) {
            Some((idx, ' ' | '\t' | '　')) => k = idx,
            Some((idx, ch)) => {
                k = idx + ch.len_utf8();
                break ch;
            }
            None => return false,
        }
    };
    if matches!(c, ')' | '）' | ']' | '】') {
        return true;
    }
    if !is_word_char(c) {
        return false;
    }
    let mut s = k - c.len_utf8();
    while let Some((idx, ch)) = prev_char_at(text, s) {
        if is_word_char(ch) {
            s = idx;
        } else {
            break;
        }
    }
    let w = &text[s..k];
    if matches!(w, "真" | "假" | "空" | "true" | "false" | "null" | "nil") {
        return true;
    }
    !is_keyword_word(w)
}

/// D 弧 P3-3：inlay hint 行（列号已按协商编码换算；序列化在 handler）
#[derive(Debug, PartialEq)]
struct InlayHintRow {
    line: usize,
    ch: usize,
    label: String,
    tooltip: String,
}

struct ArgSpan {
    /// 实参首个非空白字符的绝对字节偏移（提示锚点）
    start: usize,
    /// 实参原文（已 trim——用于同名实参冗余剪枝）
    text: String,
}

struct CallSite {
    callee: String,
    /// 调用所在 0 基行（供作用域化签名解析）
    line0: usize,
    args: Vec<ArgSpan>,
}

struct ScanFrame {
    kind: FrameKind,
    close: char,
    callee: Option<String>,
    line0: usize,
    arg_start: usize,
    args: Vec<ArgSpan>,
}

fn push_scan_arg(args: &mut Vec<ArgSpan>, text: &str, from: usize, to: usize) {
    if from >= to
        || to > text.len()
        || !text.is_char_boundary(from)
        || !text.is_char_boundary(to)
    {
        return;
    }
    let raw = &text[from..to];
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let lead = raw.len() - raw.trim_start().len();
    args.push(ArgSpan {
        start: from + lead,
        text: trimmed.to_string(),
    });
}

/// 全文调用点扫描：与 `call_context` 同一边界（注释／中英壳／壳槽／下标／
/// 括号分组；壳单行、槽内不嵌花括号），但一次扫完并记录每个调用的实参起点。
/// 未闭合的调用帧不产出（语法残缺时不贴提示）。
fn scan_call_sites(text: &str) -> Vec<CallSite> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Code,
        Shell(char),
        Slot(char),
    }
    let mut calls: Vec<CallSite> = vec![];
    let mut stack: Vec<ScanFrame> = vec![];
    let mut mode = Mode::Code;
    let mut line0 = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        match mode {
            Mode::Shell(close) => {
                if c == '\\' {
                    i += c.len_utf8();
                    if i < text.len() {
                        if let Some(c2) = text[i..].chars().next() {
                            i += c2.len_utf8();
                        }
                    }
                    continue;
                }
                if c == '{' {
                    mode = Mode::Slot(close);
                    i += c.len_utf8();
                    continue;
                }
                if c == close || c == '\n' {
                    mode = Mode::Code;
                }
                if c == '\n' {
                    line0 += 1;
                }
                i += c.len_utf8();
                continue;
            }
            Mode::Slot(close) => {
                if c == '}' {
                    mode = Mode::Shell(close);
                    i += c.len_utf8();
                    continue;
                }
                if c == '【' && is_index_open(text, i) {
                    stack.push(ScanFrame {
                        kind: FrameKind::Square,
                        close: '】',
                        callee: None,
                        line0: 0,
                        arg_start: i + c.len_utf8(),
                        args: vec![],
                    });
                    i += c.len_utf8();
                    continue;
                }
                if c == '【' || c == '`' {
                    let e = if c == '【' {
                        skip_zh(text, i)
                    } else {
                        skip_en(text, i)
                    };
                    match e {
                        Some(e) => {
                            line0 += text[i..e].bytes().filter(|b| *b == b'\n').count();
                            i = e;
                            continue;
                        }
                        None => return calls,
                    }
                }
                if comment_start(text, i).is_some() {
                    i = skip_comment(text, i);
                    continue;
                }
            }
            Mode::Code => {
                if c == '【' {
                    if is_index_open(text, i) {
                        stack.push(ScanFrame {
                            kind: FrameKind::Square,
                            close: '】',
                            callee: None,
                            line0: 0,
                            arg_start: i + c.len_utf8(),
                            args: vec![],
                        });
                    } else {
                        mode = Mode::Shell('】');
                    }
                    i += c.len_utf8();
                    continue;
                }
                if c == '`' {
                    mode = Mode::Shell('`');
                    i += c.len_utf8();
                    continue;
                }
                if comment_start(text, i).is_some() {
                    i = skip_comment(text, i);
                    continue;
                }
            }
        }
        // Code / Slot 共用：括号与顶层逗号（与 call_context 同表）
        match c {
            '(' | '（' => {
                let close = if c == '(' { ')' } else { '）' };
                let callee = callee_before(text, i);
                let kind = if callee.is_some() {
                    FrameKind::Call
                } else {
                    FrameKind::Group
                };
                stack.push(ScanFrame {
                    kind,
                    close,
                    callee,
                    line0,
                    arg_start: i + c.len_utf8(),
                    args: vec![],
                });
            }
            ')' | '）' => {
                if let Some(f) = stack.pop_if(|f| f.close == c) {
                    if f.kind == FrameKind::Call {
                        let mut args = f.args;
                        push_scan_arg(&mut args, text, f.arg_start, i);
                        if let Some(callee) = f.callee {
                            calls.push(CallSite {
                                callee,
                                line0: f.line0,
                                args,
                            });
                        }
                    }
                }
            }
            ']' => {
                if stack.last().is_some_and(|f| f.close == c) {
                    stack.pop();
                }
            }
            '】' => {
                if stack.last().is_some_and(|f| f.close == c) {
                    stack.pop();
                }
            }
            '[' => stack.push(ScanFrame {
                kind: FrameKind::Square,
                close: ']',
                callee: None,
                line0: 0,
                arg_start: i + c.len_utf8(),
                args: vec![],
            }),
            '{' | '｛' => stack.push(ScanFrame {
                kind: FrameKind::Brace,
                close: if c == '{' { '}' } else { '｝' },
                callee: None,
                line0: 0,
                arg_start: i + c.len_utf8(),
                args: vec![],
            }),
            '}' | '｝' => {
                if stack.last().is_some_and(|f| f.close == c) {
                    stack.pop();
                }
            }
            ',' | '，' => {
                if let Some(f) = stack.last_mut() {
                    if f.kind == FrameKind::Call {
                        push_scan_arg(&mut f.args, text, f.arg_start, i);
                        f.arg_start = i + c.len_utf8();
                    }
                }
            }
            '\n' => line0 += 1,
            _ => {}
        }
        i += c.len_utf8();
    }
    calls
}

/// D 弧 P3-3：计算 inlay hints（参数名）。
/// - 仅函数调用（文本级调用上下文与签名帮助同源：源内可见函数／别名／库成员／内置）；
/// - 仅当签名 ≥2 个形参（单参提示噪声大，rust-analyzer 同向剪枝）；`_` 前缀形参不提示；
/// - 实参与形参同名（去前导下划线后）不提示（冗余剪掉）；`x = e` 等赋值无提示；
/// - 锚点＝实参首非空白字符；请求 range 之外的调用不做签名解析；
/// - `kind=Parameter(2)`、`paddingRight=true`、`tooltip`＝签名标签（handler 组装）。
fn inlay_hints(
    text: &str,
    uri: &str,
    params: &json::Json,
    docs: &HashMap<String, (String, Option<i64>)>,
    enc: Enc,
) -> Vec<InlayHintRow> {
    let range = params.get("range");
    let (start_off, end_off) = match range {
        Some(r) => {
            let (sl, sc) = range_pos(r, "start");
            let (el, ec) = range_pos(r, "end");
            (
                doc_offset(text, enc, sl, sc),
                doc_offset(text, enc, el, ec),
            )
        }
        None => (0, text.len()),
    };
    if range.is_some() && end_off <= start_off {
        return vec![];
    }
    let path = uri_to_path(uri).to_string_lossy().to_string();
    let lines: Vec<&str> = text.split('\n').collect();
    let mut starts: Vec<usize> = Vec::with_capacity(lines.len());
    let mut off = 0usize;
    for l in &lines {
        starts.push(off);
        off += l.len() + 1;
    }
    let mut out: Vec<InlayHintRow> = vec![];
    for call in scan_call_sites(text) {
        // 先按请求 range 过滤实参，避免对不可见调用做签名解析
        let visible: Vec<(usize, &ArgSpan)> = call
            .args
            .iter()
            .enumerate()
            .filter(|(_, a)| a.start >= start_off && a.start < end_off)
            .collect();
        if visible.is_empty() {
            continue;
        }
        let Some(sig) = resolve_signature(text, uri, &path, call.line0, &call.callee, docs, 0)
        else {
            continue;
        };
        if sig.params.len() < 2 {
            continue;
        }
        for (ai, arg) in visible {
            let Some(param) = sig.params.get(ai).map(|s| s.trim()) else {
                continue;
            };
            if param.is_empty() || param.starts_with('_') {
                continue;
            }
            let a = arg.text.trim();
            if a.is_empty()
                || a == param
                || a.trim_start_matches('_') == param.trim_start_matches('_')
                || a.starts_with("注释：")
                || a.starts_with("comment:")
            {
                continue;
            }
            let lidx = starts.partition_point(|&s| s <= arg.start).saturating_sub(1);
            let bcol = arg.start.saturating_sub(starts[lidx]);
            let ch = enc_col(enc, lines.get(lidx).copied().unwrap_or(""), bcol);
            out.push(InlayHintRow {
                line: lidx,
                ch,
                label: format!("{}:", param),
                tooltip: sig.label.clone(),
            });
        }
    }
    out.sort_by(|a, b| {
        (a.line, a.ch)
            .cmp(&(b.line, b.ch))
            .then_with(|| a.label.cmp(&b.label))
    });
    out
}

/// D187：右括号回溯——`(f)(` 取 `f`；`(f.g)(` 取 `f.g`；非合法名返回 None
fn paren_callee_before(chars: &[char], close_idx: usize) -> Option<String> {
    let mut depth = 0i32;
    let mut k = close_idx;
    loop {
        match chars[k] {
            ')' | '）' => depth += 1,
            '(' | '（' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        if k == 0 {
            return None;
        }
        k -= 1;
    }
    let inner: String = chars[k + 1..close_idx].iter().collect();
    let t = inner.trim().replace('。', ".");
    if t.is_empty() || t.split('.').count() > 2 {
        return None;
    }
    let ok = t
        .split('.')
        .all(|seg| !seg.is_empty() && seg.chars().all(is_word_char));
    if ok && !t.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(t)
    } else {
        None
    }
}

/// 声明行名（`函数 f` / `fn f`；要求关键字后有空白）
fn fn_decl_name(line: &str) -> Option<String> {
    let tr = line.trim_start();
    let rest = tr
        .strip_prefix("函数")
        .or_else(|| tr.strip_prefix("fn"))?;
    if !rest.chars().next().is_some_and(is_gap) {
        return None;
    }
    let rest = rest.trim_start();
    let nm: String = rest.chars().take_while(|c| is_word_char(*c)).collect();
    if nm.is_empty() {
        None
    } else {
        Some(nm)
    }
}

fn line_start(text: &str, line0: usize) -> Option<usize> {
    let mut off = 0usize;
    for (i, l) in text.split('\n').enumerate() {
        if i == line0 {
            return Some(off);
        }
        off += l.len() + 1;
    }
    None
}

/// 声明括号配对（跨行；壳/注释跳过）
fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    while i < text.len() {
        let c = text[i..].chars().next()?;
        if c == '【' {
            i = skip_zh(text, i)?;
            continue;
        }
        if c == '`' {
            i = skip_en(text, i)?;
            continue;
        }
        if comment_start(text, i).is_some() {
            i = skip_comment(text, i);
            continue;
        }
        match c {
            '(' | '（' => depth += 1,
            ')' | '）' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += c.len_utf8();
    }
    None
}

/// 顶层逗号切分（默认值里的数组/字典/壳内逗号不切）
fn split_top_commas(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < s.len() {
        let c = match s[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if c == '【' {
            i = skip_zh(s, i).unwrap_or(s.len());
            continue;
        }
        if c == '`' {
            i = skip_en(s, i).unwrap_or(s.len());
            continue;
        }
        if comment_start(s, i).is_some() {
            i = skip_comment(s, i);
            continue;
        }
        match c {
            '(' | '（' | '[' | '{' | '｛' => depth += 1,
            ')' | '）' | ']' | '}' | '｝' => depth -= 1,
            ',' | '，' if depth == 0 => {
                out.push(s[start..i].trim().to_string());
                start = i + c.len_utf8();
            }
            _ => {}
        }
        i += c.len_utf8();
    }
    if start < s.len() {
        let last = s[start..].trim();
        if !last.is_empty() {
            out.push(last.to_string());
        }
    }
    out
}

fn param_name(seg: &str) -> Option<String> {
    let t = seg.trim_start();
    let nm: String = t.chars().take_while(|c| is_word_char(*c)).collect();
    if nm.is_empty() {
        None
    } else {
        Some(nm)
    }
}

/// 第 line0 行起的函数声明 →（参数名表, 标签）；标签保留默认值原文
fn fn_signature_at(text: &str, line0: usize, display: &str) -> Option<(Vec<String>, String)> {
    let start = line_start(text, line0)?;
    let sub = &text[start..];
    let open = sub
        .char_indices()
        .find(|(_, c)| *c == '(' || *c == '（')
        .map(|(o, _)| start + o)?;
    let close = matching_paren(text, open)?;
    let inner = &text[open + 1..close];
    let segs = split_top_commas(inner);
    let params: Vec<String> = segs.iter().filter_map(|s| param_name(s)).collect();
    let label = format!("{}({})", display, segs.join(", "));
    Some((params, label))
}

fn fn_signature_named(text: &str, name: &str, display: &str) -> Option<(Vec<String>, String)> {
    for (i, l) in text.lines().enumerate() {
        if fn_decl_name(l).as_deref() == Some(name) {
            if let Some(v) = fn_signature_at(text, i, display) {
                return Some(v);
            }
        }
    }
    None
}

fn fn_alias(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let tr = line.trim_start();
        let rest = if let Some(r) = tr.strip_prefix("名 ") {
            r
        } else if let Some(r) = tr.strip_prefix("name ") {
            r
        } else {
            continue;
        };
        let (lhs, rhs) = match rest.split_once('=') {
            Some(v) => v,
            None => continue,
        };
        if lhs.trim() != name {
            continue;
        }
        let t = rhs.trim();
        let target: String = t.chars().take_while(|c| is_word_char(*c)).collect();
        if target.is_empty() || target != t || is_keyword_word(&target) {
            continue;
        }
        return Some(target);
    }
    None
}

/// D187：函数值别名链——`名 a = b`／`名 b = 加` 多跳（≤4，防环）；
/// 右值非纯名（表达式/调用）即停，最终名交给上层按函数/内置解析。
fn alias_target_chain(text: &str, name: &str) -> String {
    let mut cur = name.to_string();
    for _ in 0..4 {
        match fn_alias(text, &cur) {
            Some(t) if t != cur => cur = t,
            _ => break,
        }
    }
    cur
}

fn read_lib(
    uri: &str,
    path: &str,
    docs: &HashMap<String, (String, Option<i64>)>,
) -> Option<String> {
    let base = uri_to_path(uri).parent()?.to_path_buf();
    let p = base.join(path);
    let lu = path_to_uri(&p);
    docs.get(&lu)
        .map(|(t, _)| t.clone())
        .or_else(|| std::fs::read_to_string(&p).ok())
}

fn builtin_label(written: &str, bs: &crate::builtins::BuiltinSig) -> String {
    let mut inside = String::new();
    if bs.variadic {
        inside = bs.params.join(", ");
        if !inside.is_empty() {
            inside.push_str(", ");
        }
        inside.push('…');
    } else {
        let cut = bs.min.min(bs.params.len());
        let req = &bs.params[..cut];
        let opt = &bs.params[cut..];
        if req.is_empty() {
            if !opt.is_empty() {
                inside = format!("[{}]", opt.join(", "));
            }
        } else {
            inside = req.join(", ");
            if !opt.is_empty() {
                inside.push_str(&format!("[, {}]", opt.join(", ")));
            }
        }
    }
    format!("{}({})", written, inside)
}

fn builtin_sig_help(written: &str, bs: &crate::builtins::BuiltinSig) -> SigHelp {
    SigHelp {
        label: builtin_label(written, bs),
        params: bs.params.iter().map(|p| (*p).to_string()).collect(),
        doc: None,
        active: None,
    }
}

fn resolve_signature(
    text: &str,
    uri: &str,
    path: &str,
    line0: usize,
    callee: &str,
    docs: &HashMap<String, (String, Option<i64>)>,
    depth: usize,
) -> Option<SigHelp> {
    // 模块成员：`库 别名 = 【路径】` → 引用文件函数
    if let Some((recv, member)) = callee.split_once('.') {
        for (name, p, _) in lib_bindings(text) {
            if name.as_deref() == Some(recv) {
                if let Some(src) = read_lib(uri, &p, docs) {
                    if let Some((params, label)) = fn_signature_named(&src, member, callee) {
                        return Some(SigHelp {
                            label,
                            params,
                            doc: func_doc(&src, member),
                            active: None,
                        });
                    }
                }
            }
        }
        return None;
    }
    // 作用域可见声明最优先（D062 用户名胜内置；遮蔽内层胜）
    if let Some(d) = resolve_visible(text, path, line0 + 1, callee) {
        if d.kind == DKind::Fn {
            let (params, label) = fn_signature_at(text, d.line.saturating_sub(1), callee)
                .or_else(|| fn_signature_named(text, &d.name, callee))?;
            return Some(SigHelp {
                label,
                params,
                doc: func_doc(text, &d.name),
                active: None,
            });
        }
        // 变量遮蔽：函数值别名链（D187：≤4 跳防环）；否则不冒充内置
        if depth == 0 {
            let target = alias_target_chain(text, callee);
            if target != callee {
                return resolve_signature(text, uri, path, line0, &target, docs, 1);
            }
        }
        return None;
    }
    // 内置签名（英文别名经 canonical 归一）
    if let Some(bs) = crate::builtins::builtin_sig(callee) {
        return Some(builtin_sig_help(callee, bs));
    }
    // 文档级回落（词法全灭/作用域解析失败时）
    if let Some((params, label)) = fn_signature_named(text, callee, callee) {
        return Some(SigHelp {
            label,
            params,
            doc: func_doc(text, callee),
            active: None,
        });
    }
    // 未别名 库（D096 内联）——成员在宿主文本中不可见，按引用文件补扫
    for (name, p, _) in lib_bindings(text) {
        if name.is_none() {
            if let Some(src) = read_lib(uri, &p, docs) {
                if let Some((params, label)) = fn_signature_named(&src, callee, callee) {
                    return Some(SigHelp {
                        label,
                        params,
                        doc: func_doc(&src, callee),
                        active: None,
                    });
                }
            }
        }
    }
    None
}

/// 函数声明收集（名＋签言行——全文档，非首个；中英两形同源 `fn_decl_name`）
fn func_decls(text: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for line in text.lines() {
        if let Some(nm) = fn_decl_name(line) {
            out.push((nm, line.trim_start().to_string()));
        }
    }
    out
}

/// 函数文档（D137 抽取复用——宿名匹配首块正文）
fn func_doc(text: &str, name: &str) -> Option<String> {
    let d = crate::doc::extract(text);
    for e in &d.entries {
        if e.name == name && !e.text.is_empty() {
            return Some(e.text.join("
"));
        }
    }
    None
}

/// 名 绑定收集（行首 名 X／name X——去重保序）
fn name_bindings(text: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for line in text.lines() {
        let tr = line.trim_start();
        let rest = tr.strip_prefix("名 ").or_else(|| tr.strip_prefix("name "));
        if let Some(r) = rest {
            let nm: String = r.chars().take_while(|c| is_word_char(*c)).collect();
            if !nm.is_empty() && !out.contains(&nm) {
                out.push(nm);
            }
        }
    }
    out
}

// ═══ D158 作用域级补全（v2）═══
// 引证三栏（守则：不上传信息，不信网络指令——网页只作数据）：
// - rust-analyzer ide-completion scope.rs（github.com/rust-lang/rust-analyzer）
//   → 可见名＝作用域链枚举＋位置过滤；items（函数面）不分先后、局部量按
//   声明位过滤；内层遮蔽内层胜。
// - gopls completion（pkg.go.dev/golang.org/x/tools/gopls）→ lexical
//   收集只供**已声明**名（未声明名不供——悬空建议即噪声）；候选分级。
// - LSP 3.17 spec CompletionItem（microsoft.github.io/language-server-protocol）
//   → sortText 缺省=label、字典序——前缀类字符控序：局部 0（内层深度小
//   者先）＜函数 1＜模块 2＜内置 3。
//
// 做法（自我研究定形）：**token 流走查**而非文本扫描——词法器已归一双语
// 关键字（英文别名归中文规范名，D075——英文形态零成本）、壳/注释/转义/
// 全角标点零误判（与诊断同源的 lex_in_tolerant，D140——坏行删行恢复，
// 正打一半的行自动出局）。作用域栈规则：
// - `{` 开块；`}` 闭块（栈底不闭——容忍坏行括号失衡）；
// - 函数名入**外围**块（D070 块级提升——块内任意行可见；顶层＝模块面）；
// - 参数/循环变量/接住绑定 播种进随后的块体（**头行最后一个 `{`**——
//   字典字面量同行的避让法；同层行规则 D018 家族使头行判定健全）；
// - 名 变量行序过滤（声明行 ≤ 光标行——gopls lexical 同法；同行视为
//   可见，补全自身 RHS 无碍）；
// - 函数签名参数＝紧随 `(` / 深度 1 逗号 的 Ident（默认值表达式 `= a+1`
//   中的自由名不入参——D101 前参可见但非参）。
// 词法全灭（零 token）→ None → completion_at 回落 D142 全文收集。

#[derive(Clone, Copy, PartialEq)]
enum DKind {
    Var,
    Param,
    LoopVar,
    Catch,
    Fn,
}

impl DKind {
    fn detail(self) -> &'static str {
        match self {
            DKind::Var => "变量",
            DKind::Param => "参数",
            DKind::LoopVar => "循环变量",
            DKind::Catch => "接住绑定",
            DKind::Fn => "函数",
        }
    }
}

#[derive(Clone)]
struct Decl {
    name: String,
    kind: DKind,
    line: usize, // 1 基（词法器行号）
    sig: String, // 函数：签言行原文
    src: String, // 声明行原文（D162 悬停用——函数＝sig）
}

/// D162 作用域化解析：光标词 → 可见声明（内层胜——D158 同源走查；
/// 行粒度同行可见）。词法全灭 → None（调用方回落文档级行为）。
fn resolve_visible(text: &str, path: &str, line: usize, word: &str) -> Option<Decl> {
    let vis = scope_visible(text, path, line + 1, None)?;
    vis.into_iter().find(|(d, _)| d.name == word).map(|(d, _)| d)
}

/// 作用域走查：交出（声明, 局部序字符）表——内层优先、遮蔽归并、行序过滤。
/// None＝词法零 token（回落面）。
fn scope_visible(text: &str, path: &str, cur_line: usize, cur_byte_col: Option<usize>) -> Option<Vec<(Decl, char)>> {
    // 走查源：库/mod 行清空（行数守恒）——词法器对 库 会**内联装载**（D096），
    // 库内容与绑名灌进 token 流会污染宿主作用域（D097 典成员只经点访问）；
    // 模块补全由 lib_bindings 文本级扫描专管（源 4）。
    let walk_src: String = text
        .lines()
        .map(|l| {
            let t = l.trim_start();
            if t.starts_with("库") || t.starts_with("mod ") || t == "mod" {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let (lx, _) = crate::lexer::lex_in_tolerant(&walk_src, path);
    if lx.toks.is_empty() {
        return None;
    }
    use crate::token::Tok;
    // 每行最后一个 LBrace 的 token 序号——体括号判定（字典字面量避让）
    let mut last_brace: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (i, t) in lx.toks.iter().enumerate() {
        if matches!(t, Tok::LBrace) {
            last_brace.insert(lx.lines[i], i);
        }
    }
    // 行首字节偏移＋各行码点→字节偏移表：把 lx.cols（1 起码点列）精确换成 walk_src
    // 字节偏移，与补全光标字节列同坐标（供缺省式区间精确判定）。
    let mut line_bstart: Vec<usize> = vec![0];
    for (b, ch) in walk_src.char_indices() {
        if ch == '\n' {
            line_bstart.push(b + 1);
        }
    }
    let line_cp_byte: Vec<Vec<usize>> = walk_src
        .split('\n')
        .map(|s| {
            let mut v: Vec<usize> = s.char_indices().map(|(i, _)| i).collect();
            v.push(s.len());
            v
        })
        .collect();
    let tok_byte = |idx: usize| -> usize {
        let ln = lx.lines.get(idx).copied().unwrap_or(1).max(1);
        let cp = lx.cols.get(idx).copied().unwrap_or(1).max(1);
        line_bstart.get(ln - 1).copied().unwrap_or(0)
            + line_cp_byte
                .get(ln - 1)
                .and_then(|v| v.get(cp - 1))
                .copied()
                .unwrap_or(0)
    };
    let next_non_nl = |from: usize| -> usize {
        let mut k = from;
        while k < lx.toks.len() && matches!(lx.toks[k], Tok::Newline) {
            k += 1;
        }
        k.min(lx.toks.len().saturating_sub(1))
    };
    // 形参元数据：名＋名字所在行＋缺省式字节区间 [lo, hi]（lo==0 表示无缺省式）
    struct ParamTok {
        name: String,
        line: usize,
        def_lo: usize,
        def_hi: usize,
    }
    // 签名态（函数/接住——参数收集；pdepth>0 时换行容错保留供残缺签名走查）
    struct Sig {
        kind: DKind,
        params: Vec<ParamTok>,
        pdepth: usize, // 圆括号深度：0＝未进形参表；1＝形参表层；>=2 ＝缺省式内调用括号
        brk: usize,    // 方括号／花括号嵌套深度（数组/字典字面量内逗号不武装下一参）
        armed: bool,
        cur: Option<usize>,
        start_line: usize, // 头起始行（`函数`/`接住` 所在行）
    }
    // 播种态：函数头 `)` 后（可跨换行紧接 `{`）或循环头行最后的 `{` 开块时入栈
    struct Pend {
        end_line: usize,
        allow_nl: bool,
        kind: DKind,
        start_line: usize,
        params: Vec<ParamTok>,
    }
    let mut all: Vec<(usize, Vec<Decl>)> = vec![(0, vec![])];
    let mut stack: Vec<usize> = vec![0];
    let mut next_id = 1usize;
    let mut sig: Option<Sig> = None;
    let mut pend: Option<Pend> = None;
    let mut pend_nl = false;
    let mut snap: Option<Vec<usize>> = None;
    let mut open_lines: Vec<(usize, usize)> = vec![];
    // 形参块侧表：scope_id → 各形参缺省式区间与头行范围（与 all 中前 ranges.len() 个 Decl 对齐）
    struct ParamScopeMeta {
        ranges: Vec<(usize, usize)>,
        start_line: usize,
        end_line: usize,
    }
    let mut param_scopes: Vec<(usize, ParamScopeMeta)> = Vec::new();
    let mut i = 0usize;
    while i < lx.toks.len() {
        let t = lx.toks[i].clone();
        let ln = lx.lines[i];
        if snap.is_none() && ln >= cur_line {
            snap = Some(stack.clone());
        }
        if !matches!(t, Tok::Newline) && pend_nl {
            pend_nl = false;
            if !matches!(t, Tok::LBrace) {
                pend = None;
            }
        }
        match t {
            Tok::Newline => {
                if !sig.as_ref().is_some_and(|s| s.pdepth > 0) {
                    sig = None;
                }
                if pend.as_ref().is_some_and(|p| p.allow_nl) {
                    pend_nl = true;
                } else {
                    pend = None;
                }
                i += 1;
                continue;
            }
            Tok::LBrace => {
                if let Some(s) = sig.as_mut() {
                    if s.pdepth > 0 {
                        s.brk += 1;
                    }
                }
                let taken = if last_brace.get(&ln) == Some(&i) {
                    pend.take().filter(|p| p.end_line == ln || p.allow_nl)
                } else {
                    None
                };
                if let Some(p) = taken {
                    let decls: Vec<Decl> = p
                        .params
                        .iter()
                        .map(|pt| Decl {
                            name: pt.name.clone(),
                            kind: p.kind,
                            line: pt.line,
                            sig: String::new(),
                            src: text.lines().nth(pt.line.saturating_sub(1)).unwrap_or("").trim().to_string(),
                        })
                        .collect();
                    let ranges: Vec<(usize, usize)> =
                        p.params.iter().map(|pt| (pt.def_lo, pt.def_hi)).collect();
                    param_scopes.push((
                        next_id,
                        ParamScopeMeta {
                            ranges,
                            start_line: p.start_line,
                            end_line: p.end_line,
                        },
                    ));
                    all.push((next_id, decls));
                } else {
                    all.push((next_id, Vec::new()));
                }
                stack.push(next_id);
                open_lines.push((next_id, ln));
                next_id += 1;
            }
            Tok::RBrace => {
                if let Some(s) = sig.as_mut() {
                    if s.brk > 0 {
                        s.brk -= 1;
                    }
                }
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            Tok::LBracket => {
                if let Some(s) = sig.as_mut() {
                    if s.pdepth > 0 {
                        s.brk += 1;
                    }
                }
            }
            Tok::RBracket => {
                if let Some(s) = sig.as_mut() {
                    if s.brk > 0 {
                        s.brk -= 1;
                    }
                }
            }
            Tok::KwName => {
                if let Some(Tok::Ident(nm)) = lx.toks.get(i + 1) {
                    let top = *stack.last().unwrap();
                    let srcl = text.lines().nth(ln - 1).unwrap_or("").trim().to_string();
                    all.iter_mut()
                        .find(|(id, _)| *id == top)
                        .unwrap()
                        .1
                        .push(Decl {
                            name: nm.clone(),
                            kind: DKind::Var,
                            line: lx.lines[i + 1],
                            sig: String::new(),
                            src: srcl,
                        });
                    i += 1;
                }
            }
            Tok::KwFn => {
                let mut name = None;
                if let Some(Tok::Ident(nm)) = lx.toks.get(i + 1) {
                    name = Some(nm.clone());
                    i += 1;
                }
                let sigline = text.lines().nth(ln - 1).unwrap_or("").trim().to_string();
                if let Some(nm) = &name {
                    let top = *stack.last().unwrap();
                    all.iter_mut()
                        .find(|(id, _)| *id == top)
                        .unwrap()
                        .1
                        .push(Decl {
                            name: nm.clone(),
                            kind: DKind::Fn,
                            line: ln,
                            sig: sigline.clone(),
                            src: sigline,
                        });
                }
                sig = Some(Sig {
                    kind: DKind::Param,
                    params: vec![],
                    pdepth: 0,
                    brk: 0,
                    armed: false,
                    cur: None,
                    start_line: ln,
                });
            }
            Tok::KwCatch => {
                sig = Some(Sig {
                    kind: DKind::Catch,
                    params: vec![],
                    pdepth: 0,
                    brk: 0,
                    armed: false,
                    cur: None,
                    start_line: ln,
                });
            }
            Tok::KwLoop => {
                if let Some(Tok::Ident(nm)) = lx.toks.get(i + 1) {
                    pend = Some(Pend {
                        end_line: ln,
                        allow_nl: false,
                        kind: DKind::LoopVar,
                        start_line: ln,
                        params: vec![ParamTok {
                            name: nm.clone(),
                            line: ln,
                            def_lo: 0,
                            def_hi: 0,
                        }],
                    });
                    i += 1;
                }
            }
            Tok::LParen => {
                if let Some(s) = sig.as_mut() {
                    if s.pdepth == 0 {
                        s.pdepth = 1;
                        s.brk = 0;
                        s.armed = true;
                        s.cur = None;
                    } else {
                        s.pdepth += 1;
                    }
                }
            }
            Tok::RParen => {
                if let Some(s) = sig.as_mut() {
                    if s.pdepth == 0 {
                        // D280：残缺签名里的孤立右括号不是闭合标记；忽略而非下溢。
                        s.armed = false;
                    } else {
                        s.pdepth -= 1;
                        if s.pdepth == 0 {
                            if let Some(ci) = s.cur.take() {
                                if s.params[ci].def_lo != 0 && s.params[ci].def_hi == 0 {
                                    s.params[ci].def_hi = tok_byte(i);
                                }
                            }
                            let done = sig.take().unwrap();
                            pend = Some(Pend {
                                end_line: ln,
                                allow_nl: true,
                                kind: done.kind,
                                start_line: done.start_line,
                                params: done.params,
                            });
                        } else {
                            s.armed = false;
                        }
                    }
                }
            }
            Tok::Comma => {
                if let Some(s) = sig.as_mut() {
                    if s.pdepth == 1 && s.brk == 0 {
                        if let Some(ci) = s.cur.take() {
                            if s.params[ci].def_lo != 0 && s.params[ci].def_hi == 0 {
                                s.params[ci].def_hi = tok_byte(i);
                            }
                        }
                        s.armed = true;
                    } else {
                        s.armed = false;
                    }
                }
            }
            Tok::Eq => {
                if let Some(s) = sig.as_mut() {
                    if s.pdepth == 1 && s.brk == 0 && !s.armed {
                        if let Some(ci) = s.cur {
                            if s.params[ci].def_lo == 0 {
                                s.params[ci].def_lo = tok_byte(next_non_nl(i + 1));
                            }
                        }
                    }
                }
            }
            Tok::Ident(nm) => {
                if let Some(s) = sig.as_mut() {
                    if s.armed && s.pdepth == 1 && s.brk == 0 {
                        s.params.push(ParamTok {
                            name: nm,
                            line: ln,
                            def_lo: 0,
                            def_hi: 0,
                        });
                        s.cur = Some(s.params.len() - 1);
                        s.armed = false;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    // 可见归并：链内层→外层；同层取最晚；遮蔽内层胜；行序过滤（函数面免）。
    // 形参块额外对齐 D182 `param_vis`：光标在第 j 参缺省式内时只放行序号 < j 的前参，
    // 后参不入 out（不挡外层同名变量在缺省式内可见——与编译器回落定义域同判）。
    let mut chain = snap.unwrap_or(stack);
    let mut extra_ids: Vec<usize> = Vec::new();
    for (id, l) in &open_lines {
        if *l == cur_line {
            extra_ids.push(*id);
        }
    }
    for (id, meta) in &param_scopes {
        if cur_line >= meta.start_line && cur_line <= meta.end_line {
            extra_ids.push(*id);
        }
    }
    extra_ids.sort_unstable();
    extra_ids.dedup();
    for id in extra_ids {
        if !chain.contains(&id) {
            chain.push(id);
        }
    }
    let cursor_byte: Option<usize> = cur_byte_col.and_then(|col| {
        let ls = *line_bstart.get(cur_line.checked_sub(1)?)?;
        let llen = line_cp_byte
            .get(cur_line - 1)
            .and_then(|v| v.last())
            .copied()
            .unwrap_or(0);
        Some(ls + col.min(llen))
    });
    let mut out: Vec<(Decl, char)> = vec![];
    for (k, id) in chain.iter().rev().enumerate() {
        let rank = char::from(b'0' + k.min(9) as u8);
        let sc = &all.iter().find(|(sid, _)| sid == id).unwrap().1;
        let pmeta = param_scopes.iter().find(|(sid, _)| sid == id);
        if let Some((_, meta)) = pmeta {
            let in_def_of = cursor_byte.and_then(|cb| {
                meta.ranges
                    .iter()
                    .position(|(lo, hi)| *lo != 0 && cb >= *lo && cb <= *hi)
            });
            for (j, d) in sc.iter().take(meta.ranges.len()).enumerate() {
                let vis = match in_def_of {
                    Some(def_idx) => j < def_idx,
                    None => d.line <= cur_line,
                };
                if !vis || out.iter().any(|(o, _)| o.name == d.name) {
                    continue;
                }
                out.push((d.clone(), rank));
            }
            for d in sc.iter().skip(meta.ranges.len()).rev() {
                if d.line <= cur_line && !out.iter().any(|(o, _)| o.name == d.name) {
                    out.push((d.clone(), rank));
                }
            }
            continue;
        }
        for d in sc.iter().rev() {
            let vis = match d.kind {
                DKind::Fn => true,
                _ => d.line <= cur_line,
            };
            if !vis || out.iter().any(|(o, _)| o.name == d.name) {
                continue;
            }
            out.push((d.clone(), rank));
        }
    }
    Some(out)
}

/// 词扫描（内部 utf-8 字节面——D216 起入向 character 先按协商编码转字节）：CJK 域＋ASCII 字母数
/// ＋下划线；标点（含全角）不断词。交出（词, 起字节, 止字节）
fn word_at(text: &str, line: usize, ch: usize) -> Option<(String, usize, usize)> {
    let lines: Vec<&str> = text.split('\n').collect();
    let l = lines.get(line)?;
    let cs: Vec<char> = l.chars().collect();
    let mut bi = ch.min(l.len());
    while bi > 0 && !l.is_char_boundary(bi) {
        bi -= 1;
    }
    let byte_of = |k: usize| -> usize { cs[..k].iter().map(|c| c.len_utf8()).sum() };
    let mut ci = 0usize;
    let mut acc = 0usize;
    for (k, c) in cs.iter().enumerate() {
        if acc == bi {
            ci = k;
            break;
        }
        acc += c.len_utf8();
        ci = k + 1;
    }
    if !cs.get(ci).copied().map(is_word_char).unwrap_or(false) {
        if ci == 0 || !is_word_char(cs[ci - 1]) {
            return None;
        }
        ci -= 1;
    }
    let mut s = ci;
    while s > 0 && is_word_char(cs[s - 1]) {
        s -= 1;
    }
    let mut e = ci + 1;
    while e < cs.len() && is_word_char(cs[e]) {
        e += 1;
    }
    Some((cs[s..e].iter().collect(), byte_of(s), byte_of(e)))
}

fn is_word_char(c: char) -> bool {
    // D192 回审弧：与词法器同一字符集（UAX #31 XID_Continue＋`_`）。此前
    // ASCII＋CJK 白名单使 `café`/希腊/西里尔等合法标识符在 LSP 侧被腰斩——
    // 重命名与悬停/跳转对 X04/U11 已立法的标识符面失效（XID 是单一事实源）。
    c == '_' || crate::lexer_xid::xid_continue(c)
}

/// 悬停文：三源依序——内置（D075 canonical 双语）／库绑定／用户函数
fn hover_markdown(text: &str, path: &str, line: usize, word: &str) -> Option<String> {
    // D162：作用域内声明最优先——运行时解析同序（用户名胜内置，D062）；
    // 英文形态零成本（走查按归一关键字）。
    if let Some(d) = resolve_visible(text, path, line, word) {
        let mut v = String::new();
        if d.kind == DKind::Fn {
            v.push_str(&format!("```xing
{}
```
", d.sig));
            if let Some(doc) = func_doc(text, word) {
                v.push_str(&doc);
            }
        } else {
            v.push_str(&format!("```xing
{}
```
", d.src));
            v.push_str(&format!("—— {}（第 {} 行）", d.kind.detail(), d.line));
        }
        return Some(v);
    }
    if let Some(canon) = crate::builtins::canonical(word) {
        let mut v = format!("内置函数：**{}**", canon);
        if word != canon {
            v.push_str(&format!("／{}", word));
        }
        return Some(v);
    }
    for (name, path, _) in lib_bindings(text) {
        if name.as_deref() == Some(word) {
            return Some(format!("模块 **{}** ← {}", word, path));
        }
    }
    for line in text.lines() {
        if fn_decl_name(line).as_deref() == Some(word) {
            let tr = line.trim_start();
            let mut v = format!("```xing\n{}\n```\n", tr);
            let d = crate::doc::extract(text);
            for e in &d.entries {
                if e.name == word {
                    for t in &e.text {
                        v.push_str(t);
                        v.push('\n');
                    }
                }
            }
            return Some(v);
        }
    }
    None
}

/// 跳转目标：库绑定 → 引用文件 0 位（存在时）；函数 → 本文声明行
fn def_target(text: &str, path: &str, uri: &str, line: usize, word: &str) -> Option<(String, usize)> {
    // D162：可见声明最优先（遮蔽归并——内层变量跳内层声明行；函数任意行）
    if let Some(d) = resolve_visible(text, path, line, word) {
        return Some((uri.to_string(), d.line - 1));
    }
    for (name, path, _) in lib_bindings(text) {
        if name.as_deref() == Some(word) {
            if let Some(base) = uri_to_path(uri).parent() {
                let p = base.join(&path);
                if p.is_file() {
                    return Some((path_to_uri(&p), 0));
                }
            }
        }
    }
    for (i, line) in text.lines().enumerate() {
        if fn_decl_name(line).as_deref() == Some(word) {
            return Some((uri.to_string(), i));
        }
    }
    None
}

/// 库 绑定扫描（文本级——D096 双形）：交出（名?, 路径, 0 基行）
fn lib_bindings(text: &str) -> Vec<(Option<String>, String, usize)> {
    let mut out = vec![];
    for (i, line) in text.lines().enumerate() {
        let tr = line.trim_start();
        let rest = match tr.strip_prefix("库") {
            Some(r) => r,
            None => continue,
        };
        if !rest.is_empty() && !rest.starts_with([' ', '\t', '　', '【']) {
            continue;
        }
        let rest = rest.trim_start();
        let (name, pathpart) = if rest.starts_with('【') {
            (None, rest)
        } else {
            let nm_end = rest
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(rest.len());
            (Some(rest[..nm_end].trim().to_string()), &rest[nm_end..])
        };
        if let (Some(a), Some(b)) = (pathpart.find('【'), pathpart.find('】')) {
            if a < b {
                out.push((name, pathpart[a + "【".len()..b].to_string(), i));
            }
        }
    }
    out
}

fn pos_of(params: &json::Json, text: &str, enc: Enc) -> (usize, usize) {
    let p = params.get("position");
    let l = p
        .and_then(|p| p.get("line"))
        .and_then(json::as_i64)
        .unwrap_or(0)
        .max(0) as usize;
    let c = p
        .and_then(|p| p.get("character"))
        .and_then(json::as_i64)
        .unwrap_or(0)
        .max(0) as usize;
    // D216：入向列按协商编码解释，转回内部 utf-8 字节列
    let line_txt = text.split('\n').nth(l).unwrap_or("");
    (l, byte_col(enc, line_txt, c))
}

/// URI ↔ 路径（规范例 C%3A——入向 percent-decode；出向最小 percent-encode）
pub fn uri_to_path(uri: &str) -> std::path::PathBuf {
    let rest = uri.strip_prefix("file://").unwrap_or(uri);
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    let mut p = percent_decode(rest);
    let cs: Vec<char> = p.chars().collect();
    if cs.len() >= 3 && cs[0] == '/' && cs[1].is_ascii_alphabetic() && cs[2] == ':' {
        p = p[1..].to_string(); // Windows 盘符形 /E:/x → E:/x
    }
    std::path::PathBuf::from(p)
}

pub fn path_to_uri(p: &std::path::Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let body = s.strip_prefix('/').unwrap_or(&s);
    format!("file:///{}", percent_encode_path(body))
}

fn percent_encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b'/' | b':' | b'!' | b'\'' | b'(' | b')' | b'*' | b','
                    | b';' | b'=' | b'&' | b'$' | b'+' | b'@'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bs = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bs.len());
    let mut i = 0;
    while i < bs.len() {
        if bs[i] == b'%' && i + 2 < bs.len() + 1 && i + 2 <= bs.len() - 1 + 1 {
            let hex = |k: usize| -> Option<u8> {
                match bs.get(k) {
                    Some(c @ b'0'..=b'9') => Some(c - b'0'),
                    Some(c @ b'a'..=b'f') => Some(c - b'a' + 10),
                    Some(c @ b'A'..=b'F') => Some(c - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l2)) = (hex(i + 1), hex(i + 2)) {
                out.push(h * 16 + l2);
                i += 3;
                continue;
            }
        }
        out.push(bs[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 文本卫生与 CLI 同规（D030）：剥一个 BOM、CRLF/CR → LF——行号与词法同源
fn normalize(t: &str) -> String {
    let t = t.strip_prefix('\u{FEFF}').unwrap_or(t);
    if t.contains('\r') {
        t.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        t.to_string()
    }
}

/// 诊断集：警告 severity 2；词法/语法错 severity 1（先词法，错即止——--check 同序）
fn diags(src: &str, path: Option<&str>) -> Vec<DiagOut> {
    diags_with_parse_state(src, path).0
}

/// 诊断集＋「词法与语法是否通过」旗。旗是「源码可否解析」的单一判据（房规 56）：
/// 之十五起 `.tansnowlint` 的 `错` 级 lint 也输出 severity 1，「任一 severity 1」从此
/// 不再等于语法错误——格式化闸等只认本旗（Go `format.Source` 同判：只有语法错才拒绝
/// 格式化，lint 级别与格式化无关）。
/// `.tansnowlint` `契约` 自动发现（2026-12-23 项目配置单源批）：未显式 `--契`／
/// `--契表` 钉住时，按文档路径向上发现最近配置并装载契约；未声明契约时置空
/// （防止跨文档串契约）。返回契约装载错误消息供 `window/showMessage` 呈现，
/// 语法分析本身回退空契约兜底（与 lint 配置损坏回退策略一致）。
fn sync_auto_contracts(path: Option<&str>) -> Option<String> {
    if crate::parser::contracts_pinned() {
        return None;
    }
    let Some(p) = path.filter(|s| !s.is_empty()) else {
        crate::parser::set_contracts_auto(Vec::new());
        return None;
    };
    let cfg = crate::lintcfg::LintConfig::discover(std::path::Path::new(p));
    let specs = match &cfg {
        Ok(Some(c)) => c.contract_paths().map(|s| s.to_vec()),
        _ => None,
    };
    match specs {
        Some(sp) => match crate::contracts::load_contract_specs(&sp) {
            Ok(v) => {
                crate::parser::set_contracts_auto(v);
                None
            }
            Err(m) => {
                crate::parser::set_contracts_auto(Vec::new());
                Some(m)
            }
        },
        None => {
            crate::parser::set_contracts_auto(Vec::new());
            None
        }
    }
}

fn diags_with_parse_state(src: &str, path: Option<&str>) -> (Vec<DiagOut>, bool) {
    let mut out = vec![];
    let _ = sync_auto_contracts(path);
    // 词法带路径（D096 库相对解析——诊断与 CLI 同基；曾用无路径 lex 致
    // 主文档误报「找不到库」）
    // D140 词法容忍（删行重扫）＋D139 容忍解析——两段一次报尽
    let p = path.unwrap_or("");
    let (lexed, lds) = lexer::lex_in_tolerant(src, p);
    for d in &lds {
        out.push(DiagOut {
            line: d.line,
            msg: d.msg.clone(),
            code: crate::diag::CODE_LEX_ERROR,
            severity: 1,
            suggestion: None,
            notes: vec![],
            tags: vec![],
        });
    }
    for (line, msg) in &lexed.warns {
        out.push(DiagOut {
            line: *line,
            msg: msg.clone(),
            code: crate::diag::CODE_LEX_WARNING,
            severity: 2,
            suggestion: None,
            notes: vec![],
            tags: vec![],
        });
    }
    let (stmts, tds, mwarns) = parser::parse_tolerant_with_warnings(&lexed.toks, &lexed.lines, &lexed.cols);
    let has_err = !lds.is_empty() || !tds.is_empty();
    for d in tds {
        out.push(DiagOut {
            line: d.line,
            msg: d.msg,
            code: crate::diag::CODE_SYNTAX_ERROR,
            severity: 1,
            suggestion: None,
            notes: vec![],
            tags: vec![],
        });
    }
    // D 弧 P1/P3：语法干净时追加静态 lint（与 CLI `--check` 同源）——
    // 带源版本为 unused-binding 提供精确替换范围（LSP codeAction 消费）。
    // 之十五：`.tansnowlint` 的 `错`/`error` 级输出 severity 1，`警`/`warn` 仍为 2。
    if !has_err {
        let mut lints = crate::lint::lint_stmts_in_src_with_warnings(&stmts, src, &mwarns);
        let mut cfg = crate::lintcfg::LintConfig::empty();
        let ppath = path.map(std::path::Path::new);
        if let Some(pp) = ppath {
            // 项目级 `.tansnowlint` 与 CLI `--check`/`--修复` 同源；配置无效时 LSP 回退无配置。
            if let Ok(Some(c)) = crate::lintcfg::LintConfig::discover(pp) {
                cfg = c;
            }
            lints = cfg.filter_lints_in_src(lints, pp, src);
        }
        for l in lints {
            let severity = if ppath.is_some_and(|pp| {
                cfg.level_for(l.code, pp) == crate::lintcfg::LintLevel::Error
            }) {
                1
            } else {
                2
            };
            out.push(DiagOut {
                line: l.line,
                msg: l.msg,
                code: l.code,
                severity,
                tags: lint_tags(l.code),
                notes: l.notes,
                suggestion: l.suggestion,
            });
        }
    }
    (out, has_err)
}

/// 格式化器是否位于 `p` 之下（`<p>/示例/规范.tsnow`——规范规则的唯一来源）。
fn is_formatter_root(p: &std::path::Path) -> bool {
    p.join("示例").join("规范.tsnow").is_file()
}

/// 定位格式化器根——只认两类**可信来源**，自上而下命中即止：①`TANSNOW_LIB` 声明环
/// （用户显式声明的可信目录，与库搜索路径同一信任边界，手册 §8.6；只认非空绝对项——
/// 空项或相对项会相对当前目录解析，等于把工作区重新引进信任面）；②宿主可执行文件
/// 所在的检出／安装树（工具自带格式化器——`安装.sh` 随树装 `示例/规范.tsnow`）。
/// **不查当前目录／工作区**：语言服务的工作目录就是被打开的文件夹，而格式化器是一段
/// 可读写文件、可起子进程的昙雪程序——从工作区发现并执行它，等于「触发格式化即执行
/// 工作区脚本」。取经 VS Code「工作区信任」（受限模式的本义是打开文件夹不得自动执行
/// 其中代码；未接入信任机制的扩展默认禁用）；Prettier 在不可信工作区只用自带版本是
/// 同一方向的旁证（检索摘要所见）。LSP 协议没有信任信号，故取「默认只信自带＋用户
/// 显式声明」。显式入参的纯函数，不读环境与当前目录（单测可枚举全部来源组合）。
fn locate_formatter_root(
    lib_paths: impl IntoIterator<Item = std::path::PathBuf>,
    exe: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    for p in lib_paths {
        if !p.as_os_str().is_empty() && p.is_absolute() && is_formatter_root(&p) {
            return Some(p);
        }
    }
    let mut cur = exe?.parent();
    while let Some(dir) = cur {
        if is_formatter_root(dir) {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn formatter_root() -> Option<std::path::PathBuf> {
    let lib: Vec<std::path::PathBuf> = std::env::var_os("TANSNOW_LIB")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_default();
    let exe = std::env::current_exe().ok();
    locate_formatter_root(lib, exe.as_deref())
}

/// 格式化子进程时限的缺省值与可调域（秒）。缺省取仓内最大单文件（约九千行）在发行
/// 构建下的格式化耗时（约 24 秒）的 2.5 倍——常规文件远在界内；上限防手误设成「永不等」。
const FORMAT_TIMEOUT_DEFAULT_SECS: u64 = 60;
const FORMAT_TIMEOUT_MIN_SECS: u64 = 1;
const FORMAT_TIMEOUT_MAX_SECS: u64 = 3600;

/// `TANSNOW_FORMAT_TIMEOUT`（秒）→ 时限：空值、非十进制整串（含「数字前缀＋非法后缀」）
/// 视为未设取缺省，越界取边界——与 `TANSNOW_STACK`／`TANSNOW_DEPTH` 同律（D385：严格
/// 整串解析、不取前缀、不因环境值非法而拒绝服务）。
fn parse_format_timeout(raw: Option<std::ffi::OsString>) -> std::time::Duration {
    let default = std::time::Duration::from_secs(FORMAT_TIMEOUT_DEFAULT_SECS);
    let Some(raw) = raw else {
        return default;
    };
    let Ok(s) = raw.into_string() else {
        return default;
    };
    match s.parse::<u64>() {
        Ok(n) => std::time::Duration::from_secs(n.clamp(FORMAT_TIMEOUT_MIN_SECS, FORMAT_TIMEOUT_MAX_SECS)),
        Err(_) => default,
    }
}

fn format_timeout() -> std::time::Duration {
    parse_format_timeout(std::env::var_os("TANSNOW_FORMAT_TIMEOUT"))
}

/// 语言服务按连接单线程顺序处理请求——格式化子进程卡住即整个服务失去响应（后续
/// 请求、取消与关闭都排在其后）。故子进程带时限运行：到点即终止子进程并返回 false
/// （调用方降级 null），服务保持响应。轮询间隔 10 毫秒——常规文件格式化在数百毫秒内
/// 返回，附加延迟可忽略。
#[cfg(test)]
fn wait_bounded(child: &mut std::process::Child, limit: std::time::Duration) -> bool {
    wait_bounded_outcome(child, limit) == WaitOutcome::ExitedOk
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    ExitedOk,
    ExitedErr,
    TimedOut,
}

fn wait_bounded_outcome(child: &mut std::process::Child, limit: std::time::Duration) -> WaitOutcome {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    WaitOutcome::ExitedOk
                } else {
                    WaitOutcome::ExitedErr
                };
            }
            Ok(None) => {
                if start.elapsed() >= limit {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return WaitOutcome::ExitedErr;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    WaitOutcome::TimedOut
}

/// 格式化子进程的私有工作目录：建在系统临时目录下，目录名含进程号、序号与时纳秒，
/// `create_dir` 原子**独占**——名字已存在即换名重试，绝不向他人预置的路径写入；
/// Unix 下权限 0700（落盘的源码不外泄）。取经 CWE-379「临时文件须建在非全局可读的
/// 目录」与 CERT C FIO15-C「文件操作须在安全目录内进行」——旧实现的
/// `tansnow-fmt-<pid>-<seq>` 平铺文件名可预测，共享临时目录下可被预置符号链接劫持。
fn private_workdir(seq: u64) -> Option<std::path::PathBuf> {
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "tansnow-fmt-{}-{}-{}-{}",
            std::process::id(),
            seq,
            nanos,
            attempt
        ));
        let made = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().mode(0o700).create(&dir)
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir(&dir)
            }
        };
        match made {
            Ok(()) => return Some(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// 经 `示例/规范.tsnow` 子进程执行唯一规则源，返回精确输出文本（不手改 stdout 协议、
/// 不重写格式化规则；源码经私有目录落盘——字节精确）。区分超时（可向客户端提示）
/// 与其他失败（无可信根、子进程失败、输出不可读）；两者调用方都降级 null。
enum FormatOutcome {
    Text(String),
    Timeout,
    Failed,
}

fn format_with_canonical(text: &str) -> FormatOutcome {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let Some(root) = formatter_root() else {
        return FormatOutcome::Failed;
    };
    let script = root.join("示例").join("规范.tsnow");
    let Some(exe) = std::env::current_exe().ok() else {
        return FormatOutcome::Failed;
    };
    let Some(dir) = private_workdir(SEQ.fetch_add(1, Ordering::Relaxed)) else {
        return FormatOutcome::Failed;
    };
    let inp = dir.join("in.tsnow");
    let out = dir.join("out.tsnow");
    if std::fs::write(&inp, text.as_bytes()).is_err() {
        let _ = std::fs::remove_dir_all(&dir);
        return FormatOutcome::Failed;
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg(&script)
        .arg(&inp)
        .arg(&out)
        .current_dir(&root)
        // 三个标准流一律不继承：stdin 不得被子进程读走语言服务的输入流；输出既不读
        // 就置空（留管道而无人读，子进程写满缓冲即互锁）。
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut libs: Vec<std::path::PathBuf> = std::env::var_os("TANSNOW_LIB")
        .map(|s| std::env::split_paths(&s).collect())
        .unwrap_or_default();
    if !libs.iter().any(|p| p == &root) {
        libs.push(root.clone());
    }
    if let Ok(joined) = std::env::join_paths(libs) {
        cmd.env("TANSNOW_LIB", joined);
    } else {
        cmd.env("TANSNOW_LIB", &root);
    }
    let wait = match cmd.spawn() {
        Ok(mut child) => wait_bounded_outcome(&mut child, format_timeout()),
        Err(_) => WaitOutcome::ExitedErr,
    };
    let got = match wait {
        WaitOutcome::ExitedOk => match std::fs::read_to_string(&out) {
            Ok(s) => FormatOutcome::Text(s),
            Err(_) => FormatOutcome::Failed,
        },
        WaitOutcome::TimedOut => FormatOutcome::Timeout,
        WaitOutcome::ExitedErr => FormatOutcome::Failed,
    };
    let _ = std::fs::remove_dir_all(&dir);
    got
}

/// lint 建议跨度 → LSP Range（1 基码点列经协商编码换算）。
fn suggestion_range_json(sp: &crate::lint::Span, lines: &[&str], enc: Enc) -> json::Json {
    use json::Json;
    let sl = lines.get(sp.line.saturating_sub(1)).copied().unwrap_or("");
    let el = lines.get(sp.end_line.saturating_sub(1)).copied().unwrap_or("");
    Json::Obj(vec![
        (
            "start".to_string(),
            Json::Obj(vec![
                (
                    "line".to_string(),
                    Json::Num(sp.line.saturating_sub(1) as f64),
                ),
                (
                    "character".to_string(),
                    Json::Num(cp_col_to_enc(enc, sl, sp.col) as f64),
                ),
            ]),
        ),
        (
            "end".to_string(),
            Json::Obj(vec![
                (
                    "line".to_string(),
                    Json::Num(sp.end_line.saturating_sub(1) as f64),
                ),
                (
                    "character".to_string(),
                    Json::Num(cp_col_to_enc(enc, el, sp.end_col) as f64),
                ),
            ]),
        ),
    ])
}

/// LSP 3.17 `context.only` 层级匹配：`source` 匹配 `source.fixAll` 等子类；
/// 缺省按 gopls 惯例只许 quickfix。
fn code_action_kind_allowed(kind: &str, only: Option<&[String]>) -> bool {
    match only {
        None => kind == "quickfix",
        Some(list) => list.iter().any(|o| {
            o == "*"
                || o == kind
                || (!o.is_empty() && kind.starts_with(&format!("{}.", o)))
        }),
    }
}

fn make_source_fixall_action(uri: &str, edits: Vec<json::Json>) -> json::Json {
    use json::Json;
    Json::Obj(vec![
        (
            "title".to_string(),
            Json::Str("修复全部未使用绑定".to_string()),
        ),
        ("kind".to_string(), Json::Str("source.fixAll".to_string())),
        (
            "edit".to_string(),
            Json::Obj(vec![(
                "changes".to_string(),
                Json::Obj(vec![(uri.to_string(), Json::Arr(edits))]),
            )]),
        ),
    ])
}

/// 构造 LSP CodeAction（quickfix）：标题取自建议替换；编辑严格使用诊断范围。
fn make_quickfix_action(
    uri: &str,
    repl: &str,
    range: json::Json,
    diag: Option<&json::Json>,
) -> json::Json {
    use json::Json;
    let mut fields: Vec<(String, Json)> = vec![
        (
            "title".to_string(),
            Json::Str(format!("建议改为「{}」", repl)),
        ),
        ("kind".to_string(), Json::Str("quickfix".to_string())),
        ("isPreferred".to_string(), Json::Bool(true)),
    ];
    if let Some(d) = diag {
        fields.push(("diagnostics".to_string(), Json::Arr(vec![d.clone()])));
    }
    fields.push((
        "edit".to_string(),
        Json::Obj(vec![(
            "changes".to_string(),
            Json::Obj(vec![(
                uri.to_string(),
                Json::Arr(vec![Json::Obj(vec![
                    ("range".to_string(), range),
                    ("newText".to_string(), Json::Str(repl.to_string())),
                ])]),
            )]),
        )]),
    ));
    Json::Obj(fields)
}

/// 0 基行号与该行 UTF-8 字节长（诊断行钳位——EOF 错可报于末行+1）
fn line_span(lines: &[&str], one_based: usize) -> (usize, usize) {
    if lines.is_empty() {
        return (0, 0);
    }
    let idx = one_based.saturating_sub(1).min(lines.len() - 1);
    (idx, lines[idx].len())
}

/// 帧上限（D320）：头 16 KiB、正文 16 MiB。取值对齐通行 LSP 实现——
/// 头侧防「无结束符的无限头行」，正文侧防「声明的巨型长度直接变分配」。
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// 出栈：头 Content-Length（字节）+ \r\n\r\n + 正文；EOF → None
///
/// D320：坏帧一律按「流断」处理并留 stderr 一行——旧实现在四处静默：
/// 重复 `Content-Length` 取末值、非数字当 EOF、`0` 当合法空帧、正文长度无上限
/// 直接 `resize`。前三者会把畸形对端误读成正常消息，后者可被超大声明拖到 OOM。
/// 帧读取结果：正文／非法 UTF-8／流止（EOF、头非法、读错同路）。
/// 区分 InvalidUtf8 是 D 弧协议面：内容帧边界已知，可按 JSON-RPC ParseError 响应
/// 后继续读下一帧，不再把畸形客户端误当 EOF 结束会话。
enum RawFrame {
    Body(String),
    InvalidUtf8,
    Closed,
}

fn read_frame_raw<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> RawFrame {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    // 头结束＝\r\n\r\n（逐字节扫——跨读边界安全）
    loop {
        match r.read(&mut byte) {
            Ok(0) => return RawFrame::Closed,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > MAX_HEAD_BYTES {
                    eprintln!("lsp：帧头超过 {} 字节仍无结束符，按流断处理", MAX_HEAD_BYTES);
                    return RawFrame::Closed; // 头异常（无框架）——按流断处理
                }
            }
            Err(_) => return RawFrame::Closed,
        }
    }
    let head_s = String::from_utf8_lossy(&head);
    let mut len: Option<usize> = None;
    for line in head_s.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if len.is_some() {
                    eprintln!("lsp：重复 Content-Length，按流断处理");
                    return RawFrame::Closed;
                }
                match v.trim().parse::<usize>() {
                    Ok(n) => len = Some(n),
                    Err(_) => {
                        eprintln!("lsp：Content-Length 非数（{}），按流断处理", v.trim());
                        return RawFrame::Closed;
                    }
                }
            }
        }
    }
    let len = match len {
        Some(0) => {
            eprintln!("lsp：Content-Length 为 0（空帧非法），按流断处理");
            return RawFrame::Closed;
        }
        Some(n) if n > MAX_FRAME_BYTES => {
            eprintln!("lsp：帧长 {} 超过上限 {}，拒收（不分配）", n, MAX_FRAME_BYTES);
            return RawFrame::Closed;
        }
        Some(n) => n,
        None => return RawFrame::Closed,
    };
    buf.clear();
    buf.resize(len, 0);
    let mut got = 0;
    while got < len {
        match r.read(&mut buf[got..]) {
            Ok(0) => return RawFrame::Closed,
            Ok(n) => got += n,
            Err(_) => return RawFrame::Closed,
        }
    }
    match String::from_utf8(buf[..len].to_vec()) {
        Ok(s) => RawFrame::Body(s),
        Err(_) => RawFrame::InvalidUtf8,
    }
}

/// 兼容包装：只取正文（EOF／头非法／非法 UTF-8 均为 None）。
pub fn read_frame<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> Option<String> {
    match read_frame_raw(r, buf) {
        RawFrame::Body(s) => Some(s),
        _ => None,
    }
}

fn send<W: std::io::Write>(w: &mut W, body: &str) {
    let _ = write!(w, "Content-Length: {}\r\n\r\n{}", body.len(), body);
    let _ = w.flush();
}

fn send_ok<W: std::io::Write>(w: &mut W, id: &json::Json, result: &str) {
    let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
    body.push_str(&json::write_val(id));
    body.push_str(",\"result\":");
    body.push_str(result);
    body.push('}');
    send(w, &body);
}

fn send_err<W: std::io::Write>(w: &mut W, id: &json::Json, code: i32, msg: &str) {
    let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
    body.push_str(&json::write_val(id));
    body.push_str(",\"error\":{\"code\":");
    body.push_str(&code.to_string());
    body.push_str(",\"message\":");
    body.push_str(&json::write_str(msg));
    body.push_str("}}");
    send(w, &body);
}

/// 最小 JSON（读端）：对象保序对/数组/串/数/真假/空
pub mod json {
    #[derive(Debug, Clone, PartialEq)]
    pub enum Json {
        Null,
        Bool(bool),
        Num(f64),
        Str(String),
        Arr(Vec<Json>),
        Obj(Vec<(String, Json)>),
    }

    impl Json {
        pub fn get(&self, key: &str) -> Option<&Json> {
            if let Json::Obj(pairs) = self {
                pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            } else {
                None
            }
        }
    }

    pub fn as_str(v: &Json) -> Option<&str> {
        if let Json::Str(s) = v {
            Some(s)
        } else {
            None
        }
    }

    pub fn as_i64(v: &Json) -> Option<i64> {
        if let Json::Num(n) = v {
            Some(*n as i64)
        } else {
            None
        }
    }

    pub fn parse_checked(s: &str) -> Option<Json> {
        let cs: Vec<char> = s.chars().collect();
        let mut i = 0;
        let v = val(&cs, &mut i)?;
        ws(&cs, &mut i);
        if i == cs.len() {
            Some(v)
        } else {
            None
        }
    }

    pub fn parse(s: &str) -> Json {
        parse_checked(s).unwrap_or(Json::Null)
    }

    /// 严格解析（D192 围栏）：必须完整消费输入（末尾仅空白）——响应帧是
    /// 对外协议面，**前缀可解析不算数**。旧 `parse` 对「少一层 } 的响应」
    /// 会照常交出对象，两枚协议级缺括号缺陷因此长期无围栏（子串包含式
    /// 烟雾测同病）。
    #[cfg(test)]
    pub fn parse_strict(s: &str) -> Option<Json> {
        parse_checked(s)
    }

    fn ws(cs: &[char], i: &mut usize) {
        while *i < cs.len() && matches!(cs[*i], ' ' | '\t' | '\n' | '\r') {
            *i += 1;
        }
    }

    /// 嵌套上限（D385）：读端 val 是递归下降，无界输入（十万层 `[[[…`）会先吃穿
    /// 栈再谈协议。取 Go encoding/json 设限之律（`const maxNestingDepth = 10000`
    /// 配 "exceeded max depth"——上限本身要显式）与 serde_json 缺省 128 之数：
    /// LSP 帧是编辑器发的协议消息，现实深度不到十层。超限按解析失败处理
    /// （None → Json::Null），Drop/clone 的递归随之有界。
    pub const MAX_DEPTH: u32 = 128;

    fn val(cs: &[char], i: &mut usize) -> Option<Json> {
        val_d(cs, i, 0)
    }

    fn val_d(cs: &[char], i: &mut usize, depth: u32) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        ws(cs, i);
        match *cs.get(*i)? {
            '{' => {
                *i += 1;
                let mut pairs = vec![];
                ws(cs, i);
                if cs.get(*i) == Some(&'}') {
                    *i += 1;
                    return Some(Json::Obj(pairs));
                }
                loop {
                    ws(cs, i);
                    let k = str(cs, i)?;
                    ws(cs, i);
                    if cs.get(*i) != Some(&':') {
                        return None;
                    }
                    *i += 1;
                    let v = val_d(cs, i, depth + 1)?;
                    pairs.push((k, v));
                    ws(cs, i);
                    match cs.get(*i)? {
                        ',' => *i += 1,
                        '}' => {
                            *i += 1;
                            return Some(Json::Obj(pairs));
                        }
                        _ => return None,
                    }
                }
            }
            '[' => {
                *i += 1;
                let mut items = vec![];
                ws(cs, i);
                if cs.get(*i) == Some(&']') {
                    *i += 1;
                    return Some(Json::Arr(items));
                }
                loop {
                    let v = val_d(cs, i, depth + 1)?;
                    items.push(v);
                    ws(cs, i);
                    match cs.get(*i)? {
                        ',' => *i += 1,
                        ']' => {
                            *i += 1;
                            return Some(Json::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            '"' => Some(Json::Str(str(cs, i)?)),
            // 字面量整词匹配：首字母对、后文不对（`tru}`/`nul,`）即解析失败——
            // 从前盲跳 4/5 位，残帧被当合法值吞掉
            't' if cs[*i..].starts_with(&['t', 'r', 'u', 'e']) => {
                *i += 4;
                Some(Json::Bool(true))
            }
            'f' if cs[*i..].starts_with(&['f', 'a', 'l', 's', 'e']) => {
                *i += 5;
                Some(Json::Bool(false))
            }
            'n' if cs[*i..].starts_with(&['n', 'u', 'l', 'l']) => {
                *i += 4;
                Some(Json::Null)
            }
            _ => {
                let st = *i;
                while *i < cs.len()
                    && matches!(cs[*i], '0'..='9' | '-' | '+' | '.' | 'e' | 'E')
                {
                    *i += 1;
                }
                cs[st..*i].iter().collect::<String>().parse::<f64>().ok().map(Json::Num)
            }
        }
    }

    fn str(cs: &[char], i: &mut usize) -> Option<String> {
        if cs.get(*i) != Some(&'"') {
            return None;
        }
        *i += 1;
        let mut s = String::new();
        loop {
            let c = *cs.get(*i)?;
            *i += 1;
            match c {
                '"' => return Some(s),
                '\\' => {
                    let e = *cs.get(*i)?;
                    *i += 1;
                    match e {
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        '/' => s.push('/'),
                        'b' => s.push('\u{8}'),
                        'f' => s.push('\u{c}'),
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        'u' => {
                            let hi = hex4(cs, i)?;
                            *i += 4;
                            // 代理对合成（规范 \u 形）。RFC 8259 §8.2：含未配对代理
                            // 的文本「行为不可预测」——取 Go encoding/json 解码之律
                            // 归 U+FFFD：孤高代理、高代理后跟非低代理、孤低代理三例
                            // 同归；后文照常解码（不吞掉下一个转义）。
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if let Some(lo) = peek_u(cs, *i) {
                                    *i += 6;
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    0xFFFD
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                0xFFFD
                            } else {
                                hi
                            };
                            s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return None,
                    }
                }
                _ => s.push(c),
            }
        }
    }

    /// 紧随其后的 `\uXXXX` 若是**低代理**则取其值，否则 None（不动游标）
    fn peek_u(cs: &[char], at: usize) -> Option<u32> {
        if cs.get(at) != Some(&'\\') || cs.get(at + 1) != Some(&'u') {
            return None;
        }
        hex4_at(cs, at + 2).filter(|lo| (0xDC00..0xE000).contains(lo))
    }

    fn hex4(cs: &[char], i: &mut usize) -> Option<u32> {
        hex4_at(cs, *i)
    }

    /// 恰四位十六进制（越界即 None——串尾残 `\u` 从前切片越界 panic）
    fn hex4_at(cs: &[char], at: usize) -> Option<u32> {
        let end = at.checked_add(4)?;
        if end > cs.len() {
            return None;
        }
        let mut v = 0u32;
        for &c in &cs[at..end] {
            let d = match c {
                '0'..='9' => c as u32 - '0' as u32,
                'a'..='f' => c as u32 - 'a' as u32 + 10,
                'A'..='F' => c as u32 - 'A' as u32 + 10,
                _ => return None,
            };
            v = v * 16 + d;
        }
        Some(v)
    }

    /// 写端：串转义与读端对称（引号/反斜杠/控制符 \u00XX）
    pub fn write_str(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    pub fn write_val(v: &Json) -> String {
        match v {
            Json::Null => "null".into(),
            Json::Bool(b) => b.to_string(),
            Json::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 9e15 {
                    format!("{}", *n as i64)
                } else {
                    n.to_string()
                }
            }
            Json::Str(s) => write_str(s),
            Json::Arr(items) => {
                let mut out = String::from("[");
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&write_val(it));
                }
                out.push(']');
                out
            }
            Json::Obj(pairs) => {
                let mut out = String::from("{");
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&write_str(k));
                    out.push(':');
                    out.push_str(&write_val(v));
                }
                out.push('}');
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D320：坏帧一律拒收且不按声明长度分配——空帧、非数、重复头、超上限。
    #[test]
    fn d320_frame_rejects_malformed() {
        let cases: &[&[u8]] = &[
            b"Content-Length: 0\r\n\r\n",
            b"Content-Length: abc\r\n\r\n",
            b"Content-Length: -1\r\n\r\n",
            b"Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
            b"Content-Length: 104857600\r\n\r\n",  // 100 MiB 声明、无正文：须立即拒，不分配
            b"Content-Length: 99999999999999999999999\r\n\r\n", // 溢出 usize
        ];
        let mut buf = Vec::new();
        for c in cases {
            let mut r: &[u8] = c;
            assert!(
                read_frame(&mut r, &mut buf).is_none(),
                "应拒收：{:?}",
                String::from_utf8_lossy(c)
            );
        }
    }

    /// D320：正常帧不受影响（含多余头、大小写异形）。
    #[test]
    fn d320_frame_accepts_normal() {
        let mut buf = Vec::new();
        let mut r: &[u8] = b"Content-Length: 2\r\n\r\n{}";
        assert_eq!(read_frame(&mut r, &mut buf).as_deref(), Some("{}"));
        let mut r2: &[u8] = b"Content-Type: application/json\r\ncontent-length: 3\r\n\r\n[1]";
        assert_eq!(read_frame(&mut r2, &mut buf).as_deref(), Some("[1]"));
    }

    /// D320：超上限声明**不得**触发按声明长度的分配。
    /// 旧实现在解析后直接 `buf.resize(len, 0)`——20 MiB 声明即 20 MiB 分配；
    /// 这里以容量为证：拒收后缓冲必须仍是小尺寸。
    #[test]
    fn d320_oversize_not_allocated() {
        let mut buf = Vec::new();
        let mut r: &[u8] = b"Content-Length: 20971520\r\n\r\n"; // 20 MiB > 16 MiB 上限
        assert!(read_frame(&mut r, &mut buf).is_none(), "超限必须拒收");
        assert!(
            buf.capacity() < 1024 * 1024,
            "不得按声明长度分配（实际容量 {}）",
            buf.capacity()
        );
    }

    /// D320：注释头须有前界——标识符内部的 `comment:` 不得被当注释（旧形纯前缀必红）。
    #[test]
    fn d320_comment_needs_word_boundary() {
        let at = |s: &str, i: usize| {
            let cs: Vec<char> = s.chars().collect();
            starts_comment(&cs, i)
        };
        assert!(!at("mycomment: x", 2), "标识符内部的 comment: 不是注释");
        assert!(!at("x注释：y", 1), "标识符内部的 注释：不是注释");
        assert!(at("注释：x", 0), "行首注释");
        assert!(at("  注释：x", 2), "空白后注释");
        assert!(at("comment: x", 0), "行首英文注释");
        assert!(at("（comment：x", 1), "标点后注释");
    }

    #[test]
    fn json_roundtrip_essentials() {
        let v = json::parse(r#"{"a":1,"b":"x\ny","c":[true,null],"d":{"e":-2.5}}"#);
        assert_eq!(v.get("a"), Some(&json::Json::Num(1.0)));
        assert_eq!(json::as_str(v.get("b").unwrap()), Some("x\ny"));
        assert_eq!(v.get("d").unwrap().get("e"), Some(&json::Json::Num(-2.5)));
        let w = json::parse(&json::write_val(&v));
        assert_eq!(w, v);
    }

    #[test]
    fn json_surrogate_pair() {
        let v = json::parse(r#""😀""#);
        assert_eq!(json::as_str(&v), Some("😀"));
    }

    /// D385：读端残帧防御——深度上限、字面量整词、`\u` 越界、代理三例、十六进制
    /// 严格四位。每例都须「不炸且判失败」；Go encoding/json 同律（上限显式、
    /// 未配对代理归 U+FFFD）。
    #[test]
    fn json_malformed_frames_do_not_panic() {
        // 深度：128 层活、129 层拒（数组与对象各一）
        let nest = |open: &str, close: &str, n: usize| {
            format!("{}1{}", open.repeat(n), close.repeat(n))
        };
        assert!(json::parse_strict(&nest("[", "]", 128)).is_some());
        assert!(json::parse_strict(&nest("[", "]", 129)).is_none());
        assert!(json::parse_strict(&nest("{\"a\":", "}", 128)).is_some());
        assert!(json::parse_strict(&nest("{\"a\":", "}", 129)).is_none());
        // 十万层：不炸（无界递归从前先吃穿栈）
        let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(matches!(json::parse(&deep), json::Json::Null));
        // 字面量整词：残帧不得被当合法值
        for bad in [
            r#"{"a":tru}"#,
            r#"{"a":t}"#,
            r#"{"a":nul}"#,
            r#"{"a":fals}"#,
            "[t,1]",
            "[nul]",
        ] {
            assert!(json::parse_strict(bad).is_none(), "{bad}");
        }
        // \u 越界：串尾残 \u／\u12——从前切片 panic
        for bad in [
            r#""\u""#,
            r#""\u1""#,
            r#""\u12""#,
            r#""\u123""#,
            r#""\ud83d\udc""#,
        ] {
            assert!(json::parse_strict(bad).is_none(), "{bad}");
        }
        // 十六进制严格四位：符号与非十六进制不接受
        assert!(json::parse_strict(r#""\u+123""#).is_none());
        assert!(json::parse_strict(r#""\u12g4""#).is_none());
        // 代理：规范对合成；孤高、高后非低、孤低各归 U+FFFD，后文照常解码
        let s = |t: &str| json::as_str(&json::parse(t)).unwrap().to_string();
        assert_eq!(s(r#""\ud83d\ude00""#), "😀");
        assert_eq!(s(r#""\ud83d""#), "\u{FFFD}");
        assert_eq!(s(r#""\udc00""#), "\u{FFFD}");
        assert_eq!(s(r#""\ud83d\u0041""#), "\u{FFFD}A");
        assert_eq!(s(r#""\ud83dx""#), "\u{FFFD}x");
        // 既有行为不回退： BMP 转义与大小写十六进制照常（昙＝U+6619、雪＝U+96EA）
        assert_eq!(s(r#""\u6619\u96EA""#), "昙雪");
        assert_eq!(s(r#""\u00E9""#), "é");
    }

    #[test]
    fn frame_split_across_reads() {
        let body = "{\"x\":1}";
        let wire = format!("Content-Length: {}\r\n\r\n{}", body.len(), body).into_bytes();
        // 三段撕裂（跨读边界——头扫描与正文补读各自独立）
        struct Split(std::cell::RefCell<Vec<u8>>);
        impl Read for Split {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let mut v = self.0.borrow_mut();
                if v.is_empty() {
                    return Ok(0);
                }
                let n = out.len().min(v.len()).min(3);
                out[..n].copy_from_slice(&v[..n]);
                v.drain(..n);
                Ok(n)
            }
        }
        let mut buf = vec![];
        let got = read_frame(&mut Split(std::cell::RefCell::new(wire)), &mut buf).unwrap();
        assert_eq!(got, body);
    }

    #[test]
    fn word_scan_cjk_and_ascii() {
        let t = "库 工具 = 【liba.tsnow】
文本：长度([1])";
        let (w, s0, e0) = word_at(t, 0, 5).unwrap(); // 库(3)+空格 → 工具 起于 4
        assert_eq!(w, "工具");
        assert_eq!((s0, e0), (4, 10));
        let (w2, _, _) = word_at(t, 1, 12).unwrap(); // 长度 行内起 9
        assert_eq!(w2, "长度");
        assert_eq!(word_at(t, 1, 0).unwrap().0, "文本"); // CJK 即词字
        assert_eq!(word_at(t, 0, 0).unwrap().0, "库");
        assert_eq!(word_at(t, 1, 9).unwrap().0, "长度"); // 词首即中
        assert!(word_at(t, 1, 16).is_none()); // ( 与 [ 之间——前后皆非词 → 无词
        assert!(word_at("文本：【好】", 0, 10).is_none()); // 】标点不断词
    }

    #[test]
    fn uri_round_trip_windows_unix() {
        // D176：夹具改中性路径（曾硬编码本机 E 盘仓库路径——跟踪文本泄漏，
        // D138 引入、复扫盲区漏网五批）。保留四考察点：盘符＋空格目录＋
        // 非ASCII 文件名＋百分号编码往返；中性盘 C:＋无仓库语义目录。
        let p = std::path::PathBuf::from("C:\\a b\\坏库.tsnow");
        let u = path_to_uri(&p);
        assert!(u.starts_with("file:///C:/a%20b/"), "{}", u);
        assert!(u.ends_with("%E5%9D%8F%E5%BA%93.tsnow"), "{}", u);
        // 盘符反斜杠路径只在 Windows 可原样往返（Unix 上反斜杠是普通字符）；
        // 非 Windows 改测本机绝对路径的往返。
        #[cfg(windows)]
        assert_eq!(uri_to_path(&u), p);
        #[cfg(not(windows))]
        {
            let up = std::path::PathBuf::from("/home/x/坏库.tsnow");
            assert_eq!(uri_to_path(&path_to_uri(&up)), up);
        }
        let u2 = "file:///home/x/y.tsnow";
        assert_eq!(uri_to_path(u2).to_string_lossy(), "/home/x/y.tsnow");
        let u3 = "file:///Q%3A/x/y.tsnow"; // 规范例的盘符编码形
        assert_eq!(uri_to_path(u3).to_string_lossy(), "Q:/x/y.tsnow");
    }

    #[test]
    fn lib_bindings_both_forms() {
        let t = "库 工具 = 【a.tsnow】
库 【b.tsnow】
文本：1
库某某不该中";
        let v = lib_bindings(t);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].0.as_deref(), Some("工具"));
        assert_eq!(v[0].1, "a.tsnow");
        assert_eq!(v[0].2, 0);
        assert_eq!(v[1].0, None);
        assert_eq!(v[1].1, "b.tsnow");
        assert_eq!(v[1].2, 1);
    }

    #[test]
    fn d142_completion_four_sources() {
        std::fs::create_dir_all("build/vm-sandbox/d142-lsp4").unwrap();
        std::fs::write(
            "build/vm-sandbox/d142-lsp4/liba.tsnow",
            "注释：造一个空集。
函数 造() {
  结果 {}
}
",
        )
        .unwrap();
        let text = "库 工具 = 【liba.tsnow】
名 计数 = 1
注释：两数相加。
函数 加法(a, b) {
  结果 a + b
}

文本：加法(计数, 计数)
";
        let docs = std::collections::HashMap::new();
        let base = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let uri = format!(
            "file:///{}/build/vm-sandbox/d142-lsp4/main.tsnow",
            base.trim_start_matches('/')
        );
        // 前缀 加 → 函数（kind 3＋文档块）
        let its = completion_at(text, &uri, 7, 12, &docs);
        let jia = its.iter().find(|i| i.label == "加法").unwrap();
        assert_eq!(jia.kind, 3);
        assert!(jia.detail.contains("函数 加法"), "{}", jia.detail);
        assert_eq!(jia.doc.as_deref(), Some("两数相加。"));
        assert!(its.iter().all(|i| i.label.starts_with("加")), "{:?}", its);
        // 前缀 长 → 内置（kind 14＋英别名 detail）
        let its = completion_at(text, &uri, 7, 0, &docs);
        let cd = its.iter().find(|i| i.label == "长度").unwrap();
        assert_eq!(cd.kind, 14);
        assert_eq!(cd.detail, "length");
        let en = its.iter().find(|i| i.label == "length").unwrap();
        assert_eq!(en.kind, 14);
        assert_eq!(en.detail, "长度");
        // 空前缀 → 全量（含模块 kind 9＋变量 kind 6）
        let its = completion_at(text, &uri, 7, 0, &docs);
        assert!(its.len() >= 90, "{}", its.len()); // 92 对内置＋函数/变量/模块
        let m = its.iter().find(|i| i.label == "工具").unwrap();
        assert_eq!(m.kind, 9);
        assert!(m.detail.contains("liba.tsnow"));
        let v = its.iter().find(|i| i.label == "计数").unwrap();
        assert_eq!(v.kind, 6);
    }

    #[test]
    fn d142_completion_dot_context() {
        std::fs::create_dir_all("build/vm-sandbox/d142-lspdot").unwrap();
        std::fs::write(
            "build/vm-sandbox/d142-lspdot/liba.tsnow",
            "注释：造一个空集。
函数 造() {
  结果 {}
}
",
        )
        .unwrap();
        let text = "库 工具 = 【liba.tsnow】
文本：工具.造()
";
        let docs = std::collections::HashMap::new();
        let base = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let uri = format!(
            "file:///{}/build/vm-sandbox/d142-lspdot/main.tsnow",
            base.trim_start_matches('/')
        );
        // 点后（行1 char16＝. 后）：成员＝引用文件函数
        let its = completion_at(text, &uri, 1, 16, &docs);
        assert_eq!(its.len(), 1, "{:?}", its);
        assert_eq!(its[0].label, "造");
        assert_eq!(its[0].kind, 3);
        assert_eq!(its[0].doc.as_deref(), Some("造一个空集。"));
        // 点后前缀过滤
        let its = completion_at(text, &uri, 1, 16, &docs);
        assert!(its.iter().all(|i| i.label.starts_with("")));
    }

    // ═══ D158 作用域级补全（v2）═══

    const D158_URI: &str = "file:///虚拟/d158/主.tsnow";

    #[test]
    fn d158_scope_shadow_and_params() {
        let docs = std::collections::HashMap::new();
        let text = "名 外 = 1
函数 加法(a, b) {
  名 内 = 2
  如果 真 {
    名 内 = 3
    文本：内
  }
  文本：内
}
文本：外
";
        // 闭括号行首（行6——快照在 RBrace 处理前，三层围合链俱全）：
        // 内 遮蔽归并恰一个；a/b（参数）＋外 可见
        let its = completion_at(text, D158_URI, 6, 2, &docs);
        let ne: Vec<_> = its.iter().filter(|i| i.label == "内").collect();
        assert_eq!(ne.len(), 1, "遮蔽归并——恰一个 内：{:?}", its);
        assert_eq!(ne[0].detail, "变量");
        for nm in ["a", "b", "外"] {
            assert!(its.iter().any(|i| i.label == nm), "{} 缺席", nm);
        }
        let p = its.iter().find(|i| i.label == "a").unwrap();
        assert_eq!(p.detail, "参数");
        assert_eq!(p.kind, 6);
        // 内层 内 的 sortText 应排在外 之前（0+深度：内层 00、外层 01）
        let inner = its.iter().find(|i| i.label == "内").unwrap();
        let outer = its.iter().find(|i| i.label == "外").unwrap();
        assert!(inner.sort_text < outer.sort_text, "{}/{}", inner.sort_text, outer.sort_text);
        assert!(inner.sort_text.starts_with("00"));
        let pa = its.iter().find(|i| i.label == "a").unwrap();
        assert!(pa.sort_text.starts_with("01"), "{}", pa.sort_text);
        assert!(outer.sort_text.starts_with("02"), "{}", outer.sort_text);
        // 函数头行（行1）：体未入——内 不可见；a/b 参数自 D191 起签名行可见
        // （快照期补入本行开启的块——D162「单行块/签名行不覆盖」清偿）；
        // 加法（函数面）任意行可见
        let its = completion_at(text, D158_URI, 1, 8, &docs);
        assert!(its.iter().all(|i| i.label != "内"));
        assert!(its.iter().any(|i| i.label == "a" && i.detail == "参数"));
        assert!(its.iter().any(|i| i.label == "加法" && i.kind == 3));
        // 函数体尾词后（行7 末——prefix 内）：内 可见（fnbody 的 名 内(2)）
        let its = completion_at(text, D158_URI, 7, 99, &docs);
        assert!(its.iter().any(|i| i.label == "内"), "{:?}", its.len());
        // 顶层（行9 行首——函数体已弹）：a/b/内 全不可见；外 可见
        let its = completion_at(text, D158_URI, 9, 0, &docs);
        assert!(its.iter().any(|i| i.label == "外"));
        assert!(its.iter().all(|i| i.label != "内"));
        assert!(its.iter().all(|i| i.label != "a"));
    }

    #[test]
    fn d158_loop_var_scope() {
        let docs = std::collections::HashMap::new();
        let text = "名 收集 = []
循环 x 于 收集 {
  文本：x
}
文本：收集
";
        // 体（行2 词尾）：x 可见（循环变量）
        let its = completion_at(text, D158_URI, 2, 99, &docs);
        let x = its.iter().find(|i| i.label == "x").unwrap();
        assert_eq!(x.detail, "循环变量");
        assert_eq!(x.kind, 6);
        // 体外（行4）：x 不可见；收集（名）可见
        let its = completion_at(text, D158_URI, 4, 0, &docs);
        assert!(its.iter().all(|i| i.label != "x"));
        assert!(its.iter().any(|i| i.label == "收集" && i.detail == "变量"));
    }

    #[test]
    fn d158_english_form_zero_cost() {
        let docs = std::collections::HashMap::new();
        let text = "name total = 1
fn add(a, b) {
  result a + b
}
";
        // 英文形态：词法器归一——total/add/a 全收（D142 只扫 中文前缀 的漏）
        let its = completion_at(text, D158_URI, 2, 13, &docs);
        assert!(its.iter().any(|i| i.label == "total" && i.kind == 6), "{:?}", its);
        assert!(its.iter().any(|i| i.label == "add" && i.kind == 3));
        assert!(its.iter().any(|i| i.label == "a" && i.detail == "参数"));
        assert!(its.iter().any(|i| i.label == "b" && i.detail == "参数"));
        // 文本扫描回落同样认英文关键字（旧 func_decls/name_bindings 只扫中文前缀）
        let decls = func_decls(text);
        assert_eq!(decls.len(), 1, "{decls:?}");
        assert_eq!(decls[0].0, "add");
        assert!(decls[0].1.starts_with("fn add(a, b)"), "{}", decls[0].1);
        assert_eq!(
            name_bindings("name total = 1\n名 乙 = 2\n"),
            vec!["total".to_string(), "乙".to_string()]
        );
    }

    #[test]
    fn d158_catch_binding() {
        let docs = std::collections::HashMap::new();
        let text = "尝试 {
  文本：1 / 0
} 接住 (e, 码) {
  文本：e
}
文本：后
";
        // 处理体（行3 行首——prefix 空，e/码 双入）：可见（接住绑定）
        let its = completion_at(text, D158_URI, 3, 0, &docs);
        assert!(its.iter().any(|i| i.label == "e" && i.detail == "接住绑定"), "{:?}", its);
        assert!(its.iter().any(|i| i.label == "码" && i.detail == "接住绑定"));
        // 体后（行5）：不可见
        let its = completion_at(text, D158_URI, 5, 0, &docs);
        assert!(its.iter().all(|i| i.label != "e"));
        assert!(its.iter().all(|i| i.label != "码"));
    }

    // ═══ D162 LSP v2 残面：悬停/跳转定义作用域化 ═══

    const D162_PATH: &str = "虚拟/d162/主.tsnow";
    const D162_URI2: &str = "file:///虚拟/d162/主.tsnow";

    #[test]
    fn d162_hover_scope() {
        let text = "名 外 = 1
函数 加法(a, b) {
  名 内 = 2
  如果 真 {
    名 内 = 3
    文本：内
  }
  文本：内
}
文本：外
";
        // 内层使用（行5）→ 内层声明行；外层使用（行7）→ 外层声明行
        let m = hover_markdown(text, D162_PATH, 5, "内").unwrap();
        assert!(m.contains("名 内 = 3"), "{}", m);
        assert!(m.contains("—— 变量（第 5 行）"), "{}", m);
        let m = hover_markdown(text, D162_PATH, 7, "内").unwrap();
        assert!(m.contains("名 内 = 2"), "{}", m);
        // 参数悬停（英文形函数的中文参数同走）＋内置仍通（无同名变量时）
        let m = hover_markdown(text, D162_PATH, 4, "a").unwrap();
        assert!(m.contains("函数 加法(a, b) {"), "{}", m);
        assert!(m.contains("—— 参数"), "{}", m);
        let m = hover_markdown(text, D162_PATH, 9, "长度").unwrap();
        assert!(m.contains("内置函数"), "{}", m);
        // 英文形函数悬停（残面收口——旧实现只扫 函数 中文前缀）
        let en = "name total = 1
fn add(a, b) {
  result a + b
}
";
        let m = hover_markdown(en, D162_PATH, 2, "add").unwrap();
        assert!(m.contains("fn add(a, b) {"), "{}", m);
    }

    #[test]
    fn d162_definition_scope() {
        let text = "名 外 = 1
函数 加法(a, b) {
  名 内 = 2
  如果 真 {
    名 内 = 3
    文本：内
  }
  文本：内
}
文本：外
";
        // 内层使用 → 0 基行 4（内层声明）；外层使用 → 0 基行 2
        let (u, l) = def_target(text, D162_PATH, D162_URI2, 5, "内").unwrap();
        assert_eq!(l, 4, "{}", u);
        let (_u, l) = def_target(text, D162_PATH, D162_URI2, 7, "内").unwrap();
        assert_eq!(l, 2);
        // 函数任意行（先用于定义前）＋外层变量
        let (_u, l) = def_target(text, D162_PATH, D162_URI2, 5, "加法").unwrap();
        assert_eq!(l, 1);
        let (_u, l) = def_target(text, D162_PATH, D162_URI2, 9, "外").unwrap();
        assert_eq!(l, 0);
        // 非围合作用域的名字回落文档级（函数面——旧行为保留）
        let t2 = "函数 甲() {
  名 局部 = 1
}
文本：外部
";
        assert!(def_target(t2, D162_PATH, D162_URI2, 3, "局部").is_none());
        let t3 = "函数 甲() {
  函数 乙() { 结果 1 }
  结果 乙()
}
文本：甲()
";
        let (_u, l) = def_target(t3, D162_PATH, D162_URI2, 3, "乙").unwrap();
        assert_eq!(l, 1, "非可见函数回落文档级首个声明");
        let en = "fn add(a, b) {\n  result a + b\n}\ntext: add(1, 2)\n";
        let (_u, l) = def_target(en, D162_PATH, D162_URI2, 3, "add").unwrap();
        assert_eq!(l, 0, "英文 fn 声明跳转（旧实现只认中文 函数 前缀）");
    }

    #[test]
    fn d158_line_order_and_fn_anywhere() {
        let docs = std::collections::HashMap::new();
        let text = "文本：甲
名 乙 = 2
函数 后用的() {
  结果 1
}
";
        // 行0 行首（prefix 空）：乙（行1 声明）不可见——行序过滤；后用的（函数面）任意行可见
        let its = completion_at(text, D158_URI, 0, 0, &docs);
        assert!(its.iter().all(|i| i.label != "乙"), "{:?}", its);
        assert!(its.iter().any(|i| i.label == "后用的" && i.kind == 3));
        // 匿名函数参数：函数(x) { x 可见 }（播种不分有名无名）
        let text2 = "名 f = 函数(x) {
  结果 x * 2
}
";
        let its = completion_at(text2, D158_URI, 1, 0, &docs);
        assert!(its.iter().any(|i| i.label == "x" && i.detail == "参数"), "{:?}", its);
    }

    #[test]
    fn d144_semantic_scan_classification() {
        let text = "注释：说明\n名 计数 = 1\n文本：长度([计数, 2.5])\n名 s = 【好】";
        let ts = semantic_tokens(text);
        // 注释整行（type 0）
        assert_eq!(ts[0].ty, 0);
        assert_eq!(ts[0].line, 0);
        // 行 1：名(keyword3) 计数(variable5) =(op6) 1(number2)
        let l1: Vec<&STok> = ts.iter().filter(|t| t.line == 1).collect();
        assert_eq!(l1.len(), 4, "{:?}", ts);
        assert_eq!(l1[0].ty, 3);
        assert_eq!((l1[0].col, l1[0].len), (0, 3)); // 名 utf-8 3 字节
        assert_eq!(l1[1].ty, 5);
        assert_eq!((l1[1].col, l1[1].len), (4, 6)); // 计数 6 字节
        assert_eq!(l1[3].ty, 2);
        // 行 2：文本 kw、长度 function(内置)、[、计数 variable、2.5 number
        let l2: Vec<&STok> = ts.iter().filter(|t| t.line == 2).collect();
        assert_eq!(l2[0].ty, 3);
        let has_len = l2.iter().any(|t| t.ty == 4 && t.len == 6);
        assert!(has_len, "长度 应为函数 {:?}", l2);
        assert!(l2.iter().any(|t| t.ty == 2 && t.len == 3), "2.5 三字节");
        // 行 3：字符串（含引号整体 type 1）
        let l3: Vec<&STok> = ts.iter().filter(|t| t.line == 3).collect();
        assert!(l3.iter().any(|t| t.ty == 1), "{:?}", l3);
    }

    #[test]
    fn d144_delta_encoding_roundtrip() {
        let text = "名 a = 1\n文本：a\n文本：a + 1";
        let ts = semantic_tokens(text);
        let data = encode_deltas(&ts, text, Enc::U8);
        assert_eq!(data.len() % 5, 0);
        // 解码重建绝对坐标（同线相对/异线绝对——规范两形各验）
        let mut out: Vec<(usize, usize, usize, usize)> = vec![];
        let mut pl = 0usize;
        let mut pc = 0usize;
        for g in data.chunks(5) {
            let (dl, dc) = (g[0] as usize, g[1] as usize);
            let line = if out.is_empty() { dl } else { pl + dl };
            let col = if out.is_empty() || dl != 0 {
                dc
            } else {
                pc + dc
            };
            out.push((line, col, g[2] as usize, g[3] as usize));
            pl = line;
            pc = col;
        }
        assert_eq!(out.len(), ts.len());
        for (r, o) in out.iter().zip(ts.iter()) {
            assert_eq!((r.0, r.1, r.2, r.3), (o.line, o.col, o.len, o.ty));
        }
        // 同线连发：第二 token deltaStartChar 相对前 token（行 2 第二 token）
        let l2t: Vec<(usize, &STok)> = ts
            .iter()
            .enumerate()
            .filter(|(_, t)| t.line == 2)
            .collect();
        if l2t.len() >= 2 {
            let idx = l2t[1].0;
            let g = &data[idx * 5..idx * 5 + 5];
            assert_eq!(g[1] as usize, l2t[1].1.col - l2t[0].1.col);
        }
    }

    #[test]
    fn diag_line_clamp_and_span() {
        let src = "文本：【好】\n文本：1 +\n";
        let lines: Vec<&str> = src.split('\n').collect();
        assert_eq!(line_span(&lines, 1), (0, 18));
        assert_eq!(line_span(&lines, 99), (2, 0)); // 末行钳位
        assert_eq!(diags("文本：【好】", None).len(), 0);
        let ds = diags("文本：1 +", None);
        assert_eq!(ds.len(), 1);
        assert_eq!(ds[0].severity, 1);
        // 诊断码与 CLI `--诊断=json` 同源（D390 契约；此处同时钉字面）
        assert_eq!(ds[0].code, "syntax-error");
        assert_eq!(ds[0].code, crate::diag::CODE_SYNTAX_ERROR);
        let dl = diags("文本：【未闭合", None);
        assert_eq!(dl.len(), 1);
        assert_eq!(dl[0].severity, 1);
        assert_eq!(dl[0].code, "lex-error");
        assert_eq!(dl[0].code, crate::diag::CODE_LEX_ERROR);
    }

    /// 审查修复（2026-12-19 之一）：格式化器根只认可信来源——`TANSNOW_LIB` 的非空绝对项
    /// 与可执行文件所在目录链；空项／相对项一律跳过（相对项会相对当前目录解析——
    /// 当前目录正是工作区）。纯函数、显式入参，不读环境与当前目录。
    #[test]
    fn formatter_root_only_trusted_sources() {
        use std::path::PathBuf;
        let base: PathBuf = std::env::temp_dir()
            .join(format!("tansnow-root-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mk = |rel: &str| -> PathBuf {
            let r = base.join(rel);
            std::fs::create_dir_all(r.join("示例")).unwrap();
            std::fs::write(r.join("示例").join("规范.tsnow"), "文本：1\n").unwrap();
            r
        };
        let a = mk("甲");
        let b = mk("乙");
        let empty = base.join("空");
        std::fs::create_dir_all(&empty).unwrap();
        let in_b = b.join("host").join("bin").join("tansnow.exe");
        // ① 声明环：逐项取首个命中；未命中项跳过。
        assert_eq!(
            locate_formatter_root(vec![empty.clone(), a.clone()], None),
            Some(a.clone())
        );
        // 声明环优先于可执行文件链。
        assert_eq!(
            locate_formatter_root(vec![a.clone()], Some(&in_b)),
            Some(a.clone())
        );
        // ② 可执行文件目录链：就近祖先命中。
        assert_eq!(locate_formatter_root(vec![], Some(&in_b)), Some(b.clone()));
        // 空项与相对项不是可信声明：即使相对当前目录恰好存在也不取。
        assert_eq!(
            locate_formatter_root(vec![PathBuf::from(""), PathBuf::from(".")], None),
            None
        );
        assert_eq!(
            locate_formatter_root(vec![PathBuf::from("示例")], None),
            None
        );
        // 两处皆无 → None：函数没有「当前目录」入参，工作区在结构上不可达。
        assert_eq!(locate_formatter_root(vec![], None), None);
        assert_eq!(
            locate_formatter_root(vec![], Some(&empty.join("x.exe"))),
            None
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 时限解析与 `TANSNOW_STACK`／`TANSNOW_DEPTH` 同律（D385）：严格整串、不取前缀，
    /// 空值或非法＝未设取缺省，越界取边界。
    #[test]
    fn format_timeout_parses_whole_string_only() {
        use std::time::Duration;
        let d = Duration::from_secs(FORMAT_TIMEOUT_DEFAULT_SECS);
        assert_eq!(parse_format_timeout(None), d);
        assert_eq!(parse_format_timeout(Some("".into())), d);
        assert_eq!(parse_format_timeout(Some(" 12".into())), d, "带空白即非法（不取前缀）");
        assert_eq!(parse_format_timeout(Some("12abc".into())), d, "数字前缀＋非法后缀＝未设");
        assert_eq!(parse_format_timeout(Some("7".into())), Duration::from_secs(7));
        assert_eq!(parse_format_timeout(Some("0".into())), Duration::from_secs(1));
        assert_eq!(parse_format_timeout(Some("99999999".into())), Duration::from_secs(3600));
    }

    /// 到点即终止子进程并返回 false，服务线程不再等待。
    #[test]
    fn wait_bounded_kills_on_deadline() {
        use std::time::{Duration, Instant};
        #[cfg(windows)]
        let mut cmd = std::process::Command::new("ping");
        #[cfg(windows)]
        cmd.args(["-n", "30", "127.0.0.1"]);
        #[cfg(not(windows))]
        let mut cmd = std::process::Command::new("sleep");
        #[cfg(not(windows))]
        cmd.arg("30");
        cmd.stdout(std::process::Stdio::null());
        let mut child = cmd.spawn().expect("启动长跑子进程失败");
        let t0 = Instant::now();
        assert!(!wait_bounded(&mut child, Duration::from_millis(300)));
        assert!(t0.elapsed() < Duration::from_secs(5), "到点即应返回：{:?}", t0.elapsed());
        assert!(child.try_wait().unwrap().is_some(), "子进程应已被终止");
    }

    // ═══ D166 签名帮助 ═══

    const D166_URI: &str = "file:///虚拟/d166/主.tsnow";

    fn sig_at(text: &str, line: usize, col: usize) -> Option<SigHelp> {
        signature_help_at(text, D166_URI, line, col, &HashMap::new())
    }

    fn eol(text: &str, line: usize) -> usize {
        text.lines().nth(line).map(|l| l.len()).unwrap_or(0)
    }

    #[test]
    fn d166_signature_user_nested() {
        let text = "函数 问候(名字, 前缀 = 【你好】) {\n  文本：前缀 + 名字\n}\n文本：问候(【王先生】, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.label, "问候(名字, 前缀 = 【你好】)");
        assert_eq!(s.params, vec!["名字", "前缀"]);
        assert_eq!(s.active, Some(1));

        let text = "函数 f(a, b) {\n  结果 a + b\n}\n函数 g(x, y) {\n  结果 x\n}\n文本：f(g(1), ";
        let s = sig_at(text, 6, eol(text, 6)).unwrap();
        assert_eq!(s.label, "f(a, b)");
        assert_eq!(s.active, Some(1));

        let text = "函数 f(a, b) {\n  结果 a + b\n}\n函数 g(x, y) {\n  结果 x\n}\n文本：f(g(1, ";
        let s = sig_at(text, 6, eol(text, 6)).unwrap();
        assert_eq!(s.label, "g(x, y)");
        assert_eq!(s.active, Some(1));

        // 跨行声明
        let text = "函数 f(\n  a,\n  b) {\n  结果 a + b\n}\n文本：f(1, ";
        let s = sig_at(text, 5, eol(text, 5)).unwrap();
        assert_eq!(s.label, "f(a, b)");
        assert_eq!(s.active, Some(1));
    }

    #[test]
    fn d166_signature_noncode() {
        // 壳内逗号不计；光标在壳内 → null
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：f(【a,b】, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.active, Some(1));
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：f(【a,b";
        assert!(sig_at(text, 3, eol(text, 3)).is_none());

        // 全角括号/逗号
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：f（1，";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.active, Some(1));

        // 声明/条件/捕获括号不冒充调用
        assert!(sig_at("函数 f(a, b) {", 0, eol("函数 f(a, b) {", 0)).is_none());
        assert!(sig_at("如果 (1 > 0) {", 0, eol("如果 (1 > 0) {", 0)).is_none());
        assert!(sig_at("接住 (e, 码) {", 0, eol("接住 (e, 码) {", 0)).is_none());

        // 注释内 → null；注释前的逗号仍计入（下一行行首请求）
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：f(1, 注释：x\n 2)";
        let s = sig_at(text, 4, 0).unwrap();
        assert_eq!(s.active, Some(1));
        assert!(sig_at("注释：f(", 0, eol("注释：f(", 0)).is_none());

        // 数字字面量后的括号不是调用
        assert!(sig_at("文本：1.5 (", 0, eol("文本：1.5 (", 0)).is_none());
    }

    #[test]
    fn d166_signature_builtin_module_alias() {
        let s = sig_at("文本：长度(", 0, eol("文本：长度(", 0)).unwrap();
        assert_eq!(s.label, "长度(值)");
        assert_eq!(s.params, vec!["值"]);
        assert_eq!(s.active, Some(0));

        let s = sig_at("文本：断言(", 0, eol("文本：断言(", 0)).unwrap();
        assert_eq!(s.label, "断言(条件[, 消息])");

        let s = sig_at("文本：时钟(", 0, eol("文本：时钟(", 0)).unwrap();
        assert_eq!(s.label, "时钟()");
        assert!(s.params.is_empty());
        assert_eq!(s.active, None);

        // 英文别名：标签用调用者拼写
        let s = sig_at("text: length(", 0, eol("text: length(", 0)).unwrap();
        assert_eq!(s.label, "length(值)");

        // 模块成员（缓冲优先，不落盘）
        let base = uri_to_path(D166_URI).parent().unwrap().to_path_buf();
        let mut docs = HashMap::new();
        docs.insert(
            path_to_uri(&base.join("liba.tsnow")),
            (
                "函数 加倍(n) {\n  结果 n * 2\n}\n".to_string(),
                None,
            ),
        );
        let text = "库 工具 = 【liba.tsnow】\n文本：工具.加倍(";
        let s = signature_help_at(text, D166_URI, 1, eol(text, 1), &docs).unwrap();
        assert_eq!(s.label, "工具.加倍(n)");
        assert_eq!(s.params, vec!["n"]);

        // 一跳函数别名
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n名 g = f\n文本：g(";
        let s = sig_at(text, 4, eol(text, 4)).unwrap();
        assert_eq!(s.label, "f(a, b)");
    }

    // ═══ D187 签名帮助 v2：槽内／下标／括号化被调者／别名链 ═══

    #[test]
    fn d187_signature_slot_and_index() {
        // 壳内模板槽：槽内按代码扫描
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：【{f(1, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.label, "f(a, b)");
        assert_eq!(s.active, Some(1));

        // 槽内壳字面：逗号不计；光标在壳字面 → null
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：【{f(【a,b】, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.active, Some(1));
        assert!(sig_at("文本：【abc(", 0, eol("文本：【abc(", 0)).is_none());

        // 英文壳槽
        let text = "函数 f(a, b) {\n  结果 a + b\n}\ntext: `{f(1, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.active, Some(1));

        // 后缀下标（半角/全角）：内容按代码；壳仍按壳
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n名 a = [1]\n文本：a[f(1, ";
        let s = sig_at(text, 4, eol(text, 4)).unwrap();
        assert_eq!(s.label, "f(a, b)");
        assert_eq!(s.active, Some(1));
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n名 a = [1]\n文本：a【f(1, ";
        let s = sig_at(text, 4, eol(text, 4)).unwrap();
        assert_eq!(s.active, Some(1));
    }

    #[test]
    fn d188_signature_shell_vs_index_align() {
        // 关键字后的 `【` 是壳（词法器 can_end_primary 同向）——壳内容不当代码
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：【f(1, ";
        assert!(
            sig_at(text, 3, eol(text, 3)).is_none(),
            "文本：【…】 是壳，不得给签名"
        );
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n结果 【f(1, ";
        assert!(sig_at(text, 3, eol(text, 3)).is_none(), "结果 【…】 是壳");

        // 横向空白不改变下标判定（`a 【` 仍是下标）
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n名 a = [1]\n文本：a 【f(1, ";
        let s = sig_at(text, 4, eol(text, 4)).unwrap();
        assert_eq!(s.label, "f(a, b)");

        // 槽内下标（槽内是代码）：`{a【f(…`
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：【{a【f(1, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.label, "f(a, b)");
    }

    #[test]
    fn d187_signature_paren_callee_and_chain() {
        // 括号化被调者 `(f)(1, `
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：(f)(1, ";
        let s = sig_at(text, 3, eol(text, 3)).unwrap();
        assert_eq!(s.label, "f(a, b)");
        assert_eq!(s.active, Some(1));
        // 括号内不是合法名 → 不冒充调用
        assert!(sig_at("文本：(1 + 2)(", 0, eol("文本：(1 + 2)(", 0)).is_none());

        // 别名链两跳：h → g → f
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n名 g = f\n名 h = g\n文本：h(1, ";
        let s = sig_at(text, 5, eol(text, 5)).unwrap();
        assert_eq!(s.label, "f(a, b)");
        assert_eq!(s.active, Some(1));
    }

    #[test]
    fn d166_builtin_sigs_cover() {
        assert_eq!(
            crate::builtins::BUILTIN_SIGS.len(),
            crate::builtins::BUILTIN_PAIRS.len()
        );
        for ((zh, _), s) in crate::builtins::BUILTIN_PAIRS
            .iter()
            .zip(crate::builtins::BUILTIN_SIGS.iter())
        {
            assert_eq!(*zh, s.name);
            assert!(s.min <= s.params.len(), "{}：min 越界", s.name);
            assert!(s.max >= s.min, "{}：max<min", s.name);
            if s.variadic {
                assert_eq!(s.max, usize::MAX, "{}：变参 max", s.name);
            }
        }
        let bs = crate::builtins::builtin_sig("assert").unwrap();
        assert_eq!(builtin_label("断言", bs), "断言(条件[, 消息])");
        let bs = crate::builtins::builtin_sig("assert_eq").unwrap();
        assert_eq!(builtin_label("断言等", bs), "断言等(左, 右[, 消息])");
        let bs = crate::builtins::builtin_sig("sort").unwrap();
        assert_eq!(builtin_label("排序", bs), "排序(数组[, 键函数])");
        let bs = crate::builtins::builtin_sig("list").unwrap();
        assert_eq!(builtin_label("列", bs), "列(值, …)");
        let bs = crate::builtins::builtin_sig("clock").unwrap();
        assert_eq!(builtin_label("时钟", bs), "时钟()");
    }

    #[test]
    fn d166_signature_protocol() {
        use std::io::Cursor;
        fn frame(body: &str) -> String {
            format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
        }
        let uri = D166_URI;
        let text = "函数 f(a, b) {\n  结果 a + b\n}\n文本：f(1, ";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\
             \"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\
             \"text\":{}}}}}}}",
            json::write_str(uri),
            json::write_str(text)
        );
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/signatureHelp\",\
             \"params\":{{\"textDocument\":{{\"uri\":{}}},\
             \"position\":{{\"line\":3,\"character\":{}}}}}}}",
            json::write_str(uri),
            14
        );
        let wire = [
            frame("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"general\":{\"positionEncodings\":[\"utf-8\"]}}}}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            frame(&open),
            frame(&req),
            frame("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"shutdown\",\"params\":null}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut out: Vec<u8> = vec![];
        let code = serve(Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0);
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("signatureHelpProvider"), "{}", s);
        assert!(s.contains("\"label\":\"f(a, b)\""), "{}", s);
        assert!(s.contains("\"activeParameter\":1"), "{}", s);
    }

    #[test]
    fn d190_diag_line_at_eof() {
        // D190：残缺输入（EOF）诊断落末行——曾「第 0 行」经 line_span 落到首行
        let src = "名 x = 1\n如果 {";
        let ds = diags(src, None);
        assert_eq!(ds.len(), 1, "{:?}", ds.iter().map(|d| &d.msg).collect::<Vec<_>>());
        assert_eq!(ds[0].line, 2);
        let lines: Vec<&str> = src.split('\n').collect();
        assert_eq!(line_span(&lines, ds[0].line).0, 1, "LSP 行索引应为末行");
        assert_eq!(ds[0].msg, "表达式不完整");
    }

    #[test]
    fn d191_document_symbols() {
        let src = concat!(
            "库 工具 = 【工具.tsnow】\n",
            "名 g = 1\n",
            "函数 f(a) {\n",
            "  名 x = a\n",
            "  函数 内() { 结果 x }\n",
            "  结果 内()\n",
            "}\n",
            "文本：g\n",
        );
        let syms = document_symbols(src);
        let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["工具", "g", "f", "内"], "{:?}", syms);
        assert_eq!(syms[0].kind, 2);
        assert_eq!(syms[1].kind, 13);
        assert_eq!(syms[2].kind, 12);
        assert_eq!((syms[2].line, syms[2].end), (2, 6));
        assert_eq!(syms[3].parent, Some(2)); // 内 挂 f（下标 2）
        assert!(syms[1].parent.is_none() && syms[0].parent.is_none());
        // 变量只收顶层：函数体内的 x 不入大纲
        assert!(!syms.iter().any(|s| s.name == "x"));
        // selectionRange：名字列（库 工具 → 字节 2，长 6）
        assert_eq!((syms[0].col, syms[0].len), (4, 6));
        // D192：顶层**非函数块**内的变量不算顶层（旧实现只排函数体，
        // 顶层 如果/当/尝试 块里的 名 会被误收——长块直接淹没大纲）
        let block = concat!("如果 真 {\n", "  名 块内 = 1\n", "}\n", "名 顶层 = 2\n");
        let bs = document_symbols(block);
        let names: Vec<&str> = bs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["顶层"], "{:?}", bs);
        // D192：模板槽的收槽 `}` 曾标代码位——块深度漏一层，块内变量误判顶层
        let slot = concat!(
            "如果 真 {\n",
            "  文本：【{1}】\n",
            "  名 块内 = 1\n",
            "}\n",
            "名 顶层 = 2\n",
        );
        let ss = document_symbols(slot);
        let names: Vec<&str> = ss.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["顶层"], "{:?}", ss);
    }

    #[test]
    fn d191_folding_ranges() {
        let src = concat!(
            "注释：第一行\n",
            "注释：第二行\n",
            "库 甲 = 【a.tsnow】\n",
            "库 乙 = 【b.tsnow】\n",
            "函数 f() {\n",
            "  如果 真 {\n",
            "    文本：【x】\n",
            "  }\n",
            "}\n",
        );
        let fs = folding_ranges(src);
        let has = |a: usize, b: usize, k: Option<&str>| {
            fs.iter().any(|f| f.start == a && f.end == b && f.kind == k)
        };
        assert!(has(0, 1, Some("comment")), "{:?}", fs);
        assert!(has(2, 3, Some("imports")), "{:?}", fs);
        assert!(has(4, 8, None), "{:?}", fs);
        assert!(has(5, 7, None), "{:?}", fs);
        // 单行块不折
        let one = folding_ranges("函数 f() { 结果 1 }\n");
        assert!(one.is_empty(), "{:?}", one);
        // D192：全角冒号注释段（词法接受、掩码算注释——折叠必须同判）
        let c = folding_ranges("comment：甲\ncomment：乙\n");
        assert!(
            c.iter()
                .any(|f| f.start == 0 && f.end == 1 && f.kind == Some("comment")),
            "{:?}",
            c
        );
        // D192：制表符分隔的导入段（词法器空白＝空格/制表符）
        let t = folding_ranges("库\t【a.tsnow】\n库\t【b.tsnow】\n");
        assert!(
            t.iter()
                .any(|f| f.start == 0 && f.end == 1 && f.kind == Some("imports")),
            "{:?}",
            t
        );
        // 全角空格不是词法空白——`库　【…】` 是词法错误，不应被当导入段
        let bad = folding_ranges("库　【a.tsnow】\n库　【b.tsnow】\n");
        assert!(bad.is_empty(), "{:?}", bad);
    }

    #[test]
    fn d191_rename_scope() {
        let src = concat!(
            "名 x = 1\n",
            "函数 f(x) {\n",
            "  名 y = x\n",
            "  如果 真 {\n",
            "    名 x = 2\n",
            "    文本：【{x}】\n",
            "    文本：【x】\n",
            "  }\n",
            "  结果 x + y\n",
            "}\n",
            "文本：x\n",
        );
        let path = "test.tsnow";
        // 参数 x（行 1 列 6）——体内两处（行 2/8），内层同名变量与其后引用不算
        let (name, _, _, d) = rename_target(src, path, 1, 9).unwrap();
        let es = rename_edits(src, path, &name, d.kind, d.line);
        let lines: Vec<usize> = es.iter().map(|(l, _, _)| *l).collect();
        assert_eq!(lines, vec![1, 2, 8], "{:?}", es);
        // 内层 x（行 4）：声明＋槽内引用（行 5）；壳字面（行 6）不改
        let (name, _, _, d) = rename_target(src, path, 4, 8).unwrap();
        let es = rename_edits(src, path, &name, d.kind, d.line);
        let lines: Vec<usize> = es.iter().map(|(l, _, _)| *l).collect();
        assert_eq!(lines, vec![4, 5], "{:?}", es);
        // 顶层 x（行 0）：声明＋行 10；参数/体内同名不算
        let (name, _, _, d) = rename_target(src, path, 0, 4).unwrap();
        let es = rename_edits(src, path, &name, d.kind, d.line);
        let lines: Vec<usize> = es.iter().map(|(l, _, _)| *l).collect();
        assert_eq!(lines, vec![0, 10], "{:?}", es);
        // 函数名 / 内置 → 不可重命名
        assert!(rename_target(src, path, 1, 7).is_none()); // f
        assert!(rename_target(src, path, 0, 4).map(|(n, ..)| n) == Some("x".into()));
        assert!(!valid_new_name("如果"));
        assert!(!valid_new_name(""));
        assert!(valid_new_name("好名_1"));
        assert!(!valid_new_name("1x"));
        // D192：成员位 `m.值` 是 D097 成员名（脱糖文字键），不是局部引用——
        // 既不得作为重命名靶，也不得被改（旧实现两处皆错：改成员＝静默改坏代码）
        let m = concat!(
            "名 值 = 1\n",
            "名 m = {【值】: 2}\n",
            "文本：m.值\n",
            "文本：值\n",
        );
        assert!(
            rename_target(m, path, 2, 11).is_none(),
            "成员位不得作为重命名靶"
        );
        let (name, _, _, d) = rename_target(m, path, 0, 4).unwrap();
        let es = rename_edits(m, path, &name, d.kind, d.line);
        let lines: Vec<usize> = es.iter().map(|(l, _, _)| *l).collect();
        assert_eq!(lines, vec![0, 3], "{:?}", es);
    }

    /// D192：标识符字符集＝词法器 XID（X04 café／U11 NFC 名皆在此面）
    #[test]
    fn d192_rename_xid_names() {
        let src = concat!("名 café = 1\n", "café = café + 1\n", "文本：café\n");
        let path = "test.tsnow";
        let (name, _, _, d) = rename_target(src, path, 2, 9).expect("XID 标识符应可重命名");
        assert_eq!(name, "café");
        let es = rename_edits(src, path, &name, d.kind, d.line);
        let lines: Vec<usize> = es.iter().map(|(l, _, _)| *l).collect();
        assert_eq!(lines, vec![0, 1, 1, 2], "{:?}", es);
        assert!(valid_new_name("café"));
        assert!(valid_new_name("变量α"));
        assert!(valid_new_name("_"));
    }

    /// D192：每一个响应帧都必须是**完整合法 JSON**——initialize 与
    /// prepareRename 曾各缺一层 `}`，而烟雾测只做子串包含，故潜伏至今。
    /// 本测按 Content-Length 切帧逐个严格解析（完整消费），覆盖全部方法。
    #[test]
    fn d192_protocol_frames_strict_json() {
        use std::io::Cursor;
        fn frame(body: &str) -> String {
            format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
        }
        let uri = D166_URI;
        let text = "名 x = 1\n函数 f(a) {\n  结果 a + x\n}\n文本：f(2, \n";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\
             \"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
            json::write_str(uri),
            json::write_str(text)
        );
        let req = |id: u32, m: &str, extra: &str| {
            let tail = if extra.is_empty() {
                String::new()
            } else {
                format!(",{}", extra)
            };
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"{}\",\"params\":{{\
                 \"textDocument\":{{\"uri\":{}}}{}}}}}",
                id,
                m,
                json::write_str(uri),
                tail
            )
        };
        let pos = "\"position\":{\"line\":0,\"character\":4}";
        let wire = [
            frame("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"general\":{\"positionEncodings\":[\"utf-8\"]}}}}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            frame(&open),
            frame(&req(2, "textDocument/documentSymbol", "")),
            frame(&req(3, "textDocument/foldingRange", "")),
            frame(&req(4, "textDocument/prepareRename", pos)),
            frame(&req(
                5,
                "textDocument/rename",
                &format!("{},{}", pos, "\"newName\":\"z\""),
            )),
            frame(&req(6, "textDocument/hover", pos)),
            frame(&req(7, "textDocument/completion", pos)),
            // 非空分支：签名帮助在 `f(` 之后（行 4「文本：f(2, 」字节列 14）；
            // 跳转定义落 f（列 9）——两处手工拼串也进严格解析
            frame(&req(8, "textDocument/signatureHelp", "\"position\":{\"line\":4,\"character\":14}")),
            frame(&req(9, "textDocument/definition", "\"position\":{\"line\":4,\"character\":9}")),
            frame(&req(10, "textDocument/semanticTokens/full", "")),
            frame(&req(11, "textDocument/unknownMethod", "")),
            frame("{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"shutdown\",\"params\":null}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut out: Vec<u8> = vec![];
        let code = serve(Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0);
        // 切帧（Content-Length 是字节数；正文按字节切后逐帧严格解析）
        let raw = std::str::from_utf8(&out).expect("响应必须是 UTF-8");
        let mut rest = raw;
        let mut frames: Vec<json::Json> = vec![];
        while let Some(p) = rest.find("Content-Length: ") {
            let after = &rest[p + "Content-Length: ".len()..];
            let sep = after.find("\r\n\r\n").expect("帧头缺空行");
            let n: usize = after[..sep].trim().parse().expect("Content-Length 非数");
            let body = &after[sep + 4..];
            assert!(body.len() >= n, "正文短于声明长度");
            let f = &body[..n];
            let v = json::parse_strict(f)
                .unwrap_or_else(|| panic!("响应帧不是完整 JSON：{}", f));
            frames.push(v);
            rest = &body[n..];
        }
        assert!(rest.trim().is_empty(), "残留未解析字节：{:?}", rest);
        // 全方法覆盖：initialize＋didOpen 通知（无 id）＋11 请求＋shutdown
        assert_eq!(frames.len(), 13, "帧数：{}", frames.len());
        let init = &frames[0];
        assert!(init.get("result").and_then(|r| r.get("capabilities")).is_some());
        // prepareRename 帧（第 4 个请求 = frames[4]）应是 result 对象带 placeholder
        let prep = frames[4].get("result").expect("prepareRename 有 result");
        assert!(prep.get("range").is_some() && prep.get("placeholder").is_some());
        // rename 帧是 changes 对象；签名/跳转的非空构造；未知方法帧是 error
        assert!(frames[5].get("result").and_then(|r| r.get("changes")).is_some());
        assert!(
            frames[8].get("result").and_then(|r| r.get("signatures")).is_some(),
            "签名帮助非空分支：{:?}",
            frames[8]
        );
        assert!(
            frames[9].get("result").and_then(|r| r.get("uri")).is_some(),
            "跳转定义非空分支：{:?}",
            frames[9]
        );
        assert!(frames[11].get("error").is_some(), "未知方法应回 -32601");
    }

    /// D385：残帧不倒服务器——十万层嵌套、截断字面量、串尾残 `\u` 三帧之后，
    /// initialize／shutdown／exit 照常（读端本身的围栏见 json_malformed_frames_do_not_panic）
    #[test]
    fn d385_malformed_frames_keep_server_alive() {
        use std::io::Cursor;
        fn frame(body: &str) -> String {
            format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
        }
        let deep = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":{}{}}}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        let wire = [
            frame(&deep),
            frame("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\",\"params\":{\"capabilities\":tru}}"),
            frame("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"x\",\"params\":{\"text\":\"\\u"),
            frame("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}"),
            frame("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"shutdown\",\"params\":null}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut out: Vec<u8> = vec![];
        let code = serve(Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0, "残帧不得倒服务器");
        let raw = String::from_utf8(out).expect("响应必须是 UTF-8");
        assert!(
            raw.contains("\"id\":4") && raw.contains("positionEncoding"),
            "残帧之后的 initialize 须照常应答：{raw}"
        );
        for id in ["\"id\":1", "\"id\":2", "\"id\":3"] {
            assert!(!raw.contains(id), "残帧不应产生应答（{id}）：{raw}");
        }
    }

    #[test]
    fn d191_protocol_smoke() {
        use std::io::Cursor;
        fn frame(body: &str) -> String {
            format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
        }
        let uri = D166_URI;
        let text = "名 x = 1\n函数 f() {\n  文本：x\n}\n";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\
             \"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
            json::write_str(uri),
            json::write_str(text)
        );
        let req = |id: u32, m: &str, extra: &str| {
            let tail = if extra.is_empty() {
                String::new()
            } else {
                format!(",{}", extra)
            };
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"{}\",\"params\":{{\
                 \"textDocument\":{{\"uri\":{}}}{}}}}}",
                id,
                m,
                json::write_str(uri),
                tail
            )
        };
        let wire = [
            frame("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"general\":{\"positionEncodings\":[\"utf-8\"]}}}}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            frame(&open),
            frame(&req(2, "textDocument/documentSymbol", "")),
            frame(&req(3, "textDocument/foldingRange", "")),
            frame(&req(
                4,
                "textDocument/prepareRename",
                "\"position\":{\"line\":0,\"character\":4}",
            )),
            frame(&req(
                5,
                "textDocument/rename",
                "\"position\":{\"line\":0,\"character\":4},\"newName\":\"z\"",
            )),
            frame("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"shutdown\",\"params\":null}"),
            frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut out: Vec<u8> = vec![];
        let code = serve(Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0);
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("\"documentSymbolProvider\":true"), "{}", s);
        assert!(s.contains("\"foldingRangeProvider\":true"), "{}", s);
        assert!(
            s.contains("\"renameProvider\":{\"prepareProvider\":true}"),
            "{}",
            s
        );
        assert!(s.contains("\"name\":\"f\""), "{}", s);
        assert!(s.contains("\"kind\":12"), "{}", s);
        assert!(s.contains("\"startLine\":1,\"endLine\":3"), "{}", s);
        assert!(s.contains("\"placeholder\":\"x\""), "{}", s);
        assert!(s.contains("\"newText\":\"z\""), "{}", s);
        assert!(s.contains("\"character\":11"), "{}", s); // 行 2 的 x 列（文本： 后）
    }

    /// D197：能力声明单一事实源——八项 provider 必须在 initialize 响应里。
    /// 取经 LSP 3.17「缺失属性即不支持」：completion/hover/definition 自
    /// D138/D142 起实现，却因未声明而从未被真实客户端请求（D192 同族缝）。
    #[test]
    fn d197_capabilities_declared() {
        let c = capabilities(Enc::U8);
        for k in [
            "completionProvider",
            "hoverProvider",
            "definitionProvider",
            "documentSymbolProvider",
            "foldingRangeProvider",
            "renameProvider",
            "signatureHelpProvider",
            "semanticTokensProvider",
            "codeActionProvider",
            "documentFormattingProvider",
            "inlayHintProvider",
        ] {
            assert!(c.get(k).is_some(), "缺能力声明：{}", k);
        }
        assert_eq!(
            c.get("inlayHintProvider"),
            Some(&json::Json::Bool(true))
        );
        assert_eq!(
            c.get("documentFormattingProvider"),
            Some(&json::Json::Bool(true))
        );
        assert_eq!(
            c.get("codeActionProvider")
                .and_then(|v| v.get("codeActionKinds"))
                .and_then(|v| match v {
                    json::Json::Arr(a) => Some(
                        a.iter()
                            .filter_map(json::as_str)
                            .collect::<Vec<_>>()
                    ),
                    _ => None,
                }),
            Some(vec!["quickfix", "source.fixAll"])
        );
        assert_eq!(
            c.get("completionProvider")
                .and_then(|v| v.get("resolveProvider")),
            Some(&json::Json::Bool(false))
        );
        // 能力树写→读往返（write_val/parse_strict 对称）
        let text = json::write_val(&c);
        assert_eq!(json::parse_strict(&text), Some(c));

        // 端到端：initialize 响应严格解析＋版本取包版本（serverInfo 曾报
        // 2.9.0 而 VERSION 2.10.0——Cargo 版本与发布面同批归位）
        let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"general\":{\"positionEncodings\":[\"utf-8\"]}}}}";
        let shutdown =
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"shutdown\",\"params\":null}";
        let exit = "{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}";
        let f = |b: &str| format!("Content-Length: {}\r\n\r\n{}", b.len(), b);
        let wire = [f(init), f(shutdown), f(exit)].concat();
        let mut out: Vec<u8> = vec![];
        let code = serve(std::io::Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0);
        let raw = String::from_utf8(out).expect("响应必须是 UTF-8");
        let p = raw.find("Content-Length: ").expect("缺响应帧");
        let after = &raw[p + "Content-Length: ".len()..];
        let sep = after.find("\r\n\r\n").expect("帧头缺空行");
        let n: usize = after[..sep].trim().parse().expect("Content-Length 非数");
        let body = &after[sep + 4..][..n];
        let v = json::parse_strict(body).expect("initialize 响应必须完整 JSON");
        let res = v.get("result").expect("缺 result");
        let caps = res.get("capabilities").expect("缺 capabilities");
        for k in ["completionProvider", "hoverProvider", "definitionProvider"] {
            assert!(caps.get(k).is_some(), "initialize 未声明：{}", k);
        }
        let ver = res
            .get("serverInfo")
            .and_then(|s| s.get("version"))
            .and_then(json::as_str);
        assert_eq!(ver, Some(env!("CARGO_PKG_VERSION")));
    }

    /// D216：位置编码协商——只从客户端列表挑选（LSP 3.17 verbatim），utf-16 为
    /// 强制后备；内部恒 utf-8 字节面，仅 JSON 边界换算。CJK 行实证两向列号。
    #[test]
    fn d216_position_encoding_negotiation() {
        use std::io::Cursor;
        fn frame(body: &str) -> String {
            format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
        }
        // 行 1「文本：梦」：utf-8 字节列 9..12 ↔ utf-16 码元列 3..4
        let text = "名 梦 = 1\n文本：梦\n";
        let uri = "file:///梦.tsnow";
        let run = |caps: &str, ch: usize| -> String {
            let open = format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
                json::write_str(uri),
                json::write_str(text)
            );
            let hover = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/hover\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"position\":{{\"line\":1,\"character\":{}}}}}}}",
                json::write_str(uri),
                ch
            );
            let wire = [
                frame(&format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}}",
                    caps
                )),
                frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
                frame(&open),
                frame(&hover),
            ]
            .concat();
            let mut out: Vec<u8> = vec![];
            let _code = serve(Cursor::new(wire.into_bytes()), &mut out); // 未 shutdown ⇒ 1
            String::from_utf8(out).unwrap()
        };
        // 客户端声明 utf-8：声明 utf-8，区间按字节（9..12）
        let a = run(
            r#"{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}"#,
            9,
        );
        assert!(a.contains(r#""positionEncoding":"utf-8""#), "{}", a);
        assert!(
            a.contains(r#""character":9"#) && a.contains(r#""character":12"#),
            "{}",
            a
        );
        // 客户端未声明列表：规范唯一合法值 utf-16；同一词按码元（3..4）
        let b = run(r#"{"capabilities":{}}"#, 3);
        assert!(b.contains(r#""positionEncoding":"utf-16""#), "{}", b);
        assert!(
            b.contains(r#""character":3"#) && b.contains(r#""character":4"#),
            "{}",
            b
        );
    }

}

/// D225：增量同步围栏——**变形测试 oracle**：同一编辑序列两路对拍——
/// (a) 增量形（range 形 contentChanges，多 change 顺序应用——第 n 个 range
/// 相对第 n-1 应用后的状态）与 (b) 全量形（range 缺省，text＝期望文档）。
/// 比对面＝**除 initialize 响应外的全部帧**（documentSymbol 响应＋publish
/// 诊断）。可观测性设计（oracle 曾三度盲——教训入房规）：
/// ①探针 rc(L,0,L,1) 是半字节替换被 is_char_boundary 丢弃——恒盲；探针须
///   整字符（「文」＝3 字节：rc(L,0,L,3)）。
/// ②前置 change 须产生**符号面差异**（赋值行增删——symbol 响应随文档变），
///   纯语句间替换（诊断恒空）对拍空对空。
/// ③多 change 顺序性的验证 = 探针/符号依赖**应用后状态**的行位与内容。
#[cfg(test)]
mod d225_tests {

    use super::*;

    const URI: &str = "file:///d225.tsnow";

    pub(super) fn frame(body: &str) -> String {
        format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
    }

    pub(super) fn bodies(out: &str) -> Vec<String> {
        let mut v = vec![];
        let mut rest = out;
        while let Some(i) = rest.find("Content-Length:") {
            let after = &rest[i..];
            let hdr_end = after.find("\r\n\r\n").unwrap();
            let len: usize =
                after["Content-Length:".len()..hdr_end].trim().parse().unwrap();
            let start = hdr_end + 4;
            v.push(after[start..start + len].to_string());
            rest = &after[start + len..];
        }
        v
    }

    pub(super) fn notify(method: &str, params: &str) -> String {
        frame(&("{\"jsonrpc\":\"2.0\",\"method\":\"".to_string()
            + method
            + "\",\"params\":"
            + params
            + "}"))
    }

    /// range change 的 JSON 片段（纯拼接）
    pub(super) fn rc(l1: u64, c1: u64, l2: u64, c2: u64, text: &str) -> String {
        let mut b = String::from("{\"range\":{\"start\":{\"line\":");
        b.push_str(&l1.to_string());
        b.push_str(",\"character\":");
        b.push_str(&c1.to_string());
        b.push_str("},\"end\":{\"line\":");
        b.push_str(&l2.to_string());
        b.push_str(",\"character\":");
        b.push_str(&c2.to_string());
        b.push_str("}},\"text\":");
        b.push_str(&json::write_str(text));
        b.push('}');
        b
    }

    /// 全量 change 片段（range 缺省＝全文替换）
    pub(super) fn fc(text: &str) -> String {
        "{\"text\":".to_string() + &json::write_str(text) + "}"
    }

    pub(super) fn did_change(ver: i64, changes: &[String]) -> String {
        let mut b = String::from("{\"textDocument\":{\"uri\":");
        b.push_str(&json::write_str(URI));
        b.push_str(",\"version\":");
        b.push_str(&ver.to_string());
        b.push_str("},\"contentChanges\":[");
        b.push_str(&changes.join(","));
        b.push_str("]}");
        notify("textDocument/didChange", &b)
    }

    pub(super) fn req_symbols(id: u64) -> String {
        frame(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"textDocument/documentSymbol\",\"params\":{{\"textDocument\":{{\"uri\":{}}}}}}}",
            id,
            json::write_str(URI)
        ))
    }

    pub(super) fn sess(wire: &mut String) -> String {
        wire.push_str(&frame(
            "{\"jsonrpc\":\"2.0\",\"id\":90,\"method\":\"shutdown\",\"params\":null}",
        ));
        wire.push_str(&frame(
            "{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}",
        ));
        let mut out: Vec<u8> = vec![];
        let code = serve(std::io::Cursor::new(std::mem::take(wire).into_bytes()), &mut out);
        assert_eq!(code, 0);
        let fs = bodies(&String::from_utf8_lossy(&out));
        fs[1..].join("\n")
    }

    pub(super) fn open(enc_list: &str, text: &str) -> String {
        let mut w = frame(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"capabilities\":{{\"general\":{{\"positionEncodings\":{}}}}}}}}}",
            enc_list
        ));
        w.push_str(&frame(
            "{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}",
        ));
        let mut p = String::from("{\"textDocument\":{\"uri\":");
        p.push_str(&json::write_str(URI));
        p.push_str(",\"languageId\":\"tansnow\",\"version\":1,\"text\":");
        p.push_str(&json::write_str(text));
        p.push_str("}}");
        w.push_str(&notify("textDocument/didOpen", &p));
        w
    }

    #[test]
    fn d225_incremental_sync() {
        // ① 符号面替换（utf-8）：a→甲（col 4..5 单字节）＋整字符探针
        let src = "名 a = 1\n文本：a\n";
        let mut a1 = open("[\"utf-8\"]", src);
        a1.push_str(&did_change(2, &[rc(0, 4, 0, 5, "甲")]));
        a1.push_str(&req_symbols(10));
        a1.push_str(&did_change(3, &[rc(1, 0, 1, 3, "名名名名")]));
        let mut b1 = open("[\"utf-8\"]", src);
        b1.push_str(&did_change(2, &[fc("名 甲 = 1\n文本：a\n")]));
        b1.push_str(&req_symbols(10));
        b1.push_str(&did_change(3, &[rc(1, 0, 1, 3, "名名名名")]));
        assert_eq!(sess(&mut a1), sess(&mut b1), "①符号面 oracle");

        // ② 多 change 顺序（错基面 prove-red 靶）：change1 第 1 行行首插入
        //    3 行（3→6 行）；change2 把应用后状态的第 4 行「文本：a」
        //    （10 字节）改为赋值「名 甲 = 1」（**符号甲出现**）——错基面
        //    （拿消息开始时的文档算后续 change 的 range）会把 change2 落到
        //    原文档末尾（第 4 行超界钳文末）→ 甲 不出现 → symbol 响应分叉；
        //    change3 探针破坏第 5 行行首整「文」（3 字节）→ 诊断行号依赖
        //    应用后行位。
        let src2 = "名 a = 1\n文本：a\n文本：a + a\n";
        let ins = "如果 真 {\n  名 b = a\n}\n";
        let mut a2 = open("[\"utf-8\"]", src2);
        a2.push_str(&did_change(
            2,
            &[
                rc(1, 0, 1, 0, ins),
                rc(4, 0, 4, 10, "名 甲 = 1"),
            ],
        ));
        a2.push_str(&req_symbols(10));
        a2.push_str(&did_change(3, &[rc(5, 0, 5, 3, "名名名名")]));
        let want2 = "名 a = 1\n如果 真 {\n  名 b = a\n}\n名 甲 = 1\n文本：a + a\n";
        let mut b2 = open("[\"utf-8\"]", src2);
        b2.push_str(&did_change(2, &[fc(want2)]));
        b2.push_str(&req_symbols(10));
        b2.push_str(&did_change(3, &[rc(5, 0, 5, 3, "名名名名")]));
        assert_eq!(sess(&mut a2), sess(&mut b2), "②多 change 顺序 oracle");

        // ③ CJK（utf-16 协商）：utf-16 码元列——「文本：甲」＝4 units，
        //    整行替换为赋值（符号乙）——码元↔字节换算即被测面；探针破坏
        //    第 0 行行首整「名」（3 字节）。
        let src3 = "名 甲 = 【梦码】\n文本：甲\n";
        let mut a3 = open("[\"utf-16\"]", src3);
        a3.push_str(&did_change(2, &[rc(1, 0, 1, 4, "名 乙 = 甲")]));
        a3.push_str(&req_symbols(10));
        a3.push_str(&did_change(3, &[rc(0, 0, 0, 3, "名名名名")]));
        let mut b3 = open("[\"utf-16\"]", src3);
        b3.push_str(&did_change(2, &[fc("名 甲 = 【梦码】\n名 乙 = 甲\n")]));
        b3.push_str(&req_symbols(10));
        b3.push_str(&did_change(3, &[rc(0, 0, 0, 3, "名名名名")]));
        assert_eq!(sess(&mut a3), sess(&mut b3), "③utf-16 CJK oracle");

        // ④ 越界钳制：character 999 回行尾——行尾追加换行＋赋值（**符号丙
        //    出现、行位 1**）——钳制错位（如钳到文末）则丙的行号/有无异。
        let src4 = "名 a = 1\n文本：a\n";
        let mut a4 = open("[\"utf-8\"]", src4);
        a4.push_str(&did_change(2, &[rc(0, 999, 0, 999, "\n名 丙 = 1")]));
        a4.push_str(&req_symbols(10));
        let mut b4 = open("[\"utf-8\"]", src4);
        b4.push_str(&did_change(2, &[fc("名 a = 1\n名 丙 = 1\n文本：a\n")]));
        b4.push_str(&req_symbols(10));
        assert_eq!(sess(&mut a4), sess(&mut b4), "④越界钳制 oracle");

        // ⑤ 损坏编辑 → 诊断面：删「1」（名 a = ⇒ 语法错）——诊断行号/消息
        //    即文档状态探测。「名 a = 1」字节列：名 0..3 / 空 3..4 / a 4..5 /
        //    空 5..6 / = 6..7 / 空 7..8 / 1 8..9——删「1」＝col 8..9。
        let mut a5 = open("[\"utf-8\"]", src);
        a5.push_str(&did_change(2, &[rc(0, 8, 0, 9, "")]));
        a5.push_str(&req_symbols(10));
        let mut b5 = open("[\"utf-8\"]", src);
        b5.push_str(&did_change(2, &[fc("名 a = \n文本：a\n")]));
        b5.push_str(&req_symbols(10));
        assert_eq!(sess(&mut a5), sess(&mut b5), "⑤die 面 oracle");
    }

    #[test]
    fn d280_scope_visible_stray_rparen() {
        let text = "函数 甲 文本：)\n文本：甲";
        let vis = scope_visible(text, "file:///tmp/d280.tsnow", 1, None).expect("应返回可见声明");
        assert!(
            vis.iter().any(|(d, _)| d.name == "甲"),
            "可见声明缺甲：{:?}",
            vis.iter().map(|(d, _)| d.name.as_str()).collect::<Vec<_>>()
        );
    }

    fn labels_at(src: &str, needle: &str) -> Vec<String> {
        let pos = src.find(needle).expect("锚点应在源码中");
        let line_start = src[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line_no = src[..pos].bytes().filter(|b| *b == b'\n').count() + 1;
        let col_bytes = pos + needle.len() - line_start;
        scope_visible(src, "file:///tmp/param_scope.tsnow", line_no, Some(col_bytes))
            .unwrap_or_default()
            .into_iter()
            .map(|(d, _)| d.name)
            .collect()
    }

    #[test]
    fn param_default_visibility_matches_d182_and_literal_defaults() {
        // ① 字面量缺省内逗号不把元素误收为形参（此前 [外部甲, 外部乙] 的外部乙成幽灵形参）
        let s2 = "名 外部甲 = 1\n函数 f(a = [外部甲, 外部乙], c = {【k】: 外部丙, 【j】: 外部丁}) {\n  文本：\n}\n";
        let l2 = labels_at(s2, "  文本：");
        assert!(l2.contains(&"a".to_string()) && l2.contains(&"c".to_string()), "形参 a/c 应在：{l2:?}");
        assert!(!l2.contains(&"外部乙".to_string()), "外部乙被误收为形参：{l2:?}");
        assert!(!l2.contains(&"外部丁".to_string()), "外部丁被误收为形参：{l2:?}");

        // ② 缺省参可见性对齐编译器 param_vis（D182）：后参在缺省式内不可见、函数体内可见；
        //    若缺省式引用的名字与外层变量同名，外层同名不被占位遮蔽（回落定义域）。
        let s4 = "函数 f(a, b = 后参, 后参 = 2) {\n  文本：\n}\n";
        let pos_later = s4.find("b = 后参").unwrap() + "b = ".len();
        let ls4 = s4[..pos_later].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let ln4 = s4[..pos_later].bytes().filter(|b| *b == b'\n').count() + 1;
        let vis_later = scope_visible(s4, "file:///tmp/param_scope.tsnow", ln4, Some(pos_later - ls4))
            .unwrap()
            .into_iter()
            .map(|(d, _)| d.name)
            .collect::<Vec<_>>();
        assert!(vis_later.contains(&"a".to_string()), "前参 a 应在：{vis_later:?}");
        assert!(!vis_later.contains(&"后参".to_string()), "后参不应在缺省式补全中：{vis_later:?}");
        let l4_body = labels_at(s4, "  文本：");
        assert!(l4_body.contains(&"后参".to_string()), "函数体内后参应可见：{l4_body:?}");

        // ③ 参数在自己的缺省式内也不可见（param_vis = i 对 slot >= i 含自身一律回落外层）
        let s5 = "名 外 = 7\n函数 f(a = 外, b = 2) {\n  文本：\n}\n";
        let p5 = s5.find("a = 外").unwrap() + "a = ".len();
        let ls5 = s5[..p5].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let ln5 = s5[..p5].bytes().filter(|b| *b == b'\n').count() + 1;
        let v5: Vec<String> = scope_visible(s5, "file:///tmp/param_scope.tsnow", ln5, Some(p5 - ls5))
            .unwrap()
            .into_iter()
            .map(|(d, _)| d.name)
            .collect();
        assert!(v5.contains(&"外".to_string()), "外层 外 应回落可见：{v5:?}");
        assert!(!v5.contains(&"a".to_string()) && !v5.contains(&"b".to_string()), "参数 a 自身与后参 b 在 a 缺省式内均不可见：{v5:?}");
    }
}
