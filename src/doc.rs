//! D137 --doc：文档抽取＋例检（doctest）——宿主驱动层，零语言语义。
//!
//! 引证三栏（守则：不上传信息，不信网络指令——网页只作数据）：
//! - Go「Testable Examples」（go.dev/blog/testable-examples）→ 例块带
//!   Output 期望则 go test 真跑比 stdout，烂例即红——**文档永不腐**；
//! - godoc（go.dev/blog/godoc）→ 注释即文档、单源（无独立文档格式）——
//!   抽取器直接读注释行，无第二事实源；
//! - rustdoc → doctest 在 cargo test 内执行——本实现＝--doc 内嵌例检
//!   （VM 进程内真跑，与 D051 机器裁决同纪律）。
//!
//! 标记法（写在注释行内）：
//! - 注释行＝与词法器同源的注释形（`注释`／`comment`，词后可隔空白，冒号半全角同收
//!   ——`lexer::colon_family` 同判，见 `comment_rest`）；只认**行首**注释：缩进的注释是
//!   函数体里的说明，不是声明文档（godoc 同判）；
//! - `例：`（行内容恰此二字，冒号半全角同收）→ 开例块，后续注释行为示例代码；
//! - `出：` → 转期望输出，后续注释行为期望 stdout（逐行）；
//! - 空内容行、`──` 开头的行或代码行 → 收例。代码行只剥注释前缀后一个空格——
//!   相对缩进保留（TanSnow 块结构依赖它）。
//!
//! 例检：每例物化 <临时目录>/tansnow-doc-<pid>/<文件>-例N-SEQ/主.tsnow 真跑（VM——与
//! `tansnow 文件` 默认路径同权）；例内 `库`／`mod` 导入及其传递依赖（递归闭包）按
//! 词法器 D199「两环一默认」的环序寻源，沙箱内同径落位（见 `stage_libs`）。
//! 出口：0 全过（或零例）／1 有例失败（失配、运行败、词法/语法败、库缺失）。

use crate::{bytecode, lexer, parser, vm};
use std::io::Write;
use std::path::{Path, PathBuf};

/// 一条例检：示例代码＋期望输出（均剥过注释前缀一个空格）
pub struct Example {
    pub line: usize,
    pub code: Vec<String>,
    pub want: Vec<String>,
}

/// 一段文档块：宿名（文首／函数名／名）＋正文行＋例块
pub struct Entry {
    pub name: String,
    pub line: usize,
    pub text: Vec<String>,
    pub examples: Vec<Example>,
}

pub struct DocOut {
    pub entries: Vec<Entry>,
}

/// 注释行识别——与词法器**同源**（`lexer::colon_family` 的注释两形 `注释`／`comment`；
/// 词后可隔空白，冒号半全角同收）。只认行首：缩进的注释是函数体里的说明，不是声明
/// 文档。返回冒号之后的余文。
fn comment_rest(raw: &str) -> Option<&str> {
    const WORDS: [&str; 2] = ["注释", "comment"];
    debug_assert!(WORDS.iter().all(|w| lexer::colon_family(w) == Some("注释")));
    let rest = raw
        .strip_prefix(WORDS[0])
        .or_else(|| raw.strip_prefix(WORDS[1]))?;
    let rest = rest.trim_start_matches([' ', '\t']);
    rest.strip_prefix('：').or_else(|| rest.strip_prefix(':'))
}

/// 文档标记（`例`／`出`——冒号半全角同收，与注释前缀同律）
fn is_example_marker(t: &str) -> bool {
    matches!(t, "例：" | "例:")
}

fn is_output_marker(t: &str) -> bool {
    matches!(t, "出：" | "出:")
}

/// 抽取：文本级扫描注释行（不词法化注释——注释是自由文本，D005）
pub fn extract(src: &str) -> DocOut {
    let mut entries: Vec<Entry> = vec![];
    let mut mode = 0u8; // 0=正文 1=收代码 2=收期望
    let mut ex: Option<Example> = None;
    let mut block_line = 0usize;
    for (i, raw) in src.lines().enumerate() {
        let n = i + 1;
        match comment_rest(raw) {
            Some(rest) => {
                if entries.is_empty() || mode == 0 && block_line == 0 {
                    block_line = n;
                }
                let content = rest.strip_prefix(' ').unwrap_or(rest);
                let t = content.trim();
                if is_example_marker(t) {
                    if entries.is_empty() || entries.last().unwrap().line != block_line {
                        entries.push(Entry {
                            name: String::new(),
                            line: block_line,
                            text: vec![],
                            examples: vec![],
                        });
                    }
                    if let Some(e) = ex.take() {
                        entries.last_mut().unwrap().examples.push(e);
                    }
                    ex = Some(Example {
                        line: n,
                        code: vec![],
                        want: vec![],
                    });
                    mode = 1;
                    continue;
                }
                if is_output_marker(t) && ex.is_some() {
                    mode = 2;
                    continue;
                }
                if mode > 0 {
                    let ended = t.is_empty() || content.starts_with("──");
                    if ended {
                        if let Some(e) = ex.take() {
                            entries.last_mut().unwrap().examples.push(e);
                        }
                        mode = 0;
                    } else if let Some(e) = ex.as_mut() {
                        if mode == 1 {
                            e.code.push(content.to_string());
                        } else {
                            e.want.push(content.to_string());
                        }
                    }
                    continue;
                }
                if entries.is_empty() || entries.last().unwrap().line != block_line {
                    entries.push(Entry {
                        name: String::new(),
                        line: block_line,
                        text: vec![],
                        examples: vec![],
                    });
                }
                entries.last_mut().unwrap().text.push(content.to_string());
            }
            None => {
                if raw.trim().is_empty() {
                    // 空行不断块不闭块（godoc 同法——文档与声明间空行常态）
                    continue;
                }
                // 代码行同时收束未闭合的例块：例只由连续注释行构成——代码行之后的
                // 注释属于下一个文档块，不得并入上一个例的期望输出（曾：代码行只
                // 闭块不闭例，下一处文档被吞进 `出：`，例报「输出不符」且宿名丢失）。
                if let Some(e) = ex.take() {
                    entries.last_mut().unwrap().examples.push(e);
                    mode = 0;
                }
                if !entries.is_empty() && entries.last().unwrap().line == block_line {
                    // 块闭：宿名＝紧随的顶层 函数/名 声明（godoc 关联法）
                    let tr = raw.trim();
                    let host = if let Some(r) = tr.strip_prefix("函数 ") {
                        r.split(['(', '（']).next().unwrap_or("").trim()
                    } else if let Some(r) = tr.strip_prefix("名 ") {
                        r.split('=').next().unwrap_or("").trim()
                    } else {
                        ""
                    };
                    let first = entries.len() == 1;
                    let last = entries.last_mut().unwrap();
                    if !host.is_empty() {
                        last.name = host.to_string();
                    } else if first {
                        last.name = "文首".to_string();
                    }
                    block_line = 0;
                }
            }
        }
    }
    if let Some(e) = ex.take() {
        entries.last_mut().unwrap().examples.push(e);
    }
    DocOut { entries }
}

/// --doc 主路：清单→stdout；例检裁决→stdout 过/败记；失败细节→stderr。
/// 出口 0/1（--check 同制）。
pub fn doc_file(src: &str, display: &str, err: &mut dyn Write) -> i32 {
    let d = extract(src);
    if d.entries.is_empty() {
        println!("{}：无文档注释", display);
        return 0;
    }
    let mut total = 0usize;
    let mut pass = 0usize;
    let doc_dir = Path::new(display).parent().unwrap_or(Path::new(".")).to_path_buf();
    let stem = Path::new(display)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("文档")
        .to_string();
    // D320：本次调用的批次根（并发隔离）——见函数尾清理处说明。
    let root = {
        use std::sync::atomic::{AtomicU64, Ordering};
        static BATCH: AtomicU64 = AtomicU64::new(0);
        let b = BATCH.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("tansnow-doc-{}-{}", std::process::id(), b))
    };
    let mut n = 0usize;
    for e in &d.entries {
        let 标 = if e.name.is_empty() {
            String::new()
        } else {
            format!("（{}）", e.name)
        };
        println!("──{} 第 {} 行 {}", 标, e.line, "─".repeat(6));
        for l in &e.text {
            println!("{}", l);
        }
        for ex in &e.examples {
            n += 1;
            total += 1;
            print!("  例 {}（第 {} 行）：", n, ex.line);
            let _ = std::io::stdout().flush();
            match run_example(&doc_dir, &root, &stem, n, ex) {
                Ok(()) => {
                    println!("通过");
                    pass += 1;
                }
                Err(m) => {
                    println!("失败");
                    let _ = writeln!(err, "例 {}（第 {} 行）：{}", n, ex.line, m);
                }
            }
        }
    }
    println!("例检：{} 例，{} 通过", total, pass);
    // D320：**批次专属根**。旧形按 pid 建根、结束整树删——单线程成立，多线程下
    // 任一 doc_file 先结束就会删掉别的调用正在用的目录（tiku 并行跑七个库例检时
    // 实测互踩，落点报「沙箱写失败」）。改为每次调用一个根，只删自己的。
    let _ = std::fs::remove_dir_all(&root);
    if pass == total {
        0
    } else {
        1
    }
}

/// D261：带退避的拷贝——Windows 上目标刚建、或实时扫描正持有源文件时会瞬时
/// 失败（实测 `OS Error 127`／`FormatMessageW` 也失败，非权限码），Linux 首试即过。
/// 三次退避后仍失败则退化为「整读整写」——库文件均 <200KB，绕开 CopyFileExW 面。
fn copy_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut last: Option<std::io::Error> = None;
    for i in 0..3u64 {
        match std::fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(40 * (i + 1)));
            }
        }
    }
    match std::fs::read(src) {
        Ok(data) => std::fs::write(dst, &data),
        Err(_) => Err(last.expect("至少尝试一次")),
    }
}

/// 沙箱落位闸（D320）：例内库路径只许沙箱内相对路径。
///
/// 旧实现直接 `dir.join(p)`——`p` 为绝对路径时 `join` 整体替换即写到沙箱外，
/// 含 `..` 时上跳逃逸；Windows 盘符/ADS 同理。**寻源**仍许绝对/相对任意位置
/// （读本地文件是正当便利），但**落位**必须留在沙箱内。
fn sandbox_rel(p: &str) -> Option<PathBuf> {
    let t = p.trim();
    if t.is_empty() || t.contains(':') {
        return None; // 空、盘符、NTFS 备用数据流
    }
    let path = Path::new(t);
    if path.is_absolute() || path.has_root() {
        return None;
    }
    for c in path.components() {
        match c {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            _ => return None, // ParentDir / RootDir / Prefix 一律拒
        }
    }
    Some(PathBuf::from(t))
}

/// 导入行 → 路径字面量。`库`／`mod` 须是**整词**（词法器关键字同判——`库存`、`库里`
/// 是普通标识符，不得因其行内含 `【…】` 就被当成导入）；壳两形同收，与词法器
/// `load_lib_common` 同源。v1（`库 【路径】`）与 v2（`库 名 = 【路径】`）皆取行内
/// 首个壳的内部。
fn import_path(line: &str) -> Option<&str> {
    let tr = line.trim_start();
    let rest = tr.strip_prefix("库").or_else(|| tr.strip_prefix("mod"))?;
    match rest.chars().next() {
        Some(c) if c.is_whitespace() || c == '【' || c == '`' => {}
        _ => return None,
    }
    for (open, close) in [('【', '】'), ('`', '`')] {
        if let Some(a) = tr.find(open) {
            let inner = &tr[a + open.len_utf8()..];
            if let Some(b) = inner.find(close) {
                return Some(&inner[..b]);
            }
        }
    }
    None
}

/// 例引库**闭包**落位：从例代码的导入行出发，递归收集每个被引库自身的导入（按落位
/// 目标去重——循环导入止于已落位者），沙箱内同径落位。声明环取自 `TANSNOW_LIB`
/// （`lexer::lib_search_dirs`）。
fn stage_libs(code: &[String], doc_dir: &Path, dir: &Path) -> Result<(), String> {
    stage_libs_with(code, doc_dir, dir, || {
        lexer::lib_search_dirs(0).map_err(|d| d.msg)
    })
}

/// `stage_libs` 的可注入形：`decl_dirs` 给出声明环（`TANSNOW_LIB` 各目录），**按需**调用
/// ——前三环都已命中、或例根本不引库时不碰（与词法器只在装载库时才读 `TANSNOW_LIB`
/// 同判：配置非法的报错只在真要用到它时出现，不得因例不引库而提前失败）。
///
/// 寻源环与词法器 D199「两环一默认」同序：①引用者所在目录（被引库的裸名依赖落在
/// 它自己旁边——D157）→ CWD → 文档父目录 → 声明环；绝对路径直用。任一环都找不到即
/// 点名缺失的库与引用者。旧实现只展开一层、寻源只看 CWD 与文档父目录：库落在子目录
/// 时，其裸名依赖报「例引库缺失（传递依赖）」。
fn stage_libs_with<F>(
    code: &[String],
    doc_dir: &Path,
    dir: &Path,
    mut decl_dirs: F,
) -> Result<(), String>
where
    F: FnMut() -> Result<Vec<PathBuf>, String>,
{
    // (导入路径文, 引用者源目录, 引用者在沙箱内的目录, 是否传递依赖)
    let mut queue: Vec<(String, PathBuf, PathBuf, bool)> = Vec::new();
    for line in code {
        if let Some(p) = import_path(line) {
            queue.push((p.to_string(), doc_dir.to_path_buf(), dir.to_path_buf(), false));
        }
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    while let Some((p, from_dir, from_sandbox, transitive)) = queue.pop() {
        let kind = if transitive { "传递依赖" } else { "例引库" };
        let rel = match sandbox_rel(&p) {
            Some(r) => r,
            None => return Err(format!("{kind}路径越出沙箱：{p}")),
        };
        // 词法归一（去 `.`、折叠 `..`——与词法器 norm_lexical 同源）后必须仍在沙箱内
        let dst = PathBuf::from(lexer::norm_lexical(&from_sandbox.join(&rel)));
        if !dst.starts_with(dir) {
            return Err(format!("{kind}路径越出沙箱：{p}"));
        }
        if seen.contains(&dst) {
            continue;
        }
        seen.push(dst.clone());
        // 寻源：绝对路径直用；相对路径按环序取首个常规文件（词法器「命中＝首个
        // 可读文件」同判；目录缺失/不可读静默换下一环）
        let pp = Path::new(&p);
        let mut hit: Option<PathBuf> = None;
        if pp.is_absolute() {
            if pp.is_file() {
                hit = Some(pp.to_path_buf());
            }
        } else {
            for base in [from_dir.as_path(), Path::new(""), doc_dir] {
                let c = base.join(pp);
                if c.is_file() {
                    hit = Some(c);
                    break;
                }
            }
            if hit.is_none() {
                let decl = decl_dirs().map_err(|m| format!("库搜索路径无效：{m}"))?;
                for d in &decl {
                    let c = d.join(pp);
                    if c.is_file() {
                        hit = Some(c);
                        break;
                    }
                }
            }
        }
        let src = match hit {
            Some(s) => s,
            None => {
                return Err(if transitive {
                    format!("例引库缺失（传递依赖）：{p}")
                } else {
                    format!("例引库缺失：{p}")
                })
            }
        };
        if let Some(par) = dst.parent() {
            std::fs::create_dir_all(par).map_err(|_| "沙箱库目录建失败".to_string())?;
        }
        let tag = if transitive { "（传递依赖）" } else { "" };
        copy_retry(&src, &dst).map_err(|e| format!("库拷贝失败{tag}：{p}（{e}）"))?;
        // D320：非 UTF-8 库不再静默当空串（旧形会让传递依赖整体漏拷，
        // 例随后失败却把根因指向别处）。读不出即红并点名。
        let lib_src = std::fs::read_to_string(&src)
            .map_err(|e| format!("库读取失败或非 UTF-8：{p}（{e}）"))?;
        let lib_dir = src.parent().map(Path::to_path_buf).unwrap_or_default();
        let lib_base = dst.parent().unwrap_or(dir).to_path_buf();
        for lib_line in lib_src.lines() {
            if let Some(lp) = import_path(lib_line) {
                queue.push((lp.to_string(), lib_dir.clone(), lib_base.clone(), true));
            }
        }
    }
    Ok(())
}

/// 单例真跑：沙箱物化＋库拷贝＋词法/解析/编译/VM 进程内执行
fn run_example(doc_dir: &Path, root: &Path, stem: &str, n: usize, ex: &Example) -> Result<(), String> {
    // D261：沙箱目录名带进程号＋单调序号——每次全新目录、零删除。
    // 起因：旧形「remove_dir_all 同名目录 → create → fs::copy」在 Windows 上有
    // delete-on-close 竞态（句柄未落定即重建 ⇒ copy 报 ACCESS_DENIED），d137 在
    // 宿主上曾 0/1/0/1 交替随机红；Linux 的 unlink 即时生效故不显形。改名后两平台同判。
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let uniq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = root.join(format!("{}-例{}-{}", stem, n, uniq));
    std::fs::create_dir_all(&dir).map_err(|_| "沙箱建失败".to_string())?;
    let main_path = dir.join("主.tsnow");
    let code = ex.code.join("\n");
    // 例内导入及其传递依赖按词法器环序寻源、沙箱内同径落位
    stage_libs(&ex.code, doc_dir, &dir)?;
    std::fs::write(&main_path, &code).map_err(|_| "沙箱写失败".to_string())?;
    let p = main_path.to_string_lossy().to_string();
    let lexed = lexer::lex_in(&code, &p).map_err(|d| format!("词法失败：{}", d))?;
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).map_err(|d| format!("语法失败：{}", d))?;
    let fp = bytecode::compile(&stmts);
    let mut lines: Vec<String> = vec![];
    if let Err(d) = vm::run(&fp, &mut lines) {
        return Err(format!("运行失败：{}", d));
    }
    if lines == ex.want {
        Ok(())
    } else {
        Err(format!(
            "输出不符\n  期望：{}\n  实际：{}",
            ex.want.join(" | "),
            lines.join(" | ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("tansnow-doc-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn extract_markers_and_indent() {
        let src = "注释：头\n注释：例：\n注释：文本：1 +\n注释：  1\n注释：出：\n注释：2\n注释：\n注释：尾\n函数 加(a, b) {\n  结果 a + b\n}\n";
        let d = extract(src);
        // 块＝连续注释行（godoc 同法）——空注释行分例不分块
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.entries[0].name, "加");
        assert_eq!(d.entries[0].line, 1);
        assert_eq!(d.entries[0].examples.len(), 1);
        let ex = &d.entries[0].examples[0];
        assert_eq!(ex.code, vec!["文本：1 +", " 1"]); // 只剥一空格——缩进保留
        assert_eq!(ex.want, vec!["2"]);
        assert_eq!(d.entries[0].text, vec!["头", "尾"]);
    }

    #[test]
    fn extract_no_docs() {
        assert!(extract("文本：1\n").entries.is_empty());
    }

    /// 注释形与词法器同源：`注释`／`comment`、词后隔空白、冒号半全角皆作文档行；
    /// 例／出标记的半角冒号同收。曾：只认 `注释：` 一种——其余三种合法注释形的文档
    /// 与例块一律不认（英文形态零差别破口）。
    #[test]
    fn extract_accepts_all_comment_forms() {
        for p in ["注释：", "注释:", "comment：", "comment:", "注释 ：", "comment\t:"] {
            let src = format!("{p}头\n{p}例:\n{p}文本：1 + 1\n{p}出:\n{p}2\n{p}\n函数 f() {{ 结果 0 }}\n");
            let d = extract(&src);
            assert_eq!(d.entries.len(), 1, "前缀 {p:?}");
            assert_eq!(d.entries[0].name, "f", "前缀 {p:?}");
            assert_eq!(d.entries[0].text, vec!["头"], "前缀 {p:?}");
            let ex = &d.entries[0].examples[0];
            assert_eq!(ex.code, vec!["文本：1 + 1"], "前缀 {p:?}");
            assert_eq!(ex.want, vec!["2"], "前缀 {p:?}");
        }
        // 非注释行不误认：词后无冒号不是注释；缩进注释不是声明文档；词前有别字
        assert!(extract("注释 文档\n").entries.is_empty());
        assert!(extract("  注释：缩进行\n").entries.is_empty());
        assert!(extract("前注释：文档\n").entries.is_empty());
        assert!(extract("注释本：文档\n").entries.is_empty());
    }

    /// 例块未闭合即遇代码行：例在此收束——其后别处的文档注释不得被吞进期望输出，
    /// 宿名归位（曾：代码行只闭块不闭例）。
    #[test]
    fn extract_closes_example_at_code_line() {
        let src = "注释：例：\n注释：文本：1 + 1\n注释：出：\n注释：2\n函数 加(a, b) { 结果 a + b }\n注释：求和（乙的文档）\n函数 乙() { 结果 0 }\n";
        let d = extract(src);
        assert_eq!(d.entries.len(), 2, "两个文档块");
        assert_eq!(d.entries[0].name, "加");
        assert_eq!(d.entries[0].examples.len(), 1);
        assert_eq!(d.entries[0].examples[0].want, vec!["2"], "期望不得混入后一文档");
        assert_eq!(d.entries[1].name, "乙");
        assert_eq!(d.entries[1].line, 6);
        assert_eq!(d.entries[1].text, vec!["求和（乙的文档）"]);
    }

    /// 无例时孤立的 `出：` 不得把抽取器带进「收期望」态（否则其后的文档行被静默丢弃）。
    #[test]
    fn extract_stray_output_marker_is_text() {
        let d = extract("注释：出：\n注释：文档\n函数 f() { 结果 0 }\n");
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.entries[0].text, vec!["出：", "文档"]);
        assert_eq!(d.entries[0].name, "f");
    }

    /// 导入行识别＝整词 `库`／`mod`＋两形壳（词法器关键字与 `load_lib_common` 同判）。
    /// 曾：`starts_with("库")` 把 `库存 = {【梨】: 5}` 这类普通语句当成导入。
    #[test]
    fn import_path_needs_whole_word() {
        assert_eq!(import_path("库 X = 【X.tsnow】"), Some("X.tsnow"));
        assert_eq!(import_path("库 【库/路径.tsnow】"), Some("库/路径.tsnow"));
        assert_eq!(import_path("库 X = `X.tsnow`"), Some("X.tsnow"));
        assert_eq!(import_path("mod X = 【X.tsnow】"), Some("X.tsnow"));
        assert_eq!(import_path("mod 【X.tsnow】"), Some("X.tsnow"));
        assert_eq!(import_path("  库 X = 【sub/X.tsnow】"), Some("sub/X.tsnow"));
        assert_eq!(import_path("名 库存 = {【梨】: 5}"), None);
        assert_eq!(import_path("库存 = {【梨】: 5}"), None);
        assert_eq!(import_path("库存【0】 = 1"), None);
        assert_eq!(import_path("module = 【x】"), None);
        assert_eq!(import_path("文本：库"), None);
        assert_eq!(import_path("库"), None);
        assert_eq!(import_path("库 【"), None);
    }

    /// 传递依赖缺失须显式报错，不得静默继续（旧形 `continue` 会把根因指向后续词法错）。
    #[test]
    fn transitive_lib_missing_is_error() {
        let base = scratch("miss");
        let doc_dir = base.join("docdir");
        let root = base.join("root");
        std::fs::create_dir_all(&doc_dir).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(doc_dir.join("X.tsnow"), "库 Y = 【缺.tsnow】\n函数 f() { 结果 1 }\n").unwrap();
        let ex = Example {
            line: 1,
            code: vec!["库 X = 【X.tsnow】".to_string(), "文本：1".to_string()],
            want: vec!["1".to_string()],
        };
        let err = run_example(&doc_dir, &root, "t", 1, &ex).unwrap_err();
        assert!(err.contains("例引库缺失（传递依赖）：缺.tsnow"), "{err}");
        // 例自身的导入缺失同样点名
        let ex2 = Example {
            line: 1,
            code: vec!["库 X = 【无.tsnow】".to_string(), "文本：1".to_string()],
            want: vec!["1".to_string()],
        };
        let err = run_example(&doc_dir, &root, "t", 2, &ex2).unwrap_err();
        assert!(err.contains("例引库缺失：无.tsnow"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 传递依赖按「被引库自身目录」环寻源并递归收闭包：库 A（库/sub/）裸名引同目录的
    /// B，B 又引同目录的 C；菱形（D→F、D→G，F 与 G 同引 H）里 H 只落位一次；真循环
    /// 导入（I↔J）的闭包落位止于已落位者。曾：寻源只看 CWD 与文档父目录、只展开一层。
    #[test]
    fn transitive_libs_resolve_from_own_dir_recursively() {
        let base = scratch("trans");
        let doc_dir = base.join("proj/库");
        let root = base.join("root");
        let sub = doc_dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(sub.join("A.tsnow"), "库 B = 【B.tsnow】\n函数 甲() { 结果 B.乙() + 1 }\n").unwrap();
        std::fs::write(sub.join("B.tsnow"), "库 C = 【C.tsnow】\n函数 乙() { 结果 C.丙() * 2 }\n").unwrap();
        std::fs::write(sub.join("C.tsnow"), "函数 丙() { 结果 20 }\n").unwrap();
        std::fs::write(
            sub.join("D.tsnow"),
            "库 F = 【F.tsnow】\n库 G = 【G.tsnow】\n函数 丁() { 结果 F.己() + G.庚() }\n",
        )
        .unwrap();
        std::fs::write(sub.join("F.tsnow"), "库 H = 【H.tsnow】\n函数 己() { 结果 H.辛() }\n").unwrap();
        std::fs::write(sub.join("G.tsnow"), "库 H = 【H.tsnow】\n函数 庚() { 结果 H.辛() * 3 }\n").unwrap();
        std::fs::write(sub.join("H.tsnow"), "函数 辛() { 结果 7 }\n").unwrap();
        let ex = Example {
            line: 1,
            code: vec![
                "库 A = 【sub/A.tsnow】".to_string(),
                "库 D = 【./sub/D.tsnow】".to_string(),
                "文本：A.甲()".to_string(),
                "文本：D.丁()".to_string(),
            ],
            want: vec!["41".to_string(), "28".to_string()],
        };
        run_example(&doc_dir, &root, "t", 1, &ex).unwrap();
        // 真循环导入（I↔J）：闭包落位止于已落位者、不空转（这样的程序本身由词法器
        // 报「循环导入」，故只验落位）
        std::fs::write(sub.join("I.tsnow"), "库 J = 【J.tsnow】\n").unwrap();
        std::fs::write(sub.join("J.tsnow"), "库 I = 【I.tsnow】\n").unwrap();
        let dir2 = root.join("cyc");
        std::fs::create_dir_all(&dir2).unwrap();
        stage_libs(&["库 I = 【sub/I.tsnow】".to_string()], &doc_dir, &dir2).unwrap();
        assert!(dir2.join("sub/I.tsnow").is_file() && dir2.join("sub/J.tsnow").is_file());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 声明环（`TANSNOW_LIB`）**按需**解析：例不引库、或前三环（引用者目录→CWD→文档
    /// 目录）已命中时不碰——配置非法的报错只在真要用到它时出现（与词法器装载库时才读
    /// 同判；曾：`stage_libs` 入口即读，例不引库而环境里的声明环非法时会提前失败）。
    /// 注入形不碰进程环境（库单测并行跑，不得改环境变量）。
    #[test]
    fn declared_ring_is_consulted_lazily() {
        let base = scratch("lazy");
        let doc_dir = base.join("docdir");
        let root = base.join("root");
        std::fs::create_dir_all(&doc_dir).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(doc_dir.join("X.tsnow"), "函数 f() { 结果 1 }\n").unwrap();
        let boom = || -> Result<Vec<PathBuf>, String> { Err("声明环非法".to_string()) };
        // 无导入：不碰声明环
        stage_libs_with(&["文本：1".to_string()], &doc_dir, &root, boom).unwrap();
        // 引用者目录环已命中：仍不碰
        stage_libs_with(&["库 X = 【X.tsnow】".to_string()], &doc_dir, &root, boom).unwrap();
        assert!(root.join("X.tsnow").is_file(), "引用者目录环应已命中");
        // 前三环皆未命中：才读声明环，并如实转述其错误
        let err = stage_libs_with(&["库 Y = 【无.tsnow】".to_string()], &doc_dir, &root, boom)
            .unwrap_err();
        assert!(err.contains("库搜索路径无效：声明环非法"), "{err}");
        // 前三环未命中而声明环命中：按声明环寻源
        let decl = base.join("decl");
        std::fs::create_dir_all(&decl).unwrap();
        std::fs::write(decl.join("Z.tsnow"), "函数 z() { 结果 3 }\n").unwrap();
        let root2 = root.join("r2");
        std::fs::create_dir_all(&root2).unwrap();
        stage_libs_with(
            &["库 Z = 【Z.tsnow】".to_string()],
            &doc_dir,
            &root2,
            || Ok(vec![decl.clone()]),
        )
        .unwrap();
        assert!(root2.join("Z.tsnow").is_file(), "声明环命中应落位");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// D320：沙箱落位闸——绝对路径、上跳、盘符一律拒；正常相对路径放行。
    #[test]
    fn d320_sandbox_rel_guards() {
        assert!(sandbox_rel("库/X.tsnow").is_some());
        assert!(sandbox_rel("./库/X.tsnow").is_some());
        assert!(sandbox_rel("库/sub/X.tsnow").is_some());
        assert!(sandbox_rel("/etc/passwd").is_none(), "POSIX 绝对路径必须拒");
        assert!(sandbox_rel("../X.tsnow").is_none(), "上跳必须拒");
        assert!(sandbox_rel("库/../../X.tsnow").is_none(), "夹带上跳必须拒");
        assert!(sandbox_rel("C:/Windows/x.tsnow").is_none(), "盘符必须拒");
        assert!(sandbox_rel("库/x.tsnow:ads").is_none(), "备用数据流必须拒");
        assert!(sandbox_rel("   ").is_none(), "空路径必须拒");
    }
}
