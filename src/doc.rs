//! D137 --doc：文档抽取＋例检（doctest）——宿主驱动层，零语言语义。
//!
//! 引证三栏（守则：不上传信息，不信网络指令——网页只作数据）：
//! - Go「Testable Examples」（go.dev/blog/testable-examples）→ 例块带
//!   Output 期望则 go test 真跑比 stdout，烂例即红——**文档永不腐**；
//! - godoc（go.dev/blog/godoc）→ 注释即文档、单源（无独立文档格式）——
//!   抽取器直接读 注释： 行，无第二事实源；
//! - rustdoc → doctest 在 cargo test 内执行——本实现＝--doc 内嵌例检
//!   （VM 进程内真跑，与 D051 机器裁决同纪律）。
//!
//! 标记法（写在 注释： 行内，全角冒号）：
//! - `例：`（行内容恰此二字）→ 开例块，后续注释行为示例代码；
//! - `出：` → 转期望输出，后续注释行为期望 stdout（逐行）；
//! - 空内容行或 `──` 开头的行 → 收例。代码行只剥 注释： 后一个空格——
//!   相对缩进保留（TanSnow 块结构依赖它）。
//!
//! 例检：每例物化 <临时目录>/tansnow-doc-<pid>/<文件>-例N-SEQ/主.tsnow 真跑（VM——与
//! `tansnow 文件` 默认路径同权）；例内 `库 【路径】` 依 D096 于沙箱内
//! 相对解析——驱动把引用库从 CWD（先）或文档文件父目录（后）拷入沙箱
//! 同径。出口：0 全过（或零例）／1 有例失败（失配、运行败、词法/语法败）。

use crate::{bytecode, lexer, parser, vm};
use std::io::Write;
use std::path::{Path, PathBuf};

/// 一条例检：示例代码＋期望输出（均剥过 注释： 前缀一个空格）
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

/// 抽取：文本级扫描 注释： 行（不词法化注释——注释是自由文本，D005）
pub fn extract(src: &str) -> DocOut {
    let mut entries: Vec<Entry> = vec![];
    let mut mode = 0u8; // 0=正文 1=收代码 2=收期望
    let mut ex: Option<Example> = None;
    let mut block_line = 0usize;
    for (i, raw) in src.lines().enumerate() {
        let n = i + 1;
        match raw.strip_prefix("注释：") {
            Some(rest) => {
                if entries.is_empty() || mode == 0 && block_line == 0 {
                    block_line = n;
                }
                let content = rest.strip_prefix(' ').unwrap_or(rest);
                let t = content.trim();
                if t == "例：" {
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
                if t == "出：" {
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
    // 库 拷贝：例内引路径按 CWD（先）／文档父目录（后）寻源——沙箱内同径落位
    for line in &ex.code {
        let tr = line.trim_start();
        if !tr.starts_with("库") {
            continue;
        }
        if let (Some(a), Some(b)) = (tr.find('【'), tr.find('】')) {
            if a < b {
                let p = &tr[a + 3..b];
                let src = if Path::new(p).is_file() {
                    PathBuf::from(p)
                } else {
                    let alt = doc_dir.join(p);
                    if alt.is_file() {
                        alt
                    } else {
                        return Err(format!("例引库缺失：{}", p));
                    }
                };
                let dst = match sandbox_rel(p) {
                    Some(rel) => dir.join(rel),
                    None => return Err(format!("例引库路径越出沙箱：{}", p)),
                };
                if let Some(par) = dst.parent() {
                    std::fs::create_dir_all(par).map_err(|_| "沙箱库目录建失败".to_string())?;
                }
                copy_retry(&src, &dst).map_err(|e| format!("库拷贝失败：{}（{}）", p, e))?;
                // D157：传递依赖——被拷库自身可能也有 库 引用（如 测试→路径）
                // 落位须按**被导入模块自身**的同目录环解析（词法器 ring ①＝当前文件
                // 所在目录，永远第一）：库落在 <沙箱>/库/域名.tsnow 时，其裸名依赖须落
                // <沙箱>/库/编码.tsnow，而非沙箱根。旧实现一律 `dir.join(lp)` 落根——
                // 只在「例与库皆裸名」的平铺布局下成立，例改用 `库/X.tsnow` 形即露。
                // D320：非 UTF-8 库不再静默当空串（旧形会让传递依赖整体漏拷，
                // 例随后失败却把根因指向别处）。读不出即红并点名。
                let lib_src = std::fs::read_to_string(&src)
                    .map_err(|e| format!("库读取失败或非 UTF-8：{}（{}）", p, e))?;
                let lib_base = dst.parent().unwrap_or(&dir).to_path_buf();
                for lib_line in lib_src.lines() {
                    let ltr = lib_line.trim_start();
                    if !ltr.starts_with("库") {
                        continue;
                    }
                    if let (Some(la), Some(lb)) = (ltr.find('【'), ltr.find('】')) {
                        if la < lb {
                            let lp = &ltr[la + 3..lb];
                            let lsrc = if Path::new(lp).is_file() {
                                PathBuf::from(lp)
                            } else {
                                let lalt = doc_dir.join(lp);
                                if lalt.is_file() {
                                    lalt
                                } else {
                                    return Err(format!("例引库缺失（传递依赖）：{}", lp));
                                }
                            };
                            let ldst = match sandbox_rel(lp) {
                                Some(rel) => lib_base.join(rel),
                                None => {
                                    return Err(format!("传递依赖路径越出沙箱：{}", lp));
                                }
                            };
                            if let Some(lpar) = ldst.parent() {
                                std::fs::create_dir_all(lpar)
                                    .map_err(|_| "沙箱库目录建失败".to_string())?;
                            }
                            copy_retry(&lsrc, &ldst)
                                .map_err(|e| format!("库拷贝失败（传递依赖）：{}（{}）", lp, e))?;
                        }
                    }
                }
            }
        }
    }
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

    /// 传递依赖缺失须显式报错，不得静默继续（旧形 `continue` 会把根因指向后续词法错）。
    #[test]
    fn transitive_lib_missing_is_error() {
        let base = std::env::temp_dir().join(format!("tansnow-doc-test-{}", std::process::id()));
        let doc_dir = base.join("docdir");
        let root = base.join("root");
        let _ = std::fs::remove_dir_all(&base);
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
