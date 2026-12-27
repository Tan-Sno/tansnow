//! S5-2/S5-3/S5-4 自举对拍架：
//! 词法器（自举/词法器.tsnow）== Rust lexer::token_lines（token 正典序列逐字节）；
//! 解析器（自举/解析器.tsnow）== Rust parser::ast_lines（AST 正典序列逐字节）；
//! 编译器（自举/编译器.tsnow）== Rust --dump v2（Ins 序列逐字节——片 0 面）。
//! 「昙雪」程序以独立形态运行（CARGO_BIN_EXE 子进程——自举后的真实形态），
//! 树/VM 双后端各跑一遍：先证双后端一致，再证与 Rust 侧一致（D051 机器裁决）。
//! 解析器对拍走**组合管线**：词法器 → token 文件 → 解析器（片间协议即 S5-2 契约）；
//! 编译器对拍走**五段全链**：词法器 → token → 解析器 → AST → 编译器 → dump。

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use tansnow::{lexer, parser};

/// D103：`--映像` 产固定件名 映像件1/2（cwd 共享）——并行测试互斥。
/// 曾 d091_slot_escape_and_empty_if_chain 与 bootstrap_native_image_twin
/// 并行互踩（长度 65536 vs 77824／NotFound）；cargo 默认并行下必现。
static IMAGE_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);
// D289：cgen.tsnow 体量随 A64 排序臂增长（+299KB），往返管线在并行跑测时贴近
// 原 120s 上限——上限调到 240s（只放宽保护带，不改判定；单跑实测 <120s/子进程）。
const CLI_TIMEOUT: Duration = Duration::from_secs(240);

mod common; // 模块级豁免见 common/mod.rs（外层 allow 与之内层重复）

fn output_of(cmd: &mut Command) -> Output {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("启动 {} 失败：{}", name, e));
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_thread = thread::spawn(move || {
        let mut buf = vec![];
        stdout.read_to_end(&mut buf).unwrap();
        buf
    });
    let err_thread = thread::spawn(move || {
        let mut buf = vec![];
        stderr.read_to_end(&mut buf).unwrap();
        buf
    });
    let begin = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if begin.elapsed() >= CLI_TIMEOUT {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("子进程超过 {} 秒：{}", CLI_TIMEOUT.as_secs(), name);
        }
        thread::sleep(Duration::from_millis(10));
    };
    Output {
        status,
        stdout: out_thread.join().unwrap(),
        stderr: err_thread.join().unwrap(),
    }
}

/// 子进程跑「昙雪」程序（prog＝自举源；extra＝后端旗标；arg＝输入文件）
/// 返回 (stdout, 退出码, stderr)——成功与否由调用方裁决
fn run_cli(prog: &str, extra: &[&str], arg: &str) -> (String, Option<i32>, String) {
    // phase5_bootstrap 整套按「TANSNOW_LIB 缺席」跑（验证.sh）；自举脚本的 `库`
    // 按当前文件目录就地解析。若外部误设宿主形 TANSNOW_LIB（如 `E:/…`），自举
    // 词法器会报「库搜索路径必须是绝对路径（TANSNOW_LIB）」——故此处统一剔除。
    let out = output_of(
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .env_remove("TANSNOW_LIB")
            .args(extra)
            .args([prog, arg]),
    );
    (
        String::from_utf8_lossy(&out.stdout).to_string(),
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn split_dump(stdout: &str) -> Vec<String> {
    let mut lines: Vec<String> = stdout.split('\n').map(str::to_string).collect();
    // 整块输出自带尾 \n＋println 追加一个——剔除尾部空串
    while lines.last().is_some_and(|s| s.is_empty()) {
        lines.pop();
    }
    lines
}

/// `--dump` 直取（S5-4 契约层：编译器产出的 Ins 序列以它为准）
fn dump_of(path: &str) -> String {
    let out = output_of(Command::new(env!("CARGO_BIN_EXE_tansnow")).args(["--dump", path]));
    assert_eq!(out.status.code(), Some(0), "{} dump 退出码", path);
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// S5-4 片 0 组合管线：src → 「昙雪」词法器 → token 文件 → 「昙雪」解析器 → AST 文件。
/// 返回 (AST 文件路径, AST 文本)——编译器对拍与 --回写 围栏共用。
/// 临时文件按「调用方 tag＋夹具」派生——同夹具被两个测试并行消费时防串台
/// （S5-4 协议期教训的引申：按夹具派生只防跨夹具串台，不防同夹具跨测试）。
fn pipeline_ast(src: &str, tag: &str) -> (String, String) {
    let stem = std::path::Path::new(src)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "prog".to_string());
    let toks = run_cli("自举/词法器.tsnow", &[], src);
    assert_eq!(
        toks.1,
        Some(0),
        "{} 词法段退出码（stderr: {}）",
        src,
        toks.2
    );
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tok_path = format!("build/bootstrap/ctok_{}_{}_{}.txt", tag, stem, seq);
    std::fs::write(&tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], &tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", src, ast.2);
    let ast_path = format!("build/bootstrap/cast_{}_{}_{}.txt", tag, stem, seq);
    std::fs::write(&ast_path, &ast.0).unwrap();
    (ast_path, ast.0)
}

/// S5-4 片 0 编译对拍：src 全链（词法器→解析器→「昙雪」编译器 VM/树双后端）
/// → dump 文本 == Rust `--dump` 逐字节（D051 机器裁决）。
fn assert_compiler_twin(src: &str) {
    let (ast_path, _) = pipeline_ast(src, "tw");
    let vm = run_cli("自举/编译器.tsnow", &[], &ast_path);
    assert_eq!(
        vm.1,
        Some(0),
        "{} 「昙雪」编译器退出码（stderr: {}）",
        src,
        vm.2
    );
    let tree = run_cli("自举/编译器.tsnow", &["--tree"], &ast_path);
    assert_eq!(
        tree.1,
        Some(0),
        "{} 树后端退出码（stderr: {}）",
        src,
        tree.2
    );
    assert_eq!(vm.0, tree.0, "{} 编译器双后端不一致", src);
    assert_eq!(
        vm.0,
        dump_of(src),
        "{} 「昙雪」编译器 dump != Rust --dump",
        src
    );
}

/// 词法器对拍：夹具 → 「昙雪」token 流（VM/树双后端）→ 与 Rust token_lines 一致
fn assert_lexer_twin(path: &str) {
    let src = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("读夹具 {}: {}", path, e));
    // D096：lex_in——库 的相对路径以夹具目录为基准（与「昙雪」词法器当前文件同基准）
    let lexed = lexer::lex_in(&src, path).unwrap_or_else(|d| panic!("{} Rust 词法: {}", path, d));
    let want = lexer::token_lines(&lexed);
    let vm = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(
        vm.1,
        Some(0),
        "{} 「昙雪」词法器退出码（stderr: {}）",
        path,
        vm.2
    );
    let tree = run_cli("自举/词法器.tsnow", &["--tree"], path);
    assert_eq!(
        tree.1,
        Some(0),
        "{} 树后端退出码（stderr: {}）",
        path,
        tree.2
    );
    let vm_lines = split_dump(&vm.0);
    assert_eq!(vm_lines, split_dump(&tree.0), "{} 词法器双后端不一致", path);
    assert_eq!(vm_lines, want, "{} token 流不一致", path);
}

/// 解析器对拍：夹具 → 「昙雪」词法器 → token 文件 → 「昙雪」解析器（VM/树双后端）
/// → AST 序列 == Rust parse + ast_lines
fn assert_parser_twin(path: &str) {
    let src = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("读夹具 {}: {}", path, e));
    let lexed = lexer::lex_in(&src, path).unwrap_or_else(|d| panic!("{} Rust 词法: {}", path, d));
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true)
        .unwrap_or_else(|d| panic!("{} Rust 解析: {}", path, d));
    let want = parser::ast_lines(&stmts);
    // 组合管线第一段：「昙雪」词法器的 token 文本落盘（片间协议＝S5-2 契约）
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(
        toks.1,
        Some(0),
        "{} 词法段退出码（stderr: {}）",
        path,
        toks.2
    );
    std::fs::create_dir_all("build/bootstrap").unwrap();
    // 临时文件名按夹具派生——测试并行跑同一二进制，共享单一路径会串台
    // （2026-10-28 协议围栏新增第二个 assert_parser_twin 调用方时当场实锤）
    let stem = std::path::Path::new(path)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "tokens".to_string());
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tok_path = format!("build/bootstrap/tokens_{}_{}.txt", stem, seq);
    std::fs::write(&tok_path, &toks.0).unwrap();
    // 第二段：解析器（VM/树双后端）
    let vm = run_cli("自举/解析器.tsnow", &[], &tok_path);
    assert_eq!(
        vm.1,
        Some(0),
        "{} 「昙雪」解析器退出码（stderr: {}）",
        path,
        vm.2
    );
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], &tok_path);
    assert_eq!(
        tree.1,
        Some(0),
        "{} 树后端退出码（stderr: {}）",
        path,
        tree.2
    );
    let vm_lines = split_dump(&vm.0);
    assert_eq!(vm_lines, split_dump(&tree.0), "{} 解析器双后端不一致", path);
    assert_eq!(vm_lines, want, "{} AST 序列不一致", path);
}

/// S5-2 片 0/1：行结构/注释/ASI/关键字双语/数族/标点镜像
#[test]
fn bootstrap_lexer_twin_slice0() {
    assert_lexer_twin("自举/测设/片0.tsnow");
}

/// 源文件卫生（D030/D047）：BOM 剥离＋CRLF→LF——两链同形
#[test]
fn bootstrap_lexer_twin_hygiene() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let bom_src = "\u{FEFF}名 a = 1\r\n名 b = 2\r\n".to_string();
    std::fs::write("build/bootstrap/片0bom.tsnow", &bom_src).unwrap();
    assert_lexer_twin("build/bootstrap/片0bom.tsnow");
}

/// S5-2 片 2：双壳/转义集/模板槽（嵌壳/嵌槽/空槽/槽中下标）
#[test]
fn bootstrap_lexer_twin_slice2() {
    assert_lexer_twin("自举/测设/片2.tsnow");
}

/// 外审修复批（换种批）：全角分号 `；` 归一——宿主 norm_code 13 项含 `；`，自举
/// 词法器正典符曾漏；两侧均须按「不需要分号（换行即语句结束）」同判。
#[test]
fn bootstrap_lexer_fullwidth_semicolon() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/fw_semi.tsnow";
    let src = "文本：1；\n";
    std::fs::write(path, src).unwrap();
    let hmsg = match lexer::lex_in(src, path) {
        Ok(_) => panic!("宿主词法器应拒绝全角分号"),
        Err(d) => d.to_string(),
    };
    assert!(hmsg.contains("不需要分号"), "宿主诊断：{hmsg}");
    let boot = run_cli("自举/词法器.tsnow", &[], path);
    assert_ne!(boot.1, Some(0), "自举词法器应拒绝全角分号");
    assert!(
        boot.2.contains("不需要分号"),
        "自举词法器应按归一后的分号同判（实得 stderr：{}）",
        boot.2
    );
}

/// S5-2 自我吞下：词法器 lex 自身——token 流与 Rust 版逐字节一致
#[test]
fn bootstrap_lexer_selfswallow() {
    assert_lexer_twin("自举/词法器.tsnow");
}

/// S5-2 片 4（S5-2b 后**两端同形**）：曾记两链 Unicode 分叉（Rust 版宽进归一/
/// 剥离，自举链收窄＋拒绝）——D072 表生成后闭合：两端同 XID 表＋同 NFC 算法
/// （链侧算法经 141,055 例对拍），叉 1 由「链拒绝」翻转为「两端归一同形」。
#[test]
fn bootstrap_lexer_forks_pinned() {
    // 叉 1：canonical 单一分解字 Å（U+212B→U+00C5）——Rust 版 NFC 归一；
    // 自举链收窄集外 → 显式 die（ﬁ U+FB01 系兼容分解，NFC 不动——不在本叉）
    std::fs::create_dir_all("build/bootstrap").unwrap();
    std::fs::write("build/bootstrap/叉1.tsnow", "名 \u{212B}x = 1\n").unwrap();
    let lexed = lexer::lex("名 \u{212B}x = 1\n").unwrap();
    assert!(
        lexer::token_lines(&lexed)
            .iter()
            .any(|l| l.contains("ID\t\u{C5}x")),
        "Rust 版应 NFC 归一 U+212B→U+00C5"
    );
    assert_lexer_twin("build/bootstrap/叉1.tsnow");
    let out = run_cli("自举/词法器.tsnow", &[], "build/bootstrap/叉1.tsnow");
    assert_eq!(
        out.1,
        Some(0),
        "链应 NFC 归一后照常（D072），stderr: {}",
        out.2
    );
    assert!(
        !out.2.contains("警告"),
        "Å 非易混淆文字，不应有警告：{}",
        out.2
    );
    // 叉 2：bidi 控制（U+202E）——两端同形（D068）：剥离＋逐条警告，一词裂二，照常续行
    std::fs::write("build/bootstrap/叉2.tsnow", "名 a\u{202E}b = 1\n").unwrap();
    let lexed2 = lexer::lex("名 a\u{202E}b = 1\n").unwrap();
    assert_eq!(lexed2.warns.len(), 1, "Rust 版应有 bidi 警告");
    let rust_lines2 = lexer::token_lines(&lexed2);
    assert!(
        rust_lines2.iter().any(|l| l.contains("ID\ta"))
            && rust_lines2.iter().any(|l| l.contains("ID\tb")),
        "Rust 版应剥离 bidi（一词裂二）：{:?}",
        rust_lines2
    );
    // token 流与 Rust 版逐字节（「昙雪」版同形——由 assert_lexer_twin 裁决，含双后端一致）
    assert_lexer_twin("build/bootstrap/叉2.tsnow");
    let out2 = run_cli("自举/词法器.tsnow", &[], "build/bootstrap/叉2.tsnow");
    assert_eq!(
        out2.1,
        Some(0),
        "「昙雪」版应剥离后照常（D068），stderr: {}",
        out2.2
    );
    assert!(
        out2.2
            .contains("警告：代码含双向控制字符 U+202E，已剥离（第 1 行）"),
        "stderr 实得 {}",
        out2.2
    );
}

/// D329：隐形字符三分法的自举同形——「昙雪」词法器与宿主在四种位置上 token 流逐字节同、
/// 警告逐字同（代码位置剥离带码位；标识符内保留＋警告；壳/注释内保留＋警告）。
/// 夹具以转义写就（源文件不内嵌 bidi，免得夹具本身被污染——与题集 X05 同规）。
#[test]
fn bootstrap_d329_invisible_twin() {
    let path = "build/bootstrap/叉D329.tsnow";
    std::fs::create_dir_all("build/bootstrap").unwrap();
    std::fs::write(
        path,
        "名 a\u{200D}b = 1\n文本：【x\u{202E}y】\n注释：c\u{2066}d\n文本：\u{061C}【k{1 + \u{202E}2}】\n",
    )
    .unwrap();
    assert_lexer_twin(path);
    let out = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(out.1, Some(0), "stderr: {}", out.2);
    for w in [
        "警告：标识符含不可见字符 U+200D（零宽字符）（第 1 行）",
        "警告：字面量含双向控制字符 U+202E（第 2 行）",
        "警告：注释含双向控制字符 U+2066（第 3 行）",
        "警告：代码含双向控制字符 U+061C，已剥离（第 4 行）",
        "警告：代码含双向控制字符 U+202E，已剥离（第 4 行）",
    ] {
        assert!(out.2.contains(w), "缺 {}：{}", w, out.2);
    }
    assert_eq!(out.2.matches("警告：").count(), 5, "{}", out.2);
    // 拒绝面同形：不可见字符的诊断带码位与类别（「昙雪」版退出非 0）
    std::fs::write(path, "文本：1\u{200B}2\n").unwrap();
    let out = run_cli("自举/词法器.tsnow", &[], path);
    assert_ne!(out.1, Some(0), "零宽空格应被拒绝：{}", out.0);
    assert!(
        out.2.contains("未知的符号 U+200B（零宽字符）"),
        "stderr 实得 {}",
        out.2
    );
}

/// S5-3 解析器对拍：片 0/片 2/片 A 夹具＋两段自举源自身（组合管线）
#[test]
fn bootstrap_parser_twin() {
    assert_parser_twin("自举/测设/片0.tsnow");
    assert_parser_twin("自举/测设/片2.tsnow");
    assert_parser_twin("自举/测设/片A.tsnow");
    assert_parser_twin("自举/测设/片协议.tsnow");
    assert_parser_twin("自举/词法器.tsnow");
    assert_parser_twin("自举/解析器.tsnow");
}

/// D386 2b-1：自举解析器顶层 `类型` 直降——与宿主 `parse_with(direct=true)` 的
/// AST 正典序列逐字节同；`|` 分隔、多类型、零元/多字段构造与普通语句混排。
#[test]
fn bootstrap_parser_type_direct_2b1() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/类型直降2b1.tsnow";
    let src = "类型 形 {\n\
                 圆(半径)\n\
                 | 方(边, 高)\n\
                 点\n\
               }\n\
               \n\
               类型 色 {\n\
                 红\n\
                 绿\n\
               }\n\
               文本：1\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/类型直降2b1.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-2：自举解析器 `匹配` 核心直降——模式 `_`／`名 x`／真假空／数／
/// 文字／数组／字典／限定构造、`作` 绑定、守卫、`否则`、无否则抛错；与宿主
/// `parse_with(direct=true)` 的 AST 正典序列逐字节同（数组/字典/嵌套/守卫覆盖）。
#[test]
fn bootstrap_parser_match_direct_2b2() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b2.tsnow";
    let src = "类型 形 {\n\
                 圆(半径)\n\
                 | 点\n\
               }\n\
               \n\
               函数 形判(v) {\n\
                 匹配 (v) {\n\
                   形.圆(名 r) 则 { 结果 r }\n\
                   形.点() 则 { 结果 0 }\n\
                   否则 { 结果 -1 }\n\
                 }\n\
               }\n\
               \n\
               函数 抽(v) {\n\
                 匹配 (v) {\n\
                   [名 a, 名 b] 则 { 结果 a + b }\n\
                   {【k】: 名 x} 则 { 结果 x }\n\
                   【hi】 则 { 结果 1 }\n\
                   真 则 { 结果 2 }\n\
                   空 则 { 结果 3 }\n\
                   _ 则 { 结果 4 }\n\
                 }\n\
               }\n\
               \n\
               函数 套(v) {\n\
                 匹配 (v) {\n\
                   [名 a] 则 {\n\
                     匹配 (a) {\n\
                       1 则 { 结果 10 }\n\
                       _ 则 { 结果 20 }\n\
                     }\n\
                   }\n\
                   _ 则 { 结果 30 }\n\
                 }\n\
               }\n\
               \n\
               函数 卫(v) {\n\
                 匹配 (v) {\n\
                   [名 a, 名 b] 且 a > b 则 { 结果 a }\n\
                   名 x 且 x > 0 则 { 结果 x }\n\
                   否则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               文本：形判(契.造(形, 【圆】, [7]))\n\
               文本：形判(契.造(形, 【点】, []))\n\
               文本：抽([1, 2])\n\
               文本：套([1])\n\
               文本：卫([5, 2])\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b2.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-3a：自举解析器类型表、短构造名、构造载荷个数、`穷尽` 类型闸与
/// 数字范围（闭/低开/高开/双开，含负端点）；与宿主 `parse_with(direct=true)` AST 同。
#[test]
fn bootstrap_parser_match_direct_2b3a() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b3a.tsnow";
    let src = "类型 形 {\n\
                 圆(半径)\n\
                 | 点\n\
               }\n\
               \n\
               函数 判(v) {\n\
                 匹配 (v) 穷尽 形 {\n\
                   圆(名 r) 则 { 结果 r }\n\
                   点() 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 区(v) {\n\
                 匹配 (v) {\n\
                   1 到 5 则 { 结果 1 }\n\
                   1 开 到 10 则 { 结果 2 }\n\
                   10 到 20 开 则 { 结果 3 }\n\
                   20 开 到 30 开 则 { 结果 4 }\n\
                   -5 到 0 则 { 结果 5 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               文本：判(契.造(形, 【圆】, [7]))\n\
               文本：判(契.造(形, 【点】, []))\n\
               文本：区(3)\n\
               文本：区(10)\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b3a.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-3b：自举解析器顶层 `或`（各支独立成臂、同臂号、绑定名集同）
/// 与数组 `剩`（中间/尾部/唯一、`剩 _`、循环拷贝）与宿主 AST 同。
#[test]
fn bootstrap_parser_match_direct_2b3b() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b3b.tsnow";
    let src = "类型 形 {\n\
                 圆(半径)\n\
                 | 方(边)\n\
                 | 点\n\
               }\n\
               \n\
               函数 判(v) {\n\
                 匹配 (v) {\n\
                   圆(名 r) 或 方(名 r) 则 { 结果 r }\n\
                   1 或 2 或 3 则 { 结果 9 }\n\
                   _ 则 { 结果 7 }\n\
                 }\n\
               }\n\
               \n\
               函数 判穷(v) {\n\
                 匹配 (v) 穷尽 形 {\n\
                   圆(名 r) 或 方(名 r) 则 { 结果 r }\n\
                   点() 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取(v) {\n\
                 匹配 (v) {\n\
                   [名 a, 剩 名 r, 名 z] 则 { 结果 [a, r, z] }\n\
                   [剩 名 r] 则 { 结果 r }\n\
                   [名 a, 剩 _] 则 { 结果 [a] }\n\
                   _ 则 { 结果 [] }\n\
                 }\n\
               }\n\
               \n\
               文本：判(契.造(形, 【圆】, [7]))\n\
               文本：判(契.造(形, 【方】, [8]))\n\
               文本：判(2)\n\
               文本：判穷(契.造(形, 【方】, [6]))\n\
               文本：取([1, 2, 3, 4])\n\
               文本：取([1, 2])\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b3b.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-3c：自举 `视 函数(子模式)`——调用一次 `_视N`、形状闸
/// `类型 数组／长度 2／[0] 有`、简单绑定与数字残余条件；与宿主 AST 同。
#[test]
fn bootstrap_parser_match_direct_2b3c() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b3c.tsnow";
    let src = "函数 头(v) {\n\
                 结果 [真, v]\n\
               }\n\
               \n\
               函数 取视(v) {\n\
                 匹配 (v) {\n\
                   视 头(名 x) 则 { 结果 x }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取视二(v) {\n\
                 匹配 (v) {\n\
                   视 头(1) 则 { 结果 1 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               文本：取视(7)\n\
               文本：取视二(7)\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b3c.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-3d：自举构造字段模式 `T.C{字段: 模式}`——按声明序重排、
/// 字段全列、路径按字段下标；与宿主 AST 同。
#[test]
fn bootstrap_parser_match_direct_2b3d() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b3d.tsnow";
    let src = "类型 点 {\n\
                 二元(x, y)\n\
                 | 零\n\
               }\n\
               \n\
               函数 取点(v) {\n\
                 匹配 (v) {\n\
                   点.二元{y: 名 b, x: 名 a} 则 { 结果 [a, b] }\n\
                   点.零() 则 { 结果 [] }\n\
                 }\n\
               }\n\
               \n\
               文本：取点(契.造(点, 【二元】, [1, 2]))\n\
               文本：取点(契.零(点, 【零】))\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b3d.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-3e：自举嵌套 `或`（数组/构造/字典叉积、`作` 分配到各支）
/// 与结构型 `视` 形状/残余分层；与宿主 AST 同。
#[test]
fn bootstrap_parser_match_direct_2b3e() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b3e.tsnow";
    let src = "类型 形 {\n\
                 盒(内容)\n\
                 | 点\n\
               }\n\
               \n\
               函数 头(v) {\n\
                 结果 [真, v]\n\
               }\n\
               \n\
               函数 判(v) {\n\
                 匹配 (v) {\n\
                   [1 或 2, 3 或 4] 作 名 x 则 { 结果 x }\n\
                   _ 则 { 结果 [] }\n\
                 }\n\
               }\n\
               \n\
               函数 判盒(v) {\n\
                 匹配 (v) {\n\
                   形.盒(1 或 2) 则 { 结果 1 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 判字典(v) {\n\
                 匹配 (v) {\n\
                   {【a】: 1 或 2} 则 { 结果 1 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取视(v) {\n\
                 匹配 (v) {\n\
                   视 头(形.盒(名 r)) 则 { 结果 r }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取视数组(v) {\n\
                 匹配 (v) {\n\
                   视 头([1, 3]) 则 { 结果 1 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取视字典(v) {\n\
                 匹配 (v) {\n\
                   视 头({【a】: 1}) 则 { 结果 1 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取嵌套视(v) {\n\
                 匹配 (v) {\n\
                   视 头(视 头(名 x)) 则 { 结果 x }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               函数 取视或(v) {\n\
                 匹配 (v) {\n\
                   视 头(1 或 2) 则 { 结果 1 }\n\
                   _ 则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               文本：判([1, 3])\n\
               文本：判盒(契.造(形, 【盒】, [2]))\n\
               文本：判字典({【a】: 2})\n\
               文本：取视(7)\n\
               文本：取视数组([1, 3])\n\
               文本：取视字典({【a】: 1})\n\
               文本：取嵌套视(7)\n\
               文本：取视或(2)\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b3e.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2b-4：自举表达式位构造糖余形——值形态 `形.圆`／`形.点`（η 展开）、
/// 字段糖 `形.方{…}`（同序直造／异序 IIFE）、语句位 `形.圆(7)`；与宿主直降
/// `parse_with(direct=true)` AST 逐字节同（含 lambda 体锚列）。
#[test]
fn bootstrap_parser_match_direct_2b4() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/匹配直降2b4.tsnow";
    let src = "类型 形 {\n\
                 方(边, 高)\n\
                 点\n\
                 圆(半径)\n\
               }\n\
               \n\
               函数 记(x) {\n\
                 文本：x\n\
                 结果 x\n\
               }\n\
               \n\
               名 面 = 形.方{高: 记(【高】), 边: 记(【边】)}\n\
               名 面二 = 形.方{边: 2, 高: 4}\n\
               名 点 = 形.点\n\
               名 圆 = 形.圆\n\
               名 七 = 形.圆(7)\n\
               文本：形.点()\n\
               形.圆(7)\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/匹配直降2b4.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// D386 2c：自举表达式位值匹配——七语境（赋值／结果／实参／构造实参／字段值／
/// 穷尽／嵌套）直接生成 `(调 (函 () …) )`＋尾部 `(抛 文:值匹配未交值·源第 N 行)`；
/// 与宿主直降 `parse_with(direct=true)` AST 逐字节同（含锚点与 `\s` 转义）。
#[test]
fn bootstrap_parser_value_match_2c() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/值匹配直降2c.tsnow";
    let src = "类型 形 {\n\
                 圆(半径)\n\
                 方(边, 高)\n\
                 点\n\
               }\n\
               \n\
               名 一 = 匹配 (1) {\n\
                 1 则 { 结果 10 }\n\
                 否则 { 结果 0 }\n\
               }\n\
               \n\
               函数 二(v) {\n\
                 结果 匹配 (v) {\n\
                   2 则 { 结果 20 }\n\
                   否则 { 结果 0 }\n\
                 }\n\
               }\n\
               \n\
               文本：匹配 (3) {\n\
                 3 则 { 结果 【三】 }\n\
                 否则 { 结果 【他】 }\n\
               }\n\
               \n\
               名 三 = 形.圆(匹配 (4) {\n\
                 4 则 { 结果 40 }\n\
                 否则 { 结果 0 }\n\
               })\n\
               \n\
               名 四 = 形.方{边: 匹配 (5) { 5 则 { 结果 50 } 否则 { 结果 0 } }, 高: 6}\n\
               \n\
               函数 五(v) {\n\
                 结果 匹配 (v) 穷尽 形 {\n\
                   形.圆(_) 则 { 结果 【圆】 }\n\
                   形.方(_, _) 则 { 结果 【方】 }\n\
                   形.点() 则 { 结果 【点】 }\n\
                 }\n\
               }\n\
               \n\
               函数 六(v) {\n\
                 结果 匹配 (v) {\n\
                   形.方(名 a, 名 b) 则 {\n\
                     结果 匹配 (a) {\n\
                       7 则 { 结果 b }\n\
                       否则 { 结果 0 }\n\
                     }\n\
                   }\n\
                   否则 { 结果 1 }\n\
                 }\n\
               }\n";
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/值匹配直降2c.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// S5-4 协议 v3 围栏（2026-10-28 v2 立法；D212 升 v3）：①语句单元带 `@行号:列`——
/// ②字面量结构字符全转义（`\(` `\)` 与既有 `\s \{ \} \\ \n \t`）——括号深度扫描恒闭合。
/// `Ins::Line(行,列)` 的唯一来源（列＝语句起位码点列 1 起）。②字面量结构
/// 字符全转义律不变（括号深度扫描恒闭合）——两条缺一，S5-4 编译器就无法
/// 从 AST 文本复现 Ins 序列。
#[test]
fn bootstrap_ast_protocol_v3() {
    let src = "文本：【(】\n名 s = 【a)b】\n如果 真 {\n  文本：【{s}】\n}\n";
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let lines = parser::ast_lines(&stmts);
    assert_eq!(lines[0], "(@1:1 (印 文:\\())", "字面量左括号须转义（锚含列）");
    assert_eq!(lines[1], "(@2:1 (定 识:s 文:a\\)b))", "字面量右括号须转义");
    assert_eq!(
        lines[2], "(@3:1 (若 (真 (@4:3 (印 文:{识:s})))))",
        "嵌套语句各自带 (行,列)——内层文本缩进列 3"
    );
    // 括号深度扫描：转义对整体跳过，每行必须归零——协议可解析的机器判据
    for l in &lines {
        let mut d = 0i32;
        let mut it = l.chars();
        while let Some(c) = it.next() {
            match c {
                '\\' => {
                    it.next();
                }
                '(' => d += 1,
                ')' => {
                    d -= 1;
                    assert!(d >= 0, "括号深度为负：{}", l);
                }
                _ => {}
            }
        }
        assert_eq!(d, 0, "括号未闭合：{}", l);
    }
    // 「昙雪」侧同形（组合管线全链）
    assert_parser_twin("自举/测设/片协议.tsnow");
}

/// S5-4 契约围栏（dump v2，2026-10-28）：常量池值、globals 槽名表、头部
/// pnames/body/defaults 必须可见，LoadBuiltin 实参序必须正确——缺任一项，
/// 「Ins 序列逐字节一致」都只是骨架一致（预研 §2.3/§2.4 的假绿面）。
#[test]
fn bootstrap_dump_contract_v2() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let p1 = "build/bootstrap/dump1.tsnow";
    std::fs::write(p1, "名 a = 1\n文本：长度(【x】)\n").unwrap();
    let out = dump_of(p1);
    assert!(
        out.contains("== proto 0 〈主〉（nregs=4 nlocals=0 params=0 pnames= cells=false body=0 defaults=）=="),
        "proto 头部须含 pnames/body/defaults：{}",
        out
    );
    assert!(out.contains("  k0  数 1\n"), "常量池值须可见：{}", out);
    assert!(
        out.contains("  LoadBuiltin r1, 长度\n"),
        "LoadBuiltin 实参序须为 r,名：{}",
        out
    );
    assert!(
        out.contains("== globals（1）==\n  g0 a\n"),
        "globals 槽名表须可见：{}",
        out
    );

    let p2 = "build/bootstrap/dump2.tsnow";
    std::fs::write(
        p2,
        "函数 f(x, y = 2) { 结果 x + y }\n名 g = 函数(z) { 结果 z }\n",
    )
    .unwrap();
    let out2 = dump_of(p2);
    assert!(out2.contains("pnames=x,y"), "参数名表须可见：{}", out2);
    assert!(
        out2.contains("body=3 defaults=-,0"),
        "body_ip 与缺省块入口须可见：{}",
        out2
    );
    assert!(
        out2.contains("== proto 2 〈匿名〉"),
        "匿名函数不得与主 proto 同标〈主〉：{}",
        out2
    );

    // P7（2026-10-30）：捕获描述符入 dump——local 直捕与 upval 透传两形＋cells 判定
    let p3 = "build/bootstrap/dump3.tsnow";
    std::fs::write(
        p3,
        "函数 外() {\n  名 x = 1\n  结果 函数() { 结果 函数() { 结果 x } }\n}\n名 g = 外()\n",
    )
    .unwrap();
    let out3 = dump_of(p3);
    assert!(
        out3.contains("(1 captures: local 0)"),
        "直捕描述符须可见（local 形）：{}",
        out3
    );
    assert!(
        out3.contains("(1 captures: upval 0)"),
        "透传描述符须可见（upval 形）：{}",
        out3
    );
    assert!(out3.contains("cells=true"), "直捕帧须 cells=true：{}", out3);
}

/// S5-4 片 0/2 编译器对拍（0.5，2026-10-29/30）：片0a.tsnow（只含 印/定/赋/语＋原子七种）
/// 与空程序——组合管线全链 dump 与 Rust `--dump` 逐字节；「昙雪」编译器 VM/树
/// 双后端先一致。片 2（2026-10-30）收编 片0.tsnow（控制流全形：若三臂/当/环从/环于/
/// 尝试/抛/断/续＋中英混合）＋孤儿断续＋块内名声明＋混合形态。
#[test]
fn bootstrap_compiler_twin() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    assert_compiler_twin("自举/测设/片0a.tsnow");
    assert_compiler_twin("自举/测设/片1.tsnow");
    std::fs::write("build/bootstrap/片0empty.tsnow", "").unwrap();
    assert_compiler_twin("build/bootstrap/片0empty.tsnow");
    // 内置名遮蔽＋重定义（定义即夺名——LoadGlobal 而非 LoadBuiltin；重定义同槽再发）
    std::fs::write(
        "build/bootstrap/片0shadow.tsnow",
        "名 长度 = 1\n文本：长度\n名 长度 = 2\n",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片0shadow.tsnow");
    // 函数三形（零参/单参/多参——pid 占位、参数占寄存器、pnames/defaults 展示形）
    std::fs::write(
        "build/bootstrap/片1fn.tsnow",
        "函数 无参() { 语 1 }\n函数 单参(x) { 结果 x }\n函数 多参(a, b) { 结果 a + b }\n",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片1fn.tsnow");
    // 片 2 正式验收：片0.tsnow 控制流全形（若三臂/当/环从/环于/尝试/抛/断/续＋镜像/ASI/中英混合）
    assert_compiler_twin("自举/测设/片0.tsnow");
    // 片 6（2026-11-14 D205）：交错形片段化（追加/连接 三件改写＋文字槽闸/中途读/
    // 数累加器/全局累加器/双累加器负形——片段化判据的 IR 对拍钉）
    assert_compiler_twin("自举/测设/片6码.tsnow");
    // 片 7（2026-11-17 D227）：只读内置白名单闸形状（条件读内置/当 条件危险面/
    // 体读位直落＋存位与恒等返回负形——捕获分类表的 IR 对拍钉）
    assert_compiler_twin("自举/测设/片7码.tsnow");
    // 片 8（2026-11-17 D229）：位运算符号族形状（& | << >> ~ 五记号＋层级混排＋
    // 语义恒等对照——镜像主导首演的 IR 对拍钉）
    assert_compiler_twin("自举/测设/片8码.tsnow");
    // 片 9（2026-11-17 D230）：复合赋值位族形状（&= |= <<= >>= 四记号＋下标复合
    // ＋超域 die 面——镜像主导第二次应用的 IR 对拍钉）
    assert_compiler_twin("自举/测设/片9码.tsnow");
    assert_compiler_twin("自举/测设/片10码.tsnow");
    // 片 11（2026-12-26 D393–D395）：数值语义精确化形状（负指数乘方各入口＋浮点
    // // 与 % 符号矩阵＋整数真除三形——运行时新例程的选择器接线 IR 对拍钉）
    assert_compiler_twin("自举/测设/片11码.tsnow");
    // 片 3 正式验收：片A.tsnow（缺省参引用前参/柯里三层闭包/空体/调链）＋片3.tsnow（首参组缺省/上值链）
    assert_compiler_twin("自举/测设/片A.tsnow");
    assert_compiler_twin("自举/测设/片3.tsnow");
    // 孤儿 断/续——循环栈空时编译为单字面 BuildStr＋Throw（消息逐字「跳出/继续 不在循环内」）
    std::fs::write(
        "build/bootstrap/片2orphan.tsnow",
        "跳出\n继续\nbreak\ncontinue\n",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片2orphan.tsnow");
    // 块作用域——块内 名 声明为局部、出块截断后顶层 名 复用槽位
    std::fs::write(
        "build/bootstrap/片2block.tsnow",
        "如果 真 {\n  名 b = 1\n  文本：b\n}\n名 c = 2\n文本：c\n当 假 {\n  名 d = 3\n}\n循环 i 从 3 到 1 {\n  文本：i\n}\n文本：【完】\n",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片2block.tsnow");
    // 混合形态——嵌套环（当 内 环从 的 断 落内层环）、英文控制流、环于 内 跳出
    std::fs::write(
        "build/bootstrap/片2mixed.tsnow",
        "当 真 {\n  循环 i 从 1 到 2 {\n    跳出\n  }\n  跳出\n}\nif 假 {\n  语 1\n} else {\n  loop x in [1, 2] {\n    continue\n  }\n}\n名 g = 函数() {\n  循环 k 于 [1] {\n    break\n  }\n  结果 0\n}\n",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片2mixed.tsnow");
    // 0.x 台账清偿（2026-11-01）：前向引用的同名内置遮蔽——顶层定义集预扫 twin
    // （p4 集内前向调用→LoadGlobal／p3 顶层先用后定义→LoadGlobal；集外内置照旧）
    std::fs::write(
        "build/bootstrap/片0fwd.tsnow",
        "函数 f(a) { 结果 长度(a) }
函数 长度(x) { 结果 999 }
文本：f([1,2,3])
",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片0fwd.tsnow");
    std::fs::write(
        "build/bootstrap/片0fwd2.tsnow",
        "文本：长度([1,2])
函数 长度(x) { 结果 0 }
",
    )
    .unwrap();
    assert_compiler_twin("build/bootstrap/片0fwd2.tsnow");
}

/// S5-4 片 0 内置表同步围栏（裁决②，2026-10-29）：`编译器.tsnow --表` 的对数
/// 「中文 英文」与 builtins::canonical 全量对账——中文名 canonical 恒自身、
/// 英文别名规范化到同行中文名；中英两侧个数互相同（双射——防漏防重，
/// 双份表漂移在读入阶段暴露；现 70 对——D213 出口/exit 第 70 对）。
#[test]
fn bootstrap_compiler_table() {
    let out = run_cli("自举/编译器.tsnow", &[], "--表");
    assert_eq!(out.1, Some(0), "--表 退出码（stderr: {}）", out.2);
    let lines: Vec<&str> = out.0.lines().collect();
    assert_eq!(
        lines.len(),
        70,
        "内置表应恰 70 行（D213 出口/exit 第 70 对），实得 {}",
        lines.len()
    );
    let mut zh_all = std::collections::HashSet::new();
    let mut en_all = std::collections::HashSet::new();
    for l in &lines {
        let mut it = l.split(' ');
        let zh = it.next().unwrap_or("");
        let en = it.next().unwrap_or("");
        assert_eq!(it.next(), None, "表行应为「中文 英文」两栏：{}", l);
        assert!(!zh.is_empty() && !en.is_empty(), "空栏：{}", l);
        assert_eq!(
            tansnow::builtins::canonical(zh),
            Some(zh),
            "中文名应自身规范：{}",
            zh
        );
        assert_eq!(
            tansnow::builtins::canonical(en),
            Some(zh),
            "英文别名应规范到同行中文名：{} → {}",
            en,
            zh
        );
        assert!(zh_all.insert(zh.to_string()), "中文名重复：{}", zh);
        assert!(en_all.insert(en.to_string()), "英文别名重复：{}", en);
    }
    // D131：内置规范名序表（did-you-mean 候选序）与 --表 行序逐行对账——
    // 建议的三端一致性以候选序同源为前提（表序第一 tie-break）。
    assert_eq!(
        zh_all.len(),
        tansnow::builtins::BUILTIN_NAMES.len(),
        "序表条数与 --表 行数不一致"
    );
    let rows: Vec<&str> = lines
        .iter()
        .map(|l| l.split(' ').next().unwrap_or(""))
        .collect();
    assert_eq!(
        rows,
        tansnow::builtins::BUILTIN_NAMES,
        "内置规范名序表与 --表 行序漂移"
    );
}

/// S5-4 片 0 往返围栏（0.2，裁决① 路线 A：读取器产结构化树）：
/// 八份语料（四夹具＋片0a＋三自举源）「AST 文本 → 读 → 树 → 写 == 原文」
/// 逐字节——协议层任何丢失/歧义在读入阶段暴露，不等 Ins 序列失配再二分。
#[test]
fn bootstrap_compiler_roundtrip() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    for src in [
        "自举/测设/片0.tsnow",
        "自举/测设/片0a.tsnow",
        "自举/测设/片1.tsnow",
        "自举/测设/片2.tsnow",
        "自举/测设/片3.tsnow",
        "自举/测设/片A.tsnow",
        "自举/测设/片协议.tsnow",
        "自举/词法器.tsnow",
        "自举/解析器.tsnow",
        "自举/编译器.tsnow",
        "自举/cgen.tsnow",
    ] {
        let (ast_path, ast_text) = pipeline_ast(src, "rw");
        let out = output_of(Command::new(env!("CARGO_BIN_EXE_tansnow")).args([
            "自举/编译器.tsnow",
            "--回写",
            &ast_path,
        ]));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{} 回写退出码（stderr: {}）",
            src,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            ast_text,
            "{} 回写不一致",
            src
        );
    }
}

/// S5-4 片 0 畸形 AST 围栏（0.6 验收）：缺右括号／槽未闭合／未知语句标签——
/// 显式 `错：`（CLI 出口 1、stderr 带文件名），不得静默产错 Ins。
#[test]
fn bootstrap_compiler_malformed_die() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases: [(&str, &str); 4] = [
        ("(@1 (印 文:x)\n", "节点未闭合"),
        // 槽以裸 { 开（\{ 是转义对＝字面括号）——无闭合 } 扫到流尾 → 槽未闭合
        ("(@1 (定 识:a 文:abc{def))\n", "槽未闭合"),
        ("(@1 (xyz 1))\n", "片 2 未支持的语句"),
        // "( " 形——括号后空格再标签：空标签显式 die（防静默腐蚀往返）
        ("(@1 ( 印 文:x))\n", "节点标签缺失"),
    ];
    for (i, (text, needle)) in cases.iter().enumerate() {
        let path = format!("build/bootstrap/片0bad{}.ast", i);
        std::fs::write(&path, text).unwrap();
        let out = run_cli("自举/编译器.tsnow", &[], &path);
        assert_eq!(out.1, Some(1), "畸形 AST 应 die：{:?}", text);
        assert!(
            out.2.contains("编译器错误") && out.2.contains(needle),
            "「{:?}」stderr 应含 编译器错误/{}：实得 {:?}",
            text,
            needle,
            out.2
        );
    }
}

/// D385 ①：自举编译器的 AST 读取器曾以汉字「尽」作流结束哨兵（`是界` 把它当
/// 分界符）——名字含「尽」的标识符（穷尽、耗尽、无尽…）读取时在该字处断开，
/// `词转节点("")` 取段即崩（段 越界：0..0）。宿主不走文本读取器，只在自举链
/// 显形：`库/匹配.tsnow`（穷尽型）因此整库编不过。夹具覆盖字首／字中／字尾、
/// 参数名、函数名、成员名与「仅字符串含尽」对照；每例另走 `--回写` 往返。
#[test]
fn bootstrap_compiler_reader_sentinel_free() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases = [
        ("单字", "名 尽 = 1\n文本：尽\n"),
        ("字尾", "名 穷尽 = 2\n名 耗尽 = 3\n文本：穷尽 + 耗尽\n"),
        ("字中", "名 无尽头 = 7\n文本：无尽头\n"),
        (
            "函数与参数",
            "函数 取尽(无穷尽) { 结果 无穷尽 + 1 }\n文本：取尽(41)\n",
        ),
        ("循环变量", "循环 穷尽型 于 [1, 2] { 文本：穷尽型 }\n"),
        ("成员名", "名 典 = {【尽】: 9}\n文本：典.尽\n"),
        ("仅字符串", "文本：【堆耗尽与穷尽】\n"),
    ];
    for (name, src) in cases {
        let path = format!("build/bootstrap/sentinel_{}.tsnow", name);
        std::fs::write(&path, src).unwrap();
        assert_compiler_twin(&path);
        let (ast_path, ast_text) = pipeline_ast(&path, "sent");
        let out = output_of(
            Command::new(env!("CARGO_BIN_EXE_tansnow")).args(["自举/编译器.tsnow", "--回写", &ast_path]),
        );
        assert_eq!(out.status.code(), Some(0), "{} 回写退出码（stderr：{}）", name, String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), ast_text, "{} 回写不一致", name);
    }
}

/// D385 ①：交付面即围栏——零换种期新增的库只在归档宿主上跑过，从未经过自举
/// 编译器源；本围栏把零库依赖的新库送进「昙雪」编译器（宿主 VM／树双后端），
/// dump 须与 Rust `--dump` 逐字节同。带 `库/…` 导入的源在宿主侧受搜索路径
/// 平台边界限制，由走真种子的配方围栏（phase5_retire）覆盖。
#[test]
fn bootstrap_compiler_twin_new_libraries() {
    for src in ["库/匹配.tsnow", "库/契约.tsnow", "库/和型.tsnow"] {
        assert_compiler_twin(src);
    }
}

/// H11：五全表驱动入自举编译对拍（夹具链化）——驱动以 `库 X = 【X.tsnow】`
/// 相对当前文件解析，故把驱动与所需库并置到同一临时目录后跑全链 twin
/// （宿主 `--dump` == 自举词法器→解析器→编译器 VM/树双后端）。
/// 覆十进制（89 案）、大小写（1598 行表）、库扩（编码＋HTML）、格式化（＋排版）、规范化（28638 计）。
#[test]
fn bootstrap_full_table_drivers_twin() {
    let dir = "build/bootstrap/fulltable";
    std::fs::create_dir_all(dir).unwrap();
    let cases: [(&str, &[&str]); 5] = [
        ("十进制全表", &["十进制"]),
        ("大小写全表", &["大小写"]),
        ("库扩全表", &["编码", "HTML"]),
        ("格式化全表", &["格式化", "排版"]),
        ("规范化全表", &["规范化"]),
    ];
    for (drv, libs) in cases {
        for lib in libs {
            std::fs::copy(format!("库/{lib}.tsnow"), format!("{dir}/{lib}.tsnow")).unwrap();
        }
        let dst = format!("{dir}/{drv}.tsnow");
        std::fs::copy(format!("自举/测设/{drv}.tsnow"), &dst).unwrap();
        assert_compiler_twin(&dst);
    }
}

/// D385：形参个数上限 65535——宿主／自举解析器同判围栏（nparams 是 u16，70000 个
/// 形参曾回绕成 4464：少传 62536 个实参时 VM 静默接受）。token 流由宿主词法器
/// `--tokens` 产（自举词法器跑 2MB token 要 20 秒——本围栏只裁决解析段）；重名查表
/// 改线性后自举解析器秒级。
#[test]
fn bootstrap_param_count_guard_twin() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let names: Vec<String> = (0..65536).map(|i| format!("p{i}")).collect();
    let src = format!("函数 f({}) {{\n  结果 1\n}}\n", names.join(", "));
    let p = "build/bootstrap/param65536.tsnow";
    std::fs::write(p, &src).unwrap();
    let lx = lexer::lex(&src).expect("词法应过（上限在解析器）");
    let want = match parser::parse(&lx.toks, &lx.lines, &lx.cols) {
        Err(d) => d,
        Ok(_) => panic!("宿主应落形参上限"),
    };
    assert!(want.msg.contains("函数参数个数超出上限 65535"), "{}", want.msg);
    let toks = output_of(Command::new(env!("CARGO_BIN_EXE_tansnow")).args(["--tokens", p]));
    assert_eq!(toks.status.code(), Some(0), "--tokens 退出码");
    let tok_path = "build/bootstrap/param65536.tok";
    std::fs::write(tok_path, &toks.stdout).unwrap();
    let out = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(out.1, Some(1), "自举解析器应 die（stderr：{}）", out.2);
    assert!(
        out.2.contains("语法错误") && out.2.contains("函数参数个数超出上限 65535"),
        "自举解析器诊断不符：{}",
        out.2
    );
    assert!(
        out.2.contains(&format!("第 {} 行", want.line)),
        "行号应与宿主同（{}）：{}",
        want.line,
        out.2
    );
}

/// D385：诊断落点宿主／自举同判——`}` 换行再写 `否则` 的路标提示；实参表
/// 「需要 , 或 )」取越栏记号自身的行与列（宿主 旧取「(」行配下一记号列）。
#[test]
fn bootstrap_diag_anchor_twin() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases = [
        (
            concat!(
                "名 x = 1\n",
                "如果 x == 1 {\n",
                "  文本：【一】\n",
                "}\n",
                "否则 {\n",
                "  文本：【二】\n",
                "}\n",
            ),
            "此处不应出现 关键字「否则」——它须紧跟在上一个 } 的同一行",
        ),
        (
            concat!("函数 f(a, b) {\n", "  结果 a\n", "}\n", "文本：f(1\n", "  2)\n"),
            "参数表需要 , 或 )",
        ),
    ];
    for (i, (src, msg)) in cases.iter().enumerate() {
        let p = format!("build/bootstrap/anchor{i}.tsnow");
        std::fs::write(&p, src).unwrap();
        let lx = lexer::lex(src).unwrap();
        let want = match parser::parse(&lx.toks, &lx.lines, &lx.cols) {
            Err(d) => d,
            Ok(_) => panic!("宿主应报错：{msg}"),
        };
        assert!(want.msg.contains(msg), "{}", want.msg);
        let toks = output_of(Command::new(env!("CARGO_BIN_EXE_tansnow")).args(["--tokens", &p]));
        assert_eq!(toks.status.code(), Some(0), "--tokens 退出码");
        let tok_path = format!("build/bootstrap/anchor{i}.tok");
        std::fs::write(&tok_path, &toks.stdout).unwrap();
        let out = run_cli("自举/解析器.tsnow", &[], &tok_path);
        assert_eq!(out.1, Some(1), "自举解析器应 die（stderr：{}）", out.2);
        assert!(
            out.2.contains("语法错误") && out.2.contains(msg),
            "自举解析器诊断不符：{}",
            out.2
        );
        assert!(
            out.2.contains(&format!("第 {} 行", want.line)),
            "行号应与宿主同（{}）：{}",
            want.line,
            out.2
        );
    }
}

#[test]
fn bootstrap_parser_malformed_die() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases = [
        ("ID\tx\n", "四栏"),
        ("ID\tx\t1\n", "四栏"),
        ("XYZ\tx\t1\t1\n", "未知 token 标签"),
        ("ID\tx\t0\t1\n", "正十进制整数"),
        ("ID\tx\t1\t01\n", "正十进制整数"),
        ("ID\tx\t1\t1.0\n", "正十进制整数"),
    ];
    for (i, (text, needle)) in cases.iter().enumerate() {
        let path = format!("build/bootstrap/bad_token_{}.txt", i);
        std::fs::write(&path, text).unwrap();
        let out = run_cli("自举/解析器.tsnow", &[], &path);
        assert_eq!(out.1, Some(1), "畸形 token 应 die：{:?}", text);
        assert!(
            out.2.contains("语法错误") && out.2.contains(needle),
            "畸形 token 诊断不符：{:?}：{:?}",
            text,
            out.2
        );
    }
}

#[test]
fn bootstrap_cgen_missing_input_die() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/cgen_缺失输入.dump";
    let _ = std::fs::remove_file(path);
    let out = run_cli("自举/cgen.tsnow", &[], path);
    assert_eq!(out.1, Some(1), "缺失 dump 应 die：{}", out.2);
    assert!(
        out.2.contains("cgen 错误") && out.2.contains("读文件失败"),
        "缺失 dump 诊断不符：{}",
        out.2
    );
}

/// 产码对拍（S5-5 立架；S5-6 片 9 全量化）：「昙雪」版 cgen.tsnow（dump v2 →
/// 产码 v2 全量文本——runtime 在场）与 Rust `--code` 逐字节全量比对
/// （runtime_len 亦入比对——两侧同为 38,041；尾部空行归一）。
fn code_eye_of(path: &str) -> String {
    let out = output_of(Command::new(env!("CARGO_BIN_EXE_tansnow")).args(["--code", path]));
    assert_eq!(out.status.code(), Some(0), "{} --code 退出码", path);
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn norm_code(s: &str) -> Vec<String> {
    // 与 split_dump 同严格：只按 \n 切、保留 \r（CRLF 不等价 LF），仅裁尾部空行
    let mut v: Vec<String> = s.split('\n').map(|l| l.to_string()).collect();
    while v.last().is_some_and(|l| l.is_empty()) {
        v.pop();
    }
    v
}

/// D130 twin 自诊断（纯测试侧）：产码文本对拍失败时做偏移对齐的字节级 diff——
/// 逐行（偏移+hex）两游标：同偏移比字节（全差恒定 delta＝位移/指针值差，跳记；
/// 否则＝结构性分歧，报行＋上下文）；偏移错位即报插入/缺失点。
/// 把「26k 差异字节全映像猜谜」压成「首个值差行＋错位点＋delta 表」。
fn twin_diagnose(h: &str, t: &str) -> String {
    fn rows(s: &str) -> Vec<(u32, Vec<u8>, String)> {
        s.lines()
            .filter_map(|l| {
                let mut it = l.splitn(2, "  ");
                let off = u32::from_str_radix(it.next()?.trim(), 16).ok()?;
                let hex = it.next()?.trim();
                if !hex.starts_with(|c: char| c.is_ascii_hexdigit()) {
                    return None;
                }
                let bs: Vec<u8> = hex
                    .split_whitespace()
                    .filter_map(|b| u8::from_str_radix(b, 16).ok())
                    .collect();
                if bs.is_empty() {
                    None
                } else {
                    Some((off, bs, l.to_string()))
                }
            })
            .collect()
    }
    let (hr, tr) = (rows(h), rows(t));
    let mut out = format!("行数 host={} tan={}；", hr.len(), tr.len());
    let mut i = 0usize;
    let mut j = 0usize;
    let mut valdiff = 0usize;
    let mut first_struct: Option<String> = None;
    let mut deltas: Vec<i64> = vec![];
    while i < hr.len() && j < tr.len() {
        let (ho, hb, hl) = &hr[i];
        let (to, tb, tl) = &tr[j];
        if ho != to {
            out.push_str(&format!(
                "\n偏移错位 @host {:#06x} / tan {:#06x}\n  host: {}\n  tan : {}",
                ho,
                to,
                hl.trim(),
                tl.trim()
            ));
            for k in 1..4 {
                if let (Some(a), Some(b)) = (hr.get(i + k), tr.get(j + k)) {
                    out.push_str(&format!(
                        "\n  +{} host: {}\n  +{} tan : {}",
                        k,
                        a.2.trim(),
                        k,
                        b.2.trim()
                    ));
                }
            }
            return out;
        }
        if hb != tb {
            let mut uniform = hb.len() == tb.len();
            let mut d0: i64 = 0;
            for k in 0..hb.len().min(tb.len()) {
                let d = tb[k] as i64 - hb[k] as i64;
                if k == 0 {
                    d0 = d;
                } else if d != d0 {
                    uniform = false;
                }
            }
            if uniform && valdiff == 0 {
                out.push_str(&format!(
                    "\n首个值差（恒定 delta {d0:+}）@ {ho:#06x}:\n  host: {}\n  tan : {}",
                    hl.trim(),
                    tl.trim()
                ));
            }
            if !uniform && first_struct.is_none() {
                first_struct = Some(format!(
                    "\n首个非齐行（结构性分歧）@ {ho:#06x}:\n  host: {}\n  tan : {}",
                    hl.trim(),
                    tl.trim()
                ));
            }
            valdiff += 1;
            deltas.push(d0);
        }
        i += 1;
        j += 1;
    }
    let mut dd = deltas.clone();
    dd.sort();
    dd.dedup();
    if let Some(s) = &first_struct {
        out.push_str(s);
    }
    out.push_str(&format!(
        "\n值差行 {valdiff}（delta 集合 {dd:?}）；host 余 {} 行 / tan 余 {} 行",
        hr.len() - i,
        tr.len() - j
    ));
    for k in 0..4 {
        if let Some(a) = hr.get(i + k) {
            out.push_str(&format!("\n  host+{}: {}", k, a.2.trim()));
        }
        if let Some(b) = tr.get(j + k) {
            out.push_str(&format!("\n  tan +{}: {}", k, b.2.trim()));
        }
    }
    out
}

fn assert_code_twin(src: &str) {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let stem = std::path::Path::new(src)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "prog".to_string());
    let toks = run_cli("自举/词法器.tsnow", &[], src);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码", src);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tok_path = format!("build/bootstrap/cgen_tok_{}_{}.txt", stem, seq);
    std::fs::write(&tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], &tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码", src);
    let ast_path = format!("build/bootstrap/cgen_ast_{}_{}.txt", stem, seq);
    std::fs::write(&ast_path, &ast.0).unwrap();
    let dump = run_cli("自举/编译器.tsnow", &[], &ast_path);
    assert_eq!(dump.1, Some(0), "{} 编译段退出码", src);
    let dump_path = format!("build/bootstrap/cgen_dump_{}_{}.txt", stem, seq);
    std::fs::write(&dump_path, &dump.0).unwrap();
    let gen = run_cli("自举/cgen.tsnow", &[], &dump_path);
    assert_eq!(gen.1, Some(0), "{} 产码段退出码（stderr: {}）", src, gen.2);
    let (hcode, tcode) = (norm_code(&code_eye_of(src)), norm_code(&gen.0));
    if hcode != tcode {
        panic!(
            "{} 产码对拍不一致\n── 自诊断 ──\n{}",
            src,
            twin_diagnose(&hcode.join("\n"), &tcode.join("\n"))
        );
    }
    assert_eq!(hcode, tcode, "{} 产码对拍不一致", src);
}

/// S5-7 映像 twin（2026-11-01）：「昙雪」cgen.tsnow `--映像`（ELF 写出——elf.rs＋
/// finalize 复刻：rodata 布局/RW 布局/头字节/回填）与 host `--native` 逐字节。
/// v2 文本 twin 的盲区（abs 槽零化后的真值、rodata/RW 布局、ELF 头）由此闭合
/// ——BuildStr 单 Reg 发明快路与 abs 槽零化契约两错即此擒获。
fn assert_image_twin(src: &str) {
    let _guard = IMAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let stem = std::path::Path::new(src)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "prog".to_string());
    // host --native（源拷入 build——不污染源目录）
    let local = format!("build/bootstrap/img_{}.tsnow", stem);
    std::fs::copy(src, &local).unwrap_or_else(|e| panic!("拷夹具 {}: {}", src, e));
    std::fs::copy("自举/表源.tsnow", "build/bootstrap/表源.tsnow").unwrap_or_else(|e| panic!("拷表源: {}", e));
    // D203：镜像段新导入件——沙箱同拷（同目录环第一）
    std::fs::copy("自举/宽表.tsnow", "build/bootstrap/宽表.tsnow").unwrap_or_else(|e| panic!("拷宽表: {}", e));
    std::fs::copy("自举/错误文.tsnow", "build/bootstrap/错误文.tsnow").unwrap_or_else(|e| panic!("拷错误文: {}", e));
    // D257-3a：链面帽自 cgen.tsnow 动态读（单一事实源——同帽比对永不漂）
    // D278：帽分档后读 堆缺省（用户档）——对拍以用户档同帽比对，与宿主缺省 HEAP 同值
    let heap = std::fs::read_to_string("自举/cgen.tsnow")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("名 堆缺省 = "))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok())
        .expect("cgen.tsnow 堆缺省 常量在册");
    let out = output_of(
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(["--native", &local])
            .env("TANSNOW_HEAP", heap.to_string()), // 链面帽同帽比对
    );
    assert_eq!(out.status.code(), Some(0), "{} --native 退出码", src);
    let host_elf = format!("build/bootstrap/img_{}.elf", stem);
    // 「昙雪」全链 → --映像
    let toks = run_cli("自举/词法器.tsnow", &[], src);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码", src);
    let tok_path = format!("build/bootstrap/img_tok_{}.txt", stem);
    std::fs::write(&tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], &tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码", src);
    let ast_path = format!("build/bootstrap/img_ast_{}.txt", stem);
    std::fs::write(&ast_path, &ast.0).unwrap();
    let dump = run_cli("自举/编译器.tsnow", &[], &ast_path);
    assert_eq!(dump.1, Some(0), "{} 编译段退出码", src);
    let dump_path = format!("build/bootstrap/img_dump_{}.txt", stem);
    std::fs::write(&dump_path, &dump.0).unwrap();
    let tan_elf = format!("build/bootstrap/img_tan_{}.elf", stem);
    let gen = output_of(Command::new(env!("CARGO_BIN_EXE_tansnow")).args([
        "自举/cgen.tsnow",
        "--映像",
        &dump_path,
        &tan_elf,
    ]));
    assert_eq!(
        gen.status.code(),
        Some(0),
        "{} 映像段退出码（stderr: {}）",
        src,
        String::from_utf8_lossy(&gen.stderr)
    );
    // S5-7b：--映像 产两件（固定名 映像件1＝头 176B／映像件2＝体＝码+ro+垫——
    // 部件名硬编码防 argv 串写穿；拼装后与 host 单件比对）
    // D253：体拆 8 件（映像件2..9——码打包写面，重用缓冲免 536MB 倍增链）
    let mut tb = std::fs::read("映像件1").unwrap();
    for k in 2..=9 {
        tb.extend(std::fs::read(format!("映像件{k}")).unwrap());
    }
    std::fs::remove_file("映像件1").unwrap();
    for k in 2..=9 {
        std::fs::remove_file(format!("映像件{k}")).unwrap();
    }
    let hb = std::fs::read(&host_elf).unwrap();
    assert_eq!(hb.len(), tb.len(), "{} 映像长度不一致", src);
    assert_eq!(hb, tb, "{} 映像逐字节不一致", src);
}

/// 白名单题库镜像：D096 库相对路径以源文件目录为基准（同目录环，永远第一）。
/// 本套件按「两轮环境」不带 `TANSNOW_LIB`；Q058（D389 入白名单）含 `库 契 = 【库/契约.tsnow】`，
/// 程序物化在 `build/bootstrap/` 时同目录环须能看到 `库/`。故把仓根 `库/*.tsnow` 镜像到
/// `build/bootstrap/库/`——不改测试进程环境，也不依赖 `TANSNOW_LIB`。
/// 进程内仅镜像一次（OnceLock：4 个白名单闸并行也不竞写）；每次镜像清掉过期副本。
fn stage_case_libs() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let dst = std::path::Path::new("build/bootstrap/库");
        std::fs::create_dir_all(dst).expect("建 build/bootstrap/库");
        let mut want = std::collections::BTreeSet::new();
        for e in std::fs::read_dir(root.join("库")).expect("库/ 在册") {
            let p = e.expect("列库").path();
            if p.extension().is_some_and(|x| x == "tsnow") {
                let name = p
                    .file_name()
                    .expect("库件文件名")
                    .to_string_lossy()
                    .into_owned();
                std::fs::copy(&p, dst.join(&name)).expect("复制库件到 build/bootstrap/库");
                want.insert(name);
            }
        }
        assert!(!want.is_empty(), "库/ 无 .tsnow——不可建空白名单题库镜像");
        for e in std::fs::read_dir(dst).expect("列库镜像") {
            let p = e.expect("列库镜像").path();
            if p.extension().is_some_and(|x| x == "tsnow") {
                let name = p
                    .file_name()
                    .expect("库镜像文件名")
                    .to_string_lossy()
                    .into_owned();
                if !want.contains(&name) {
                    std::fs::remove_file(&p).expect("清过期库镜像");
                }
            }
        }
    });
}

#[test]
fn bootstrap_native_image_twin() {
    // 片2.tsnow＝单 Reg BuildStr（发明快路除险钉）；片3码.tsnow＝TryPush abs 槽
    // 零化契约钉；空程序＝基线
    let src = "build/bootstrap/img_empty.tsnow";
    std::fs::write(src, "").unwrap();
    assert_image_twin(src);
    assert_image_twin("自举/测设/片0a.tsnow");
    assert_image_twin("自举/测设/片2.tsnow");
    assert_image_twin("自举/测设/片2码.tsnow");
    assert_image_twin("自举/测设/片3码.tsnow");
    assert_image_twin("自举/测设/片4码.tsnow");
    assert_image_twin("自举/测设/片5码.tsnow");
    assert_image_twin("自举/测设/片6码.tsnow");
    assert_image_twin("自举/测设/片7码.tsnow");
    assert_image_twin("自举/测设/片8码.tsnow");
    assert_image_twin("自举/测设/片9码.tsnow");
    assert_image_twin("自举/测设/片10码.tsnow");
    assert_image_twin("自举/测设/片11码.tsnow"); // D393–D395：负指数乘方/浮点整除/真除的镜像臂
    assert_image_twin("自举/词法器.tsnow");
}

/// S5-7 总验收全量围栏：白名单 120 题＋三自举源**映像**逐字节（host --native vs
/// 「昙雪」--映像 全链）。跑法：`cargo test --release --test phase5_bootstrap
/// bootstrap_native_image_whitelist -- --ignored`。
/// 并行注记：--映像 产固定件名 映像件1/2（cwd）——本测试与
/// bootstrap_native_image_twin 不得同时跑（`--ignored` 互斥运行天然满足；
/// 勿用 `--include-ignored` 并跑两映像围栏）。
#[test]
#[ignore = "S5-7 总验收全量围栏（120 题＋三自举源，每语料 6 子进程）：手动跑"]
fn bootstrap_native_image_whitelist() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    stage_case_libs();
    let cases = common::extract_cases();
    let mut n = 0;
    for c in &cases {
        if !common::WHITELIST.contains(&c.id.as_str())
            || common::BOOTSTRAP_DEFER.contains(&c.id.as_str())
        {
            continue;
        }
        let path = format!("build/bootstrap/icase_{}.tsnow", c.id);
        std::fs::write(&path, &c.program).unwrap();
        assert_image_twin(&path);
        n += 1;
    }
    let want = common::WHITELIST.len() - common::BOOTSTRAP_DEFER.len();
    assert_eq!(n, want, "白名单减暂缓题数应为 {}，实得 {}", want, n);
    assert_image_twin("自举/词法器.tsnow");
    assert_image_twin("自举/解析器.tsnow");
    assert_image_twin("自举/编译器.tsnow");
}

#[test]
fn bootstrap_code_twin_slice0() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let src = "build/bootstrap/cgen_empty.tsnow";
    std::fs::write(src, "").unwrap();
    assert_code_twin(src);
    // 片 1（2026-10-30）：数据移动全家（Line/LoadConst 三臂含 BIG/Load* family/
    // Store*/DefGlobal 带名护栏/LoadBuiltin/Ret/PrintTop/BuildStr 单 Lit 与多段）
    assert_code_twin("自举/测设/片0a.tsnow");
    assert_code_twin("自举/测设/片2码.tsnow");
    // 片 3（2026-10-30 收官）：控制流全族＋参数分派＋缺省块就地重发射
    // （含 ErrLoad 建 StrObj 的 15 条发射——中断补丁按实测序列落库）
    assert_code_twin("自举/测设/片3码.tsnow");
    // 片 4（2026-10-30 收官）：调用与容器（Call/rt_call、BuildArr/BuildDict、
    // IndexGet/IndexSet、Closure 捕获描述符——含 upval 透传与 nups 预扫帧）
    assert_code_twin("自举/测设/片4码.tsnow");
    // 片 5（2026-11-14 D202）：自拼热延伸（FuseBin grow 旗 dump 后缀＋HotReset
    // 指令＋清洁体闸正/负形——grow 路径的 IR 对拍钉）
    assert_code_twin("自举/测设/片5码.tsnow");
    // 片 6（2026-11-14 D205）：交错形片段化全形（追加/连接 改写＋四类负形共存）
    assert_code_twin("自举/测设/片6码.tsnow");
    // 片 7（2026-11-17 D227）：只读内置白名单闸形状（正三形＋存位/恒等返回负形）
    assert_code_twin("自举/测设/片7码.tsnow");
    // 片 8（2026-11-17 D229）：位运算符号族形状（五记号＋层级混排＋语义恒等对照）
    assert_code_twin("自举/测设/片8码.tsnow");
    // 片 9（2026-11-17 D230）：复合赋值位族形状（四记号＋下标复合＋超域 die 面）
    assert_code_twin("自举/测设/片9码.tsnow");
    assert_code_twin("自举/测设/片10码.tsnow");
    assert_code_twin("自举/测设/片11码.tsnow"); // D393–D395：运行时新例程的产码孪生
}
/// 白名单 120 题全量 AST 对拍（S5-4 协议 v2 的真实语料验收）：
/// 题集程序含各种字面量，是「括号转义/行号前缀」两改动最广的回归面——
/// 白名单 120 题全量 AST 对拍（S5-4 协议 v2 的真实语料验收）：
/// 跑法：`cargo test --release --test phase5_bootstrap -- --ignored`（实测
/// release ≈4.4s：120 题 × 3 次子进程——不进默认套件，协议改动与 S5-4 收官时手动跑）。
#[test]
#[ignore = "全量语料围栏（120 题×3 子进程，release 实测 ≈4.4s）：协议改动/S5-4 收官时手动跑"]
fn bootstrap_parser_twin_whitelist() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    stage_case_libs();
    let cases = common::extract_cases();
    let mut n = 0;
    for c in &cases {
        if !common::WHITELIST.contains(&c.id.as_str())
            || common::BOOTSTRAP_DEFER.contains(&c.id.as_str())
        {
            continue;
        }
        let path = format!("build/bootstrap/case_{}.tsnow", c.id);
        std::fs::write(&path, &c.program).unwrap();
        assert_parser_twin(&path);
        n += 1;
    }
    let want = common::WHITELIST.len() - common::BOOTSTRAP_DEFER.len();
    assert_eq!(n, want, "白名单减暂缓题数应为 {}，实得 {}", want, n);
}

/// S5-4 总验收（片 4，2026-10-30）：白名单 120 题＋三自举源全链（词法器→token→解析器→
/// AST→「昙雪」编译器→dump）与 Rust `--dump` 逐字节——S5-4 的完整语料验收，fixpoint 的
/// Ins 层预演。跑法：`cargo test --release --test phase5_bootstrap -- --ignored`。
#[test]
#[ignore = "S5-4 总验收全量围栏（120 题＋三自举源，每语料 3 子进程）：片 4 收官时手动跑"]
fn bootstrap_compiler_twin_whitelist() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    stage_case_libs();
    let cases = common::extract_cases();
    let mut n = 0;
    for c in &cases {
        if !common::WHITELIST.contains(&c.id.as_str())
            || common::BOOTSTRAP_DEFER.contains(&c.id.as_str())
        {
            continue;
        }
        let path = format!("build/bootstrap/wcase_{}.tsnow", c.id);
        std::fs::write(&path, &c.program).unwrap();
        assert_compiler_twin(&path);
        n += 1;
    }
    let want = common::WHITELIST.len() - common::BOOTSTRAP_DEFER.len();
    assert_eq!(n, want, "白名单减暂缓题数应为 {}，实得 {}", want, n);
    assert_compiler_twin("自举/词法器.tsnow");
    assert_compiler_twin("自举/解析器.tsnow");
    assert_compiler_twin("自举/编译器.tsnow");
}

/// S5-5 总验收（片 5，2026-10-30）：白名单 120 题＋三自举源**产码**全链
/// （词法器→token→解析器→AST→编译器→dump→cgen.tsnow→产码文本）与 Rust `--code`
/// 逐字节。跑法：`cargo test --release --test phase5_bootstrap bootstrap_code_twin_whitelist -- --ignored`。
#[test]
#[ignore = "S5-5 总验收全量围栏（120 题＋三自举源，每语料 5 子进程）：片 5 收官时手动跑"]
fn bootstrap_code_twin_whitelist() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    stage_case_libs();
    let cases = common::extract_cases();
    let mut n = 0;
    for c in &cases {
        if !common::WHITELIST.contains(&c.id.as_str())
            || common::BOOTSTRAP_DEFER.contains(&c.id.as_str())
        {
            continue;
        }
        let path = format!("build/bootstrap/ccase_{}.tsnow", c.id);
        std::fs::write(&path, &c.program).unwrap();
        assert_code_twin(&path);
        n += 1;
    }
    let want = common::WHITELIST.len() - common::BOOTSTRAP_DEFER.len();
    assert_eq!(n, want, "白名单减暂缓题数应为 {}，实得 {}", want, n);
    assert_code_twin("自举/词法器.tsnow");
    assert_code_twin("自举/解析器.tsnow");
    assert_code_twin("自举/编译器.tsnow");
}

/// D176/D177 新内置产码 twin：写错流＋文件系统四件＋列目录/判在的
/// `cgen.tsnow` 镜像臂常驻字节级围栏——白名单 120 题不含这些内置，镜像臂
/// 此前只有当批一次性手工探针（D170/D175）；D176 起按「新内置入表＝同步立
/// 自举链围栏」房规常驻（D108「新章入白名单必立原生围栏」的镜像条款；
/// 端到端执行面另见 phase5_retire::retire_new_builtin_recipe——twin 绿 ≠
/// 语义对，两哨互补）。D177 随批扩语料（语料须跟随能力面——D176 房规）。
#[test]
fn bootstrap_code_twin_new_builtins() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let src = concat!(
        "写错流(【镜像臂探针\\n】)\n",
        "建目录(【d】)\n",
        "写文件(【d/f.txt】, 【内容\\n】)\n",
        "改名(【d/f.txt】, 【d/g.txt】)\n",
        "文本：读文件(【d/g.txt】)\n",
        "删文件(【d/g.txt】)\n",
        "尝试 { 删文件(【d/g.txt】) } 接住 (e, 码) { 文本：码 }\n",
        "删目录(【d】)\n",
        "建目录(【d2】)\n",
        "写文件(【d2/b.txt】, 【1】)\n",
        "写文件(【d2/a.txt】, 【2】)\n",
        "文本：列目录(【d2】)\n",
        "文本：判在(【d2/a.txt】)\n",
        "文本：判在(【d2/无】)\n",
        "尝试 { 列目录(【d2/a.txt】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 判在(1) } 接住 (e, 码) { 文本：码 }\n",
        "文本：是目录(【d2】)\n",
        "文本：是文件(【d2/a.txt】)\n",
        "文本：是目录(【d2/a.txt】)\n",
        "文本：是文件(【d2/无】)\n",
        "尝试 { 是文件(1) } 接住 (e, 码) { 文本：码 }\n",
        "文本：是链接(【d2/a.txt】)\n",
        "文本：文件大小(【d2/a.txt】)\n",
        "尝试 { 读链接(【d2/a.txt】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 文件大小(【d2/无】) } 接住 (e, 码) { 文本：码 }\n",
        "文本：修改时间(【d2/a.txt】) > 0\n",
        "尝试 { 修改时间(【d2/无】) } 接住 (e, 码) { 文本：码 }\n",
        "删目录(【d2】)\n",
        "建目录(【d3】)\n",
        "写文件(【d3/x.txt】, 【X】)\n",
        "改目录(【d3】)\n",
        "文本：读文件(【x.txt】)\n",
        "改目录(【..】)\n",
        "尝试 { 改目录(【d3/x.txt】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 改目录(【d3/无】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 改目录(1) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 改目录() } 接住 (e, 码) { 文本：码 }\n",
        "建目录(【d4】)\n",
        "写文件(【d4/p.txt】, 【x】)\n",
        "文本：可读(【d4/p.txt】)\n",
        "文本：可写(【d4/p.txt】)\n",
        "文本：可执行(【d4/p.txt】)\n",
        "文本：可读(【d4】)\n",
        "文本：可执行(【d4】)\n",
        "文本：可读(【d4无】)\n",
        "文本：可写(【d4无】)\n",
        "文本：可执行(【d4无】)\n",
        "尝试 { 可读(1) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 可写() } 接住 (e, 码) { 文本：码 }\n",
        "删文件(【d4/p.txt】)\n",
        "删目录(【d4】)\n",
        // D196 进程面（第 67 对）：只编译不执行——覆盖分派链节与 bu_run 全臂产码
        "名 rr = 运行(【/bin/true】, [])\n",
        "文本：rr【0】\n",
        "文本：rr【1】\n",
        "尝试 { 运行(1, []) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【a】, 1) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【a】, [1]) } 接住 (e, 码) { 文本：码 }\n",
        // D201 运行选项：3/4 参调用产码（编译期仅 shape——执行面归 retire/real）
        "名 rr2 = 运行(【/bin/true】, [], [[【D201A】, 【新】]])\n",
        "名 rr3 = 运行(【/bin/true】, [], 空, 【d】)\n",
        "尝试 { 运行(【a】, [], 7) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【a】, [], 空, 7) } 接住 (e, 码) { 文本：码 }\n",
        // 之二十一：5 参调用产码（输入面——纯 shape，执行面归 native/a64/tiku）
        "名 rr4 = 运行(【/bin/true】, [], 空, 空, 【甲】)\n",
        "尝试 { 运行(【a】, [], 空, 空, 7) } 接住 (e, 码) { 文本：码 }\n",
        "文本：【完】\n",
    );
    let path = "build/bootstrap/d176新内置.tsnow";
    std::fs::write(path, src).unwrap();
    assert_code_twin(path);
}

/// D070 块内函数名预扫：Rust dump == 「昙雪」编译器 dump（VM/树同判）——
/// 块入口预扫改变局部编号，两端必须同序（否则 twin 立现）。
#[test]
fn bootstrap_block_fn_hoist_twin() {
    // assert_compiler_twin 以「路径」派生临时文件名——夹具先落盘（片0fwd2 同法）
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases = [
        ("块函数互递归.tsnow", "如果 真 {\n  函数 a(n) { 结果 b(n) }\n  函数 b(n) { 结果 n + 1 }\n  文本：a(41)\n}\n"),
        ("块函数混排.tsnow", "如果 真 {\n  名 a = 7\n  函数 f(x) { 结果 x + a }\n  文本：f(1)\n}\n"),
        ("块函数自递归.tsnow", "如果 真 {\n  函数 f(n) { 如果 n <= 1 { 结果 1 } 否则 { 结果 n * f(n - 1) } }\n  文本：f(5)\n}\n"),
    ];
    for (name, src) in cases {
        let path = format!("build/bootstrap/{}", name);
        std::fs::write(&path, src).unwrap();
        assert_compiler_twin(&path);
    }
}

/// D092（D070 补完）：函数体即块——体内 函数定 预扫改变槽序，
/// 「Rust dump == 「昙雪」编译器 dump」必须同样同序（曾三端两派漏网）。
#[test]
fn bootstrap_fn_body_hoist_twin() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases = [
        ("体函数后向.tsnow", "函数 f() {\n  函数 g() {\n    文本：【g调h】\n    h()\n  }\n  函数 h() {\n    文本：【h内】\n  }\n  g()\n}\nf()\n"),
        ("体函数混排.tsnow", "函数 外(n) {\n  函数 a(x) { 结果 b(x) }\n  函数 b(x) { 结果 x + 1 }\n  结果 a(n)\n}\n文本：外(41)\n"),
        ("体函数嵌套.tsnow", "函数 外(n) {\n  函数 内(x) {\n    函数 深(y) { 结果 y * 2 }\n    结果 深(x) + 1\n  }\n  结果 内(n)\n}\n文本：外(10)\n"),
    ];
    for (name, src) in cases {
        let path = format!("build/bootstrap/{}", name);
        std::fs::write(&path, src).unwrap();
        assert_compiler_twin(&path);
    }
}

/// D095：语句嵌套护栏 256——护栏内自由区（256 层顶格）双端 dump 逐字节；
/// 宿主 parser 与「昙雪」解析器 同位同限（块体递归唯一入口）。
#[test]
fn bootstrap_stmt_depth_twin() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let mut s = String::from("名 计 = 0\n");
    for _ in 0..256 {
        s.push_str("如果 真 {\n");
    }
    s.push_str("  计 += 1\n");
    for _ in 0..256 {
        s.push_str("}\n");
    }
    s.push_str("文本：计\n");
    let path = "build/bootstrap/嵌套256.tsnow";
    std::fs::write(path, s).unwrap();
    assert_compiler_twin(path);
}

/// D096：库（mod）词法期内联——模块 token 拼接于内联点，双端逐字节
/// （基本内联／重复导入去重／嵌套库三案；循环导入 die 案在 regressions）
#[test]
fn d096_lib_inline_twin() {
    assert_lexer_twin("自举/测设/库/主.tsnow");
    assert_lexer_twin("自举/测设/库/重.tsnow");
    assert_lexer_twin("自举/测设/库/嵌.tsnow");
}

/// D097：命名空间（库 名 = 【路径】）——词法期 IIFE 展开、成员点脱糖，
/// 三案 tokens 双端逐字节（基本访问／别名共享实例／含成员点的调用）
#[test]
fn d097_lib_namespace_twin() {
    assert_lexer_twin("自举/测设/库/命名.tsnow");
    assert_lexer_twin("自举/测设/库/别名.tsnow");
    assert_lexer_twin("自举/测设/库/私有.tsnow");
}

/// D072 S5-2b：NFC 归一双端 twin——分解形/预组合形/单例/Hangul/印度两合元音，
/// 每案「Rust token 流 == 「昙雪」词法器 VM/树双后端 token 流」逐字节。
#[test]
fn d072_nfc_twin_fixtures() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let cases: &[(&str, String)] = &[
        (
            "nfc_预组合.tsnow",
            "名 caf\u{00E9} = 1\n文本：caf\u{00E9}\n".into(),
        ),
        (
            "nfc_分解形.tsnow",
            "名 caf\u{0065}\u{0301} = 1\n文本：caf\u{0065}\u{0301}\n".into(),
        ),
        ("nfc_单例.tsnow", "名 \u{FA10} = 1\n文本：\u{FA10}\n".into()),
        (
            "nfc_挂音.tsnow",
            "名 \u{AC01} = 1\n名 \u{1100}\u{1161}\u{11A8} = 2\n文本：\u{AC01}\n".into(),
        ),
        (
            "nfc_两合元音.tsnow",
            "名 \u{0B15}\u{0B47}\u{0B3E} = 1\n文本：\u{0B15}\u{0B47}\u{0B3E}\n".into(),
        ),
        (
            "nfc_重排.tsnow",
            "名 a\u{0323}\u{0301} = 1\n文本：a\u{0323}\u{0301}\n".into(),
        ),
    ];
    for (name, src) in cases {
        let path = format!("build/bootstrap/{}", name);
        std::fs::write(&path, src).unwrap();
        assert_lexer_twin(&path);
    }
}

/// R 弧：自举解析器 `record` 声明、短构造糖 `点{…}`、字段选择器 `点.x`、记录模式
/// 与宿主 `parse_with(direct=true)` AST 逐字节同（VM/树双后端）。
#[test]
fn bootstrap_parser_records() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/记录直降.tsnow";
    let src = r#"record 点 {
  x,
  y
}
record 方 { 边, 高 }

name p = 点{ x: 3, y: 4 }
text: 点.x(p) + 点.y(p)
text: p
name q = 点{ y: 7, x: 8 }
text: 点.x(q) + 点.y(q)
name 取y = 点.y
text: 取y(q)
match (p) {
  点{ y: name b, x: name a } then { text: a * 10 + b }
  else { text: 0 }
}
text: match (q) {
  点{ x: name a, y: name b } then { result a + b }
  else { result 0 }
}
name r = 方{ 高: 2, 边: 5 }
text: 方.边(r)
name p2 = 点{ with p, y: 9 }
text: p2
text: 点.x(p2) + 点.y(p2)
name p3 = 点{ with p }
text: p3
name p4 = 点{ with p, y: 9, x: 1 }
text: p4
fn 钉(序, 标, 值) {
  push(序, 标)
  result 值
}
name 序 = []
name p5 = 点{ with 钉(序, 【基】, p), y: 钉(序, 【改y】, 8), x: 钉(序, 【改x】, 6) }
text: 序
text: p5
try {
  name 坏 = 方{ with p, 边: 1 }
  text: 坏
} catch (e) {
  text: 【捕获】
}
"#;
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/记录直降.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

/// BT 弧：自举解析器英文软关键字孪生（`type/match/then/exhaustive/view/as/rest/open`）
/// 与宿主 `parse_with(direct=true)` AST 逐字节同（VM/树双后端）。
#[test]
fn bootstrap_parser_english_twin() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/英文软词孪生.tsnow";
    let src = r#"type 形 {
  圆(半径)
  | 方(边, 高)
  | 点
}

fn 头(v) {
  result [true, v]
}

fn 判(v) {
  match (v) {
    形.圆(name r) then { result r }
    形.方{边: name a, 高: name b} then { result a + b }
    形.点() then { result 0 }
  }
}

fn 抽(v) {
  match (v) {
    [name a, rest name r, name z] then { result [a, r, z] }
    1 or 2 then { result 11 }
    1 open to 5 then { result 12 }
    3 to 9 open then { result 13 }
    5 open to 8 open then { result 14 }
    {【k】: name x} and x > 0 then { result x }
    [1, 2] as name all then { result all }
    view 头(name y) then { result y }
    else { result -1 }
  }
}

fn 穷(v) {
  match (v) exhaustive 形 {
    形.圆(_) then { result 1 }
    形.方(_, _) then { result 2 }
    形.点() then { result 3 }
  }
}

name 值 = match (7) {
  7 then { result 70 }
  else { result 0 }
}

text: 判([【形·圆】, 3])
text: 值
"#;
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/英文软词孪生.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}

#[test]
fn d072_nfc_hangul_exhaustive() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    for chunk in 0usize..3 {
        let mut src = String::new();
        for n in (chunk * 4096)..((chunk + 1) * 4096).min(11172) {
            src.push(char::from_u32(0xAC00 + n as u32).unwrap());
            src.push('\n');
            src.push(char::from_u32(0x1100 + (n / 588) as u32).unwrap());
            src.push(char::from_u32(0x1161 + ((n % 588) / 28) as u32).unwrap());
            if n % 28 != 0 {
                src.push(char::from_u32(0x11A7 + (n % 28) as u32).unwrap());
            }
            src.push('\n');
        }
        let path = format!("build/bootstrap/nfc_hangul_{}.tsnow", chunk);
        std::fs::write(&path, src).unwrap();
        assert_lexer_twin(&path);
    }
}

/// D072 S5-2b：X03 同形字警告双端同形——链（词法器.tsnow）与宿主 CLI 的 stderr
/// 警告逐字（「警告：<文>（第 N 行）」，D068 通道两端统一格式）。
#[test]
fn d072_x03_warning_parity() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    std::fs::write("build/bootstrap/西里尔.tsnow", "名 а = 7\n文本：а\n").unwrap();
    let out = run_cli("自举/词法器.tsnow", &[], "build/bootstrap/西里尔.tsnow");
    let want = "警告：标识符疑似易混淆文字（形似拉丁字母）（第 1 行）\n警告：标识符疑似易混淆文字（形似拉丁字母）（第 2 行）\n";
    assert_eq!(out.1, Some(0), "链退出码（stderr: {}）", out.2);
    assert_eq!(out.2, want, "链 stderr 不一致");
    let o = output_of(
        std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("build/bootstrap/西里尔.tsnow"),
    );
    assert_eq!(o.status.code(), Some(0), "宿主退出码");
    assert_eq!(
        String::from_utf8_lossy(&o.stderr),
        want,
        "宿主 stderr 不一致"
    );
}
/// D091：槽内转义花括号与空若块——宿主/自举 AST、dump、映像三面同判。
/// 旧缺陷：拆牌把 `\{` 当深度导致槽内空格不再分牌；空若臂被合成 `[空节,0]`
/// 当语句编译（唯一自举链拒绝合法程序）。
#[test]
fn d091_slot_escape_and_empty_if_chain() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let slot = "build/bootstrap/d091_slot.tsnow";
    std::fs::write(slot, "文本：【{【\\{】 + 【x】}】\n").unwrap();
    assert_parser_twin(slot);
    assert_compiler_twin(slot);
    assert_image_twin(slot);
    let empty = "build/bootstrap/d091_empty_if.tsnow";
    std::fs::write(empty, "如果 真 {}\n文本：【ok】\n").unwrap();
    assert_parser_twin(empty);
    assert_compiler_twin(empty);
    assert_image_twin(empty);
}

/// D074：嵌套护栏链侧同形——514 层拒绝（核心文逐字）、510 层 AST 与宿主逐字节。
#[test]
fn d074_nesting_guards_chain() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    // 表达式：514 层 → 链解析干净停
    std::fs::write(
        "build/bootstrap/嵌套_表达式超.tsnow",
        format!("名 a = {}1{}\n", "(".repeat(514), ")".repeat(514)),
    )
    .unwrap();
    let out = run_cli(
        "自举/词法器.tsnow",
        &[],
        "build/bootstrap/嵌套_表达式超.tsnow",
    );
    assert_eq!(out.1, Some(0), "词法应过：{}", out.2);
    std::fs::write("build/bootstrap/嵌套_表达式超.tok", &out.0).unwrap();
    let ast = run_cli(
        "自举/解析器.tsnow",
        &[],
        "build/bootstrap/嵌套_表达式超.tok",
    );
    assert_eq!(ast.1, Some(1), "链解析应显式停");
    assert!(
        ast.2.contains("表达式嵌套过深（护栏 512）"),
        "链 stderr 实得 {}",
        ast.2
    );
    // 表达式：510 层 → 双端 AST 逐字节
    std::fs::write(
        "build/bootstrap/嵌套_表达式内.tsnow",
        format!("名 a = {}1{}\n", "(".repeat(510), ")".repeat(510)),
    )
    .unwrap();
    let out2 = run_cli(
        "自举/词法器.tsnow",
        &[],
        "build/bootstrap/嵌套_表达式内.tsnow",
    );
    assert_eq!(out2.1, Some(0));
    std::fs::write("build/bootstrap/嵌套_表达式内.tok", &out2.0).unwrap();
    let ast2 = run_cli(
        "自举/解析器.tsnow",
        &[],
        "build/bootstrap/嵌套_表达式内.tok",
    );
    assert_eq!(ast2.1, Some(0), "{}", ast2.2);
    // D087：510 层深嵌套在 debug 构建下会击穿测试线程默认栈——与大栈线程同法
    let want = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            let src = format!("名 a = {}1{}\n", "(".repeat(510), ")".repeat(510));
            let lexed = lexer::lex(&src).unwrap();
            let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
            let mut want = String::new();
            for l in parser::ast_lines(&stmts) {
                want.push_str(&l);
                want.push('\n');
            }
            want
        })
        .expect("大栈线程")
        .join()
        .expect("深嵌套解析");
    assert_eq!(ast2.0, want, "510 层 AST 链 != 宿主");
    // 槽：514 层 → 链词法器干净停
    std::fs::write(
        "build/bootstrap/嵌套_槽超.tsnow",
        format!("文本：{}1{}\n", "【{".repeat(514), "}】".repeat(514)),
    )
    .unwrap();
    let out3 = run_cli("自举/词法器.tsnow", &[], "build/bootstrap/嵌套_槽超.tsnow");
    assert_eq!(out3.1, Some(1), "链词法应显式停：{}", out3.2);
    assert!(
        out3.2.contains("槽嵌套过深（护栏 512）"),
        "链 stderr 实得 {}",
        out3.2
    );
}

/// D250 幕三·a：A64 编码器镜像对拍——链侧（自举/cgen.tsnow 两模式）与宿主
/// 单源（encode_a64.rs＋Asm＋build_a64，黄金＝tests/common.rs）全形逐字对拍
/// ＋探针产形逐字节对拍（VM 路线跨平台直跑；方向＝Rust 单源→cgen.tsnow 镜像，
/// S5-7 cgen 复刻先例同向）
#[test]
fn bootstrap_a64_encoder_mirror() {
    std::fs::create_dir_all("build/a64probe").unwrap();
    // ① 码表：31 行全形逐字
    // 宿主 CLI 约定＝程序名后跟程序实参（旗标前导面归宿主——D250 探障）
    let vm_out = output_of(
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(["自举/cgen.tsnow", "--a64码表", "build/a64probe/码表.txt"]),
    );
    let vm = (String::new(), vm_out.status.code(), String::new());
    assert_eq!(vm.1, Some(0), "码表退出码（stderr: {}）", vm.2);
    let got = std::fs::read_to_string("build/a64probe/码表.txt").unwrap();
    let got_lines: Vec<String> = got
        .lines()
        .map(|l| l.trim_end_matches(char::from_u32(13).unwrap()).to_string())
        .collect();
    assert_eq!(
        got_lines,
        common::a64_codetable_golden(),
        "A64 编码器全形对拍漂移"
    );
    // ② 探针：产形逐字节（16K 页对齐双段映像）
    let vm_out = output_of(
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(["自举/cgen.tsnow", "--a64探针", "build/a64probe/探针.elf"]),
    );
    let vm = (String::new(), vm_out.status.code(), String::new());
    assert_eq!(vm.1, Some(0), "探针退出码（stderr: {}）", vm.2);
    let got = std::fs::read("build/a64probe/探针.elf").unwrap();
    assert_eq!(
        got,
        common::a64_probe_golden(),
        "A64 探针产形逐字节对拍漂移"
    );
}

/// D252 幕三·b：A64 rt 例程镜像——--a64运行时 产形逐字节 vs 宿主 emit_tabs＋
/// 探针＋build_a64 黄金（common::a64_rt_golden）。VM 路线跨平台直跑（D250 编码器
/// 镜像同构——种子链等价由 自检 fixpoint 保证）；面＝55 例程＋234 静态串＋探针。
#[test]
fn bootstrap_a64_rt_mirror() {
    std::fs::create_dir_all("build/a64probe").unwrap();
    let vm_out = output_of(
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(["自举/cgen.tsnow", "--a64运行时", "build/a64probe/运行时.elf"]),
    );
    assert_eq!(
        vm_out.status.code(),
        Some(0),
        "运行时模式退出码（stderr: {}）",
        String::from_utf8_lossy(&vm_out.stderr)
    );
    let got = std::fs::read("build/a64probe/运行时.elf").unwrap();
    let golden = common::a64_rt_golden();
    std::fs::write("build/a64probe/运行时.golden.elf", &golden).unwrap();
    if got != golden {
        // 首差报告（d257_sel_mirror_parity 同律——漂移字偏移＋前后文 8 字节）
        let n = got.len().min(golden.len());
        let mut first = None;
        for i in 0..n {
            if got[i] != golden[i] {
                first = Some(i);
                break;
            }
        }
        let i = match first {
            Some(i) => i,
            None => n, // 长度差——尾部越界处
        };
        let lo = i.saturating_sub(8);
        let hi_g = (i + 8).min(got.len());
        let hi_w = (i + 8).min(golden.len());
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02X}")).collect::<String>();
        panic!(
            "A64 rt 例程镜像产形逐字节对拍漂移：首差字节 {i}（got {} B vs golden {} B）\n镜像 [{}..{}]: {}\n黄金 [{}..{}]: {}",
            got.len(),
            golden.len(),
            lo,
            hi_g,
            hex(&got[lo..hi_g]),
            lo,
            hi_w,
            hex(&golden[lo..hi_w])
        );
    }
}

/// P 弧：自举解析器管道 `|>`——与宿主 `parse_with(direct=true)` AST 逐字节同（VM/树双后端）。
#[test]
fn bootstrap_parser_pipe() {
    std::fs::create_dir_all("build/bootstrap").unwrap();
    let path = "build/bootstrap/管道.tsnow";
    let src = r#"record 点 { x, y }
name p = 点{ x: 3, y: 4 }
fn 双(x) { result x * 2 }
fn 加(a, b) { result a + b }
name q = 5
text: 3 |> 双
text: 5 |> 加(3)
text: q |> 双 |> 加(4)
text: 5 |> 加(3) + 1
text: 1 + 2 |> 双
text: p |> 点.x
text: 点{ with p, y: 9 } |> 点.y
"#;
    std::fs::write(path, src).unwrap();
    let lexed = lexer::lex_in(src, path).unwrap();
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let want = parser::ast_lines(&stmts);
    let toks = run_cli("自举/词法器.tsnow", &[], path);
    assert_eq!(toks.1, Some(0), "{} 词法段退出码（stderr: {}）", path, toks.2);
    let tok_path = "build/bootstrap/管道.tok";
    std::fs::write(tok_path, &toks.0).unwrap();
    let ast = run_cli("自举/解析器.tsnow", &[], tok_path);
    assert_eq!(ast.1, Some(0), "{} 解析段退出码（stderr: {}）", path, ast.2);
    assert_eq!(split_dump(&ast.0), want, "{} 自举解析器 AST 不一致", path);
    let tree = run_cli("自举/解析器.tsnow", &["--tree"], tok_path);
    assert_eq!(tree.1, Some(0), "{} 树后端退出码（stderr: {}）", path, tree.2);
    assert_eq!(split_dump(&tree.0), want, "{} 树后端 AST 不一致", path);
}
