use std::io::{self, BufRead, Write};
use tansnow::contracts;
use tansnow::{interp::Interp, lexer, lint, parser, token::Tok};

/// 源文件读取唯一出口（D030 源文件卫生）：检测到 GBK 等非 UTF-8 → 中文诊断
/// 「文件不是 UTF-8，请转存 UTF-8 后重试」（曾直透 std 英文 io 错误——七处入口同违诺）。
/// 读出即剥文件头 BOM（`lexer::strip_bom` 单源）：词法器计列的基准文本与 CLI 手里的
/// `src` 由此同一——caret、`--修复` 跨度、`--doc` 抽取都按这份文本回套列号。要把
/// 源码原样写回的出口（`--修复`）按 `file_has_bom` 把 BOM 补回。
fn read_src(path: &str) -> String {
    match std::fs::read(path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => lexer::strip_bom(&s).to_string(),
            Err(_) => {
                eprintln!("文件不是 UTF-8，请转存 UTF-8 后重试");
                std::process::exit(1);
            }
        },
        Err(_) => {
            // D092（D030 补完）：Err 分支同样固定中文——曾透 OS 原文
            // （Windows「系统找不到指定的文件。 (os error 2)」/Linux 英文，
            // 违反 D030「七处入口同违诺」的立法意图与 D081「不带 OS 原因」精神）
            eprintln!("读取文件失败：{}", path);
            std::process::exit(1);
        }
    }
}

/// 文件头 UTF-8 BOM 探测（只看头三字节；D30 只认文件头一个）。
fn file_has_bom(path: &str) -> bool {
    std::fs::read(path)
        .map(|b| b.starts_with(&[0xEF, 0xBB, 0xBF]))
        .unwrap_or(false)
}

fn main() {
    // D073：全程序进大栈线程——树后端/词法槽递归/REPL 的深嵌套须能活到护栏值
    tansnow::interp::with_big_stack(real_main);
}

/// D182：缺源文件＝用法错——**统一出口**（exit 1；D091 立法「缺源报用法」同口径）。
///
/// 曾两处破口：`--doc` 在守卫之前取 `file_args[0]` → panic（exit 101，非中文诊断）；
/// `--check` 漏于用法错守卫 → 缺源时静默进 REPL（exit 0——CI/编辑器面「静默成功」
/// 比报错更危险）。通用惯例（argparse/cobra/clap）用法错用 exit 2，本项目 D091 已
/// 立法 exit 1（记录于台账 D091/D114），故沿用 1 以免引入无关的行为变更。
fn usage_error(flags: &str) -> ! {
    eprintln!("用法：tansnow {} <文件.tsnow>（需要源文件）", flags);
    std::process::exit(1);
}

/// 词法入口：读源＋词法（可选打印告警）；失败即以中文诊断退出。
fn lex_or_exit(path: &str, show_warnings: bool) -> (String, lexer::Lexed) {
    let src = read_src(path);
    let lexed = match lexer::lex_in(&src, path) {
        Ok(l) => l,
        Err(d) => {
            eprintln!("{}", d.render(&src));
            std::process::exit(1);
        }
    };
    if show_warnings {
        for (line, msg) in &lexed.warns {
            eprintln!("警告：{}（第 {} 行）", msg, line);
        }
    }
    (src, lexed)
}

/// 解析入口：词法产物 → AST；失败即渲染诊断并退出。
fn parse_or_exit(src: &str, lexed: &lexer::Lexed) -> Vec<tansnow::ast::Stmt> {
    match parser::parse(&lexed.toks, &lexed.lines, &lexed.cols) {
        Ok(s) => s,
        Err(d) => {
            eprintln!("{}", d.render(src));
            std::process::exit(1);
        }
    }
}

/// `.tansnowlint` `契约` 自动装载（2026-12-23）：仅当未显式 `--契`／`--契表` 钉住时
/// 按目标源文件发现最近配置。声明了契约则装载注入；未声明或配置本身无效时置空
/// （配置无效由 `load_lint_cfg` 按各入口原有先后次序报错，避免抢占语法错呈现）。
/// 契约文件本身装载失败属显式配置错误——报错 exit 1，不静默空表跑。
fn apply_auto_contracts(path: &str) {
    if parser::contracts_pinned() {
        return;
    }
    let cfg = tansnow::lintcfg::LintConfig::discover(std::path::Path::new(path));
    match cfg {
        Ok(Some(c)) => {
            if let Some(specs) = c.contract_paths() {
                match contracts::load_contract_specs(specs) {
                    Ok(v) => parser::set_contracts_auto(v),
                    Err(m) => {
                        eprintln!("{}", m);
                        std::process::exit(1);
                    }
                }
            } else {
                parser::set_contracts_auto(Vec::new());
            }
        }
        Ok(None) | Err(_) => parser::set_contracts_auto(Vec::new()),
    }
}

/// 文件模式共用入口：读源 → 词法 → 解析。
fn load_or_exit(path: &str, show_warnings: bool) -> (String, lexer::Lexed, Vec<tansnow::ast::Stmt>) {
    apply_auto_contracts(path);
    let (src, lexed) = lex_or_exit(path, show_warnings);
    let stmts = parse_or_exit(&src, &lexed);
    (src, lexed, stmts)
}

fn real_main() {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
    }
    // D385：args_os＋有损转换——args() 迭代遇非 Unicode 实参（Windows 上的孤立代理
    // 路径等）会 panic；Go os.Args 把无效代理归 U+FFFD，取同律。有损后的路径读不到
    // 源文件时走既有「找不到文件」中文诊断，而不是宿主裸崩。
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // D386 2d：`--契 <契约.tsnow>`（可重复）／`--契表 <表.txt>`（互斥）——取值对从
    // 用户实参剥离后其余逻辑不变（scan_args 保留 argv[0] 以维持 args[1..] 语义）。
    // 脚本操作数（首个非 `-` 项）之后一律是程序实参：`示例/脱糖.tsnow 主.tsnow
    // --契 形.tsnow` 的 `--契` 属脱糖工具（D376/D383），宿主不得吞。宿主旗标须在
    // 源文件之前（`tansnow --契 形.tsnow 主.tsnow`）。
    let mut scan_args: Vec<String> = vec![args.first().cloned().unwrap_or_default()];
    let mut contract_paths: Vec<String> = Vec::new();
    let mut contract_table: Option<String> = None;
    let mut config_path: Option<String> = None;
    let mut baseline_out: Option<String> = None;
    let mut baseline_check: Option<String> = None;
    let mut seen_operand = false;
    let mut a64_before_operand = false;
    let mut ai = 1usize;
    while ai < args.len() {
        if !seen_operand && args[ai] == "--a64" {
            a64_before_operand = true;
        }
        if !seen_operand {
            if args[ai] == "--配置" {
                if ai + 1 >= args.len() {
                    eprintln!("用法：tansnow ... --配置 <文件>（缺配置文件）");
                    std::process::exit(1);
                }
                if config_path.is_some() {
                    eprintln!("--配置 只能指定一次");
                    std::process::exit(1);
                }
                config_path = Some(args[ai + 1].clone());
                ai += 2;
                continue;
            }
            if let Some(v) = args[ai].strip_prefix("--配置=") {
                if v.is_empty() {
                    eprintln!("用法：tansnow ... --配置 <文件>（缺配置文件）");
                    std::process::exit(1);
                }
                if config_path.is_some() {
                    eprintln!("--配置 只能指定一次");
                    std::process::exit(1);
                }
                config_path = Some(v.to_string());
                ai += 1;
                continue;
            }
            if args[ai] == "--生成基线" {
                if ai + 1 >= args.len() {
                    eprintln!("用法：tansnow --生成基线 <输出文件> <路径…>（缺输出文件）");
                    std::process::exit(1);
                }
                if baseline_out.is_some() {
                    eprintln!("--生成基线 只能指定一次");
                    std::process::exit(1);
                }
                baseline_out = Some(args[ai + 1].clone());
                ai += 2;
                continue;
            }
            if let Some(v) = args[ai].strip_prefix("--生成基线=") {
                if v.is_empty() {
                    eprintln!("用法：tansnow --生成基线 <输出文件> <路径…>（缺输出文件）");
                    std::process::exit(1);
                }
                if baseline_out.is_some() {
                    eprintln!("--生成基线 只能指定一次");
                    std::process::exit(1);
                }
                baseline_out = Some(v.to_string());
                ai += 1;
                continue;
            }
            if args[ai] == "--核对基线" {
                if ai + 1 >= args.len() {
                    eprintln!("用法：tansnow --核对基线 <基线文件> <路径…>（缺基线文件）");
                    std::process::exit(1);
                }
                if baseline_check.is_some() {
                    eprintln!("--核对基线 只能指定一次");
                    std::process::exit(1);
                }
                baseline_check = Some(args[ai + 1].clone());
                ai += 2;
                continue;
            }
            if let Some(v) = args[ai].strip_prefix("--核对基线=") {
                if v.is_empty() {
                    eprintln!("用法：tansnow --核对基线 <基线文件> <路径…>（缺基线文件）");
                    std::process::exit(1);
                }
                if baseline_check.is_some() {
                    eprintln!("--核对基线 只能指定一次");
                    std::process::exit(1);
                }
                baseline_check = Some(v.to_string());
                ai += 1;
                continue;
            }
            match args[ai].as_str() {
                "--契" => {
                    if ai + 1 >= args.len() {
                        eprintln!("用法：tansnow ... --契 <契约.tsnow>（缺契约文件）");
                        std::process::exit(1);
                    }
                    contract_paths.push(args[ai + 1].clone());
                    ai += 2;
                    continue;
                }
                "--契表" => {
                    if ai + 1 >= args.len() {
                        eprintln!("用法：tansnow ... --契表 <表.txt>（缺契约表文件）");
                        std::process::exit(1);
                    }
                    contract_table = Some(args[ai + 1].clone());
                    ai += 2;
                    continue;
                }
                _ => {}
            }
        }
        if !seen_operand {
            if args[ai] == "--" {
                // 选项终止符：其后一律按操作数（文件名以 `-` 开头时使用）。
                seen_operand = true;
                ai += 1;
                continue;
            }
            if args[ai].starts_with('-')
                && args[ai].len() > 1
                && !matches!(
                    args[ai].as_str(),
                    "--tree"
                        | "--dump"
                        | "--native"
                        | "--span-map"
                        | "--tokens"
                        | "--ast"
                        | "--code"
                        | "--check"
                        | "--诊断=json"
                        | "--严"
                        | "--修复"
                        | "--修复=预览"
                        | "--直降"
                        | "--lsp"
                        | "--doc"
                        | "--ledger"
                        | "--a64"
                )
            {
                // 未知旗标（此前当路径读：报「读取文件失败：--foo」——外审 Medium）。
                eprintln!("未知旗标：{}（源文件之前只认手册 §1.2 旗标；文件名以 - 开头请先写 --）", args[ai]);
                std::process::exit(1);
            }
        }
        if !args[ai].starts_with('-') {
            seen_operand = true;
        }
        scan_args.push(args[ai].clone());
        ai += 1;
    }
    if !contract_paths.is_empty() && contract_table.is_some() {
        eprintln!("--契 与 --契表 互斥");
        std::process::exit(1);
    }
    let args = scan_args;
    let tree = args.iter().any(|a| a == "--tree");
    let dump = args.iter().any(|a| a == "--dump");
    let native = args.iter().any(|a| a == "--native");
    let span_map = args.iter().any(|a| a == "--span-map");
    let tokens = args.iter().any(|a| a == "--tokens");
    let ast = args.iter().any(|a| a == "--ast");
    let code = args.iter().any(|a| a == "--code");
    let diag_json = args.iter().any(|a| a == "--诊断=json");
    // D 弧 P2：`--严` 严格模式——告警（词法警告/静态 lint）也以 exit 1 收束；
    // 隐含 --check（不执行脚本）。默认警告仍 exit 0（P1 承诺不变）。
    let strict = args.iter().any(|a| a == "--严");
    // Rust 取经批（rustfix／cargo fix）：`--修复` 只应用 machine-applicable 安全
    // 建议；`--修复=预览` 仅列出计划不写文件；语法错误源码拒绝修复。
    let fix_preview = args.iter().any(|a| a == "--修复=预览");
    let fix_apply = args.iter().any(|a| a == "--修复");
    if fix_preview && fix_apply {
        eprintln!("--修复 与 --修复=预览 互斥");
        std::process::exit(1);
    }
    let fix_mode = fix_apply || fix_preview;
    let check = args.iter().any(|a| a == "--check") || diag_json || strict;
    if config_path.is_some()
        && !(check || fix_mode || baseline_out.is_some() || baseline_check.is_some())
    {
        eprintln!("--配置 须与 --check／--诊断=json／--严／--修复／--生成基线／--核对基线 联用");
        std::process::exit(1);
    }
    // D386 2b-5：parser 直降翻默认——`类型`／语句位 `匹配`／构造糖从此无需开关。
    // `--直降` 保留为兼容哑旗标（旧脚本与闸仍会传），只用于空参用法拦截；
    // 运行期不再提供「关」的旁路：回退＝回退代码（规划 §九.7 第 5 条）。
    let direct_flag = args.iter().any(|a| a == "--直降");
    let direct = true;
    tansnow::parser::set_direct(direct);
    let lsp = args.iter().any(|a| a == "--lsp");
    let doc = args.iter().any(|a| a == "--doc");
    let ledger = args.iter().any(|a| a == "--ledger");
    // D318：账本的**目标选择**（与 `--code` 的产码之眼无关）。
    // 2026-12-23 A64 用户交叉编译出口：`--native --a64`（`--ledger` 缺席）产 AArch64
    // Linux 静态 ELF（与 `--ledger --a64` 的「按目标选视图」同构——目标旗标按模式
    // 选用）。其余非 native／非 ledger 场合 `--a64` 仍按 D103 原样作为程序实参传递
    // （`cgen.tsnow --a64 dump out` 是镜像对拍 `d257_sel_mirror_parity` 的
    // 既有调用形——全局吞掉它会当场破围栏）。仅「源文件之前写裸 `--a64` 且不带
    // `--native`／`--ledger`」显式报用法错（不再把 `--a64` 当源文件名去读）。
    let a64 = ledger && args.iter().any(|a| a == "--a64");
    let cross_a64 = native && !ledger && args.iter().any(|a| a == "--a64");
    if a64_before_operand && !ledger && !native {
        eprintln!("--a64 须与 --native（交叉产 AArch64 ELF）或 --ledger（A64 账本）联用");
        std::process::exit(1);
    }
    if cross_a64 && span_map {
        eprintln!("--span-map 暂不支持 --native --a64（侧车 v1 只覆盖宿主 x86 原生面）");
        std::process::exit(1);
    }
    let gen_baseline = baseline_out.is_some();
    let check_baseline = baseline_check.is_some();
    if gen_baseline && check_baseline {
        eprintln!("--生成基线 与 --核对基线 互斥");
        std::process::exit(1);
    }
    let other_mode = check
        || fix_mode
        || tree
        || dump
        || native
        || span_map
        || tokens
        || ast
        || code
        || lsp
        || doc
        || ledger;
    if other_mode && (gen_baseline || check_baseline) {
        let m = if gen_baseline { "--生成基线" } else { "--核对基线" };
        eprintln!("{m} 不能与其它模式／旗标联用");
        std::process::exit(1);
    }
    let file_args: Vec<String> = args[1..]
        .iter()
        .filter(|a| {
            if (ledger || native) && a.as_str() == "--a64" {
                return false;
            }
            !matches!(
                a.as_str(),
                "--tree" | "--dump" | "--native" | "--tokens" | "--ast" | "--code" | "--check"
                | "--span-map"
                | "--诊断=json" | "--严"
                | "--修复" | "--修复=预览"
                | "--直降"
                | "--lsp"
                | "--doc"
                | "--ledger"
            )
        })
        .cloned()
        .collect();
    if gen_baseline && file_args.is_empty() {
        eprintln!("用法：tansnow --生成基线 <输出文件> <路径…>（需要至少一个源文件或 .tsnow 目录）");
        std::process::exit(1);
    }
    if check_baseline && file_args.is_empty() {
        eprintln!("用法：tansnow --核对基线 <基线文件> <路径…>（需要至少一个源文件或 .tsnow 目录）");
        std::process::exit(1);
    }
    if !contract_paths.is_empty() {
        match contracts::load_contracts(&contract_paths) {
            Ok(v) => parser::set_contracts(v),
            Err(m) => {
                eprintln!("{}", m);
                std::process::exit(1);
            }
        }
    } else if let Some(t) = contract_table {
        match contracts::load_contract_table(&t) {
            Ok(v) => parser::set_contracts(v),
            Err(m) => {
                eprintln!("{}", m);
                std::process::exit(1);
            }
        }
    }
    if span_map && !native {
        eprintln!("--span-map 须与 --native 联用");
        std::process::exit(1);
    }
    if doc {
        // D137 --doc：文档抽取＋例检（doctest）——godoc 单源＋rustdoc 例检双精华
        // D182：缺源＝用法错（曾在此守卫之前取 file_args[0] → panic exit 101）
        if file_args.is_empty() {
            usage_error("--doc");
        }
        let src = read_src(&file_args[0]);
        let code = tansnow::doc::doc_file(&src, &file_args[0], &mut std::io::stderr());
        std::process::exit(code);
    }
    if lsp {
        // D135 LSP 最小面：stdio JSON-RPC 诊断推送——--check 地基上盖（出口码＝
        // exit 语义：先 shutdown 0 否则 1；大栈由 main 外层统一包裹——D290：
        // 曾在此重复 with_big_stack，嵌套两层 512MB 线程栈）
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let code = tansnow::lsp::serve(stdin.lock(), stdout.lock());
        std::process::exit(code);
    }
    if !file_args.is_empty() {
        // D103：文件模式用户实参＝过滤旗标后的 [脚本之后] 全部项——与旗标位置无关；
        // 曾按 argv 基址推算，`tansnow 程序 甲 --tree 乙` 会吞掉「甲」并把「--tree」当数据
        tansnow::builtins::set_args_override(file_args[1..].to_vec());
        if let Some(bf) = baseline_check.as_deref() {
            check_baseline_file(bf, &file_args, config_path.as_deref());
        } else if let Some(out) = baseline_out.as_deref() {
            generate_baseline(out, &file_args, config_path.as_deref());
        } else if ledger {
            ledger_file(&file_args[0], a64);
        } else if fix_mode {
            fix_file(&file_args[0], fix_preview, diag_json, strict, config_path.as_deref());
        } else if check {
            // D131 --check：词法＋解析＋警告面，不执行——LSP/编辑器地基（出口 0/1）；
            // D 弧 P1：`--诊断=json` 同判并改出 NDJSON（stderr 一行一对象）。
            check_file(&file_args[0], diag_json, strict, config_path.as_deref());
        } else if native {
            native_file(&file_args[0], span_map, cross_a64);
        } else if code {
            code_eye_file(&file_args[0]);
        } else if dump {
            dump_file(&file_args[0]);
        } else if tokens {
            tokens_file(&file_args[0]);
        } else if ast {
            ast_file(&file_args[0]);
        } else if tree {
            run_file_tree(&file_args[0]);
        } else {
            run_file(&file_args[0]);
        }
    } else {
        // D182：`--check` 补入守卫（曾漏——缺源时静默进 REPL，exit 0；
        // CI/编辑器面「静默成功」比报错更危险）。`--doc` 已在其分支单独守卫。
        if dump || native || tokens || ast || code || tree || check || ledger || direct_flag
            || span_map || fix_mode || config_path.is_some() || baseline_out.is_some()
            || baseline_check.is_some()
        {
            usage_error(
                "--tree/--dump/--native[--a64|--span-map]/--tokens/--ast/--code/--check/--诊断=json/--严/--修复[=预览]/--配置 <文件>/--生成基线 <输出> <路径…>/--核对基线 <基线文件> <路径…>/--doc/--ledger [--a64] [--直降] [--契 契约.tsnow…] [--契表 表.txt]",
            );
        }
        repl();
    }
}

/// --dump：编译并转储字节码（不执行）——超指令融合以实测序列为据
fn dump_file(path: &str) {
    let (_src, _lexed, stmts) = load_or_exit(path, false);
    let fp = tansnow::bytecode::compile(&stmts);
    // S5-4 协议 v2：全量正典转储——proto 头部补 pnames/body/defaults（缺省块入口），
    // 每条 proto 先列常量池（值可见，否则 LoadConst 只暴露索引＝假绿面），
    // 末尾列 globals 槽名表（槽号对而名字错曾不可见）。既有 ins 行一字不改。
    for (pi, p) in fp.protos.iter().enumerate() {
        let defaults: Vec<String> = p
            .default_ips
            .iter()
            .map(|d| d.map(|x| x.to_string()).unwrap_or_else(|| "-".to_string()))
            .collect();
        println!(
            "== proto {} {}（nregs={} nlocals={} params={} pnames={} cells={} body={} defaults={}）==",
            pi,
            // 匿名函数（函数表达式）的 name 为 None——不能与主 proto 同标「〈主〉」，
            // 否则千行转储里两个 proto 同名，人工目验必误（S5-4 预研顺带修正）
            p.name
                .as_deref()
                .unwrap_or(if pi == 0 { "〈主〉" } else { "〈匿名〉" }),
            p.nregs,
            p.nlocals,
            p.nparams,
            p.param_names.join(","),
            p.uses_cells,
            p.body_ip,
            defaults.join(",")
        );
        for (ci, c) in p.consts.iter().enumerate() {
            match c {
                tansnow::bytecode::Const::Int(n) => println!("  k{}  数 {}", ci, n),
                tansnow::bytecode::Const::Float(f) => {
                    println!("  k{}  浮 {}", ci, tansnow::value::fmt_float(*f))
                }
            }
        }
        for (ii, ins) in p.ins.iter().enumerate() {
            println!("  {:4}  {}", ii, ins);
        }
    }
    println!("== globals（{}）==", fp.globals.len());
    for (gi, g) in fp.globals.iter().enumerate() {
        println!("  g{} {}", gi, g);
    }
}

/// --ast：词法＋解析不编译——AST 正典序列逐行转储（S5-3 自举对拍之眼，
/// 契约单一事实源在 parser::ast_lines）
fn ast_file(path: &str) {
    let (_src, _lexed, stmts) = load_or_exit(path, false);
    for l in parser::ast_lines(&stmts) {
        println!("{}", l);
    }
}

/// --tokens：只词法不解析——token 正典序列逐行转储（S5-2 自举对拍之眼，
/// 契约单一事实源在 lexer::token_lines）
fn tokens_file(path: &str) {
    let (_src, lexed) = lex_or_exit(path, false);
    for l in lexer::token_lines(&lexed) {
        println!("{}", l);
    }
}

/// --native 文件.tsnow → 文件.elf（Linux 静态 ELF64；只产出不执行——默认安全，
/// 执行验证走独立裁决，见《docs/阶段4实施计划.md》开放决策 ①）
/// a64=true（`--native --a64`）：交叉产 AArch64 Linux 静态 ELF64（同落 `文件.elf`）。
fn native_file(path: &str, span_map: bool, a64: bool) {
    // D098 后缀守卫前置（x86/A64 共用）：.elf 输入直接报源类型用法错，不对二进制先跑词法
    if path.to_ascii_lowercase().ends_with(".elf") {
        eprintln!("--native 的输入应是 .tsnow 源文件（得到 {}）", path);
        std::process::exit(1);
    }
    let (_src, _lexed, stmts) = load_or_exit(path, true);
    let fp = tansnow::bytecode::compile(&stmts);
    if a64 {
        let img = match tansnow::native::cgen_a64::compile_a64(&fp) {
            Ok(b) => b,
            Err(m) => {
                eprintln!("{}", m);
                std::process::exit(1);
            }
        };
        let dst = std::path::Path::new(path).with_extension("elf");
        match std::fs::write(&dst, &img) {
            Ok(()) => println!(
                "已产出 {}（{} 字节，AArch64 ELF）",
                dst.display(),
                img.len()
            ),
            Err(_) => {
                eprintln!("写出失败：{}", dst.display());
                std::process::exit(1);
            }
        }
        return;
    }
    let out = match tansnow::native::compile_native(&fp) {
        Ok(o) => o,
        Err(d) => {
            eprintln!("{}", d);
            std::process::exit(1);
        }
    };
    let img = out.img;
    let dst = std::path::Path::new(path).with_extension("elf");
    match std::fs::write(&dst, &img) {
        Ok(()) => println!(
            "已产出 {}（{} 字节，代码 {} 字节）",
            dst.display(),
            img.len(),
            out.code_len
        ),
        Err(_) => {
            // D081：固定中文，不带 OS 原文（写出目标已给出，足以定位）
            eprintln!("写出失败：{}", dst.display());
            std::process::exit(1);
        }
    }
    // D357 方案 A（2026-12-18 之七）：--native --span-map 写侧车 `<elf>.spanmap`。
    // 文本 TSV：format=1＋artifact_sha256（防串产物）＋逐语句锚 proto/ip_offset/line/col；
    // 只读内存 span 表，不改 ELF 字节与 8B 锚表（D357 裁决 1/2）。
    if span_map {
        let mp = std::path::PathBuf::from(format!("{}.spanmap", dst.display()));
        let mut text = String::new();
        text.push_str("# 昙雪 span 侧车 v1\n");
        text.push_str("# format=1\n");
        text.push_str(&format!(
            "# artifact_sha256={}\n",
            tansnow::sha256::sha256_hex(&img)
        ));
        text.push_str("# proto\tip_offset\tline\tcol\n");
        for (name, off, line, col) in &out.spans {
            text.push_str(&format!("{}\t{}\t{}\t{}\n", name, off, line, col));
        }
        match std::fs::write(&mp, text) {
            Ok(()) => println!("已产出 {}（{} 条语句锚）", mp.display(), out.spans.len()),
            Err(_) => {
                eprintln!("写出失败：{}", mp.display());
                std::process::exit(1);
            }
        }
    }
}

/// --code 文件.tsnow → 产码之眼（S5-5 立眼，S5-6 片 9 翻默认）：正典产码文本到
/// stdout——**运行时在场态全量**（产码 v2，2026-10-31：runtime＋用户区全量十六进制，
/// rt_* rel32 真字节、标签全量、abs/datafix 绝对偏移；v1 切缝态分支删净——
/// 0.x 台账：对拍工具面变更，非语言语义；94 题行为零影响）。
fn code_eye_file(path: &str) {
    let (_src, _lexed, stmts) = load_or_exit(path, true);
    let fp = tansnow::bytecode::compile(&stmts);
    print!("{}", tansnow::native::code_eye_v2(&fp));
}

/// **D311 `--ledger`**：产码账本到 stdout——归一后的产码视图（可译位已清），
/// 供人复核与跨形态对拍。尾行附账本指纹。
///
/// **D318**：`--a64` 选 A64 账本视图（同一表示、另一目标）。取 rustc
/// `--emit`「表示可选」与 QBE「目标无关 IL」的分界：**表示（账本）与目标
/// （x86-64／aarch64）正交**；但不同 ISA 的指令字不可比——`target` 头行与
/// 指纹都含目标名，跨架构只可各看各的，不做字节对拍（跨架构「规范操作
/// 元组」另立账，见 D307 记债）。
///
/// **`--a64` 只在 `--ledger` 模式下消费**：`cgen.tsnow --a64 dump out` 是
/// 自举镜像对拍的既有程序实参形（D257），全局过滤会破围栏；D103 已定
/// 「文件模式用户实参＝过滤旗标后的 [脚本之后] 全部项」，故非账本模式
/// 原样传给程序。
///
/// 与 `--code` 的分工：`--code` 是**产码之眼**（twin 契约——宿主↔自举逐字节
/// 对拍，`phase5_bootstrap` 依赖，**不可动**）；`--ledger` 是**账本视图**
/// （归一后，判据可被人复核）。两者独立旗标，互不干扰。
///
/// 借 Clang「阶段可选＋表示可选」之精华（`-E`/`-fsyntax-only`/`-S`/`-c` 让用户
/// 停在任一阶段观察）：账本此前只在 `tests/` 可见——判据不可复核，出分歧只能
/// 改测试代码才能看；D051「机器裁决、永不人裁」的前提是**判据可被人复核**。
fn ledger_file(path: &str, a64: bool) {
    let (_src, _lexed, stmts) = load_or_exit(path, true);
    let fp = tansnow::bytecode::compile(&stmts);
    let l = if a64 {
        // D318：A64 视图走选择器（与 `构建.sh 交叉` 同一产码器；此处只建像不落盘）
        let img = match tansnow::native::cgen_a64::compile_sel(&fp) {
            Ok(img) => img,
            Err(e) => {
                eprintln!("A64 发射失败：{}", e);
                std::process::exit(1);
            }
        };
        tansnow::native::ledger::a64_ledger(&img)
    } else {
        let st = match tansnow::native::native_stage(&fp) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("原生发射失败：{}", e);
                std::process::exit(1);
            }
        };
        tansnow::native::ledger::x86_ledger(&st)
    };
    print!("{}", l.to_text());
    println!("== 指纹 ==");
    println!("{}", l.digest());
}

/// D 弧 P1：NDJSON 诊断行（rustc JSON 精简形；键序固定便于流式消费）。
/// 数据面/呈现面分离：中文消息为规范形，码为稳定英文 slug；`rendered` 恒 null。
// 诊断 JSON 固定 schema 全字段显式入参；不加中间结构以免两处字段名漂移。
#[allow(clippy::too_many_arguments)]
fn diag_json(
    level: &str,
    code: &str,
    msg: &str,
    file: &str,
    line: usize,
    col: Option<usize>,
    end_line: Option<usize>,
    end_col: Option<usize>,
    notes: &[lint::Note],
    suggestion: Option<&lint::Suggestion>,
) -> String {
    let col_s = match col {
        Some(c) => c.to_string(),
        None => "null".to_string(),
    };
    let end_line_s = match end_line {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    let end_col_s = match end_col {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    let notes_s = if notes.is_empty() {
        "[]".to_string()
    } else {
        let items: Vec<String> = notes
            .iter()
            .map(|n| {
                let c = match n.col {
                    Some(v) => v.to_string(),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"line\":{},\"col\":{},\"message\":{}}}",
                    n.line,
                    c,
                    lint::json_string(&n.msg)
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    };
    let sug = match suggestion {
        Some(s) => {
            let span = match &s.span {
                Some(sp) => format!(
                    "{{\"line\":{},\"col\":{},\"end_line\":{},\"end_col\":{}}}",
                    sp.line, sp.col, sp.end_line, sp.end_col
                ),
                None => "null".to_string(),
            };
            format!(
                "{{\"replacement\":{},\"applicability\":{},\"span\":{}}}",
                lint::json_string(&s.replacement),
                lint::json_string(s.applicability),
                span
            )
        }
        None => "null".to_string(),
    };
    format!(
        "{{\"kind\":\"diagnostic\",\"version\":1,\"level\":{},\"code\":{},\"message\":{},\"file\":{},\"span\":{{\"line\":{},\"col\":{},\"end_line\":{},\"end_col\":{}}},\"notes\":{},\"suggestion\":{},\"rendered\":null}}",
        lint::json_string(level),
        lint::json_string(code),
        lint::json_string(msg),
        lint::json_string(file),
        line,
        col_s,
        end_line_s,
        end_col_s,
        notes_s,
        sug
    )
}

/// 单条静态 lint 在当前配置下是否为错误级（之十五：ArkTS `error`／Janet `-x` 取经）。
fn lint_is_error(
    cfg: &tansnow::lintcfg::LintConfig,
    code: &str,
    path: &str,
) -> bool {
    cfg.level_for(code, std::path::Path::new(path)) == tansnow::lintcfg::LintLevel::Error
}

fn any_lint_error(cfg: &tansnow::lintcfg::LintConfig, lints: &[lint::Lint], path: &str) -> bool {
    lints.iter().any(|l| lint_is_error(cfg, l.code, path))
}

/// 诊断输出公共面：json=true 走 NDJSON（stderr 一行一对象），否则人读。
/// `--check` 与 Rust 取经批 `--修复` 共用，保持两类诊断出口逐字同。
/// 之十五：静态 lint 的 level 按 `.tansnowlint` 级别输出（`warning`/`error`），
/// 人读前缀对应「警告：」／「错误：」；词法/语法错仍固定 `error`。
#[derive(Clone, Copy)]
struct DiagView<'a> {
    src: &'a str,
    path: &'a str,
    warns: &'a [(usize, String)],
    lds: &'a [tansnow::diag::Diag],
    tds: &'a [tansnow::diag::Diag],
    lints: &'a [lint::Lint],
    lint_cfg: &'a tansnow::lintcfg::LintConfig,
    json: bool,
}

fn emit_diagnostics(d: DiagView<'_>) {
    let DiagView { src, path, warns, lds, tds, lints, lint_cfg, json } = d;
    if json {
        for (line, msg) in warns {
            eprintln!(
                "{}",
                diag_json("warning", tansnow::diag::CODE_LEX_WARNING, msg, path, *line, None, None, None, &[], None)
            );
        }
        for d in lds {
            eprintln!(
                "{}",
                diag_json("error", tansnow::diag::CODE_LEX_ERROR, &d.msg, path, d.line, d.col, None, None, &[], None)
            );
        }
        for d in tds {
            eprintln!(
                "{}",
                diag_json("error", tansnow::diag::CODE_SYNTAX_ERROR, &d.msg, path, d.line, d.col, None, None, &[], None)
            );
        }
        for l in lints {
            let lvl = if lint_is_error(lint_cfg, l.code, path) {
                "error"
            } else {
                "warning"
            };
            eprintln!(
                "{}",
                diag_json(
                    lvl,
                    l.code,
                    &l.msg,
                    path,
                    l.line,
                    l.col,
                    l.end_line,
                    l.end_col,
                    &l.notes,
                    l.suggestion.as_ref()
                )
            );
        }
    } else {
        for (line, msg) in warns {
            eprintln!("警告：{}（第 {} 行）", msg, line);
        }
        for d in lds {
            eprintln!("{}", d.render(src));
        }
        for d in tds {
            eprintln!("{}", d.render(src));
        }
        for l in lints {
            let label = if lint_is_error(lint_cfg, l.code, path) {
                "错误"
            } else {
                "警告"
            };
            eprintln!("{}：{}（第 {} 行）", label, l.msg, l.line);
            if let Some(s) = &l.suggestion {
                eprintln!("  建议改为「{}」（{}）", s.replacement, s.applicability);
            }
        }
    }
}

/// 加载生效 lint 配置：`--配置 <文件>` 显式覆盖（跳过最近发现），否则从源目录
/// 向上发现最近 `.tansnowlint`；无配置＝空配置。无效/缺失显式 exit 1。
fn load_lint_cfg(path: &str, override_path: Option<&str>) -> tansnow::lintcfg::LintConfig {
    let res = match override_path {
        Some(p) => tansnow::lintcfg::LintConfig::load_explicit(std::path::Path::new(p)),
        None => match tansnow::lintcfg::LintConfig::discover(std::path::Path::new(path)) {
            Ok(Some(c)) => Ok(c),
            Ok(None) => Ok(tansnow::lintcfg::LintConfig::empty()),
            Err(m) => Err(m),
        },
    };
    match res {
        Ok(c) => c,
        Err(m) => {
            eprintln!("{}", m);
            std::process::exit(1);
        }
    }
}

fn clean_abs_path(p: &std::path::Path) -> std::path::PathBuf {
    match std::fs::canonicalize(p) {
        Ok(c) => {
            let s = c.to_string_lossy().to_string();
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                std::path::PathBuf::from(rest)
            } else {
                c
            }
        }
        Err(_) => p.to_path_buf(),
    }
}

fn walk_baseline_dir(
    dir: &std::path::Path,
    out: &mut Vec<std::path::PathBuf>,
    verb: &str,
) -> Result<(), String> {
    let rd = std::fs::read_dir(dir).map_err(|_| {
        format!(
            "{verb}：无法读取目录：{}",
            dir.to_string_lossy().replace('\\', "/")
        )
    })?;
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name();
        let ns = name.to_string_lossy();
        if ns.starts_with('.') {
            continue;
        }
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        if ft.is_dir() {
            if matches!(
                ns.as_ref(),
                "target" | "build" | "build_tmp" | "node_modules"
            ) {
                continue;
            }
            walk_baseline_dir(&p, out, verb)?;
        } else if ft.is_file() && p.extension().and_then(|s| s.to_str()) == Some("tsnow") {
            out.push(p);
        }
    }
    Ok(())
}

/// 基线命令（`--生成基线`／`--核对基线`）输入展开：显式文件原样收；目录递归收 `.tsnow`
/// （确定性排序，跳过隐藏项、符号链接与 `target`／`build`／`build_tmp`／`node_modules`）。
/// 结果 canonical 去重排序。
fn collect_baseline_sources(
    inputs: &[String],
    verb: &str,
) -> Result<Vec<std::path::PathBuf>, String> {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for input in inputs {
        let p = std::path::Path::new(input);
        let meta = std::fs::metadata(p)
            .map_err(|_| format!("{verb}：无法访问路径：{}", input))?;
        if meta.is_dir() {
            walk_baseline_dir(p, &mut files, verb)?;
        } else if meta.is_file() {
            files.push(p.to_path_buf());
        } else {
            return Err(format!("{verb}：路径不是普通文件或目录：{}", input));
        }
    }
    let mut v: Vec<std::path::PathBuf> = files.into_iter().map(|p| clean_abs_path(&p)).collect();
    v.sort();
    v.dedup();
    Ok(v)
}

/// 基线命令共用扫描：逐文件容忍词法/解析后跑静态 lint（按配置过滤级别与关闭项），
/// 以 `root` 为相对路径根记入新快照。`config_override` 为显式 `--配置`（跳过发现与旧基线）。
fn scan_baseline_files(
    files: &[std::path::PathBuf],
    root: &std::path::Path,
    out_abs: &std::path::Path,
    config_override: Option<&str>,
    verb: &str,
) -> Result<(tansnow::lintcfg::Baseline, usize), String> {
    let explicit_cfg = match config_override {
        Some(cfg) => Some(
            tansnow::lintcfg::LintConfig::load_explicit_without_baseline(std::path::Path::new(cfg))?,
        ),
        None => None,
    };
    let mut baseline = tansnow::lintcfg::Baseline::new(out_abs.to_path_buf());
    let mut n_files = 0usize;
    for f in files {
        let sp = f.to_string_lossy().to_string();
        let bytes = std::fs::read(f).map_err(|_| format!("{verb}：读取文件失败：{sp}"))?;
        let src =
            String::from_utf8(bytes).map_err(|_| format!("{verb}：文件不是 UTF-8：{sp}"))?;
        // 与 read_src 同律：剥文件头 BOM 后再按行定位（lint 的行内定位与键的行文本
        // 都以词法器的基准文本为准）
        let src = tansnow::lexer::strip_bom(&src).to_string();
        let (lexed, lds) = lexer::lex_in_tolerant(&src, &sp);
        apply_auto_contracts(&sp);
        let (stmts, tds, mwarns) =
            parser::parse_tolerant_with_warnings(&lexed.toks, &lexed.lines, &lexed.cols);
        if !lds.is_empty() || !tds.is_empty() {
            let (kind, d) = if let Some(d) = lds.first() {
                ("词法", d)
            } else {
                ("语法", tds.first().unwrap())
            };
            let tail = if verb == "生成基线" { "，未生成" } else { "" };
            return Err(format!(
                "{verb}：源文件有{kind}错误{tail}：{sp}（第 {} 行：{}）",
                d.line, d.msg
            ));
        }
        let cfg = if let Some(c) = &explicit_cfg {
            c.clone()
        } else {
            match tansnow::lintcfg::LintConfig::discover_without_baseline(
                std::path::Path::new(&sp),
            ) {
                Ok(Some(c)) => c,
                Ok(None) => tansnow::lintcfg::LintConfig::empty(),
                Err(m) => return Err(m),
            }
        };
        let raw = lint::lint_stmts_in_src_with_warnings(&stmts, &src, &mwarns);
        let lints = cfg.filter_lints(raw, std::path::Path::new(&sp));
        let Some(rel) = tansnow::lintcfg::baseline_rel_path(root, f) else {
            return Err(format!(
                "{verb}：源文件在基线输出目录之外：{sp}（基线须放在共同根目录）"
            ));
        };
        baseline.record_file(&rel, &src, &lints);
        n_files += 1;
    }
    Ok((baseline, n_files))
}

/// `--生成基线 <输出> <路径…>`：聚合多文件静态 lint，写出确定性快照（不读旧基线；
/// 任意文件词法/语法错或配置错即失败且不写盘）。支持 `--配置 <文件>` 显式覆盖与
/// `--契／--契表`（递归入口已设契约）；基线路径相对输出文件所在目录。
fn generate_baseline(out: &str, inputs: &[String], config_override: Option<&str>) {
    use std::path::Path;
    let outp = Path::new(out);
    let Some(fname) = outp.file_name() else {
        eprintln!("生成基线：输出路径缺文件名：{}", out);
        std::process::exit(1);
    };
    if fname.is_empty() {
        eprintln!("生成基线：输出路径缺文件名：{}", out);
        std::process::exit(1);
    }
    let parent = outp
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_c = match std::fs::canonicalize(parent) {
        Ok(c) => clean_abs_path(&c),
        Err(_) => {
            eprintln!(
                "生成基线：输出目录不存在：{}",
                parent.to_string_lossy().replace('\\', "/")
            );
            std::process::exit(1);
        }
    };
    let out_abs = parent_c.join(fname);
    let files = match collect_baseline_sources(inputs, "生成基线") {
        Ok(f) => f,
        Err(m) => {
            eprintln!("{}", m);
            std::process::exit(1);
        }
    };
    if files.is_empty() {
        eprintln!("生成基线：未找到 .tsnow 源文件");
        std::process::exit(1);
    }
    let (baseline, n_files) = match scan_baseline_files(
        &files,
        &parent_c,
        &out_abs,
        config_override,
        "生成基线",
    ) {
        Ok(v) => v,
        Err(m) => {
            eprintln!("{}", m);
            std::process::exit(1);
        }
    };
    let text = baseline.render();
    if lint::write_atomic(&out_abs, text.as_bytes()).is_err() {
        eprintln!(
            "生成基线：写入失败：{}",
            out_abs.to_string_lossy().replace('\\', "/")
        );
        std::process::exit(1);
    }
    eprintln!(
        "已生成基线：{}（{} 条，{} 文件）",
        out_abs.to_string_lossy().replace('\\', "/"),
        baseline.len_rows(),
        n_files
    );
}

/// `--核对基线 <基线文件> <路径…>`：按当前扫描集合对照旧快照，报过期（旧多现少）与
/// 新增（旧少现多）项；一致 exit 0，有差异 exit 1（CI 可判）；不改旧文件。
/// 支持 `--配置 <文件>` 显式覆盖与 `--契／--契表`；配置发现照常跳过旧基线读取。
fn check_baseline_file(baseline_file: &str, inputs: &[String], config_override: Option<&str>) {
    use std::path::Path;
    let bp = Path::new(baseline_file);
    let bytes = match std::fs::read(bp) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("核对基线：基线无法读取：{}", baseline_file);
            std::process::exit(1);
        }
    };
    let src = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("核对基线：基线文件不是 UTF-8：{}", baseline_file);
            std::process::exit(1);
        }
    };
    let old = match tansnow::lintcfg::Baseline::parse(&src, baseline_file) {
        Ok(b) => b,
        Err(m) => {
            eprintln!("{}", m);
            std::process::exit(1);
        }
    };
    let abs = std::fs::canonicalize(bp)
        .map(|p| clean_abs_path(&p))
        .unwrap_or_else(|_| clean_abs_path(bp));
    let root = abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let files = match collect_baseline_sources(inputs, "核对基线") {
        Ok(f) => f,
        Err(m) => {
            eprintln!("{}", m);
            std::process::exit(1);
        }
    };
    if files.is_empty() {
        eprintln!("核对基线：未找到 .tsnow 源文件");
        std::process::exit(1);
    }
    let (newb, n_files) = match scan_baseline_files(
        &files,
        &root,
        &abs,
        config_override,
        "核对基线",
    ) {
        Ok(v) => v,
        Err(m) => {
            eprintln!("{}", m);
            std::process::exit(1);
        }
    };
    let (lines, stale, added) = old.diff_report(&newb);
    for l in &lines {
        eprintln!("{}", l);
    }
    if stale == 0 && added == 0 {
        eprintln!("核对基线：一致（{} 条，{} 文件）", newb.len_rows(), n_files);
    } else {
        eprintln!(
            "核对基线：过期 {} 条，新增 {} 条（旧 {} 条，现 {} 条）",
            stale,
            added,
            old.len_rows(),
            newb.len_rows()
        );
        std::process::exit(1);
    }
}

/// D131 --check：词法＋解析＋警告面，不执行——编辑器/LSP 地基（出口 0/1）。
/// 诊断面与执行路径逐字同（lex_in＋parse＋警告通道——D068）。
/// D 弧 P1：容忍解析成功后追加静态 lint（默认警告不改出口）；
/// D 弧 P2：`--严` 严格模式下任一词法/静态告警也 exit 1；
/// `json=true` 时以上三类诊断统一改出 NDJSON（stderr 一行一对象）。
fn check_file(path: &str, json: bool, strict: bool, config_override: Option<&str>) {
    let src = read_src(path);
    // D140 词法容忍：多诊断一次报尽（删行重扫——词法器内部零改动）
    let (lexed, lds) = lexer::lex_in_tolerant(&src, path);
    apply_auto_contracts(path);
    // D139 容忍解析：一次报尽（不同行上限 10——Go 同判）；有错 exit 1
    let (stmts, tds, mwarns) = parser::parse_tolerant_with_warnings(&lexed.toks, &lexed.lines, &lexed.cols);
    let lint_cfg = load_lint_cfg(path, config_override);
    let lints = if lds.is_empty() && tds.is_empty() {
        let raw = lint::lint_stmts_in_src_with_warnings(&stmts, &src, &mwarns);
        lint_cfg.filter_lints_in_src(raw, std::path::Path::new(path), &src)
    } else {
        Vec::new()
    };
    emit_diagnostics(DiagView { src: &src, path, warns: &lexed.warns, lds: &lds, tds: &tds, lints: &lints, lint_cfg: &lint_cfg, json });
    if !lds.is_empty() || !tds.is_empty() {
        std::process::exit(1);
    }
    if any_lint_error(&lint_cfg, &lints, path)
        || (strict && (!lexed.warns.is_empty() || !lints.is_empty()))
    {
        std::process::exit(1);
    }
}

/// Rust 取经批（2026-12-18 之十二）：`--修复` / `--修复=预览`（rustfix／cargo fix 取经）。
/// 只应用 `machine-applicable` 建议；预览不写盘；写盘前在内存重解析校验，失败不写回
/// （cargo fix 验证后保留、失败回滚的更保守同判）；修复后再报剩余诊断并按 `--严` 定出口。
fn fix_file(path: &str, preview: bool, json: bool, strict: bool, config_override: Option<&str>) {
    let lint_cfg = load_lint_cfg(path, config_override);
    // 读源出口已剥 BOM（列号同源）；写回时按原文件的形态补回——一次修复不改用户的
    // 文件形态（房规 53 编码保真）。
    let had_bom = file_has_bom(path);
    let src = read_src(path);
    let (lexed, lds) = lexer::lex_in_tolerant(&src, path);
    apply_auto_contracts(path);
    let (stmts, tds, mwarns) = parser::parse_tolerant_with_warnings(&lexed.toks, &lexed.lines, &lexed.cols);
    if !lds.is_empty() || !tds.is_empty() {
        emit_diagnostics(DiagView { src: &src, path, warns: &lexed.warns, lds: &lds, tds: &tds, lints: &[], lint_cfg: &lint_cfg, json });
        std::process::exit(1);
    }
    let raw_lints = lint::lint_stmts_in_src_with_warnings(&stmts, &src, &mwarns);
    let lints = lint_cfg.filter_lints_in_src(raw_lints, std::path::Path::new(path), &src);
    let edits = lint::safe_fix_edits(&lints);
    if preview {
        if json {
            emit_diagnostics(DiagView { src: &src, path, warns: &lexed.warns, lds: &lds, tds: &tds, lints: &lints, lint_cfg: &lint_cfg, json: true });
            if any_lint_error(&lint_cfg, &lints, path)
                || (strict && (!lexed.warns.is_empty() || !lints.is_empty()))
            {
                std::process::exit(1);
            }
            return;
        }
        for e in &edits {
            if let Some((a, b)) = lint::span_byte_range(&src, &e.span) {
                eprintln!(
                    "将修复：{}:{}:{}「{}」→「{}」",
                    path, e.span.line, e.span.col, &src[a..b], e.replacement
                );
            }
        }
        if edits.is_empty() {
            eprintln!("无需修复：{}", path);
        } else {
            eprintln!("预览：将修复 {} 项（未写文件）：{}", edits.len(), path);
        }
        if any_lint_error(&lint_cfg, &lints, path)
            || (strict && (!lexed.warns.is_empty() || !lints.is_empty()))
        {
            std::process::exit(1);
        }
        return;
    }
    if edits.is_empty() {
        if !json {
            eprintln!("无需修复：{}", path);
        }
        emit_diagnostics(DiagView { src: &src, path, warns: &lexed.warns, lds: &lds, tds: &tds, lints: &lints, lint_cfg: &lint_cfg, json });
        if any_lint_error(&lint_cfg, &lints, path)
            || (strict && (!lexed.warns.is_empty() || !lints.is_empty()))
        {
            std::process::exit(1);
        }
        return;
    }
    let fixed = match lint::apply_fix_edits(&src, &edits) {
        Ok(s) => s,
        Err(m) => {
            eprintln!("修复失败：{}", m);
            std::process::exit(1);
        }
    };
    // 写盘前校验：修复后必须仍可词法＋解析（失败不写回，原文件保持不动）。
    let (lexed2, lds2) = lexer::lex_in_tolerant(&fixed, path);
    let (stmts2, tds2, mwarns2) = parser::parse_tolerant_with_warnings(&lexed2.toks, &lexed2.lines, &lexed2.cols);
    if !lds2.is_empty() || !tds2.is_empty() {
        eprintln!("修复校验失败：修复后的源码无法解析，未写回");
        emit_diagnostics(DiagView { src: &fixed, path, warns: &lexed2.warns, lds: &lds2, tds: &tds2, lints: &[], lint_cfg: &lint_cfg, json });
        std::process::exit(1);
    }
    // 写回走「同目录独占临时件→原子改名」（房规 53）：写入中途崩溃不截断源文件。
    let mut out: Vec<u8> = Vec::with_capacity(fixed.len() + 3);
    if had_bom {
        out.extend_from_slice("\u{FEFF}".as_bytes());
    }
    out.extend_from_slice(fixed.as_bytes());
    if lint::write_atomic(std::path::Path::new(path), &out).is_err() {
        eprintln!("写回文件失败：{}", path);
        std::process::exit(1);
    }
    if !json {
        eprintln!("已修复 {} 项：{}", edits.len(), path);
    }
    let raw_lints2 = lint::lint_stmts_in_src_with_warnings(&stmts2, &fixed, &mwarns2);
    let lints2 = lint_cfg.filter_lints_in_src(raw_lints2, std::path::Path::new(path), &fixed);
    emit_diagnostics(DiagView { src: &fixed, path, warns: &lexed2.warns, lds: &lds2, tds: &tds2, lints: &lints2, lint_cfg: &lint_cfg, json });
    if any_lint_error(&lint_cfg, &lints2, path)
        || (strict && (!lexed2.warns.is_empty() || !lints2.is_empty()))
    {
        std::process::exit(1);
    }
}

fn run_file_tree(path: &str) {
    let (src, _lexed, stmts) = load_or_exit(path, true);
    let mut it = tansnow::interp::Interp::new();
    match it.run(&stmts) {
        Ok(()) => {
            for l in &it.out {
                println!("{}", l);
            }
        }
        Err(d) => {
            for l in &it.out {
                println!("{}", l);
            }
            eprintln!("{}", d.render(&src));
            std::process::exit(1);
        }
    }
}

fn run_file(path: &str) {
    let (src, _lexed, stmts) = load_or_exit(path, true);
    // 字节码后端（默认；--tree 走 run_file_tree）
    let fp = tansnow::bytecode::compile(&stmts);
    let mut out = vec![];
    match tansnow::vm::run(&fp, &mut out) {
        Ok(()) => {
            for l in &out {
                println!("{}", l);
            }
        }
        Err(d) => {
            for l in &out {
                println!("{}", l);
            }
            eprintln!("{}", d.render(&src));
            std::process::exit(1);
        }
    }
}

fn repl() {
    println!("「昙雪」TanSnow v{} —— 中英双语（Ctrl-Z 回车退出）", env!("CARGO_PKG_VERSION"));
    let stdin = io::stdin();
    let mut it = Interp::new();
    let mut buf = String::new();
    loop {
        if buf.is_empty() {
            print!("昙雪» ");
        } else {
            print!("……» "); // M5 多行缓冲：悬置继续读
        }
        io::stdout().flush().ok();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        buf.push_str(&line);
        // M5 多行缓冲：行尾悬置则续读——判据与 ASI 同源（行尾是逗号/开括号/运算符等）
        if lexer::hangs(&buf) {
            continue;
        }
        // 0.x 台账（审计 v2）：括号/花括号未配平 → 继续读。
        // 旧判据只看行尾悬置，多行函数体第二行即报「缺少 }」。
        if let Ok(l) = lexer::lex(buf.trim_end()) {
            let mut bal: i32 = 0;
            for t in &l.toks {
                match t {
                    Tok::LParen | Tok::LBracket | Tok::LBrace => bal += 1,
                    Tok::RParen | Tok::RBracket | Tok::RBrace => bal -= 1,
                    _ => {}
                }
            }
            if bal > 0 {
                continue;
            }
        }
        let t = std::mem::take(&mut buf);
        let t = t.trim_end();
        if t.trim().is_empty() {
            continue;
        }
        let lexed = match lexer::lex(t) {
            Ok(l) => l,
            Err(d) => {
                eprintln!("{}", d.render(t));
                continue;
            }
        };
        for (ln, msg) in &lexed.warns {
            eprintln!("警告：{}（第 {} 行）", msg, ln);
        }
        let stmts = match parser::parse(&lexed.toks, &lexed.lines, &lexed.cols) {
            Ok(s) => s,
            Err(d) => {
                eprintln!("{}", d.render(t));
                continue;
            }
        };
        // D007：单独的裸表达式/裸壳 → 自动回显（行号随语句——0.x 台账：旧恒第 0 行）
        if stmts.len() == 1 {
            if let tansnow::ast::Stmt::ExprStmt(e, ln) = &stmts[0] {
                match it.eval_expr(e, ln.line) {
                    Ok(v) => {
                        // 0.x 台账：回显前先冲刷执行期输出（函数体内的 文本： 曾滞留 it.out）
                        for l in it.out.drain(..) {
                            println!("{}", l);
                        }
                        println!("{}", tansnow::value::fmt_top(&v));
                        // D131 REPL `_`：回显值入根域 `_`（Python _ 同位——仅回显路径绑定）
                        it.root.define("_".to_string(), v);
                        continue;
                    }
                    Err(d) => {
                        // D098：出错也先冲刷执行期输出（与 Ok 臂对称——曾滞留延迟到后续命令）
                        for l in it.out.drain(..) {
                            println!("{}", l);
                        }
                        // D207/D208：REPL 运行面同接呈现（span＋调用栈块——曾漏 render）
                        eprintln!("{}", d.render(t));
                        continue;
                    }
                }
            }
        }
        match it.run(&stmts) {
            Ok(()) => {
                for l in it.out.drain(..) {
                    println!("{}", l);
                }
            }
            Err(d) => {
                for l in it.out.drain(..) {
                    println!("{}", l);
                }
                eprintln!("{}", d.render(t));
            }
        }
    }
}
