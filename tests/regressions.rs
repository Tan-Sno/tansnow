//! 审计回归围栏（0.x 台账）：try 的控制流语义。
//! 已落地：同帧 `错：` 可接住（树/REPL）；非局部出口（跳出/继续/结果）补收 try 栈，
//! 并已镜像进 `自举/编译器.tsnow`、换种 `编译器.elf`（1,003,520 B）。

mod common;

use tansnow::{bytecode, interp::Interp, lexer, parser, token, vm};

/// D112：解析期 die 容错 runner——run_tree/run_vm 的 expect 会直抛语法 die，
/// 链节栏（解析期）需要把解析错误也折进 err 通道。
fn run_tree_soft(src: &str) -> (Vec<String>, Option<String>) {
    tansnow::interp::with_big_stack(move || {
        let lexed = match lexer::lex(src) {
            Ok(l) => l,
            Err(d) => return (vec![], Some(d.to_string())),
        };
        let stmts = match parser::parse(&lexed.toks, &lexed.lines, &lexed.cols) {
            Ok(s) => s,
            Err(d) => return (vec![], Some(d.to_string())),
        };
        let mut it = Interp::new();
        let err = it.run(&stmts).err().map(|d| d.to_string());
        (it.out, err)
    })
}

fn run_vm_soft(src: &str) -> (Vec<String>, Option<String>) {
    tansnow::interp::with_big_stack(move || {
        let lexed = match lexer::lex(src) {
            Ok(l) => l,
            Err(d) => return (vec![], Some(d.to_string())),
        };
        let stmts = match parser::parse(&lexed.toks, &lexed.lines, &lexed.cols) {
            Ok(s) => s,
            Err(d) => return (vec![], Some(d.to_string())),
        };
        let fp = bytecode::compile(&stmts);
        let mut out = vec![];
        let err = vm::run(&fp, &mut out).err().map(|d| d.to_string());
        (out, err)
    })
}

fn assert_parity_soft(src: &str, want_out: &[&str], want_err: Option<&str>) {
    let (t_out, t_err) = run_tree_soft(src);
    let (v_out, v_err) = run_vm_soft(src);
    assert_eq!(
        t_out, v_out,
        "树/VM stdout 不一致
{}",
        src
    );
    assert_eq!(
        t_out,
        want_out.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "stdout 不符
{}",
        src
    );
    match want_err {
        Some(needle) => {
            let te = t_err.expect("树应报错");
            let ve = v_err.expect("VM 应报错");
            assert!(te.contains(needle), "树错误缺 {:?}：{}", needle, te);
            assert!(ve.contains(needle), "VM 错误缺 {:?}：{}", needle, ve);
        }
        None => {
            assert!(t_err.is_none(), "树不应报错：{:?}", t_err);
            assert!(v_err.is_none(), "VM 不应报错：{:?}", v_err);
        }
    }
}

fn run_tree(src: &str) -> (Vec<String>, Option<String>) {
    // D095：lex/parse 与运行同进大栈线程——CLI real_main 同构（D073 全程序大栈）；
    // 词法/解析的深递归（含 D095 护栏内的自由区）曾落默认线程小栈
    tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex(src).expect("词法");
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("语法");
        let mut it = Interp::new();
        let err = it.run(&stmts).err().map(|d| d.to_string());
        (it.out, err)
    })
}

fn run_vm(src: &str) -> (Vec<String>, Option<String>) {
    tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex(src).expect("词法");
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("语法");
        let fp = bytecode::compile(&stmts);
        let mut out = vec![];
        let err = vm::run(&fp, &mut out).err().map(|d| d.to_string());
        (out, err)
    })
}

/// 整数产出规范化律（`value.rs`「所有整数产出的唯一出口」不变量）：凡能进 i64 的
/// 整数结果必须以 `Small` 表征。曾破口：`ops` 的 `//`/`%`/混合加减乘、一元负、循环
/// 变量与步进、`运行` 出口码皆直接构造 `Int` ⇒ **同值两判**（`设种子` 对 `Small` 走
/// `as u64`、对 `Int` 走 `to_u64()` 判 None 即 die：`设种子(-1)` 过而
/// `设种子(-1 // 1)` 死）。本围栏白盒钉五臂表征＋越界不截断，行为钉三路同值同判。
#[test]
fn int_result_canonical_representation() {
    use num_bigint::BigInt;
    use tansnow::ast::BinOp;
    use tansnow::ops::arith;
    use tansnow::value::Value;
    let big = |v: i64| Value::Int(BigInt::from(v));
    let kind = |v: &Value| match v {
        Value::Small(n) => format!("Small({n})"),
        Value::Int(n) => format!("Int({n})"),
        other => tansnow::value::type_name(other).to_string(),
    };
    for (name, op, a, b) in [
        ("//", BinOp::IntDiv, 7, 2),
        ("%", BinOp::Mod, 7, 2),
        ("+", BinOp::Add, 1, 2),
        ("-", BinOp::Sub, 5, 2),
        ("*", BinOp::Mul, 3, 4),
    ] {
        let v = arith(op, big(a), big(b), 1).unwrap();
        assert!(
            matches!(v, Value::Small(_)),
            "{name} 臂结果须归一为 Small（能进 i64）：{}",
            kind(&v)
        );
    }
    // 归一不是截断：越界者仍须 Int
    let over = arith(BinOp::Mul, big(i64::MAX), big(2), 1).unwrap();
    assert!(
        matches!(over, Value::Int(_)),
        "越界须保持 Int：{}",
        kind(&over)
    );
    // 行为：直接值 / 算术产出 / 循环变量三路同值同判（两执行器）
    let src = "名 甲 = -1\n设种子(甲)\n名 乙 = -7 // 2\n设种子(乙)\n\
               名 丙 = -1 * 1\n设种子(丙)\n循环 i 从 -1 到 -1 { 设种子(i) }\n\
               文本：【同值同判】";
    for (name, (out, err)) in [("树", run_tree(src)), ("VM", run_vm(src))] {
        assert_eq!(err, None, "{name}：同值两判（Small/Int 两路表征）：{err:?}");
        assert_eq!(out, vec!["同值同判".to_string()], "{name} 输出");
    }
}

/// 树遍历燃料闸（本次修订立）：树端曾**无**步数闸——`当 真 { }` 在 `--tree`
/// （README 称语义基准）下永久挂起，而 VM 干净 die（`d119_fuel_line_and_seg_empty`
/// 只钉 VM 面）。本围栏两件：①两端限值常量等值（机器核「同限」，不必真烧 2e9 步
/// ——树端真烧要数百秒）；②以小限值证机制——消息/行号/码/可接住四面对齐 VM。
#[test]
fn tree_fuel_guard() {
    assert_eq!(
        tansnow::interp::STEP_LIMIT,
        tansnow::vm::STEP_LIMIT,
        "树与 VM 燃料上限须同值（两端同限）"
    );
    let run_limited = |src: &str, limit: u64| -> (Vec<String>, Option<String>) {
        tansnow::interp::with_big_stack(move || {
            let lexed = lexer::lex(src).expect("词法");
            let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("语法");
            let mut it = Interp::new().with_step_limit(limit);
            let err = it.run(&stmts).err().map(|d| d.to_string());
            (it.out, err)
        })
    };
    // ① 死循环须干净 die（消息与 VM 逐字同；行号＝语句行）
    let (_, e) = run_limited("当 真 { }", 1000);
    let e = e.unwrap_or_else(|| panic!("树端死循环应死于燃料"));
    assert!(e.contains("程序步数超限"), "{}", e);
    assert!(e.contains("（第 1 行）"), "行号应取语句行：{}", e);
    // ② 燃料 die **不可接住**（与 VM 同律——`vm.rs` 燃料检查直返 Err，不查 try_stack）：
    //    燃料是活性护栏非程序错误，且计数器全局已越限——接住后下一步立即再 die，
    //    放行接住只会把「干净停」换成「接住→再死」的假恢复。两端同判由本断言钉住。
    let (_, err) = run_limited("尝试 { 当 真 { } } 接住 (e, 码) { 文本：码 }", 1000);
    let err = err.unwrap_or_else(|| panic!("燃料 die 须穿透接住（与 VM 同律）"));
    assert!(err.contains("程序步数超限"), "{}", err);
    // ③ 未触限不得误伤（护栏不是语义面）
    let (out, err) = run_limited("循环 i 从 1 到 100 { }\n文本：【完】", 10_000);
    assert_eq!(err, None, "未触限不得 die：{:?}", err);
    assert_eq!(out, vec!["完".to_string()], "正常程序须跑完");
}

/// Ins 变体面锚（本次修订立）：`Ins` 枚举变体数是「选择器覆盖 op 数」的**事实源**。
/// 手册曾写「51 个 Ins 变体」、§12.1 与 README/总览写「选择器 50 op」——三套数字
/// 并存且与实际 53 变体皆不符（选择器覆盖数因此是虚报）。本锚三件：
/// ①变体数由枚举实扫（增删指令须同批回对文档与本锚）；
/// ②x86/A64 两选择器须**按名**处理全部变体——缺一即「N op 全覆盖」是虚报；
/// ③活文档四处须与实数一致（易腐数由机器钉，不靠人记）。
#[test]
fn ins_variant_coverage_anchor() {
    if internal_docs_absent() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    let bc = read("src/bytecode.rs");
    let st = bc.find("pub enum Ins {").expect("Ins 枚举在册");
    let body = &bc[st..bc[st..].find("\n}").expect("Ins 枚举闭合") + st];
    let mut names: Vec<String> = vec![];
    for l in body.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("#[") {
            continue;
        }
        let name: String = t
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            names.push(name);
        }
    }
    assert_eq!(
        names.len(),
        53,
        "Ins 变体数漂移（实测 {}）——增删指令须同批回对手册/README/总览与本锚：{:?}",
        names.len(),
        names
    );
    for f in ["src/native/cgen.rs", "src/native/cgen_a64.rs"] {
        let src = read(f);
        let missing: Vec<&String> = names
            .iter()
            .filter(|n| !src.contains(&format!("Ins::{n}")))
            .collect();
        assert!(
            missing.is_empty(),
            "{f} 未按名处理以下 Ins 变体——「选择器 N op 全覆盖」即虚报：{missing:?}"
        );
    }
    let shouce = read("手册.md");
    let readme = read("README.md");
    let zonglan = read("docs/项目总览.md");
    for (name, doc, want) in [
        ("手册·§1", &shouce, "选择器 53 个 Ins 变体全覆盖"),
        ("手册·§12.1", &shouce, "选择器 **53 op**"),
        ("README", &readme, "A64 选择器 53 op"),
        ("总览", &zonglan, "选择器 53 op／内置臂 70/70"),
    ] {
        assert!(doc.contains(want), "{name} 未含「{want}」——变体数文档漂移");
    }
    // 反向：旧虚报形不得残存（防「改一处漏三处」）
    for (name, doc, stale) in [
        ("手册", &shouce, "51 个 Ins 变体"),
        ("手册", &shouce, "选择器 **50 op**"),
        ("README", &readme, "A64 选择器 50 op"),
        ("总览", &zonglan, "选择器 50 op／"),
    ] {
        assert!(!doc.contains(stale), "{name} 仍含旧虚报形「{stale}」");
    }
}

/// 随机偏置口径锚（本次修订立）：D215 拒绝采样已兑现（`src/builtins.rs` 实证），
/// 但手册 §10.4 与 `库/集合.tsnow` 曾各留一句失效文（「直接取模映射、真消除待 1.x
/// 换种批」）——与实现及 §10.4 正文自相矛盾，且随标准库分发给用户。本锚两件：
/// ①`库/*.tsnow` 注释禁再称 随机 为取模映射（现行文档面）；②手册须含现行口径句
/// （防回退）。手册 §16 的 D211 历史条目提及旧口径属史实，不在禁面内。
#[test]
fn random_bias_wording_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut bad: Vec<String> = vec![];
    for e in std::fs::read_dir(root.join("库")).expect("库/ 在册") {
        let p = e.unwrap().path();
        if !p.extension().is_some_and(|x| x == "tsnow") {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&p).unwrap();
        for (i, l) in text.lines().enumerate() {
            if l.contains("裸模") {
                bad.push(format!("{name}:{}「{}」", i + 1, l.trim()));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "库注释仍称 随机 为取模映射（D215 已兑现拒绝采样）：{bad:?}"
    );
    let shouce = std::fs::read_to_string(root.join("手册.md")).expect("手册在册");
    assert!(
        shouce.contains("随机 内建映射＝D215 拒绝采样"),
        "手册现行口径句缺失——随机偏置说明回退"
    );
}

/// 行数量级锚（本次修订立）：聚合行数属易腐数（D217），但**量级**是稳定事实——
/// 文档曾把 src 记 5.5 万（实 6.2 万）、自举四源记 2.5 万（实 4.5 万，差近一倍）。
/// D217 的「易腐数禁入活文档」只禁「（NNN 行）」「NNN 项全绿」「.tsnow NNN」三形，
/// 不覆盖「约 N 万行」聚合形——本锚补此缺口：实扫四类行数，断言文档所称量级与之
/// 相差 <0.5 万（跨量级才红，日常增删不噪声），红即同批回对。
#[test]
fn line_magnitude_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    fn walk(dir: &std::path::Path, ext: &str, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, ext, out);
            } else if p.extension().is_some_and(|x| x == ext) {
                out.push(p);
            }
        }
    }
    let lines_of = |ps: &[std::path::PathBuf]| -> usize {
        ps.iter()
            .map(|p| std::fs::read_to_string(p).map(|s| s.lines().count()).unwrap_or(0))
            .sum()
    };
    let mut src = vec![];
    walk(&root.join("src"), "rs", &mut src);
    let mut tests = vec![];
    walk(&root.join("tests"), "rs", &mut tests);
    let four = ["词法器", "解析器", "编译器", "cgen"]
        .iter()
        .map(|n| root.join("自举").join(format!("{n}.tsnow")))
        .collect::<Vec<_>>();
    let boot_top: Vec<std::path::PathBuf> = std::fs::read_dir(root.join("自举"))
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "tsnow"))
        .collect();
    let n_src = lines_of(&src);
    let n_tests = lines_of(&tests);
    let n_four = lines_of(&four);
    let n_boot = lines_of(&boot_top);
    let stated = |doc: &str, marker: &str| -> f64 {
        let at = doc
            .find(marker)
            .unwrap_or_else(|| panic!("文档未找到标记「{marker}」"));
        let rest = &doc[at + marker.len()..];
        let num: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        num.parse()
            .unwrap_or_else(|_| panic!("标记「{marker}」后未读到数字：{rest:.60}"))
    };
    let shenji = read("docs/自举独立性审计.md");
    let mut cases: Vec<(&str, &str, &str, usize)> = vec![
        ("自举审计·自举顶层", &shenji, "`自举/*.tsnow`，约", n_boot),
        ("自举审计·四段", &shenji, "四段全 TanSnow（约", n_four),
    ];
    let zonglan = if root.join("docs/项目总览.md").exists() {
        read("docs/项目总览.md")
    } else {
        String::new()
    };
    if !zonglan.is_empty() {
        let zl = zonglan.as_str();
        cases.extend([
            ("项目总览·四段当前", zl, "当前约", n_four),
            ("项目总览·src", zl, "src 约", n_src),
            ("项目总览·tests", zl, "tests 约", n_tests),
            ("项目总览·自举四源", zl, "自举四源约", n_four),
        ]);
    }
    for (name, doc, marker, actual) in cases {
        let said = stated(doc, marker);
        let real = actual as f64 / 10000.0;
        assert!(
            (said - real).abs() < 0.5,
            "{name}：文档称约 {said} 万行，实测 {actual} 行（{real:.2} 万）——量级漂移须同批回对"
        );
    }
}

fn assert_parity(src: &str, want_out: &[&str], want_err: Option<&str>) {
    let (t_out, t_err) = run_tree(src);
    let (v_out, v_err) = run_vm(src);
    assert_eq!(t_out, v_out, "树/VM stdout 不一致\n{}", src);
    assert_eq!(
        t_out,
        want_out.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "stdout 不符\n{}",
        src
    );
    match want_err {
        Some(needle) => {
            let te = t_err.expect("树应报错");
            let ve = v_err.expect("VM 应报错");
            assert!(te.contains(needle), "树错误缺 {:?}：{}", needle, te);
            assert!(ve.contains(needle), "VM 错误缺 {:?}：{}", needle, ve);
        }
        None => {
            assert!(t_err.is_none(), "树不应报错：{:?}", t_err);
            assert!(v_err.is_none(), "VM 不应报错：{:?}", v_err);
        }
    }
}

/// D023：同帧 错： 必须在树/REPL 也能被接住；旧实现只捕 Err，Throw 原样穿透。
#[test]
fn try_same_frame_throw_caught() {
    let src = r#"尝试 {
  错：【自有错】
} 接住 (e) {
  文本：【接住：】 + e
}
文本：【完了】
"#;
    assert_parity(src, &["接住：自有错", "完了"], None);
}

/// 嵌套同帧错：内层先接，外层再接内层重新抛出的错。
#[test]
fn try_nested_same_frame_throw() {
    let src = r#"尝试 {
  尝试 {
    错：【内】
  } 接住 (e) {
    文本：【内层：】 + e
    错：【外】
  }
} 接住 (e2) {
  文本：【外层：】 + e2
}
"#;
    assert_parity(src, &["内层：内", "外层：外"], None);
}

/// 0.x 台账：`跳出` 穿出 尝试 体时必须收栈。
/// 旧实现：循环内 try 的处理器残留到循环之后，把后续 1/0 吞进旧 handler；
/// handler 里的 `结果 42` 会让函数返回 42 而不是报错。
#[test]
fn try_break_leaves_no_handler() {
    let src = r#"函数 f() {
  循环 i 从 1 到 1 {
    尝试 {
      跳出
    } 接住 (e) {
      结果 42
    }
  }
  文本：1 / 0
  结果 0
}
文本：f()
"#;
    assert_parity(src, &[], Some("除以零"));
}

/// 跳出只收「循环体内新开」的 try：循环外层的 尝试 仍应接住后续错误。
#[test]
fn try_break_keeps_outer_handler() {
    let src = r#"尝试 {
  循环 i 从 1 到 1 {
    尝试 {
      跳出
    } 接住 (e) {
      文本：【内层不该接住】
    }
  }
  文本：1 / 0
} 接住 (e) {
  文本：【外层：】 + e
}
"#;
    assert_parity(src, &["外层：除以零"], None);
}

/// `继续` 同样必须收栈，且不能误伤循环外层的处理器。
#[test]
fn try_continue_leaves_no_handler() {
    let src = r#"函数 f() {
  循环 i 从 1 到 2 {
    尝试 {
      如果 i == 1 { 继续 }
      文本：【体2】
    } 接住 (e) {
      文本：【不该接住】
    }
  }
  文本：1 / 0
  结果 0
}
文本：f()
"#;
    assert_parity(src, &["体2"], Some("除以零"));
}

/// `结果` 穿出 尝试 体时必须收本函数全部 try；返回后调用方的错误不得被残留处理器接住。
#[test]
fn try_return_leaves_no_handler() {
    let src = r#"函数 f() {
  尝试 {
    结果 7
  } 接住 (e) {
    文本：【不该接住】
  }
  结果 0
}
文本：f()
文本：1 / 0
"#;
    assert_parity(src, &["7"], Some("除以零"));
}

/// D023：接住(e) 的变量只属于处理体；try 之后不可见。
#[test]
fn catch_var_scoped_to_handler() {
    let src = r#"尝试 {
  错：【炸】
} 接住 (e) {
  文本：【内：】 + e
}
文本：e
"#;
    assert_parity(src, &["内：炸"], Some("未定义的变量：e"));
}

/// 处理体变量不得写穿外层同名绑定。
#[test]
fn catch_var_does_not_shadow_outer() {
    let src = r#"名 e = 1
尝试 {
  文本：1 / 0
} 接住 (e) {
  文本：【in】
}
文本：e
"#;
    assert_parity(src, &["in", "1"], None);
}

/// D010：同层重名先于求值报错（与树同文）；旧实现静默覆盖。
#[test]
fn block_let_same_scope_duplicate() {
    let src = r#"如果 真 {
  名 y = 1
  名 y = 2
  文本：y
}
"#;
    assert_parity(src, &[], Some("y 已定义，改值请写 y = …"));
}

/// D010：内层 名 遮蔽外层，出块后外层原值可见；旧实现写穿外层槽。
#[test]
fn block_let_inner_shadows_outer() {
    let src = r#"名 x = 0
如果 真 {
  名 x = 1
  如果 真 {
    名 x = 2
  }
  文本：x
}
文本：x
"#;
    assert_parity(src, &["1", "0"], None);
}

/// 兄弟块的局部槽不得串进先前行块的闭包；旧实现槽复用串值。
#[test]
fn sibling_block_closure_no_bleed() {
    let src = r#"名 f = 空
如果 真 {
  名 a = 1
  f = 函数() { 结果 a }
}
如果 真 {
  名 b = 2
}
文本：f()
"#;
    assert_parity(src, &["1"], None);
}

/// D032：循环体内的 名 每轮都是新绑定，闭包各捕各轮；旧实现晚绑定。
#[test]
fn loop_body_closure_per_iteration() {
    let src = r#"名 fs = []
循环 i 从 1 到 3 {
  名 x = i * 10
  追加(fs, 函数() { 结果 x })
}
循环 f 于 fs {
  文本：f()
}
"#;
    assert_parity(src, &["10", "20", "30"], None);
}

// —— 0.x 台账：u16 上限守卫（能力上限类，树后端不设同类限制，故只测 VM）——

/// free_to 为水标记空操作，nregs 曾在超长程序下 u16 回绕 → regs 越界 panic。
/// 现在显式停机，且行号经 Line(u32) 报得准确。
#[test]
fn vm_register_overflow_stops_cleanly() {
    let mut src = String::new();
    for i in 0..70000 {
        src.push_str(&format!("文本：{}\n", i));
    }
    let (_, err) = run_vm(&src);
    let e = err.expect("应显式停");
    assert!(e.contains("寄存器超出上限 65535"), "{}", e);
}

/// 超量局部声明：每声明至少一寄存器且不回收 → nlocals ≤ nregs，寄存器水位必先触顶
/// ——局部槽守卫（D063 那条假护栏）在现有分配模型下不可达，真护栏在此显式停且行号准。
#[test]
fn many_locals_stop_at_register_limit() {
    let mut src = String::from("函数 f(p) {\n");
    for i in 0..70000 {
        src.push_str(&format!("  名 a{} = p\n", i));
    }
    src.push_str("}\n文本：f(1)\n");
    let (_, err) = run_vm(&src);
    let e = err.expect("应显式停");
    assert!(e.contains("寄存器超出上限 65535"), "{}", e);
    assert!(
        e.contains("（第 65536 行）"),
        "行号应准（第 65,536 行）：{}",
        e
    );
}

/// 行号曾是 u16：65,538 行的错误曾报成第 5 行（回绕）。
#[test]
fn vm_line_numbers_beyond_u16() {
    let mut src = String::new();
    for _ in 0..65537 {
        src.push_str("注释：占位\n");
    }
    src.push_str("文本：1 / 0\n");
    let (_, err) = run_vm(&src);
    let e = err.expect("应报错");
    assert!(e.contains("第 65538 行"), "{}", e);
}

/// 数组元素个数 > 65535 曾静默回绕（长度变 0、exit 0）。
#[test]
fn vm_array_count_limit() {
    let items = vec!["1"; 65536].join(",");
    let src = format!("名 a = [{}]\n文本：长度(a)\n", items);
    let (_, err) = run_vm(&src);
    let e = err.expect("应显式停");
    assert!(e.contains("数组元素个数超出上限 65535"), "{}", e);
}

/// D065 行界律：`\n` 是行边界不是内容——尾终止符不产空行、空串零行，
/// 与 切分（按分隔符、保空段）分工（S03/S04 修订后的一致面）。
#[test]
fn split_lines_boundary_law() {
    assert_parity("文本：长度(拆行(【a\\n】))", &["1"], None);
    assert_parity("文本：拆行(【a\\n】)", &["[\"a\"]"], None);
    assert_parity("文本：拆行(【a\\n\\n】)", &["[\"a\", \"\"]"], None);
    assert_parity("文本：拆行(【\\n】)", &["[\"\"]"], None);
    assert_parity("文本：长度(拆行(【】))", &["0"], None);
    assert_parity("文本：拆行(【a\\nb】)", &["[\"a\", \"b\"]"], None);
    // 切分 仍是分隔符语义：尾分隔符产空段（两律并存不矛盾）
    assert_parity("文本：切分(【a\\n】, 【\\n】)", &["[\"a\", \"\"]"], None);
}

/// D065 壳律的机器判据：`引` 的产出必须可还原。
/// 围栏内迷你串解析器（只认 `\" \\ \n \t \r`）——把"可往返"从口号变成裁决。
fn unquote(s: &str) -> Option<String> {
    let mut it = s.chars();
    if it.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    loop {
        match it.next()? {
            '"' => return if it.next().is_none() { Some(out) } else { None },
            '\\' => match it.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                _ => return None,
            },
            c => out.push(c),
        }
    }
}

#[test]
fn quote_roundtrip_law() {
    // (壳内原文, 期望还原出的原始串)
    let cases = [
        ("", ""),
        ("abc", "abc"),
        ("a\"b", "a\"b"),
        ("a\\\\b", "a\\b"),
        ("换\\n行", "换\n行"),
        ("制\\t表", "制\t表"),
        ("中文😀都照原样", "中文😀都照原样"),
    ];
    for (shell, want) in cases {
        let src = format!("文本：引(【{}】)", shell);
        let (out, err) = run_vm(&src);
        assert!(err.is_none(), "{}", src);
        let got = unquote(&out[0]).unwrap_or_else(|| panic!("引 的产出不可解析：{}", out[0]));
        assert_eq!(got, want, "引 不可还原：{}", src);
    }
}

/// D066 接合律：`连接(数组, 分隔符)`——一遍量长一遍拷贝，是 `拆行`/`切分` 的逆运算。
/// 一符一职（D009）：分割归 切分/拆行，接合归 连接，两者互为逆。
#[test]
fn join_semantics_and_inverse() {
    assert_parity("文本：连接(列(), 【,】)", &[""], None);
    assert_parity("文本：连接(列(【a】), 【,】)", &["a"], None);
    assert_parity(
        "文本：连接(列(【a】, 【b】, 【c】), 【,】)",
        &["a,b,c"],
        None,
    );
    assert_parity("文本：连接(列(【a】, 【b】), 【】)", &["ab"], None);
    assert_parity("文本：连接(列(【】, 【】), 【-】)", &["-"], None);
    assert_parity(r"文本：连接(拆行(【x\ny\nz】), 【|】)", &["x|y|z"], None);
    // 互逆：拆行 → 连接 复原（行语义不吃尾终止符，故仅对无尾终止符的串成立）
    assert_parity(r"文本：连接(拆行(【甲\n乙】), 【\n】)", &["甲\n乙"], None);
    assert_parity("文本：连接(切分(【a,b】, 【,】), 【,】)", &["a,b"], None);
    // 诊断：三族文案与原生逐字（此处只钉 VM/树一致）
    assert_parity(
        "文本：连接(列(1), 【,】)",
        &[],
        Some("连接 的元素需要是文字，得到 数"),
    );
    assert_parity(
        "文本：连接(【x】, 【,】)",
        &[],
        Some("连接的第一参数需要是数组，得到 文字"),
    );
    assert_parity("文本：连接(列())", &[], Some("连接 需要 2 个参数"));
}

/// X11 反例防线三条文案逐字（D067）：`=` 赋值陷阱、`结果` 换行、除零——
/// 题面〔示意〕已按实现对齐并补行号，此处把「冻结文案」变成机器判据（D050/D051）。
#[test]
fn x11_defense_messages_exact() {
    // 前两条发生在语法期：assert_parity 假定「能过词法/语法」，故直接对 Diag 取文
    for (src, want) in [
        (
            "如果 x = 5 { }",
            "语法错误：表达式中不能赋值——你是不是想写 ==？（第 1 行）",
        ),
        (
            "函数 f() { 结果\n  5 }",
            "语法错误：结果 后必须同行跟值（无值返回请写 结果 空）（第 1 行）",
        ),
    ] {
        let lexed = lexer::lex(src).expect("词法应过");
        let d = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect_err("应语法错");
        assert_eq!(d.to_string(), want, "文案逐字：{}", src);
    }
    // 第三条是运行期：树/VM 双端同文
    assert_parity("文本：1 / 0", &[], Some("运行时错误：除以零（第 1 行）"));
}

/// D069：零参内置的实参守卫——`参数表`/`时钟` 曾静默忽略多余实参（与其余内置不同权）。
#[test]
fn zero_arg_builtin_arity() {
    assert_parity("文本：参数表(1)", &[], Some("参数表 不需要参数（第 1 行）"));
    assert_parity("文本：时钟(1)", &[], Some("时钟 不需要参数（第 1 行）"));
    // 合法零参形态不受影响
    // 参数表() 的元素数随测试进程 argv 变——只断言「能零参调用且不报错」
    assert_parity("文本：长度(参数表()) >= 0", &["true"], None);
    assert_parity("文本：时钟() > 0", &["true"], None);
}

/// D070 块内函数名预扫（Rust Reference：items 可任意顺序、块内前后皆可引）。
/// 旧行为：块内兄弟函数须先声明后用（前向引用 → 未定义的变量）。
#[test]
fn block_fn_hoist_semantics() {
    assert_parity(
        "如果 真 {\n  函数 a(n) { 结果 b(n) }\n  函数 b(n) { 结果 n + 1 }\n  文本：a(41)\n}",
        &["42"],
        None,
    );
    assert_parity(
        "如果 真 {\n  函数 f(n) { 如果 n <= 1 { 结果 1 } 否则 { 结果 n * f(n - 1) } }\n  文本：f(5)\n}",
        &["120"],
        None,
    );
    // 名 与 函数 混排：槽序由块入口预扫决定，后声明的函数仍可见
    assert_parity(
        "如果 真 {\n  名 a = 7\n  函数 f(x) { 结果 x + a }\n  文本：f(1)\n}",
        &["8"],
        None,
    );
}

/// D070 的边界：**声明行执行之前**就调用——提升槽尚未赋值。
/// 〔裁决 2026-11-02：措辞**不统一**〕——两文案各由机制决定：VM 的调用点不含名字
/// （局部槽匿名），树的动态作用域没有槽；强行统一须把名字带进运行时调用链。
/// 双端皆显式报错，本围栏钉「不静默」而非文案。
#[test]
fn block_fn_call_before_decl_is_explicit() {
    let src = "如果 真 {\n  文本：g()\n  函数 g() { 结果 1 }\n}";
    let (_, te) = run_tree(src);
    let (_, ve) = run_vm(src);
    assert!(te.is_some(), "树应显式报错");
    assert!(ve.is_some(), "VM 应显式报错");
}

/// D072 转码通道：转码(c) → 码点（与 字符 互逆）；单字符文字才受。
#[test]
fn transcode_semantics() {
    assert_parity("文本：转码(【é】)", &["233"], None);
    assert_parity("文本：转码(【一】)", &["19968"], None);
    assert_parity("文本：转码(【😀】)", &["128512"], None);
    assert_parity("文本：字符(转码(【界】))", &["界"], None);
    assert_parity(
        "文本：转码(【ab】)",
        &[],
        Some("转码 的参数需要是单字符文字（第 1 行）"),
    );
    assert_parity(
        "文本：转码(【】)",
        &[],
        Some("转码 的参数需要是单字符文字（第 1 行）"),
    );
    assert_parity(
        "文本：转码(1)",
        &[],
        Some("转码 的参数需要是文字，得到 数（第 1 行）"),
    );
    assert_parity("文本：转码()", &[], Some("转码 需要 1 个参数（第 1 行）"));
}
/// D073：尝试嵌套护栏三方同限（1024）——曾仅原生有界，VM 无界增长、
/// 树以 Rust 栈溢出 abort 代替干净诊断（大栈线程后护栏可达）。
/// 重抛形态验未捕获面：三端同文同行号。
#[test]
fn try_depth_guard_uniform() {
    assert_parity(
        "函数 f(n) {\n  尝试 {\n    f(n + 1)\n  } 接住(e) {\n    错：e\n  }\n}\nf(0)\n",
        &[],
        Some("尝试嵌套过深（护栏 1024）（第 5 行）"),
    );
    // 接住面：护栏错误可被接住打印（stdout，退出 0）
    assert_parity(
        "函数 f(n) {\n  尝试 {\n    f(n + 1)\n  } 接住(e) {\n    文本：e\n  }\n}\nf(0)\n",
        &["尝试嵌套过深（护栏 1024）"],
        None,
    );
}

/// D075（？008 裁定 B）：内置是一等值——裸名/实参位/闭包捕获与调用位同权。
/// 依据：VM/原生早已 LoadBuiltin/TAG_BUILTIN 全通，唯树端缺求值臂；
/// 收窄两后端会删掉既有能力，故取「树追平」而非「三端同禁」。
#[test]
fn d075_builtin_first_class() {
    // 裸名入变量、调用
    assert_parity("名 f = 长度\n文本：f(【abc】)", &["3"], None);
    // 作高阶函数实参
    assert_parity(
        "函数 应用(f, x) { 结果 f(x) }\n文本：应用(长度, 【abc】)",
        &["3"],
        None,
    );
    // 类型/打印/判等（canonical 名同一）
    assert_parity(
        "文本：类型(长度)\n文本：长度\n文本：长度 == 长度\n文本：长度 == 追加",
        &["函数", "〈内置函数〉", "true", "false"],
        None,
    );
    // 英文别名先规范化——与中文名同票
    assert_parity(
        "名 f = length\n文本：f(【梦码】)\n文本：f == 长度",
        &["2", "true"],
        None,
    );
    // 用户定义优先于内置（顶层）
    assert_parity("名 长度 = 7\n文本：长度", &["7"], None);
    // 闭包捕获内置值
    assert_parity(
        "函数 造() { 结果 函数(x) { 结果 长度(x) } }\n名 f = 造()\n文本：f(【abc】)",
        &["3"],
        None,
    );
}

/// D075：块内提升的函数名遮蔽同名内置——声明未执行时读作 空（VM 提升槽同判），
/// 不得穿透到内置值；同层 名 与 函数 同字仍按 D010 报错。
#[test]
fn d075_block_fn_shadow_builtin() {
    assert_parity(
        "如果 真 {\n  名 x = 长度\n  文本：类型(x)\n  函数 长度() { 结果 1 }\n}",
        &["空"],
        None,
    );
    assert_parity(
        "如果 真 {\n  文本：长度()\n  函数 长度() { 结果 1 }\n}",
        &[],
        Some("只能调用函数，得到 空（第 2 行）"),
    );
    assert_parity(
        "如果 真 {\n  名 g = 7\n  函数 g() { 结果 1 }\n}",
        &[],
        Some("g 已定义，改值请写 g = …（第 2 行）"),
    );
}

/// D074：嵌套深度护栏（512）——解析期单点拦截，曾无界（宿主 Rust 栈溢出 abort、
/// 链撞帧护栏出通用文案）。宿主面：词法/语法两族各自取 Diag 对文。
#[test]
fn nesting_guards_512() {
    // 表达式：514 层拒绝（语法错误族），510 层照常求值
    let over = format!("名 a = {}1{}\n", "(".repeat(514), ")".repeat(514));
    let under = format!("名 a = {}1{}\n文本：a\n", "(".repeat(510), ")".repeat(510));
    // D100：深递归（护栏内自由区）一律进大栈线程——D095 方针同款（曾在测试线程
    // 小栈上解析 514 层，临界溢出；与语义无关，属测试装置稳健化）
    let d = tansnow::interp::with_big_stack(|| {
        let lx = lexer::lex(&over).expect("词法应过（护栏在解析器）");
        match parser::parse(&lx.toks, &lx.lines, &lx.cols) {
            Err(d) => d,
            Ok(_) => panic!("应语法错"),
        }
    });
    assert!(
        d.msg.contains("表达式嵌套过深（护栏 512）"),
        "实得 {}",
        d.msg
    );
    assert_parity(&under, &["1"], None);
    // 槽嵌套：514 层拒绝（词法错误族），510 层照常成串
    let s_over = format!("文本：{}1{}\n", "【{".repeat(514), "})】".repeat(514));
    let d2 = tansnow::interp::with_big_stack(|| match lexer::lex(&s_over) {
        Err(d) => d,
        Ok(_) => panic!("应词法错"),
    });
    assert!(d2.msg.contains("槽嵌套过深（护栏 512）"), "实得 {}", d2.msg);
    let s_under = format!("文本：{}1{}\n", "【{".repeat(510), "}】".repeat(510));
    let ok = tansnow::interp::with_big_stack(|| {
        let lxu = lexer::lex(&s_under).expect("510 层槽应过");
        parser::parse(&lxu.toks, &lxu.lines, &lxu.cols).is_ok()
    });
    assert!(ok);
}

/// D077 迭代六律：入口快照＋三域封闭。树/VM 同判。
/// 快照是「元素表浅拷」，不是深拷；循环变量是元素值的绑定，不是容器槽引用。
#[test]
fn d077_iteration_law() {
    // ① 数组：循环中追加不延长本轮；入口长度＝迭代次数
    assert_parity(
        "名 a = [1, 2, 3]\n循环 x 于 a {\n  文本：x\n  追加(a, x)\n}\n文本：长度(a)",
        &["1", "2", "3", "6"],
        None,
    );
    // ② 数组：循环中改元素不改变本轮已取的值
    assert_parity(
        "名 a = [1, 2, 3]\n循环 x 于 a {\n  a[0] = 99\n  文本：x\n}\n文本：a",
        &["1", "2", "3", "[99, 2, 3]"],
        None,
    );
    // ③ 字典：键表快照（插键不延长本轮）；值不快照（d[k] 读到当时的值）
    assert_parity(
        "名 d = {【a】: 1}\n循环 k 于 d {\n  d[【a】] = 9\n  文本：d[k]\n  d[【b】] = 2\n}\n文本：长度(d)",
        &["9", "2"],
        None,
    );
    // ④ 浅快照：元素本身是数组时按别名语义可见
    assert_parity(
        "名 内 = [1]\n名 外 = [内]\n循环 x 于 外 {\n  内[0] = 9\n  文本：x[0]\n}\n文本：内",
        &["9", "[9]"],
        None,
    );
    // ⑤ 序列表达式只求值一次
    assert_parity(
        "名 n = 0\n函数 f() {\n  n += 1\n  结果 [1, 2]\n}\n循环 x 于 f() { 文本：x }\n文本：n",
        &["1", "2", "1"],
        None,
    );
    // ⑥ 同名遮蔽：序列先求值，循环变量后绑定
    assert_parity(
        "名 a = [1, 2]\n循环 a 于 a { 文本：a }\n文本：a",
        &["1", "2", "[1, 2]"],
        None,
    );
    // ⑦ 循环变量赋值不写回容器
    assert_parity(
        "名 a = [[1], [2]]\n循环 x 于 a {\n  x = [9]\n  文本：x\n}\n文本：a",
        &["[9]", "[9]", "[[1], [2]]"],
        None,
    );
    // ⑧ 空容器：零次迭代
    assert_parity(
        "循环 x 于 [] { 文本：x }\n循环 c 于 【】 { 文本：c }\n循环 k 于 {} { 文本：k }\n文本：【done】",
        &["done"],
        None,
    );
    // ⑨ 文字按码点（非字素簇）：emoji 单码点、长度同口径
    assert_parity(
        "名 s = 【a😀b】\n循环 c 于 s { 文本：c }\n文本：长度(s)",
        &["a", "😀", "b", "3"],
        None,
    );
    // ⑩ 字典魔法键不成立：带「下一个」键的字典仍是普通字典（闭域负向保证）
    assert_parity(
        "名 d = {【下一个】: 函数() { 结果 9 }}\n循环 k 于 d { 文本：k }",
        &["下一个"],
        None,
    );
    // ⑪ 继续/跳出：于 循环与范围循环同规
    assert_parity(
        "循环 x 于 [1, 2, 3, 4] {\n  如果 x == 2 { 继续 }\n  如果 x == 4 { 跳出 }\n  文本：x\n}\n文本：【done】",
        &["1", "3", "done"],
        None,
    );
}

/// D077 三域封闭：数/真假/空/函数 → 同一诊断（树/VM 逐字）
#[test]
fn d077_iteration_domain() {
    assert_parity(
        "循环 x 于 1 {\n  文本：x\n}",
        &[],
        Some("于 只能遍历文字/数组/字典，得到 数（第 1 行）"),
    );
    assert_parity(
        "循环 x 于 真 {\n  文本：x\n}",
        &[],
        Some("于 只能遍历文字/数组/字典，得到 真假值（第 1 行）"),
    );
    assert_parity(
        "循环 x 于 空 {\n  文本：x\n}",
        &[],
        Some("于 只能遍历文字/数组/字典，得到 空（第 1 行）"),
    );
    assert_parity(
        "函数 f() { 结果 1 }\n循环 x 于 f {\n  文本：x\n}",
        &[],
        Some("于 只能遍历文字/数组/字典，得到 函数（第 2 行）"),
    );
}

/// D080：运行面单一规范形——源形态只决定语法，不决定值/诊断语言。
/// 英文形态与混合形态都出同一套规范值（true/false、空、中文类型名）与中文诊断。
#[test]
fn d080_runtime_surface_single() {
    assert_parity(
        "text: true\ntext: false\ntext: null\ntext: typeof(1)\ntext: typeof(`a`)\ntext: typeof([])\ntext: typeof({})\ntext: typeof(fn() { result 1 })",
        &["true", "false", "空", "数", "文字", "数组", "字典", "函数"],
        None,
    );
    // 英文形态：诊断仍中文（D080；X06 注文已勘误）
    assert_parity("text: 1 / 0", &[], Some("运行时错误：除以零（第 1 行）"));
    // 混合形态：同一行中英关键字混写，运行面仍单一规范形
    assert_parity(
        "if 真 {\n  text: 1\n}\nname x = 1\ntext: x / 0",
        &["1"],
        Some("运行时错误：除以零（第 5 行）"),
    );
}

/// D081：IO 失败固定中文——不带 OS 原文（随 locale/平台变：Windows 中文＋
/// "(os error N)"、Linux 全英文）。与原生固定文案同形。
#[test]
fn d081_io_diagnostics_fixed() {
    for src in [
        "读文件(【__tan_no_such_file_9f3c.tmp】)",
        "读字节(【__tan_no_such_file_9f3c.bin】)",
    ] {
        let (t_out, t_err) = run_tree(src);
        let (v_out, v_err) = run_vm(src);
        assert!(t_out.is_empty() && v_out.is_empty());
        let te = t_err.expect("树应报错");
        let ve = v_err.expect("VM 应报错");
        for e in [&te, &ve] {
            assert!(e.contains("失败"), "缺固定文案：{}", e);
            assert!(!e.contains("os error"), "OS 原文泄漏：{}", e);
            assert!(!e.contains("No such file"), "OS 原文泄漏：{}", e);
            assert!(!e.contains("系统找不到"), "OS 原文泄漏：{}", e);
        }
    }
    assert_parity(
        "写文件(【__tan_no_such_dir_9f3c/文件.tmp】, 【x】)",
        &[],
        Some("写文件失败"),
    );
}

/// D092（D070 补完）：函数体即块——三案（兄弟后向／声明前显式错／同层同字同文）
#[test]
fn d092_fn_body_hoist_three_backends() {
    // 兄弟后向引用（引用者定义在前）——曾树过/VM die（违反手册 §13「VM 与树逐字同」）
    let fwd = "函数 f() {\n  函数 g() {\n    文本：【g调h】\n    h()\n  }\n  函数 h() {\n    文本：【h内】\n  }\n  g()\n}\nf()\n";
    let (t_out, t_err) = run_tree(fwd);
    let (v_out, v_err) = run_vm(fwd);
    assert!(t_err.is_none(), "树应过：{:?}", t_err);
    assert!(v_err.is_none(), "VM 应过（D092 预扫后）：{:?}", v_err);
    assert_eq!(t_out, v_out, "树/VM 输出应逐字同");
    assert_eq!(t_out, ["g调h", "h内"]);
    // 声明前调用＝两端皆显式错（D070 裁决：措辞分叉不统一，只钉「不静默」）
    let before = "函数 f() {\n  g()\n  函数 g() {\n    文本：【内】\n  }\n}\nf()\n";
    let (b_out_t, b_err_t) = run_tree(before);
    let (b_out_v, b_err_v) = run_vm(before);
    assert!(b_out_t.is_empty() && b_out_v.is_empty());
    assert!(
        b_err_t.is_some() && b_err_v.is_some(),
        "声明前调用两端皆显式错"
    );
    // 同层 名/函数 同字＝同文 die（预扫前 VM 双槽并存不报——D092 对齐树）
    let clash = "函数 f() {\n  名 g = 1\n  函数 g() {\n    文本：【内】\n  }\n}\nf()\n";
    let (_, c_err_t) = run_tree(clash);
    let (_, c_err_v) = run_vm(clash);
    let ct = c_err_t.expect("树应错");
    let cv = c_err_v.expect("VM 应错");
    assert!(ct.contains("g 已定义"), "{}", ct);
    assert!(cv.contains("g 已定义"), "{}", cv);
}

/// D185：改目录（第 63 对）——子进程哨（cwd 是进程属性：in-process 运行会
/// 污染并行测试；Command::current_dir 隔离子进程，改的是子进程的 cwd）。
/// 活径＋die 族（caught）一次钉死；子进程退出码 0＝全部 caught 无未捕获。
#[test]
fn d185_chdir_subprocess() {
    let sandbox = std::path::Path::new("build/vm-sandbox/d185");
    let _ = std::fs::remove_dir_all(sandbox);
    std::fs::create_dir_all(sandbox).unwrap();
    let src = concat!(
        "建目录(【梦ed】)\n",
        "写文件(【梦ed/外.txt】, 【外】)\n",
        "改目录(【梦ed】)\n",
        "文本：读文件(【外.txt】)\n",
        "写文件(【内.txt】, 【内】)\n",
        "文本：读文件(【内.txt】)\n",
        "文本：查找(当前目录(), 【梦ed】) != -1\n",
        "改目录(【..】)\n",
        "文本：读文件(【梦ed/内.txt】)\n",
        "尝试 { 改目录(【梦ed/外.txt】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录(【梦ed/无】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录(1) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录() } 接住 (e, 码) { 文本：e 文本：码 }\n",
    );
    let prog = sandbox.join("主.tsnow");
    std::fs::write(&prog, src).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("主.tsnow")
        .current_dir(sandbox)
        .output()
        .expect("子进程应能启动");
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let want = concat!(
        "外\n",
        "内\n",
        "true\n",
        "内\n",
        "改目录失败\n改目录失败\n",
        "改目录失败\n改目录失败\n",
        "改目录 的参数需要是文字，得到 数\n参数类型\n",
        "改目录 需要 1 个参数：改目录(路径)\n参数个数\n",
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
    let _ = std::fs::remove_dir_all(sandbox);
}

/// D092：入口读源 Err 分支固定中文——曾透 OS 原文（Windows 本地化／Linux 英文，
/// D030「七处入口同违诺」只修了 UTF-8 分支的残缺补完）
#[test]
fn d092_read_src_err_fixed() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("__tan_missing_9f3c.tsnow")
        .output()
        .expect("子进程应能启动");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("读取文件失败"), "实得 {}", err);
    assert!(!err.contains("os error"), "OS 原文泄漏：{}", err);
    assert!(!err.contains("系统找不到"), "OS 原文泄漏：{}", err);
    assert!(!err.contains("No such file"), "OS 原文泄漏：{}", err);
}

/// D095：语句嵌套护栏 256（维护者裁定 A 案）——块体解析期单点拦截，三端同文。
/// 曾三端不对称：宿主无语句护栏（1500 层过、极深有栈溢出悬崖不显式），
/// 自举链约 400 层撞帧护栏 die「递归过深」。
#[test]
fn d095_stmt_depth_guard() {
    let mk = |n: usize| {
        let mut s = String::from("名 计 = 0\n");
        for _ in 0..n {
            s.push_str("如果 真 {\n");
        }
        s.push_str("  计 += 1\n");
        for _ in 0..n {
            s.push_str("}\n");
        }
        s.push_str("文本：计\n");
        s
    };
    // 250 层＝护栏内自由区，树/VM 正常执行
    let (t_out, t_err) = run_tree(&mk(250));
    let (v_out, v_err) = run_vm(&mk(250));
    assert!(t_err.is_none() && v_err.is_none());
    assert_eq!(t_out, v_out);
    assert_eq!(t_out, ["1"]);
    // 258 层＝显式 die，两端同文同位（D074 表达式护栏同形）——
    // parse 的 Err 是预期路径，不走 run_tree/run_vm 辅助（其对 Err expect）
    let src258 = mk(258);
    tansnow::interp::with_big_stack(move || {
        let lx = lexer::lex(&src258).unwrap();
        let te = parser::parse(&lx.toks, &lx.lines, &lx.cols)
            .expect_err("树应 die")
            .to_string();
        let lx2 = lexer::lex(&src258).unwrap();
        let ve = parser::parse(&lx2.toks, &lx2.lines, &lx2.cols)
            .expect_err("VM 应 die")
            .to_string();
        assert!(te.contains("语句嵌套过深（护栏 256）"), "{}", te);
        assert!(ve.contains("语句嵌套过深（护栏 256）"), "{}", ve);
    });
}

/// D097：命名空间库＋成员点——宿主侧语义（v2 展开/别名/私有/成员点脱糖）
#[test]
fn d097_lib_namespace_semantics() {
    let dir = std::path::Path::new("build/bootstrap/libdemo2");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("工具.tsnow"),
        "名 版本 = 7
函数 加倍(n) {
  结果 n * 2
}
名 _内部 = 99
",
    )
    .unwrap();
    // 基本访问＋成员点脱糖为文字键下标
    let (t_out, t_err) = run_tree(
        "库 工具 = 【build/bootstrap/libdemo2/工具.tsnow】
文本：工具.加倍(工具.版本)
",
    );
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["14"]);
    let (v_out, v_err) = run_vm(
        "库 工具 = 【build/bootstrap/libdemo2/工具.tsnow】
文本：工具.加倍(工具.版本)
",
    );
    assert!(v_err.is_none());
    assert_eq!(v_out, ["14"]);
    // 别名共享实例：两绑名指向同一次 IIFE 求值——步() 闭包推进同一 计（1→2）。
    // 快照语义（D097 立法）：模块典的 名 值＝导入时快照——甲.计 是 0 的拷贝，
    // 可变状态经函数访问器（步()）读写；跨名读计不同步是既定形态
    std::fs::write(
        dir.join("计.tsnow"),
        "名 计 = 0
函数 步() {
  计 = 计 + 1
  结果 计
}
",
    )
    .unwrap();
    let (a_out, _) = run_tree(
        "库 甲 = 【build/bootstrap/libdemo2/计.tsnow】
库 乙 = 【build/bootstrap/libdemo2/计.tsnow】
文本：甲.步()
文本：乙.步()
文本：甲.步()
",
    );
    assert_eq!(
        a_out,
        ["1", "2", "3"],
        "别名应共享实例：步() 经同一闭包推进"
    );
    // 私有：_ 前缀不入典——成员点 die（经词法合法、运行期下标缺键）
    let (_, p_err) = run_tree(
        "库 工具 = 【build/bootstrap/libdemo2/工具.tsnow】
文本：工具.内部
",
    );
    assert!(p_err.is_some(), "_ 前缀名应不可见");
    // 成员点与浮点无歧义：数字内 . 已消费
    let (f_out, f_err) = run_tree(
        "名 r = 1.5 + 1
文本：r
",
    );
    assert!(f_err.is_none());
    assert_eq!(f_out, ["2.5"]);
}

/// D096：库（mod）词法期内联——宿主侧语义四案（twin 逐字节在 phase5_bootstrap）
#[test]
fn d096_lib_semantics() {
    let dir = std::path::Path::new("build/bootstrap/libdemo");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("主.tsnow"),
        "库 【工具.tsnow】\n文本：加倍(版本)\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("重.tsnow"),
        "库 【工具.tsnow】\n库 【工具.tsnow】\n文本：加倍(1)\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("中.tsnow"),
        "库 【工具.tsnow】\n函数 三倍(n) {\n  结果 加倍(n) + n\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("嵌.tsnow"), "库 【中.tsnow】\n文本：三倍(5)\n").unwrap();
    std::fs::write(dir.join("循环甲.tsnow"), "库 【循环乙.tsnow】\n").unwrap();
    std::fs::write(dir.join("循环乙.tsnow"), "库 【循环甲.tsnow】\n").unwrap();
    // 基本内联：模块的名与函数全可见
    let (t_out, t_err) = run_tree("库 【build/bootstrap/libdemo/工具.tsnow】\n文本：加倍(版本)\n");
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["14"]);
    let (v_out, v_err) = run_vm("库 【build/bootstrap/libdemo/工具.tsnow】\n文本：加倍(版本)\n");
    assert!(v_err.is_none());
    assert_eq!(v_out, ["14"]);
    // 去重（#pragma once）与嵌套
    let (n_out, _) = run_tree("库 【build/bootstrap/libdemo/工具.tsnow】\n库 【build/bootstrap/libdemo/工具.tsnow】\n文本：加倍(1)\n");
    assert_eq!(n_out, ["2"]);
    let (m_out, _) = run_tree("库 【build/bootstrap/libdemo/中.tsnow】\n文本：三倍(5)\n");
    assert_eq!(m_out, ["15"]);
    // 顶层性：槽内/下标上下文 die（Err 预期路径——不走 expect 辅助）
    let slot_r = lexer::lex("文本：【{库 【x.tsnow】}】\n");
    let d = match slot_r {
        Err(d) => d,
        Ok(_) => panic!("槽内 库 应 die"),
    };
    assert!(d.to_string().contains("只能出现在顶层"), "{}", d);
    // 循环导入：显式 die 同文（经词法入口）
    let src = std::fs::read_to_string(dir.join("循环甲.tsnow")).unwrap();
    let r =
        std::panic::catch_unwind(|| lexer::lex_in(&src, "build/bootstrap/libdemo/循环甲.tsnow"));
    let lexed = match r {
        Ok(Ok(_)) => panic!("循环导入应 die"),
        Ok(Err(d)) => d.to_string(),
        Err(_) => panic!("词法应返回 Err 而非 panic"),
    };
    assert!(lexed.contains("循环导入"), "{}", lexed);
}

/// D328：库引库的别名作用域——v2 模块体里的 `库 别名` 是模块私有绑定，不能把
/// 外层同名别名解析成自引用。旧形 `库 测试`（内部 `库 路径`）后再 `库 路径` 会
/// 发出 `名 路径 = 路径`，报「未定义的变量：路径」；同类：日志→日期、格式化→排版、
/// 域名→_编码/_规范化。本锚同时钉：同作用域的同路径不同别名仍共享实例。
#[test]
fn d328_nested_lib_alias_scope() {
    let cases: [(&str, &[&str]); 5] = [
        (
            "库 测试 = 【库/测试.tsnow】\n库 路径 = 【库/路径.tsnow】\n文本：路径.规整(【a/../b】)\n",
            &["b"],
        ),
        (
            "库 日志 = 【库/日志.tsnow】\n库 日期 = 【库/日期.tsnow】\n文本：日期.闰年判(2024)\n文本：日志.可记(日志.信息级)\n",
            &["true", "true"],
        ),
        (
            "库 格式化 = 【库/格式化.tsnow】\n库 排版 = 【库/排版.tsnow】\n文本：排版.重复(【a】, 3)\n",
            &["aaa"],
        ),
        (
            "库 域名 = 【库/域名.tsnow】\n库 编码 = 【库/编码.tsnow】\n文本：编码.编16([65, 66])\n",
            &["4142"],
        ),
        (
            "库 域名 = 【库/域名.tsnow】\n库 规范化 = 【库/规范化.tsnow】\n文本：规范化.组合形(【abc】)\n",
            &["abc"],
        ),
    ];
    for (src, want) in cases {
        let (t_out, t_err) = run_tree(src);
        assert!(t_err.is_none(), "树：{}\n程序：{}", t_err.unwrap_or_default(), src);
        assert_eq!(t_out, want, "树输出不符\n程序：{}", src);
        let (v_out, v_err) = run_vm(src);
        assert!(v_err.is_none(), "VM：{}\n程序：{}", v_err.unwrap_or_default(), src);
        assert_eq!(v_out, want, "VM 输出不符\n程序：{}", src);
    }
    // 同作用域：同路径不同别名 = 同一实例（D097 保留；不因作用域修复而重载）
    let src = "库 路径 = 【库/路径.tsnow】\n库 路 = 【库/路径.tsnow】\n文本：路.规整(【a/../b】)\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "同作用域别名：{}", t_err.unwrap_or_default());
    assert_eq!(t_out, ["b"]);

    // 状态面：同作用域别名共享一个模块实例（步 1→2）；跨作用域各自实例
    // （A.走 与主作用域 子.步 各从 1 起）。这是 D328 对 D097「同路径共享」
    // 的作用域限定：D097 的「再次 库」仍指同一词法作用域。
    let dir = std::path::Path::new("build/d328_scope");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("计.tsnow"),
        "名 计数 = 0\n函数 步() {\n  计数 = 计数 + 1\n  结果 计数\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("甲.tsnow"),
        "库 子 = 【计.tsnow】\n函数 走() {\n  结果 子.步()\n}\n",
    )
    .unwrap();
    let same_scope = "库 子 = 【build/d328_scope/计.tsnow】\n库 子二 = 【build/d328_scope/计.tsnow】\n文本：子.步()\n文本：子二.步()\n";
    let (s_out, s_err) = run_tree(same_scope);
    assert!(s_err.is_none(), "同作用域状态：{}", s_err.unwrap_or_default());
    assert_eq!(s_out, ["1", "2"]);
    let cross_scope = "库 甲 = 【build/d328_scope/甲.tsnow】\n库 子 = 【build/d328_scope/计.tsnow】\n文本：甲.走()\n文本：子.步()\n";
    let (c_out, c_err) = run_tree(cross_scope);
    assert!(c_err.is_none(), "跨作用域状态：{}", c_err.unwrap_or_default());
    assert_eq!(c_out, ["1", "1"]);
    // 嵌套模块的别名不泄漏：只导入 测试 时，裸 路径 仍未定义
    let (_, leak_err) = run_tree("库 测试 = 【库/测试.tsnow】\n文本：路径.规整(【a/../b】)\n");
    assert!(
        leak_err
            .as_deref()
            .is_some_and(|e| e.contains("未定义的变量：路径")),
        "嵌套别名不应泄漏：{:?}",
        leak_err
    );
}

/// D329：隐形字符三分法（X05 收口）。
/// ① 双向控制集＝Unicode `Bidi_Control` 全集（夹具 DerivedBidiClass 的九种显式格式类＋
///    三个方向记号）——曾手工只认 11 个，漏 U+061C 阿拉伯字母记号；
/// ② 默认可忽略表＝UCD 15.1.0 DerivedCoreProperties 夹具逐码点相等（生成器机器来源）；
/// ③ 代码位置：bidi 剥离＋警告带码位；其它不可见字符一律拒绝，诊断写「U+XXXX（类别）」
///    （曾把裸的零宽字符/不换行空格塞进消息——诊断本身隐形；Go `%#U`／CPython 先例）；
/// ④ 标识符内不可见字符：UAX #31 XID 本就放行（ZWJ/变体选择符/字位填充符）——词法不改，
///    保留并每词警告（Rust `invisible_characters` 同判）；`ab` 与 `a<ZWJ>b` 确为异名；
/// ⑤ 壳/注释内 bidi：照字面保留（D054 不剥离——壳内是数据）＋逐个警告（Clang/GCC
///    `-Wbidi-chars`、Rust `text_direction_codepoint_in_literal` 皆在此处报警）。
#[test]
fn d329_invisible_char_policy() {
    use std::collections::BTreeSet;
    // ① Bidi_Control：夹具九类 ∪ 三记号 ＝ 生成表
    let bidi_txt =
        std::fs::read_to_string("tests/fixtures/idna-15.1.0/DerivedBidiClass.txt").unwrap();
    let mut want: BTreeSet<u32> = [0x061C, 0x200E, 0x200F].into_iter().collect();
    for line in bidi_txt.lines() {
        let Some((f, rest)) = line.split_once(';') else {
            continue;
        };
        let class = rest.split('#').next().unwrap().trim();
        if matches!(
            class,
            "LRE" | "LRO" | "RLE" | "RLO" | "PDF" | "LRI" | "RLI" | "FSI" | "PDI"
        ) {
            let f = f.trim();
            let (lo, hi) = f.split_once("..").unwrap_or((f, f));
            let lo = u32::from_str_radix(lo, 16).unwrap();
            let hi = u32::from_str_radix(hi, 16).unwrap();
            want.extend(lo..=hi);
        }
    }
    let got: BTreeSet<u32> = (0u32..=0x10FFFF)
        .filter(|c| char::from_u32(*c).is_some_and(tansnow::lexer_xid::bidi_control))
        .collect();
    assert_eq!(got, want, "Bidi_Control 表须与夹具同集");
    assert_eq!(got.len(), 12);

    // ② Default_Ignorable_Code_Point：夹具逐码点相等
    let dcp =
        std::fs::read_to_string("tests/fixtures/grapheme-15.1.0/DerivedCoreProperties.txt")
            .unwrap();
    let mut want_di: BTreeSet<u32> = BTreeSet::new();
    for line in dcp.lines() {
        let Some((f, rest)) = line.split_once(';') else {
            continue;
        };
        if rest.split('#').next().unwrap().trim() != "Default_Ignorable_Code_Point" {
            continue;
        }
        let f = f.trim();
        let (lo, hi) = f.split_once("..").unwrap_or((f, f));
        let lo = u32::from_str_radix(lo, 16).unwrap();
        let hi = u32::from_str_radix(hi, 16).unwrap();
        want_di.extend(lo..=hi);
    }
    let got_di: BTreeSet<u32> = (0u32..=0x10FFFF)
        .filter(|c| char::from_u32(*c).is_some_and(tansnow::lexer_xid::default_ignorable))
        .collect();
    assert_eq!(got_di, want_di, "Default_Ignorable 表须与夹具同集");
    assert!(got.is_subset(&got_di), "Bidi_Control ⊂ Default_Ignorable");

    // ③ 代码位置：bidi 剥离＋带码位警告（含曾漏的 U+061C）
    let lexed = lexer::lex("文本：\u{202E}【正常输出】\n文本：\u{061C}【阿拉伯记号】\n").unwrap();
    let msgs: Vec<&str> = lexed.warns.iter().map(|w| w.1.as_str()).collect();
    assert_eq!(
        msgs,
        [
            "代码含双向控制字符 U+202E，已剥离",
            "代码含双向控制字符 U+061C，已剥离"
        ]
    );
    let (out, err) = run_tree("文本：\u{202E}【正常输出】\n");
    assert!(err.is_none(), "{}", err.unwrap_or_default());
    assert_eq!(out, ["正常输出"]);
    // 其它不可见字符：拒绝，且诊断写码位与类别（修复前消息里只有裸字符）
    for (src, needle) in [
        ("文本：1\u{200B}2\n", "未知的符号 U+200B（零宽字符）"),
        ("名 a = 1\u{00A0}+ 2\n", "未知的符号 U+00A0（空白字符）"),
        ("名 a = 1\u{3000}+ 2\n", "未知的符号 U+3000（空白字符）"),
        ("名 a = 1\u{0000}\n", "未知的符号 U+0000（控制字符）"),
        ("文本：\u{2060}【x】\n", "未知的符号 U+2060（零宽字符）"),
        ("文本：\u{FEFF}【x】\n", "未知的符号 U+FEFF（字节序标记）"),
        ("文本：\u{E0020}【x】\n", "未知的符号 U+E0020（标签字符）"),
        ("文本：\u{FE0F}【x】\n", "未知的符号 U+FE0F（变体选择符）"),
        ("文本：\u{00AD}【x】\n", "未知的符号 U+00AD（软连字符）"),
        ("文本：\u{0085}【x】\n", "未知的符号 U+0085（行分隔符）"),
    ] {
        let err = lexer::lex(src)
            .err()
            .map(|d| d.to_string())
            .unwrap_or_default();
        assert!(err.contains(needle), "{} 应拒绝：{}", needle, err);
    }
    // 可见字符照旧原样（D328 前 pin：未知的符号 @）
    let err = lexer::lex("文本：@【x】\n")
        .err()
        .map(|d| d.to_string())
        .unwrap_or_default();
    assert!(err.contains("未知的符号 @"), "{}", err);
    // 全集矩阵：默认可忽略的每个码点在代码位置——12 个 bidi 剥离＋警告；其余要么被
    // 拒绝，要么被标识符吸收（④）但必有警告——绝不静默放行
    for cp in &got_di {
        let c = char::from_u32(*cp).unwrap();
        let src = format!("名 甲 = 1 + {c}2\n");
        match lexer::lex(&src) {
            Ok(l) => assert!(
                !l.warns.is_empty(),
                "U+{cp:04X} 代码位置不应静默放行"
            ),
            Err(_) if !got.contains(cp) => {}
            Err(d) => panic!("bidi 应剥离而非拒绝 U+{cp:04X}：{}", d),
        }
    }

    // ④ 标识符内不可见字符：保留＋每词一警
    let lexed = lexer::lex("名 a\u{200D}b = 1\n").unwrap();
    assert!(
        lexed
            .warns
            .iter()
            .any(|w| w.1 == "标识符含不可见字符 U+200D（零宽字符）"),
        "{:?}",
        lexed.warns
    );
    let src = "名 ab = 1\n名 a\u{200D}b = 2\n文本：ab + a\u{200D}b\n";
    let (out, err) = run_tree(src);
    assert!(err.is_none(), "{}", err.unwrap_or_default());
    assert_eq!(out, ["3"], "ab 与 a<ZWJ>b 是两个标识符");
    let lexed = lexer::lex(src).unwrap();
    assert_eq!(lexed.warns.len(), 2, "声明与引用各一警：{:?}", lexed.warns);
    // 整词皆隐形（字位填充符是 XID_Start）同样报警；成员名与库绑名同判
    for src in [
        "名 \u{3164} = 1\n",
        "名 m = 1\n文本：m.\u{3164}\n",
        "库 \u{3164} = 【库/测试.tsnow】\n",
    ] {
        let lexed = lexer::lex(src).unwrap();
        assert!(
            lexed.warns.iter().any(|w| w.1.contains("标识符含不可见字符 U+3164")),
            "{}：{:?}",
            src,
            lexed.warns
        );
    }

    // ⑤ 壳/注释：保留＋警告；槽内仍按代码位置剥离；B 类在壳内静默（emoji 变体选择符是合法数据）
    let src = "文本：【x\u{202E}y】\n文本：`a\u{202A}b`\n注释：c\u{2066}d\n文本：【k{1 + \u{202E}2}】\n文本：【\u{200D}】\n";
    let lexed = lexer::lex(src).unwrap();
    let msgs: Vec<&str> = lexed.warns.iter().map(|w| w.1.as_str()).collect();
    assert_eq!(
        msgs,
        [
            "字面量含双向控制字符 U+202E",
            "字面量含双向控制字符 U+202A",
            "注释含双向控制字符 U+2066",
            "代码含双向控制字符 U+202E，已剥离"
        ]
    );
    let (out, err) = run_tree(src);
    assert!(err.is_none(), "{}", err.unwrap_or_default());
    assert_eq!(out, ["x\u{202E}y", "a\u{202A}b", "k3", "\u{200D}"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "VM：{}", v_err.unwrap_or_default());
    assert_eq!(v_out, out, "树/VM 同值");
}

/// D030-bis（2026-11-04）：库文件同规剥 BOM——主入口 X12 剥离（D030），库路径
/// 曾「未知的符号」die（宿主与自举词法器两端同缺；链侧由换种＋bootstrap twin 覆盖）。
#[test]
fn d030_bis_bom_lib() {
    let dir = std::path::Path::new("build/bootstrap/libdemo");
    std::fs::create_dir_all(dir).unwrap();
    // 净库与 BOM 库内容逐字同（仅文件头差一个 U+FEFF）
    let body = "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n";
    std::fs::write(dir.join("净工具.tsnow"), body).unwrap();
    let mut bom = String::from("\u{FEFF}");
    bom.push_str(body);
    std::fs::write(dir.join("带BOM工具.tsnow"), bom).unwrap();
    // 修复前：词法错误「未知的符号」；修复后：与净库同语义（树/VM 双端）
    let (t_out, t_err) =
        run_tree("库 【build/bootstrap/libdemo/带BOM工具.tsnow】\n文本：加倍(版本)\n");
    assert!(t_err.is_none(), "{}", t_err.unwrap_or_default());
    assert_eq!(t_out, ["14"]);
    let (v_out, v_err) =
        run_vm("库 【build/bootstrap/libdemo/带BOM工具.tsnow】\n文本：加倍(版本)\n");
    assert!(v_err.is_none());
    assert_eq!(v_out, ["14"]);
    // token 流与净库逐字一致（BOM 不留痕；行号不因剥离漂移）
    let src = std::fs::read_to_string(dir.join("带BOM工具.tsnow")).unwrap();
    let a = lexer::lex_in(&src, "build/bootstrap/libdemo/带BOM工具.tsnow").unwrap();
    let clean = std::fs::read_to_string(dir.join("净工具.tsnow")).unwrap();
    let b = lexer::lex_in(&clean, "build/bootstrap/libdemo/净工具.tsnow").unwrap();
    assert_eq!(
        lexer::token_lines(&a),
        lexer::token_lines(&b),
        "BOM 库 token 流应与净库逐字一致"
    );
    // 对照锚一：主文件 BOM 静默剥离（X12）不回归
    let (m_out, m_err) = run_tree("\u{FEFF}文本：【主】\n");
    assert!(m_err.is_none());
    assert_eq!(m_out, ["主"]);
    // 对照锚二：壳内 U+FEFF 照字面（D009 三位置——剥离只在文件头，壳内永不归一）
    let (s_out, s_err) = run_tree("文本：【\u{FEFF}留】\n");
    assert!(s_err.is_none());
    assert_eq!(s_out, ["\u{FEFF}留"]);
}

// ── D098 ─────────────────────────────────────────────────────────────────────

/// D098：顶层函数重定义——树端与 VM 同判报错（曾树端静默覆盖、VM die，行为分裂）
#[test]
fn d098_top_level_fn_redefinition() {
    let src = "函数 f() {\n  结果 1\n}\n函数 f() {\n  结果 2\n}\n文本：f()\n";
    let (_, t_err) = run_tree(src);
    let te = t_err.expect("树端顶层函数重定义应报错");
    assert!(te.contains("已定义"), "{}", te);
    let (_, v_err) = run_vm(src);
    let ve = v_err.expect("VM 顶层函数重定义应报错");
    assert!(ve.contains("已定义"), "{}", ve);
}

/// D098：i64::MIN 取负——升 BigInt（曾 Small 路径 debug panic/release 回绕出负值）
#[test]
fn d098_neg_i64_min() {
    let src = "名 a = -9223372036854775807 - 1\n文本：-a\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["9223372036854775808"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["9223372036854775808"]);
}

/// D098：嵌套壳槽——共享深度预算后普通输入不受影响（防 A14 修复回归）
#[test]
fn d098_nested_slot_basic() {
    // 嵌套壳：外层【】含槽 { 【内{3}】 }，内层壳再含槽 {3}（昙雪字符串壳为【】/`）
    let src = "文本：【外{ 【内{3}】 }圈】\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["外内3圈"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["外内3圈"]);
}

// ── D098 立法组 ──────────────────────────────────────────────────────────────

/// D098 立法一：求值顺序从左到右——被调表达式先于实参（Rust Reference/Python 同）
#[test]
fn d098_call_eval_order() {
    // 被调含副作用：先「被调」后「实参」
    let src = "函数 被调() {\n  文本：【被调】\n  结果 函数(x) { 结果 x }\n}\n函数 实参() {\n  文本：【实参】\n  结果 1\n}\n文本：被调()(实参())\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["被调", "实参", "1"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["被调", "实参", "1"]);
}

/// D098 立法一：链式比较短路——前段为假时后续操作数不求值（Python 官方语义）
#[test]
fn d098_chain_short_circuit() {
    let src = "函数 吵() {\n  文本：【吵】\n  结果 5\n}\n文本：2 < 1 < 吵()\n文本：1 < 2 < 吵()\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    // 第一组：2<1 假 → 短路，吵不执行；第二组：1<2 真 → 吵执行（返 5），2<5 真
    assert_eq!(t_out, ["false", "吵", "true"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["false", "吵", "true"]);
}

/// D098 立法二④：块深护栏——函数体内 库 die（库法总则「仅顶层」补齐）
#[test]
fn d098_lib_inside_fn_dies() {
    let src = "函数 f() {\n  库 【x.tsnow】\n}\n";
    match lexer::lex(src) {
        Err(d) => assert!(d.to_string().contains("只能出现在顶层"), "{}", d),
        Ok(_) => panic!("函数体内 库 应 die"),
    }
}

/// D098 立法二①：路径词法规范化——`./` 形态与裸名共享去重（副作用一次）
#[test]
fn d098_dedup_normalized() {
    let dir = "build/bootstrap/libd098";
    let _ = std::fs::create_dir_all(dir);
    std::fs::write(
        format!("{}/工具.tsnow", dir),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n",
    )
    .unwrap();
    let src = format!(
        "库 【{}/./工具.tsnow】\n库 【{}/工具.tsnow】\n文本：加倍(1)\n",
        dir, dir
    );
    let (t_out, t_err) = run_tree(&src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["2"]);
    let (v_out, v_err) = run_vm(&src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["2"]);
}

/// D098 立法二②：v1 内联先装、v2 命名空间后绑 → 显式 die（曾静默重装载）
#[test]
fn d098_v1_then_v2_dies() {
    let dir = "build/bootstrap/libd098b";
    let _ = std::fs::create_dir_all(dir);
    std::fs::write(format!("{}/工具.tsnow", dir), "名 版本 = 7\n").unwrap();
    let src = format!(
        "库 【{}/工具.tsnow】\n库 工具 = 【{}/工具.tsnow】\n",
        dir, dir
    );
    match lexer::lex_in(&src, "主.tsnow") {
        Err(d) => assert!(d.to_string().contains("已以内联方式装载"), "{}", d),
        Ok(_) => panic!("v1 先装 + v2 后绑应 die"),
    }
}

/// D098 立法二③（宿主对齐）：库路径含转义 → die（库法总则「转义 die」）
#[test]
fn d098_lib_path_escape_dies() {
    match lexer::lex("库 【a\\tb.tsnow】\n") {
        Err(d) => assert!(d.to_string().contains("转义"), "{}", d),
        Ok(_) => panic!("库路径转义应 die"),
    }
}

// ── D099 NFC 归一与 D9 缺口补测 ─────────────────────────────────────────────

/// D099：绑名/成员名与普通标识符同走 NFC——分解形与预组合形互认（Rust 同法）
#[test]
fn d099_nfc_bind_and_member() {
    let dir = "build/bootstrap/libd099";
    let _ = std::fs::create_dir_all(dir);
    // 模块内顶层名 café（预组合 U+00E9）
    std::fs::write(
        format!("{}/m.tsnow", dir),
        "名 caf\u{00e9} = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n",
    )
    .unwrap();
    // 绑名用分解形（cafe + U+0301）、成员名也用分解形——归一后与预组合形相等
    let bind_decomposed = "caf\u{0065}\u{0301}";
    let member_decomposed = "caf\u{0065}\u{0301}";
    let src = format!(
        "库 {} = 【{}/m.tsnow】\n文本：{}.{}\n文本：{}.加倍(1)\n",
        bind_decomposed, dir, bind_decomposed, member_decomposed, bind_decomposed
    );
    let (t_out, t_err) = run_tree(&src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["7", "2"]);
    let (v_out, v_err) = run_vm(&src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["7", "2"]);
}

/// D099/D1：深链等价路径（x/../）共享去重——曾字面不等导致重复装载「已定义」die
#[test]
fn d099_dedup_deep_parent() {
    let dir = "build/bootstrap/libd099b";
    let _ = std::fs::create_dir_all(dir);
    std::fs::write(format!("{}/工具.tsnow", dir), "名 版本 = 7\n").unwrap();
    let src = format!(
        "库 【{}/不存在的子目录/../工具.tsnow】\n库 【{}/工具.tsnow】\n文本：版本\n",
        dir, dir
    );
    let (t_out, t_err) = run_tree(&src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["7"]);
    let (v_out, v_err) = run_vm(&src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["7"]);
}

/// D099/D2：点号前项不可结束 → 显式 die（曾原地死循环；宿主同判）
#[test]
fn d099_leading_dot_dies() {
    for src in ["名 a = .5\n", "名 a = 1 + .x\n"] {
        match lexer::lex(src) {
            Err(d) => assert!(d.to_string().contains("数字不能以点开头"), "{}", d),
            Ok(_) => panic!("{} 应 die", src),
        }
    }
}

// ── A5-B 混合比较精确化（CPython「No Silent Precision Sacrifices」同法）─────────

/// A5-B：超 2^53 的整数与浮点比较按精确有理数域——不再出现
/// 「== 假而 <= 真」的自相矛盾（曾大小比较走 f64 舍入）
#[test]
fn a5b_exact_mixed_order() {
    let src = "名 a = 1152921504606846977\n\
               文本：a == 2.0^60\n\
               文本：a <= 2.0^60\n\
               文本：a >= 2.0^60\n\
               文本：a > 2.0^60\n\
               文本：a < 2.0^60\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["false", "false", "true", "true", "false"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["false", "false", "true", "true", "false"]);
}

/// A5-B：巨大整数对浮点不再因「超出浮点范围」die——按精确序给值
#[test]
fn a5b_huge_int_no_die() {
    let src = "名 大 = 10^400\n\
               文本：大 > 1.5\n\
               文本：大 < 1.5\n\
               文本：0 - 大 < 0 - 1.5\n\
               文本：1.5 > 大\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["true", "false", "true", "false"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["true", "false", "true", "false"]);
}

/// A5-B：非整值浮点的邻域判序（trunc 相等时按小数部分定序，正负对称）
#[test]
fn a5b_fractional_neighborhood() {
    let src = "文本：3 < 3.5\n\
               文本：4 > 3.5\n\
               文本：3 <= 3.5\n\
               文本：0 - 3 > 0 - 3.5\n\
               文本：0 - 4 < 0 - 3.5\n\
               文本：9007199254740993 > 9007199254740992.0\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_err.is_none(), "{}", t_err.unwrap());
    assert_eq!(t_out, ["true", "true", "true", "true", "true", "true"]);
    let (v_out, v_err) = run_vm(src);
    assert!(v_err.is_none(), "{}", v_err.unwrap_or_default());
    assert_eq!(v_out, ["true", "true", "true", "true", "true", "true"]);
}

/// D101：默认参数在 callee 帧求值（D016 Ruby 模型）——前参可见、
/// 定义域可见、调用方局部不泄漏。曾按 caller 作用域求值，形成动态作用域：
/// `f(a, b = a + 1)` 在树端取调用方的 a（101），VM/原生取形参（2）。
#[test]
fn d101_default_param_scope() {
    let ok = "名 a = 100\n\
              函数 f(a, b = a + 1) { 结果 b }\n\
              文本：f(1)\n\
              文本：f(1, 5)\n";
    assert_parity(ok, &["2", "5"], None);

    let leak = "函数 f(x = z) { 结果 x }\n\
                函数 outer() {\n\
                  名 z = 7\n\
                  结果 f()\n\
                }\n\
                文本：outer()\n";
    let (t_out, t_err) = run_tree(leak);
    assert!(t_out.is_empty());
    let te = t_err.expect("树应报错");
    assert!(te.contains("未定义的变量：z"), "树错误：{}", te);
    let (v_out, v_err) = run_vm(leak);
    assert!(v_out.is_empty());
    let ve = v_err.expect("VM 应报错");
    assert!(ve.contains("未定义的变量：z"), "VM 错误：{}", ve);
}

/// D102：容器深比较 1000 层上限（显式诊断）；环对由已访集先判等、不计深度。
#[test]
fn d102_deep_eq_cap() {
    let cyc = "名 a = []\n追加(a, a)\n名 b = []\n追加(b, b)\n文本：a == b\n";
    assert_parity(cyc, &["true"], None);

    let ok = "名 a = 1\n循环 i 从 1 到 200 { a = [a] }\n\
              名 b = 1\n循环 i 从 1 到 200 { b = [b] }\n文本：a == b\n";
    assert_parity(ok, &["true"], None);

    let deep = "名 a = 1\n循环 i 从 1 到 1200 { a = [a] }\n\
                名 b = 1\n循环 i 从 1 到 1200 { b = [b] }\n文本：a == b\n";
    let (t_out, t_err) = run_tree(deep);
    assert!(t_out.is_empty());
    assert!(t_err
        .expect("树应报错")
        .contains("比较过深（上限 1000 层）"));
    let (v_out, v_err) = run_vm(deep);
    assert!(v_out.is_empty());
    assert!(v_err
        .expect("VM 应报错")
        .contains("比较过深（上限 1000 层）"));
}

/// D103：CLI 用户参数表与旗标位置无关（曾按 argv 基址推算，吞掉首个实参并把
/// `--tree` 当数据）；`--tree` 无文件须显式用法错，不得静默进 REPL。
#[test]
fn d103_cli_args_and_missing_file() {
    use std::process::Command;
    let src = std::env::temp_dir().join(format!("tan_d103_args_{}.tsnow", std::process::id()));
    std::fs::write(
        &src,
        "名 p = 参数表()\n文本：长度(p)\n循环 x 于 p { 文本：x }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&src)
        .arg("甲")
        .arg("--tree")
        .arg("乙")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "2\n甲\n乙\n",
        "旗标中置时参数表错位"
    );

    let out2 = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--tree")
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("需要源文件"),
        "缺文件应显式用法：{:?}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let _ = std::fs::remove_file(&src);
}

/// D182：CLI 缺源＝用法错——`--doc` 不得 panic、`--check` 不得静默进 REPL。
/// （曾：`--doc` 缺源在守卫前取 `file_args[0]` → panic exit 101；`--check` 漏于
///  用法错守卫 → 缺源时进 REPL，exit 0——CI/编辑器面「静默成功」比报错更危险。）
#[test]
fn d182_cli_missing_source_is_usage_error() {
    use std::process::Command;
    for flag in ["--doc", "--check", "--tree", "--dump", "--native", "--ast", "--code"] {
        let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg(flag)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{} 缺源应报用法错（exit 1），实得 {:?}",
            flag,
            out.status.code()
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("需要源文件"),
            "{} 缺源应显式用法：{:?}",
            flag,
            err
        );
        assert!(
            !err.contains("panicked"),
            "{} 缺源不得 panic：{:?}",
            flag,
            err
        );
    }
}

/// D104：同名参数＝同层重名，解析期显式拒绝（曾静默取末值）
#[test]
fn d104_dup_param_rejected() {
    let l = lexer::lex("函数 f(a, a) { 结果 a }").unwrap();
    let e = parser::parse(&l.toks, &l.lines, &l.cols)
        .expect_err("重复参数应拒绝")
        .to_string();
    assert!(e.contains("参数名重复：a"), "诊断：{}", e);
}

/// D105：跳出/继续不在循环内——语句点报运行期错，可被尝试接住（与 VM/原生同判）
#[test]
fn d105_control_flow_catchable() {
    let src = "尝试 { 跳出 } 接住 (e) { 文本：e }\n\
               尝试 { 继续 } 接住 (e) { 文本：e }\n";
    assert_parity(src, &["跳出 不在循环内", "继续 不在循环内"], None);
}

/// D105：递归过深文案与 VM/原生同形（栈层数＋顶层函数名）
#[test]
fn d105_recursion_message() {
    let src = "函数 f(n) {\n  如果 n == 0 { 结果 0 }\n  结果 1 + f(n - 1)\n}\n文本：f(3000)\n";
    let (t_out, t_err) = run_tree(src);
    assert!(t_out.is_empty());
    assert!(
        t_err
            .expect("树应报错")
            .contains("递归过深（栈 2001 层，顶层 f）"),
        "树文案缺栈/名"
    );
    let (v_out, v_err) = run_vm(src);
    assert!(v_out.is_empty());
    assert!(v_err
        .expect("VM 应报错")
        .contains("递归过深（栈 2001 层，顶层 f）"));
}

/// D105：模块 v1/v2 混用双向显式拒绝（曾只拦 v1→v2，v2→v1 静默跳过）
#[test]
fn d105_module_mix_symmetry() {
    let dir = std::env::temp_dir().join(format!("tan_mod_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("m.tsnow"), "名 版本 = 1\n").unwrap();
    let main = dir.join("主.tsnow");
    let p = main.to_string_lossy().to_string();

    let v2v1 = "库 工 = 【m.tsnow】\n库 【m.tsnow】\n";
    let e1 = match lexer::lex_in(v2v1, &p) {
        Ok(_) => panic!("v2→v1 混用应拒绝"),
        Err(d) => d.to_string(),
    };
    assert!(e1.contains("路径已以命名空间方式装载"), "v2→v1：{}", e1);

    let v1v2 = "库 【m.tsnow】\n库 工 = 【m.tsnow】\n";
    let e2 = match lexer::lex_in(v1v2, &p) {
        Ok(_) => panic!("v1→v2 混用应拒绝"),
        Err(d) => d.to_string(),
    };
    assert!(e2.contains("路径已以内联方式装载"), "v1→v2：{}", e2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// D107 错误值：码矩阵围栏（树/VM 双端逐字——封闭 slug 集的代表性抽样；
/// 原生面由 d107_errcode_native 与 bootstrap twin 承担）。
#[test]
fn d107_errcode_codes() {
    // (源码, 期望输出行, 期望码)——每类一条；顺序＝码表叙事序
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "尝试 { 文本：1/0 } 接住 (e, 码) { 文本：码 }",
            &["除零"],
            "除零",
        ),
        (
            "尝试 { 名 a = [1] 文本：a[5] } 接住 (e, 码) { 文本：码 }",
            &["下标越界"],
            "下标越界",
        ),
        (
            "尝试 { 名 d = {} 文本：d[【k】] } 接住 (e, 码) { 文本：码 }",
            &["键缺失"],
            "键缺失",
        ),
        (
            "尝试 { 文本：未定义名 } 接住 (e, 码) { 文本：码 }",
            &["未定义变量"],
            "未定义变量",
        ),
        (
            "尝试 { 名 x = 1 名 x = 2 } 接住 (e, 码) { 文本：码 }",
            &["重定义"],
            "重定义",
        ),
        (
            "尝试 { 长度(1, 2) } 接住 (e, 码) { 文本：码 }",
            &["参数个数"],
            "参数个数",
        ),
        (
            "尝试 { 名 x = 1 文本：x + 【文】 } 接住 (e, 码) { 文本：码 }",
            &["类型不符"],
            "类型不符",
        ),
        (
            "尝试 { 循环 x 于 5 { } } 接住 (e, 码) { 文本：码 }",
            &["迭代域"],
            "迭代域",
        ),
        (
            "尝试 { 如果 1 { } } 接住 (e, 码) { 文本：码 }",
            &["条件非真假"],
            "条件非真假",
        ),
        (
            "尝试 { 跳出 } 接住 (e, 码) { 文本：码 }",
            &["循环外"],
            "循环外",
        ),
        (
            "尝试 { 错：【我的错】 } 接住 (e, 码) { 文本：码 }",
            &["自定"],
            "自定",
        ),
        (
            "尝试 { 名 组 = [1, 2] 文本：组[3] } 接住 (e, 码) { 文本：e\n文本：类型(码) }",
            &["数组下标越界：3（长度 2）", "文字"],
            "下标越界",
        ),
    ];
    for (src, want_out, _want_code) in cases {
        let (t_out, t_err) = run_tree(src);
        assert!(
            t_err.is_none(),
            "树 die：{} —— {}",
            src,
            t_err.unwrap_or_default()
        );
        assert_eq!(t_out, *want_out, "树 stdout：{}", src);
        // 码本身出现在输出尾行即 want_out 末行 == want_code（除双行案）
        let (v_out, v_err) = run_vm(src);
        assert!(
            v_err.is_none(),
            "VM die：{} —— {}",
            src,
            v_err.unwrap_or_default()
        );
        assert_eq!(v_out, *want_out, "VM stdout：{}", src);
    }
    // 单形态一字不改（D044）：e 恒文字消息
    let (t_out, t_err) = run_tree("尝试 { 1/0 } 接住 (只e) { 文本：只e }");
    assert!(t_err.is_none());
    assert_eq!(t_out, ["除以零"]);
    // 双形态作用域：码 不出 接住 体（D023 作用域形——体后不可见）
    let (t_out, t_err) = run_tree("尝试 { } 接住 (e, 码) { }\n文本：【后】\n");
    assert!(t_err.is_none(), "{}", t_err.unwrap_or_default());
    assert_eq!(t_out, ["后"]);
    // 函数外不可接住（Ret 补收 try——0.x 台账；三端一致，上轮探针实测）
    let (_t_out, t_err) = run_tree("尝试 { 结果 1 } 接住 (e, 码) { 文本：【不应达】 }");
    assert!(t_err.is_some(), "顶层 结果 不应被接住");
    assert!(t_err.unwrap().contains("结果 不在函数内"));
}

/// D107 码表覆盖围栏：扫描 src/*.rs 的 Diag::run/lex/parse 字面量——
/// 占位符折叠后 classify 必须命中专名（≠ 其他）。词法/语法 kind 豁免
/// （不可接住——码随 locale 批另议）；防御位显式白名单。
#[test]
fn d107_errcode_table_covers_sites() {
    use tansnow::errcode;
    let files = [
        "src/ops.rs",
        "src/builtins.rs",
        "src/interp.rs",
        "src/vm.rs",
        "src/bytecode.rs",
        "src/lexer.rs",
        "src/parser.rs",
        "src/main.rs",
        "src/value.rs",
        "src/ast.rs",
    ];
    // 防御位（不可达/兜底）白名单——classify 允许得 其他
    let defensive = ["无法回调：没有调用帧", "排序 的键函数形缺少求值上下文"];
    let mut checked = 0usize;
    for f in files {
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("读 {}：{}", f, e));
        let mut i = 0usize;
        while let Some(off) = text[i..]
            .find("Diag::run(")
            .or_else(|| text[i..].find("Diag::lex("))
            .or_else(|| text[i..].find("Diag::parse("))
        {
            let abs = i + off;
            let kind_lex_or_parse =
                text[abs..].starts_with("Diag::lex(") || text[abs..].starts_with("Diag::parse(");
            // 找调用后的首个字符串字面量（≤160 字符内；越过即视为非字面量站点）
            let hi = {
                let h = (abs + 160).min(text.len());
                let mut h = h;
                while h < text.len() && !text.is_char_boundary(h) {
                    h += 1;
                }
                h
            };
            let window = &text[abs..hi];
            let q = match window.find('"') {
                Some(q) => q,
                None => {
                    i = abs + 10;
                    continue; // 变量消息站点（如 Diag::run(l, msg)）——不计
                }
            };
            let rest = &window[q + 1..];
            let Some(qend) = rest.find('"') else {
                i = abs + 10;
                continue;
            };
            let lit = &rest[..qend];
            i = abs + q + qend + 2;
            if kind_lex_or_parse {
                continue; // 词法/语法：码随 locale 批另议（预研 §1.3）
            }
            // 占位符折叠：{}→?、压缩空白——与 classify 的子串规则同口径
            let folded = lit.replace("{}", "?");
            let folded = folded.split_whitespace().collect::<Vec<_>>().join(" ");
            if defensive.iter().any(|d| folded.contains(d)) {
                continue;
            }
            let code = errcode::classify(&folded);
            assert_ne!(code, errcode::OTHER, "诊断未映射码表：{} —— {:?}", f, lit);
            checked += 1;
        }
    }
    assert!(
        checked >= 100,
        "覆盖扫描点数异常（应为三位数）：{}",
        checked
    );
}

/// D112（回审 F1/F2）：护栏对齐围栏——链节预算与容器字面量上限，树/VM 同文同位。
/// F1：cont 循环迭代不增 depth（D074 盲区），十万项 `1+1+…` 曾令树端求值/
/// VM 编译递归在寄存器栏之前吃穿大栈（裸崩 ec=127）；链节计入 8192 预算后
/// 三后端递归界 ≤8192+嵌套512 帧。F2：>65535 容器字面量先于元素求值显式停
/// （VM/原生自 0.x 台账即有，树端曾独收——跨后端分歧）。
#[test]
fn d112_guard_alignment() {
    // F1 边界：8193 链节（8194 项）恰越栏 → 双端同文 die（解析期——走 soft 通道）
    let over = format!("文本：{}", "1+ ".repeat(8194) + "1");
    assert_parity_soft(&over, &[], Some("表达式项数超出上限（护栏 8192）"));
    // F1 栏内：恰 8192 链节（8193 项）活；600 项日常量级活
    let at = format!("文本：{}", "1+ ".repeat(8192) + "1");
    assert_parity(&at, &["8193"], None);
    assert_parity(
        &format!("文本：{}", "1+ ".repeat(600) + "1"),
        &["601"],
        None,
    );
    // F1 复位语义：新表达式（min==0.0）重开预算——两条 8192 链分居两语句各活
    let two = format!(
        "文本：{}\n文本：{}",
        "1+ ".repeat(500) + "1",
        "1+ ".repeat(500) + "1"
    );
    assert_parity(&two, &["501", "501"], None);
    // F1 比较链同预算：9000 节 `1<2<…` 同栏（比较链曾同盲区）
    let cmps: Vec<String> = (1..=9001).map(|i| i.to_string()).collect();
    assert_parity_soft(
        &format!("文本：{}", cmps.join("<")),
        &[],
        Some("表达式项数超出上限（护栏 8192）"),
    );
    // F2 数组：70000 元素 → 双端同文 die；毒元素（1/0）证明先于元素求值
    let arr = format!("名 a = [0, 1/0{}]\n文本：长度(a)", ", 0".repeat(69998));
    assert_parity(&arr, &[], Some("数组元素个数超出上限 65535"));
    // F2 字典：70000 对 → 双端同文 die
    let pairs: Vec<String> = (0..70000).map(|i| format!("【k{}】: {}", i, i)).collect();
    assert_parity(
        &format!("名 d = {{{}}}\n文本：长度(d)", pairs.join(", ")),
        &[],
        Some("字典键值对个数超出上限 65535"),
    );
    // F2 栏内：30000 元素双端活（D113 前 VM 双发在 32767 即炸「程序过长」——
    // 该资源窗已由流式入槽关闭，边界见 d113_stream_slots）
    let ok_arr = format!("名 a = [{}]\n文本：长度(a)", "0,".repeat(29999) + "0");
    assert_parity(&ok_arr, &["30000"], None);
}

/// D113（1.2 首项）：容器/实参流式入槽——元素左→右直落连续槽，峰值寄存器由
/// 2n（字典 4n）降为 n＋临时。旧双发令 32,767 元素即触「程序过长」，与树端形成
/// [32767,65535] 交叠窗（D112 注记）；本批把字面量自身推到物理上限 65,534
/// （n 元素连同结果槽占 n+1 格；同函数其余代码另需寄存器，可用值随上下文下移）。
#[test]
fn d113_stream_slots() {
    // 40,000 元素：旧界外，树/VM 同活
    let arr40k = format!("名 a = [{}]\n文本：长度(a)", "0,".repeat(39999) + "0");
    assert_parity(&arr40k, &["40000"], None);
    // 20,000 对字典：旧 4n 在 16,383 对即停
    let pairs: Vec<String> = (0..20000).map(|i| format!("【k{}】: {}", i, i)).collect();
    assert_parity(
        &format!("名 d = {{{}}}\n文本：长度(d)", pairs.join(", ")),
        &["20000"],
        None,
    );
    // 求值序：元素仍左→右（直落不得改序）
    assert_parity(
        "名 序 = []\n函数 g(x) { 追加(序, x)  结果 x }\n名 a = [g(1), g(2), g(3)]\n文本：序",
        &["[1, 2, 3]"],
        None,
    );
    // 嵌套与混合臂：容器内套容器/调用/串槽
    assert_parity(
        "名 a = [[1, 2], 长度([3, 4]), 【v{1 + 1}】]\n文本：a",
        &["[[1, 2], 2, \"v2\"]"],
        None,
    );
    // 边界：65,534 元素字面量 VM 可达（占满 65,535 格）；65,535 超出字面量自身
    let lit = |n: usize| format!("名 a = [{}]", "0,".repeat(n - 1) + "0");
    assert_parity(&lit(65534), &[], None);
    let (_, te) = run_tree(&lit(65535));
    assert!(te.is_none(), "树端 65535 元素应可收（语义上限）");
    let (_, ve) = run_vm_soft(&lit(65535));
    assert!(
        ve.expect("VM 应显式停")
            .contains("寄存器超出上限 65535（程序过长）"),
        "VM 65535 元素应走资源栏"
    );
}

/// D115：下划线只在**整数部**数字之间（D027）。小数/指数部曾直接 break 断词——
/// `1.5_0` 裂成 FLT 1.5 + ID `_0`，程序照跑一半再报「未定义的变量：_0」，
/// 错误信息与用户意图（数字分隔符）完全脱节；且与 文转数（严格拒绝）规则分裂
/// （D057 要求「同规则」）。
#[test]
fn d115_underscore_position() {
    // 整数部合法（既有能力不回退）
    for src in [
        "文本：1_000",
        "文本：1_0.5",
        "文本：1_000.5",
        "文本：1_000e2",
    ] {
        let (out, err) = run_tree_soft(src);
        assert!(err.is_none(), "{} 应通过，实得 {:?}", src, err);
        assert_eq!(out.len(), 1, "{} 输出行数", src);
    }
    // 小数部 / 指数部非法——必须是**词法**错，不能是运行期「未定义变量」
    for src in ["文本：1.5_0", "文本：1e1_0", "文本：1.5e1_0", "文本：1e_1"] {
        let (_, err) = run_tree_soft(src);
        let e = err.unwrap_or_else(|| panic!("{} 应报错", src));
        assert!(
            e.contains("词法错误"),
            "{} 应为词法错而非运行期：{}",
            src,
            e
        );
        assert!(
            e.contains("整数部的数字之间"),
            "{} 文案应指位置：{}",
            src,
            e
        );
    }
    // 整数部自身的位置规则不回退
    for src in ["文本：1__0", "文本：1_"] {
        let (_, err) = run_tree_soft(src);
        let e = err.unwrap_or_else(|| panic!("{} 应报错", src));
        assert!(e.contains("下划线只能放在数字之间"), "{} 文案：{}", src, e);
    }
}

/// D117 审计②：大数族进位与符号——法意识自裁决围栏（题集 Q012/X08 的 D028
/// 恒等式在 BIG 域的机器推广；S12 往返；D112 19567 位；肢边界与零符号）。
/// 恒等式 a==b*(a//b)+a%b 对任意精度整数永真（D028 立法原文「永真」），
/// % 符号随除数、// 向下取整——四象限全真才是绿；零无负号（z 行印 0 非 -0）；
/// i64 界界外无缝升格（MIN±1、MAX+1 无回绕）。
#[test]
fn d117_bignum_laws() {
    // ── D028 恒等式四象限（BIG 被除数×BIG/INT 除数）＋余号律＋floor 律 ──
    let id_src = "名 a = 123456789012345678901234567890
名 b = 987654321
名 na = -a
名 nb = -b
文本：b * (a // b) + a % b == a
文本：b * (na // b) + na % b == na
文本：nb * (a // nb) + a % nb == a
文本：nb * (na // nb) + na % nb == na
文本：na % b > 0
文本：a % nb < 0
文本：na // b < 0
文本：2 * (-a // 2) + -a % 2 == -a";
    let want_id: Vec<&str> = vec!["true"; 8];
    let (t, te) = run_tree(id_src);
    assert!(te.is_none(), "{:?}", te);
    let (v, ve) = run_vm(id_src);
    assert!(ve.is_none(), "{:?}", ve);
    assert_eq!(t, want_id, "D028 恒等式四象限（树）");
    assert_eq!(v, want_id, "D028 恒等式四象限（VM）");
    // ── 肢边界/借位/清零（零无负号）/±2^63 界无缝升格 ──
    let limb_src = "名 m = 4294967295
名 p = 18446744073709551616
文本：m * m
文本：p * p
文本：p - p
文本：(p - p) * -5
文本：p + p - p - p
文本：0 - p
文本：p * -1
文本：9223372036854775807 + 1
文本：9223372036854775808 - 1
文本：-9223372036854775808 - 1
文本：-9223372036854775808 * -1
文本：p - p == 0";
    let want_limb = vec![
        "18446744065119617025",                    // (2^32-1)^2 = 2^64-2^33+1
        "340282366920938463463374607431768211456", // 2^128
        "0",
        "0",
        "0", // 清零三形——零无负号
        "-18446744073709551616",
        "-18446744073709551616", // 0-p / p*-1
        "9223372036854775808",   // MAX+1 升格
        "9223372036854775807",   // BIG-1 降格归一
        "-9223372036854775809",  // MIN-1 无回绕
        "9223372036854775808",   // MIN 取负升格（D098 A6）
        "true",
    ];
    let (t, te) = run_tree(limb_src);
    assert!(te.is_none(), "{:?}", te);
    let (v, ve) = run_vm(limb_src);
    assert!(ve.is_none(), "{:?}", ve);
    assert_eq!(t, want_limb, "肢边界（树）");
    assert_eq!(v, want_limb, "肢边界（VM）");
    // ── from_f64 次正规/INT 窄化、往返、负号巨印、下划线 BIG、19567 位 Knuth 恒等式 ──
    let rt_src = "函数 阶乘(n) {
  如果 n <= 1 { 结果 1 }
  结果 n * 阶乘(n - 1)
}
文本：取整(5e-324)
文本：取整(-5e-324)
文本：位与(取整(5e-324), 1)
文本：9007199254740993 + 0.0
文本：长度(转字(阶乘(30)))
文本：阶乘(30) == 文转数(【265252859812191058636308480000000】)
文本：-阶乘(30) < 0
文本：文转数(【1_234_567_890_123_456_789_012_345_678_900】)
文本：长度(转字(2^65000))
文本：1000000007 * (2^65000 // 1000000007) + 2^65000 % 1000000007 == 2^65000";
    let want_rt = vec![
        "0",
        "0",                               // 次正规取整 → 0（无负零，D109/D114）
        "0",                               // 位与 消费 INT 表征（D114）＝0
        "9007199254740992",                // 2^53+1 ties-even（D109 半偶）
        "33",                              // 30! 位数
        "true",                            // 乘法链 == 十进制解析（两条独立路径互证）
        "true",                            // 负号巨印
        "1234567890123456789012345678900", // 下划线 BIG 解析（D027/D115 律）
        "19567",                           // D112 钉值
        "true",                            // 19567 位 Knuth 除法恒等式
    ];
    let (t, te) = run_tree(rt_src);
    assert!(te.is_none(), "{:?}", te);
    let (v, ve) = run_vm(rt_src);
    assert!(ve.is_none(), "{:?}", ve);
    assert_eq!(t, want_rt, "往返与硬路径（树）");
    assert_eq!(v, want_rt, "往返与硬路径（VM）");
}

/// D119 已知问题清仓批：①燃料行号（vm.rs 曾硬编码 0——D093 观察项的真根因
/// 不是「条件区无 Line」而是没读 cur_line）；②段 空区间律（起=止+1 → 空文字；
/// Rust/Go/Java 空区间合法同族，取证三列见台账；空串无空区间——字面量覆盖）。
#[test]
fn d119_fuel_line_and_seg_empty() {
    // ①：当 真 {} 死于燃料——行号＝语句所在行（曾 第 0 行）
    let (_, e) = run_vm_soft("当 真 { }");
    let e = e.unwrap_or_else(|| panic!("应死于燃料"));
    assert!(e.contains("程序步数超限"), "{}", e);
    assert!(e.contains("（第 1 行）"), "行号应取当前行：{}", e);
    // ②：空区间三形（中段/尾端）＋长度 0（空行逐字保留——D115 行数对拍口径）
    let src = "文本：段(【abc】, 1, 0)
文本：段(【abc】, 3, 2)
文本：长度(段(【abc】, 2, 1))
文本：长度(段(【abc】, 1, 0))";
    let want = vec!["", "", "0", "0"];
    let (t, te) = run_tree(src);
    assert!(te.is_none(), "{:?}", te);
    let (v, ve) = run_vm(src);
    assert!(ve.is_none(), "{:?}", ve);
    assert_eq!(t, want, "空区间（树）");
    assert_eq!(v, want, "空区间（VM）");
    // 越界旧律逐字不变：负止／隙距＞1／起界外／空串
    for (bad, frag) in [
        ("文本：段(【abc】, 0, -1)", "段 越界：0..-1（长度 3）"),
        ("文本：段(【abc】, 2, 0)", "段 越界：2..0（长度 3）"),
        ("文本：段(【abc】, 4, 2)", "段 越界：4..2（长度 3）"),
        ("文本：段(【】, 0, 0)", "段 越界：0..0（长度 0）"),
    ] {
        let (_, e) = run_vm_soft(bad);
        let e = e.unwrap_or_else(|| panic!("{} 应报错", bad));
        assert!(e.contains(frag), "{} 文案：{}", bad, e);
    }
}

/// D125（D124 fuzz 审计实锤四枚的回归围栏）：
/// ①纯下标赋值的容器性检查随写执行（右值求值之后——VM/原生 IndexSet 时机；
///   曾树端在 place 求值处早检，右值含 die 时两端报不同错——seed 473）；
/// ②块级提升槽复位：循环体内的块级函数，每轮「声明行执行前」的前向引用＝空
///   （曾 VM 提升槽跨轮泄漏，第二轮读到上一轮的函数——seed 1461/1253）；
/// ③行号随帧走：调用返回后语句中段的 die 报调用方语句行（曾报被调函数体
///   末行——VM cur_line 与原生 CurLine 均为全局游标，被调 Line 污染——seed 3349）。
#[test]
fn d125_fuzz_divergence_fences() {
    // ① 时机：右值先死 → 两端同报右值的错（非 place 的错）
    let src = "名 a = 5\n尝试 { a[0] = 长度(a) } 接住 (e) { 文本：e }";
    let (t, te) = run_tree(src);
    let (v, ve) = run_vm(src);
    assert!(te.is_none() && ve.is_none(), "{:?} {:?}", te, ve);
    assert_eq!(t, v, "① 求值序");
    assert!(
        t[0].contains("长度的参数需要是文字/数组/字典，得到 数"),
        "{}",
        t[0]
    );
    // ①b 消息族统一：place 非容器的写（无右值 die 干扰）三端同文
    let src = "名 a = 5\n尝试 { a[0] = 1 } 接住 (e) { 文本：e }";
    let (t, _) = run_tree(src);
    let (v, _) = run_vm(src);
    assert_eq!(t, vec!["只有数组/字典能下标赋值"]);
    assert_eq!(v, vec!["只有数组/字典能下标赋值"]);
    // ①c 复合下标赋值的检查随读（先于右值——D114 H3 同律）
    let src = "名 a = 5\n尝试 { a[0] += 长度(a) } 接住 (e) { 文本：e }";
    let (t, _) = run_tree(src);
    let (v, _) = run_vm(src);
    assert_eq!(t, vec!["只有数组/字典能下标，得到 数"]);
    assert_eq!(v, vec!["只有数组/字典能下标，得到 数"]);
    // ①d 基座未定义仍在 place 求值处 die（装载期错误，先于右值）
    let src = "尝试 { q[0] = 长度(1) } 接住 (e) { 文本：e }";
    let (t, _) = run_tree(src);
    let (v, _) = run_vm(src);
    assert_eq!(t, vec!["未定义的变量：q"]);
    assert_eq!(v, vec!["未定义的变量：q"]);
    // ② 提升槽跨轮：每轮声明行前引用＝空；声明行后同轮可用；不泄漏到下一轮
    let src = "名 a = [1, 2, 3]\n循环 x 于 a {\n  尝试 {\n    文本：音二(9)\n    文本：音一(9)\n  } 接住 (e) {\n    文本：【接：{e}】\n  }\n  函数 音二(甲, 乙 = 0) {\n    结果 甲 + 乙\n  }\n  文本：音二(7)\n}";
    let (t, te) = run_tree(src);
    let (v, ve) = run_vm(src);
    assert!(te.is_none() && ve.is_none(), "{:?} {:?}", te, ve);
    let want =
        "接：只能调用函数，得到 空\n7\n接：只能调用函数，得到 空\n7\n接：只能调用函数，得到 空\n7";
    assert_eq!(combined2(&(t, te)), want, "② 树");
    assert_eq!(combined2(&(v, ve)), want, "② VM");
    // ②b 顶层 FnDef 先、调用后——正常可用（顶层走 D062 全局预扫，无提升槽）
    let src = "函数 音三(甲) {\n  结果 甲\n}\n文本：音三(3)";
    let (t, _) = run_tree(src);
    let (v, _) = run_vm(src);
    assert_eq!(t, vec!["3"]);
    assert_eq!(v, vec!["3"]);
    // ②c 非根块内 FnDef 先、调用后——提升语义正常可用（复位只发生在块入口）
    let src = "如果 真 {\n  函数 音三(甲) {\n    结果 甲\n  }\n  文本：音三(3)\n}";
    let (t, _) = run_tree(src);
    let (v, _) = run_vm(src);
    assert_eq!(t, vec!["3"]);
    assert_eq!(v, vec!["3"]);
    // ③ 行号随帧：调用返回后语句中段的 die 报调用方语句行（非被调体末行）
    let src = "函数 音三(乙) {\n  结果 查找(【 hi 】, 【z9】) * 3 + 5\n}\n名 f = 音三\n文本：音三(f) >= 是空(f) <= 转字(ab)";
    let (_, te) = run_tree(src);
    let (_, ve) = run_vm(src);
    let te = te.expect("树应 die");
    let ve = ve.expect("VM 应 die");
    assert!(te.contains("（第 5 行）"), "树行号：{}", te);
    assert!(ve.contains("（第 5 行）"), "VM 行号：{}", ve);
    assert_eq!(te, ve, "③ 诊断逐字");
}

fn combined2(r: &(Vec<String>, Option<String>)) -> String {
    let mut lines = r.0.clone();
    if let Some(e) = &r.1 {
        lines.push(e.clone());
    }
    lines.join("\n")
}

/// D131 did-you-mean 围栏（诊断建议——三端同源同候选序同阈值）：
/// 命中（长读→长度）/单字符不建议（甲、`_`）/阈值界（2 字名 d=2 不建议、
/// 5 字名 d=2 建议）/前向引用一致（定义在后同样建议——无条件建议形）。
#[test]
fn d131_suggest_fences() {
    // 命中：2 字名 d=1
    let src = "文本：长读";
    let (t, te) = run_tree_soft(src);
    let (_v, ve) = run_vm_soft(src);
    assert_eq!(
        te.as_deref(),
        Some("运行时错误：未定义的变量：长读——最接近的内置：长度（第 1 行）")
    );
    assert_eq!(te, ve, "树/VM");
    assert!(t.is_empty());
    // 单字符名不建议
    let src = "文本：甲";
    let (_, te) = run_tree_soft(src);
    assert_eq!(
        te.as_deref(),
        Some("运行时错误：未定义的变量：甲（第 1 行）")
    );
    // 阈值界：2 字名 d=2（读写 vs 写文件）不建议
    let src = "文本：山梦";
    let (_, te) = run_tree_soft(src);
    assert_eq!(
        te.as_deref(),
        Some("运行时错误：未定义的变量：山梦（第 1 行）")
    );
    // 5 字名 d=2 建议
    let src = "文本：写文件名";
    let (_, te) = run_tree_soft(src);
    assert!(
        te.as_deref()
            .unwrap_or("")
            .contains("——最接近的内置：写文件"),
        "{:?}",
        te
    );
    // 前向引用一致：定义在后同样建议（无条件建议形——三端静态视野差异的消解）
    let src = "文本：查找数\n名 查找数 = 1";
    let (t, te) = run_tree_soft(src);
    let (_v, ve) = run_vm_soft(src);
    assert_eq!(
        te.as_deref(),
        Some("运行时错误：未定义的变量：查找数——最接近的内置：查找（第 1 行）")
    );
    assert_eq!(te, ve, "前向引用 树/VM");
    assert!(t.is_empty());
}

/// D169：语句位调用受体＝完整后缀链（审查批实锤——双实现同形的共同缺陷）。
/// 语句 ID 臂曾把下标链丢回裸名：`f[0](1)` 实为 `f(1)`（静默错语义或
/// 「只能调用函数」假 die），裸 `f[0]` 在自举侧曾编译 die「片 1 未支持的
/// 表达式：下位」而宿主静默通过——语句位与表达式位分裂。
/// 引证：Rust Reference expressions.html 以 `a[0](1)` 为 place→value 正典例
/// （调用受体按值求值）；Go ExpressionStmt／Lua stat::=functioncall 受限派
/// 在允许下标调用时受体同样是下标值；CPython set_context＝解析后再转语境。
#[test]
fn d169_stmt_place_call() {
    // ① 下标数组里的函数：语句位调用的是 a[0]，不是 a
    let src = "函数 打(x) { 文本：【值{x}】 结果 0 }\n名 a = 列(打)\na[0](7)";
    assert_parity_soft(src, &["值7"], None);
    // ② 字典值函数（文字键下标链作受体）
    let src = "名 d = {【k】: 函数() { 文本：【典调】 结果 0 }}\nd[【k】]()";
    assert_parity_soft(src, &["典调"], None);
    // ③ 链式后缀：下标→下标→调用
    let src = "函数 打(x) { 文本：【值{x}】 结果 0 }\n名 a = 列(列(打))\na[0][0](5)";
    assert_parity_soft(src, &["值5"], None);
    // ④ 裸下标语句＝求值即弃（与 1 + 2 语句位同轨）；越界仍显式 die
    let src = "名 a = [1, 2]\na[1]";
    assert_parity_soft(src, &[], None);
    let src = "名 a = [1, 2]\na[5]";
    assert_parity_soft(
        src,
        &[],
        Some("运行时错误：数组下标越界：5（长度 2）（第 2 行）"),
    );
    // ⑤ 赋值/复合赋值受体不变（D035 下赋——语句臂前两支未动）
    let src = "名 a = [1, 2]\na[0] = 9\na[1] += 3\n文本：a";
    assert_parity_soft(src, &["[9, 5]"], None);
    // ⑥ 修后 AST 与表达式位同轨：语句 `a[0](7)` 与 文本：(a[0](7)) 求值同形
    let src = "函数 打(x) { 结果 x * 2 }\n名 a = 列(打)\n名 r = a[0](21)\n文本：r";
    assert_parity_soft(src, &["42"], None);
}

/// D170：写错流 宿主子进程面——真 stderr/stdout 分流（进程级字节）。
#[test]
fn d170_write_stderr_subprocess() {
    let exe = std::env::var("CARGO_BIN_EXE_tansnow").expect("CARGO_BIN_EXE_tansnow");
    let dir = "build/vm-sandbox/regressions";
    let _ = std::fs::create_dir_all(dir);
    let path = format!("{}/d170_write_stderr.tsnow", dir);
    std::fs::write(&path, "写错流(【e1\\ne2\\n】)\n文本：【o】\n").unwrap();
    let out = std::process::Command::new(&exe)
        .arg(&path)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "o\n");
    assert_eq!(String::from_utf8_lossy(&out.stderr), "e1\ne2\n");
}

/// D171：日志库宿主子进程面——真时钟下 stderr/stdout 分流的结构锚
/// （行格式与逐字面在 tiku d171/nat d171 已钉；此处钉真机分流与门限）。
#[test]
fn d171_log_subprocess() {
    let exe = std::env::var("CARGO_BIN_EXE_tansnow").expect("CARGO_BIN_EXE_tansnow");
    let dir = "build/vm-sandbox/regressions";
    let _ = std::fs::create_dir_all(dir);
    let path = format!("{}/d171_log.tsnow", dir);
    std::fs::write(format!("{}/日志.tsnow", dir), std::fs::read_to_string("库/日志.tsnow").unwrap()).unwrap();
    std::fs::write(format!("{}/日期.tsnow", dir), std::fs::read_to_string("库/日期.tsnow").unwrap()).unwrap();
    std::fs::write(
        &path,
        concat!(
            "库 日志 = 【日志.tsnow】\n",
            "日志.信息(【就绪】)\n",
            "日志.设级(日志.错误级)\n",
            "日志.信息(【隐】)\n",
            "日志.错误(【终】)\n",
            "文本：【o】\n",
        ),
    )
    .unwrap();
    let out = std::process::Command::new(&exe)
        .arg(&path)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "o\n");
    let err = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = err.split('\n').collect();
    assert_eq!(lines.len(), 3, "{:?}", err); // 两行＋尾 \n 后空段
    assert!(lines[0].contains(" [信息] 就绪"), "{:?}", err);
    assert!(lines[1].contains(" [错误] 终"), "{:?}", err);
    assert!(lines[0].starts_with("20"), "{:?}", err); // 年份头（ISO 形）
}

/// D176 机器复扫围栏（档案 §九.10 ALL ZERO 的机器化）：跟踪文本（git ls-files
/// 全集）禁本机路径与工具名。模式外置仓库外（`本机/路径禁模式.txt`＋
/// `本机/词表.txt`——词表 D086 惯例延续）。取经 gitleaks 自定义规则＋模式外置
/// ＋零基线（先修净再立围栏，不留 baseline 豁免面）——取证见《设计决策.md》D176。
/// 曾的盲区：词表整串精确匹配抓不到碎片/转义形/URI 形（lsp.rs E 盘路径漏网五批
/// ——D138 引入，D176 实锤）；本围栏以"路径形态模式＋大小写不敏感"补网。
/// **缺席契约（本次修订）**：模式缺失/无 git 曾静默 `return` 变绿——「未扫」与
/// 「扫过且零命中」在测试报告上不可区分，异机与新克隆的「全绿」因此无纪律含义。
/// 现改为缺席即红，豁免须 `TANSNOW_HYGIENE_OFF=1` 明示（可 grep 的显式选择）。
#[test]
fn hygiene_rescan() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read_patterns = |name: &str| -> Option<Vec<(String, u8)>> {
        let s = std::fs::read_to_string(root.join("..").join("本机").join(name)).ok()?;
        Some(
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('「'))
                .map(|l| {
                    // D182：词表四类前缀——「词：」逐词禁（拆空白逐词；旧实现按整行
                    // 匹配，工具名单独出现时抓不到＝结构盲区）、「句：」整行禁、
                    // 「码：」U+XXXX 实际码点（旧实现按字面「U+200B」匹配文本——
                    // 真实零宽字符永远抓不到）、「符：」装饰符号（仅代码文件）。
                    // 前缀缺失＝按「句」处理（旧行为，向后兼容）。
                    if let Some(rest) = l.strip_prefix("词：") {
                        (rest.trim().to_string(), 0)
                    } else if let Some(rest) = l.strip_prefix("句：") {
                        (rest.trim().to_string(), 1)
                    } else if let Some(rest) = l.strip_prefix("码：") {
                        (rest.trim().to_string(), 2)
                    } else if let Some(rest) = l.strip_prefix("符：") {
                        (rest.trim().to_string(), 3)
                    } else {
                        (l.to_string(), 1)
                    }
                })
                .collect(),
        )
    };
    // 缺席不再静默绿：扫描面为空即无法裁决本纪律（§九.10 ALL ZERO），此时报绿
    // 等于把「未扫」冒充「已扫」。豁免须 env 明示，使纪律缺席成为显式选择。
    let off = std::env::var("TANSNOW_HYGIENE_OFF").is_ok();
    let absent = |why: &str| {
        assert!(
            off,
            "卫生闸缺席：{why}——扫描面为空即无法裁决 §九.10 ALL ZERO。二选一：\
             ①按 docs/工作区档案.md §九.10 重建 本机/路径禁模式.txt＋本机/词表.txt；\
             ②显式豁免 TANSNOW_HYGIENE_OFF=1（承认为未扫，不冒充已扫）"
        );
    };
    let mut patterns = read_patterns("路径禁模式.txt").unwrap_or_default();
    patterns.extend(read_patterns("词表.txt").unwrap_or_default());
    if patterns.is_empty() {
        if internal_docs_absent() {
            eprintln!("公开分发包：本机词表与内部文档不在仓内，卫生扫描按公开导出规范跳过");
            return;
        }
        absent("未读到 本机/路径禁模式.txt 与 本机/词表.txt");
        return;
    }
    let Ok(out) = std::process::Command::new("git")
        .args(["-c", "core.quotepath=off", "ls-files", "-z"])
        .current_dir(root)
        .output()
    else {
        absent("无 git（源码包）——ls-files 不可用");
        return;
    };
    if !out.status.success() {
        absent("git ls-files 非零退出");
        return;
    }
    let files: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .filter(|b| !b.is_empty())
        .map(|b| String::from_utf8_lossy(b).to_string())
        .collect();
    assert!(!files.is_empty(), "ls-files 空——不在检出内？");
    let mut hits: Vec<String> = vec![];
    for rel in &files {
        let Ok(data) = std::fs::read(root.join(rel)) else {
            continue;
        };
        // D182：二进制（种子 ELF）不作文本扫描——字节巧合会命中码点层（假阳性）
        if rel.to_ascii_lowercase().ends_with(".elf") {
            continue;
        }
        // D231 补行排障：官方第三方文本不作词表码点扫描——tests/fixtures/ 钉版
        // 数据（sha256 由生成脚本钉死，消毒即破坏钉）与许可证全文（法律文本逐字
        // 性优先——© 与变体选择符属原文）。内容已由各自向量围栏机器裁决；.elf
        // 排除同律（禁模式对不可消毒文本的码点层假阳性）。
        if rel.starts_with("tests/fixtures/") || rel.to_ascii_lowercase().ends_with("license.txt") {
            continue;
        }
        let text = String::from_utf8_lossy(&data).to_lowercase();
        // 装饰符号只在代码面禁（.tsnow/.rs/.py/.sh）——题集正文大量用该装饰符属正常排版
        let is_code = [".tsnow", ".rs", ".py", ".sh"]
            .iter()
            .any(|e| rel.to_ascii_lowercase().ends_with(e));
        for (i, (pat, kind)) in patterns.iter().enumerate() {
            let lower = pat.to_lowercase();
            let hit = match kind {
                2 => {
                    // 「码：」U+XXXX → 实际码点（零宽/方向控制/变体选择等不可见字符）
                    let hex = pat.trim_start_matches("U+").trim_start_matches("u+");
                    match u32::from_str_radix(hex, 16).ok().and_then(char::from_u32) {
                        Some(c) => text.contains(c),
                        None => false,
                    }
                }
                3 => is_code && text.contains(&lower),
                _ => text.contains(&lower),
            };
            if hit {
                let pos = text.find(&lower).unwrap_or(0);
                let line = text[..pos].matches('\n').count() + 1;
                hits.push(format!("{}:{}（禁模式清单第 {} 条）", rel, line, i + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "跟踪文本命中禁模式（§九.10 ALL ZERO 破约——明细见本机清单，不在断言里复读）：\n{}",
        hits.join("\n")
    );
}

/// 诊断文案不得含构造器片段（本次修订立围栏）：`parser.rs` 四处曾把
/// `.at(self.col())` 写进消息串（引号提前闭合）——用户看到
/// `参数表需要 , 或 ).at(self.col())`，且 `Diag.col` 恒 None 致 caret 锚丢失。
/// 机器化：src 全量字符串字面量禁含 `.at(self`——构造器调用漏进消息即现形，
/// 同类错位（`.at` / `.col_here` / 未来新构造器）复发即红。原始串行跳过。
#[test]
fn diag_message_no_builder_fragment() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut files = vec![];
    walk(&root.join("src"), &mut files);
    let mut bad: Vec<String> = vec![];
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let rel = f.strip_prefix(root).unwrap().display().to_string();
        for (i, line) in text.lines().enumerate() {
            if line.contains("r#\"") || line.contains("r\"") {
                continue; // 原始串——朴素切分不可靠，跳过（保守：宁漏勿误）
            }
            let mut lits: Vec<String> = vec![];
            let mut cur = String::new();
            let (mut in_str, mut esc) = (false, false);
            for ch in line.chars() {
                if in_str {
                    if esc {
                        cur.push(ch);
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        lits.push(std::mem::take(&mut cur));
                        in_str = false;
                    } else {
                        cur.push(ch);
                    }
                } else if ch == '"' {
                    in_str = true;
                }
            }
            for lit in lits {
                if lit.contains(".at(self") {
                    bad.push(format!("{}:{}「{}」", rel, i + 1, lit));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "诊断/文案串内含构造器片段（引号错位——构造器调用须在串外）：\n{}",
        bad.join("\n")
    );
}


/// D190：编译期诊断行号与记号显示名——「第 0 行」家族清零（EOF 落末行）、
/// 不再外泄 Debug 变体名（KwName/RBrace）。语料见 common::diag_corpus（与镜像
/// 对拍共用）；此处钉宿主精确文与行号，镜像侧由 phase5_retire 对拍。
#[test]
fn d190_diag_line_and_labels() {
    for (id, src) in common::diag_corpus() {
        let (_, err) = run_tree_soft(src);
        let err = err.unwrap_or_else(|| panic!("{} 应有词法/语法诊断", id));
        assert!(!err.contains("第 0 行"), "{}：行号未回退到末行：{}", id, err);
        assert!(
            !err.contains("KwName") && !err.contains("RBrace") && !err.contains("KwIf"),
            "{}：仍外泄 Debug 变体名：{}",
            id,
            err
        );
        let want = match id {
            "01_if_empty" | "04_expr_eof" | "11_bin_eof" | "13_arr_open" => {
                Some("语法错误：表达式不完整（第 1 行）")
            }
            "02_if_eof" | "17_try_open" => Some("语法错误：缺少 }（第 1 行）"),
            "09_else_eof" => Some("语法错误：缺少 }（第 3 行）"),
            "14_dict_val" => Some("语法错误：此处不应出现 「}」（第 1 行）"),
            "07_shell_open" | "19_shell_multi" => Some(
                "词法错误：壳内不能换行（壳单行闭合，换行请写 \\n）（第 1 行）",
            ),
            _ => None,
        };
        if let Some(w) = want {
            assert_eq!(err, w, "{}", id);
        }
    }
}

/// D203：诊断 caret 呈现面（CLI 编译失败专用——Display/接住面零变更）。
/// 律：caret 宽＝锚字符显示宽（UAX #11 子集——W/F 2、Mn/Me/Cf 0、Ambiguous 判窄 1、
/// tab 4）；前缀空格＝锚前各字符显示宽和；tab 渲染前替换 4 空格（渲染自洽，rustc
/// 同判）；gutter 用 ASCII '|'（U+2502 属 Ambiguous 族——CJK 终端双列）。数据面
/// col＝行内码点列 1 起（rustc CharPos/LSP utf-32 同派——列不随宽度表版本漂移）。
#[test]
fn d203_caret_render() {
    // 1) CJK 显示宽对齐：`+` 码点列 10＝显示列 14，caret 落其上（全角各占 2 格）
    let src = "名 丙 = 甲乙 +\n";
    let l = tansnow::lexer::lex(src).unwrap();
    let d = tansnow::parser::parse(&l.toks, &l.lines, &l.cols).unwrap_err();
    assert_eq!(
        d.render(src),
        "语法错误：表达式不完整（第 1 行）\n  1 | 名 丙 = 甲乙 +\n    |              ^"
    );
    // 2) Display 数据面零变更（无 caret 块——呈现面只在 CLI render）
    assert_eq!(format!("{}", d), "语法错误：表达式不完整（第 1 行）");
    // 3) ASCII：码点列＝显示列同轨
    let src2 = "名 x = 1 +\n";
    let l2 = tansnow::lexer::lex(src2).unwrap();
    let d2 = tansnow::parser::parse(&l2.toks, &l2.lines, &l2.cols).unwrap_err();
    assert_eq!(
        d2.render(src2),
        "语法错误：表达式不完整（第 1 行）\n  1 | 名 x = 1 +\n    |          ^"
    );
    // 4) tab＝4：渲染行替换 4 空格且前宽按 4 计（caret 与渲染行自洽）
    let src3 = "名\tx = 1 +\n";
    let l3 = tansnow::lexer::lex(src3).unwrap();
    let d3 = tansnow::parser::parse(&l3.toks, &l3.lines, &l3.cols).unwrap_err();
    assert_eq!(
        d3.render(src3),
        "语法错误：表达式不完整（第 1 行）\n  1 | 名    x = 1 +\n    |             ^"
    );
    // 5) EOF 落末行（D190 同基）：caret 行锚在第 3 行
    let src4 = "如果 真 {\n  文本：【x】\n} 否则 {\n";
    let l4 = tansnow::lexer::lex(src4).unwrap();
    let d4 = tansnow::parser::parse(&l4.toks, &l4.lines, &l4.cols).unwrap_err();
    assert_eq!(d4.line, 3);
    let r4 = d4.render(src4);
    assert!(r4.starts_with("语法错误：缺少 }（第 3 行）\n  3 | } 否则 {\n"), "{}", r4);
    assert!(r4.ends_with("^"), "{}", r4);
    // 6) 宽度单元（UAX #11 子集——与 库/排版.显示宽／自举/宽表 同源同判）
    assert_eq!(tansnow::width::char_width('甲'), 2);
    assert_eq!(tansnow::width::char_width('a'), 1);
    assert_eq!(tansnow::width::char_width('\t'), 4);
    assert_eq!(tansnow::width::char_width('\u{0301}'), 0); // 组合锐音＝0（Mn）
    assert_eq!(tansnow::width::char_width('→'), 1); // Ambiguous 判窄（Arrows 未列）
    assert_eq!(tansnow::width::str_width("中文ab"), 6);
}

/// D206 回审：D205 判据两负形修复面——定＝遮蔽声明不作拼接位（混合形曾令收尾
/// 在块出口解析到外层 acc＝写坏外层值）；内置遮蔽查补帧栈局部（上值链——
/// 外层 名 追加=5 被闭包捕获，合成调用曾经 upval 解析到用户的数）。
#[test]
fn d206_decl_and_upval_rejects() {
    let (o, e) = run_vm(
        "函数 f() {
  名 r = 【外】
  循环 i 从 1 到 2 {
    名 r = r + 转字(i)
    r = r + 【·】
  }
  结果 r
}
文本：f()
",
    );
    assert_eq!(e, None);
    assert_eq!(o, vec!["外"], "定-acc 混合形——外层 r 不被收尾写坏");
    let (o, e) = run_vm(
        "函数 外层() {
  名 追加 = 5
  函数 内层() {
    名 r = 【a】
    循环 i 从 1 到 2 {
      r = r + 转字(i)
    }
    结果 r + 转字(追加)
  }
  结果 内层()
}
文本：外层()
",
    );
    assert_eq!(e, None);
    assert_eq!(o, vec!["a125"], "上值链遮蔽——用户 追加 不被合成调用劫持");
}

/// D207：运行面 caret 补完——col=None（运行时诊断）→ 整行语句跨度 caret
/// （PEP 657 词汇：跨度全 ^；行首缩进让过由 gutter 前缀承宽、尾空白不入跨、
/// tab 跨度按替换后宽计 4）；数据面 Display 恒原样；编译面单锚 caret 零扰动；
/// CLI runner 端到端（VM stderr 带 caret；原生 ELF 面＝行级无 caret——无源
/// 诚实边界，与 Rust panic location-only/.NET StackTrace PDB 面同律）。
#[test]
fn d207_runtime_span_caret() {
    let d = tansnow::diag::Diag::run(2, "数组下标越界：5（长度 2）");
    let out = d.render("名 a = [1, 2]\n文本：a[5]\n");
    let lines: Vec<&str> = out.split('\n').collect();
    assert_eq!(lines[0], "运行时错误：数组下标越界：5（长度 2）（第 2 行）", "表头＝Display 原样");
    assert_eq!(lines[1], "  2 | 文本：a[5]");
    let after = lines[2].split("| ").nth(1).unwrap();
    assert_eq!(after, "^^^^^^^^^^", "整行跨度——10 caret（全角 ：计 2）");
    let d2 = tansnow::diag::Diag::run(3, "数组下标越界：5（长度 2）");
    let out2 = d2.render("名 a = [1, 2]\n如果 真 {\n  文本：a[5]\n}\n");
    let l2: Vec<&str> = out2.split('\n').collect();
    assert_eq!(l2[1], "  3 |   文本：a[5]");
    let after2 = l2[2].split("| ").nth(1).unwrap();
    assert_eq!(after2, "  ^^^^^^^^^^", "行首缩进由 gutter 前缀承宽");
    let d3 = tansnow::diag::Diag::run(1, "未定义的变量：甲");
    let out3 = d3.render("\t文本：甲\n");
    let l3: Vec<&str> = out3.split('\n').collect();
    let after3 = l3[2].split("| ").nth(1).unwrap();
    assert_eq!(after3, "    ^^^^^^^^", "tab＝4 前缀 caret＋跨度 8");
    let dc = tansnow::diag::Diag::lex(1, "测试锚").at(3);
    let oc = dc.render("名 a = 1");
    let lc: Vec<&str> = oc.split('\n').collect();
    let afterc = lc[2].split("| ").nth(1).unwrap();
    assert_eq!(afterc, "   ^", "编译面单锚零扰动（ASCII 锚＝1，前缀宽 3）");
    let df = tansnow::diag::Diag::lex(1, "测试锚").at(1);
    let of = df.render("名 a = 1");
    let lf: Vec<&str> = of.split('\n').collect();
    let afterf = lf[2].split("| ").nth(1).unwrap();
    assert_eq!(afterf, "^^", "编译面全角锚＝双 caret（D203 锚宽律零扰动）");
    // CLI runner 端到端
    let p = "build/d207_die.tsnow";
    std::fs::write(p, "名 a = [1, 2]\n文本：a[5]\n").unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(p)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("  2 | 文本：a[5]"), "CLI stderr 带源行");
    assert!(err.contains("| ^^^^^^^^^^"), "CLI stderr 带整行跨度 caret");
}

/// D208：调用栈 trace——数据面 Diag.trace（内→外全帧：die 帧行＝die 行、
/// 调用方帧行＝现行行〔＝对下一内帧的调用位〕、主帧行＝顶层现行语句）＋
/// 呈现面 调用栈块（cap 16＋「…（共 N 帧）」计数省略——Python traceback
/// 重复缩略词汇）；Display/接住 零染（e＝消息文字，D093）；VM/树逐字同；
/// 匿名（FnLit）→匿名；原生面 1.x 记账（rbp 链＋ip 表）。
/// D212：per-op 锚流 caret——语句跨度三形（PEP 657 半步立法：锚=(行,起列)
/// 语句级、止列由下一锚推出；VM/树/REPL 同面）。形①同行下一锚推止列＝纯
/// 语句跨（起列真位——曾整行让 gutter）；形②块末无下锚→行尾兜底（尾结构
/// 件 ` }` 如实入跨——语句级锚不可分，诚实边界）；形③编译面锚形 caret
/// 零扰动（col 单值——D203 钉全保）。
#[test]
fn d212_statement_span_caret() {
    // 形①：同行双语句——止列由下一锚推出＝纯语句跨
    let src = "如果 真 { 文本：1/0 文本：完 }\n";
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let mut out = vec![];
    let d = vm::run(&fp, &mut out).unwrap_err();
    let want = "运行时错误：除以零（第 1 行）\n  1 | 如果 真 { 文本：1/0 文本：完 }\n    |           ^^^^^^^^^\n调用栈（内→外）：\n  于 主 第 1 行";
    assert_eq!(d.render(src), want, "形① VM 面：纯语句跨（下一锚推止列）");
    // 树面同判（calls 链主帧同形——同一 render）
    let terr = tansnow::interp::with_big_stack(move || {
        let mut it = Interp::new();
        it.run(&stmts).err()
    });
    let d2 = terr.unwrap();
    assert_eq!(d2.render(src), want, "形① 树面：同跨同形");

    // 形②：块末行尾兜底（无下锚——跨到行尾，尾结构 ` }` 入跨）
    let src2 = "函数 内() {\n  名 a = [1]\n  文本：a[3]\n}\n内()\n";
    let lexed2 = lexer::lex(src2).unwrap();
    let stmts2 = parser::parse(&lexed2.toks, &lexed2.lines, &lexed2.cols).unwrap();
    let fp2 = bytecode::compile(&stmts2);
    let mut out2 = vec![];
    let d3 = vm::run(&fp2, &mut out2).unwrap_err();
    let want2 = "运行时错误：数组下标越界：3（长度 1）（第 3 行）\n  3 |   文本：a[3]\n    |   ^^^^^^^^^^\n调用栈（内→外）：\n  于 内 第 3 行\n  于 主 第 5 行";
    assert_eq!(d3.render(src2), want2, "形② VM 面：行尾兜底＋多帧 trace 块");
    // 树面同判
    let terr2 = tansnow::interp::with_big_stack(move || {
        let mut it2 = Interp::new();
        it2.run(&stmts2).err()
    });
    assert_eq!(terr2.unwrap().render(src2), want2, "形② 树面：同跨同形");

    // 形③：编译面锚形零扰动——语法错仍 col 单值锚形（锚宽＝锚字符显示宽）
    let bad = "名 x = (1\n";
    let lexed3 = lexer::lex(bad).unwrap();
    let perr = parser::parse(&lexed3.toks, &lexed3.lines, &lexed3.cols).unwrap_err();
    let r3 = perr.render(bad);
    let caret_line = r3.lines().last().unwrap();
    assert_eq!(
        caret_line.matches('^').count(),
        1,
        "编译面仍单字符锚形（col 单值——D203 钉）：{:?}",
        r3
    );
}

#[test]
fn d208_call_stack_trace() {
    let src = "函数 下探(n) {\n  如果 n == 0 {\n    名 a = [1, 2]\n    文本：a[9]\n  }\n  结果 下探(n - 1)\n}\n文本：下探(3)\n";
    // VM 数据面
    let lexed = crate::lexer::lex(src).unwrap();
    let stmts = crate::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = crate::bytecode::compile(&stmts);
    let mut out = vec![];
    let err = crate::vm::run(&fp, &mut out).unwrap_err();
    assert_eq!(
        err.trace,
        vec![
            ("下探".to_string(), 4),
            ("下探".to_string(), 6),
            ("下探".to_string(), 6),
            ("下探".to_string(), 6),
            ("主".to_string(), 8),
        ],
        "调用栈（内→外）：die 帧＋调用方＋主"
    );
    // 树数据面逐字同
    let mut it = Interp::new();
    let terr = it.run(&stmts).unwrap_err();
    assert_eq!(terr.trace, err.trace, "树/VM 调用栈逐字同");
    // 呈现面块（VM）
    let rendered = err.render(src);
    assert!(rendered.contains("调用栈（内→外）："), "块头");
    assert!(rendered.contains("  于 下探 第 4 行"), "die 帧（行＝die 行）");
    assert!(rendered.contains("  于 主 第 8 行"), "主帧（行＝调用位）");
    // Display 零染
    assert_eq!(
        err.to_string(),
        "运行时错误：数组下标越界：9（长度 2）（第 4 行）",
        "Display 无调用栈"
    );
    // 匿名（FnLit 调用方）
    let src2 = "函数 炸() {\n  名 a = [1, 2]\n  文本：a[9]\n}\n名 f = 函数() {\n  结果 炸()\n}\n文本：f()\n";
    let lexed2 = crate::lexer::lex(src2).unwrap();
    let stmts2 = crate::parser::parse(&lexed2.toks, &lexed2.lines, &lexed2.cols).unwrap();
    let fp2 = crate::bytecode::compile(&stmts2);
    let mut out2 = vec![];
    let err2 = crate::vm::run(&fp2, &mut out2).unwrap_err();
    assert_eq!(
        err2.trace,
        vec![
            ("炸".to_string(), 3),
            ("匿名".to_string(), 6),
            ("主".to_string(), 8),
        ],
        "匿名调用方"
    );
    // cap＋计数省略行（深度 40 → 42 帧）
    let src3 = "函数 下探(n) {\n  如果 n == 0 {\n    名 a = [1, 2]\n    文本：a[9]\n  }\n  结果 下探(n - 1)\n}\n文本：下探(40)\n";
    let lexed3 = crate::lexer::lex(src3).unwrap();
    let stmts3 = crate::parser::parse(&lexed3.toks, &lexed3.lines, &lexed3.cols).unwrap();
    let fp3 = crate::bytecode::compile(&stmts3);
    let mut out3 = vec![];
    let err3 = crate::vm::run(&fp3, &mut out3).unwrap_err();
    assert_eq!(err3.trace.len(), 42, "全帧入数据面（40 调＋die＋主）");
    let rendered3 = err3.render(src3);
    assert!(rendered3.contains("  …（共 42 帧）"), "计数省略行");
    assert_eq!(rendered3.matches("  于 ").count(), 16, "呈现面 cap 16");
    // 接住 零染：被捕错误不入 trace（catch 后程序续跑且 e＝消息）
    let (o, e) = run_vm(
        "函数 炸() {\n  名 a = [1, 2]\n  文本：a[9]\n}\n尝试 {\n  炸()\n} 接住 (ex) {\n  文本：ex\n}\n文本：【续】\n",
    );
    assert_eq!(e, None);
    assert_eq!(o, vec!["数组下标越界：9（长度 2）", "续"], "接住 面 e＝消息文字（无调用栈染）");
    // CLI 端到端（VM 与树 stderr 逐字同——含调用栈块）
    let p = "build/d208_trace.tsnow";
    std::fs::write(p, src).unwrap();
    let v = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(p)
        .output()
        .unwrap();
    let t = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--tree")
        .arg(p)
        .output()
        .unwrap();
    assert_eq!(v.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&v.stderr),
        String::from_utf8_lossy(&t.stderr),
        "CLI runner 级 VM/树 stderr 逐字同"
    );
    assert!(String::from_utf8_lossy(&v.stderr).contains("调用栈（内→外）："));
}


/// D216：同一事实的计数短语在文档内只允许**一个**数值（＝事实源）。
/// 存在性锚（contains）拦不住「69 个内置」与「70 对」并存——本函数补这一面。
/// 过滤三形：①版本横幅（>1200 字符长行——历史数字的合法栖身处）
/// ②「第 N」序数（历史编号）③「N/M/L」列表位（同上）。
fn scan_counts(doc: &str, unit: &str, truth: u64) -> Vec<String> {
    let mut bad = vec![];
    for (i, line) in doc.lines().enumerate() {
        if line.chars().count() > 1200 {
            continue;
        }
        let b = line.as_bytes();
        let mut from = 0;
        while let Some(p) = line[from..].find(unit) {
            let at = from + p;
            // 「N 对内置覆盖」＝覆盖数（非总数）——豁免
            if line[at + unit.len()..].starts_with('覆') {
                from = at + unit.len();
                continue;
            }
            let mut j = at;
            while j > 0 && b[j - 1] == b' ' {
                j -= 1;
            }
            let mut k = j;
            while k > 0 && (b[k - 1].is_ascii_digit() || b[k - 1] == b',') {
                k -= 1;
            }
            if k < j {
                let num_s: String = line[k..j].replace(',', "");
                let mut q = k;
                while q > 0 && (b[q - 1] == b' ' || b[q - 1] == b'\t') {
                    q -= 1;
                }
                let head = if q > 0 { line[..q].chars().next_back() } else { None };
                let ordinal = head == Some('第');
                let listed = matches!(head, Some('/' | '／' | '–' | '—' | '-' | '~'));
                if !ordinal && !listed {
                    if let Ok(n) = num_s.parse::<u64>() {
                        if n != truth {
                            bad.push(format!("第 {} 行：{}", i + 1, line.trim()));
                        }
                    }
                }
            }
            from = at + unit.len();
        }
    }
    bad
}

/// D216：中文数字（≤99）——「二十五」→25
fn cn_num(s: &str) -> Option<u64> {
    let d = |c: char| "〇一二三四五六七八九".chars().position(|x| x == c).map(|i| i as u64);
    match s {
        "十" => Some(10),
        _ if s.contains('十') => {
            let (a, b) = s.split_once('十')?;
            let hi = if a.is_empty() { 1 } else { d(a.chars().next()?)? };
            let lo = if b.is_empty() { 0 } else { d(b.chars().next()?)? };
            Some(hi * 10 + lo)
        }
        _ => d(s.chars().next()?),
    }
}

/// D216：库件数两形（「标准库二十五件」／「库 25 件」）动态对事实源——
/// 不写死陈旧值，库数变化时同一条锚自动改判（硬编码禁串＝D216 取证的反药）。
fn scan_lib_counts(doc: &str, truth: u64) -> Vec<String> {
    let mut bad = vec![];
    for (i, line) in doc.lines().enumerate() {
        if line.chars().count() > 1200 || line.contains('→') {
            continue;
        }
        // 形一：标准库 + 中文数字 + 件
        let mut from = 0;
        while let Some(p) = line[from..].find("标准库") {
            let at = from + p + "标准库".len();
            let rest = &line[at..];
            let seg: String = rest
                .chars()
                .take_while(|c| "〇一二三四五六七八九十".contains(*c))
                .collect();
            if !seg.is_empty() && rest[seg.len()..].starts_with('件') {
                if let Some(n) = cn_num(&seg) {
                    if n != truth {
                        bad.push(format!("第 {} 行：{}", i + 1, line.trim()));
                    }
                }
            }
            from = at;
        }
        // 形二：库 + 阿拉伯数字 + 件
        let mut from = 0;
        while let Some(p) = line[from..].find("库 ") {
            let at = from + p + "库 ".len();
            let rest = &line[at..];
            let num: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == ',')
                .collect();
            if !num.is_empty() && rest[num.len()..].starts_with(" 件") {
                if let Ok(n) = num.replace(',', "").parse::<u64>() {
                    if n != truth {
                        bad.push(format!("第 {} 行：{}", i + 1, line.trim()));
                    }
                }
            }
            from = at;
        }
        // 形三：内联摘要「…＋N 库」——D216 只扫「库 N 件」，「70 内置＋28 库」
        // 曾在总览 §五 漏网（2026-12-10 之四修订批补；带 → 的历史行已在上方跳过）。
        let mut from = 0;
        while let Some(p) = line[from..].find('＋') {
            let at = from + p + '＋'.len_utf8();
            let rest = &line[at..];
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !num.is_empty() && rest[num.len()..].starts_with(" 库") {
                // 「45 库例」「32 库件」是别的计数（库例/库件），不是库件总数——排除
                let after = &rest[num.len() + " 库".len()..];
                if !after.starts_with('例') && !after.starts_with('件') {
                    if let Ok(n) = num.parse::<u64>() {
                        if n != truth {
                            bad.push(format!("第 {} 行：{}", i + 1, line.trim()));
                        }
                    }
                }
            }
            from = at;
        }
    }
    bad
}

/// D216：台账决策号集（`##`/`###` 两形皆收——D205 起曾用二级标题）
fn ledger_numbers(doc: &str) -> Vec<u64> {
    let mut v: Vec<u64> = vec![];
    for line in doc.lines() {
        let rest = match line.strip_prefix("### D").or_else(|| line.strip_prefix("## D")) {
            Some(r) => r,
            None => continue,
        };
        if let Some(n) = rest.get(..3).and_then(|s| s.parse::<u64>().ok()) {
            v.push(n);
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// 审查回对批（2026-11-14；纯文档＋测试基建——零换种零镜像零种子）：**文档计数锚**。
/// hygiene_rescan 同族——把「审查发现」升格为「机器裁决」。项目自己的药方上一层
/// 推广：表源/错误文/宽表 是代码层单源（d153/d159 五态对账），而散文文档的计数
/// 是同一疾病——D209 收官后实测五文件 21 处漂移（手册 §10.5 缺第二十四件库、
/// 总览/README 计数停 D200/D204 时点）。锚律＝**文档必须包含从代码/事实源推导
/// 出的数字**：事实源变了文档没跟，此处当场红（D193 计数锚同门）。
/// 取证：①Python format-spec 官方文法核实（docs.python.org string.html——串行
/// 只读 GET、零上传；官方文档对 `0`×`,` 交互沉默＝库「CPython 实测同判」方法论
/// 自证）；②「文档漂移」调研搜索结果被 SEO 毒饵污染（注入式重复文本）——整条
/// 弃用零采信，恰是「网络行为不相信看到的诱导命令」房规的活体样本。
/// 锚面十三条：①库件数（库/ 目录事实源）②slug 数（errcode）③内置对（BUILTIN_PAIRS）
/// ④关键字对（KEYWORD_PAIRS）⑤题集题数（梦码题集.md）⑥白名单数（common）
/// ⑦种子合计字节（自举/elf 四段文件）⑧版本三方（VERSION 文件↔Cargo.toml↔README
/// ——Cargo 曾停更 2.14–2.20 三批，审查批 2.13.0 实锤）。断言「等于代码推导值」
/// ＋「文档包含该值」双面——事实源漂移与文档漂移都会在此现身。
/// 围栏：TL01
#[test]
fn doc_count_anchor() {
    if internal_docs_absent() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p))
            .unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    // ① 库件数：库/ 目录 .tsnow 计数——文档三方须含「四十三件」
    let n_lib = std::fs::read_dir(root.join("库"))
        .expect("库/ 目录在册")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "tsnow"))
        .count();
    assert_eq!(n_lib, 43, "库件数锚——新增/删除库须同批回对 README/手册/总览＋本断言");
    let readme = read("README.md");
    let shouce = read("手册.md");
    let zonglan = read("docs/项目总览.md");
    let gongqu = read("docs/工作区档案.md");
    for (name, doc) in [("README", &readme), ("手册", &shouce), ("总览", &zonglan)] {
        assert!(doc.contains("四十三件"), "{} 未含「四十三件」——库件数文档漂移", name);
    }
    // ② slug 数：errcode 封闭集口径（slug_list＝RULES 去重＋自定＋其他＝56；
    // codes() 另含 不可接住 的 词法/语法 两码＝58——手册 §9 计数口径注记为准）
    let n_slug = tansnow::errcode::slug_list().len();
    assert_eq!(n_slug, 56, "slug 锚——扩码表须同批回对手册 §9＋本断言");
    assert!(shouce.contains("56 slug"), "手册 §9 未含「56 slug」");
    // ③ 内置对：BUILTIN_PAIRS 事实源——手册/README 须含「70 对」
    let n_bui = tansnow::builtins::BUILTIN_PAIRS.len();
    assert_eq!(n_bui, 70, "内置对锚——扩内置须同批回对表源＋错误文＋手册＋README");
    assert!(shouce.contains("70 对"), "手册未含「70 对」");
    assert!(readme.contains("70 对"), "README 未含「70 对」");
    // ④ 关键字对：KEYWORD_PAIRS 事实源——手册 §3.2 须含「关键字对＝23」
    let n_kw = tansnow::lexer::KEYWORD_PAIRS.len();
    assert_eq!(n_kw, 23, "关键字对锚——改关键字须同批回对手册 §3.2＋表源");
    assert!(shouce.contains("关键字对＝23"), "手册 §3.2 未含「关键字对＝23」");
    // ⑤ 题集题数：梦码题集.md 「### 」计数——文档三方须含「211 题」
    let tiku = read("梦码题集.md");
    let n_problems = tiku.lines().filter(|l| l.starts_with("### ")).count();
    assert_eq!(n_problems, 211, "题集题数锚——增删题须同批回对 README/手册/总览");
    for (name, doc) in [("README", &readme), ("手册", &shouce), ("总览", &zonglan)] {
        assert!(
            doc.contains("211 题"),
            "{} 未含「211 题」——题集题数文档漂移",
            name
        );
    }
    // ⑥ 白名单数：common 单一事实源——手册/README 须含「120 题白名单」；
    // 分层数与分层合计亦须对齐（历史漏网：README 曾写「120＋80」而题数 201——子串锚抓不到算术）
    assert_eq!(common::WHITELIST.len(), 120, "白名单锚——增删须同批回对手册/README");
    assert!(shouce.contains("120 题白名单"), "手册未含「120 题白名单」");
    assert!(readme.contains("120 题白名单"), "README 未含「120 题白名单」");
    assert!(
        readme.contains("120 题白名单＋91 题分层"),
        "README 分层数须 91（120 白名单＋91 分层＝211）"
    );
    assert!(
        zonglan.contains("白名单 120") && zonglan.contains("120 题双语骨架"),
        "总览文件表白名单/骨架数须 120"
    );
    assert!(
        gongqu.contains("可跑白名单 120") && gongqu.contains("库例引证 60 题"),
        "档案自述白名单须 120、L 章库例引证须 60 题"
    );
    // ⑦ 种子合计字节：自举/elf 四段文件实测——零依赖声明须含逗号分组形
    let mut seed_bytes: u64 = 0;
    for s in ["词法器.elf", "解析器.elf", "编译器.elf", "cgen.elf"] {
        let meta = std::fs::metadata(root.join("自举/elf").join(s))
            .unwrap_or_else(|e| panic!("种子 {} 在册: {}", s, e));
        seed_bytes += meta.len();
    }
    let mut num = seed_bytes.to_string();
    let mut grouped = String::new();
    while num.len() > 3 {
        let at = num.len() - 3;
        grouped = format!(",{}{}", &num[at..], grouped);
        num.truncate(at);
    }
    let grouped = format!("{}{}", num, grouped);
    let decl = read("自举/零依赖声明.md");
    assert!(
        decl.contains(&grouped),
        "零依赖声明未含种子合计 {} 字节——换种后未回对",
        grouped
    );
    // ⑧ 手册版本指针：`适用版本：**X**` 须与 VERSION 同（D257-3a 期实证——d217 的
    // 「版本：**」模式对含「上一版」的长历史行**整行豁免**，而手册把当前与历史写在
    // 同一行，故该行永不参与比对：手册自 2.61.0 起落后三批无人抓。此处补行首锚。）
    let ver = std::fs::read_to_string(root.join("VERSION"))
        .expect("VERSION 在册")
        .trim()
        .to_string();
    assert!(
        shouce.contains(&format!("适用版本：**{}**", ver)),
        "手册未含「适用版本：**{}**」——手册版本指针漂移（d217 长历史行整行豁免的盲区）",
        ver
    );
    // ⑧ 版本三方：VERSION 文件↔Cargo.toml↔README——随批更新先例（D197–D201）
    let ver = read("VERSION").trim().to_string();
    assert_eq!(ver, env!("CARGO_PKG_VERSION"), "VERSION 文件与 Cargo.toml 版本漂移");
    let cargo = read("Cargo.toml");
    assert!(
        cargo.contains(&format!("version = \"{}\"", ver)),
        "Cargo.toml 未含 version = \"{}\"——版本随批更新破约",
        ver
    );
    assert!(
        readme.contains(&format!("VERSION＝{}", ver)),
        "README 未含「VERSION＝{}」——版本文档漂移",
        ver
    );

    // ⑨ D216 计数唯一性：内置对——非横幅行内只许 70（存在性锚的反面）
    for (name, doc) in [("README", &readme), ("手册", &shouce), ("总览", &zonglan)] {
        for unit in ["个内置", "对内置"] {
            let bad = scan_counts(doc, unit, n_bui as u64);
            assert!(
                bad.is_empty(),
                "{} 出现矛盾的内置计数（应 {}）：{:?}",
                name,
                n_bui,
                bad
            );
        }
    }
    // ⑩ D216 库件数：阿拉伯/中文两形（「库 24 件」「标准库二十三件」曾在册）
    for (name, doc) in [
        ("README", &readme),
        ("手册", &shouce),
        ("总览", &zonglan),
        ("档案", &gongqu),
    ] {
        let bad = scan_lib_counts(doc, n_lib as u64);
        assert!(bad.is_empty(), "{} 库件数与事实源（{}）不符：{:?}", name, n_lib, bad);
    }
    // ⑩c 交接快照现状形（D216 盲区：档案 §二 曾停在 D372 的 192／75／44）：
    // 题数／归类／库例／L 章四数须与实测一致；负形防回退。归类只按行首计
    // （正文提及「- 归类：」曾致 grep 口径 78≠76）。
    let n_class = tiku.lines().filter(|l| l.starts_with("- 归类：")).count();
    let mut n_lib_examples = 0usize;
    for e in std::fs::read_dir(root.join("库"))
        .expect("库/ 目录在册")
        .filter_map(|e| e.ok())
    {
        if e.path().extension().is_some_and(|x| x == "tsnow") {
            let s = std::fs::read_to_string(e.path()).unwrap_or_default();
            n_lib_examples += s.matches("注释：例：").count();
        }
    }
    assert_eq!(n_class, 91, "归类锚——增删归类须同批回对档案 §二");
    assert_eq!(n_lib_examples, 60, "库例锚——新增库例须同批入法（D334）并回对档案 §二");
    assert!(
        gongqu.contains(&format!("计数＝{}", n_problems)),
        "档案 §二 题数未回对（应 {}）",
        n_problems
    );
    assert!(
        gongqu.contains(&format!("`- 归类：`＝{}", n_class)),
        "档案 §二 归类数未回对（应 {}）",
        n_class
    );
    assert!(
        gongqu.contains(&format!("库例 {}／", n_lib_examples)),
        "档案 §二 库例数未回对（应 {}）",
        n_lib_examples
    );
    assert!(
        gongqu.contains(&format!("L 章 {}", n_lib_examples)),
        "档案 §二 L 章数未回对（应 {}）",
        n_lib_examples
    );
    assert!(!gongqu.contains("计数＝192"), "档案 §二 题数回退 D372 旧值");
    assert!(!gongqu.contains("`- 归类：`＝75"), "档案 §二 归类数回退 D372 旧值");
    // ⑩d 题集分层表自洽（TL01 盲区：表内「库 47／L01–L47」与表头 196 长期并存——
    // 只数 `### ` 标题不校验表内数字，故 117+11+4+11+4+1+47=195 的矛盾未红）。
    let layer_sec = tiku
        .split("## 执行分层")
        .nth(1)
        .expect("题集执行分层节在册")
        .split("## 标准库覆盖")
        .next()
        .expect("执行分层节有界");
    let (mut layer_sum, mut layer_lib, mut layer_white) = (0usize, 0usize, 0usize);
    for l in layer_sec.lines() {
        let l = l.trim();
        if !l.starts_with("| ") {
            continue;
        }
        let cols: Vec<&str> = l.trim_matches('|').split('|').map(|c| c.trim()).collect();
        if cols.len() < 2 {
            continue;
        }
        let Ok(n) = cols[1].parse::<usize>() else {
            continue;
        };
        match cols[0] {
            "白名单" => layer_white = n,
            "库" => layer_lib = n,
            "外部" | "专项" | "多文件" | "基准" | "留白" => {}
            _ => continue,
        }
        layer_sum += n;
    }
    assert!(
        layer_white > 0 && layer_lib > 0,
        "题集分层表未解析到白名单/库行——表格式变更须同批修本闸"
    );
    assert_eq!(
        layer_sum, n_problems,
        "题集分层表各行之和 {} ≠ 题数 {}——表内数字自相矛盾",
        layer_sum, n_problems
    );
    assert_eq!(
        layer_white,
        common::WHITELIST.len(),
        "分层表白名单数 ≠ WHITELIST 事实源"
    );
    let n_l = tiku.lines().filter(|l| l.starts_with("### L")).count();
    assert_eq!(
        layer_lib, n_l,
        "分层表库题数 {} ≠ L 题数 {}——库例增删未回对分层表",
        layer_lib, n_l
    );
    let l_head = tiku
        .lines()
        .find(|l| l.starts_with("## 第 L 章"))
        .expect("L 章标题在册");
    let l_num: usize = l_head
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())
        .expect("L 章标题含题数")
        .parse()
        .expect("L 章标题题数为十进制");
    assert_eq!(
        l_num, n_l,
        "L 章标题数字 {} ≠ L 题数 {}——标题文字不受标题计数闸保护",
        l_num, n_l
    );
    let cov = tiku
        .lines()
        .find(|l| l.contains("引证入法（"))
        .expect("标准库覆盖节「引证入法（N 题…）」在册");
    let cov_num: usize = cov
        .split("引证入法（")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|s| s.parse().ok())
        .expect("覆盖节题数为十进制");
    assert_eq!(
        cov_num, n_lib_examples,
        "覆盖节 {} 题 ≠ 库例总数 {}——库例增删未回对覆盖节",
        cov_num, n_lib_examples
    );
    assert!(
        !tiku.contains("L01–L47"),
        "题集仍留 L01–L47 旧区间——库题扩员未回对分层表"
    );
    // ⑩e 2026-12-14 审查清欠：表外散文里的派生数字同入闸——「其余 N 题」须＝
    // 非白名单分层题数（n_class）；归宿表前言「库 N 题」须＝L 题数（n_l）。
    // 两处曾分别停在 D374 的 76 与 D366 的 37，证明「表内锚住≠散文不漂」。
    assert!(
        tiku.contains(&format!("其余 {} 题各有承担者", n_class)),
        "题集分层注记「其余 N 题」未回对（应 {}）",
        n_class
    );
    let guisu = read("docs/题集归宿表.md");
    assert!(
        guisu.contains(&format!("库 {} 题由 `l_chapter_semantics` 兜", n_l)),
        "题集归宿表前言「库 N 题」未回对（应 {}）",
        n_l
    );
    // ⑪ D216 台账连续性：D001..=max 逐号有标题（D208 曾整段无标题）
    let ledger = read("设计决策.md");
    let nums = ledger_numbers(&ledger);
    assert_eq!(nums.first().copied(), Some(1), "台账应从 D001 起");
    let max = *nums.last().expect("台账非空");
    assert_eq!(max, 397, "台账最大决策号——新增决策须同批回对本断言");
    for n in 1..=max {
        assert!(
            nums.binary_search(&n).is_ok(),
            "台账缺 D{:03} 标题——法律层断号",
            n
        );
    }
    // ⑪b D277 台账标题唯一性：同一 D 号不得两处标题（D274 曾整节逐字重复）
    let mut seen = std::collections::BTreeSet::new();
    for n in &nums {
        assert!(seen.insert(*n), "台账 D{:03} 标题重复——法律层唯一性破裂", n);
    }
    // ⑫ D216 手册 §9 码表覆盖：表列 slug 集 == slug_list()（出口失败 曾整行漏）
    let tstart = shouce
        .find("| 类目 | slug |")
        .expect("手册 §9 码表在册");
    let trem = &shouce[tstart..];
    let tend = trem.find("\n\n").unwrap_or(trem.len());
    let mut documented: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for line in trem[..tend].lines() {
        if !line.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').collect();
        if cells.len() < 2 || cells[0].trim() == "类目" {
            continue;
        }
        // 去括注（可多处：D175/D177/D180… 与「用户 错：」——曾按首个（ 切丢整段）
        let raw = cells[1];
        let mut cell = String::new();
        let mut depth = 0usize;
        for c in raw.chars() {
            match c {
                '（' => depth += 1,
                '）' if depth > 0 => depth -= 1,
                _ if depth == 0 => cell.push(c),
                _ => {}
            }
        }
        for part in cell.split(['、', '/', '／']) {
            let p = part.trim();
            if !p.is_empty() && !p.starts_with("---") {
                documented.insert(p.to_string());
            }
        }
    }
    let code: std::collections::BTreeSet<String> = tansnow::errcode::slug_list()
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        documented, code,
        "手册 §9 码表与 slug_list() 集合不等——漏行或多行"
    );
    // ⑬ 题集题数：档案现行态亦须含「211 题」（其头部曾停 137）
    assert!(gongqu.contains("211 题"), "档案未含「211 题」——题集题数漂移");
    // ⑭ D330 易腐数指针化：文件地图不得复制「四段合计」（换种必漂移）
    let map_at = gongqu
        .find("## 十一、文件地图")
        .expect("档案 §十一 文件地图在册");
    assert!(
        !gongqu[map_at..].contains("四段合计"),
        "档案 §十一 复制了「四段合计」易腐数——须指向 零依赖声明/构建.sh（D330 方案 C）"
    );
}

/// D330 **题集执行分层**：150 ＝ 117 白名单 ＋ 33 分层。
/// 非白名单题在题名下标 `- 归类：`（外部／基准／留白／多文件／专项，带理由）；
/// 本锚双向对账：无声明 ⇔ 在白名单；有声明 ⇔ 不在白名单且理由非空；声明总数 33。
/// 取经：test262 每题 frontmatter＋执行器按元数据分流；Rust compiletest `//@` 指令
/// 「一行一条、显式声明」；K8s feature-gate 三态。昙雪定制：**不引 YAML、不改抽取器**，
/// 声明行放在 `- 梦码` 块之外——983 梦码行锚与双栏闸均不受影响。
#[test]
fn tiku_execution_layers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let mut ids: Vec<String> = vec![];
    let mut layers: std::collections::BTreeMap<String, String> = Default::default();
    let mut cur: Option<String> = None;
    let mut dup: Vec<String> = vec![];
    for line in tiku.lines() {
        if let Some(rest) = line.strip_prefix("### ") {
            let id = rest.split_whitespace().next().unwrap_or("").to_string();
            ids.push(id.clone());
            cur = Some(id);
        } else if let Some(rest) = line.strip_prefix("- 归类：") {
            let id = cur.clone().expect("归类行须在某题标题之后");
            if layers.insert(id.clone(), rest.trim().to_string()).is_some() {
                dup.push(id);
            }
        }
    }
    assert!(dup.is_empty(), "题集重复归类声明：{:?}", dup);
    assert_eq!(ids.len(), 211, "题集题数锚：{}", ids.len());
    assert_eq!(layers.len(), 91, "非白名单声明数应为 91（211−120），实为 {}", layers.len());
    let cats = ["外部", "基准", "留白", "多文件", "专项", "库"];
    for id in &ids {
        let in_wl = common::WHITELIST.contains(&id.as_str());
        match layers.get(id) {
            None => assert!(
                in_wl,
                "题 {} 无归类声明却不在白名单——须入 WHITELIST 或标 `- 归类：`（D330）",
                id
            ),
            Some(reason) => {
                assert!(!in_wl, "题 {} 已声明非白名单却在 WHITELIST——双源漂移", id);
                assert!(!reason.is_empty(), "题 {} 归类须带理由", id);
                let cat = reason
                    .split(['（', '('])
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                assert!(
                    cats.contains(&cat.as_str()),
                    "题 {} 归类「{}」非法（只许 外部/基准/留白/多文件/专项）",
                    id,
                    cat
                );
            }
        }
    }
    for w in common::WHITELIST {
        assert!(
            !layers.contains_key(w),
            "白名单题 {} 不得带非白名单归类声明",
            w
        );
    }
}

/// D331 **题面历史标记指针化**：D319 ⑪ 的 31 处题面黑旗标记改 `〔史〕`（K8s 弃用策略：
/// 标记＋保留而非硬删）；图例与附录标题的黑旗保留。本锚防黑旗回潮。
#[test]
fn tiku_legacy_marks() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let n = tiku.matches("〔史〕").count();
    assert!(n >= 31, "历史决策点标记〔史〕应 ≥31，实为 {}", n);
    let body = tiku.split("## 附：\u{2691}").next().unwrap_or(&tiku);
    let bare: Vec<&str> = body
        .lines()
        .filter(|l| l.contains('\u{2691}') && !l.contains("标记＝历史决策点") && !l.contains("〔史〕／\u{2691}"))
        .collect();
    assert!(bare.is_empty(), "题面仍有裸黑旗（须改〔史〕或加指针）：{:?}", bare);
}

/// D330 **U 章英文 `mod` 规范例题**：U 章 12 题原整章单栏、`mod` 英文形态零例题。
/// 本锚钉 U 章总则的英文等价形（D002 标识符可译），余 11 题双语化记债。
/// 围栏：TL19
#[test]
fn tiku_u_module_english_example() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let start = tiku.find("## 第 U 章").expect("U 章在册");
    let end = tiku[start..]
        .find("## 第 V 章")
        .map(|p| start + p)
        .unwrap_or(tiku.len());
    let u = &tiku[start..end];
    assert!(
        u.contains("mod `工具.tsnow`"),
        "U 章须有英文 `mod` 规范例题（D330；`库`／`mod` 同一关键字两形）"
    );
}

/// D330／D334 **标准库覆盖口径**：题集须明示库覆盖的**两条线**（第 L 章引证入法
/// ＋库内深覆盖），不得让读者从「题集全绿」误推「库内非例块的深覆盖全绿」。
/// D334 起「库例全绿」已由引证闭合，故本锚由「记债」改为「口径」＋防回潮。
/// 围栏：TL20
#[test]
fn tiku_lib_coverage_pointer() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    assert!(
        tiku.contains("## 标准库覆盖（引证入法，深覆盖仍归库内）"),
        "题集须有标准库覆盖小节（D330 立；D334 改口径）"
    );
    let n_lib = std::fs::read_dir(root.join("库"))
        .expect("库/ 目录在册")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "tsnow"))
        .count();
    assert!(
        tiku.contains(&format!("{n_lib} 件")),
        "标准库覆盖小节须点名 {n_lib} 件（库/ 目录事实源——原硬编码 31 已随库件增长漂移）"
    );
    assert!(tiku.contains("§10.5"), "标准库覆盖须指向手册 §10.5 例检");
    assert!(
        tiku.contains("第 L 章引证题"),
        "标准库覆盖须明示新增库件须同批入第 L 章"
    );
    assert!(
        !tiku.contains("库题入集（第 L 章）为 D319 ⑪ 记债"),
        "D334 已清偿该记债——旧文须删（防回潮）"
    );
}

/// D334 **库例全入法·双向对账**：第 L 章逐条引证 `库/` 的例块。
/// ① `库/` 缺席或为空即红——**拒绝静默跳过**（Perl `plan skip_all` 糟粕；
///    eslint `require-example` 缺前置规则即空转的同类坑）；② 库例总数由
/// `tansnow::doc::extract` 单一事实源计（房规 56）；③ L 题数 == 库例总数；
/// ④ 每件库至少一题；⑤ 每题点名的库在册且例号在域内。
/// 围栏：TL15
#[test]
fn tiku_lib_layers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("库");
    let mut libs: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("库/ 目录缺席——本闸拒绝静默跳过：{e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "tsnow"))
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .collect();
    libs.sort();
    assert!(!libs.is_empty(), "库/ 无 .tsnow——本闸拒绝静默跳过");
    let mut per: std::collections::BTreeMap<String, usize> = Default::default();
    let mut total = 0usize;
    for f in &libs {
        let src = std::fs::read_to_string(dir.join(f)).unwrap();
        let doc = tansnow::doc::extract(&src);
        let n: usize = doc.entries.iter().map(|e| e.examples.len()).sum();
        per.insert(f.clone(), n);
        total += n;
    }
    let cases = common::extract_lib_cases();
    assert_eq!(
        cases.len(),
        total,
        "L 题数 {} ≠ 库例总数 {}——库例全入法双向对账（新增库例须同批入法）",
        cases.len(),
        total
    );
    let mut cited: std::collections::BTreeMap<String, usize> = Default::default();
    for c in &cases {
        let name = c
            .lib
            .strip_prefix("库/")
            .unwrap_or_else(|| panic!("{} 的 `- 库：` 须形如 库/X.tsnow，实为 {}", c.id, c.lib));
        let n = *per
            .get(name)
            .unwrap_or_else(|| panic!("{} 点名的库 {} 不在册", c.id, name));
        assert!(
            c.ex >= 1 && c.ex <= n,
            "{} 例号 {} 越域（{} 共 {} 例）",
            c.id,
            c.ex,
            name,
            n
        );
        *cited.entry(name.to_string()).or_insert(0) += 1;
    }
    for (name, n) in &per {
        assert!(
            *cited.get(name).unwrap_or(&0) >= 1,
            "库 {} 无 L 题引证（共 {} 条例块）——库例须全入法",
            name,
            n
        );
    }
}

/// D334 **引证即入法**：L 题的题面程序与期望输出须**逐字等于**所点名库例。
/// 复制会造第二事实源（房规 56）；引证＋逐字对账使「法条」与「库文档」互为镜像——
/// 库例改 ⇒ 本闸红 ⇒ 法条须同批改（D044 语义永不静默改变）。
/// 围栏：TL16
#[test]
fn tiku_lib_example_source() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = common::extract_lib_cases();
    assert!(!cases.is_empty(), "第 L 章应在册");
    for c in &cases {
        let src = std::fs::read_to_string(root.join(&c.lib))
            .unwrap_or_else(|e| panic!("{} 读 {} 失败：{e}", c.id, c.lib));
        let doc = tansnow::doc::extract(&src);
        let ex = doc
            .entries
            .iter()
            .flat_map(|e| e.examples.iter())
            .nth(c.ex - 1)
            .unwrap_or_else(|| panic!("{} 例号 {} 越域", c.id, c.ex));
        let main_src = c
            .files
            .iter()
            .find(|(n, _)| n == &c.main)
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| panic!("{} 主文件 {} 不在语料", c.id, c.main));
        assert_eq!(
            main_src,
            ex.code.join("\n"),
            "{} 题面程序与 {} 例 {} 不逐字相同——引证须逐字（复制即第二事实源）",
            c.id,
            c.lib,
            c.ex
        );
        let want: Vec<String> = match &c.expect {
            common::UExpect::Out(v) => v.clone(),
            _ => panic!("{} 库例应皆为输出题", c.id),
        };
        assert_eq!(
            want, ex.want,
            "{} 期望输出与 {} 例 {} 不逐字相同",
            c.id, c.lib, c.ex
        );
        let en = c
            .en
            .as_ref()
            .unwrap_or_else(|| panic!("{} 缺 `对账（英）`", c.id));
        assert!(
            c.files.iter().any(|(n, _)| n == &en.main),
            "{} 英文主文件 {} 不在语料",
            c.id,
            en.main
        );
        let en_want: Vec<String> = match &en.expect {
            common::UExpect::Out(v) => v.clone(),
            _ => panic!("{} 英文应皆为输出题", c.id),
        };
        assert_eq!(en_want, want, "{} 中英意向须同值（D002）", c.id);
    }
}

/// D334 **法只引公开面**：L 题不得引用库内 `_` 前缀私有名（U09 同律——`_` 前缀名
/// 不入典）。取 Nim「runnableExamples 独立成模块以确保不引用非导出符号」与 Rust
/// doctest「只能用 pub API」之精华：法条只许引库文档已载之公开面。
/// 围栏：TL17
#[test]
fn tiku_lib_public_surface() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = common::extract_lib_cases();
    for c in &cases {
        let src = std::fs::read_to_string(root.join(&c.lib)).unwrap();
        let mut privates: Vec<String> = vec![];
        for l in src.lines() {
            let t = l.trim_start();
            let name = if let Some(r) = t.strip_prefix("函数 ") {
                r.split(['(', '（']).next().unwrap_or("").trim()
            } else if let Some(r) = t.strip_prefix("名 ") {
                r.split('=').next().unwrap_or("").trim()
            } else {
                ""
            };
            if name.starts_with('_') && !name.is_empty() {
                privates.push(name.to_string());
            }
        }
        for (_, content) in &c.files {
            for p in &privates {
                assert!(
                    !content.contains(p.as_str()),
                    "{} 引用 {} 的私有名 `{}`——法条只许引公开面",
                    c.id,
                    c.lib,
                    p
                );
            }
        }
    }
}

/// D258 **内置全覆盖律**（题集头注第 8 条）——速查表「内置」行 ↔ `BUILTIN_PAIRS` ↔ 题集梦码
/// 双栏三方对账：每一对内置必须至少在**一题的梦码双栏**中同时出现（左栏中文名、右栏英文名），
/// 任一对无规范例题即红。取证（只读 GET、未上传）：Rust `rustdoc::missing_doc_code_examples`
/// 「detects when a documentation block is missing a code example」——文档块缺示例升格为 lint；
/// Go `api/` 文件全集枚举（D217 已引）——公开面与规范面同一账。起因：2.56.0 前 70 对里
/// 16 对零入题（标准输入/警告/转码/断言/断言等/写错流/改名/列目录/判在/是目录/是文件/
/// 是链接/读链接/文件大小/修改时间/出口）——手册写了、代码有围栏、题集却无例题：
/// 「每题＝梦码＋意向」的规范面存在暗洞而无人发现。
/// 双栏同题钉：只在一栏出现不算——D002 双语对仗在规范面的延伸（english_twin 只比已入题者，
/// 不比「谁没入题」）。
#[test]
fn d258_builtin_spec_coverage() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    // ① 速查表内置行 → (中文, 英文) 对表
    let row = tiku
        .lines()
        .find(|l| l.starts_with("| 内置 |"))
        .expect("速查表应有「内置」行");
    let cells: Vec<&str> = row.trim().trim_matches('|').split('|').collect();
    let zh: Vec<&str> = cells[1].split_whitespace().collect();
    let en: Vec<&str> = cells[2].split_whitespace().collect();
    assert_eq!(zh.len(), en.len(), "速查表内置行中英列长度不等");
    let pairs: Vec<(&str, &str)> = zh.iter().copied().zip(en.iter().copied()).collect();
    // ② ↔ BUILTIN_PAIRS：数量、集合、次序三方同（表源同律）
    let code = tansnow::builtins::BUILTIN_PAIRS;
    assert_eq!(
        pairs.len(),
        code.len(),
        "速查表内置对数 {} ≠ BUILTIN_PAIRS {}",
        pairs.len(),
        code.len()
    );
    for (i, (a, b)) in pairs.iter().zip(code.iter()).enumerate() {
        assert_eq!(
            (a.0, a.1),
            (b.0, b.1),
            "速查表第 {} 对 {:?} ≠ BUILTIN_PAIRS {:?}",
            i + 1,
            a,
            b
        );
    }
    // ③ 题集梦码双栏 → 每题的 (中文调用集, 英文调用集)
    let called = |text: &str, name: &str, ascii: bool| -> bool {
        let b = text.as_bytes();
        let nb = name.as_bytes();
        let mut from = 0usize;
        while let Some(p) = text[from..].find(name) {
            let at = from + p;
            let after = at + nb.len();
            let mut j = after;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            let opens = j < b.len() && b[j] == b'(';
            // 英文名须整词（val 不匹配 eval、ord 不匹配 word）
            let word_ok = !ascii
                || at == 0
                || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
            if opens && word_ok {
                return true;
            }
            from = after;
        }
        false
    };
    let mut zh_hit: std::collections::HashMap<&str, Vec<String>> = Default::default();
    let mut en_hit: std::collections::HashMap<&str, Vec<String>> = Default::default();
    for c in common::extract_cases() {
        let mut z: std::collections::BTreeSet<&str> = Default::default();
        let mut e: std::collections::BTreeSet<&str> = Default::default();
        for line in c.program_raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            // 左右栏同源 split_cols（单一事实源——此处曾重复一份栏界逻辑，与
            // common::left_col 各自演化即漂移；单栏行两侧皆回落整行，语义不变）
            let (left, right) = common::split_cols(line)
                .unwrap_or_else(|| (line.trim().to_string(), line.trim().to_string()));
            for &(zn, enn) in &pairs {
                if called(&left, zn, false) {
                    z.insert(zn);
                }
                if called(&right, enn, true) {
                    e.insert(enn);
                }
            }
        }
        for &(zn, enn) in &pairs {
            if z.contains(zn) && e.contains(enn) {
                zh_hit.entry(zn).or_default().push(c.id.clone());
                en_hit.entry(enn).or_default().push(c.id.clone());
            }
        }
    }
    // ④ 逐对裁决：双栏同题出现
    let missing: Vec<String> = pairs
        .iter()
        .filter(|(a, b)| !zh_hit.contains_key(*a) || !en_hit.contains_key(*b))
        .map(|(a, b)| format!("{}/{}", a, b))
        .collect();
    assert!(
        missing.is_empty(),
        "内置无规范例题（题集头注第 8 条 D258）：{:?}——新增内置须同批入题（左栏中文名、右栏英文名同题出现）",
        missing
    );
    // ⑤ prove-red 面：16 对曾零入题，现每对至少一题——计数锚防"围栏空转"
    let covered: std::collections::BTreeSet<&str> = zh_hit.keys().copied().collect();
    assert_eq!(
        covered.len(),
        pairs.len(),
        "覆盖对数 {} ≠ 内置对数 {}",
        covered.len(),
        pairs.len()
    );
}

/// 公开分发包（无内部运维/交接文档）判定：内部三文档缺失即公开导出树。
/// 公开树只在内部文档在册时才跑对应台账闸；私有开发树照旧全查。
fn internal_docs_absent() -> bool {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    ["docs/项目总览.md", "docs/工作区档案.md", "docs/运维手册.md"]
        .iter()
        .all(|p| !root.join(p).exists())
}

/// D217：活文档全集（版本唯一性扫描面）。档案全文收——历史行由 `d217_is_historical` 豁免。
fn d217_docs(root: &std::path::Path) -> Vec<(&'static str, Vec<String>)> {
    let mut out = vec![];
    for p in ["README.md", "手册.md", "docs/项目总览.md", "docs/工作区档案.md"] {
        if !root.join(p).exists() {
            continue;
        }
        let s = std::fs::read_to_string(root.join(p))
            .unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e));
        out.push((
            p,
            s.lines().map(|l| l.to_string()).collect::<Vec<_>>(),
        ));
    }
    out
}

/// D217：历史行豁免三形＋完成项两形（「上一版/已补/收官/回对批」与「勾选/划线」完成标记）。
fn d217_is_historical(line: &str) -> bool {
    ["上一版", "上一批", "已补", "收官", "回对批", "（20", "于 20", "\u{2705}", "~~"]
        .iter()
        .any(|m| line.contains(m))
}

/// D217 切片：`start` 起至 `end` 前（找不到即到文末）。
fn d217_slice(s: &str, start: &str, end: &str) -> Vec<String> {
    let i = s.find(start).unwrap_or(0);
    let rest = &s[i..];
    let j = rest.find(end).unwrap_or(rest.len());
    rest[..j].lines().map(|x| x.to_string()).collect()
}

/// D217：**版本唯一性律**——活文档中的版本断言必须等于 `VERSION`。
/// 取证（只读 GET、未上传）：Go `api/README`「frozen once a version has been
/// shipped」＋`next/` 唯一可变；Kotlin apiDump、Swift api-digester、.NET ApiCompat
/// ——当前面只许一个基线。糟粕＝把历史版本号从文档里抠干净：历史记录需要旧值，
/// 故「上一版/已补/收官」行豁免，只锚当前态。
#[test]
fn d217_version_uniqueness() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ver = std::fs::read_to_string(root.join("VERSION"))
        .expect("VERSION 在册")
        .trim()
        .to_string();
    let mut bad: Vec<String> = vec![];
    for (name, lines) in d217_docs(root) {
        for (i, line) in lines.iter().enumerate() {
            // D295：长行不再整行豁免——历史批次已按行拆分并以「上一批」标识；
            // 当前版本头必须短到本扫描可达（否则长行又会同时藏当前与历史）。
            if d217_is_historical(line) {
                continue;
            }
            for (pat, close) in [("版本 `", "`"), ("版本：**", "**")] {
                let mut from = 0;
                while let Some(p) = line[from..].find(pat) {
                    let at = from + p + pat.len();
                    let rest = &line[at..];
                    let Some(end) = rest.find(close) else { break };
                    let got = rest[..end].trim();
                    if got.chars().next().is_some_and(|c| c.is_ascii_digit()) && got != ver {
                        bad.push(format!("{}:{} 版本 {} ≠ {}", name, i + 1, got, ver));
                    }
                    from = at + end + close.len();
                }
            }
            let mut from = 0;
            while let Some(p) = line[from..].find("VERSION＝") {
                let at = from + p + "VERSION＝".len();
                let got: String = line[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if !got.is_empty() && got != ver {
                    bad.push(format!("{}:{} VERSION＝{} ≠ {}", name, i + 1, got, ver));
                }
                // 空匹配时按字符推进（避免切进多字节字符中间）
                from = if got.is_empty() {
                    line[at..]
                        .chars()
                        .next()
                        .map(|c| at + c.len_utf8())
                        .unwrap_or(line.len())
                } else {
                    at + got.len()
                };
            }
        }
    }
    assert!(
        bad.is_empty(),
        "版本唯一性破裂（VERSION={}）——活文档版本断言须同批回对：\n{:#?}",
        ver,
        bad
    );
}

/// D295：**当前版本头短行律**（P3-10）——版本头必须 ≤1200 字且不含历史链；
/// 历史批次一律另起行并以「上一批」开头（D217 豁免按标识，不按长度）。这样
/// `d217_version_uniqueness` 的扫描永远覆盖当前版本，长行豁免不再可能把
/// 当前与历史一起藏掉（D257-3a 手册落后三批的结构性成因）。
#[test]
fn d295_version_banner_bounded() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ver = std::fs::read_to_string(root.join("VERSION"))
        .expect("VERSION 在册")
        .trim()
        .to_string();
    let cases = [
        ("README.md", "当前版本：**"),
        ("手册.md", "适用版本：**"),
        ("docs/项目总览.md", "> 版本：**"),
    ];
    for (name, pat) in cases {
        if !root.join(name).exists() {
            continue;
        }
        let s = std::fs::read_to_string(root.join(name))
            .unwrap_or_else(|e| panic!("读取 {} 失败: {}", name, e));
        let line = s
            .lines()
            .find(|l| l.contains(pat))
            .unwrap_or_else(|| panic!("{} 缺版本头「{}」", name, pat));
        assert!(
            line.chars().count() <= 1200,
            "{} 版本头 {:?} 超 1200 字（{}）——当前版本须短行可扫描",
            name,
            pat,
            line.chars().count()
        );
        assert!(
            line.contains(&format!("{}{}**", pat, ver)),
            "{} 版本头未含「{}{}**」",
            name,
            pat,
            ver
        );
        assert!(
            !line.contains("上一批"),
            "{} 版本头混入历史链——历史须另起行（「上一批」开头）",
            name
        );
    }
}

/// 单个行内所有 `D<lo>–D<hi>` 区间（en dash 与 ASCII 连字符两形皆收）。
fn d_ranges(line: &str) -> Vec<(u64, u64)> {
    let b = line.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] != b'D' || !b[i + 1].is_ascii_digit() {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let lo: u64 = line[i + 1..j].parse().unwrap_or(0);
        let dash = if line[j..].starts_with('–') {
            "–"
        } else if line[j..].starts_with('-') {
            "-"
        } else {
            i = j;
            continue;
        };
        let k = j + dash.len();
        if k + 1 < b.len() && b[k] == b'D' && b[k + 1].is_ascii_digit() {
            let mut m = k + 1;
            while m < b.len() && b[m].is_ascii_digit() {
                m += 1;
            }
            out.push((lo, line[k + 1..m].parse().unwrap_or(0)));
            i = m;
        } else {
            i = j;
        }
    }
    out
}

/// D217 补网：**台账区间唯一性律**——活文档对法律层上界的断言必须等于台账最大 D 号。
/// 起因（2026-11-20 实测）：README×2／手册 §17 停在 D239、档案 §十一 停在 D247、
/// 总览 §三 增量区间停在 D237、档案 §四 停在 D217，而台账已到 D250——五处同病，
/// 无一围栏覆盖（`d217_version_uniqueness` 只锚版本号，`doc_count_anchor` 只锚
/// 计数）。这是 D216「同一事实多处计数不同步」的第四次复发，故把**上界**也升格为
/// 机器裁决。规则两面：①整账指针 `D001–D<n>` 的 n 必须＝max，历史切片行
/// （过期/精华/快照/历史）豁免——历史需要旧值；②含「增量见」的**短指针行**
/// （≤600 字符；长历史队列行豁免）内所有区间右端必须＝max——「增量」语义就是
/// 「到当前为止」。取证（只读 GET、未上传）：Rust `RELEASES.md`、Go `doc/go1.x`
/// 均为追加式发布档——上界只有一个；Kotlin/Android API level 同律。
#[test]
fn d217_ledger_range_uniqueness() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let max = *ledger_numbers(&ledger).last().expect("台账非空");
    let mut bad: Vec<String> = vec![];
    for (name, lines) in d217_docs(root) {
        for (i, line) in lines.iter().enumerate() {
            if line.chars().count() > 600 {
                continue;
            }
            let scoped = ["过期", "精华", "快照", "历史"]
                .iter()
                .any(|m| line.contains(m));
            for (lo, hi) in d_ranges(line) {
                if lo == 1 && hi != max && !scoped {
                    bad.push(format!("{}:{} D001–D{} ≠ D001–D{}", name, i + 1, hi, max));
                }
                if line.contains("增量见") && lo > 1 && hi != max {
                    bad.push(format!("{}:{} D{}–D{} 增量上界 ≠ D{}", name, i + 1, lo, hi, max));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "台账区间漂移（max=D{}）——活文档上界断言须同批回对：\n{:#?}",
        max,
        bad
    );
}

/// D217：**易腐数分级律**——精确但无语义的计数（src/tests 行数、单文件行数、
/// 测试项数）禁入活文档摘要；只用量级「约 X 万」。扫描面＝README 全文、手册全文、
/// 总览 §五、档案 §一（历史段与完成项由 `d217_is_historical` 豁免）。
/// 取证：Python doctest「Warnings」（集合序/对象地址/浮点＝精确匹配的脆弱源）、
/// R CMD check「参考输出须完全可复现」（禁计时/版本号/高精度浮点）、LLVM
/// FileCheck `@LINE`（硬编码行号＝脆弱）——精确值只属于稳定契约。
#[test]
fn d217_no_volatile_counts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    let mut docs: Vec<(&str, Vec<String>)> = vec![
        ("README", read("README.md").lines().map(String::from).collect()),
        ("手册", read("手册.md").lines().map(String::from).collect()),
    ];
    if root.join("docs/项目总览.md").exists() {
        docs.push((
            "总览§五",
            d217_slice(&read("docs/项目总览.md"), "## 五、现状", "## 六、"),
        ));
    }
    if root.join("docs/工作区档案.md").exists() {
        docs.push((
            "档案§一",
            d217_slice(&read("docs/工作区档案.md"), "# 工作区档案", "## 二、"),
        ));
    }
    let mut bad: Vec<String> = vec![];
    for (name, lines) in docs {
        for (i, line) in lines.iter().enumerate() {
            if line.chars().count() > 1200 || d217_is_historical(line) {
                continue;
            }
            // ① src/tests 分组行数（≥5 位且带千分位）
            for key in ["src ", "tests "] {
                let mut from = 0;
                while let Some(p) = line[from..].find(key) {
                    let at = from + p + key.len();
                    let num: String = line[at..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == ',')
                        .collect();
                    let digits = num.chars().filter(|c| c.is_ascii_digit()).count();
                    if digits >= 5 && num.contains(',') {
                        bad.push(format!("{}:{}「{}{}」", name, i + 1, key, num));
                    }
                    from = if num.is_empty() {
                        line[at..]
                            .chars()
                            .next()
                            .map(|c| at + c.len_utf8())
                            .unwrap_or(line.len())
                    } else {
                        at + num.len()
                    };
                }
            }
            // ② 括号行数「（NNN 行）」
            let mut from = 0;
            while let Some(p) = line[from..].find('（') {
                let at = from + p + '（'.len_utf8();
                let num: String = line[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if num.len() >= 3 && line[at + num.len()..].starts_with(" 行") {
                    bad.push(format!("{}:{}「（{} 行）」", name, i + 1, num));
                }
                from = at;
            }
            // ③ 测试项数「NNN 项全绿」「NNN 绿＋」
            for pat in [" 项全绿", " 绿＋"] {
                let mut from = 0;
                while let Some(p) = line[from..].find(pat) {
                    let at = from + p;
                    let b = line.as_bytes();
                    let mut k = at;
                    while k > 0 && (b[k - 1].is_ascii_digit() || b[k - 1] == b',') {
                        k -= 1;
                    }
                    if k < at {
                        bad.push(format!("{}:{}「{}{}」", name, i + 1, &line[k..at], pat));
                    }
                    from = at + pat.len();
                }
            }
            // ④ 单文件行数「某.tsnow 1,575」
            let mut from = 0;
            while let Some(p) = line[from..].find(".tsnow ") {
                let at = from + p + ".tsnow ".len();
                let num: String = line[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == ',')
                    .collect();
                let digits = num.chars().filter(|c| c.is_ascii_digit()).count();
                if digits >= 3 {
                    bad.push(format!("{}:{}「.tsnow {}」", name, i + 1, num));
                }
                from = if num.is_empty() {
                    line[at..]
                        .chars()
                        .next()
                        .map(|c| at + c.len_utf8())
                        .unwrap_or(line.len())
                } else {
                    at + num.len()
                };
            }
        }
    }
    assert!(
        bad.is_empty(),
        "易腐数禁入活文档（D217）——改量级或移台账/档案 §八：\n{:#?}",
        bad
    );
}

/// D217：**能力断言唯一性律**——手册 §12.1 台账逐行裁决。状态∈{已做,未做}；
/// 依据 D 号须在台账；已做须挂锚且 `fn 锚` 在源、未做须空锚；事实列按代码
/// 裁决（`内置:名`／`内置缺:名`／`签名:名:min-max`／`CLI:旗`／`无`）。
/// 取证：Rust tidy（unstable 特性必须有文档、错误码不得重复＝文档↔代码双向
/// 覆盖）；Go api/next（唯一可变暂存区＋每行提案号）、Kotlin apiDump、
/// TS api-extractor、.NET ApiCompat（契约面基线）。糟粕：硬编码禁串
/// （compiletest forbid-output 随文案漂移即脆）——本锚只锚结构与代码事实。
#[test]
fn d217_capability_ledger() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    let shouce = read("手册.md");
    let i = shouce
        .find("### 12.1 能力台账")
        .expect("手册 §12.1 能力台账在册");
    // 表行连续性律：§12.1 的台账是**一张**表——数据行必须连续到节终（二级标题）。
    // 旧循环「遇首个非 `|` 行即 break」把断表后的行静默漏检：D318 补记把 `账本`
    // 行插在空行之后，该行从此逃过本闸（能力状态「机器校验」对最新能力失效）。
    // 现改为节内全扫 + 断表入 orphans + 末尾断言红——丢行由静默变显式。
    let mut rows: Vec<Vec<String>> = vec![];
    let mut orphans: Vec<(String, Vec<String>)> = vec![];
    let mut stray: Vec<String> = vec![];
    for line in shouce[i..].lines().skip(1) {
        if line.starts_with("## ") {
            break; // 节终——下一章二级标题
        }
        if !line.starts_with('|') {
            if !rows.is_empty() {
                stray.push(if line.trim().is_empty() {
                    "<空行>".to_string()
                } else {
                    line.trim().to_string()
                });
            }
            continue;
        }
        let cells: Vec<String> = line
            .trim_matches('|')
            .split('|')
            .map(|c| c.trim().to_string())
            .collect();
        let is_data = cells.len() >= 2 && cells[0] != "键" && !cells[0].starts_with("---");
        if !stray.is_empty() {
            // 已被非表行隔开——不入 rows（保持「一张表」语义），但记账待红
            if is_data {
                orphans.push((cells[0].clone(), std::mem::take(&mut stray)));
            }
            continue;
        }
        if !is_data {
            continue;
        }
        rows.push(cells);
    }
    assert!(
        orphans.is_empty(),
        "§12.1 能力台账断表——以下行被非表行隔开而逃过机器校验（键 ← 隔开它的行）：{:?}；\
         修法＝删掉表内空行/散文使行连续（表须为一张）",
        orphans
    );
    assert!(rows.len() >= 12, "能力台账行数过少：{}", rows.len());
    let nums = ledger_numbers(&read("设计决策.md"));
    let mut sources = String::new();
    fn walk(dir: &std::path::Path, out: &mut String) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                out.push('\n');
            }
        }
    }
    walk(&root.join("src"), &mut sources);
    walk(&root.join("tests"), &mut sources);
    let main_rs = read("src/main.rs");
    let mut keys = std::collections::BTreeSet::new();
    for c in &rows {
        assert_eq!(c.len(), 6, "台账列数应为 6（键｜断言｜状态｜依据｜锚｜事实）：{:?}", c);
        let (key, desc, status, basis, anchor, fact) =
            (&c[0], &c[1], &c[2], &c[3], &c[4], &c[5]);
        assert!(keys.insert(key.clone()), "能力台账键重复：{}", key);
        assert!(
            status == "已做" || status == "部分" || status == "未做",
            "{} 状态非法：{}（只许 已做/部分/未做——D330 引入「部分」）",
            key,
            status
        );
        if status == "部分" {
            assert!(
                desc.contains("余门："),
                "{} 为「部分」态——描述须写明「余门：」逐项列出未交付面（D330：部分态须有锚＋显式余门，防模糊态）",
                key
            );
        }
        let d: u64 = basis
            .strip_prefix('D')
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("{} 依据须为 Dnnn：{}", key, basis));
        assert!(nums.binary_search(&d).is_ok(), "{} 依据 D{:03} 不在台账", key, d);
        if status == "已做" || status == "部分" {
            assert!(!anchor.is_empty(), "{} {} 须挂锚测试", key, status);
            assert!(
                sources.contains(&format!("fn {}(", anchor)),
                "{} 的锚 {} 不在 src/tests 源内",
                key,
                anchor
            );
        } else {
            assert!(anchor.is_empty(), "{} 未做须空锚（实为 {}）", key, anchor);
        }
        match fact.as_str() {
            "无" => {}
            f if f.starts_with("内置:") => {
                let n = &f["内置:".len()..];
                assert!(status == "已做", "{} 事实称内置 {} 在场，状态却是 {}", key, n, status);
                assert!(
                    tansnow::builtins::BUILTIN_PAIRS.iter().any(|(zh, _)| *zh == n),
                    "{} 内置 {} 不在场",
                    key,
                    n
                );
            }
            f if f.starts_with("内置缺:") => {
                let n = &f["内置缺:".len()..];
                assert!(status == "未做", "{} 事实称内置 {} 缺席，状态却是 {}", key, n, status);
                assert!(
                    !tansnow::builtins::BUILTIN_PAIRS.iter().any(|(zh, _)| *zh == n),
                    "{} 内置 {} 本应缺席",
                    key,
                    n
                );
            }
            f if f.starts_with("签名:") => {
                let body = &f["签名:".len()..];
                let (n, range) = body.split_once(':').expect("事实式：签名:名:min-max");
                let (lo, hi) = range.split_once('-').expect("事实式：签名:名:min-max");
                let sig = tansnow::builtins::builtin_sig(n)
                    .unwrap_or_else(|| panic!("{} 内置签名缺 {}", key, n));
                assert!(status == "已做", "{} 签名在场，状态却是 {}", key, status);
                assert_eq!(
                    (sig.min, sig.max),
                    (lo.parse().unwrap(), hi.parse().unwrap()),
                    "{} 签名域不符",
                    key
                );
            }
            f if f.starts_with("CLI:") => {
                let flag = &f["CLI:".len()..];
                assert!(status == "已做", "{} CLI 旗在场，状态却是 {}", key, status);
                assert!(
                    main_rs.contains(&format!("\"{}\"", flag)),
                    "{} CLI 旗 {} 不在 main.rs",
                    key,
                    flag
                );
            }
            other => panic!("{} 未知事实式：{}", key, other),
        }
    }
    for k in ["`运行.env`", "`运行.timeout`", "`环境.写面`", "`出口.errorpipe`"] {
        assert!(keys.contains(k), "能力台账缺核心键 {}", k);
    }
}

/// D217：**库枚举全量**——总览库行须逐件列名（D216 ④ 的文档面延伸：d137 只保
/// 单源例块，管不到散文枚举；D211 新增 HTML.tsnow 曾在总览缺席）。
#[test]
fn d217_lib_enumeration() {
    if internal_docs_absent() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let z = std::fs::read_to_string(root.join("docs/项目总览.md")).expect("总览在册");
    let row = z
        .lines()
        .find(|l| l.starts_with("| 库/ |"))
        .expect("总览库行在册");
    let mut libs: Vec<String> = std::fs::read_dir(root.join("库"))
        .expect("库/ 目录在册")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".tsnow"))
        .collect();
    libs.sort();
    assert_eq!(libs.len(), 43, "库件数锚");
    for n in &libs {
        assert!(row.contains(n.as_str()), "总览库行未列 {}", n);
    }
}

/// D221：**同机相对基准**——绝对秒数跨机器无意义（JMH/hyperfine/Go testing.B
/// 同律：只比同一次运行内的比率），故断言「VM 至少比树快 2×」（Y02 亿级循环
/// 缩到百万级；当前实测 ≈5×，裕度 2.5×）。三取最小抑噪，机器负载同比缩放。
#[test]
fn d221_relative_perf() {
    use std::time::Instant;
    let src = "名 和 = 0\n循环 i 从 1 到 200000 {\n  和 += i\n}\n文本：和\n";
    let lexed = lexer::lex(src).expect("词法");
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("语法");
    let fp = bytecode::compile(&stmts);
    let mut tree_min = std::time::Duration::from_secs(9999);
    let mut vm_min = std::time::Duration::from_secs(9999);
    for _ in 0..3 {
        let t0 = Instant::now();
        let mut it = Interp::new();
        it.run(&stmts).expect("树运行");
        tree_min = tree_min.min(t0.elapsed());
        let t0 = Instant::now();
        let mut out = vec![];
        vm::run(&fp, &mut out).expect("VM 运行");
        vm_min = vm_min.min(t0.elapsed());
    }
    assert!(
        vm_min * 2 < tree_min,
        "VM 未达 2× 树（vm={:?} tree={:?}）——字节码路径性能回归",
        vm_min,
        tree_min
    );
}

/// D221：**内存账锚**——堆容量常量 ↔ 手册量级 ↔ 题集 Y03 内存注记。堆顶是
/// 运行时可观测事实，散在三处必漂（D217 同病）：常量改了、手册/题集没跟即红。
#[test]
fn d221_memory_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let native = std::fs::read_to_string(root.join("src/native/mod.rs")).expect("native/mod.rs");
    let line = native
        .lines()
        .find(|l| l.starts_with("pub const HEAP:"))
        .expect("HEAP 常量在册");
    let eq = line.find('=').expect("HEAP 有赋值");
    let tail = &line[eq + 1..];
    let num: String = tail
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .filter(|c| *c != '_')
        .collect();
    let heap: u64 = num.parse().expect("HEAP 数值");
    assert_eq!(heap, 1_985_442_560, "堆容量常量漂移——手册/题集须同批回对（D252 提帽 1.85GiB；D257-3a 提帽 3.5 实测否决——swap 不计入 mode 0）");
    let sc = std::fs::read_to_string(root.join("手册.md")).expect("手册");
    assert!(sc.contains("1.85GB"), "手册未写堆容量 1.85GB");
    assert!(sc.contains("1,600 万"), "手册未写堆顶量级（1.85GiB ÷ 128B ≈ 1,600 万）");
    assert!(sc.contains("峰值≈累计分配"), "手册未写原生峰值语义");
    assert!(sc.contains("峰值≈存活"), "手册未写 VM/树峰值语义");
    let tk = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集");
    let mut started = false;
    let mut y03 = String::new();
    for l in tk.lines() {
        if l.starts_with("### Y03") {
            started = true;
        } else if started && l.starts_with("### ") {
            break;
        }
        if started {
            y03.push_str(l);
            y03.push('\n');
        }
    }
    assert!(
        y03.contains("基准：") && y03.contains("原生"),
        "题集 Y03 缺原生基准列（只验结构，不钉跨机器绝对秒数）"
    );
    assert!(y03.contains("峰值"), "题集 Y03 缺峰值注记");
    assert!(y03.contains("1,600 万"), "题集 Y03 缺堆顶量级（D252 提帽 1.85GiB）");
}

/// D224：**自举独立性审计锚**——声明一致性机器裁决（fixpoint 本体由
/// `构建.sh 自检` 承担，此处不重复执行）。五面：①零依赖声明合计字节
/// == 自举/elf/ 四段实际字节之和；②构建.sh 含 fixpoint 宣言＋LEX/CGN 钉；
/// ③Cargo.toml 归档双宣示；④自举/ 现行链无 .rs 混入；⑤审计文档三支柱在册。
/// 任何一段种子换版、声明停更、归档头被改——当场红（D217 同病同治）。
#[test]
fn d224_bootstrap_audit() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // ① 声明合计 ↔ 实际四段字节
    let decl =
        std::fs::read_to_string(root.join("自举/零依赖声明.md")).expect("零依赖声明");
    let total: u64 = {
        let at = decl.find("合计 **").expect("声明含「合计 **N**」") + 9;
        let b = decl.as_bytes();
        let mut k = at;
        while k < b.len() && (b[k].is_ascii_digit() || b[k] == b',') {
            k += 1;
        }
        decl[at..k].replace(',', "").parse().expect("合计数字")
    };
    let segs = [
        ("词法器", "词法器"),
        ("解析器", "解析器"),
        ("编译器", "编译器"),
        ("产码建像", "cgen"),
    ];
    let mut actual: u64 = 0;
    for (disp, file) in segs {
        let p = root.join(format!("自举/elf/{}.elf", file));
        let n = std::fs::metadata(&p).expect("种子 ELF").len();
        actual += n;
        // 千分位形（声明表格列用 1,499,136 式）
        let mut buf = n.to_string();
        let mut i = buf.len() as i64 - 3;
        while i > 0 {
            buf.insert(i as usize, ',');
            i -= 3;
        }
        assert!(
            decl.contains(&format!("{} | {}.elf | {}", disp, file, buf)),
            "声明缺 {} 段尺寸 {}——声明停更",
            disp,
            buf
        );
    }
    assert_eq!(total, actual, "声明合计 != 四段实际字节之和");
    // ② 构建.sh 宣言与钉
    let sh = std::fs::read_to_string(root.join("自举/构建.sh")).expect("构建.sh");
    assert!(
        sh.contains("四幕 fixpoint 全绿"),
        "构建.sh 缺 fixpoint 宣言"
    );
    assert!(sh.contains("种子对账失败"), "构建.sh 缺种子对账钉逻辑");
    assert!(
        sh.contains("LEX=") && sh.contains("CGN="),
        "构建.sh 缺种子钉行"
    );
    // ③ Cargo 归档双宣示（2026-12-17 勘正：归档＝退出构建路径，不称「只读」——工具面在演进）
    let cargo = std::fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml");
    assert!(cargo.contains("已归档·宿主工具面"), "Cargo.toml 缺归档头");
    assert!(cargo.contains("不再参与任何构建"), "Cargo.toml 缺退役宣示");
    assert!(
        !cargo.contains("只读保留"),
        "Cargo.toml 不得再称「只读保留」——与工具面持续演进的事实相抵"
    );
    // ④ 现行链无 .rs
    let zj = std::fs::read_dir(root.join("自举")).expect("自举目录");
    let rs: Vec<_> = zj
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
        .collect();
    assert!(rs.is_empty(), "自举/ 目录混入 .rs：{:?}", rs.len());
    // ⑤ 审计文档三支柱
    let aud =
        std::fs::read_to_string(root.join("docs/自举独立性审计.md")).expect("审计文档");
    for key in ["支柱一", "支柱二", "支柱三", "总判定", "种子自复制"] {
        assert!(aud.contains(key), "审计文档缺「{}」节", key);
    }
    // ⑥ 2026-12-15 广度 review：历史计数不得裸留（易腐数须指针化／标时点）
    assert!(
        !aud.contains("库三十件") && !aud.contains("约 4.5 万行"),
        "自举独立性审计残留历史计数（库件数／行数量级——改指针或标时点）"
    );
}

/// D280：热环 FuseBin 的非标识符右源必须先读左值——双错诊断顺序也是语义。
#[test]
fn d280_fuse_non_ident_rhs_order() {
    let src = "循环 i 从 1 到 1 {\n  丙216 += 段(转字(假), 3, 0)\n}\n";
    assert_parity(src, &[], Some("未定义的变量：丙216"));
}

/// **D310 可译性判据单一事实源闸**：可译性 `matches!` 只许出现在 `Translatable`
/// 的 trait 实现里；任何在归一处/测试处另写 `matches!` 判可译性的做法都是
/// 「判据散落」——改一处忘两处即失守（D307–D309 三批各自复制过）。
///
/// 依据：LLVM ProgrammersManual「不变量应被明确记录」＋ rustc compiletest
/// 「归一集中一处」。判据集中⇒新增 kind 必在此实现⇒不可能漏判。
#[test]
fn d310_translatable_single_source() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // ① 三个 kind 各实现 Translatable（trait 实现处允许 matches!）
    for (f, impl_line) in [
        ("src/native/runtime.rs", "impl crate::native::Translatable for RefKind"),
        ("src/native/cgen_a64.rs", "impl crate::native::Translatable for A64RefKind"),
        ("src/native/cgen_a64.rs", "impl crate::native::Translatable for A64RoKind"),
    ] {
        let s = std::fs::read_to_string(root.join(f)).expect(f);
        assert!(
            s.contains(impl_line),
            "{f} 缺 Translatable 实现：{impl_line}（判据须集中于 trait）"
        );
    }
    // ② 归一处与测试处不得自带可译性判据——只许问 trait
    for f in ["tests/tiku.rs", "tests/phase4_a64.rs", "tests/phase4_native.rs"] {
        let p = root.join(f);
        if !p.exists() {
            continue;
        }
        let s = std::fs::read_to_string(&p).expect(f);
        for (i, line) in s.lines().enumerate() {
            // 跳过注释与文档行（说明文字里出现 `matches!` 不算判据）
            let t = line.trim_start();
            if t.starts_with("//") || t.starts_with("///") || t.starts_with("//!") {
                continue;
            }
            assert!(
                !(line.contains("matches!") && (line.contains("Kind::") || line.contains("RoKind::"))),
                "{f}:{} 出现自带可译性判据的 matches!——判据须问 Translatable trait：{line}",
                i + 1
            );
        }
    }
    // ③ 归一动作亦走 Scrub trait（A64 清位域 / x86 清字节由实现自担）
    let a64 = std::fs::read_to_string(root.join("src/native/cgen_a64.rs")).expect("cgen_a64");
    assert!(
        a64.contains("impl crate::native::Scrub for [u32]"),
        "A64 归一动作须实现 Scrub trait"
    );
    let tiku = std::fs::read_to_string(root.join("tests/tiku.rs")).expect("tiku");
    assert!(
        !tiku.contains("scrub_imm16"),
        "测试侧不得直调 scrub_imm16——须走 Scrub trait（引擎只遍历站点）"
    );
}

/// **D311 账本指纹判据**：双语两形态账本指纹必须相等，而原始产码必须不同。
/// 借 reproducible-builds「只归一允许不同的东西，其余必须逐字节同」之纪律。
///
/// 锚＝题集第 11 条（双语字面量序列逐项相同）＋ D308 可译性判据。
/// prove-red 三向：①改名 → 指纹同、原始码异（归一在工作）；
/// ②改字面量 → 指纹必异（未掩真分歧）；③不可译站点变 → 指纹必异。
#[test]
fn d311_ledger_digest_parity() {
    use tansnow::native::ledger::x86_ledger;
    let digest = |src: &str| -> String {
        let lt = tansnow::lexer::lex(src).expect("D311 词法");
        let ls = tansnow::parser::parse(&lt.toks, &lt.lines, &lt.cols).expect("D311 解析");
        let fp = tansnow::bytecode::compile(&ls);
        let st = tansnow::native::native_stage(&fp).expect("D311 发射");
        x86_ledger(&st).digest()
    };
    let raw = |src: &str| -> Vec<u8> {
        let lt = tansnow::lexer::lex(src).expect("D311 词法");
        let ls = tansnow::parser::parse(&lt.toks, &lt.lines, &lt.cols).expect("D311 解析");
        let fp = tansnow::bytecode::compile(&ls);
        let st = tansnow::native::native_stage(&fp).expect("D311 发射");
        st.m.e.b[st.rt_len as usize..].to_vec()
    };

    // ① 改名：指纹同、原始码异
    let a = "名 名字 = 1\n文本：名字";
    let b = "name who = 1\ntext: who";
    assert_eq!(digest(a), digest(b), "改名后账本指纹应相同（名字本就该译）");
    assert_ne!(raw(a), raw(b), "改名后原始产码应不同（否则归一空转）");

    // ② 改字面量：指纹必异（字面量属不可译面）
    let c = "文本：【小语】";
    let d = "文本：【小语X】";
    assert_ne!(digest(c), digest(d), "改字面量后账本指纹必须不同");

    // ③ 不可译站点（LitLen）长度变 → 指纹必异（须命中模板拼接路）
    let e = "名 a = 1\n文本：【前{a}后】";
    let f = "名 a = 1\n文本：【前前{a}后】";
    assert_ne!(digest(e), digest(f), "LitLen 站点长度变则指纹必须不同");
}

/// **D311 `--ledger` CLI 面**：缺源须报用法错（不得静默进 REPL）；
/// 正常源须出口 0 且含指纹段。D182 同律——「静默成功」比报错更危险。
#[test]
fn d311_ledger_cli() {
    use std::process::Command;
    // ① 缺源＝用法错
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--ledger")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "--ledger 缺源应报用法错（exit 1），实得 {:?}",
        out.status.code()
    );
    // ② 正常源出口 0 且含指纹
    let dir = std::env::temp_dir().join("tansnow_d311");
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("lg.tsnow");
    std::fs::write(&src, "名 名字 = 1\n文本：名字\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--ledger")
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "--ledger 正常源应 exit 0");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("== 账本 x86-64 =="), "缺账本头：{s:.200}");
    assert!(s.contains("== refs =="), "缺 refs 段");
    assert!(s.contains("== 指纹 =="), "缺指纹段");
    // ③ 可译性标记必须出现在 refs 段
    assert!(s.contains(" 译"), "refs 段应有可译标记");
    assert!(s.contains(" 同"), "refs 段应有不可译标记");
}

/// **D318 `--ledger --a64`**：账本的 A64 目标视图。
///
/// 设计取自 rustc `--emit`「表示可选」与 QBE「目标无关 IL」的分界：
/// **表示（账本）与目标（x86-64／aarch64）正交**；不同 ISA 的指令字不可比，
/// 故只各看各的，不做跨架构字节对拍（跨架构「规范操作元组」另立账）。
///
/// 四条硬闸：
/// ① `--ledger --a64` 缺源＝用法错（D182 同律）；
/// ② `--a64` 在非账本模式**不得被宿主吞掉**——它按 D103 原样作程序实参
///    （`cgen.tsnow --a64 dump out` 是镜像对拍既有形；本闸用「打印参数表」
///    的程序钉住）；
/// ③ 正常源须出 aarch64 头＋refs/roles＋16 位十六进制指纹，且与 x86 指纹不同
///    （target 名与 ISA 字流都不同——防止「两视图串线」假绿）；
/// ④ `raws` 段只属 x86：A64 不得印（否则「此面无此项」被误读为「0 个 raw 项」），
///    x86 必须保留——把 `to_text` 的条件钉住，防将来静默回退。
#[test]
fn d318_ledger_a64_cli() {
    use std::process::Command;

    // ① 缺源：--ledger --a64 须用法错
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--ledger")
        .arg("--a64")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "--ledger --a64 缺源应报用法错（exit 1），实得 {:?}",
        out.status.code()
    );

    // ② 非账本模式：--a64 必须作为程序实参传递（D103；护 d257_sel_mirror_parity）
    let dir = std::env::temp_dir().join("tansnow_d318");
    std::fs::create_dir_all(&dir).unwrap();
    let args_prog = dir.join("args_prog.tsnow");
    std::fs::write(&args_prog, "文本：参数表()\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&args_prog)
        .arg("--a64")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "程序实参 --a64 应原样传递（exit 0），stderr：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("--a64"),
        "非账本模式的 --a64 被宿主吞掉——镜像对拍形会破：{s:.200}"
    );

    // ③ 正常源：A64 头＋refs/roles＋指纹；x86 与 A64 指纹必须不同
    let src = dir.join("lg_a64.tsnow");
    // 用模板拼接路触发 LitLen 站点（保证 refs 段有可译标记），
    // 同时含静态诊断文案（roles 段非空）。
    std::fs::write(&src, "名 名字 = 1\n文本：【前{名字}后】\n").unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .arg(&src)
            .output()
            .unwrap()
    };
    let out_a64 = run(&["--ledger", "--a64"]);
    assert_eq!(
        out_a64.status.code(),
        Some(0),
        "--ledger --a64 正常源应 exit 0，stderr：{}",
        String::from_utf8_lossy(&out_a64.stderr)
    );
    let s = String::from_utf8_lossy(&out_a64.stdout);
    assert!(s.contains("== 账本 aarch64 =="), "缺 A64 账本头：{s:.200}");
    assert!(s.contains("== refs =="), "缺 refs 段");
    assert!(s.contains("== roles =="), "缺 roles 段（A64 rodata 角色）");
    assert!(s.contains("== 指纹 =="), "缺指纹段");
    assert!(s.contains(" 译"), "A64 refs 段应有可译标记");
    let digest_of = |out: &std::process::Output| -> String {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let d_a64 = digest_of(&out_a64);
    assert_eq!(d_a64.len(), 16, "A64 指纹应为 16 位十六进制：{d_a64}");
    assert!(
        d_a64.chars().all(|c| c.is_ascii_hexdigit()),
        "A64 指纹含非十六进制字符：{d_a64}"
    );

    let out_x86 = run(&["--ledger"]);
    assert_eq!(out_x86.status.code(), Some(0), "x86 账本应 exit 0");
    let d_x86 = digest_of(&out_x86);
    assert_eq!(d_x86.len(), 16, "x86 指纹应为 16 位十六进制：{d_x86}");
    assert_ne!(
        d_a64, d_x86,
        "x86 与 A64 账本指纹不得相同（target 与 ISA 字流均不同——串线即假绿）"
    );
    // ④ raws 段是 x86 专用结构面：A64 不得印（否则「此面无此项」会被误读为「0 个 raw 项」）。
    //    本断言把 D318 的 to_text 条件钉住——否则将来改 to_text 会静默回退。
    assert!(
        !s.contains("== raws"),
        "A64 账本不得印 raws 段（无独立 raw 表）：{s:.200}"
    );
    let sx = String::from_utf8_lossy(&out_x86.stdout);
    assert!(sx.contains("== raws"), "x86 账本应保留 raws 段：{sx:.200}");
}

/// D320：`#[ignore]` 必须带**机器可读理由**（取 Rust tidy「unexplained ignore」之法）。
///
/// 纯 `#[ignore]` 只是把测试移出默认面：理由写在 doc 注释里，闸读不到，久而久之
/// 没人知道它为什么被跳过、是否还该跳过。`#[ignore = "原因"]` 让「跳过」成为
/// 可审计数据——这是本项目「跳过 ≠ 绿」纪律在测试骨架上的最小落点。
#[test]
fn d320_ignore_requires_reason() {
    let bare = concat!("#[", "ignore]");
    let files: [(&str, &str); 4] = [
        ("fuzz.rs", include_str!("fuzz.rs")),
        ("phase4_native.rs", include_str!("phase4_native.rs")),
        ("phase5_bootstrap.rs", include_str!("phase5_bootstrap.rs")),
        ("phase5_retire.rs", include_str!("phase5_retire.rs")),
    ];
    let mut bad: Vec<String> = Vec::new();
    let mut total = 0usize;
    for (name, src) in files {
        for (i, line) in src.lines().enumerate() {
            let t = line.trim();
            if t.starts_with(bare) || t.starts_with(concat!("#[", "ignore(")) {
                bad.push(format!("{}:{}", name, i + 1));
            }
            if t.starts_with(concat!("#[", "ignore")) {
                total += 1;
            }
        }
    }
    assert!(
        bad.is_empty(),
        "无理由的 #[ignore]（须改 `#[ignore = \"原因\"]`）：{:?}",
        bad
    );
    assert!(total > 0, "ignore 面消失——本锚失去对象，须复核是否漏扫文件");
}

/// D320：`--doc` 沙箱必须按**批次**隔离。
///
/// 旧形按 pid 建根、结束整树删——单线程成立；并行跑多个 doc 例检时，任一调用
/// 先结束就删掉别人正在用的目录（实测 tiku 默认并行红 7 项，单线程全绿）。
/// 这类缺陷只在并行下显形，故必须有锚，不能靠「记得加 --test-threads=1」。
#[test]
fn d320_doc_sandbox_batch_root() {
    let src = include_str!("../src/doc.rs");
    // 判据带后界：单占位形态是 `tansnow-doc-{}", std::process…`；
    // 批次形态是 `tansnow-doc-{}-{}", std::process…`，前者的字面前缀会被后者包含，
    // 故不能裸判 `tansnow-doc-{}`（本锚首写即踩此坑）。
    assert!(
        !src.contains(r#"tansnow-doc-{}", std::process"#),
        "doc 沙箱根不得按 pid 单占位建（并行会互删）——须 pid＋批号"
    );
    assert!(
        src.contains("tansnow-doc-{}-{}"),
        "doc 沙箱根须带批次号（并发隔离）"
    );
}

/// D320：下标错误文案**宿主侧单源**。
///
/// 收敛前 tree/VM 共 6 处内联同一批文案，其中 `Tgt` 版把类型名硬编码成「文字」「数」。
/// 此后文案只许出现在 `ops.rs` 的常量与构造器里。
#[test]
fn d320_index_msg_single_source() {
    let interp = include_str!("../src/interp.rs");
    let vm = include_str!("../src/vm.rs");
    let ops = include_str!("../src/ops.rs");
    for (name, src) in [("interp.rs", interp), ("vm.rs", vm)] {
        for txt in [
            "数组下标需要整数",
            "字典的键需要是文字",
            "字典的键需要文字",
            "只有数组/字典能下标",
            "字典没有键：",
        ] {
            assert!(
                !src.contains(txt),
                "{name} 不得再内联文案「{txt}」——须走 ops 构造器"
            );
        }
    }
    for c in [
        "err_idx_int",
        "err_key_text",
        "err_only_idx",
        "err_dict_missing",
        "err_idx_int_set",
        "err_key_text_set",
        "err_only_idx_set",
    ] {
        assert!(ops.contains(c), "ops 缺 {c}——文案构造器不完整");
    }
}

/// D320：下标归一**单一事实源**——`fn norm_index` 只许在 `ops.rs` 出现。
///
/// 收敛前 tree 与 VM 各写一份逐字相同的归一实现（且 tree 侧还多一次 BigInt 装箱）。
/// 重复即分歧温床：改一处不会带动另一处，只有题集能偶然抓到。本锚防回流。
#[test]
fn d320_index_norm_single_source() {
    let mark = concat!("fn norm_", "index"); // 同时匹配 norm_index 与 norm_index_i64
    let ops = include_str!("../src/ops.rs");
    let interp = include_str!("../src/interp.rs");
    let vm = include_str!("../src/vm.rs");
    assert_eq!(
        ops.matches(mark).count(),
        2,
        "ops.rs 应有两处：BigInt 版 + i64 快路径"
    );
    assert_eq!(
        interp.matches(mark).count(),
        0,
        "interp.rs 不得再自带归一实现——须调用 ops::norm_index"
    );
    assert_eq!(
        vm.matches(mark).count(),
        0,
        "vm.rs 不得再自带归一实现——须调用 ops::norm_index"
    );
}

/// D321（D319 ②）：嵌套函数编完后，外层每帧状态必须复位。
///
/// 构造：外层 `f` 的 `s` 被 `h` 捕获；随后编 `g`（捕获集为空）把外层
/// `captured` 冲成空；若不复位，循环闸误判 `s` 未被捕获而发 grow。
/// 本锚只看外层 proto 是否出现 `FuseBin { grow: true }`。
#[test]
fn d321_nested_fn_restores_captured() {
    let src = "函数 f() {\n  名 s = 【】\n  函数 h() { 结果 s }\n  函数 g() { 结果 1 }\n  循环 i 从 0 到 2 {\n    s = s + 【x】\n  }\n  结果 s\n}\n文本：f()\n";
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let f = fp
        .protos
        .iter()
        .find(|p| p.name.as_deref() == Some("f"))
        .expect("应有 f 的 proto");
    let grows = f
        .ins
        .iter()
        .filter(|i| matches!(i, bytecode::Ins::FuseBin { grow: true, .. }))
        .count();
    assert_eq!(grows, 0, "s 被 h 捕获，外层循环不得热延伸");
    // 语义面同判：三端都应得到 xxxx（不是被 grow 污染的串）
    let (out, err) = run_vm(src);
    assert_eq!(err, None);
    assert_eq!(out, vec!["xxx".to_string()]);
    let (tout, terr) = run_tree(src);
    assert_eq!(terr, None);
    assert_eq!(tout, out);
}

/// D321（D319 ⑥）：`m.名 = v` 与读同脱糖——文字键下标。
///
/// 覆盖普通赋值、复合赋值、点读与显式下标读四形；VM 与树逐字同。
#[test]
fn d321_member_assignment() {
    let src = "名 m = {【甲】: 0}\nm.甲 = 1\nm.甲 += 2\n文本：m.甲\n文本：m[【甲】]\n";
    let (out, err) = run_vm(src);
    assert_eq!(err, None, "VM 侧不应报错");
    assert_eq!(out, vec!["3".to_string(), "3".to_string()]);
    let (tout, terr) = run_tree(src);
    assert_eq!(terr, None, "树侧不应报错");
    assert_eq!(tout, out, "VM/树逐字同");
}

// ───────────────────────── D337：题集词法全集与双语骨架 ─────────────────────────

/// D337：`Tok` 全集的**单一清单**（`token.rs` 新增变体时，`tok_kind` 的穷尽 match
/// 会先编译失败；随后必须把新变体补进本表与题集语料——同批三处对账）。
/// 例外两项：`Newline` 是结构记号、`KwMod` 词法期即装载不产 token（D096），
/// 二者以「NOT APPLICABLE」显式排除，而非静默漏掉。
const D337_ALL_KINDS: &[&str] = &[
    "Int", "Float", "Str", "Ident",
    "KwText", "KwName", "KwIf", "KwElif", "KwElse", "KwWhile", "KwLoop", "KwFrom", "KwTo",
    "KwIn", "KwContinue", "KwBreak", "KwFn", "KwResult", "KwAnd", "KwOr", "KwNot", "KwTrue",
    "KwFalse", "KwTry", "KwCatch", "KwError", "KwNull",
    "Plus", "Minus", "Star", "Slash", "SlashSlash", "Percent", "Caret", "Eq", "EqEq", "NotEq",
    "Lt", "Le", "Gt", "Ge", "Amp", "Pipe", "Tilde", "Shl", "Shr", "AmpEq", "PipeEq", "ShlEq",
    "ShrEq", "AmpBitClr", "AmpBitClrEq", "PlusEq", "MinusEq", "StarEq", "SlashEq", "IntDivEq",
    "PercentEq", "PowEq", "LParen", "RParen", "LBracket", "RBracket", "LBrace", "RBrace",
    "Comma", "Colon", "Member",
];

/// 记号骨架：只认**类**不认载荷——关键字/运算符逐变体区分，名字/数字/文字/成员名
/// 一律折叠（载荷由 english_twin 的字面量对仗与运行对拍另行裁决）。
/// `Newline` 不进骨架（排版自由）；`KwMod` 保名以便断言其永不入流。
fn d337_kind(t: &token::Tok) -> Option<&'static str> {
    use token::Tok::*;
    Some(match t {
        Newline => return None,
        Int(_) => "Int",
        Float(_) => "Float",
        Str(_) => "Str",
        Ident(_) => "Ident",
        KwText => "KwText", KwName => "KwName", KwIf => "KwIf", KwElif => "KwElif",
        KwElse => "KwElse", KwWhile => "KwWhile", KwLoop => "KwLoop", KwFrom => "KwFrom",
        KwTo => "KwTo", KwIn => "KwIn", KwContinue => "KwContinue", KwBreak => "KwBreak",
        KwFn => "KwFn", KwResult => "KwResult", KwAnd => "KwAnd", KwOr => "KwOr",
        KwNot => "KwNot", KwTrue => "KwTrue", KwFalse => "KwFalse", KwTry => "KwTry",
        KwCatch => "KwCatch", KwError => "KwError", KwNull => "KwNull",
        KwMod => "KwMod",
        Plus => "Plus", Minus => "Minus", Star => "Star", Slash => "Slash",
        SlashSlash => "SlashSlash", Percent => "Percent", Caret => "Caret", Eq => "Eq",
        EqEq => "EqEq", NotEq => "NotEq", Lt => "Lt", Le => "Le", Gt => "Gt", Ge => "Ge",
        Amp => "Amp", Pipe => "Pipe", Tilde => "Tilde", Shl => "Shl", Shr => "Shr",
        AmpEq => "AmpEq", PipeEq => "PipeEq", ShlEq => "ShlEq", ShrEq => "ShrEq",
        AmpBitClr => "AmpBitClr", AmpBitClrEq => "AmpBitClrEq", PlusEq => "PlusEq",
        MinusEq => "MinusEq", StarEq => "StarEq", SlashEq => "SlashEq", IntDivEq => "IntDivEq",
        PercentEq => "PercentEq", PowEq => "PowEq", LParen => "LParen", RParen => "RParen",
        LBracket => "LBracket", RBracket => "RBracket", LBrace => "LBrace", RBrace => "RBrace",
        Comma => "Comma", Colon => "Colon", Member(_) => "Member",
    })
}

fn d337_skeleton(src: &str) -> Vec<&'static str> {
    let lexed = lexer::lex(src).expect("D337 骨架：词法失败");
    lexed.toks.iter().filter_map(d337_kind).collect()
}

/// D337 **词法全集覆盖律**：`Tok` 的每一变体（除 Newline／KwMod 两项显式例外）
/// 都必须在题集语料中至少出现一次。语料=117 道 `- 梦码`＋U／L 围栏主程序
/// （剥去 `库`／`mod` 装载行——装载面由 D096/D334 专项围栏裁决）。
/// 取经：test262 的 `features` 覆盖、WebAssembly 测试套件按指令族逐文件
/// （i32.wast／i64.wast／f32.wast…）、Rust `tests/ui` 按 lint/特性逐例；
/// 昙雪定制：**以 `Tok` 枚举为单一事实源**，新记号无题即红（D258 内置律的记号版）。
#[test]
fn d337_token_kind_coverage() {
    use std::collections::BTreeSet;
    let mut sources: Vec<(String, String)> = vec![];
    for c in common::extract_cases() {
        sources.push((c.id, c.program));
    }
    let strip_imports = |main: &str| -> String {
        main.lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("库 ") || t.starts_with("mod "))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    for c in common::extract_u_cases() {
        sources.push((c.id, strip_imports(&c.main)));
    }
    for c in common::extract_lib_cases() {
        sources.push((c.id, strip_imports(&c.main)));
    }
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    let mut tokens = 0usize;
    for (id, src) in &sources {
        if src.trim().is_empty() {
            continue;
        }
        let lexed = lexer::lex(src)
            .unwrap_or_else(|d| panic!("D337 语料 {} 词法失败：{}", id, d));
        for t in &lexed.toks {
            if let Some(k) = d337_kind(t) {
                seen.insert(k);
                tokens += 1;
            }
        }
    }
    assert!(
        !seen.contains("KwMod"),
        "KwMod 不应出现在 token 流（D096 词法期装载）"
    );
    let missing: Vec<&&str> = D337_ALL_KINDS
        .iter()
        .filter(|k| !seen.contains(**k))
        .collect();
    assert!(
        missing.is_empty(),
        "词法全集覆盖缺口：{:?}（新增记号须同批入题，D337）",
        missing
    );
    assert_eq!(
        seen.len(),
        D337_ALL_KINDS.len(),
        "记号种类计数漂移：seen={} all={}——清单与 token.rs 失同步",
        seen.len(),
        D337_ALL_KINDS.len()
    );
    assert!(tokens > 1000, "语料记号总量异常：{}（闸自证）", tokens);
    eprintln!(
        "D337 词法全集：{} 种记号 / {} 个 token / {} 个语料单元",
        seen.len(),
        tokens,
        sources.len()
    );
}

/// D337 **双语记号骨架同构律**：题集双栏是「同一程序的两形态」（D002/D216），
/// 此前只由运行输出与字面量序列裁决；本锚把判据下沉到词法层——两栏**逐行对齐**，且每行的
/// **记号类序列逐项相等**（关键字/运算符逐变体，名字/数字/文字折叠）。
/// 取经：GCC `-fdump-tree-*` 与 rustc MIR 的「同程序异阶段对拍」、Csmith/EMI
/// 的等价模输入思想；昙雪定制：词法器即判官，双语即两形态。
#[test]
fn d337_bilingual_token_skeleton() {
    let all = common::extract_cases();
    let cases: Vec<_> = all
        .iter()
        .filter(|c| common::WHITELIST.contains(&c.id.as_str()))
        .collect();
    assert_eq!(
        cases.len(),
        common::WHITELIST.len(),
        "D337：白名单题应逐题有梦码块"
    );
    let mut total = 0usize;
    for c in &cases {
        assert!(
            !c.right.trim().is_empty(),
            "题 {} 缺右栏英文程序（D002 双栏契约）",
            c.id
        );
        assert_eq!(
            c.program.lines().count(),
            c.right.lines().count(),
            "题 {} 双语行数不等（D002 逐行对仗）",
            c.id
        );
        for (ln, (l, r)) in c.program.lines().zip(c.right.lines()).enumerate() {
            if l.trim().is_empty() && r.trim().is_empty() {
                continue;
            }
            assert_eq!(
                d337_skeleton(l),
                d337_skeleton(r),
                "题 {} 第 {} 行双语记号骨架不同构\n左：{}\n右：{}",
                c.id,
                ln + 1,
                l,
                r
            );
        }
        let ls = d337_skeleton(&c.program);
        let rs = d337_skeleton(&c.right);
        total += ls.len();
        if ls != rs {
            let k = ls
                .iter()
                .zip(rs.iter())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| ls.len().min(rs.len()));
            panic!(
                "题 {} 双语记号骨架不同构 @{}：左 {:?} / 右 {:?}\n左栏：{}\n右栏：{}",
                c.id,
                k,
                &ls[k.saturating_sub(3)..(k + 3).min(ls.len())],
                &rs[k.saturating_sub(3)..(k + 3).min(rs.len())],
                c.program,
                c.right
            );
        }
    }
    assert!(total > 1000, "双语语料记号总量异常：{}（闸自证）", total);
    // 闸自证：一个运算符之差必须被抓住；纯改名必须放过。
    assert_ne!(
        d337_skeleton("文本：1 & 2"),
        d337_skeleton("text: 1 | 2"),
        "骨架闸失灵：运算符差异未捕获"
    );
    assert_eq!(
        d337_skeleton("名 x = 1"),
        d337_skeleton("name y = 1"),
        "骨架闸过严：纯标识符改名不应判异"
    );
    eprintln!("D337 双语骨架：{} 题 / {} 个 token 全同构", cases.len(), total);
}

/// D339：容器 repr 的文字包装＝`引` 同一转义核（判据单一事实源）。
/// 探针三案：`["a"b"]` 串界歧义、`{"k"1": "v"+真换行+"w"}` 跨行、`[["x\y"]]` 反斜杠混淆。
/// 判据：容器元素/字典键的 repr 必须**逐字等于** `引(同串)`（机器对账，不造第二判据）；
/// 顶层仍裸印（D034/D006-bis 壳义恒定）。
#[test]
fn d339_repr_escape_equals_quote() {
    assert_parity("文本：[【a\"b】]", &["[\"a\\\"b\"]"], None);
    assert_parity("文本：{【k\"1】: 【v\\nw】}", &["{\"k\\\"1\": \"v\\nw\"}"], None);
    assert_parity("文本：[[【x\\\\y】]]", &["[[\"x\\\\y\"]]"], None);
    assert_parity("文本：转字([【a\"b】])", &["[\"a\\\"b\"]"], None);
    assert_parity("文本：【a\"b\\nc】", &["a\"b\nc"], None);
    // 单一事实源：元素 repr ＝ 引(同串)；字典键 repr ＝ 引(同键)
    for s in ["a\"b", "v\\nw", "x\\\\y", "中文😀", ""] {
        let prog = format!("文本：引(【{}】)\n文本：[【{}】]\n文本：{{【{}】: 1}}\n", s, s, s);
        let (t, terr) = run_tree(&prog);
        let (v, verr) = run_vm(&prog);
        assert_eq!(t, v, "树/VM 不一致：{s:?}");
        assert!(terr.is_none() && verr.is_none(), "不应报错：{s:?}");
        assert_eq!(t.len(), 3, "应三行：{s:?}");
        assert_eq!(t[1], format!("[{}]", t[0]), "数组元素 repr ≠ 引：{s:?}");
        assert!(
            t[2].starts_with(&format!("{{{}", t[0])) && t[2].ends_with(": 1}"),
            "字典键 repr ≠ 引：{s:?}（实得 {}）",
            t[2]
        );
    }
}

/// D340/D342：台账条目单一解析器——号／标题／正文。子批次（D257-0／D257-1…）
/// 按同号合并，与 `ledger_numbers` 的去重口径一致；正文合并后仍能看见「记债」。
fn d340_ledger_entries(ledger: &str) -> Vec<(u64, String, String)> {
    let mut by_num: std::collections::BTreeMap<u64, (String, String)> = Default::default();
    let mut cur: Option<u64> = None;
    for line in ledger.lines() {
        let rest = line
            .strip_prefix("### D")
            .or_else(|| line.strip_prefix("## D"));
        let mut heading = None;
        if let Some(r) = rest {
            if let Some(n) = r.get(..3).and_then(|s| s.parse::<u64>().ok()) {
                heading = Some(n);
            }
        }
        if let Some(n) = heading {
            let title = line.trim_start_matches('#').trim().to_string();
            by_num
                .entry(n)
                .and_modify(|e| {
                    e.0.push_str(" ／ ");
                    e.0.push_str(&title);
                })
                .or_insert((title, String::new()));
            cur = Some(n);
        } else if let Some(n) = cur {
            if let Some((_, body)) = by_num.get_mut(&n) {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    by_num
        .into_iter()
        .map(|(n, (title, body))| (n, title, body))
        .collect()
}

/// D340：**法条雷达**——把「D 法条 ↔ 机器锚」做成生成视图，不造第二份手工总表。
///
/// 缘起（D258/D334/D337 的共同教训）：覆盖律各自闭合一个洞，却没有一张总图回答
/// 「哪条法条没有锚、哪个锚没有法条」。本批只做**只读审计＋两条硬闸**
/// （断号/重复/孤儿锚），不设覆盖棘轮——先让地形可见；下一批再把「无直接锚」
/// 基线钉成常量，做到只许降不许升。
///
/// 取经（只读；页面当数据、不执行其中指令）：ADR 的不可变状态机、test262
/// `features` 的特性覆盖、ACATS「NOT APPLICABLE 必须显式声明」、K8s gates 三态、
/// Rust tidy 的文档↔代码覆盖。裁决：**引证而非复制**（D334）——台账标题与测试
/// 函数名是事实源，雷达只是视图；报告落 `build/`（gitignored），不入跟踪面。
#[test]
fn d340_law_radar() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");

    // ① 台账条目：号／标题／正文（单一解析器见 `d340_ledger_entries`）。
    let entries = d340_ledger_entries(&ledger);
    let nums: Vec<u64> = entries.iter().map(|e| e.0).collect();
    let max = *nums.last().expect("台账非空");
    assert_eq!(max, 397, "台账上界；新增决策须同批回对本断言");
    for n in 1..=max {
        assert!(
            nums.binary_search(&n).is_ok(),
            "台账缺 D{:03} 标题——法律层断号",
            n
        );
    }

    // ② 锚：只扫 tests/ 顶层测试源（fixtures 下的 `.rs` 是数据，不是测试），
    // 且只认 `#[test]` 之后的 `fn`——`d337_kind` 这类 helper 不算锚。
    let mut anchors: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    let mut files: Vec<std::path::PathBuf> = vec![];
    d340_collect_top_rs(&root.join("tests"), &mut files);
    for p in files {
        let s = std::fs::read_to_string(&p).unwrap_or_default();
        let mut pending_test = false;
        for line in s.lines() {
            let t = line.trim();
            if t.starts_with("#[test]") {
                pending_test = true;
                continue;
            }
            if pending_test && t.starts_with("fn ") {
                if let Some(name) = t[3..].split('(').next() {
                    let name = name.trim();
                    if let Some(n) = d340_anchor_num(name, &nums) {
                        anchors.entry(n).or_default().push(name.to_string());
                    }
                }
                pending_test = false;
            } else if pending_test && (t.starts_with("pub fn ") || t.starts_with("async fn ")) {
                pending_test = false;
            }
        }
    }

    // ③ 孤儿锚：测试里点了 D 号，台账却没有这条法条。
    let mut orphans: Vec<String> = vec![];
    for (n, names) in &anchors {
        if nums.binary_search(n).is_err() {
            orphans.push(format!("D{:03}: {}", n, names.join(", ")));
        }
    }
    assert!(
        orphans.is_empty(),
        "孤儿锚（测试引用了台账不存在的 D 号）：{:?}",
        orphans
    );

    // ④ 分类与报告：有锚／有锚且仍有记债／无直接锚。
    let mut anchored = 0usize;
    let mut partial = 0usize;
    let mut unanchored: Vec<(u64, String)> = vec![];
    for (n, title, body) in &entries {
        if anchors.contains_key(n) {
            anchored += 1;
            if (body.contains("记债：") || body.contains("记债**："))
                && !body.contains("〔已清偿")
            {
                partial += 1;
            }
        } else {
            unanchored.push((*n, title.clone()));
        }
    }
    let mut report = String::new();
    report.push_str("# 法条雷达（D340；只读审计）\n");
    report.push_str(&format!("总法条：{}（D001..D{:03}）\n", entries.len(), max));
    report.push_str(&format!("有直接锚：{}\n", anchored));
    report.push_str(&format!("有锚且仍有记债：{}\n", partial));
    report.push_str(&format!("无直接锚：{}\n", unanchored.len()));
    report.push_str(&format!("孤儿锚：{}\n\n", orphans.len()));
    report.push_str("## 无直接锚（审计面；不是失败）\n");
    for (n, title) in &unanchored {
        report.push_str(&format!("D{:03}  {}\n", n, title));
    }
    std::fs::create_dir_all(root.join("build")).expect("建 build/");
    std::fs::write(root.join("build/法条雷达.txt"), &report).expect("写法条雷达");
    assert_eq!(anchored + unanchored.len(), entries.len(), "有锚＋无直接锚应覆盖全部法条");
    assert!(partial <= anchored, "有锚且记债应是直接锚的子集");
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines.len(), 8 + unanchored.len(), "报告行数应与明细一致：{report}");
    assert_eq!(lines[0], "# 法条雷达（D340；只读审计）");
    assert_eq!(lines[1], format!("总法条：{}（D001..D{max:03}）", entries.len()));
    assert_eq!(lines[2], format!("有直接锚：{anchored}"));
    assert_eq!(lines[3], format!("有锚且仍有记债：{partial}"));
    assert_eq!(lines[4], format!("无直接锚：{}", unanchored.len()));
    assert_eq!(lines[5], format!("孤儿锚：{}", orphans.len()));
    assert_eq!(lines[6], "");
    assert_eq!(lines[7], "## 无直接锚（审计面；不是失败）");
    for (k, (n, title)) in unanchored.iter().enumerate() {
        assert_eq!(lines[8 + k], format!("D{:03}  {}", n, title), "明细第 {k} 行");
    }

    // ⑤ 解析器自证（prove-red）：D 号＋下划线才算锚；纯词不算；
    // 四位连写子批号（d2593＝D259-3、d2601＝D260-1）按三位前缀回退。
    assert_eq!(d340_anchor_num("d999_probe", &[999]), Some(999));
    assert_eq!(d340_anchor_num("real_d257_3a_to_num", &[257]), Some(257));
    assert_eq!(d340_anchor_num("retire_d256_cross_recipe", &[256]), Some(256));
    assert_eq!(d340_anchor_num("d2593_tostr_flt_integral", &[259]), Some(259));
    assert_eq!(d340_anchor_num("d2601_tostr_big", &[260]), Some(260));
    assert_eq!(d340_anchor_num("dna", &[999]), None);

    eprintln!(
        "法条雷达：总 {}／有锚 {}／有锚有记债 {}／无直接锚 {}／孤儿 0（报告 build/法条雷达.txt）",
        entries.len(),
        anchored,
        partial,
        unanchored.len()
    );
}

/// D340：从测试函数名取 D 号——`d999_probe`／`real_d257_3a`／`retire_d256_x`
/// 都算锚；`d` 后必须紧跟数字且以 `_` 收界（`dna` 不算）。
/// 四位连写是子批号（`d2593`＝D259-3、`d2601`＝D260-1）：全号优先，
/// 台账无全号时回退三位前缀；不把子批号误当独立法条。
fn d340_anchor_num(name: &str, known: &[u64]) -> Option<u64> {
    let b = name.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'd' && b[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j < b.len() && b[j] == b'_' {
                let digits = &name[i + 1..j];
                if let Ok(full) = digits.parse::<u64>() {
                    if known.binary_search(&full).is_ok() {
                        return Some(full);
                    }
                }
                if digits.len() > 3 {
                    if let Ok(prefix) = digits[..3].parse::<u64>() {
                        if known.binary_search(&prefix).is_ok() {
                            return Some(prefix);
                        }
                    }
                }
                return None;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    None
}

/// D340：只收 `tests/` 顶层的 `.rs`（测试二进制源）；`tests/fixtures/`
/// 下的 `.rs` 是夹具数据，`tests/common/` 是公共库，均不当作锚面。
fn d340_collect_top_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file() && p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

// ── D342：法条雷达第二层——三层锚＋显式基线棘轮 ────────────────────────────

/// D342：基线条目数锚。只许降不许升；增删基线须同批改本常量。
const LAW_RADAR_BASELINE: usize = 54;

/// D342：题集 ID 全集——`### Q001`／`### E01` 等标题的首 token。
fn d342_spec_ids(tiku: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in tiku.lines() {
        let Some(rest) = line.trim_start().strip_prefix("### ") else {
            continue;
        };
        let id: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if (2..=4).contains(&id.len()) {
            let mut cs = id.chars();
            let first = cs.next().unwrap();
            if first.is_ascii_uppercase() && cs.all(|c| c.is_ascii_digit()) {
                out.insert(id);
            }
        }
    }
    out
}

/// D342：从文本扫题集 ID 引用（只认题集实际存在的 ID，杜绝自由心证）。
fn d342_scan_spec_refs(
    text: &str,
    ids: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = std::collections::BTreeSet::new();
    let mut i = 0usize;
    while i + 2 < b.len() {
        if b[i].is_ascii_uppercase() {
            for len in [4usize, 3] {
                if i + len > b.len() {
                    continue;
                }
                if !b[i + 1..i + len].iter().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let s = &text[i..i + len];
                if ids.contains(s)
                    && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
                    && (i + len == b.len() || !b[i + len].is_ascii_alphanumeric())
                {
                    out.insert(s.to_string());
                }
            }
        }
        i += 1;
    }
    out.into_iter().collect()
}

/// D342：从文本扫 D 号引用；`D109`／`d2593_` 均认，四位连写按三位前缀回退。
fn d342_scan_d_refs(text: &str, known: &[u64]) -> Vec<u64> {
    let b = text.as_bytes();
    let mut out = std::collections::BTreeSet::new();
    let mut i = 0usize;
    while i + 3 < b.len() {
        if (b[i] == b'D' || b[i] == b'd')
            && b[i + 1].is_ascii_digit()
            && b[i + 2].is_ascii_digit()
            && b[i + 3].is_ascii_digit()
        {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let digits = &text[i + 1..j];
            let n = if digits.len() == 3 {
                let full: u64 = digits.parse().unwrap_or(0);
                if known.binary_search(&full).is_ok() {
                    Some(full)
                } else {
                    None
                }
            } else if digits.len() == 4 && j < b.len() && b[j] == b'_' {
                // 四位连写子批号（d2593_＝D259-3）才回退三位前缀；
                // 普通长数字（D0110）不得按数值塌缩成三位前缀。
                digits[..3]
                    .parse::<u64>()
                    .ok()
                    .filter(|p| known.binary_search(p).is_ok())
            } else {
                None
            };
            if let Some(n) = n {
                out.insert(n);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out.into_iter().collect()
}

/// D342：只从注释取 cited 证据——字符串/代码里的 D 号是测试数据，不是锚。
fn d342_comment_text(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        if let Some(pos) = line.find("//") {
            out.push_str(&line[pos..]);
            out.push('\n');
        }
    }
    out
}

/// D342：收集测试锚——named＝`#[test] fn dNNN_*`；cited＝测试注释里
/// 引用了 D 号（弱锚，只作证据，不替代 named）。
fn d342_collect_anchors(
    root: &std::path::Path,
    known: &[u64],
) -> (
    std::collections::BTreeMap<u64, Vec<String>>,
    std::collections::BTreeMap<u64, Vec<String>>,
) {
    let mut named: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    let mut cited: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    let mut files = vec![];
    d340_collect_top_rs(&root.join("tests"), &mut files);
    for p in files {
        let s = std::fs::read_to_string(&p).unwrap_or_default();
        let lines: Vec<&str> = s.lines().collect();
        let mut i = 0usize;
        while i < lines.len() {
            if !lines[i].trim_start().starts_with("#[test]") {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < lines.len() && !lines[j].trim_start().starts_with("fn ") {
                j += 1;
            }
            if j >= lines.len() {
                break;
            }
            let sig = lines[j].trim_start();
            let name = sig
                .strip_prefix("fn ")
                .and_then(|x| x.split('(').next())
                .unwrap_or("")
                .trim()
                .to_string();
            if let Some(n) = d340_anchor_num(&name, known) {
                named.entry(n).or_default().push(name.clone());
            }
            // 文档注释紧邻 #[test] 时也算测试正文（D340 自己的 /// 即此形）。
            let mut d = i;
            while d > 0 {
                let prev = lines[d - 1].trim_start();
                if prev.starts_with("///") || prev.starts_with("//") {
                    d -= 1;
                } else {
                    break;
                }
            }
            let mut k = j + 1;
            while k < lines.len() && !lines[k].trim_start().starts_with("#[test]") {
                k += 1;
            }
            let body = lines[d..k].join("\n");
            let comments = d342_comment_text(&body);
            for n in d342_scan_d_refs(&comments, known) {
                if named.contains_key(&n) {
                    continue;
                }
                cited.entry(n).or_default().push(name.clone());
            }
            i = k;
        }
    }
    (named, cited)
}

/// D342：解析显式基线。格式 `Dnnn <aggregate|doc|historical|tool> <理由>`；
/// 行首 `#` 为注释。基线条目必须指向在册法条，理由不得为空。
fn d342_parse_baseline(
    text: &str,
    known: &[u64],
) -> std::collections::BTreeMap<u64, (String, String)> {
    let mut out = std::collections::BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut it = t.split_whitespace();
        let id = it.next().unwrap_or("");
        let kind = it.next().unwrap_or("");
        let reason: String = it.collect::<Vec<_>>().join(" ");
        assert!(
            id.starts_with('D') && id.len() == 4,
            "基线第 {} 行：D 号形如 Dnnn",
            idx + 1
        );
        let n: u64 = id[1..]
            .parse()
            .unwrap_or_else(|_| panic!("基线第 {} 行：D 号非法", idx + 1));
        assert!(
            known.binary_search(&n).is_ok(),
            "基线第 {} 行：D{:03} 不在台账",
            idx + 1,
            n
        );
        assert!(
            matches!(kind, "aggregate" | "doc" | "historical" | "tool"),
            "基线第 {} 行：类别须为 aggregate/doc/historical/tool",
            idx + 1
        );
        assert!(!reason.is_empty(), "基线第 {} 行：缺理由", idx + 1);
        assert!(
            out.insert(n, (kind.to_string(), reason)).is_none(),
            "基线 D{:03} 重复",
            n
        );
    }
    out
}

/// D342：法条雷达第二层——三层锚（named/cited/spec）＋显式基线（declared）
/// ＋零真缺（gap）＋棘轮（基线只许降不许升、过期条目即红）。
#[test]
fn d342_law_radar_tiers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let entries = d340_ledger_entries(&ledger);
    let nums: Vec<u64> = entries.iter().map(|e| e.0).collect();
    let max = *nums.last().expect("台账非空");
    assert_eq!(max, 397, "D342 台账上界；新增决策须同批回对本断言");

    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let spec_ids = d342_spec_ids(&tiku);
    assert!(spec_ids.len() >= 100, "题集 ID 解析过少：{}", spec_ids.len());

    let (named, cited) = d342_collect_anchors(root, &nums);
    let baseline_text = std::fs::read_to_string(root.join("tests/law_radar_baseline.txt"))
        .expect("D342 基线在册");
    let baseline = d342_parse_baseline(&baseline_text, &nums);
    assert_eq!(
        baseline.len(),
        LAW_RADAR_BASELINE,
        "基线计数锚；增删条目须同批改 LAW_RADAR_BASELINE"
    );

    let mut named_n = 0usize;
    let mut cited_n = 0usize;
    let mut spec_n = 0usize;
    let mut declared_n = 0usize;
    let mut gaps: Vec<String> = vec![];
    let mut stale: Vec<String> = vec![];
    let mut named_rows: Vec<(u64, Vec<String>)> = vec![];
    let mut cited_rows: Vec<(u64, Vec<String>)> = vec![];
    let mut spec_rows: Vec<(u64, Vec<String>)> = vec![];
    let mut declared_rows: Vec<(u64, String, String, String)> = vec![];

    for (n, title, body) in &entries {
        let refs = d342_scan_spec_refs(&format!("{}\n{}", title, body), &spec_ids);
        let state = if named.contains_key(n) {
            named_n += 1;
            named_rows.push((*n, named.get(n).cloned().unwrap_or_default()));
            "named"
        } else if cited.contains_key(n) {
            cited_n += 1;
            cited_rows.push((*n, cited.get(n).cloned().unwrap_or_default()));
            "cited"
        } else if !refs.is_empty() {
            spec_n += 1;
            spec_rows.push((*n, refs));
            "spec"
        } else if let Some((kind, reason)) = baseline.get(n) {
            declared_n += 1;
            declared_rows.push((*n, kind.clone(), reason.clone(), title.clone()));
            "declared"
        } else {
            gaps.push(format!("D{:03} {}", n, title));
            "gap"
        };
        if baseline.contains_key(n) && state != "declared" {
            stale.push(format!(
                "D{:03} 已有 {} 锚，基线条目须删除（named={:?} cited={:?}）",
                n,
                state,
                named.get(n),
                cited.get(n)
            ));
        }
    }

    assert!(
        gaps.is_empty(),
        "真缺（无 named/cited/spec 锚且无基线）：\n{}",
        gaps.join("\n")
    );
    assert!(
        stale.is_empty(),
        "过期基线（已有锚仍留在基线）：\n{}",
        stale.join("\n")
    );
    assert_eq!(
        named_n + cited_n + spec_n + declared_n,
        entries.len(),
        "四态总数须等于台账条目数"
    );
    assert_eq!(declared_n, baseline.len(), "declared 数须等于基线条目数");

    let mut report = String::new();
    report.push_str("# 法条雷达（D342；三层锚＋基线棘轮）\n");
    report.push_str(&format!("总法条：{}（D001..D{:03}）\n", entries.len(), max));
    report.push_str(&format!("named 直接锚：{}\n", named_n));
    report.push_str(&format!("cited 正文引证：{}\n", cited_n));
    report.push_str(&format!("spec 题集引证：{}\n", spec_n));
    report.push_str(&format!("declared 显式基线：{}\n", declared_n));
    report.push_str(&format!("gap 真缺：{}\n", gaps.len()));
    report.push_str(&format!("基线计数锚：{}\n\n", LAW_RADAR_BASELINE));
    report.push_str("## declared（基线）\n");
    for (n, kind, reason, title) in &declared_rows {
        report.push_str(&format!("D{:03} [{}] {} —— {}\n", n, kind, reason, title));
    }
    report.push_str("\n## spec（法条→题集）\n");
    for (n, refs) in &spec_rows {
        report.push_str(&format!("D{:03} -> {}\n", n, refs.join(", ")));
    }
    report.push_str("\n## cited（正文引证；弱锚）\n");
    for (n, names) in &cited_rows {
        report.push_str(&format!("D{:03} -> {}\n", n, names.join(", ")));
    }
    report.push_str("\n## named（直接锚）\n");
    for (n, names) in &named_rows {
        report.push_str(&format!("D{:03} -> {}\n", n, names.join(", ")));
    }
    std::fs::create_dir_all(root.join("build")).expect("建 build/");
    std::fs::write(root.join("build/法条雷达-分层.txt"), &report)
        .expect("写法条雷达分层报告");
    assert!(report.contains("总法条：397"), "报告应含总法条数");
    assert!(report.contains("gap 真缺：0"), "报告应含零真缺");
    assert!(
        report.contains("declared 显式基线：54"),
        "报告应含基线数"
    );

    // 自证（prove-red）：分类器对四态与边界的判定。
    assert_eq!(
        d342_scan_spec_refs("来源：Q003 与 X05", &spec_ids),
        vec!["Q003".to_string(), "X05".to_string()]
    );
    assert_eq!(
        d342_scan_d_refs("见 D109/D114 与 d2593_x", &nums),
        vec![109, 114, 259]
    );
    assert_eq!(
        d342_scan_d_refs("D999 不存在", &nums),
        Vec::<u64>::new()
    );
    assert!(d342_parse_baseline("D011 aggregate 理由", &nums).contains_key(&11));

    eprintln!(
        "法条雷达 D342：named {}／cited {}／spec {}／declared {}／gap 0（报告 build/法条雷达-分层.txt）",
        named_n, cited_n, spec_n, declared_n
    );
}

/// D343：工作纪律编号闸——§九 房规 1..=59 各一次；`47-bis` 为历史勘误附律
/// （第二个 47 原是独立规则「对照实验先于改造」；不重排 48–59，保留既有引用）。
/// 围栏：TL10
#[test]
fn d343_work_rules_numbering() {
    if internal_docs_absent() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let doc = std::fs::read_to_string(root.join("docs/工作区档案.md")).expect("档案在册");
    let start = doc.find("## 九、工作纪律").expect("§九 在册");
    let end = doc[start..]
        .find("## 十、常用命令")
        .map(|i| start + i)
        .expect("§十 在册");
    let sec = &doc[start..end];

    let mut plain: std::collections::BTreeMap<u64, String> = Default::default();
    let mut bis = 0usize;
    for line in sec.lines() {
        if line.is_empty() || !line.as_bytes()[0].is_ascii_digit() {
            continue;
        }
        let Some(dot) = line.find(". ") else {
            continue;
        };
        let head = &line[..dot];
        let body = &line[dot + 2..];
        if !body.starts_with("**") {
            continue;
        }
        if let Some(nstr) = head.strip_suffix("-bis") {
            let n: u64 = nstr.parse().unwrap_or(0);
            assert_eq!(n, 47, "只允许 47-bis（历史勘误附律）");
            assert!(body.contains("对照实验先于改造"), "47-bis 标题须为对照实验律");
            bis += 1;
        } else if let Ok(n) = head.parse::<u64>() {
            assert!((1..=61).contains(&n), "房规号越界：{}", n);
            assert!(
                plain.insert(n, body.to_string()).is_none(),
                "房规号重复：{}",
                n
            );
        }
    }
    assert_eq!(plain.len(), 60, "房规应有 60 个正号（5 号历史空缺）");
    assert_eq!(bis, 1, "47-bis 应恰有一条");
    assert_eq!(plain.len() + bis, 61, "房规共 61 条＝60 正号＋47-bis");
    assert!(sec.contains("5 号为历史空缺"), "§九 须显式记 5 号历史空缺");
    for n in 1..=61 {
        if n == 5 {
            assert!(!plain.contains_key(&n), "5 号应保持历史空缺，不得伪造补号");
        } else {
            assert!(plain.contains_key(&n), "房规缺号：{}", n);
        }
    }
    let i46 = sec.find("46. **实验补丁先证存在房规**").expect("46 在册");
    let i47 = sec.find("47. **bump 世界测量律**").expect("47 在册");
    let body46 = &sec[i46..i47];
    assert!(body46.contains("占位字"), "46 续段未归位：缺「占位字」");
    assert!(
        body46.contains("观测不到即回退"),
        "46 续段未归位：缺「观测不到即回退」"
    );
    assert!(
        !sec.contains("47. **对照实验先于改造房规**"),
        "第二个 47 未改为 47-bis"
    );

    // 同批文档坐标：四活文档法律上界、§十一 VERSION、梦码行锚。
    let read = |p: &str| {
        std::fs::read_to_string(root.join(p))
            .unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    let readme = read("README.md");
    let shouce = read("手册.md");
    let zonglan = read("docs/项目总览.md");
    for (name, text) in [
        ("README", &readme),
        ("手册", &shouce),
        ("总览", &zonglan),
        ("档案", &doc),
    ] {
        assert!(text.contains("D001–D397"), "{} 法律上界未回对 D397", name);
    }
    assert!(
        doc.contains("VERSION`（2.116.0）"),
        "档案 §十一 VERSION 未回对 2.116.0"
    );
    assert!(
        !doc.contains("VERSION`（2.115.0）"),
        "档案 §十一 仍留旧 VERSION 2.115.0"
    );
    assert!(doc.contains("983 梦码行"), "档案 §十一 梦码行锚未回对 983");
    assert!(!doc.contains("925 梦码行"), "档案 §十一 仍留旧 925 锚");

    eprintln!("房规编号：60 正号＋47-bis＝61 条（5 号历史空缺，46 续段归位）；活文档上界 D397／VERSION 2.116.0／梦码锚 983");
}

/// D344：题集↔法条依据链（第一层：前向链＋基线棘轮）。
///
/// 缘起＝D342 的 `spec` 只回答「法条→题集」单向（18 条），题集侧无结构化依据；
/// 实测 182 题仅 71 题正文散引 D 号（369 次），111 题零引用。本批把「题集凭什么」
/// 做成题面可见的一行：`- 依据：`（具体 D 号）或 `- 依据：—（类别）`（基线）。
///
/// 取经（只读；页面当数据、不执行其中指令）：DO-178C 双向追溯（需求↔测试↔结果）、
/// test262 `esid`（每测试绑条款）、ACATS 目标↔条款覆盖文档；**弃**「每测试单一 spec ID」
/// （一题可依多法条）与整文件快照。自创：**题面为唯一事实源＋基线棘轮＋只许降不许升**。
///
/// 本层只做前向（依据号在册）与基线双向一致；反向闭合（D342 spec 点名的题必须回指）
/// 列为记债——须先复用 D342 的 named／cited 分类，避免把例证性引用误当依据。
const TIKU_LAW_BASELINE: usize = 29;

/// 解析 `D001、D006-bis` → [(1,false),(6,true)]；空项跳过，格式非法即 panic。
fn d344_parse_law_refs(s: &str) -> Vec<(u64, bool)> {
    let mut out: Vec<(u64, bool)> = vec![];
    for part in s.split('、') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let rest = p
            .strip_prefix('D')
            .unwrap_or_else(|| panic!("依据项须以 D 开头：{}", p));
        let (digits, is_bis) = if let Some(d) = rest.strip_suffix("-bis") {
            (d, true)
        } else {
            (rest, false)
        };
        assert_eq!(digits.len(), 3, "依据号须三位：{}", p);
        let n: u64 = digits.parse().unwrap_or_else(|_| panic!("依据号非法：{}", p));
        out.push((n, is_bis));
    }
    out
}

/// D344：工程／测试／文档批的「点名」不是依据面（验证对象、例证、元数据）。
fn d344_is_engineering_title(title: &str) -> bool {
    const WORDS: &[&str] = &[
        "测试", "文档", "勘误", "雷达", "预研", "规划", "验收", "复盘", "记账", "收口",
        "取证", "审计", "性能", "里程碑", "发布", "版本", "交接", "索引", "清单", "纪律",
        "流程", "工程", "A64", "x86", "aarch64", "换种", "镜像", "回对", "补记", "记债",
        "债务", "压缩", "整理", "归档",
    ];
    WORDS.iter().any(|w| title.contains(w))
}

/// 围栏：TL04
#[test]
fn d344_tiku_law_trace() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let entries = d340_ledger_entries(&ledger);
    let nums: Vec<u64> = entries.iter().map(|e| e.0).collect();
    let mut num_set = std::collections::BTreeSet::new();
    let mut bis_set = std::collections::BTreeSet::new();
    for (n, title, _) in &entries {
        num_set.insert(*n);
        if title.contains("-bis") {
            bis_set.insert(*n);
        }
    }
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let lines: Vec<&str> = tiku.lines().collect();

    let mut qn = 0usize;
    let mut law_n = 0usize;
    let mut dash_questions: Vec<(String, String)> = vec![]; // (题号, 类别)
    let mut law_rows: Vec<(String, Vec<(u64, bool)>)> = vec![];
    for i in 0..lines.len() {
        if !lines[i].starts_with("### ") {
            continue;
        }
        let q = lines[i][4..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        assert!(!q.is_empty(), "标题缺题号：{}", lines[i]);
        qn += 1;
        let next = *lines.get(i + 1).unwrap_or(&"");
        assert!(
            next.starts_with("- 依据："),
            "题 {} 标题下一行须为 `- 依据：`；实得：{}",
            q,
            next
        );
        let body = &next["- 依据：".len()..];
        assert!(
            !body.contains("  "),
            "题 {} 依据行含连续 ≥2 空格（排版即语法）",
            q
        );
        if body.starts_with('—') {
            let cat = body
                .strip_prefix('—')
                .and_then(|r| r.strip_prefix('（'))
                .and_then(|r| r.strip_suffix('）'))
                .unwrap_or_else(|| panic!("题 {} 基线行须为 `—（类别）`：{}", q, body))
                .to_string();
            assert!(
                ["示例", "待裁", "历史", "留白"].contains(&cat.as_str()),
                "题 {} 基线类别非法：{}",
                q,
                cat
            );
            dash_questions.push((q, cat));
        } else {
            let refs = d344_parse_law_refs(body);
            assert!(!refs.is_empty(), "题 {} 依据行为空", q);
            let mut prev = 0u64;
            for (n, is_bis) in &refs {
                assert!(
                    *n > prev,
                    "题 {} 依据未按 D 号升序或重复：{}",
                    q,
                    body
                );
                prev = *n;
                assert!(num_set.contains(n), "题 {} 依据 D{:03} 不在台账", q, n);
                if *is_bis {
                    assert!(
                        bis_set.contains(n),
                        "题 {} 依据 D{:03}-bis 台账无 -bis 条",
                        q,
                        n
                    );
                }
            }
            law_n += 1;
            law_rows.push((q, refs));
        }
    }
    assert_eq!(qn, 211, "题集 ### 题数漂移");
    assert_eq!(law_n + dash_questions.len(), 211);

    // 基线文件与题集 `—` 双向一致
    let baseline_text = std::fs::read_to_string(root.join("tests/tiku_law_baseline.txt"))
        .expect("D344 基线在册");
    let mut baseline: std::collections::BTreeMap<String, (String, String)> = Default::default();
    for line in baseline_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.splitn(3, ' ');
        let q = it.next().unwrap_or("").to_string();
        let cat = it.next().unwrap_or("").to_string();
        let reason = it.next().unwrap_or("").to_string();
        assert!(
            !q.is_empty() && !cat.is_empty() && !reason.trim().is_empty(),
            "基线行三段不全：{}",
            line
        );
        assert!(baseline.insert(q.clone(), (cat, reason)).is_none(), "基线题重复：{}", q);
    }
    assert_eq!(
        baseline.len(),
        TIKU_LAW_BASELINE,
        "基线计数锚；增删条目须同批改 TIKU_LAW_BASELINE"
    );
    for (q, cat) in &dash_questions {
        let (bcat, reason) = baseline
            .get(q)
            .unwrap_or_else(|| panic!("题 {} 写了 `—` 但不在基线", q));
        assert_eq!(bcat, cat, "题 {} 题集类别与基线不一致", q);
        assert!(!reason.trim().is_empty());
    }
    for q in baseline.keys() {
        assert!(
            dash_questions.iter().any(|(dq, _)| dq == q),
            "基线题 {} 未在题集写 `—`",
            q
        );
    }

    // ⑤ 反向闭合（仅立法类、仅非基线题）——D342 的 spec 点名必须回指该法条。
    //    工程／测试／文档批的「点名」是验证对象或例证（D241 点 Q053、D267 点 Q037、
    //    D323 点 X05 皆是工程批），不计入依据面；基线题豁免（清基线时自动收紧）。
    let (named, cited) = d342_collect_anchors(root, &nums);
    let spec_ids = d342_spec_ids(&tiku);
    let mut back_gaps: Vec<String> = vec![];
    for (n, title, body) in &entries {
        if d344_is_engineering_title(title) {
            continue;
        }
        if named.contains_key(n) || cited.contains_key(n) {
            continue;
        }
        for q in d342_scan_spec_refs(&format!("{}\n{}", title, body), &spec_ids) {
            if let Some((_, refs)) = law_rows.iter().find(|(qq, _)| qq == &q) {
                if !refs.iter().any(|(nn, _)| nn == n) {
                    back_gaps.push(format!("D{:03} 点名 {}，但该题依据缺此条", n, q));
                }
            }
        }
    }
    assert!(back_gaps.is_empty(), "反向闭合缺口：\n{}", back_gaps.join("\n"));

    // 报告（生成视图，gitignored）
    let mut report = String::new();
    report.push_str("# 题集依据雷达（D344；前向链＋基线棘轮）\n");
    report.push_str(&format!("题数：{}\n", qn));
    report.push_str(&format!("具体依据：{}\n", law_n));
    report.push_str(&format!(
        "基线：{}（常量 {}）\n",
        dash_questions.len(),
        TIKU_LAW_BASELINE
    ));
    let mut by_cat: std::collections::BTreeMap<String, usize> = Default::default();
    for (_, cat) in &dash_questions {
        *by_cat.entry(cat.clone()).or_insert(0) += 1;
    }
    for (cat, n) in &by_cat {
        report.push_str(&format!("  基线[{}]：{}\n", cat, n));
    }
    report.push_str("\n## 具体依据\n");
    for (q, refs) in &law_rows {
        let s: Vec<String> = refs
            .iter()
            .map(|(n, b)| {
                if *b {
                    format!("D{:03}-bis", n)
                } else {
                    format!("D{:03}", n)
                }
            })
            .collect();
        report.push_str(&format!("{} -> {}\n", q, s.join("、")));
    }
    std::fs::write(root.join("build/题集依据雷达.txt"), &report).expect("写题集依据雷达");

    // 自证（prove-red）：解析器对正常/基线/非法输入的边界。
    assert_eq!(
        d344_parse_law_refs("D001、D006-bis"),
        vec![(1, false), (6, true)]
    );
    assert_eq!(d344_parse_law_refs("D099"), vec![(99, false)]);

    eprintln!(
        "题集依据 D344：具体 {}／基线 {}（示例/待裁/历史/留白）；报告 build/题集依据雷达.txt",
        law_n,
        dash_questions.len()
    );
}

/// D345：诊断码契约表——56 slug 用户面契约（题集附录）。
/// 四向钉：①表 56 行、slug 与 `slug_list()` 全等；②消息片段经 `classify` 必命中该码；
/// ③首见题在册；④题集字面提及的码面 ≥ 基线（棘轮只升）。
/// 围栏：TL06
#[test]
fn d345_errcode_contract() {
    use tansnow::errcode;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let head = "## 附：诊断码契约表";
    let at = tiku.find(head).expect("D345 码契表在册");
    let sec = &tiku[at..];
    // 行：码｜片段｜首见触发题｜触发数｜声明数｜档位｜档位理由
    let mut rows: Vec<(String, String, String, usize, usize, String, String)> = Vec::new();
    for ln in sec.lines() {
        let t = ln.trim();
        if !t.starts_with('|') {
            if t.starts_with("## ") && !t.starts_with(head) {
                break;
            }
            continue;
        }
        let cells: Vec<&str> = t.trim_matches('|').split('|').map(|c| c.trim()).collect();
        if cells.len() < 7 {
            continue;
        }
        if cells[0] == "码" || cells[0].starts_with("---") {
            continue;
        }
        let tn: usize = cells[3]
            .parse()
            .unwrap_or_else(|_| panic!("触发数非数字：{}", t));
        let dn: usize = cells[4]
            .parse()
            .unwrap_or_else(|_| panic!("声明数非数字：{}", t));
        rows.push((
            cells[0].to_string(),
            cells[1].to_string(),
            cells[2].to_string(),
            tn,
            dn,
            cells[5].to_string(),
            cells[6].to_string(),
        ));
    }
    assert_eq!(rows.len(), 56, "码契表须 56 行");
    let want = errcode::slug_list();
    assert_eq!(want.len(), 56, "slug_list 须 56");
    let mut got: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    got.sort_unstable();
    let mut w: Vec<&str> = want.clone();
    w.sort_unstable();
    assert_eq!(got, w, "码契表 slug 与 slug_list() 不等");
    for (code, msg, first, _, _, _, _) in &rows {
        match code.as_str() {
            "自定" => assert!(msg.contains("错："), "自定 消息形：{}", msg),
            "其他" => assert!(msg.contains("防御位"), "其他 消息形：{}", msg),
            _ => assert_eq!(
                errcode::classify(msg),
                code.as_str(),
                "消息片段「{}」未命中 {}",
                msg,
                code
            ),
        }
        if first != "—" {
            assert!(
                tiku.contains(&format!("### {} ", first)),
                "首见触发题不在册：{}",
                first
            );
        }
    }
    // 题块两路取源——**声明**＝正文（不含依据行、止于下一个 `## `）字面提及 slug；
    // **触发**＝意向/对账围栏内的行经 `classify` 命中，或行恰为 slug（`接住 (e, 码)` 打印值）。
    // 「首见触发题」「触发数」「声明数」「档位」必须等于实测，表与题集同漂同绿。
    let mut ids: Vec<String> = Vec::new();
    let mut bodies: Vec<String> = Vec::new();
    let mut fence_lines: Vec<Vec<String>> = Vec::new();
    for chunk in tiku.split("\n### ").skip(1) {
        let end = chunk.find("\n## ").unwrap_or(chunk.len());
        let block = &chunk[..end];
        let mut it = block.lines();
        let id = it
            .next()
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let body = it
            .filter(|l| !l.starts_with("- 依据："))
            .collect::<Vec<_>>()
            .join("\n");
        // 围栏状态机：0 无／1 待围栏／2 意向围栏／3 对账围栏（与 示例/一致.tsnow 同形）
        let mut mode = 0u8;
        let mut fl: Vec<String> = Vec::new();
        for l in block.lines() {
            let t = l.trim();
            if mode == 0 && (l.contains("结果意向") || l.starts_with("- 意向")) {
                mode = 1;
                continue;
            }
            if mode == 1 && t == "```" {
                mode = 2;
                continue;
            }
            if mode == 2 && t == "```" {
                mode = 0;
                continue;
            }
            if t == "```对账" {
                mode = 3;
                continue;
            }
            if mode == 3 && t == "```" {
                mode = 0;
                continue;
            }
            if mode == 2 {
                fl.push(t.to_string());
            } else if mode == 3 {
                if let Some(rest) = t.strip_prefix("输出：") {
                    fl.push(rest.to_string());
                }
            }
        }
        ids.push(id);
        bodies.push(body);
        fence_lines.push(fl);
    }
    assert_eq!(bodies.len(), 211, "题数须 211");
    // D384：`- 码：` 是负向题的期望码元数据（由 d384_negative_messages 核），
    // 不计入码契表的「正文声明数」——否则新增元数据会虚抬声明计数。
    let scan_bodies: Vec<String> = bodies
        .iter()
        .map(|b| {
            b.lines()
                .filter(|l| !l.trim_start().starts_with("- 码："))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect();
    let mut hit = 0usize;
    let (mut tier_trig, mut tier_decl, mut tier_contract) = (0usize, 0usize, 0usize);
    for (code, _, first, tn, dn, tier, _) in &rows {
        let decl_hits: Vec<&str> = ids
            .iter()
            .enumerate()
            .filter(|(i, _)| scan_bodies[*i].contains(code.as_str()))
            .map(|(_, id)| id.as_str())
            .collect();
        assert_eq!(
            decl_hits.len(),
            *dn,
            "{} 声明数 {} ≠ 实测 {}",
            code,
            dn,
            decl_hits.len()
        );
        let mut trig_hits: Vec<&str> = Vec::new();
        for (i, fl) in fence_lines.iter().enumerate() {
            // 「其他」是 classify 的兜底返回，不构成触发证据——仅「行恰为 slug」算触发
            let on = fl.iter().any(|line| {
                if line.is_empty() {
                    return false;
                }
                if line == code.as_str() {
                    return true;
                }
                code != "其他" && errcode::classify(line) == code.as_str()
            });
            if on {
                trig_hits.push(ids[i].as_str());
            }
        }
        assert_eq!(
            trig_hits.len(),
            *tn,
            "{} 触发数 {} ≠ 实测 {}",
            code,
            tn,
            trig_hits.len()
        );
        let want_first = trig_hits.first().copied().unwrap_or("—");
        assert_eq!(
            first, want_first,
            "{} 首见触发题 {} ≠ 实测 {}",
            code, first, want_first
        );
        let want_tier = if *tn > 0 {
            "触发"
        } else if *dn > 0 {
            "声明"
        } else {
            "契约"
        };
        assert_eq!(tier, want_tier, "{} 档位 {} ≠ 实测 {}", code, tier, want_tier);
        match tier.as_str() {
            "触发" => tier_trig += 1,
            "声明" => tier_decl += 1,
            _ => tier_contract += 1,
        }
        if *tn > 0 || *dn > 0 {
            hit += 1;
        }
    }
    let base = std::fs::read_to_string(root.join("tests/errcode_contract_baseline.txt"))
        .expect("D345 基线在册");
    let n: usize = base
        .lines()
        .find(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .expect("基线非空")
        .trim()
        .parse()
        .expect("基线是整数");
    assert!(hit >= n, "题集提及码面回退：{} < 基线 {}", hit, n);
    eprintln!(
        "码契 D345：56 slug 齐；触发 {}／声明 {}／契约 {}；覆盖 {}／56（基线 {}）",
        tier_trig, tier_decl, tier_contract, hit, n
    );
}

/// D346：题勘误台账——一条目一裁定，题集自由标记退役。
/// 围栏：TL08
#[test]
fn d346_erratum_ledger() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let nums: Vec<u64> = d340_ledger_entries(&ledger).iter().map(|e| e.0).collect();
    // ① 自由标记退役（三种历史写法一律不许再出现）
    for mark in ["【勘误】", "【意向勘误】", "【干跑勘误"] {
        assert!(!tiku.contains(mark), "题集仍有自由勘误标记：{}", mark);
    }
    // ② 误账表：10 行，题号/裁定/原≠今 全验
    let book = std::fs::read_to_string(root.join("docs/题勘误台账.md")).expect("误账在册");
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    for ln in book.lines() {
        let t = ln.trim();
        if !t.starts_with('|') {
            continue;
        }
        let c: Vec<&str> = t.trim_matches('|').split('|').map(|x| x.trim()).collect();
        if c.len() != 6 || c[0] == "#" || c[0].starts_with("---") {
            continue;
        }
        rows.push((
            c[1].to_string(),
            c[2].to_string(),
            c[3].to_string(),
            c[4].to_string(),
        ));
    }
    assert_eq!(rows.len(), 10, "误账须 10 条");
    for (q, old, new, d) in &rows {
        assert!(tiku.contains(&format!("### {} ", q)), "误账题号不在册：{}", q);
        let dn: u64 = d
            .trim_start_matches('D')
            .parse()
            .unwrap_or_else(|_| panic!("裁定非 D 号：{}", d));
        assert!(nums.binary_search(&dn).is_ok(), "裁定 D 不在册：{}", d);
        assert_ne!(old, new, "{} 原值＝今值", q);
    }
    // ③ 题集结构化勘误：Q016/Q094/X07 各落其题块（D346 批；逐条裁定与全量由 d350 对齐）
    for q in ["Q016", "Q094", "X07"] {
        let mut hit = false;
        for chunk in tiku.split("\n### ").skip(1) {
            let end = chunk.find("\n## ").unwrap_or(chunk.len());
            let block = &chunk[..end];
            let id = block.split_whitespace().next().unwrap_or("");
            if id == q && block.contains("- 勘误（D") {
                hit = true;
                break;
            }
        }
        assert!(hit, "{} 的 D346 勘误行不在其题块内", q);
    }
    eprintln!("误账 D346：10 条（D067 2／D076 4／D080 1／D346 3）；自由标记 0（题面 10 行由 d350 对齐）");
}

/// D347：ignore 醒锚——14 个 `#[ignore]` 一测试一唤醒触发器；裸形／空理由零容忍。
#[test]
fn d347_ignore_manifest() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // ① 扫源码：每个 `#[ignore]` 必须带非空理由，且 6 行内可定位到 fn。
    let mut src_ignores: Vec<String> = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(root.join("tests"))
        .expect("tests/ 在册")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "rs").unwrap_or(false))
        .collect();
    files.sort();
    for p in &files {
        let text = std::fs::read_to_string(p).expect("读测试源");
        let lines: Vec<&str> = text.lines().collect();
        for (i, ln) in lines.iter().enumerate() {
            let t = ln.trim();
            if t.starts_with("#[ignore]") {
                panic!("{}:{} 裸 #[ignore]（须改 `#[ignore = \"原因\"]`）", p.display(), i + 1);
            }
            let reason = match t.strip_prefix("#[ignore = \"") {
                Some(rest) => rest.split('"').next().unwrap_or(""),
                None => continue,
            };
            assert!(!reason.trim().is_empty(), "{}:{} 空理由", p.display(), i + 1);
            let name = lines[i..(i + 6).min(lines.len())]
                .iter()
                .find_map(|l| {
                    let s = l.trim();
                    s.strip_prefix("fn ").map(|r| {
                        r.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                            .next()
                            .unwrap_or("")
                            .to_string()
                    })
                })
                .unwrap_or_else(|| panic!("{}:{} #[ignore] 后 6 行无 fn", p.display(), i + 1));
            src_ignores.push(name);
        }
    }
    assert_eq!(src_ignores.len(), 14, "ignore 数须 14");
    // ② 醒锚清单：14 行、集合全等、唤醒触发器枚举、前置/摘要非空。
    let book = std::fs::read_to_string(root.join("tests/ignore_manifest.txt")).expect("醒锚清单在册");
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for ln in book.lines() {
        let t = ln.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = t.split('｜').map(|x| x.trim()).collect();
        assert_eq!(c.len(), 4, "清单列数须 4：{}", t);
        assert!(
            !c[1].is_empty() && !c[3].is_empty(),
            "清单空列：{}",
            t
        );
        rows.push((c[0].to_string(), c[1].to_string(), c[2].to_string()));
    }
    assert_eq!(rows.len(), 14, "清单须 14 行");
    let mut a: Vec<&str> = src_ignores.iter().map(|x| x.as_str()).collect();
    let mut b: Vec<&str> = rows.iter().map(|x| x.0.as_str()).collect();
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b, "清单与源码 #[ignore] 集合不等");
    let mut wake = std::collections::BTreeMap::new();
    for (name, _, w) in &rows {
        assert!(
            ["换种后", "发布前", "手动", "收尾"].contains(&w.as_str()),
            "{} 唤醒触发器非法：{}",
            name,
            w
        );
        *wake.entry(w.clone()).or_insert(0usize) += 1;
    }
    eprintln!(
        "醒锚 D347：14 个 ignore（换种后 {}／发布前 {}／手动 {}／收尾 {}）",
        wake.get("换种后").copied().unwrap_or(0),
        wake.get("发布前").copied().unwrap_or(0),
        wake.get("手动").copied().unwrap_or(0),
        wake.get("收尾").copied().unwrap_or(0)
    );
}

/// D348：题集索引——182 题一章一前缀、题号/标题唯一、每题恰一行依据；生成 build/题集索引.txt。
/// 围栏：TL02
#[test]
fn d348_tiku_index() {
    use tansnow::errcode;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let slugs = errcode::slug_list();
    let lines: Vec<&str> = tiku.lines().collect();
    let mut chapter = String::from("（卷首）");
    let mut chapter_letter: Option<char> = None;
    let mut ids: Vec<String> = Vec::new();
    let mut titles: Vec<String> = Vec::new();
    let mut rows: Vec<String> = Vec::new();
    let mut chapters = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        if let Some(rest) = t.strip_prefix("## ") {
            chapter = rest.to_string();
            chapter_letter = if let Some(c) = rest.strip_prefix("第 ") {
                let tag = c.split_whitespace().next().unwrap_or("");
                if tag.chars().all(|x| x.is_ascii_digit()) {
                    Some('Q')
                } else {
                    tag.chars().next()
                }
            } else if let Some(c) = rest.strip_prefix("章 ") {
                c.chars().next()
            } else {
                None
            };
            if chapter_letter.is_some() {
                chapters += 1;
            }
            i += 1;
            continue;
        }
        if let Some(rest) = t.strip_prefix("### ") {
            let id = rest.split_whitespace().next().unwrap_or("").to_string();
            let title = rest[id.len()..].trim().to_string();
            assert!(!id.is_empty() && !title.is_empty(), "题号/标题空：{}", t);
            let first = id.chars().next().unwrap_or('?');
            if let Some(cl) = chapter_letter {
                assert_eq!(first, cl, "题 {} 与章前缀 {} 不符（{}）", id, cl, chapter);
            }
            let next = lines.get(i + 1).map(|x| x.trim()).unwrap_or("");
            assert!(next.starts_with("- 依据："), "{} 缺依据行", id);
            let mut j = i + 1;
            let mut body = String::new();
            while j < lines.len() {
                let l = lines[j];
                if l.starts_with("### ") || l.starts_with("## ") {
                    break;
                }
                body.push_str(l);
                body.push('\n');
                j += 1;
            }
            let codes = slugs.iter().filter(|s| body.contains(**s)).count();
            ids.push(id.clone());
            titles.push(title.clone());
            rows.push(format!(
                "{}｜{}｜{}｜{}｜{}｜{}",
                chapter,
                id,
                title,
                i + 1,
                next.trim_start_matches("- 依据：").trim(),
                codes
            ));
        }
        i += 1;
    }
    assert_eq!(ids.len(), 211, "题数须 211");
    let mut uniq = ids.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 211, "题号重复");
    let mut ut = titles.clone();
    ut.sort();
    ut.dedup();
    assert_eq!(ut.len(), 211, "标题重复");
    let mut out = String::from("# 题集索引（D348 生成视图，勿手改）\n# 章｜题号｜标题｜行号｜依据｜码提及数\n");
    out.push_str(&rows.join("\n"));
    out.push('\n');
    std::fs::create_dir_all(root.join("build")).expect("建 build/");
    std::fs::write(root.join("build/题集索引.txt"), out).expect("写索引");
    eprintln!(
        "题引 D348：182 题／{} 章、题号与标题唯一、每题一行依据；索引 build/题集索引.txt",
        chapters
    );
}

/// D349：题引第二层——题↔围栏类型学（whitelist/lib/u/external/bench/blank/test），
/// 182 题每题至少一种围栏；none 即红。取 test262 `flags`／lit `RUN:`「每测试声明怎么跑」。
/// 围栏：TL03
#[test]
fn d349_tiku_fence_map() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    // ① WHITELIST（单一事实源 tests/common/mod.rs）
    let common = std::fs::read_to_string(root.join("tests/common/mod.rs")).expect("common 在册");
    let wl_start = common.find("pub const WHITELIST").expect("WHITELIST 在册");
    let wl_end = wl_start + common[wl_start..].find("];").expect("WHITELIST 收尾");
    let wl_block = &common[wl_start..wl_end];
    let mut wl: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while let Some(q) = wl_block[pos..].find('"') {
        let a = pos + q + 1;
        match wl_block[a..].find('"') {
            Some(q2) => {
                let tok = &wl_block[a..a + q2];
                let ok = tok.len() >= 2
                    && tok.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                    && tok.chars().skip(1).all(|c| c.is_ascii_digit());
                if ok {
                    wl.push(tok.to_string());
                }
                pos = a + q2 + 1;
            }
            None => break,
        }
    }
    wl.sort();
    wl.dedup();
    assert_eq!(wl.len(), 120, "WHITELIST 须 120");
    // ② 题集：题号 + 章字母
    let mut items: Vec<(String, char)> = Vec::new();
    let mut letter: Option<char> = None;
    for ln in tiku.lines() {
        let t = ln.trim();
        if let Some(rest) = t.strip_prefix("## ") {
            letter = if let Some(c) = rest.strip_prefix("第 ") {
                let tag = c.split_whitespace().next().unwrap_or("");
                if tag.chars().all(|x| x.is_ascii_digit()) {
                    Some('Q')
                } else {
                    tag.chars().next()
                }
            } else if let Some(c) = rest.strip_prefix("章 ") {
                c.chars().next()
            } else {
                None
            };
        } else if let Some(rest) = t.strip_prefix("### ") {
            let id = rest.split_whitespace().next().unwrap_or("").to_string();
            if !id.is_empty() {
                items.push((id, letter.unwrap_or('?')));
            }
        }
    }
    assert_eq!(items.len(), 211, "题数须 211");
    // ③ tests/**/*.rs 全文（递归）
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
                    out.push(p);
                }
            }
        }
    }
    walk(&root.join("tests"), &mut files);
    let mut texts: Vec<String> = Vec::new();
    for f in &files {
        texts.push(std::fs::read_to_string(f).expect("读测试源"));
    }
    fn has_id(text: &str, id: &str) -> bool {
        let mut start = 0usize;
        while let Some(p) = text[start..].find(id) {
            let a = start + p;
            let e = a + id.len();
            let left_ok = a == 0 || {
                let c = text.as_bytes()[a - 1];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            let right_ok = e >= text.len() || {
                let c = text.as_bytes()[e];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            if left_ok && right_ok {
                return true;
            }
            start = a + 1;
        }
        false
    }
    // ④ 分类（优先级：blank → external → bench → lib → whitelist → test → none）
    let external = ["Q085", "Q086", "E12", "E14", "U12"];
    let mut counts = std::collections::BTreeMap::new();
    let mut none: Vec<String> = Vec::new();
    let mut rows: Vec<String> = Vec::new();
    for (id, ch) in &items {
        let has_test = texts.iter().any(|t| has_id(t, id));
        let kind = if id == "Q099" {
            "blank"
        } else if external.contains(&id.as_str()) {
            "external"
        } else if *ch == 'Y' {
            "bench"
        } else if *ch == 'L' {
            "lib"
        } else if wl.contains(id) {
            "whitelist"
        } else if has_test {
            "test"
        } else {
            none.push(id.clone());
            "none"
        };
        *counts.entry(kind).or_insert(0usize) += 1;
        rows.push(format!("{}｜{}｜{}", id, ch, kind));
    }
    assert!(
        none.is_empty(),
        "零围栏题（既非白名单/库/外部/基准/留白，也无 tests 引用）：{:?}",
        none
    );
    let want: &[(&str, usize)] = &[
        ("blank", 1),
        ("bench", 4),
        ("external", 5),
        ("lib", 60),
        ("test", 21),
        ("whitelist", 120),
    ];
    for (k, n) in want {
        assert_eq!(
            counts.get(*k).copied().unwrap_or(0),
            *n,
            "围栏类型 {} 计数漂移（合计须 211）",
            k
        );
    }
    assert_eq!(counts.values().sum::<usize>(), 211);
    let mut out = String::from("# 题引映射（D349 生成视图，勿手改）\n# 题号｜章｜围栏类型\n");
    out.push_str(&rows.join("\n"));
    out.push('\n');
    std::fs::create_dir_all(root.join("build")).expect("建 build/");
    std::fs::write(root.join("build/题引映射.txt"), out).expect("写题引映射");
    eprintln!(
        "题引 D349：211 题全有围栏（白名单 120／库 60／外部 5／基准 4／留白 1／专项 21）；none 0"
    );
}

/// D350：勘误回填——历史 7 条入题面；台账 10 条 ↔ 题面 10 行双向全等、裁定 D 逐条一致。
/// 取 cppreference「Defect reports 表随条目走」＋ C++ DR「现行文本＝原版＋全部勘误」。
/// 围栏：TL09
#[test]
fn d350_erratum_backfill() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let book = std::fs::read_to_string(root.join("docs/题勘误台账.md")).expect("误账在册");
    // ① 台账：10 行 → (题号, 裁定 D)
    let mut ledger: Vec<(String, String)> = Vec::new();
    for ln in book.lines() {
        let t = ln.trim();
        if !t.starts_with('|') {
            continue;
        }
        let c: Vec<&str> = t.trim_matches('|').split('|').map(|x| x.trim()).collect();
        if c.len() != 6 || c[0] == "#" || c[0].starts_with("---") {
            continue;
        }
        ledger.push((c[1].to_string(), c[4].to_string()));
    }
    assert_eq!(ledger.len(), 10, "误账须 10 条");
    // ② 题面：扫描 `- 勘误（D…）：`，记最近 `### ` 题号
    let mut face: Vec<(String, String, usize)> = Vec::new();
    let mut cur = String::new();
    for (i, ln) in tiku.lines().enumerate() {
        let t = ln.trim();
        if let Some(rest) = t.strip_prefix("### ") {
            cur = rest.split_whitespace().next().unwrap_or("").to_string();
        } else if let Some(rest) = t.strip_prefix("- 勘误（D") {
            let d = rest.split('）').next().unwrap_or("");
            face.push((cur.clone(), format!("D{}", d), i + 1));
        }
    }
    assert_eq!(face.len(), 10, "题面勘误行须 10 条（历史 7 条回填后）");
    // ③ 双向全等：题号唯一、集合相等、裁定一致
    let mut seen: Vec<String> = Vec::new();
    for (q, d, line) in &face {
        assert!(!q.is_empty(), "第 {} 行勘误行找不到所属题", line);
        assert!(!seen.contains(q), "{} 勘误行重复", q);
        seen.push(q.clone());
        let want = ledger
            .iter()
            .find(|(lq, _)| lq == q)
            .unwrap_or_else(|| panic!("{} 不在误账", q));
        assert_eq!(d, &want.1, "{} 题面裁定 {} ≠ 台账 {}", q, d, want.1);
    }
    for (q, d) in &ledger {
        assert!(seen.contains(q), "台账 {}（{}）题面无勘误行", q, d);
    }
    eprintln!("勘误回填 D350：10 条双向全等、裁定逐条一致（历史 7 条入题面）");
}

/// D351：码契契约位——56 slug 逐码裁定「题／契约」，题⇔提及>0 双向一致、契约理由枚举。
/// 取 POSIX errno 全枚举＋Java `@throws`「每异常列触发条件」：不被题面覆盖的码也须显式裁定。
/// 围栏：TL07
#[test]
fn d351_errcode_disposition() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let at = tiku.find("## 附：诊断码契约表").expect("码契表在册");
    let sec = &tiku[at..];
    let mut rows: Vec<(String, String, usize, usize, String, String)> = Vec::new();
    for ln in sec.lines() {
        let t = ln.trim();
        if !t.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = t.trim_matches('|').split('|').map(|c| c.trim()).collect();
        if cells.len() != 7 {
            continue;
        }
        if cells[0] == "码" || cells[0].starts_with("---") {
            continue;
        }
        let tn: usize = cells[3]
            .parse()
            .unwrap_or_else(|_| panic!("触发数非数字：{}", t));
        let dn: usize = cells[4]
            .parse()
            .unwrap_or_else(|_| panic!("声明数非数字：{}", t));
        rows.push((
            cells[0].to_string(),
            cells[2].to_string(),
            tn,
            dn,
            cells[5].to_string(),
            cells[6].to_string(),
        ));
    }
    assert_eq!(rows.len(), 56, "码契表须 56 行 × 7 列");
    let (mut n_trig, mut n_decl, mut n_contract) = (0usize, 0usize, 0usize);
    let mut why: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (code, first, tn, dn, tier, reason) in &rows {
        match tier.as_str() {
            "触发" => {
                n_trig += 1;
                assert!(*tn > 0, "{} 档位=触发 但触发数 0", code);
                assert_ne!(first, "—", "{} 档位=触发 但首见触发题空", code);
                assert_eq!(reason, "—", "{} 触发行理由须为 —", code);
            }
            "声明" => {
                n_decl += 1;
                assert_eq!(*tn, 0, "{} 档位=声明 但触发数 {}", code, tn);
                assert!(*dn > 0, "{} 档位=声明 但声明数 0", code);
                assert_eq!(first, "—", "{} 档位=声明 但首见触发题 {}", code, first);
                assert_eq!(reason, "—", "{} 声明行理由须为 —", code);
            }
            "契约" => {
                n_contract += 1;
                assert_eq!(*tn, 0, "{} 档位=契约 但触发数 {}", code, tn);
                assert_eq!(*dn, 0, "{} 档位=契约 但声明数 {}", code, dn);
                assert_eq!(first, "—", "{} 档位=契约 但首见触发题 {}", code, first);
                assert!(
                    matches!(reason.as_str(), "资源" | "环境" | "兜底"),
                    "{} 档位理由非法：{}",
                    code,
                    reason
                );
                *why.entry(reason.clone()).or_insert(0usize) += 1;
            }
            _ => panic!("{} 档位非法：{}", code, tier),
        }
    }
    assert_eq!(n_trig, 25, "触发档须 25");
    assert_eq!(n_decl, 14, "声明档须 14");
    assert_eq!(n_contract, 17, "契约档须 17");
    assert_eq!(why.get("资源").copied().unwrap_or(0), 6, "资源契约须 6");
    assert_eq!(why.get("环境").copied().unwrap_or(0), 10, "环境契约须 10");
    assert_eq!(why.get("兜底").copied().unwrap_or(0), 1, "兜底契约须 1");
    eprintln!(
        "码契三档 D351：56 slug＝触发 {}／声明 {}／契约 {}（资源 6／环境 10／兜底 1）",
        n_trig, n_decl, n_contract
    );
}

/// D352 库章依据归口：L 章 56 题依据＝库立法 D＋D334（引证式入法），不再「待裁」。
///
/// 库→立法 D 表是单一事实源（取各库头注释「库形态第 N 件」的 D 号；扩展批附后）。
/// L 题依据必须 ⊇ {库立法 D} ∪ {D334}；D334 是「库例全入法」的本章总依据。
/// 围栏：TL05
#[test]
fn d352_lib_law_link() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");

    const LIB_LAW: &[(&str, &[u64])] = &[
        ("库/CSV.tsnow", &[133]),
        ("库/HTML.tsnow", &[211, 220]),
        ("库/INI.tsnow", &[160]),
        ("库/JSON.tsnow", &[132]),
        ("库/TOML.tsnow", &[151]),
        ("库/十进制.tsnow", &[195]),
        ("库/参数.tsnow", &[136]),
        ("库/哈希.tsnow", &[155]),
        ("库/域名.tsnow", &[231]),
        ("库/大小写.tsnow", &[173]),
        ("库/字素.tsnow", &[232]),
        ("库/差异.tsnow", &[165]),
        ("库/排版.tsnow", &[168]),
        ("库/数学.tsnow", &[163]),
        ("库/数据结构.tsnow", &[172]),
        ("库/日志.tsnow", &[171]),
        ("库/日期.tsnow", &[146]),
        ("库/校验.tsnow", &[149]),
        ("库/压缩.tsnow", &[392]),
        ("库/表达式.tsnow", &[]),
        ("库/拼音.tsnow", &[]),
        ("库/文法.tsnow", &[]),
        ("库/JSON路径.tsnow", &[]),
        ("库/状态.tsnow", &[]),
        ("库/模式.tsnow", &[]),
        ("库/简繁.tsnow", &[]),
        ("库/GB18030.tsnow", &[]),
        ("库/性质.tsnow", &[]),
        ("库/格式化.tsnow", &[209]),
        ("库/模板.tsnow", &[143]),
        ("库/正则.tsnow", &[134]),
        ("库/测试.tsnow", &[148]),
        ("库/编码.tsnow", &[141]),
        ("库/网址.tsnow", &[219]),
        ("库/规范化.tsnow", &[183]),
        ("库/路径.tsnow", &[145]),
        ("库/进制.tsnow", &[133]),
        ("库/集合.tsnow", &[147]),
        ("库/规范.tsnow", &[365]),
        ("库/双语.tsnow", &[366]),
        ("库/和型.tsnow", &[371]),
        ("库/契约.tsnow", &[372, 375, 377, 389]),
        ("库/匹配.tsnow", &[369, 370, 371, 372, 373, 374, 375, 376, 377, 378, 379, 380, 381]),
    ];
    assert_eq!(LIB_LAW.len(), 43, "库表须 43 库");
    let mut seen = std::collections::BTreeSet::new();
    for (file, laws) in LIB_LAW {
        assert!(seen.insert(*file), "库表重复：{}", file);
        let mut prev = 0u64;
        for n in *laws {
            assert!(*n > prev, "{} 立法 D 须升序：D{:03}", file, n);
            prev = *n;
        }
        assert!(
            root.join(file).is_file(),
            "库文件不存在（库表悬空）：{}",
            file
        );
    }

    let lines: Vec<&str> = tiku.lines().collect();
    let mut in_l = false;
    let mut blocks: Vec<(String, String, String, String)> = vec![];
    let mut cur: Option<(String, String, String, String)> = None;
    for ln in &lines {
        if ln.starts_with("## ") {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            in_l = ln.starts_with("## 第 L 章");
        } else if in_l {
            if let Some(rest) = ln.strip_prefix("### ") {
                if let Some(b) = cur.take() {
                    blocks.push(b);
                }
                let id = rest.split_whitespace().next().unwrap_or("").to_string();
                cur = Some((id, String::new(), String::new(), String::new()));
            } else if let Some(b) = cur.as_mut() {
                if let Some(r) = ln.strip_prefix("- 依据：") {
                    b.1 = r.trim().to_string();
                } else if let Some(r) = ln.strip_prefix("- 库：") {
                    b.2 = r.trim().to_string();
                } else if let Some(r) = ln.strip_prefix("- 例：") {
                    b.3 = r.trim().to_string();
                }
            }
        }
    }
    if let Some(b) = cur.take() {
        blocks.push(b);
    }
    assert_eq!(blocks.len(), 60, "L 章须 60 题");

    let law_table: std::collections::BTreeMap<&str, &[u64]> =
        LIB_LAW.iter().map(|(f, l)| (*f, *l)).collect();
    let mut used: std::collections::BTreeSet<String> = Default::default();
    let mut d334 = 0usize;
    for (id, law, lib, ex) in &blocks {
        assert!(!law.starts_with('—'), "{} 依据仍是基线：{}", id, law);
        assert!(!lib.is_empty(), "{} 缺 `- 库：`", id);
        assert!(!ex.is_empty(), "{} 缺 `- 例：`", id);
        let exn: usize = ex
            .parse()
            .unwrap_or_else(|_| panic!("{} 例号非数：{}", id, ex));
        assert_ne!(exn, 0, "{} 例号从 1 起", id);
        let laws = law_table
            .get(lib.as_str())
            .unwrap_or_else(|| panic!("{} 库不在 LIB_LAW 表：{}", id, lib));
        let refs: Vec<u64> = law
            .split('、')
            .filter_map(|s| s.trim().strip_prefix('D'))
            .map(|s| {
                s.trim_end_matches("-bis")
                    .parse::<u64>()
                    .unwrap_or_else(|_| panic!("{} 依据非法：{}", id, law))
            })
            .collect();
        assert!(
            refs.contains(&334),
            "{} 依据须含 D334（库例全入法）：{}",
            id,
            law
        );
        d334 += 1;
        for n in *laws {
            assert!(
                refs.contains(n),
                "{} 依据缺库立法 D{:03}（{}）：{}",
                id, n, lib, law
            );
        }
        used.insert(lib.clone());
    }
    assert_eq!(d334, 60, "60 题全须 D334");
    assert_eq!(used.len(), 43, "L 章覆盖库须 43（实际 {}）", used.len());
    for (file, _) in LIB_LAW {
        assert!(used.contains(*file), "库表项未被任何 L 题点名：{}", file);
    }
    eprintln!(
        "库章依据 D352：60 题 × 43 库，依据＝D334＋库立法 D（台账存在性由 d344 背书）"
    );
}

/// D353 围栏目录：题集围栏的可枚举单一目录（TL01–TL21）——目录↔源码标记↔测试函数三方全等。
///
/// 取经 Rust tidy（每个检查一个具名模块、目录页可枚举）／test262（元数据严格解析、不一致
/// 明确报错而非静默）／alint（规则名＋消息＋修复三件套）：共取「围栏可枚举、不静默」。
/// TL 律：新增围栏＝同批加 `/// 围栏：TLxx` 标记＋目录行，只做其一即红。
#[test]
fn d353_fence_catalog() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let doc = std::fs::read_to_string(root.join("docs/题集围栏目录.md")).expect("围栏目录在册");

    // ①b 来源可核：来源列凡出现 D 号，必须在《设计决策.md》台账存在。
    // 取经 rustdoc `broken_intra_doc_links`（断链即报）与 Sphinx `nitpicky`：
    // 目录可枚举还不够，引用必须能解析到法条；D373 悬空即红。
    let law = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let mut laws: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for ln in law.lines() {
        if let Some(rest) = ln.strip_prefix("### D") {
            let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !n.is_empty() {
                laws.insert(n);
            }
        }
    }
    fn dangling(laws: &std::collections::BTreeSet<String>, src: &str) -> Vec<String> {
        let mut out = vec![];
        let mut rest = src;
        while let Some(i) = rest.find('D') {
            let tail = &rest[i + 1..];
            let n: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            let len = n.len();
            if !n.is_empty() && !laws.contains(&n) {
                out.push(n);
            }
            rest = &tail[len..];
        }
        out
    }
    // 闸自证（prove-red）：永不存在号 D9999 必须判悬空；在册的 D353／D354 不得误报。
    // 不用 D373 作反例——D373 将来立法后反例会失效，闸自证须与台账演化解耦。
    assert_eq!(
        dangling(&laws, "D9999"),
        vec!["9999".to_string()],
        "闸自证：未立法号须判悬空"
    );
    assert!(
        dangling(&laws, "D353／D354").is_empty(),
        "闸自证：在册号不得误报"
    );

    // ① 目录表行：| 编号 | 规则 | 类别 | 锚（测试名） | 来源 |
    let mut rows: Vec<(String, String, String, String)> = vec![];
    for ln in doc.lines() {
        let t = ln.trim();
        if !t.starts_with("| TL") {
            continue;
        }
        let cells: Vec<&str> = t.trim_matches('|').split('|').map(|s| s.trim()).collect();
        assert_eq!(cells.len(), 5, "目录行列数须 5：{}", t);
        assert!(!cells[1].is_empty(), "{} 规则为空", cells[0]);
        rows.push((
            cells[0].to_string(),
            cells[2].to_string(),
            cells[3].to_string(),
            cells[4].to_string(),
        ));
    }
    assert_eq!(rows.len(), 21, "目录须 21 条（TL01–TL21）");
    let mut anchors = std::collections::BTreeSet::new();
    for (i, (id, cat, anchor, src)) in rows.iter().enumerate() {
        assert_eq!(*id, format!("TL{:02}", i + 1), "编号须连续无洞");
        assert!(
            matches!(cat.as_str(), "结构" | "依据" | "码契" | "勘误" | "文档" | "执行"),
            "{} 类别非法：{}",
            id,
            cat
        );
        assert!(!src.trim().is_empty(), "{} 来源为空", id);
        let bad = dangling(&laws, src);
        assert!(
            bad.is_empty(),
            "{} 来源引用未立法的 D{:?}（来源：{}）",
            id,
            bad,
            src
        );
        assert!(anchors.insert(anchor.clone()), "{} 锚重复：{}", id, anchor);
    }

    // ② 源码标记：`/// 围栏：TLxx` 后 4 行内须有 #[test] 与 fn。
    let mut files: Vec<std::path::PathBuf> = vec![];
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
                    out.push(p);
                }
            }
        }
    }
    walk(&root.join("tests"), &mut files);
    let mut marks: std::collections::BTreeMap<String, String> = Default::default();
    for f in &files {
        let text = std::fs::read_to_string(f).expect("读测试源");
        let ls: Vec<&str> = text.lines().collect();
        for i in 0..ls.len() {
            let Some(rest) = ls[i].trim().strip_prefix("/// 围栏：") else {
                continue;
            };
            let id = rest.trim().to_string();
            assert!(id.starts_with("TL") && id.len() == 4, "标记编号非法：{}", id);
            let mut has_test = false;
            let mut fn_name = String::new();
            for line in ls.iter().take(usize::min(i + 5, ls.len())).skip(i + 1) {
                let t = line.trim();
                if t == "#[test]" {
                    has_test = true;
                }
                if let Some(r) = t.strip_prefix("fn ") {
                    fn_name = r.split('(').next().unwrap_or("").to_string();
                    break;
                }
            }
            assert!(has_test, "{} 标记后 4 行内缺 #[test]", id);
            assert!(!fn_name.is_empty(), "{} 标记后缺 fn", id);
            assert!(
                marks.insert(id.clone(), fn_name.clone()).is_none(),
                "标记重复：{}",
                id
            );
        }
    }
    assert_eq!(marks.len(), 21, "源码标记须 21 个（TL01–TL21）");

    // ③ 三方全等：目录 ↔ 标记 ↔ 函数名
    for (id, _, anchor, _) in &rows {
        let f = marks
            .get(id)
            .unwrap_or_else(|| panic!("{} 有目录行、无源码标记", id));
        assert_eq!(f, anchor, "{} 目录锚与源码函数不一致", id);
    }
    eprintln!("题集围栏目录 D353：TL01–TL21 二十一条（元数据 10＋执行 11），目录↔标记↔函数三方全等；来源 D 号须在台账存在");
}

/// D354 执行围栏体检：TL11–TL20 十函数不是空壳——函数体须 ≥10 行、且含该闸特有的执行证据词
/// （真跑双后端／库例逐字／公开面／字面量对仗），标记须紧挨其 `#[test]` 前 4 行。
///
/// 取经 test262（harness 元数据必须被真跑消费，不消费即失败）、Swift lit（RUN 行必须可执行）：
/// 「目录里有编号」不等于「围栏在干活」——本闸守后者，与 d353 的「三方全等」互为表里。
#[test]
fn d354_exec_fence_bodies() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // (TL, 函数名, 执行证据词——命中其一即可)
    let table: &[(&str, &str, &[&str])] = &[
        ("TL11", "tiku_stage1", &["run_both"]),
        ("TL12", "english_twin", &["英"]),
        ("TL13", "u_chapter_semantics", &["对账"]),
        ("TL14", "l_chapter_semantics", &["vm"]),
        ("TL15", "tiku_lib_layers", &["例"]),
        ("TL16", "tiku_lib_example_source", &["越域"]),
        ("TL17", "tiku_lib_public_surface", &["公开"]),
        ("TL18", "tiku_external_literals", &["字面量"]),
        ("TL19", "tiku_u_module_english_example", &["英"]),
        ("TL20", "tiku_lib_coverage_pointer", &["覆盖"]),
    ];
    let mut srcs: Vec<String> = vec![];
    for f in ["tests/tiku.rs", "tests/regressions.rs"] {
        srcs.push(std::fs::read_to_string(root.join(f)).expect("读测试源"));
    }
    let all = srcs.join("\n");
    let lines: Vec<&str> = all.lines().collect();
    for (tl, name, ev) in table {
        let start = lines
            .iter()
            .position(|l| l.starts_with(&format!("fn {}(", name)))
            .unwrap_or_else(|| panic!("{} 函数不存在：{}", tl, name));
        // ① 标记紧挨：`/// 围栏：TLxx` 须在 fn 前 5 行内（#[test] 之上）
        let mark = format!("/// 围栏：{}", tl);
        assert!(
            lines[start.saturating_sub(5)..start]
                .iter()
                .any(|l| l.trim() == mark),
            "{} 标记须紧挨 {} 的 #[test]（前 5 行内）",
            tl,
            name
        );
        // ② 函数体：括号配平取段，体量 ≥10 行
        let mut depth = 0i32;
        let mut end = start;
        for (j, line) in lines.iter().enumerate().skip(start) {
            depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
            if j > start && depth <= 0 {
                end = j;
                break;
            }
        }
        assert!(
            end - start >= 10,
            "{} {} 函数体仅 {} 行，似空壳",
            tl,
            name,
            end - start
        );
        // ③ 证据词：函数体须出现该闸特有的执行证据
        let body = lines[start..=end].join("\n");
        assert!(
            ev.iter().any(|k| body.contains(k)),
            "{} {} 函数体未见执行证据词 {:?}",
            tl,
            name,
            ev
        );
    }
    eprintln!("D354 执行围栏体检：TL11–TL20 十函数均非空壳、各含执行证据、标记紧挨 #[test]");
}

/// D355 题集执行归宿表：D349 的 `test` 层 21 题逐题「点名归宿＋方式＋理由」——
/// 表↔题集↔测试源码三方全等；题面执行/素材消费的归宿须点名题号，不读题面须写理由。
///
/// 取经 LLVM lit「无 RUN 行则运行时判错，不默认通过」、CPython `test.support.requires`
/// （ResourceDenied 带具名理由）、Go `Skip(reason)`：每道题必须有一条可执行归宿；
/// 不跑题面必须显式说明，不许静默。D349 的「题号字面出现过就算数」在此升级为「点名归宿」。
#[test]
fn d355_runner_ledger() {
    use std::collections::{BTreeMap, BTreeSet};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let common = std::fs::read_to_string(root.join("tests/common/mod.rs")).expect("common 在册");

    // ① WHITELIST（复算 test 层）
    let wl_start = common.find("pub const WHITELIST").expect("WHITELIST 在册");
    let wl_end = wl_start + common[wl_start..].find("];").expect("WHITELIST 收尾");
    let wl_block = &common[wl_start..wl_end];
    let mut wl: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while let Some(q) = wl_block[pos..].find('"') {
        let a = pos + q + 1;
        match wl_block[a..].find('"') {
            Some(q2) => {
                let tok = &wl_block[a..a + q2];
                let ok = tok.len() >= 2
                    && tok.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                    && tok.chars().skip(1).all(|c| c.is_ascii_digit());
                if ok {
                    wl.push(tok.to_string());
                }
                pos = a + q2 + 1;
            }
            None => break,
        }
    }
    assert_eq!(wl.len(), 120, "WHITELIST 须 120");

    // ② 题集题号 + 章字母
    let mut items: Vec<(String, char)> = Vec::new();
    let mut letter: Option<char> = None;
    for ln in tiku.lines() {
        let t = ln.trim();
        if let Some(rest) = t.strip_prefix("## ") {
            letter = if let Some(c) = rest.strip_prefix("第 ") {
                let tag = c.split_whitespace().next().unwrap_or("");
                if tag.chars().all(|x| x.is_ascii_digit()) {
                    Some('Q')
                } else {
                    tag.chars().next()
                }
            } else if let Some(c) = rest.strip_prefix("章 ") {
                c.chars().next()
            } else {
                None
            };
        } else if let Some(rest) = t.strip_prefix("### ") {
            let id = rest.split_whitespace().next().unwrap_or("").to_string();
            if !id.is_empty() {
                items.push((id, letter.unwrap_or('?')));
            }
        }
    }
    assert_eq!(items.len(), 211, "题数须 211");

    // ③ tests 全文（递归；带行向量供「函数项」取段）
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
                    out.push(p);
                }
            }
        }
    }
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    walk(&root.join("tests"), &mut paths);
    let mut sources: Vec<Vec<String>> = Vec::new();
    for p in &paths {
        sources.push(
            std::fs::read_to_string(p)
                .expect("读测试源")
                .lines()
                .map(|s| s.to_string())
                .collect(),
        );
    }
    fn has_id(text: &str, id: &str) -> bool {
        let mut start = 0usize;
        while let Some(p) = text[start..].find(id) {
            let a = start + p;
            let e = a + id.len();
            let left_ok = a == 0 || {
                let c = text.as_bytes()[a - 1];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            let right_ok = e >= text.len() || {
                let c = text.as_bytes()[e];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            if left_ok && right_ok {
                return true;
            }
            start = a + 1;
        }
        false
    }
    // 复算 D349 test 层：非 L／非 Y／非白名单／非留白／非 external 五题，且题号在 tests 出现过
    let external = ["Q085", "Q086", "E12", "E14", "U12"];
    let mut expect: Vec<String> = Vec::new();
    for (id, ch) in &items {
        if *ch == 'L' || *ch == 'Y' || wl.contains(id) || id == "Q099" || external.contains(&id.as_str()) {
            continue;
        }
        if sources.iter().flatten().any(|l| has_id(l, id)) {
            expect.push(id.clone());
        }
    }
    assert_eq!(expect.len(), 21, "test 层须 21 题（实测 {:?}）", expect);

    // ④ 归宿表
    let doc = std::fs::read_to_string(root.join("docs/题集归宿表.md")).expect("归宿表在册");
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    for ln in doc.lines() {
        let t = ln.trim();
        if !t.starts_with("| ") {
            continue;
        }
        let c: Vec<&str> = t.trim_matches('|').split('|').map(|x| x.trim()).collect();
        if c.len() != 4 || c[0] == "题号" || c[0].starts_with("---") {
            continue;
        }
        rows.push((c[0].into(), c[1].into(), c[2].into(), c[3].into()));
    }
    assert_eq!(rows.len(), 21, "归宿表须 21 行");

    // ⑤ 表 ↔ 复算集合双向全等
    let row_ids: BTreeSet<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    let exp_ids: BTreeSet<&str> = expect.iter().map(|s| s.as_str()).collect();
    assert_eq!(row_ids, exp_ids, "归宿表题号集合须与 test 层 21 题全等");

    // ⑥ 逐行校验
    fn find_item(sources: &[Vec<String>], name: &str) -> Option<String> {
        let sig = format!("fn {}(", name);
        for ls in sources {
            if let Some(s) = ls.iter().position(|l| l.starts_with(&sig)) {
                let from = s.saturating_sub(12);
                let mut depth = 0i32;
                let mut e = s;
                for (j, line) in ls.iter().enumerate().skip(s) {
                    depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
                    if j > s && depth <= 0 {
                        e = j;
                        break;
                    }
                }
                return Some(ls[from..=e].join("\n"));
            }
        }
        None
    }
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for (id, homes, kind, note) in &rows {
        assert!(
            matches!(kind.as_str(), "题面执行" | "素材消费" | "等价源码" | "功能围栏"),
            "{} 方式非法：{}",
            id,
            kind
        );
        *by_kind.entry(kind.clone()).or_insert(0) += 1;
        let names: Vec<&str> = homes
            .split('／')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert!(!names.is_empty(), "{} 归宿为空", id);
        let mut named = false;
        for n in &names {
            let item = find_item(&sources, n)
                .unwrap_or_else(|| panic!("{} 归宿 {} 在 tests 源码不存在", id, n));
            if has_id(&item, id) {
                named = true;
            }
        }
        if kind == "题面执行" || kind == "素材消费" {
            assert!(named, "{} 方式={} 但归宿均未点名题号：{:?}", id, kind, names);
        } else {
            assert!(!note.trim().is_empty(), "{} 方式={} 须写不读题面的理由", id, kind);
        }
    }
    // ⑦ 方式计数硬锚
    for (k, n) in [("题面执行", 14usize), ("素材消费", 1), ("等价源码", 3), ("功能围栏", 3)] {
        assert_eq!(
            by_kind.get(k).copied().unwrap_or(0),
            n,
            "方式 {} 计数漂移（合计须 21）",
            k
        );
    }
    eprintln!("题集归宿 D355：21 题全点名（题面执行 14／素材消费 1／等价源码 3／功能围栏 3），不读题面皆有理由");
}

/// D356：活文档现状块——版本／法律上界／工作树指针／发布锚四键，机器对四源。
///
/// 缘起＝D343/D355 后活文档仍多次写反状态（D355 已提交却写未提交、雷达计数过期、
/// P3 x86 状态与 D212 相反、备份 README 顶部旧 HEAD）。根因是手工复制 HEAD／计数／
/// 布尔状态；本闸把「状态」改成**指针**，只让机器可判的事实进块。
///
/// 取经：Rust tidy（docs/code 双向、缺一即红）、mdBook 锚块（单源抗行漂移）、
/// Kubernetes 参考文档生成（生成物只读、不复制结果）、ADR status（状态显式）。
/// 弃：活文档写 clean/dirty 再人工回对；构建期生成文档（零依赖约束）。
#[test]
fn d356_status_block() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };

    let version = read("VERSION").trim().to_string();
    let ledger = read("设计决策.md");
    let max_d = *ledger_numbers(&ledger).last().expect("台账非空");

    let begin = "<!-- 现状块：开始（d356_status_block 机器校验；勿改格式） -->";
    let end = "<!-- 现状块：结束 -->";
    for (name, path) in [
        ("总览", "docs/项目总览.md"),
        ("档案", "docs/工作区档案.md"),
    ] {
        if !root.join(path).exists() {
            continue;
        }
        let text = read(path);
        let start = text
            .find(begin)
            .unwrap_or_else(|| panic!("{} 缺现状块开始标记", name));
        let rest = &text[start + begin.len()..];
        let stop = rest
            .find(end)
            .unwrap_or_else(|| panic!("{} 缺现状块结束标记", name));
        let block = &rest[..stop];
        let lines: Vec<&str> = block
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lines.len(), 4, "{} 现状块须恰四行：{:?}", name, lines);
        let body = |i: usize| lines[i].strip_prefix("- ").unwrap_or(lines[i]);
        for (i, key) in ["版本：", "法律上界：", "工作树：", "发布锚："]
            .iter()
            .enumerate()
        {
            assert!(
                body(i).starts_with(key),
                "{} 现状块第 {} 行须以「{}」起：{}",
                name,
                i + 1,
                key,
                lines[i]
            );
        }
        assert_eq!(
            body(0).trim_start_matches("版本：").trim(),
            version,
            "{} 现状块版本漂移",
            name
        );
        assert_eq!(
            body(1).trim_start_matches("法律上界：").trim(),
            format!("D{}", max_d),
            "{} 现状块法律上界漂移（台账 max=D{}）",
            name,
            max_d
        );
        let work = body(2).trim_start_matches("工作树：").trim();
        assert!(
            work.contains("git status"),
            "{} 工作树行须指向 git status，实得：{}",
            name,
            work
        );
        for bad in ["clean", "dirty", "未提交"] {
            assert!(
                !work.contains(bad),
                "{} 工作树行不得写布尔状态「{}」——状态以 git 为准",
                name,
                bad
            );
        }
        let anchor = body(3).trim_start_matches("发布锚：").trim();
        assert!(!anchor.is_empty(), "{} 发布锚为空", name);
        assert!(
            !block.contains("HEAD `"),
            "{} 现状块不得复制 HEAD 哈希（以 git log -1 为准）",
            name
        );
    }

    // git 真值：git 缺席即红；v{VERSION} 标签若存在，须为 HEAD 祖先。
    let git = |args: &[&str]| -> std::process::Output {
        std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap_or_else(|e| panic!("git 不可用（D319 缺席即红）：{}", e))
    };
    let tag_ref = format!("v{}^{{commit}}", version);
    let out = git(&["rev-parse", "--verify", "--quiet", &tag_ref]);
    if out.status.success() {
        let tag = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(!tag.is_empty(), "tag v{} 解析为空", version);
        let anc = git(&["merge-base", "--is-ancestor", &tag, "HEAD"]);
        assert!(anc.status.success(), "tag v{} 不是 HEAD 的祖先", version);
        eprintln!(
            "D356 现状块：两处四键齐；VERSION {}；台账 D{}；tag v{} 为 HEAD 祖先",
            version, max_d, version
        );
    } else {
        eprintln!(
            "D356 现状块：两处四键齐；VERSION {}；台账 D{}；v{} 标签缺席（允许中间种子态）",
            version, max_d, version
        );
    }
}
/// D359：A 弧 v1 双语转写器——117 题左栏转写后记号流逐字守恒（tag/lex/line），
/// 与右栏类骨架同构（D337 口径）；树/VM 产物逐字节同，往返与幂等逐字同。
/// 取经 gofmt（机械可逆、只换词不重排）＋ rustfmt（幂等）＋ Source Map（列不参与对拍）。
#[test]
fn d359_bilingual_rewriter() {
    use std::process::Command;

    fn run(args: &[&str]) -> std::process::Output {
        // 显式锚仓库根与库搜索路径——不依赖调用器 cwd／继承的 TANSNOW_LIB，
        // 跨 WSL↔Windows／不同启动目录运行测试时不因外部路径形态误伤。
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn tokens(path: &std::path::Path) -> Vec<(String, String, usize)> {
        let out = run(&["--tokens", &path.to_string_lossy()]);
        assert!(
            out.status.success(),
            "{} 词法失败：{}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let p: Vec<&str> = l.split('\t').collect();
                if p.len() < 3 {
                    return None;
                }
                Some((p[0].to_string(), p[1].to_string(), p[2].parse().unwrap()))
            })
            .collect()
    }
    fn kinds(v: &[(String, String, usize)]) -> Vec<(String, usize)> {
        v.iter().map(|(t, _, l)| (t.clone(), *l)).collect()
    }
    fn first_diff<T: std::fmt::Debug + PartialEq>(a: &[T], b: &[T]) -> String {
        for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
            if x != y {
                return format!("第 {} 项：{:?} != {:?}", i, x, y);
            }
        }
        format!("长度 {} != {}", a.len(), b.len())
    }

    let dir = std::path::Path::new("build/vm-sandbox/d359");
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();

    // 117 题白名单左栏拼成语料（转写逐行守恒，故整段仍逐行对齐右栏）
    let cases = common::extract_cases();
    let mut left = String::new();
    let mut right = String::new();
    for id in common::WHITELIST {
        let c = cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("题集缺 {id}"));
        left.push_str(&c.program);
        left.push('\n');
        right.push_str(&c.right);
        right.push('\n');
    }
    let lp = dir.join("左.tsnow");
    let rp = dir.join("右.tsnow");
    std::fs::write(&lp, &left).unwrap();
    std::fs::write(&rp, &right).unwrap();

    let mut outs = vec![];
    for (tag, flag) in [("vm", None::<&str>), ("tree", Some("--tree"))] {
        let op = dir.join(format!("{tag}.tsnow"));
        let mut args = vec![
            "示例/双语转写.tsnow",
            "英",
            lp.to_str().unwrap(),
            op.to_str().unwrap(),
        ];
        if let Some(f) = flag {
            args.insert(0, f);
        }
        let done = run(&args);
        assert!(
            done.status.success(),
            "{} 转写失败：{}",
            tag,
            String::from_utf8_lossy(&done.stderr)
        );
        outs.push(op);
    }

    let lt = tokens(&lp);
    let vt = tokens(&outs[0]);
    // D366：v2 起内置名按形态译出（未遮蔽处）；BT2（2026-12-16）起方言软关键字
    // 在语法位同译。tag/行号须逐字守恒，lex 差异只允许内置对或软关键字对。
    const SOFT_PAIRS: &[(&str, &str)] = &[
        ("类型", "type"),
        ("记录", "record"),
        ("匹配", "match"),
        ("穷尽", "exhaustive"),
        ("则", "then"),
        ("视", "view"),
        ("作", "as"),
        ("剩", "rest"),
        ("开", "open"),
        ("随", "with"),
    ];
    assert_eq!(lt.len(), vt.len(), "转写后记号数须守恒");
    for (i, (l, v)) in lt.iter().zip(vt.iter()).enumerate() {
        assert_eq!(l.0, v.0, "第 {i} 项 tag 须守恒：{l:?} != {v:?}");
        assert_eq!(l.2, v.2, "第 {i} 项 行号须守恒：{l:?} != {v:?}");
        if l.1 != v.1 {
            assert!(
                tansnow::builtins::BUILTIN_PAIRS
                    .iter()
                    .any(|(zh, en)| *zh == l.1 && *en == v.1)
                    || SOFT_PAIRS.iter().any(|(zh, en)| *zh == l.1 && *en == v.1),
                "第 {i} 项 ident 差异须为内置名表或软关键字表内中→英：{:?} != {:?}",
                l.1,
                v.1
            );
        }
    }
    let n_en = vt
        .iter()
        .filter(|(t, lex, _)| {
            t == "ID"
                && tansnow::builtins::BUILTIN_PAIRS
                    .iter()
                    .any(|(_, en)| en == lex)
        })
        .count();
    assert!(
        n_en > 100,
        "译英产物须含足量英形内置名（实证 {n_en}；退化为 v1 只译关键字即红）"
    );
    let tt = tokens(&outs[1]);
    assert!(vt == tt, "树后端记号流须与 VM 同：{}", first_diff(&vt, &tt));
    assert_eq!(
        std::fs::read_to_string(&outs[0]).unwrap(),
        std::fs::read_to_string(&outs[1]).unwrap(),
        "树/VM 转写产物须逐字节同"
    );

    // 与人工右栏只比类骨架（D337：标识符名由人译，机器只保证类同构）
    let rt = tokens(&rp);
    let (vk, rk) = (kinds(&vt), kinds(&rt));
    assert!(vk == rk, "转写结果与右栏类骨架须同构：{}", first_diff(&vk, &rk));

    // 幂等：译英∘译英 = 译英
    let en2 = dir.join("再英.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        outs[0].to_str().unwrap(),
        en2.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    assert_eq!(
        std::fs::read_to_string(&en2).unwrap(),
        std::fs::read_to_string(&outs[0]).unwrap(),
        "译英须幂等"
    );

    // 往返：混用输入（Q016 左栏故意夹 false/true，D008 零切换）按目标形态归一，
    // 故语料只判记号流；单形态夹具另判逐字节（下方）。
    let zh = dir.join("回中.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "中",
        outs[0].to_str().unwrap(),
        zh.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    let zt = tokens(&zh);
    assert!(
        lt == zt,
        "往返记号流须与左栏同（混用形归一为目标形态）：{}",
        first_diff(&lt, &zt)
    );

    // 夹具：壳内/槽内/注释/转义/最大词边界/关键字前缀标识符
    let fixture = "注释：注释里 如果 名 不动\n\
名 如果工具 = 1\n\
函数 双(甲) { 结果 甲 }\n\
文本：【壳内 如果 真 不译】\n\
文本：【槽 {如果 真} 与 \\】 与 \\{ 保义】\n\
名 引 = `反引壳 如果 不译`\n\
尝试 { 错：【错 且 不译】 } 接住 (e) { 文本：e }\n\
如果 真 {\n\
  名 长度 = 1\n\
  文本：长度\n\
}\n\
名 长 = 长度(【abc】)\n";
    let fp = dir.join("夹具.tsnow");
    std::fs::write(&fp, fixture).unwrap();
    let fe = dir.join("夹具英.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        fp.to_str().unwrap(),
        fe.to_str().unwrap(),
    ]);
    assert!(
        done.status.success(),
        "夹具转写失败：{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let en = std::fs::read_to_string(&fe).unwrap();
    assert!(en.contains("fn 双(甲) { result 甲 }"), "函数/结果 须译：{en}");
    assert!(en.contains("catch (e)"), "接住 须译：{en}");
    assert!(en.contains("【壳内 如果 真 不译】"), "壳内须逐字不动：{en}");
    assert!(
        en.contains("【槽 {if true} 与 \\】 与 \\{ 保义】"),
        "槽内须按代码译、转义须保义：{en}"
    );
    assert!(en.contains("name 如果工具"), "关键字前缀标识符不得被切：{en}");
    assert!(
        en.contains("name 长 = length(【abc】)"),
        "块外未遮蔽内置名须译：{en}"
    );
    assert!(
        en.contains("text：长度"),
        "块内被遮蔽内置名不得译（作用域感知）：{en}"
    );
    assert!(en.contains("name 长度 = 1"), "块内绑定名不得被译：{en}");
    assert!(en.contains("`反引壳 如果 不译`"), "反引壳内须逐字不动：{en}");
    let fz = dir.join("夹具回中.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "中",
        fe.to_str().unwrap(),
        fz.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    assert_eq!(std::fs::read_to_string(&fz).unwrap(), fixture, "夹具往返须逐字");

    // 形态非法与用法错：显式中文诊断、非零出口
    let bad = dir.join("坏.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "法",
        fp.to_str().unwrap(),
        bad.to_str().unwrap(),
    ]);
    assert!(!done.status.success(), "非法形态须失败");
    assert!(
        String::from_utf8_lossy(&done.stderr).contains("双语转写 无效"),
        "非法形态诊断须为「双语转写 无效」"
    );
    let done = run(&["示例/双语转写.tsnow", "英", fp.to_str().unwrap()]);
    assert!(!done.status.success(), "缺参须失败");

    eprintln!(
        "D359 双语转写：117 题 {} token 逐字守恒；右栏类骨架同构；树/VM 同产物；往返/幂等/夹具绿",
        lt.len()
    );
}

/// D366：A2 双语转写 v2——作用域感知（遮蔽不译）。取经 Go spec 作用域（预声明
/// 标识符 universe block、内层重声明遮蔽、变量作用域「声明点→最内层块止」）、
/// rust-analyzer rename.showConflicts（改语义即警告）、PEP 8/wemake（内置遮蔽普遍
/// 事实）、cargo fix（只改确定处）。Oracle：译英产物与原程序树/VM 输出逐字同。
/// 夹具：块内/参数/循环/接住遮蔽＋块外未遮蔽照译；双向等价类；顶层函数前向；
/// 壳内/注释不译、槽内译；幂等/单形态往返；薄壳 --版本/--检查 契约。
#[test]
fn d366_bilingual_scope() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    fn run(args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }

    let dir = root.join("build/vm-sandbox/d366");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 夹具 B：块内/参数/循环/接住遮蔽；块外未遮蔽内置照译（可运行，Oracle）
    let b = "名 甲 = 长度(【abc】)\n\
如果 真 {\n\
  名 长度 = 5\n\
  甲 = 甲 + 长度\n\
}\n\
函数 双(长度) { 结果 长度 * 2 }\n\
名 乙 = 双(4)\n\
名 r = 0\n\
循环 长度 从 1 到 3 { r = r + 长度 }\n\
名 e = 0\n\
尝试 { 错：【炸】 } 接住 (长度) { e = 1 }\n\
名 丙 = 长度(【abcd】)\n\
文本：甲\n\
文本：乙\n\
文本：r\n\
文本：e\n\
文本：丙\n";
    let bp = dir.join("b.tsnow");
    std::fs::write(&bp, b).unwrap();
    let ben = dir.join("b.en.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        bp.to_str().unwrap(),
        ben.to_str().unwrap(),
    ]);
    assert!(done.status.success(), "B 转写失败：{}", err(&done));
    let en = std::fs::read_to_string(&ben).unwrap();
    assert!(en.contains("name 甲 = length(【abc】)"), "块外内置须译：{en}");
    assert!(en.contains("name 长度 = 5"), "块内绑定不得译：{en}");
    assert!(en.contains("甲 = 甲 + 长度"), "块内引用不得译：{en}");
    assert!(en.contains("fn 双(长度)"), "参数名不得译：{en}");
    assert!(en.contains("result 长度 * 2"), "参数引用不得译：{en}");
    assert!(en.contains("loop 长度 from 1 to 3"), "循环变量不得译：{en}");
    assert!(en.contains("r = r + 长度"), "循环体引用不得译：{en}");
    assert!(en.contains("catch (长度)"), "接住绑定不得译：{en}");
    assert!(en.contains("name 丙 = length(【abcd】)"), "块外内置须译：{en}");
    // Oracle：原程序与译英程序输出逐字同（VM/树双后端）
    let o0 = run(&[bp.to_str().unwrap()]);
    assert!(o0.status.success(), "原程序须可跑：{}", err(&o0));
    let o1 = run(&[ben.to_str().unwrap()]);
    assert!(o1.status.success(), "译英程序须可跑：{}", err(&o1));
    assert_eq!(
        out(&o0),
        out(&o1),
        "Oracle：译英产物输出须与原程序逐字同"
    );
    let ot = run(&["--tree", bp.to_str().unwrap()]);
    let ot2 = run(&["--tree", ben.to_str().unwrap()]);
    assert_eq!(
        out(&ot),
        out(&ot2),
        "Oracle：树后端译英输出须与原程序逐字同"
    );

    // 夹具 C：双向等价类——英文形绑定 length 时中文形 长度 也不得译
    let c = "名 length = 2\n\
文本：长度(【abcd】)\n";
    let cp = dir.join("c.tsnow");
    std::fs::write(&cp, c).unwrap();
    let cen = dir.join("c.en.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        cp.to_str().unwrap(),
        cen.to_str().unwrap(),
    ]);
    assert!(done.status.success(), "C 转写失败：{}", err(&done));
    let cen_s = std::fs::read_to_string(&cen).unwrap();
    assert!(
        cen_s.contains("text：长度(【abcd】)"),
        "目标形 length 被绑定 ⇒ 源形 长度 不得译（双向）：{cen_s}"
    );
    let oc0 = run(&[cp.to_str().unwrap()]);
    let oc1 = run(&[cen.to_str().unwrap()]);
    assert_eq!(
        out(&oc0),
        out(&oc1),
        "Oracle：双向夹具译后输出须同（误译即运行错）"
    );

    // 夹具 D：顶层函数前向/提升——长度 定义在 甲 之后，甲 体内引用不译
    let d = "函数 甲() { 结果 长度(【ab】) }\n\
函数 长度(x) { 结果 x }\n\
文本：甲()\n";
    let dp = dir.join("d.tsnow");
    std::fs::write(&dp, d).unwrap();
    let den = dir.join("d.en.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        dp.to_str().unwrap(),
        den.to_str().unwrap(),
    ]);
    assert!(done.status.success(), "D 转写失败：{}", err(&done));
    let den_s = std::fs::read_to_string(&den).unwrap();
    assert!(
        den_s.contains("fn 甲() { result 长度(【ab】) }"),
        "顶层函数前向遮蔽，体内引用不得译：{den_s}"
    );
    assert!(
        den_s.contains("fn 长度(x) { result x }"),
        "函数名本身不得译：{den_s}"
    );
    let od0 = run(&[dp.to_str().unwrap()]);
    let od1 = run(&[den.to_str().unwrap()]);
    assert_eq!(out(&od0), out(&od1), "Oracle：前向夹具译后输出须同");

    // 夹具 E：壳内/注释不译；槽内按代码译（含字面嵌套壳）
    let e = "文本：【长度 如果 不译】\n\
文本：【{长度(【abc】)}】\n\
注释：长度 如果 不动\n";
    let ep = dir.join("e.tsnow");
    std::fs::write(&ep, e).unwrap();
    let een = dir.join("e.en.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        ep.to_str().unwrap(),
        een.to_str().unwrap(),
    ]);
    assert!(done.status.success(), "E 转写失败：{}", err(&done));
    let een_s = std::fs::read_to_string(&een).unwrap();
    assert!(
        een_s.contains("【长度 如果 不译】"),
        "壳内须逐字不动：{een_s}"
    );
    assert!(
        een_s.contains("【{length(【abc】)}】"),
        "槽内须按代码译且嵌套壳保义：{een_s}"
    );
    assert!(
        een_s.contains("comment：长度 如果 不动"),
        "注释关键字须译、正文须逐字不动：{een_s}"
    );
    let oe0 = run(&[ep.to_str().unwrap()]);
    let oe1 = run(&[een.to_str().unwrap()]);
    assert_eq!(out(&oe0), out(&oe1), "Oracle：壳槽夹具译后输出须同");

    // 幂等：译英∘译英 = 译英；单形态往返：译中(译英(B)) = B（逐字节）
    let ben2 = dir.join("b.en2.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "英",
        ben.to_str().unwrap(),
        ben2.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    assert_eq!(
        std::fs::read_to_string(&ben2).unwrap(),
        en,
        "译英须幂等（含遮蔽判定，英文形关键字也须识别）"
    );
    let bzh = dir.join("b.zh.tsnow");
    let done = run(&[
        "示例/双语转写.tsnow",
        "中",
        ben.to_str().unwrap(),
        bzh.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    assert_eq!(
        std::fs::read_to_string(&bzh).unwrap(),
        b,
        "单形态往返须逐字节回原文"
    );

    // 薄壳契约：--版本／--检查（已单形 0、未单形非零且打印文件名）
    let v = run(&["示例/双语转写.tsnow", "--版本"]);
    assert!(v.status.success());
    assert!(
        out(&v).contains("双语转写 2"),
        "--版本 须打印转写器版本：{}",
        out(&v)
    );
    let ok = run(&[
        "示例/双语转写.tsnow",
        "--检查",
        "英",
        ben.to_str().unwrap(),
    ]);
    assert!(ok.status.success(), "已单形应 exit 0：{}", err(&ok));
    let bad = run(&[
        "示例/双语转写.tsnow",
        "--检查",
        "英",
        bp.to_str().unwrap(),
    ]);
    assert!(!bad.status.success(), "未单形应非零出口");
    assert!(
        out(&bad).contains("b.tsnow"),
        "未单形须打印差异文件名：{}",
        out(&bad)
    );

    eprintln!(
        "D366 作用域感知：Oracle 五夹具（块内/参数/循环/接住、双向、前向、壳槽）树/VM 同；幂等/往返/薄壳契约绿"
    );
}

/// D361：F 弧 v1 规范形——行保持空白规范化。117 题＋四真实源 token（tag/lex/line）
/// 逐字守恒、行数守恒、幂等、树/VM 同产物；--检查 退出码、--版本 契约、夹具逐字。
/// 取经 gofmt（-l/-w 三态）＋Black（零配置/稳定窗）＋rustfmt（--check 退出码）。
#[test]
fn d361_formatter() {
    use std::process::Command;

    fn run(args: &[&str]) -> std::process::Output {
        // 显式锚仓库根与库搜索路径——不依赖调用器 cwd／继承的 TANSNOW_LIB，
        // 跨 WSL↔Windows／不同启动目录运行测试时不因外部路径形态误伤。
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn tokens(path: &std::path::Path) -> Vec<(String, String, usize)> {
        let out = run(&["--tokens", &path.to_string_lossy()]);
        assert!(
            out.status.success(),
            "{} 词法失败：{}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let p: Vec<&str> = l.split('\t').collect();
                if p.len() < 3 {
                    return None;
                }
                Some((p[0].to_string(), p[1].to_string(), p[2].parse().unwrap()))
            })
            .collect()
    }
    fn first_diff<T: std::fmt::Debug + PartialEq>(a: &[T], b: &[T]) -> String {
        for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
            if x != y {
                return format!("第 {} 项：{:?} != {:?}", i, x, y);
            }
        }
        format!("长度 {} != {}", a.len(), b.len())
    }
    fn lines(path: &std::path::Path) -> usize {
        std::fs::read_to_string(path).unwrap().lines().count()
    }

    let dir = std::path::Path::new("build/vm-sandbox/d361");
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();

    // 117 题白名单左栏拼成语料
    let cases = common::extract_cases();
    let mut corpus = String::new();
    for id in common::WHITELIST {
        let c = cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("题集缺 {id}"));
        corpus.push_str(&c.program);
        corpus.push('\n');
    }
    let lp = dir.join("语料.tsnow");
    std::fs::write(&lp, &corpus).unwrap();

    let vm = dir.join("语料.vm.tsnow");
    let tree = dir.join("语料.tree.tsnow");
    let done = run(&[
        "示例/规范.tsnow",
        lp.to_str().unwrap(),
        vm.to_str().unwrap(),
    ]);
    assert!(
        done.status.success(),
        "VM 规范化失败：{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let done = run(&[
        "--tree",
        "示例/规范.tsnow",
        lp.to_str().unwrap(),
        tree.to_str().unwrap(),
    ]);
    assert!(
        done.status.success(),
        "树规范化失败：{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&vm).unwrap(),
        std::fs::read_to_string(&tree).unwrap(),
        "树/VM 规范化产物须逐字节同"
    );

    let (a, b) = (tokens(&lp), tokens(&vm));
    assert!(a == b, "117 题规范化后 token 须逐字守恒：{}", first_diff(&a, &b));
    assert_eq!(lines(&lp), lines(&vm), "行数须守恒");

    let vm2 = dir.join("语料.vm2.tsnow");
    let done = run(&[
        "示例/规范.tsnow",
        vm.to_str().unwrap(),
        vm2.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    assert_eq!(
        std::fs::read_to_string(&vm).unwrap(),
        std::fs::read_to_string(&vm2).unwrap(),
        "规范化须幂等"
    );

    // 真实源：库/CSV、库/编码、示例/体检、示例/双语转写
    for rel in [
        "库/CSV.tsnow",
        "库/编码.tsnow",
        "示例/体检.tsnow",
        "示例/双语转写.tsnow",
    ] {
        let src = std::path::Path::new(rel);
        let out = dir.join(format!(
            "{}.out.tsnow",
            src.file_stem().unwrap().to_string_lossy()
        ));
        let done = run(&[
            "示例/规范.tsnow",
            rel,
            out.to_str().unwrap(),
        ]);
        assert!(
            done.status.success(),
            "{} 规范化失败：{}",
            rel,
            String::from_utf8_lossy(&done.stderr)
        );
        let (x, y) = (tokens(src), tokens(&out));
        assert!(x == y, "{} 规范化后 token 须逐字守恒：{}", rel, first_diff(&x, &y));
        assert_eq!(lines(src), lines(&out), "{} 行数须守恒", rel);
    }

    // 夹具：注释/壳内空格保留，代码空格压一，4→2 缩进，行首闭括号减一，槽内按代码
    let fixture = r#"注释：注释正文  两个空格保留，行尾空白去掉
函数 加(甲, 乙) {
    名 和 = 甲     + 乙
    如果 和 > 0 {
        文本：【壳内  两个空格  保留】
    } 否则 {
        文本：【槽 {1  +  2} 与 \】 与 \{】
    }
    结果 和
}
如果 真 ｛
    文本：【全角括号】
｝
名 表 = [
  1,
  2
]
"#;
    let fixture = fixture.replacen("去掉\n", "去掉   \n", 1);
    let want = r#"注释：注释正文  两个空格保留，行尾空白去掉
函数 加(甲, 乙) {
  名 和 = 甲 + 乙
  如果 和 > 0 {
    文本：【壳内  两个空格  保留】
  } 否则 {
    文本：【槽 {1 + 2} 与 \】 与 \{】
  }
  结果 和
}
如果 真 ｛
  文本：【全角括号】
｝
名 表 = [
  1,
  2
]
"#;
    let fp = dir.join("夹具.tsnow");
    let fo = dir.join("夹具.out.tsnow");
    std::fs::write(&fp, fixture).unwrap();
    let done = run(&[
        "示例/规范.tsnow",
        fp.to_str().unwrap(),
        fo.to_str().unwrap(),
    ]);
    assert!(done.status.success());
    assert_eq!(std::fs::read_to_string(&fo).unwrap(), want, "夹具输出须逐字");

    // --检查：规范件出口 0；脏件非零且打印文件名
    let done = run(&[
        "示例/规范.tsnow",
        "--检查",
        fo.to_str().unwrap(),
    ]);
    assert!(done.status.success(), "规范件 --检查 应出口 0");
    assert!(done.stdout.is_empty(), "规范件 --检查 不应打印文件名");
    let done = run(&[
        "示例/规范.tsnow",
        "--检查",
        fp.to_str().unwrap(),
    ]);
    assert!(!done.status.success(), "脏件 --检查 应非零出口");
    assert!(
        String::from_utf8_lossy(&done.stdout).contains("夹具.tsnow"),
        "脏件 --检查 应打印文件名，实得：{}",
        String::from_utf8_lossy(&done.stdout)
    );

    // --版本 与用法错
    let done = run(&["示例/规范.tsnow", "--版本"]);
    assert!(done.status.success());
    assert_eq!(
        String::from_utf8_lossy(&done.stdout).trim(),
        "规范版本 2",
        "--版本 契约"
    );
    let done = run(&["示例/规范.tsnow"]);
    assert!(!done.status.success(), "缺参应失败");
    assert!(
        String::from_utf8_lossy(&done.stderr).contains("规范 无效"),
        "缺参诊断须为「规范 无效」"
    );
    let done = run(&["示例/规范.tsnow", "--检查"]);
    assert!(!done.status.success(), "--检查 缺文件应失败");

    eprintln!(
        "D361 规范形：117 题 {} token 守恒＋四真实源；树/VM 同产物；幂等；夹具/检查/版本绿",
        a.len()
    );
}

/// D364 闸：规范器嵌套壳层计数。
///
/// 缘起＝P3 一次性规范化 dry 跑只报 `库/模板.tsnow` 一件，细看却是规范器错：
/// 壳内再出现 `【…】`（如 `【去空白(段【0】)】`）时，内层 `】` 把外层壳提前弹掉，
/// 紧随的 `)` 被当代码括号计深，整篇缩进逐行漂移——token/行数仍守恒，D361 抓不到。
/// 取经：gofmt 幂等（同输入恒同输出）、rustfmt「格式器对 token 流负责」、Sphinx 显式
/// 豁免而非静默。弃：只在注释写「壳内可嵌套」不测。
#[test]
fn d364_formatter_nested() {
    use std::process::Command;

    fn run(args: &[&str]) -> std::process::Output {
        // 显式锚仓库根与库搜索路径——不依赖调用器 cwd／继承的 TANSNOW_LIB，
        // 跨 WSL↔Windows／不同启动目录运行测试时不因外部路径形态误伤。
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn tokens(path: &std::path::Path) -> Vec<(String, String, usize)> {
        let out = run(&["--tokens", &path.to_string_lossy()]);
        assert!(
            out.status.success(),
            "{} 词法失败：{}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let p: Vec<&str> = l.split('\t').collect();
                if p.len() < 3 {
                    return None;
                }
                Some((p[0].to_string(), p[1].to_string(), p[2].parse().unwrap()))
            })
            .collect()
    }

    let dir = std::path::Path::new("build/vm-sandbox/d364");
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();

    // 一、规范件含嵌套壳：输出须逐字等于输入（修复前会整体浅 2 格）
    let clean = "函数 f(栈, 段) {\n  值 = 栈【k】【去空白(段【0】)】\n  乙 = 真\n}\n";
    let cp = dir.join("嵌套.clean.tsnow");
    let co = dir.join("嵌套.clean.out.tsnow");
    std::fs::write(&cp, clean).unwrap();
    let done = run(&[
        "示例/规范.tsnow",
        cp.to_str().unwrap(),
        co.to_str().unwrap(),
    ]);
    assert!(done.status.success(), "嵌套壳规范化失败：{}", String::from_utf8_lossy(&done.stderr));
    assert_eq!(std::fs::read_to_string(&co).unwrap(), clean, "规范件含嵌套壳须逐字不变");

    // 二、脏件（4 格缩进）＋嵌套壳：缩进压到 2 格，token 守恒，幂等
    let dirty = "函数 f(栈, 段) {\n    值 = 栈【k】【去空白(段【0】)】\n    乙 = 真\n}\n";
    let want = "函数 f(栈, 段) {\n  值 = 栈【k】【去空白(段【0】)】\n  乙 = 真\n}\n";
    let dp = dir.join("嵌套.dirty.tsnow");
    let dop = dir.join("嵌套.dirty.out.tsnow");
    let dop2 = dir.join("嵌套.dirty.out2.tsnow");
    std::fs::write(&dp, dirty).unwrap();
    let done = run(&["示例/规范.tsnow", dp.to_str().unwrap(), dop.to_str().unwrap()]);
    assert!(done.status.success());
    assert_eq!(std::fs::read_to_string(&dop).unwrap(), want, "脏件缩进须压到 2 格且不漂移");
    assert!(tokens(&dp) == tokens(&dop), "嵌套壳规范化须 token 守恒");
    let done = run(&["示例/规范.tsnow", dop.to_str().unwrap(), dop2.to_str().unwrap()]);
    assert!(done.status.success());
    assert_eq!(std::fs::read_to_string(&dop).unwrap(), std::fs::read_to_string(&dop2).unwrap());

    // 三、单行双层壳 `表【a【b】c】`：外层闭合后紧邻行缩进正确
    let two = "函数 g(表) {\n  甲 = 表【a【b】c】\n  乙 = 真\n}\n";
    let tp = dir.join("双壳.tsnow");
    let to = dir.join("双壳.out.tsnow");
    std::fs::write(&tp, two).unwrap();
    let done = run(&["示例/规范.tsnow", tp.to_str().unwrap(), to.to_str().unwrap()]);
    assert!(done.status.success());
    assert_eq!(std::fs::read_to_string(&to).unwrap(), two, "双壳单行不得吞掉外层壳");

    // 四、全量：库/ 与 示例/ 全部 .tsnow 恒规范（--检查 零差异、stdout 空）
    let mut all: Vec<String> = vec![];
    for sub in ["库", "示例"] {
        let mut names: Vec<String> = std::fs::read_dir(sub)
            .expect("库/示例目录")
            .map(|e| e.expect("目录项").path())
            .filter(|p| p.extension().map(|x| x == "tsnow").unwrap_or(false))
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        names.sort();
        all.extend(names);
    }
    assert_eq!(all.len(), 49, "库 43＋示例 6 共 49 件，实得 {}", all.len());
    let mut args: Vec<&str> = vec!["示例/规范.tsnow", "--检查"];
    args.extend(all.iter().map(|s| s.as_str()));
    let done = run(&args);
    assert!(
        done.status.success(),
        "库/示例须恒规范（--检查 非零则说明有新脏件）：{}",
        String::from_utf8_lossy(&done.stdout)
    );
    assert!(
        done.stdout.is_empty(),
        "恒规范时 --检查 不应打印文件名：{}",
        String::from_utf8_lossy(&done.stdout)
    );

    eprintln!("D364 规范器嵌套壳：夹具三件逐字/守恒/幂等＋库示例 49 件恒规范");
}

/// D363 闸一：活文档范围串扫描——全仓 `.md` 的 `D001–DNNN` 宣言必须等于台账上界。
///
/// 缘起＝D356 只把「版本/上界/工作树/发布锚」四键机器化；重新理解 D356–D362 时又检出
/// `docs/题集围栏目录.md` TL10 仍写 `D001–D355`（僵化 7 批）、四处活文档的串在 D362 后
/// 靠人工回对。根因同类：文档手写「从 D001 到当前」的宣言，写了就忘。
/// 取经：Sphinx toctree（全文档须可达）；Rust tidy（每条检查一个具名项、清单可枚举）；
/// ADR 状态字段（状态显式）。弃：让每个文件自己声明上界（N 处复制）。
/// 历史叙述里的旧上界逐条登记 `tests/live_range_baseline.txt`（文件|串|理由）：
/// 新增未登记即红、登记项不再出现也红（只许减不许增）。
#[test]
fn d363_live_range_sweep() {
    use std::collections::BTreeSet;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let max = d340_ledger_entries(&ledger).last().expect("台账非空").0;
    let current = format!("D001–D{:03}", max);

    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let mut items: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .expect("读目录")
            .map(|e| e.expect("目录项").path())
            .collect();
        items.sort();
        for p in items {
            if p.is_dir() {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if matches!(name.as_str(), "target" | "build" | "build_tmp" | ".git") {
                    continue;
                }
                walk(&p, out);
            } else if p.extension().map(|e| e == "md").unwrap_or(false) {
                out.push(p);
            }
        }
    }
    let mut files = vec![];
    walk(root, &mut files);

    let mut found: Vec<(String, String)> = vec![];
    let mut current_hits = 0usize;
    for f in &files {
        let rel = f
            .strip_prefix(root)
            .expect("相对路径")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(f).expect("读 md");
        let mut pos = 0usize;
        while let Some(relpos) = text[pos..].find("D001–D") {
            let at = pos + relpos;
            let digits_at = at + "D001–D".len();
            if let Some(d3) = text.get(digits_at..digits_at + 3) {
                if d3.chars().all(|c| c.is_ascii_digit()) {
                    let s = format!("D001–D{}", d3);
                    if s == current {
                        current_hits += 1;
                    } else {
                        found.push((rel.clone(), s));
                    }
                }
            }
            pos = at + "D001–D".len();
        }
    }

    let baseline_text = std::fs::read_to_string(root.join("tests/live_range_baseline.txt"))
        .expect("D363 范围串基线在册");
    let mut baseline: BTreeSet<(String, String)> = BTreeSet::new();
    for line in baseline_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('|');
        let (Some(f), Some(s), Some(_why)) = (parts.next(), parts.next(), parts.next()) else {
            panic!("基线行格式须为 文件|串|理由：{}", line);
        };
        baseline.insert((f.trim().to_string(), s.trim().to_string()));
    }

    let hit: BTreeSet<(String, String)> = found.iter().cloned().collect();
    let unregistered: Vec<String> = hit
        .iter()
        .filter(|(f, s)| !baseline.contains(&(f.clone(), s.clone())))
        .map(|(f, s)| format!("{} | {}", f, s))
        .collect();
    let expired: Vec<String> = baseline
        .iter()
        .filter(|(f, s)| {
            // 公开导出树不含内部档案/历史文档：其基线条目随文件缺席，不算过期。
            if internal_docs_absent() && !root.join(f).exists() {
                return false;
            }
            !hit.contains(&(f.clone(), s.clone()))
        })
        .map(|(f, s)| format!("{} | {}", f, s))
        .collect();
    assert!(
        unregistered.is_empty(),
        "未登记的旧上界宣言（活文档写 `D001–DNNN` 必须等于台账上界；历史叙述请登记 tests/live_range_baseline.txt）：\n{}",
        unregistered.join("\n")
    );
    assert!(
        expired.is_empty(),
        "过期基线条目（该处已无此串，删基线行）：\n{}",
        expired.join("\n")
    );
    assert!(
        current_hits >= 4,
        "现行上界 {} 应至少出现在四处活文档，实见 {}",
        current,
        current_hits
    );

    eprintln!(
        "D363 范围串：现行 {} 处、历史 {} 处（基线 {} 条）",
        current_hits,
        found.len(),
        baseline.len()
    );
}

/// D363 闸二：文档索引完整性——docs/ 顶层每个 md 必被 docs/README.md 点名；
/// 示例/ 每个 .tsnow 必被 示例/README.md 点名。
///
/// 取经：Sphinx「document isn't included in any toctree」WARNING 与 `:orphan:` 显式豁免；
/// Rust tidy 的「triagebot.toml 引用路径必须存在」。弃：靠作者记得更新索引
/// （D359/D361 新增两件时，档案 §十一 与 docs/README 都没跟上）。
#[test]
fn d363_doc_index() {
    if internal_docs_absent() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    // 显式豁免：确需不索引的 docs 顶层件写在此（Sphinx `:orphan:` 同形）。
    const ORPHAN_DOCS: &[&str] = &[];

    let docs_readme =
        std::fs::read_to_string(root.join("docs/README.md")).expect("docs 索引在册");
    let mut missing: Vec<String> = vec![];
    for entry in std::fs::read_dir(root.join("docs")).expect("docs 在册") {
        let p = entry.expect("目录项").path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if !name.ends_with(".md") || name == "README.md" {
            continue;
        }
        if ORPHAN_DOCS.contains(&name.as_str()) {
            continue;
        }
        if !docs_readme.contains(&name) {
            missing.push(format!("docs/{}", name));
        }
    }
    missing.sort();
    assert!(
        missing.is_empty(),
        "docs/ 顶层文档未进 docs/README.md 现行索引（不可达即警告；确需豁免请写入 ORPHAN_DOCS）：\n{}",
        missing.join("\n")
    );

    let shili_readme =
        std::fs::read_to_string(root.join("示例/README.md")).expect("示例索引在册");
    let mut missing_ex: Vec<String> = vec![];
    for entry in std::fs::read_dir(root.join("示例")).expect("示例在册") {
        let p = entry.expect("目录项").path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if !name.ends_with(".tsnow") {
            continue;
        }
        if !shili_readme.contains(&name) {
            missing_ex.push(format!("示例/{}", name));
        }
    }
    missing_ex.sort();
    assert!(
        missing_ex.is_empty(),
        "示例/ 新件未进 示例/README.md：\n{}",
        missing_ex.join("\n")
    );

    // 档案 §十一 文件地图：docs 顶层与示例件必须被点名（同一份清单三处可达）。
    let hans = std::fs::read_to_string(root.join("docs/工作区档案.md")).expect("档案在册");
    let mut missing_map: Vec<String> = vec![];
    let mut docs_count = 0usize;
    for entry in std::fs::read_dir(root.join("docs")).expect("docs 在册") {
        let p = entry.expect("目录项").path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if !name.ends_with(".md") || name == "README.md" {
            continue;
        }
        docs_count += 1;
        if !hans.contains(&name) {
            missing_map.push(format!("档案 §十一 缺 docs/{}", name));
        }
    }
    let mut ex_count = 0usize;
    for entry in std::fs::read_dir(root.join("示例")).expect("示例在册") {
        let p = entry.expect("目录项").path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if !name.ends_with(".tsnow") {
            continue;
        }
        ex_count += 1;
        if !hans.contains(&name) {
            missing_map.push(format!("档案 §十一 缺 示例/{}", name));
        }
    }
    assert!(
        missing_map.is_empty(),
        "档案 §十一 文件地图与索引不同步：\n{}",
        missing_map.join("\n")
    );

    // 2026-12-15 广度 review：四象限导航完备——docs 顶层各 md（自身与 README 除外）
    // 须同时被 docs/文档地图.md 与 docs/项目总览.md §七 点名（避免新文档只进 README 不进导航）。
    let mapdoc = std::fs::read_to_string(root.join("docs/文档地图.md")).expect("文档地图在册");
    let overview = std::fs::read_to_string(root.join("docs/项目总览.md")).expect("总览在册");
    let mut nav_missing: Vec<String> = vec![];
    for entry in std::fs::read_dir(root.join("docs")).expect("docs 在册") {
        let p = entry.expect("目录项").path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if !name.ends_with(".md") || name == "README.md" {
            continue;
        }
        if name != "文档地图.md" && !mapdoc.contains(&name) {
            nav_missing.push(format!("文档地图缺 docs/{name}"));
        }
        if name != "项目总览.md" && !overview.contains(&name) {
            nav_missing.push(format!("项目总览 §七缺 docs/{name}"));
        }
    }
    assert!(
        nav_missing.is_empty(),
        "文档导航不完整（docs 顶层 md 须入文档地图与总览 §七）：\n{}",
        nav_missing.join("\n")
    );

    eprintln!(
        "D363 索引：docs 顶层 {} 件、示例 {} 件均可达（docs/README、示例/README、档案 §十一 三处）",
        docs_count, ex_count
    );
}

/// D363 闸三：仓外笔记闸——D343／D362 记债「仓外笔记无机器闸」。
///
/// 只在 `TANSNOW_NOTES` 指向笔记目录时执行；未设打印 SKIP 理由（Go `t.Skip(reason)`／
/// CPython `requires_resource` 取经：外部资源不随仓分发，缺席不算红）。
/// 设了则验：最新 `现状总结-*.md` 与 `阅读档案.md` 含当前 VERSION 与法律上界 `DNNN`。
#[test]
fn d363_outside_notes() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let Ok(dir) = std::env::var("TANSNOW_NOTES") else {
        eprintln!("D363 仓外笔记：SKIP（TANSNOW_NOTES 未设；仓外件不随仓分发，缺席不算红）");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    assert!(dir.is_dir(), "TANSNOW_NOTES 目录不存在：{}", dir.display());
    let ledger = std::fs::read_to_string(root.join("设计决策.md")).expect("台账在册");
    let max = d340_ledger_entries(&ledger).last().expect("台账非空").0;
    let version = std::fs::read_to_string(root.join("VERSION"))
        .expect("VERSION 在册")
        .trim()
        .to_string();
    let dmax = format!("D{}", max);

    let mut summaries: Vec<std::path::PathBuf> = vec![];
    for entry in std::fs::read_dir(&dir).expect("笔记目录可读") {
        let p = entry.expect("目录项").path();
        if let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) {
            if name.starts_with("现状总结-") && name.ends_with(".md") {
                summaries.push(p);
            }
        }
    }
    summaries.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    let latest = summaries.last().expect("现状总结-*.md 在册");
    let text = std::fs::read_to_string(latest).expect("读现状总结");
    assert!(
        text.contains(&dmax),
        "最新现状总结未含法律上界 {}（{}）",
        dmax,
        latest.display()
    );
    assert!(
        text.contains(&version),
        "最新现状总结未含版本 {}（{}）",
        version,
        latest.display()
    );

    let jilu = std::fs::read_to_string(dir.join("阅读档案.md")).expect("阅读档案.md 在册");
    assert!(jilu.contains(&dmax), "阅读档案未含法律上界 {}", dmax);
    eprintln!(
        "D363 仓外笔记：{} 与 阅读档案 均含 {}／{}",
        latest.display(),
        dmax,
        version
    );
}

/// D367：D 弧 v1 一致性运行器——题面即单一事实源。取经 TAP14（计划/ok/not ok/
/// SKIP/诊断行）、JUnit XML（testsuites/testsuite/testcase、failure/skipped）、
/// test262 negative phase（词法/运行期两相，v1 只判出口）、libtest json 与 go
/// test2json（一题一记录）。验收：TAP/JUnit/JSON 三形一源；正向逐行、负向判出口；
/// 无期望/自由/外部/夹具面 SKIP 带理由；a64 v1.6 起真跑（环境缺则明示 SKIP）；有败退出 1；实仓 Q 章前 5 绿。
#[test]
fn d367_consistency_runner() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_tansnow");
    fn run(args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }

    let dir = root.join("build/vm-sandbox/d367");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fixture = dir.join("夹具.md");
    std::fs::write(
        &fixture,
        r#"## 第 0 章 夹具（5 题）

### Q901 过
- 结果意向：
  ```
  你好
  ```
- 梦码：
文本：【你好】

### Q902 败
- 结果意向：
  ```
  甲
  ```
- 梦码：
文本：【乙】

### Q903 负
- 结果意向：
  ```
  运行时错误：除以零（第 1 行）
  ```
- 梦码：
文本：1 / 0

### Q904 无期望
- 梦码：
文本：【丙】

### Q905 自由
- 结果意向：
  ```
  〔自由〕
  ```
- 梦码：
文本：【丁】
"#,
    )
    .unwrap();
    let trace = dir.join("痕迹");

    let tap = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
    ]);
    let t = out(&tap);
    assert!(!tap.status.success(), "有败题须退出 1：{t}");
    assert!(t.starts_with("TAP version 14\n"), "TAP 首行：{t}");
    assert!(t.contains("1..5"), "计划：{t}");
    assert!(t.contains("ok 1 - Q901 过"), "正向题：{t}");
    assert!(t.contains("not ok 2 - Q902 败"), "失败题：{t}");
    assert!(t.contains("# 诊断（断言）："), "失败须带诊断行（标断言/异常）：{t}");
    assert!(
        t.contains("not ok 3 - Q903 负 # TODO"),
        "负向题消息面未核须记待办：{t}"
    );
    assert!(
        t.contains("ok 4 - Q904 无期望 # SKIP"),
        "无期望题 SKIP：{t}"
    );
    assert!(
        t.contains("ok 5 - Q905 自由 # SKIP"),
        "自由意向题 SKIP：{t}"
    );
    assert!(
        t.contains("# 通过 1 失败 1 跳过 2 待办 1"),
        "四态计数：{t}"
    );
    assert!(
        t.contains("# 失败细分：断言 1 异常 0"),
        "失败二分计数：{t}"
    );

    // 三形一源：JUnit 与 JSON 的计数、态、失败元素须同源
    let junit = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
        "--格式",
        "junit",
    ]);
    let x = out(&junit);
    assert!(x.contains(r#"<?xml version="1.0" encoding="UTF-8"?>"#), "XML 头：{x}");
    assert!(
        x.contains(r#"tests="5" failures="1" errors="0" skipped="3""#),
        "JUnit 四态计数（待办计入 skipped）：{x}"
    );
    assert!(x.contains("<failure message="), "JUnit 失败元素：{x}");
    assert!(
        x.contains(r#"<skipped type="tansnow.todo""#),
        "JUnit 待办元素（type 区分跳过种类）：{x}"
    );
    assert!(
        x.contains(r#"<property name="todo" value="1"/>"#),
        "JUnit properties 须给待办计数：{x}"
    );
    assert!(x.contains(r#"<testcase classname="Q" name="Q901 过""#), "JUnit 用例：{x}");
    let json = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
        "--格式",
        "json",
    ]);
    let j = out(&json);
    assert!(
        j.contains(r#""tests":5"#) && j.contains(r#""failures":1"#),
        "JSON 计数：{j}"
    );
    assert!(j.contains(r#""todo":1"#), "JSON 待办计数：{j}");
    assert!(j.contains(r#""status":"fail""#), "JSON 失败态：{j}");
    assert!(
        j.contains(r#""status":"todo""#) && j.contains(r#""kind":"assert""#),
        "JSON 四态与失败二分：{j}"
    );

    // v1.6 a64 真接：有 WSL/qemu 时交叉编译＋qemu 真跑（与 VM 同 fixture 同结果），
    // 无 WSL/qemu 时诚实记「环境不可用」SKIP（不冒充过、不算败）。
    let a64 = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--后端",
        "a64",
        "--留痕",
        trace.to_str().unwrap(),
    ]);
    let a = out(&a64);
    if a.contains("a64 环境不可用") {
        assert!(a64.status.success(), "a64 环境缺席全 SKIP 应退出 0：{a}");
        assert!(
            a.contains("# 通过 0 失败 0 跳过 5 待办 0"),
            "a64 环境缺席计数：{a}"
        );
        assert!(
            !(common::require_real() && a.contains("a64 环境不可用")),
            "TANSNOW_REQUIRE_REAL=1 下 a64 不得因环境缺席而跳过"
        );
    } else {
        assert!(!a64.status.success(), "夹具有 Q902 败题，a64 应退出 1：{a}");
        assert!(a.contains("ok 1 - Q901 过"), "a64 Q901 应真过：{a}");
        assert!(a.contains("not ok 2 - Q902 败"), "a64 Q902 应真判败：{a}");
        assert!(
            a.contains("# 通过 1 失败 1 跳过 2 待办 1"),
            "a64 与 VM 同 fixture 四态计数应一致：{a}"
        );
    }
    // --后端 非法值显式报错（不再静默当 vm 跑）
    let bad_b = run(&["示例/一致.tsnow", "--后端", "bogus", "--被测", bin]);
    assert!(!bad_b.status.success(), "--后端 bogus 应报错退出非零");
    assert!(
        String::from_utf8_lossy(&bad_b.stderr).contains("一致 无效"),
        "非法后端错误文案：{}",
        String::from_utf8_lossy(&bad_b.stderr)
    );

    // 确定性：同输入两次 TAP 逐字同
    let tap2 = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
    ]);
    assert_eq!(t, out(&tap2), "同输入两次输出须逐字同");

    // 实仓冒烟：梦码题集 Q 章前 5 题全绿（题面解析与执行面同真）
    let real = run(&[
        "示例/一致.tsnow",
        "--题集",
        "梦码题集.md",
        "--章",
        "Q",
        "--限",
        "5",
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
    ]);
    let r = out(&real);
    assert!(real.status.success(), "实仓 Q 前 5 应全绿：{r}");
    assert!(r.contains("ok 5 - Q005 引号里的引号"), "实仓用例：{r}");
    assert!(
        r.contains("# 通过 5 失败 0 跳过 0 待办 0"),
        "实仓计数：{r}"
    );

    eprintln!(
        "D367 一致性运行器：TAP/JUnit/JSON 三形一源、负向判出口、SKIP 带理由、a64 恒 SKIP、有败退出 1、实仓 Q 章前 5 绿"
    );
}

#[test]
fn d368_consistency_runner_v11() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_tansnow");
    fn run(args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }
    /// 从真题集里摘出单题块（零第二事实源：测的是真题面，不复刻题面）。
    fn block_of(root: &std::path::Path, id: &str) -> String {
        let text = std::fs::read_to_string(root.join("梦码题集.md")).unwrap();
        let head = format!("### {id} ");
        let mut buf = String::new();
        let mut on = false;
        for line in text.split('\n') {
            if line.starts_with("### ") {
                on = line.starts_with(&head);
            }
            if on {
                buf.push_str(line);
                buf.push('\n');
            }
        }
        assert!(!buf.is_empty(), "题集须含 {id} 题块");
        buf
    }

    let dir = root.join("build/vm-sandbox/d368");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let trace = dir.join("痕迹");

    // ① --版本
    let v = run(&["示例/一致.tsnow", "--版本"]);
    assert!(out(&v).contains("一致 1.8"), "版本面：{}", out(&v));

    // ② 夹具面／告警待办／失败二分／幂等清理／实体转义（自造 8 题）
    let fixture = dir.join("夹具.md");
    std::fs::write(
        &fixture,
        r#"## 第 0 章 夹具（8 题）

### Q911 夹具转义
- 夹具：数.txt = 【a&b<c>"d'\n第二行】
- 结果意向：
  ```
  a&b<c>"d'
  第二行
  ```
- 梦码：
名 行 = 拆行(读文件(【数.txt】))
文本：行【0】
文本：行【1】

### Q912 无夹具读文件
- 结果意向：
  ```
  x
  ```
- 梦码：
文本：读文件(【无.txt】)

### Q913 告警面
- 结果意向：
  ```
  警告：标识符疑似易混淆文字（形似拉丁字母）（第 1 行）
  正常输出
  ```
- 梦码：
文本：【正常输出】

### Q914 断言败
- 结果意向：
  ```
  甲
  ```
- 梦码：
文本：【乙】

### Q915 异常败
- 结果意向：
  ```
  甲
  ```
- 梦码：
文本：1 / 0

### Q916 幂等清理
- 结果意向：
  ```
  x
  ```
- 梦码：
建目录(【目】)
写文件(【目/甲.txt】, 【x】)
文本：读文件(【目/甲.txt】)

### Q917 转义 & <" '
- 结果意向：
  ```
  成
  ```
- 梦码：
文本：【成】

### Q918 夹具名带斜杠
- 夹具：子/目.txt = 【x】
- 结果意向：
  ```
  x
  ```
- 梦码：
文本：【x】
"#,
    )
    .unwrap();

    let tap = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
    ]);
    let t = out(&tap);
    assert!(!tap.status.success(), "有败题须退出 1：{t}");
    assert!(
        !err(&tap).contains("自检失败"),
        "自检恒激活且须通过：{}",
        err(&tap)
    );
    assert!(t.contains("1..8"), "计划：{t}");
    assert!(t.contains("ok 1 - Q911 夹具转义"), "夹具转义题：{t}");
    assert!(
        t.contains("ok 2 - Q912 无夹具读文件 # SKIP 读文件但题面未声明夹具"),
        "读文件面规则：{t}"
    );
    assert!(t.contains("not ok 3 - Q913 告警面 # TODO"), "告警面记待办：{t}");
    assert!(t.contains("not ok 4 - Q914 断言败"), "断言败：{t}");
    assert!(t.contains("# 诊断（断言）：第 1 行不符"), "断言诊断：{t}");
    assert!(t.contains("not ok 5 - Q915 异常败"), "异常败：{t}");
    assert!(t.contains("# 诊断（异常）：exit 1（期望 0）"), "异常诊断：{t}");
    assert!(t.contains("ok 6 - Q916 幂等清理"), "清理幂等题：{t}");
    assert!(t.contains("ok 7 - Q917 转义 & <\" '"), "名字实体题：{t}");
    assert!(
        t.contains("not ok 8 - Q918 夹具名带斜杠"),
        "夹具名须裸名：{t}"
    );
    assert!(
        t.contains("# 诊断（异常）：题目录准备失败：夹具名须为裸文件名"),
        "夹具名校验：{t}"
    );
    assert!(
        t.contains("# 通过 3 失败 3 跳过 1 待办 1"),
        "四态计数：{t}"
    );
    assert!(
        t.contains("# 失败细分：断言 1 异常 2"),
        "失败二分计数：{t}"
    );

    // 三形四态：JUnit 的 skipped 须以 type 区分跳与待办，properties 补第四态计数
    let junit = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
        "--格式",
        "junit",
    ]);
    let x = out(&junit);
    assert!(
        x.contains(r#"tests="8" failures="1" errors="2" skipped="2""#),
        "JUnit 四态计数：{x}"
    );
    assert!(x.contains(r#"<skipped type="tansnow.skip""#), "跳过元素：{x}");
    assert!(x.contains(r#"<skipped type="tansnow.todo""#), "待办元素：{x}");
    assert!(x.contains("<failure message="), "断言元素：{x}");
    assert!(x.contains("<error message="), "异常元素：{x}");
    assert!(
        x.contains(r#"<property name="runner" value="一致 1.8"/>"#)
            && x.contains(r#"<property name="pass" value="3"/>"#)
            && x.contains(r#"<property name="todo" value="1"/>"#),
        "properties 须补第四态：{x}"
    );
    assert!(
        x.contains(r#"name="Q917 转义 &amp; &lt;&quot; &#39;""#),
        "XML 实体转义：{x}"
    );

    let json = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
        "--格式",
        "json",
    ]);
    let j = out(&json);
    assert!(
        j.contains(r#""tests":8"#)
            && j.contains(r#""pass":3"#)
            && j.contains(r#""failures":1"#)
            && j.contains(r#""errors":2"#)
            && j.contains(r#""failed":3"#)
            && j.contains(r#""skipped":1"#)
            && j.contains(r#""todo":1"#)
            && j.contains(r#""status":"fail""#),
        "JSON 四态计数：{j}"
    );
    assert!(
        j.contains(r#""status":"todo""#)
            && j.contains(r#""kind":"assert""#)
            && j.contains(r#""kind":"error""#),
        "JSON 态与失败二分：{j}"
    );
    assert!(
        j.contains(r#""name":"转义 & <\" '""#),
        "JSON 转义：{j}"
    );

    // 幂等：题目录跑前清空 → 两次 TAP 逐字同（Q916 第二次仍须过）
    let tap2 = run(&[
        "示例/一致.tsnow",
        "--题集",
        fixture.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace.to_str().unwrap(),
    ]);
    assert_eq!(t, out(&tap2), "跑前清空后两次输出须逐字同");

    // ③ 真题面单题抽取：夹具转正、告警待办、负向转正（码＋消息）、混合题 stdout 前缀核验
    let one = |id: &str, 期望: &[&str]| {
        let p = dir.join(format!("{id}.md"));
        std::fs::write(&p, block_of(root, id)).unwrap();
        let o = run(&[
            "示例/一致.tsnow",
            "--题集",
            p.to_str().unwrap(),
            "--被测",
            bin,
            "--留痕",
            trace.to_str().unwrap(),
        ]);
        let s = out(&o);
        assert!(o.status.success(), "{id} 不应有败题：{s}");
        assert!(!err(&o).contains("自检失败"), "{id} 自检：{}", err(&o));
        for want in 期望 {
            assert!(s.contains(want), "{id} 须含「{want}」：{s}");
        }
        s
    };
    let q081 = block_of(root, "Q081");
    assert!(
        q081.contains(r#"- 夹具：梦.txt = 【第一行\n第二行】"#),
        "Q081 题面须声明夹具：{q081}"
    );
    one("Q081", &["ok 1 - Q081 数行数", "# 通过 1 失败 0 跳过 0 待办 0"]);
    one(
        "X03",
        &[
            "ok 1 - X03 李鬼字母〔安全〕 # SKIP 宿主对账：x03_confusable",
            "# 通过 0 失败 0 跳过 1 待办 0",
        ],
    );
    one(
        "Q070",
        &[
            "ok 1 - Q070 除以零",
            "# 通过 1 失败 0 跳过 0 待办 0",
        ],
    );
    one(
        "W02",
        &[
            "ok 1 - W02 错误码·单形态零改与作用域",
            "# 通过 1 失败 0 跳过 0 待办 0",
        ],
    );

    eprintln!(
        "D368 一致性运行器 v1.1：题面夹具面、读文件面规则精化、四态（过/败/跳/待办）、失败二分（断言/异常）、跑前清空幂等、三形自检恒激活、实体转义"
    );
}

/// D369：动态模式匹配·解析期脱糖（B 弧首版，零换种）。
/// 面：软关键字不误伤／全臂脱糖后再执行／幂等／告警两型／硬错三型／未命中行号／规范自洽。
#[test]
fn d369_pattern_match_desugar() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/d369");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| -> String { dir.join(name).to_string_lossy().to_string() };

    // ① 版本面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");

    // ② 库件在册（第三十一件）且库与薄壳恒规范
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["函数 脱(", "函数 转(", "函数 已脱(", "名 版本 = 【19】", "匹配 无效：第 "] {
        assert!(lib.contains(needle), "库/匹配 应含 {needle}");
    }
    let norm = run(&["示例/规范.tsnow", "--检查", "库/匹配.tsnow", "示例/脱糖.tsnow"]);
    assert!(norm.status.success(), "库与薄壳应恒规范：{}", err(&norm));

    // ③ 全臂脱糖 → 产物再执行
    let src = r#"函数 判(值) {
  匹配 (值) {
    0 则 { 结果 【零】 }
    -1 则 { 结果 【负一】 }
    【甲】 则 { 结果 【甲字】 }
    真 则 { 结果 【真】 }
    空 则 { 结果 【空】 }
    [名 a, [名 b, 名 c]] 则 { 结果 【嵌套：】 + 转字(a) + 【/】 + 转字(b) + 【/】 + 转字(c) }
    [名 x, 名 y] 且 x > y 则 { 结果 【降序】 }
    [名 x, 名 y] 则 { 结果 【升序】 }
    {【k】: 名 z} 则 { 结果 【有k=】 + 转字(z) }
    否则 { 结果 【其它】 }
  }
}
循环 样 于 [0, -1, 【甲】, 真, 空, [1, [2, 3]], [9, 8], [1, 2], {【k】: 7}, 3.5, [1]] {
  文本：判(样)
}
"#;
    let s = w("全臂.tsnow", src);
    let po = o("全臂.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &s, &po]);
    assert!(d.status.success(), "脱糖应成功：{}", err(&d));
    assert_eq!(err(&d), "", "正例不应告警（不可驳臂在末）");
    let prod = std::fs::read_to_string(&po).unwrap();
    assert!(!prod.contains("匹配 ("), "产物不应再含匹配块");
    assert!(
        prod.contains("名 _匹配1_主 = 值") && prod.contains("名 _匹配1_臂 = 0"),
        "产物应走臂号单相展开：{prod}"
    );
    assert!(prod.contains("类型(_匹配1_主) == 【数组】 且 长度(_匹配1_主) == 2"), "类型闸须先行且全长");
    let r = run(&[&po]);
    assert!(r.status.success(), "产物应可执行：{}", err(&r));
    assert_eq!(
        out(&r),
        "零\n负一\n甲字\n真\n空\n嵌套：1/2/3\n降序\n升序\n有k=7\n其它\n其它\n",
        "全臂语义（首臂即执行／守卫／子集／兜底）"
    );
    let pn = run(&["示例/规范.tsnow", "--检查", &po]);
    assert!(pn.status.success(), "产物应恒规范：{}", err(&pn));

    // ④ 幂等：已脱即无差异；原文件即点名
    let again = run(&["示例/脱糖.tsnow", "--检查", &po]);
    assert!(again.status.success(), "已脱文件再查应无差异：{}", err(&again));
    assert_eq!(out(&again), "", "已脱文件不应点名");
    let need = run(&["示例/脱糖.tsnow", "--检查", &s]);
    assert!(!need.status.success(), "原文件应判需要脱糖");
    assert!(out(&need).contains("全臂.tsnow"), "应打印需脱糖文件名：{}", out(&need));
    assert!(err(&need).contains("1 个文件需要脱糖"), "应报计数：{}", err(&need));

    // ⑤ 告警两型（不硬错：动态类型不强制穷尽）
    let g1 = w(
        "告警一.tsnow",
        "函数 f(v) {\n  匹配 (v) {\n    1 则 { 结果 1 }\n  }\n  结果 0\n}\n",
    );
    let d1 = run(&["示例/脱糖.tsnow", &g1, &o("告警一.平.tsnow")]);
    assert!(d1.status.success(), "缺省兜底只告警不硬错");
    assert!(err(&d1).contains("无不可驳臂"), "须告警：{}", err(&d1));
    let g2 = w(
        "告警二.tsnow",
        "函数 f(v) {\n  匹配 (v) {\n    _ 则 { 结果 1 }\n    2 则 { 结果 2 }\n  }\n  结果 0\n}\n",
    );
    let d2 = run(&["示例/脱糖.tsnow", &g2, &o("告警二.平.tsnow")]);
    assert!(d2.status.success(), "不可达臂只告警不硬错");
    assert!(err(&d2).contains("第 2 臂不可达"), "须告警：{}", err(&d2));

    // ⑥ 硬错三型：重复绑定／裸标识符／字典重复键
    for (name, text, needle) in [
        (
            "错一.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    [名 a, 名 a] 则 { 结果 a }\n  }\n  结果 0\n}\n",
            "同一模式内重复绑定",
        ),
        (
            "错二.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    a 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "不认识的模式",
        ),
        (
            "错三.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    {【k】: 1, 【k】: 2} 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "字典模式重复键",
        ),
    ] {
        let p = w(name, text);
        let r = run(&["示例/脱糖.tsnow", &p, &o(&format!("{name}.out"))]);
        assert!(!r.status.success(), "{name} 应硬错");
        assert!(
            format!("{}{}", out(&r), err(&r)).contains(needle),
            "{name} 应报 {needle}：{}{}",
            out(&r),
            err(&r)
        );
    }

    // ⑦ 未命中即报错，且行号指源（非产物）
    let m = w(
        "未中.tsnow",
        "函数 f(v) {\n  匹配 (v) {\n    1 则 { 结果 【一】 }\n  }\n  结果 【无】\n}\n尝试 {\n  文本：f(2)\n} 接住 (e) {\n  文本：e\n}\n",
    );
    let mo = o("未中.平.tsnow");
    let dm = run(&["示例/脱糖.tsnow", &m, &mo]);
    assert!(dm.status.success(), "未命中例应可脱糖");
    let rm = run(&[&mo]);
    assert!(rm.status.success(), "未命中应可接住：{}", err(&rm));
    assert_eq!(out(&rm), "匹配失败·源第 2 行\n", "无命中显式报错且行号指源");

    // ⑧ 软关键字：路径.匹配／名 匹配／壳内与注释内的「匹配 (」一律不动
    let soft = "库 路径 = 【库/路径.tsnow】\n文本：路径.匹配(【*.tsnow】, 【a.tsnow】)\n名 匹配 = 5\n文本：匹配\n文本：【匹配 (x) \\{ 不是语句 \\}】\n注释：匹配 (x) { 注释里也不是\n";
    let sp = w("软字.tsnow", soft);
    let spo = o("软字.平.tsnow");
    let ds = run(&["示例/脱糖.tsnow", &sp, &spo]);
    assert!(ds.status.success(), "软关键字例应可脱糖");
    assert_eq!(
        std::fs::read_to_string(&spo).unwrap(),
        soft,
        "非语句位的「匹配」不得被误伤"
    );
    let rs = run(&[&spo]);
    assert_eq!(out(&rs), "true\n5\n匹配 (x) { 不是语句 }\n", "软关键字三面");

    eprintln!(
        "D369 动态模式匹配脱糖 v1：软关键字不误伤、全臂（数/负/壳/真/空/数组嵌套/二元/三元+守卫/字典子集/否则）脱糖后再执行、幂等、告警两型、硬错三型、未命中行号指源"
    );
}

/// D370：匹配 v2（或／作／剩／到）——或按支展开、作绑整值、剩走循环拷贝、到落数值闸。
/// 面：四形正例再执行／或名集硬错／剩至多一次且字典内禁／范围非数硬错／作右侧硬错／或空支硬错／产物恒规范。
#[test]
fn d370_pattern_match_v2() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/d370");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| -> String { dir.join(name).to_string_lossy().to_string() };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["名 版本 = 【19】", "或模式各支须绑定同一组名", "「剩」只能用于数组模式"] {
        assert!(lib.contains(needle), "库/匹配 应含 {needle}");
    }

    // ② 四形正例：或／作／剩／到（含守卫、嵌套或、弃绑）脱糖后再执行
    let src = r#"函数 判(n) {
  匹配 (n) {
    1 或 2 且 n > 1 则 { 结果 【二】 }
    1 或 2 则 { 结果 【前二】 }
    3 到 5 则 { 结果 【中】 }
    [名 h, 剩 名 t] 作 名 全 则 { 结果 转字(长度(全)) + 【|】 + 转字(h) + 【|】 + 转字(长度(t)) }
    否则 { 结果 【余】 }
  }
}
函数 拆(a) {
  匹配 (a) {
    [] 则 { 结果 【空】 }
    [名 f, 剩 名 m, 名 l] 则 { 结果 转字(f) + 【/】 + 转字(长度(m)) + 【/】 + 转字(l) }
    [名 f, 剩 _] 则 { 结果 【头=】 + 转字(f) }
    [剩 名 全] 则 { 结果 【全=】 + 转字(长度(全)) }
  }
}
函数 格(a) {
  匹配 (a) {
    [1 或 2, 名 b] 则 { 结果 【对=】 + 转字(b) }
    否则 { 结果 【非】 }
  }
}
循环 样 于 [2, 1, 4, 5, 6, [9, 8, 7], 【甲】] {
  文本：判(样)
}
文本：拆([])
文本：拆([1, 2, 3])
文本：拆([7])
文本：格([2, 8])
文本：格(【不是表】)
文本：格([3, 8])
"#;
    let s = w("v2.tsnow", src);
    let po = o("v2.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &s, &po]);
    assert!(d.status.success(), "脱糖应成功：{}", err(&d));
    let prod = std::fs::read_to_string(&po).unwrap();
    assert!(prod.contains("名 _匹配R_t"), "剩 应走循环拷贝：{prod}");
    assert!(
        prod.contains("当 _匹配R_切 <= 长度(_匹配1_主) - 1"),
        "剩 上界式：{prod}"
    );
    assert!(prod.contains(">= 3 且 _匹配1_主 <= 5"), "到 落数值闸：{prod}");
    let r = run(&[&po]);
    assert!(r.status.success(), "产物应可执行：{}", err(&r));
    assert_eq!(
        out(&r),
        "二\n前二\n中\n中\n余\n3|9|2\n余\n空\n1/1/3\n头=7\n对=8\n非\n非\n",
        "v2 四形语义"
    );
    let pn = run(&["示例/规范.tsnow", "--检查", &po]);
    assert!(pn.status.success(), "产物应恒规范：{}", err(&pn));

    // ③ 硬错六型
    for (name, text, needle) in [
        (
            "错或.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    [名 a] 或 [] 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "或模式各支须绑定同一组名",
        ),
        (
            "错剩二.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    [剩 名 x, 剩 名 y] 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "「剩」只能用一次",
        ),
        (
            "错剩典.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    {【k】: 1, 剩 名 x} 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "只能用于数组模式",
        ),
        (
            "错到.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    甲 到 乙 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "端点须是数",
        ),
        (
            "错作.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    [名 a] 作 [名 b] 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "右侧须是「名 x」",
        ),
        (
            "错空.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    1 或 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "或模式有空支",
        ),
    ] {
        let p = w(name, text);
        let r = run(&["示例/脱糖.tsnow", &p, &o(&format!("{name}.out"))]);
        assert!(!r.status.success(), "{name} 应硬错");
        let all = format!("{}{}", out(&r), err(&r));
        assert!(all.contains(needle), "{name} 应报 {needle}：{all}");
    }

    eprintln!(
        "D370 匹配 v2：或按支展开（名集同判）、作绑整值、剩至多一处走循环拷贝、到落数值闭区间；硬错六型、产物恒规范"
    );
}

/// D371：匹配 v3（构造模式）＋和型 v1——标签数组、长度即元数、判别式闸、载荷逐位。
/// 取经：Rust Enumerations（variant／元数／discriminant）／Swift（associated values）／
/// F#（case 即构造子）／Gleam（零元 atom、有载 tagged tuple）／Scala 3（`$new(ordinal, name)`）／
/// Nim（判别式取错即异常）／Roc（开放/封闭两态）。自创：标签数组＋文字壳标签＋库与模式分层＋
/// 构造模式必须带括号（裸标识符不是模式）＋判据前序固定＋`剩` 禁入载荷。
#[test]
fn d371_pattern_match_v3() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/d371");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| -> String { dir.join(name).to_string_lossy().to_string() };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["名 版本 = 【19】", "构造模式名须是标识符", "_圆位", "_圆闭"] {
        assert!(lib.contains(needle), "库/匹配 应含 {needle}");
    }
    let hx = std::fs::read_to_string(root.join("库/和型.tsnow")).unwrap();
    for needle in ["名 版本 = 【1】", "函数 造(", "函数 造二(", "函数 取元(", "函数 是(", "函数 显("] {
        assert!(hx.contains(needle), "库/和型 应含 {needle}");
    }

    // ② 正例：构造模式（或／双载／作＋剩／嵌套）＋和型 API，脱糖后再执行
    let src = r#"库 和型 = 【库/和型.tsnow】
函数 示(形) {
  匹配 (形) {
    圆(名 a) 或 方(名 a) 则 { 结果 【单】 + 转字(a) }
    双(名 s, 名 t) 则 { 结果 转字(s) + 【+】 + 转字(t) }
    [名 头, 剩 _] 作 名 全 则 { 结果 和型.显(全) }
    否则 { 结果 【?】 }
  }
}
函数 对(甲, 乙) {
  匹配 ([甲, 乙]) {
    [圆(名 r), 方(名 s)] 则 { 结果 转字(r) + 【:】 + 转字(s) }
    否则 { 结果 【-】 }
  }
}
文本：示(和型.造(【圆】, 5))
文本：示(和型.造(【方】, 6))
文本：示(和型.造二(【双】, 2, 3))
文本：示(和型.造(【圆】, 7))
文本：示(【散】)
文本：对(和型.造(【圆】, 1), 和型.造(【方】, 2))
文本：对(和型.零(【点】), 和型.造(【方】, 2))
文本：和型.显(和型.零(【点】))
文本：和型.取元(和型.造二(【双】, 2, 3), 1)
文本：和型.是(和型.造(【圆】, 1), 【方】)
"#;
    let s = w("v3c.tsnow", src);
    let po = o("v3c.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &s, &po]);
    assert!(d.status.success(), "脱糖应成功：{}", err(&d));
    let prod = std::fs::read_to_string(&po).unwrap();
    assert!(prod.contains("_匹配1_主[0] == 【圆】"), "判别式闸：{prod}");
    assert!(prod.contains("长度(_匹配1_主) == 2"), "长度闸（1+元数）：{prod}");
    assert!(prod.contains("名 a = _匹配1_主[1]"), "载荷逐位：{prod}");
    assert!(prod.contains("且 (类型(_匹配1_主) == 【数组】"), "或支整体加括号：{prod}");
    let r = run(&[&po]);
    assert!(r.status.success(), "产物应可执行：{}", err(&r));
    assert_eq!(
        out(&r),
        "单5\n单6\n2+3\n单7\n?\n1:2\n-\n点（0 元）\n3\nfalse\n",
        "v3 构造模式与和型 API 语义"
    );
    let pn = run(&["示例/规范.tsnow", "--检查", &po]);
    assert!(pn.status.success(), "产物应恒规范：{}", err(&pn));

    // ③ 硬错四型
    for (name, text, needle) in [
        (
            "错构名.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    1(2) 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "构造模式名须是标识符",
        ),
        (
            "错构尾.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    圆(名 r)尾 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "右括号后不得再有字符",
        ),
        (
            "错构剩.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    圆(剩 _) 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "「剩」只能出现在数组模式项内",
        ),
        (
            "错构重.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    圆(名 a, 名 a) 则 { 结果 1 }\n  }\n  结果 0\n}\n",
            "同一模式内重复绑定",
        ),
    ] {
        let p = w(name, text);
        let r = run(&["示例/脱糖.tsnow", &p, &o(&format!("{name}.out"))]);
        assert!(!r.status.success(), "{name} 应硬错");
        let all = format!("{}{}", out(&r), err(&r));
        assert!(all.contains(needle), "{name} 应报 {needle}：{all}");
    }

    eprintln!(
        "D371 匹配 v3＋和型：构造模式＝标签数组语法糖（类型/长度/判别式/载荷四闸）、零元带括号、剩禁入载荷；和型 API 先验型再取值；硬错四型、产物恒规范"
    );
}

/// D372：契约声明 v1——`类型` 块→`契.立`、构造糖、命名空间标签（`类型·构造`）、脱糖期硬错。
/// 取经：Dhall（构造子＝字段／merge 处理器一一对应）、Clojure spec（声明即数据）、
/// Racket contracts（契约是值＋边界检查）、CUE（封闭标签集）、Kotlin（名字→位置）、
/// Dart 3（字段名模式）、Java 21 JEP 441（穷尽不写 default）。自创：脱糖器冒充编译期——
/// 一份声明同时喂构造/解构/检查/运行/文档；零换种、零新关键字、零新内置。
#[test]
fn d372_contracts_v1() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/d372");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| -> String { dir.join(name).to_string_lossy().to_string() };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["名 版本 = 【19】", "_扫型", "_糖", "契约构造名须是"] {
        assert!(lib.contains(needle), "库/匹配 v4 应含 {needle}");
    }
    let qy = std::fs::read_to_string(root.join("库/契约.tsnow")).unwrap();
    for needle in [
        "名 版本 = 【3】",
        "函数 立(",
        "函数 造(",
        "函数 零(",
        "函数 是(",
        "函数 取(",
        "函数 段(",
        "函数 显(",
    ] {
        assert!(qy.contains(needle), "库/契约 应含 {needle}");
    }

    // ② 正例：声明→构造糖→限定/短名构造模式→执行（含全角括号、构造子作值）
    let src = r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
  方(边、高)
  点
}
函数 示(v) {
  匹配 (v) {
    形.圆(名 r) 则 { 结果 【圆=】 + 转字(r) }
    方(名 w, 名 h) 则 { 结果 【方=】 + 转字(w) + 【,】 + 转字(h) }
    点() 则 { 结果 【点】 }
  }
  结果 【?】
}
文本：示(形.圆(3))
文本：示(形.方(2, 4))
文本：示(形.点())
名 f = 形.圆
名 h = f(7)
文本：h[0]
文本：h[1]
文本：示(形.圆（9）)
"#;
    let s = w("v4.tsnow", src);
    let po = o("v4.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &s, &po]);
    assert!(d.status.success(), "脱糖应成功：{}", err(&d));
    let prod = std::fs::read_to_string(&po).unwrap();
    assert!(
        prod.contains("名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])"),
        "声明脱糖逐字：{prod}"
    );
    assert!(prod.contains("契.造(形, 【圆】, [3])"), "构造糖逐字：{prod}");
    assert!(prod.contains("契.零(形, 【点】)"), "零元构造糖：{prod}");
    assert!(
        prod.contains("函数(_契1) { 结果 契.造(形, 【圆】, [_契1]) }"),
        "构造子作值：{prod}"
    );
    assert!(prod.contains("_匹配1_主[0] == 【形·圆】"), "命名空间标签：{prod}");
    assert!(prod.contains("长度(_匹配1_主) == 3"), "字段数即元数：{prod}");
    let r = run(&[&po]);
    assert!(r.status.success(), "产物应可执行：{}", err(&r));
    assert_eq!(
        out(&r),
        "圆=3\n方=2,4\n点\n形·圆\n7\n圆=9\n",
        "v4 契约声明＋构造/解构语义"
    );
    let pn = run(&["示例/规范.tsnow", "--检查", &po]);
    assert!(pn.status.success(), "产物应恒规范：{}", err(&pn));

    // ③ 契约 API 六针：显/构/段/标/取/是/零
    let api = r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])
文本：契.显(形)
文本：契.构(形)
文本：契.段(形, 【方】)
名 a = 契.造(形, 【圆】, [3])
文本：契.标(形, a)
文本：契.取(形, a, 【半径】)
文本：契.是(形, a)
文本：契.是(形, [【圆】, 3])
文本：契.零(形, 【点】)
"#;
    let ap = w("api.tsnow", api);
    let ar = run(&[&ap]);
    assert!(ar.status.success(), "契约 API 应可执行：{}", err(&ar));
    assert_eq!(
        out(&ar),
        "形 = 圆(半径) ｜ 方(边, 高) ｜ 点\n[\"圆\", \"方\", \"点\"]\n[\"边\", \"高\"]\n形·圆\n3\ntrue\nfalse\n[\"形·点\"]\n",
        "契约 API 七针"
    );

    // ④ 硬错十型：声明/构造/模式都在脱糖期报
    for (name, text, needle) in [
        (
            "错重类.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n}\n类型 形 {\n  方(边)\n}\n",
            "类型「形」重复声明",
        ),
        (
            "错重构.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n  圆(边)\n}\n",
            "构造「圆」重复",
        ),
        (
            "错重字段.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边, 边)\n}\n",
            "字段「边」重复",
        ),
        (
            "错字段下.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(_)\n}\n",
            "字段名不得为「_」",
        ),
        (
            "错未知构.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n}\n文本：形.方(1)\n",
            "没有构造「方」",
        ),
        (
            "错元数.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n}\n文本：形.圆(1, 2)\n",
            "需要 1 个载荷，得到 2",
        ),
        (
            "错先声明.tsnow",
            "库 契 = 【库/契约.tsnow】\n文本：形.圆(1)\n类型 形 {\n  圆(半径)\n}\n",
            "在声明前使用",
        ),
        (
            "错短歧义.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n}\n类型 图 {\n  圆(半径)\n}\n函数 f(v) {\n  匹配 (v) {\n    圆(名 r) 则 { 结果 r }\n    否则 { 结果 0 }\n  }\n}\n",
            "构造名「圆」歧义",
        ),
        (
            "错模式未知.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方(名 x) 则 { 结果 x }\n    否则 { 结果 0 }\n  }\n}\n",
            "没有构造「方」",
        ),
        (
            "错模式元数.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  圆(半径)\n}\n函数 f(v) {\n  匹配 (v) {\n    圆(名 a, 名 b) 则 { 结果 a }\n    否则 { 结果 0 }\n  }\n}\n",
            "契约构造「圆」需要 1 个载荷，得到 2",
        ),
    ] {
        let p = w(name, text);
        let r = run(&["示例/脱糖.tsnow", &p, &o(&format!("{name}.out"))]);
        assert!(!r.status.success(), "{name} 应硬错");
        let all = format!("{}{}", out(&r), err(&r));
        assert!(all.contains(needle), "{name} 应报 {needle}：{all}");
    }

    // ⑤ 壳内/注释内/函数内不改写；只认顶层行首的 `类型`
    let soft = r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
}
注释：类型 假 { 圆(无) }
注释：形.圆(1) 注释里不改
名 文 = 【类型 假 \{ 圆(无) \} 形.圆(3)】
文本：文
函数 内() {
  类型 局 {
    点
  }
  结果 1
}
文本：内()
"#;
    let sp = w("soft.tsnow", soft);
    let spo = o("soft.平.tsnow");
    let ds = run(&["示例/脱糖.tsnow", &sp, &spo]);
    assert!(ds.status.success(), "软关键字例应可脱糖：{}", err(&ds));
    let want_soft = r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】]])
注释：类型 假 { 圆(无) }
注释：形.圆(1) 注释里不改
名 文 = 【类型 假 \{ 圆(无) \} 形.圆(3)】
文本：文
函数 内() {
  类型 局 {
    点
  }
  结果 1
}
文本：内()
"#;
    assert_eq!(
        std::fs::read_to_string(&spo).unwrap(),
        want_soft,
        "壳/注释/函数内的「类型」「形.圆」不得被误伤"
    );

    // ⑥ 幂等：脱糖产物再脱糖不变
    let po2 = o("v4.平2.tsnow");
    let d2 = run(&["示例/脱糖.tsnow", &po, &po2]);
    assert!(d2.status.success(), "二次脱糖应成功：{}", err(&d2));
    assert_eq!(
        std::fs::read_to_string(&po2).unwrap(),
        prod,
        "脱糖须幂等"
    );

    eprintln!(
        "D372 契约 v1：类型块→契.立（声明即数据）、构造糖/构造子作值、标签＝类型·构造；硬错十型、壳/注释/函数内零误伤、产物恒规范且幂等"
    );
}

/// D373 契约字段名：构造/模式两侧任意序、必须列全、_ 显式忽略、嵌套/或/作/且；
/// 构造侧源码序求值（异序走函数字面量立即调用），模式侧按声明序重排为位置子模式。
/// 取经：F# 构造给全、OCaml 显式 `_`、Rust 源码序、C# 嵌套属性模式、CUE 封闭标签集；
/// 弃：Haskell/OCaml/C#/Python/Ruby/Elixir 的“缺省即通配”（动态契约加字段会静默改变匹配义）。
#[test]
fn d373_contract_fields() {
    use std::process::Command;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .current_dir(&root)
            .env("TANSNOW_LIB", &root)
            .args(args)
            .output()
            .expect("运行 tansnow")
    };
    let out = |r: &std::process::Output| String::from_utf8_lossy(&r.stdout).to_string();
    let err = |r: &std::process::Output| String::from_utf8_lossy(&r.stderr).to_string();
    let dir = root.join("build/vm-sandbox/d373");
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| dir.join(name).to_string_lossy().to_string();

    // ① 版本与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "版本应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["名 版本 = 【19】", "_字段模", "_字段糖", "_花位", "_花闭", "_源标"] {
        assert!(lib.contains(needle), "匹配库应含 {needle}");
    }
    let jlib = std::fs::read_to_string(root.join("库/契约.tsnow")).unwrap();
    assert!(jlib.contains("名 版本 = 【3】"), "契约 v3");
    for api in ["函数 造", "函数 零", "函数 段"] {
        assert!(jlib.contains(api), "契约 API 不动：{api}");
    }

    // ② 正例：构造/模式任意序、零元、短名、_ 忽略、嵌套、或、作+且
    let src = r#"库 契 = 【库/契约.tsnow】
类型 形 {
  方(边、高)
  点
}
类型 图 {
  盒(内)
}
函数 示(v) {
  匹配 (v) {
    形.方{高: 名 h, 边: 名 w} 则 { 结果 【方=】 + 转字(w) + 【,】 + 转字(h) }
    形.点() 则 { 结果 【点】 }
    否则 { 结果 【?】 }
  }
}
函数 短(v) {
  匹配 (v) {
    方{边: 名 w, 高: 名 h} 则 { 结果 转字(w) + 【/】 + 转字(h) }
    否则 { 结果 【?】 }
  }
}
函数 忽(v) {
  匹配 (v) {
    形.方{边: _, 高: 名 h} 则 { 结果 h }
    否则 { 结果 -1 }
  }
}
函数 嵌(v) {
  匹配 (v) {
    图.盒{内: 形.方{高: 名 h, 边: 名 w}} 则 { 结果 转字(w) + 【:】 + 转字(h) }
    否则 { 结果 【?】 }
  }
}
函数 选(v) {
  匹配 (v) {
    形.方{边: 名 w, 高: 1} 或 形.方{边: 名 w, 高: 2} 则 { 结果 w }
    否则 { 结果 0 }
  }
}
函数 带(v) {
  匹配 (v) {
    形.方{边: 名 w, 高: 名 h} 作 名 全 且 w < h 则 { 结果 全 }
    否则 { 结果 [] }
  }
}
文本：示(形.方{高: 4, 边: 2})
文本：示(形.方{边: 2, 高: 4})
文本：示(形.点())
文本：短(形.方{高: 7, 边: 6})
文本：忽(形.方{边: 9, 高: 8})
文本：嵌(图.盒{内: 形.方{高: 3, 边: 1}})
文本：选(形.方{高: 2, 边: 5})
文本：带(形.方{边: 1, 高: 2})
"#;
    let p = w("v5.tsnow", src);
    let po = o("v5.平.tsnow");
    let r = run(&["示例/脱糖.tsnow", &p, &po]);
    assert!(r.status.success(), "D373 正例脱糖应成功：{}", err(&r));
    let prod = std::fs::read_to_string(&po).unwrap();
    for needle in [
        "契.立(【形】, [[【方】, 【边】, 【高】], [【点】]])",
        "契.立(【图】, [[【盒】, 【内】]])",
        "契.造(形, 【方】, [2, 4])",
        "函数(_契1, _契2) { 结果 契.造(形, 【方】, [_契2, _契1]) }(4, 2)",
        "名 w = _匹配1_主[1]",
        "名 h = _匹配1_主[2]",
        "【形·点】",
        "【图·盒】",
    ] {
        assert!(prod.contains(needle), "产物应含 {needle}\n{prod}");
    }
    let rr = run(&[&po]);
    assert!(rr.status.success(), "D373 正例应能运行：{}", err(&rr));
    assert_eq!(
        out(&rr).trim(),
        "方=2,4\n方=2,4\n点\n6/7\n8\n1:3\n5\n[\"形·方\", 1, 2]",
        "D373 正例运行结果"
    );

    // ③ 负例：五类字段硬错 + 零元/剩/下划线/未闭合/非契约/歧义/尾随
    let neg: [(&str, &str, &str); 16] = [
        (
            "错构建缺.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n文本：形.方{边: 1}\n",
            "的字段缺「高」",
        ),
        (
            "错构建未知.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n文本：形.方{边: 1, 高: 2, 宽: 3}\n",
            "没有字段「宽」",
        ),
        (
            "错构建重复.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n文本：形.方{边: 1, 边: 2, 高: 3}\n",
            "字段「边」重复",
        ),
        (
            "错构建零元.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  点\n}\n文本：形.点{}\n",
            "零元构造「形.点」不写字段",
        ),
        (
            "错构建下划线值.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n文本：形.方{边: _, 高: 2}\n",
            "值不得为「_」",
        ),
        (
            "错模式缺.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{边: 名 w} 则 { 结果 w }\n    否则 { 结果 0 }\n  }\n}\n",
            "的字段模式缺「高」",
        ),
        (
            "错模式未知.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{边: 名 w, 高: 名 h, 宽: 名 k} 则 { 结果 w }\n    否则 { 结果 0 }\n  }\n}\n",
            "没有字段「宽」",
        ),
        (
            "错模式重复.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{边: 名 w, 边: 名 h, 高: 2} 则 { 结果 w }\n    否则 { 结果 0 }\n  }\n}\n",
            "字段「边」重复",
        ),
        (
            "错模式零元.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  点\n}\n函数 f(v) {\n  匹配 (v) {\n    形.点{} 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "零元构造「形.点」不写字段模式",
        ),
        (
            "错模式剩.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{边: 剩 名 r, 高: 2} 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "字段模式不得含「剩」",
        ),
        (
            "错模式下划线字段.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{_: 名 w, 高: 2} 则 { 结果 w }\n    否则 { 结果 0 }\n  }\n}\n",
            "字段名不得为「_」",
        ),
        (
            "错模式未闭.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{边: 1, 高: 2 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "匹配块未闭合",
        ),
        (
            "错构建未闭.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n文本：形.方{边: 1, 高: 2\n",
            "花括号未闭合",
        ),
        (
            "错模式非契.tsnow",
            "库 契 = 【库/契约.tsnow】\n函数 f(v) {\n  匹配 (v) {\n    未{边: 1, 高: 2} 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "字段模式须用于契约构造",
        ),
        (
            "错模式歧义.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n类型 图 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    方{边: 名 w, 高: 名 h} 则 { 结果 w }\n    否则 { 结果 0 }\n  }\n}\n",
            "构造名「方」歧义",
        ),
        (
            "错模式尾随.tsnow",
            "库 契 = 【库/契约.tsnow】\n类型 形 {\n  方(边、高)\n}\n函数 f(v) {\n  匹配 (v) {\n    形.方{边: 1, 高: 2} x 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "字段模式右花括号后不得再有字符",
        ),
    ];
    for (name, text, needle) in neg {
        let p = w(name, text);
        let r = run(&["示例/脱糖.tsnow", &p, &o(&format!("{name}.out"))]);
        assert!(!r.status.success(), "{name} 应硬错");
        let all = format!("{}{}", out(&r), err(&r));
        assert!(all.contains(needle), "{name} 应报 {needle}：{all}");
    }

    // ④ 构造侧源码序求值：实参按源码序，载荷按声明序
    let ord = r#"库 契 = 【库/契约.tsnow】
类型 形 {
  方(边、高)
}
名 序 = []
函数 记(标) {
  追加(序, 标)
  结果 标
}
名 a = 形.方{高: 记(【高】), 边: 记(【边】)}
文本：序
文本：a
"#;
    let p = w("序.tsnow", ord);
    let po = o("序.平.tsnow");
    let r = run(&["示例/脱糖.tsnow", &p, &po]);
    assert!(r.status.success(), "求值序正例应成功：{}", err(&r));
    let prod = std::fs::read_to_string(&po).unwrap();
    assert!(
        prod.contains("(记(【高】), 记(【边】))"),
        "源码序实参不得被重排\n{prod}"
    );
    let rr = run(&[&po]);
    assert!(rr.status.success(), "求值序正例应能运行：{}", err(&rr));
    assert_eq!(
        out(&rr).trim(),
        "[\"高\", \"边\"]\n[\"形·方\", \"边\", \"高\"]",
        "源码序求值 + 声明序载荷"
    );

    // ⑤ 幂等与规范
    let po2 = o("v5.平2.tsnow");
    let d2 = run(&["示例/脱糖.tsnow", &po, &po2]);
    assert!(d2.status.success(), "二次脱糖应成功：{}", err(&d2));
    assert_eq!(
        std::fs::read_to_string(&po2).unwrap(),
        std::fs::read_to_string(&po).unwrap(),
        "脱糖须幂等"
    );
    let pn = run(&["示例/规范.tsnow", "--检查", &po]);
    assert!(pn.status.success(), "产物须恒规范：{}", err(&pn));

    eprintln!(
        "D373 契约字段：构造/模式任意序、全字段、_ 忽略、嵌套/或/作/且；源码序求值、声明序载荷；零元/剩/重复/未知/缺失/歧义硬错；幂等且恒规范"
    );
}
/// D374：视图模式 v6——结构闸后调用一次，`[有, 值]`/`[无]`；可嵌套、进数组/字典/构造/字段/或/作。
#[test]
fn d374_view_patterns() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/d374");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| -> String { dir.join(name).to_string_lossy().to_string() };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in [
        "名 版本 = 【19】",
        "函数 _视名",
        "函数 _检皮",
        "函数 _视表",
        "函数 _展或",
        "函数 _前是",
    ] {
        assert!(lib.contains(needle), "库/匹配 v6 应含 {needle}");
    }

    // ② 正例：嵌套、双层视图、或（顶/嵌）、作、字典、构造、字段、守卫、坏形
    let src = r#"库 契 = 【库/契约.tsnow】
函数 取首(v) {
  如果 类型(v) == 【数组】 且 长度(v) == 2 { 结果 [【有】, v[0]] }
  结果 [【无】]
}
函数 取尾(v) {
  如果 类型(v) == 【数组】 且 长度(v) == 2 { 结果 [【有】, v[1]] }
  结果 [【无】]
}
函数 套(v) {
  结果 [【有】, v]
}
函数 恒一(v) {
  结果 [【有】, 1]
}
函数 恒二(v) {
  结果 [【有】, 2]
}
函数 无(v) {
  结果 [【无】]
}
函数 短(v) {
  结果 [【有】]
}
函数 长(v) {
  结果 [【有】, 1, 2]
}
函数 数(v) {
  结果 5
}
函数 观(v) {
  文本：【叫】
  结果 [【有】, 1]
}

函数 嵌(v) {
  匹配 (v) {
    [视 取首(名 x), 2] 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 叠(v) {
  匹配 (v) {
    视 套(视 取首(名 x)) 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 或嵌(v) {
  匹配 (v) {
    [视 恒一(名 x) 或 视 恒二(名 x), 2] 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 或顶(v) {
  匹配 (v) {
    视 取首(名 x) 或 视 取尾(名 x) 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 作(v) {
  匹配 (v) {
    视 取首(名 x) 作 名 全 则 { 结果 转字(x) + 【/】 + 转字(长度(全)) }
    否则 { 结果 【无】 }
  }
}
函数 字典(v) {
  匹配 (v) {
    {【k】: 视 取首(名 x)} 则 { 结果 x }
    否则 { 结果 0 }
  }
}
类型 盒 { 盖(值) }
函数 构造(v) {
  匹配 (v) {
    盒.盖(视 取首(名 x)) 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 字段(v) {
  匹配 (v) {
    盒.盖{值: 视 取首(名 x)} 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 守(v) {
  匹配 (v) {
    视 取首(名 x) 且 x > 3 则 { 结果 x }
    否则 { 结果 0 }
  }
}
函数 坏(v) {
  匹配 (v) {
    视 无(名 x) 则 { 结果 1 }
    视 短(名 x) 则 { 结果 2 }
    视 长(名 x) 则 { 结果 3 }
    视 数(名 x) 则 { 结果 4 }
    否则 { 结果 0 }
  }
}
函数 门(v) {
  匹配 (v) {
    [视 观(名 x), 2] 则 { 结果 x }
    否则 { 结果 0 }
  }
}

文本：嵌([[7, 0], 2])
文本：嵌([[7, 0]])
文本：叠([7, 0])
文本：或嵌([[0, 0], 2])
文本：或顶([7, 8])
文本：作([7, 0])
文本：字典({【k】: [7, 0]})
文本：构造(盒.盖([7, 0]))
文本：字段(盒.盖([7, 0]))
文本：守([5, 0])
文本：守([2, 0])
文本：坏(1)
文本：门([1])
文本：门([1, 3])
"#;
    let p = w("v6.tsnow", src);
    let po = o("v6.平.tsnow");
    let r = run(&["示例/脱糖.tsnow", &p, &po]);
    assert!(r.status.success(), "D374 正例脱糖应成功：{}", err(&r));
    assert_eq!(err(&r), "", "D374 正例不应告警");
    let prod = std::fs::read_to_string(&po).unwrap();
    for needle in [
        "名 _视1 = 取首(_匹配1_主[0])",
        "_视1[0] == 【有】",
        "名 x = _视1[1]",
        "名 _视2 = 套(_匹配2_主)",
        "名 _视3 = 取首(_视2[1])",
        "名 全 = _匹配5_主",
        "【盒·盖】",
        "名 x = _视11[1]",
        "如果 x > 3",
    ] {
        assert!(prod.contains(needle), "产物应含 {needle}\n{prod}");
    }
    let gate = prod.find("长度(_匹配1_主) == 2").unwrap();
    let call = prod.find("名 _视1 = 取首").unwrap();
    assert!(gate < call, "结构闸须先于视图调用\n{prod}");
    let value = prod.find("类型(_匹配1_主[1]) == 【数】").unwrap();
    assert!(call < value, "视图调用须先于兄弟值闸\n{prod}");
    assert!(
        prod.contains("名 _视6 = 取首(_匹配4_主)") && prod.contains("名 _视7 = 取尾(_匹配4_主)"),
        "顶层或须逐支调用视图\n{prod}"
    );

    let rr = run(&[&po]);
    assert!(rr.status.success(), "D374 正例应能运行：{}", err(&rr));
    assert_eq!(
        out(&rr).trim(),
        "7\n0\n7\n1\n7\n7/2\n7\n7\n7\n5\n0\n0\n0\n叫\n0",
        "D374 正例运行结果"
    );

    // ③ 结构闸先于视图：长度不合时不调用；长度合而兄弟值不合时仍调用一次
    let gate_src = r#"函数 观(v) {
  文本：【叫】
  结果 [【有】, 1]
}
函数 门(v) {
  匹配 (v) {
    [视 观(名 x), 2] 则 { 结果 x }
    否则 { 结果 0 }
  }
}
文本：门([1])
文本：门([1, 3])
"#;
    let gp = w("门.tsnow", gate_src);
    let gpo = o("门.平.tsnow");
    let gr = run(&["示例/脱糖.tsnow", &gp, &gpo]);
    assert!(gr.status.success(), "门正例脱糖应成功：{}", err(&gr));
    let gprod = std::fs::read_to_string(&gpo).unwrap();
    assert!(
        gprod.find("长度(_匹配1_主) == 2").unwrap() < gprod.find("名 _视1 = 观").unwrap(),
        "门结构闸须先于视图\n{gprod}"
    );
    let grr = run(&[&gpo]);
    assert!(grr.status.success(), "门正例应能运行：{}", err(&grr));
    assert_eq!(out(&grr).trim(), "0\n叫\n0", "门运行结果");

    // ③b 方言区全角括号：`视 f（子模式）` 与半角同义
    let fw_src = r#"函数 取一(v) {
  如果 v == 9 { 结果 [【有】, 7] }
  结果 [【无】]
}
函数 全(v) {
  匹配 (v) {
    视 取一（名 x） 则 { 结果 x }
    否则 { 结果 0 }
  }
}
文本：全(9)
文本：全(3)
"#;
    let fp = w("全角.tsnow", fw_src);
    let fpo = o("全角.平.tsnow");
    let fr = run(&["示例/脱糖.tsnow", &fp, &fpo]);
    assert!(fr.status.success(), "全角视图括号应成功：{}", err(&fr));
    let fprod = std::fs::read_to_string(&fpo).unwrap();
    assert!(fprod.contains("名 _视1 = 取一"), "全角视图应生成调用\n{fprod}");
    let frr = run(&[&fpo]);
    assert!(frr.status.success(), "全角视图应能运行：{}", err(&frr));
    assert_eq!(out(&frr).trim(), "7\n0", "全角视图运行结果");

    // ④ 视图语法硬错
    let neg: [(&str, &str, &str); 6] = [
        (
            "错视空.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    视 取() 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "视图模式缺子模式",
        ),
        (
            "错视双.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    视 取(名 x, 名 y) 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "视图模式只收一个子模式",
        ),
        (
            "错视无括号.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    视 取 名 x 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "后须是「(子模式)」",
        ),
        (
            "错视名.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    视 .取(名 x) 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "函数名须是标识符",
        ),
        (
            "错视尾随.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    视 取(名 x) x 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "视图模式右括号后不得再有字符",
        ),
        (
            "错视剩.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    视 取(剩 名 x) 则 { 结果 1 }\n    否则 { 结果 0 }\n  }\n}\n",
            "「剩」只能出现在数组模式项内",
        ),
    ];
    for (name, text, needle) in neg {
        let np = w(name, text);
        let nr = run(&["示例/脱糖.tsnow", &np, &o(&format!("{name}.out"))]);
        assert!(!nr.status.success(), "{name} 应硬错");
        let all = format!("{}{}", out(&nr), err(&nr));
        assert!(all.contains(needle), "{name} 应报 {needle}：{all}");
    }

    // ⑤ 视图函数未定义：脱糖期放行，运行期上抛（错误不吞）
    let undef = w(
        "未定.tsnow",
        "函数 f(v) {\n  匹配 (v) {\n    视 未定(名 x) 则 { 结果 x }\n    否则 { 结果 0 }\n  }\n}\n文本：f(1)\n",
    );
    let upo = o("未定.平.tsnow");
    let ur = run(&["示例/脱糖.tsnow", &undef, &upo]);
    assert!(ur.status.success(), "未定义视图函数应过脱糖：{}", err(&ur));
    let urr = run(&[&upo]);
    assert!(!urr.status.success(), "未定义视图函数运行应失败");
    assert!(
        format!("{}{}", out(&urr), err(&urr)).contains("未定义的变量"),
        "未定义视图函数应上抛变量错"
    );

    // ⑥ 幂等与规范
    let po2 = o("v6.平2.tsnow");
    let d2 = run(&["示例/脱糖.tsnow", &po, &po2]);
    assert!(d2.status.success(), "二次脱糖应成功：{}", err(&d2));
    assert_eq!(
        std::fs::read_to_string(&po2).unwrap(),
        std::fs::read_to_string(&po).unwrap(),
        "脱糖须幂等"
    );
    let pn = run(&["示例/规范.tsnow", "--检查", &po]);
    assert!(pn.status.success(), "产物须恒规范：{}", err(&pn));

    eprintln!(
        "D374 视图模式：结构闸后调一次、[有,值]/[无]、嵌套/数组/字典/构造/字段/或/作；失败不吞错、未定义上抛；语法硬错六型；幂等且恒规范"
    );
}

/// D375：穷尽匹配——声明构造全覆盖、缺一列全硬错、禁 `否则`、未声明/域外守卫。
/// 取经 Java 21 JEP 441「穷尽即不写 default」（无兜底才抓得到新增构造）、
/// Rust `usefulness`（缺构造集合＝初始构造集减已覆盖集）、Swift `allCases` 清单。
/// 非题集 TL 围栏（D375 契约层穷尽）
#[test]
fn d375_exhaustive_match() {
    // D375 子进程链较长，Windows 测试线程默认 2MB 栈会偶发溢栈——按房规进大栈线程。
    tansnow::interp::with_big_stack(|| {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dir = root.join("build/vm-sandbox/d375");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    // D376 升库版本 7→8（加 脱契/_扫契，穷尽行为不变）；版本面随库版本走。
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in [
        "名 版本 = 【19】",
        "函数 _收标",
        "穷尽匹配缺构造",
        "穷尽匹配不得有否则",
        "契.是(",
    ] {
        assert!(lib.contains(needle), "库/匹配 v7 应含 {needle}");
    }

    // ② 正例：三构造全覆盖＋字段模式＋字段构造；无警告；3/9/0
    let ok_src = r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
  方(边、高)
  点
}
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
    方{边: 名 w, 高: 名 h} 则 { 结果 w + h }
    点() 则 { 结果 0 }
  }
}
文本：示(形.圆(3))
文本：示(形.方{边: 4, 高: 5})
文本：示(形.点())
"#;
    let ok_in = w("ok.src.tsnow", ok_src);
    let ok_out = dir.join("ok.out.tsnow").to_string_lossy().to_string();
    let d = run(&["示例/脱糖.tsnow", &ok_in, &ok_out]);
    assert!(d.status.success(), "正例脱糖应成功：{}", err(&d));
    assert!(err(&d).is_empty(), "穷尽正例不应有警告：{}", err(&d));
    let r = run(&[ok_out.as_str()]);
    assert!(r.status.success(), "正例执行应成功：{}", err(&r));
    assert_eq!(out(&r), "3\n9\n0\n", "正例输出");

    // ③ 缺构造：一次列全（声明序）
    let miss = w(
        "miss.src.tsnow",
        r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
  方(边、高)
  点
}
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
  }
}
文本：示(形.圆(3))
"#,
    );
    let mo = dir.join("miss.out.tsnow").to_string_lossy().to_string();
    let m = run(&["示例/脱糖.tsnow", &miss, &mo]);
    assert!(!m.status.success(), "缺构造应失败");
    assert!(
        err(&m).contains("穷尽匹配缺构造「方」「点」"),
        "缺构造列全：{}",
        err(&m)
    );

    // ④ 禁否则：穷尽匹配不得有兜底（Java JEP 441 同判）
    let els = w(
        "else.src.tsnow",
        r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
  点
}
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
    点() 则 { 结果 0 }
    否则 { 结果 -1 }
  }
}
"#,
    );
    let eo = dir.join("else.out.tsnow").to_string_lossy().to_string();
    let e = run(&["示例/脱糖.tsnow", &els, &eo]);
    assert!(!e.status.success(), "否则应失败");
    assert!(
        err(&e).contains("穷尽匹配不得有否则"),
        "禁否则：{}",
        err(&e)
    );

    // ⑤ 未声明类型：声明须先于使用
    let und = w(
        "und.src.tsnow",
        r#"函数 示(v) {
  匹配 (v) 穷尽 未知 {
    圆(名 r) 则 { 结果 r }
  }
}
"#,
    );
    let uo = dir.join("und.out.tsnow").to_string_lossy().to_string();
    let u = run(&["示例/脱糖.tsnow", &und, &uo]);
    assert!(!u.status.success(), "未声明应失败");
    assert!(err(&u).contains("未声明"), "未声明：{}", err(&u));

    // ⑥ 域外守卫：非契约值有明确诊断，不静默落到某支
    let out_src = w(
        "out.src.tsnow",
        r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
  点
}
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
    点() 则 { 结果 0 }
  }
}
文本：示(42)
"#,
    );
    let oo = dir.join("out.out.tsnow").to_string_lossy().to_string();
    let o = run(&["示例/脱糖.tsnow", &out_src, &oo]);
    assert!(o.status.success(), "域外例脱糖应成功：{}", err(&o));
    let or = run(&[oo.as_str()]);
    assert!(!or.status.success(), "域外应失败");
    assert!(
        err(&or).contains("主体不是 形"),
        "域外守卫：{}",
        err(&or)
    );

    eprintln!(
        "D375 穷尽匹配：三构造全覆盖/字段模式通过（3/9/0，无警告）；缺一列全「方」「点」；禁否则；未声明/域外守卫；v7"
    );
    });
}

/// D376：跨文件契约——`--契` 可重复、只读类型块、同名冲突硬错、同文件去重。
/// 取经 TypeScript `.d.ts` 的声明/实现分离；弃 declaration merging（同名静默合并）。
/// 非题集 TL 围栏（D376 CLI/库面）
#[test]
fn d376_cross_file_contracts() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dir = root.join("build/vm-sandbox/d376");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["函数 脱契", "函数 _扫契", "名 版本 = 【19】", "跨文件重复声明"] {
        assert!(lib.contains(needle), "库/匹配 v8 应含 {needle}");
    }

    let xing = w("形.tsnow", "类型 形 {\n  圆(半径)\n  方(边、高)\n  点\n}\n");
    let se = w("色.tsnow", "类型 色 {\n  红\n  绿\n}\n");
    let main = w(
        "主.src.tsnow",
        r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])
名 色 = 契.立(【色】, [[【红】], [【绿】]])
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
    方(名 w, 名 h) 则 { 结果 w + h }
    点() 则 { 结果 0 }
  }
}
函数 色名(v) {
  匹配 (v) 穷尽 色 {
    红() 则 { 结果 【红】 }
    绿() 则 { 结果 【绿】 }
  }
}
文本：示(形.圆(3))
文本：示(形.方(4, 5))
文本：色名(色.绿())
"#,
    );
    let out_main = dir.join("主.out.tsnow").to_string_lossy().to_string();

    // ② 单契：只引入 形，主文件不含 色；输出 7
    let single = w(
        "单.src.tsnow",
        r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
    方(名 w, 名 h) 则 { 结果 w + h }
    点() 则 { 结果 0 }
  }
}
文本：示(形.圆(7))
"#,
    );
    let single_out = dir.join("单.out.tsnow").to_string_lossy().to_string();
    let sd = run(&[
        "示例/脱糖.tsnow",
        single.as_str(),
        single_out.as_str(),
        "--契",
        xing.as_str(),
    ]);
    assert!(sd.status.success(), "单契脱糖应成功：{}", err(&sd));
    let sr = run(&[single_out.as_str()]);
    assert!(sr.status.success(), "单契执行应成功：{}", err(&sr));
    assert_eq!(out(&sr), "7\n", "单契输出");

    // ③ 双契正例：外部类型 + 穷尽 + 构造糖；3/9/绿
    let d = run(&[
        "示例/脱糖.tsnow",
        main.as_str(),
        out_main.as_str(),
        "--契",
        xing.as_str(),
        "--契",
        se.as_str(),
    ]);
    assert!(d.status.success(), "双契脱糖应成功：{}", err(&d));
    let r = run(&[out_main.as_str()]);
    assert!(r.status.success(), "双契执行应成功：{}", err(&r));
    assert_eq!(out(&r), "3\n9\n绿\n", "双契输出");

    // ③ 同文件去重：重复 --契 不报冲突，产物仍 3/9/绿
    let ded = dir.join("重.out.tsnow").to_string_lossy().to_string();
    let dd = run(&[
        "示例/脱糖.tsnow",
        main.as_str(),
        ded.as_str(),
        "--契",
        xing.as_str(),
        "--契",
        xing.as_str(),
        "--契",
        se.as_str(),
    ]);
    assert!(dd.status.success(), "同文件去重应成功：{}", err(&dd));
    let rd = run(&[ded.as_str()]);
    assert_eq!(out(&rd), "3\n9\n绿\n", "去重后输出");

    // ④ 同名类型跨文件冲突：硬错
    let xing2 = w("形2.tsnow", "类型 形 {\n  三角(边长)\n}\n");
    let cf_out = dir.join("冲.out.tsnow").to_string_lossy().to_string();
    let cf = run(&[
        "示例/脱糖.tsnow",
        main.as_str(),
        cf_out.as_str(),
        "--契",
        xing.as_str(),
        "--契",
        xing2.as_str(),
    ]);
    assert!(!cf.status.success(), "同名类型应失败");
    assert!(
        err(&cf).contains("跨文件重复声明"),
        "冲突文案：{}",
        err(&cf)
    );

    // ⑤ 缺文件：硬错（读文件失败）
    let miss_path = dir.join("无.tsnow").to_string_lossy().to_string();
    let miss_out = dir.join("缺.out.tsnow").to_string_lossy().to_string();
    let miss = run(&[
        "示例/脱糖.tsnow",
        main.as_str(),
        miss_out.as_str(),
        "--契",
        miss_path.as_str(),
    ]);
    assert!(!miss.status.success(), "缺文件应失败");
    assert!(
        err(&miss).contains("读文件失败"),
        "缺文件文案：{}",
        err(&miss)
    );

    // ⑥ 只检查不生成：未脱糖 -> 打印文件名 + 非零；已脱糖 -> 0
    let chk = run(&[
        "示例/脱糖.tsnow",
        "--检查",
        main.as_str(),
        "--契",
        xing.as_str(),
        "--契",
        se.as_str(),
    ]);
    assert!(!chk.status.success(), "未脱糖检查应非零");
    assert!(
        out(&chk).contains("主.src.tsnow"),
        "检查应打印文件名：{}",
        out(&chk)
    );
    let chk2 = run(&[
        "示例/脱糖.tsnow",
        "--检查",
        out_main.as_str(),
        "--契",
        xing.as_str(),
        "--契",
        se.as_str(),
    ]);
    assert!(chk2.status.success(), "已脱糖检查应零：{}", err(&chk2));

    eprintln!(
        "D376 跨文件契约：双契正例 3/9/绿；同文件去重；同名冲突硬错；缺文件；--检查 只查不生成；v8"
    );
}

/// D377：契约文档面——`--契显` 一行一类型，与 `契.显` 逐字同形。
/// 取经 rustdoc／TypeDoc／Sphinx autodoc「声明→文档、生成物可校验」；
/// 弃手写参考文档与模板/渲染器（零依赖）。非题集 TL 围栏（D377 CLI 面）
#[test]
fn d377_contract_docs() {
    tansnow::interp::with_big_stack(|| {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dir = root.join("build/vm-sandbox/d377");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["函数 契约行", "名 版本 = 【19】"] {
        assert!(lib.contains(needle), "库/匹配 v9 应含 {needle}");
    }

    // ② --契显：两类型两行（声明序）
    let qi = w(
        "契.tsnow",
        "类型 形 {\n  圆(半径)\n  方(边、高)\n  点\n}\n类型 色 {\n  红\n  绿\n}\n",
    );
    let d = run(&["示例/脱糖.tsnow", "--契显", qi.as_str()]);
    assert!(d.status.success(), "--契显 应成功：{}", err(&d));
    assert_eq!(
        out(&d),
        "形 = 圆(半径) ｜ 方(边, 高) ｜ 点\n色 = 红 ｜ 绿\n",
        "--契显 输出"
    );
    assert_eq!(out(&d).lines().count(), 2, "行数＝声明数");

    // ③ 逐字等于 契.显（运行期同形）
    let xian = w(
        "显.tsnow",
        r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])
名 色 = 契.立(【色】, [[【红】], [【绿】]])
文本：契.显(形)
文本：契.显(色)
"#,
    );
    let x = run(&[xian.as_str()]);
    assert!(x.status.success(), "契.显 应成功：{}", err(&x));
    assert_eq!(out(&x), out(&d), "契.显 与 --契显 须逐字同形");

    // ④ 缺参 / 缺文件：硬错
    let m = run(&["示例/脱糖.tsnow", "--契显"]);
    assert!(!m.status.success(), "缺参应失败");
    assert!(
        err(&m).contains("--契显 需要契约文件"),
        "缺参文案：{}",
        err(&m)
    );
    let miss = dir.join("无.tsnow").to_string_lossy().to_string();
    let n = run(&["示例/脱糖.tsnow", "--契显", miss.as_str()]);
    assert!(!n.status.success(), "缺文件应失败");
    assert!(err(&n).contains("读文件失败"), "缺文件文案：{}", err(&n));

    // ⑤ 非契约文件：空输出、退出 0
    let empty = w("空.tsnow", "文本：1\n");
    let e = run(&["示例/脱糖.tsnow", "--契显", empty.as_str()]);
    assert!(e.status.success(), "非契约文件应成功：{}", err(&e));
    assert_eq!(out(&e), "", "非契约文件无输出");

    eprintln!(
        "D377 契约文档面：--契显 两类型两行、与 契.显 逐字同形；缺参/缺文件硬错；非契约空输出；v9"
    );
    });
}

/// D378：--查契 lint——非穷尽匹配列缺构造，不硬错；穷尽/混类型/字面量不报。
/// 取经 OCaml Warning 8／Haskell -Wincomplete-patterns「默认 warning、项目可提升」；
/// 弃「_/否则 静默吞新增构造」——有兜底也列缺口。非题集 TL 围栏（D378 CLI 面）
#[test]
fn d378_contract_lint() {
    tansnow::interp::with_big_stack(|| {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dir = root.join("build/vm-sandbox/d378");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };

    // ① 版本面与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in ["函数 查契", "名 版本 = 【19】", "缺 "] {
        assert!(lib.contains(needle), "库/匹配 v10 应含 {needle}");
    }

    // ② 本文件类型：非穷尽 → 第 7 行 缺 「点」
    let main = w(
        "主.tsnow",
        r#"类型 形 {
  圆(半径)
  方(边、高)
  点
}
函数 示(v) {
  匹配 (v) {
    圆(名 r) 则 { 结果 r }
    方(名 w, 名 h) 则 { 结果 w + h }
  }
}
文本：示(形.圆(1))
"#,
    );
    let d = run(&["示例/脱糖.tsnow", "--查契", main.as_str()]);
    assert!(d.status.success(), "--查契 应退出 0：{}", err(&d));
    assert_eq!(
        out(&d).trim(),
        format!("{}:第 7 行：形 缺 「点」", main),
        "本文件类型缺构造"
    );

    // ③ 外部契：第 4 行 缺 「方」「点」
    let xing = w(
        "外形.tsnow",
        "类型 形 {\n  圆(半径)\n  方(边、高)\n  点\n}\n",
    );
    let out_main = w(
        "外主.tsnow",
        r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])
函数 示(v) {
  匹配 (v) {
    形.圆(名 r) 则 { 结果 r }
  }
}
文本：示(形.圆(1))
"#,
    );
    let x = run(&[
        "示例/脱糖.tsnow",
        "--查契",
        out_main.as_str(),
        "--契",
        xing.as_str(),
    ]);
    assert!(x.status.success(), "外部契查契应退出 0：{}", err(&x));
    assert_eq!(
        out(&x).trim(),
        format!("{}:第 4 行：形 缺 「方」「点」", out_main),
        "外部契缺构造"
    );

    // ④ 穷尽匹配：已硬错，查契不重复报
    let full = w(
        "穷.tsnow",
        r#"类型 形 {
  圆(半径)
  方(边、高)
  点
}
函数 示(v) {
  匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r }
    方(名 w, 名 h) 则 { 结果 w + h }
    点() 则 { 结果 0 }
  }
}
文本：示(形.圆(1))
"#,
    );
    let f = run(&["示例/脱糖.tsnow", "--查契", full.as_str()]);
    assert!(f.status.success(), "穷尽查契应退出 0");
    assert_eq!(out(&f), "", "穷尽匹配不报");

    // ⑤ 混类型：无法推断主体，不报
    let mixed = w(
        "混.tsnow",
        r#"类型 形 {
  圆(半径)
  点
}
类型 色 {
  红
  绿
}
函数 示(v) {
  匹配 (v) {
    形.圆(名 r) 则 { 结果 r }
    色.红() 则 { 结果 0 }
  }
}
文本：示(形.圆(1))
"#,
    );
    let m = run(&["示例/脱糖.tsnow", "--查契", mixed.as_str()]);
    assert!(m.status.success(), "混类型查契应退出 0");
    assert_eq!(out(&m), "", "混类型不报");

    // ⑥ 字面量：无构造模式，不报
    let lit = w(
        "字.tsnow",
        r#"函数 示(v) {
  匹配 (v) {
    1 则 { 结果 1 }
    否则 { 结果 0 }
  }
}
文本：示(1)
"#,
    );
    let l = run(&["示例/脱糖.tsnow", "--查契", lit.as_str()]);
    assert!(l.status.success(), "字面量查契应退出 0");
    assert_eq!(out(&l), "", "字面量不报");

    // ⑦ 缺参：硬错
    let e = run(&["示例/脱糖.tsnow", "--查契"]);
    assert!(!e.status.success(), "缺参应失败");
    assert!(
        err(&e).contains("--查契 需要输入文件"),
        "缺参文案：{}",
        err(&e)
    );

    eprintln!(
        "D378 查契 lint：非穷尽列全缺构造（本文件第 7 行缺 点／外部契第 4 行缺 方、点）；穷尽/混类型/字面量不报；退出 0；v10"
    );
    });
}

/// D379：B 弧余债 v11——槽内脱糖／构造 glue 英文形态感知／范围开区间／`作 _`。
/// 面：只改代码位（壳文字/转义不动）／槽中字符串递归／英文 fn+result／四端点组合／
/// `作 _` 等价于裸模式且不生成非法绑定；零换种，2.112.0 不变。非题集 TL 围栏。
#[test]
fn d379_b_arc_debts() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/d379");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let o = |name: &str| -> String { dir.join(name).to_string_lossy().to_string() };

    // ① 版本与库面
    let v = run(&["示例/脱糖.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert_eq!(out(&v).trim(), "脱糖版本 19", "D379 版本面");
    let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    for needle in [
        "名 版本 = 【19】",
        "函数 _改壳",
        "函数 _首英",
        "函数 _词型",
        "【低开】",
        "【高开】",
        "右 == 【_】",
    ] {
        assert!(lib.contains(needle), "库/匹配 应含 {needle}");
    }

    // ② 槽内脱糖：只改 {…} 代码位；槽中字符串递归；字面与转义不动；幂等
    let slot = w(
        "槽.tsnow",
        r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
}
文本：【字{形.圆(6)}尾】
文本：【{【内{形.圆(7)}】}】
文本：`字{形.圆(10)}尾`
文本：`{【内{形.圆(11)}】}`
文本：`{`内{形.圆(14)}`}`
文本：`形.圆(12)`
文本：`\{形.圆(13)}`
文本：【形.圆(8)】
文本：【\{形.圆(9)}】
"#,
    );
    let slot_prod = o("槽.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &slot, &slot_prod]);
    assert!(d.status.success(), "槽内脱糖应成功：{}", err(&d));
    assert_eq!(err(&d), "", "槽内正例不应告警：{}", err(&d));
    let prod = std::fs::read_to_string(&slot_prod).unwrap();
    assert!(prod.contains("【字{契.造(形, 【圆】, [6])}尾】"), "槽内应脱糖：{prod}");
    assert!(prod.contains("【{【内{契.造(形, 【圆】, [7])}】}】"), "槽中字符串应递归：{prod}");
    assert!(prod.contains("`字{契.造(形, 【圆】, [10])}尾`"), "反引号槽内应脱糖：{prod}");
    assert!(prod.contains("`{【内{契.造(形, 【圆】, [11])}】}`"), "反引号槽中字符串应递归：{prod}");
    assert!(prod.contains("`{`内{契.造(形, 【圆】, [14])}`}`"), "反引号槽中反引号壳应递归：{prod}");
    assert!(prod.contains("`形.圆(12)`"), "无槽反引号壳文字不得改写");
    assert!(prod.contains("`\\{形.圆(13)}`"), "反引号壳转义左花括号不得开槽");
    assert!(prod.contains("【形.圆(8)】"), "无槽壳文字不得改写");
    assert!(prod.contains("【\\{形.圆(9)}】"), "转义左花括号不得开槽");
    let r = run(&[&slot_prod]);
    assert!(r.status.success(), "槽内产物应可执行：{}", err(&r));
    assert_eq!(
        out(&r),
        "字[\"形·圆\", 6]尾\n内[\"形·圆\", 7]\n字[\"形·圆\", 10]尾\n内[\"形·圆\", 11]\n内[\"形·圆\", 14]\n形.圆(12)\n{形.圆(13)}\n形.圆(8)\n{形.圆(9)}\n",
        "槽内/字面/转义边界"
    );
    let again = run(&["示例/脱糖.tsnow", "--检查", &slot_prod]);
    assert!(again.status.success(), "槽内产物应已脱：{}", err(&again));
    assert_eq!(out(&again), "", "槽内幂等不应再点名");

    // ③ 英文形态：英文行上的字段重排 glue 用 fn/result，不混中文关键字
    let eng = w(
        "英.tsnow",
        r#"库 契 = 【库/契约.tsnow】
类型 形 {
  方(边、高)
}
if true {
  name x = 形.方{高: 5, 边: 2}
  text: x
}
"#,
    );
    let eng_prod = o("英.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &eng, &eng_prod]);
    assert!(d.status.success(), "英文形态脱糖应成功：{}", err(&d));
    let prod = std::fs::read_to_string(&eng_prod).unwrap();
    assert!(
        prod.contains("fn(_契1, _契2) { result 契.造"),
        "英文构造 glue 应保持 fn/result：{prod}"
    );
    assert!(!prod.contains("函数(_契1"), "英文行不得混中文函数关键字");
    let r = run(&[&eng_prod]);
    assert!(r.status.success(), "英文形态产物应可执行：{}", err(&r));
    assert_eq!(out(&r), "[\"形·方\", 2, 5]\n", "字段重排仍守声明序");

    // ④ 范围四端点组合 + 作 _：开臂优先，闭区间旧语义不变
    let pats = w(
        "模式.tsnow",
        r#"函数 f(v) {
  匹配 (v) {
    1 开 到 3 开 则 { 结果 【全开】 }
    1 到 3 开 则 { 结果 【右开】 }
    1 开 到 3 则 { 结果 【左开】 }
    1 到 3 则 { 结果 【闭】 }
    否则 { 结果 【外】 }
  }
}
函数 g(v) {
  匹配 (v) {
    1 到 3 则 { 结果 【闭】 }
    否则 { 结果 【外】 }
  }
}
函数 和(v) {
  匹配 (v) {
    [名 x, 名 y] 作 _ 则 { 结果 x + y }
    否则 { 结果 0 }
  }
}
函数 字(v) {
  匹配 (v) {
    `甲` 则 { 结果 【反引号字】 }
    否则 { 结果 【外】 }
  }
}
函数 键(v) {
  匹配 (v) {
    {`甲`: 1} 则 { 结果 【反引号键】 }
    否则 { 结果 【外】 }
  }
}
文本：f(1)
文本：f(2)
文本：f(3)
文本：f(4)
文本：g(1)
文本：g(3)
文本：g(4)
文本：和([2, 3])
文本：字(【甲】)
文本：键({【甲】: 1})
"#,
    );
    let pats_prod = o("模式.平.tsnow");
    let d = run(&["示例/脱糖.tsnow", &pats, &pats_prod]);
    assert!(d.status.success(), "范围/作_脱糖应成功：{}", err(&d));
    let prod = std::fs::read_to_string(&pats_prod).unwrap();
    assert!(prod.contains("_匹配1_主 > 1 且 _匹配1_主 < 3"), "双开须用严格比较：{prod}");
    assert!(prod.contains("_匹配1_主 >= 1 且 _匹配1_主 < 3"), "右开须半开：{prod}");
    assert!(prod.contains("_匹配1_主 > 1 且 _匹配1_主 <= 3"), "左开须半开：{prod}");
    assert!(prod.contains("_匹配1_主 >= 1 且 _匹配1_主 <= 3"), "旧闭区间须不变：{prod}");
    assert!(!prod.contains("名 _ ="), "作 _ 不得生成非法绑定：{prod}");
    let r = run(&[&pats_prod]);
    assert!(r.status.success(), "范围/作_产物应可执行：{}", err(&r));
    assert_eq!(
        out(&r),
        "右开\n全开\n左开\n外\n闭\n闭\n外\n5\n反引号字\n反引号键\n",
        "范围端点与作_语义"
    );

    // ⑤ 反例仍硬错：范围端点非数、作右侧既非名也非 _
    let bad_range = w("坏范围.tsnow", "函数 f(v) {\n  匹配 (v) {\n    1 到 开 则 { 结果 1 }\n  }\n}\n");
    let b = run(&["示例/脱糖.tsnow", &bad_range, &o("坏范围.平.tsnow")]);
    assert!(!b.status.success(), "坏范围应失败");
    assert!(err(&b).contains("范围模式端点须是数"), "坏范围文案：{}", err(&b));
    let bad_as = w("坏作.tsnow", "函数 f(v) {\n  匹配 (v) {\n    1 作 3 则 { 结果 1 }\n  }\n}\n");
    let b = run(&["示例/脱糖.tsnow", &bad_as, &o("坏作.平.tsnow")]);
    assert!(!b.status.success(), "坏作右侧应失败");
    assert!(err(&b).contains("「作」右侧须是「名 x」或「_」"), "坏作文案：{}", err(&b));

    let norm = run(&["示例/规范.tsnow", "--检查", "库/匹配.tsnow", "示例/脱糖.tsnow"]);
    assert!(norm.status.success(), "库与薄壳应恒规范：{}", err(&norm));
    eprintln!(
        "D379 B 弧余债 v11：双壳槽内递归/字面转义边界、英文 fn+result、范围四端点、作 _、反引号模式；幂等与反例；零换种"
    );
}

/// D380：值匹配 v12——表达式位的匹配块脱糖为「匿名函数立即调用」；
/// 臂体 `结果` 交值、无臂交值即硬错、`跳出/继续` 不穿出（Java JEP 361 同判）。
/// 取经 Java `yield`（块臂须显式交值）／Rust match 表达式／GNU C statement
/// expressions；弃 C#/Swift「臂只能是单表达式」与 Rust「末表达式即值」
/// （前者在语句式语言里太窄，后者要改块语义＝换种）。
#[test]
fn d380_match_expression() {
    tansnow::interp::with_big_stack(|| {
        use std::process::Command;

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let run = |args: &[&str]| -> std::process::Output {
            Command::new(env!("CARGO_BIN_EXE_tansnow"))
                .args(args)
                .current_dir(root)
                .env("TANSNOW_LIB", root)
                .output()
                .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
        };
        let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
        let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

        let dir = root.join("build/vm-sandbox/d380");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = |name: &str, text: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().to_string()
        };
        let prod_of = |name: &str| dir.join(name).to_string_lossy().to_string();

        // ① 版本面与库面
        let v = run(&["示例/脱糖.tsnow", "--版本"]);
        assert!(v.status.success(), "--版本 应成功：{}", err(&v));
        assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
        let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
        for needle in [
            "名 版本 = 【19】",
            "函数 _值匹起",
            "函数 _渐",
            "值匹配未交值",
            "函数() \\{",
        ] {
            assert!(lib.contains(needle), "库/匹配 v12 应含 {needle}");
        }

        // ② 正例：赋值位、结果位、文本实参位、构造实参位、字段值位、穷尽、嵌套
        let ok = w(
            "值匹配.tsnow",
            r#"库 契 = 【库/契约.tsnow】
类型 形 {
  圆(半径)
  方(边、高)
  点
}
函数 描(v) {
  名 文 = 匹配 (v) {
    圆(名 r) 则 { 结果 【圆】 }
    方{边: 名 w, 高: 名 h} 则 { 结果 【方】 }
    点() 则 { 结果 【点】 }
    否则 { 结果 【他】 }
  }
  结果 文
}
函数 择(v) {
  结果 匹配 (v) 穷尽 形 {
    圆(名 r) 则 { 结果 r * 10 }
    方{边: 名 w, 高: 名 h} 则 { 结果 w + h }
    点() 则 { 结果 0 }
  }
}
函数 嵌(v) {
  结果 匹配 (v) {
    否则 {
      结果 匹配 (v + 1) {
        否则 { 结果 v + 10 }
      }
    }
  }
}
文本：描(形.圆(3))
文本：描(形.方{高: 4, 边: 5})
文本：描(形.点())
文本：择(形.圆(3))
文本：择(形.方{边: 1, 高: 2})
文本：择(形.点())
文本：嵌(1)
文本：匹配 (7) {
  0 则 { 结果 【零】 }
  否则 { 结果 【非零】 }
}
名 装 = 形.圆(匹配 (5) {
  否则 { 结果 7 }
})
文本：装[1]
名 异 = 形.方{高: 匹配 (1) {
  否则 { 结果 2 }
}, 边: 3}
文本：异[1]
文本：异[2]
"#,
        );
        let ok_out = prod_of("值匹配.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &ok, &ok_out]);
        assert!(d.status.success(), "值匹配脱糖应成功：{}", err(&d));
        assert!(
            err(&d).trim().is_empty(),
            "穷尽/兜底齐备的正例不应有警告：{}",
            err(&d)
        );
        let prod = std::fs::read_to_string(&ok_out).unwrap();
        assert!(prod.contains("函数() {"), "值匹配须降为匿名函数：{prod}");
        assert!(
            prod.contains("错：【值匹配未交值·源第 "),
            "须有未交值兜底：{prod}"
        );
        assert!(
            prod.contains("名 装 = 契.造(形, 【圆】, [函数() {"),
            "构造实参位须就地取值：{prod}"
        );
        let r = run(&[&ok_out]);
        assert!(r.status.success(), "值匹配产物应可执行：{}", err(&r));
        assert_eq!(
            out(&r),
            "圆\n方\n点\n30\n3\n0\n11\n非零\n7\n3\n2\n",
            "值匹配取值语义（含穷尽/嵌套/实参/字段值）"
        );

        // ③ 语句式不变：同一形状在行首仍是语句，不裹匿名函数
        let st = w(
            "语句式.tsnow",
            "函数 f(v) {\n  匹配 (v) {\n    0 则 { 文本：0 }\n    否则 { 文本：9 }\n  }\n  结果 1\n}\n文本：f(0)\n文本：f(5)\n",
        );
        let st_out = prod_of("语句式.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &st, &st_out]);
        assert!(d.status.success(), "语句式脱糖应成功：{}", err(&d));
        let stp = std::fs::read_to_string(&st_out).unwrap();
        assert!(!stp.contains("函数() {"), "行首匹配不得变成值匹配：{stp}");
        assert!(stp.contains("  名 _匹配1_主 = v"), "语句式骨架须原位：{stp}");
        let r = run(&[&st_out]);
        assert!(r.status.success(), "语句式产物应可执行：{}", err(&r));
        assert_eq!(out(&r), "0\n1\n9\n1\n", "语句式语义");

        // ④ 硬错一：无臂交值——不静默回 空（Java「须以值正常完成」的运行期等价物）
        let nov = w(
            "未交值.tsnow",
            "函数 f(v) {\n  名 r = 匹配 (v) {\n    否则 { 文本：【旁路】 }\n  }\n  结果 r\n}\n文本：f(1)\n",
        );
        let nov_out = prod_of("未交值.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &nov, &nov_out]);
        assert!(d.status.success(), "未交值例脱糖应成功：{}", err(&d));
        let r = run(&[&nov_out]);
        assert_eq!(r.status.code(), Some(1), "未交值须非零出口");
        assert_eq!(out(&r), "旁路\n", "臂体副作用须先发生");
        assert!(
            err(&r).contains("值匹配未交值·源第 2 行"),
            "未交值文案与源行：{}",
            err(&r)
        );

        // ⑤ 硬错二：跳出不得穿过值匹配（函数边界；Java JEP 361 同判）
        let brk = w(
            "跳出穿界.tsnow",
            "函数 f(v) {\n  名 计 = 0\n  循环 i 从 0 到 2 {\n    名 r = 匹配 (v) {\n      否则 { 跳出 }\n    }\n    计 += r\n  }\n  结果 计\n}\n文本：f(1)\n",
        );
        let brk_out = prod_of("跳出穿界.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &brk, &brk_out]);
        assert!(d.status.success(), "跳出例脱糖应成功：{}", err(&d));
        let r = run(&[&brk_out]);
        assert_eq!(r.status.code(), Some(1), "跳出穿界须非零出口");
        assert!(
            err(&r).contains("跳出 不在循环内"),
            "跳出穿界文案：{}",
            err(&r)
        );

        // ⑥ 硬错三：无臂命中仍是「匹配失败」（与语句式同一诊断）
        let miss = w(
            "无命中.tsnow",
            "函数 f(v) {\n  名 r = 匹配 (v) {\n    0 则 { 结果 1 }\n  }\n  结果 r\n}\n文本：f(5)\n",
        );
        let miss_out = prod_of("无命中.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &miss, &miss_out]);
        assert!(d.status.success(), "无命中例脱糖应成功：{}", err(&d));
        let r = run(&[&miss_out]);
        assert_eq!(r.status.code(), Some(1), "无命中须非零出口");
        assert!(err(&r).contains("匹配失败·源第 2 行"), "无命中文案：{}", err(&r));

        // ⑦ 幂等与判据：源须脱糖、产物已是定形；--检查 双向
        let chk_src = run(&["示例/脱糖.tsnow", "--检查", &ok]);
        assert!(!chk_src.status.success(), "源应判为需要脱糖");
        let chk_out = run(&["示例/脱糖.tsnow", "--检查", &ok_out]);
        assert!(chk_out.status.success(), "产物应判为已脱糖：{}", err(&chk_out));
        let twice = prod_of("值匹配.再平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &ok_out, &twice]);
        assert!(d.status.success(), "产物再脱糖应成功：{}", err(&d));
        assert_eq!(
            std::fs::read_to_string(&twice).unwrap(),
            prod,
            "脱糖须幂等"
        );

        // ⑦b 查契穿透值匹配：值匹配同样按契约列缺构造（D378 ∧ D380）
        let lc = w(
            "值匹配查契.tsnow",
            "类型 形 {\n  圆(半径)\n  方(边、高)\n  点\n}\n函数 示(v) {\n  名 r = 匹配 (v) {\n    形.圆(名 x) 则 { 结果 x }\n  }\n  结果 r\n}\n文本：示(形.圆(1))\n",
        );
        let q = run(&["示例/脱糖.tsnow", "--查契", &lc]);
        assert!(q.status.success(), "值匹配查契应退出 0：{}", err(&q));
        assert_eq!(
            out(&q).trim(),
            format!("{}:第 7 行：形 缺 「方」「点」", lc),
            "值匹配的缺构造须按契约列出"
        );

        // ⑧ 成员访问不误判：库/路径 的 `匹配` 函数与 库/测试 的调用点不受影响
        let paths = run(&["示例/脱糖.tsnow", "--检查", "库/路径.tsnow", "库/测试.tsnow"]);
        assert!(paths.status.success(), "库/路径·库/测试 不应被判需脱糖：{}", err(&paths));

        let norm = run(&["示例/规范.tsnow", "--检查", "库/匹配.tsnow", "示例/脱糖.tsnow"]);
        assert!(norm.status.success(), "库与薄壳应恒规范：{}", err(&norm));
        eprintln!(
            "D380 值匹配 v12：赋值/结果/实参/字段值/穷尽/嵌套；语句式不变；未交值·跳出·无命中三硬错；查契穿透；幂等与成员访问守卫；零换种"
        );
    });
}

/// D384：一致性运行器 v1.2——运行期负向题包 `尝试/接住`，比码（`- 码：`）与消息
/// （去「运行时错误：」与「（第 N 行）」）；缺码记待办；词法/语法相仍待办。
/// 取经 test262 negative phase、rustc UI 的 stderr 归一、TAP14 TODO 语义。
#[test]
fn d384_negative_messages() {
    tansnow::interp::with_big_stack(|| {
        use std::process::Command;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let run = |args: &[&str]| -> std::process::Output {
            Command::new(env!("CARGO_BIN_EXE_tansnow"))
                .args(args)
                .current_dir(root)
                .env("TANSNOW_LIB", root)
                .output()
                .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
        };
        let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
        let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

        let dir = root.join("build/vm-sandbox/d384");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tiku = dir.join("题集.md");
        std::fs::write(
            &tiku,
            r#"### Q901 除零码
- 码：除零
- 结果意向：
  ```
  运行时错误：除以零（第 1 行）
  ```
- 梦码：
文本：1 / 0

### Q902 越界码
- 码：下标越界
- 结果意向：
  ```
  运行时错误：数组下标越界：5（长度 3）（第 2 行）
  ```
- 梦码：
名 a = [1, 2, 3]
文本：a【5】

### Q903 码不符
- 码：下标越界
- 结果意向：
  ```
  运行时错误：除以零（第 1 行）
  ```
- 梦码：
文本：1 / 0

### Q904 缺码
- 结果意向：
  ```
  运行时错误：除以零（第 1 行）
  ```
- 梦码：
文本：1 / 0

### Q905 词法相
- 结果意向：
  ```
  词法错误：未知的符号 @（第 1 行）
  ```
- 梦码：
@
"#,
        )
        .unwrap();

        // ① 版本与库面
        let v = run(&["示例/一致.tsnow", "--版本"]);
        assert!(v.status.success(), "--版本 应成功：{}", err(&v));
        assert!(out(&v).contains("一致 1.8"), "版本面：{}", out(&v));
        let src = std::fs::read_to_string(root.join("示例/一致.tsnow")).unwrap();
        for needle in ["函数 _包", "函数 _错文", "【- 码：】"] {
            assert!(src.contains(needle), "一致 v1.2 应含 {needle}");
        }

        let trace = dir.join("痕迹");
        let tap = run(&[
            "示例/一致.tsnow",
            "--题集",
            tiku.to_str().unwrap(),
            "--被测",
            env!("CARGO_BIN_EXE_tansnow"),
            "--留痕",
            trace.to_str().unwrap(),
        ]);
        let t = out(&tap);
        assert!(t.starts_with("TAP version 14\n"), "TAP 首行：{t}");
        assert!(t.contains("ok 1 - Q901 除零码"), "码与消息皆符须过：{t}");
        assert!(t.contains("ok 2 - Q902 越界码"), "越界码须过：{t}");
        assert!(
            t.contains("not ok 3 - Q903 码不符"),
            "码不符须败：{t}"
        );
        assert!(
            t.contains("# 诊断（断言）：错误码不符：实得 除零，期望 下标越界"),
            "码诊断：{t}"
        );
        assert!(
            t.contains("not ok 4 - Q904 缺码 # TODO"),
            "缺 - 码： 记待办：{t}"
        );
        assert!(
            t.contains("运行期负向题缺 - 码：声明"),
            "缺码理由：{t}"
        );
        assert!(
            t.contains("not ok 5 - Q905 词法相 # TODO"),
            "词法相仍待办（stderr 未捕获）：{t}"
        );
        assert!(
            t.contains("# 通过 2 失败 1 跳过 0 待办 2"),
            "四态计数：{t}"
        );
        assert!(!err(&tap).contains("自检失败"), "自检须过：{}", err(&tap));

        // ⑦ 真题集：主期望（结果意向围栏首行）为运行时错误的题须声明 - 码：
        let real = std::fs::read_to_string(root.join("梦码题集.md")).unwrap();
        let expect_runtime = |block: &str| -> bool {
            let lines: Vec<&str> = block.lines().collect();
            for i in 0..lines.len() {
                if lines[i].contains("结果意向") {
                    if let Some(j) = lines[i + 1..].iter().position(|l| l.trim() == "```") {
                        let k = i + 1 + j + 1;
                        if k < lines.len() {
                            return lines[k].trim_start().starts_with("运行时错误：");
                        }
                    }
                }
            }
            false
        };
        for block in real.split("### ").skip(1) {
            let id = block.split(' ').next().unwrap_or("");
            assert!(
                !expect_runtime(block) || block.contains("- 码："),
                "{id} 运行期负向题须声明 - 码：（D384）"
            );
        }

        eprintln!(
            "D384 运行器 v1.2：运行期负向题包 尝试/接住，码＋消息双核；缺码与词法相记待办；三形计数自检过"
        );
    });
}

/// D383 契约表（v2，D389 记录扩展）：`--表` 产五列行式投影（声明序＋录标志），
/// `--契表` 验摘要后替代 `--契`；表扫先校验五列再合成 `类型`/`记录` 源交同一个 `_扫契`。取经 Dhall
/// 语义摘要（算规范形不算文本）、Swift `.swiftinterface`（文本接口跨版本）、
/// OCaml `.cmi`（摘要＋一致性检查）；弃二进制表与手写声明为源。
#[test]
fn d383_contract_table() {
    tansnow::interp::with_big_stack(|| {
        use std::process::Command;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let run = |args: &[&str]| -> std::process::Output {
            Command::new(env!("CARGO_BIN_EXE_tansnow"))
                .args(args)
                .current_dir(root)
                .env("TANSNOW_LIB", root)
                .output()
                .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
        };
        let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
        let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

        let dir = root.join("build/vm-sandbox/d383");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = |name: &str, text: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().to_string()
        };

        // ① 版本与库面
        let v = run(&["示例/脱糖.tsnow", "--版本"]);
        assert!(v.status.success(), "--版本 应成功：{}", err(&v));
        assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
        let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
        for needle in ["名 版本 = 【19】", "函数 表体", "函数 表扫", "函数 脱映表"] {
            assert!(lib.contains(needle), "库/匹配 v15 应含 {needle}");
        }

        let 契 = w(
            "契.tsnow",
            "类型 形 {\n  圆(半径)\n  方(边, 高)\n  点\n}\n类型 色 {\n  红\n  蓝\n}\n",
        );
        let 主 = w(
            "主.tsnow",
            "名 x = 形.圆(3)\n名 y = 匹配 (x) {\n  形.圆(名 r) 则 { 结果 r }\n  形.方(名 a, 名 b) 则 { 结果 a + b }\n  形.点() 则 { 结果 0 }\n}\n文本：y\n",
        );

        // ② --表：行式投影、声明序、确定性
        let t1 = run(&["示例/脱糖.tsnow", "--表", &契]);
        assert!(t1.status.success(), "--表 应成功：{}", err(&t1));
        let table = out(&t1);
        assert!(table.starts_with("# 契约表 v2\n"), "表头版本");
        assert!(table.contains("# 源："), "表头源");
        assert!(table.contains("# 表摘要："), "表头表摘要");
        let rows: Vec<&str> = table.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            rows,
            vec![
                "形|圆|1|半径|0",
                "形|方|2|边,高|0",
                "形|点|0|-|0",
                "色|红|0|-|0",
                "色|蓝|0|-|0"
            ],
            "表行须按类型首见序×构造声明序"
        );
        let t2 = run(&["示例/脱糖.tsnow", "--表", &契]);
        assert_eq!(table, out(&t2), "--表 须确定性");

        // ③ --契 与 --契表 产物逐字节同
        let 甲 = dir.join("甲.tsnow").to_string_lossy().to_string();
        let 乙 = dir.join("乙.tsnow").to_string_lossy().to_string();
        let 表路 = dir.join("表.txt");
        std::fs::write(&表路, &table).unwrap();
        let 表路_s = 表路.to_string_lossy().to_string();
        let a = run(&["示例/脱糖.tsnow", &主, &甲, "--契", &契]);
        assert!(a.status.success(), "--契 应成功：{}", err(&a));
        let b = run(&["示例/脱糖.tsnow", &主, &乙, "--契表", &表路_s]);
        assert!(b.status.success(), "--契表 应成功：{}", err(&b));
        assert_eq!(
            std::fs::read(&甲).unwrap(),
            std::fs::read(&乙).unwrap(),
            "契约表与 --契 产物须逐字节同"
        );

        // ④ 空表：合法；与空 --契 产物同
        let 空契 = w("空契.tsnow", "名 x = 1\n");
        let 空主 = w("空主.tsnow", "文本：1\n");
        let te = run(&["示例/脱糖.tsnow", "--表", &空契]);
        assert!(te.status.success(), "空表应成功：{}", err(&te));
        assert_eq!(
            te.stdout.iter().filter(|b| **b == b'\n').count(),
            3,
            "空表只有三行头"
        );
        let 空表 = dir.join("空表.txt");
        std::fs::write(&空表, out(&te)).unwrap();
        let 空表_s = 空表.to_string_lossy().to_string();
        let pa = dir.join("空甲.tsnow").to_string_lossy().to_string();
        let pb = dir.join("空乙.tsnow").to_string_lossy().to_string();
        let ea = run(&["示例/脱糖.tsnow", &空主, &pa, "--契", &空契]);
        assert!(ea.status.success(), "空契应成功：{}", err(&ea));
        let eb = run(&["示例/脱糖.tsnow", &空主, &pb, "--契表", &空表_s]);
        assert!(eb.status.success(), "空表应成功：{}", err(&eb));
        assert_eq!(
            std::fs::read(&pa).unwrap(),
            std::fs::read(&pb).unwrap(),
            "空表产物须同"
        );

        // ⑤ 坏头 / 坏摘要 / 互斥
        let 坏摘 = table.replace("形|方|2|边,高", "形|方|2|边");
        let 坏摘路 = w("坏摘.txt", &坏摘);
        let x1 = run(&["示例/脱糖.tsnow", &主, &dir.join("x1").to_string_lossy(), "--契表", &坏摘路]);
        assert!(!x1.status.success(), "正文变后须拒用");
        assert!(err(&x1).contains("表摘要不符"), "坏摘要文案：{}", err(&x1));
        let 坏版 = table.replace("# 契约表 v2", "# 契约表 v0");
        let 坏版路 = w("坏版.txt", &坏版);
        let x2 = run(&["示例/脱糖.tsnow", &主, &dir.join("x2").to_string_lossy(), "--契表", &坏版路]);
        assert!(!x2.status.success(), "坏版本须拒用");
        assert!(err(&x2).contains("缺「# 契约表 v2」头"), "坏版本文案：{}", err(&x2));
        let x3 = run(&[
            "示例/脱糖.tsnow", &主, &dir.join("x3").to_string_lossy(),
            "--契", &契, "--契表", &表路_s,
        ]);
        assert!(!x3.status.success(), "两旗互斥须失败");
        assert!(err(&x3).contains("互斥"), "互斥文案：{}", err(&x3));

        // ⑥ 表扫自身负例：元数不符 / 构造重复（直接调库，绕过摘要）
        let 探元 = w(
            "探元数.tsnow",
            "库 匹配 = 【库/匹配.tsnow】\n名 表 = 匹配.表扫(【形|方|2|边|0】)\n文本：长度(表[0])\n",
        );
        let p1 = run(&[&探元]);
        assert!(!p1.status.success(), "元数不符须失败");
        assert!(err(&p1).contains("元数 2 与字段数 1 不符"), "元数文案：{}", err(&p1));
        let 探重 = w(
            "探重复.tsnow",
            "库 匹配 = 【库/匹配.tsnow】\n名 表 = 匹配.表扫(【形|圆|1|半径|0\\n形|圆|1|边|0】)\n文本：长度(表[0])\n",
        );
        let p2 = run(&[&探重]);
        assert!(!p2.status.success(), "重复构造须失败");
        assert!(err(&p2).contains("构造「形·圆」重复"), "重复文案：{}", err(&p2));

        eprintln!(
            "D383 契约表 v2：五列投影/声明序/录标志/确定性；--契≡--契表 产物同；空表合法；坏头/坏摘要/互斥/元数/重复六负例；零换种"
        );
    });
}

/// D382：行映射侧车 v1——发射期记账＋块内精映；产物逐字节不变、每行恰一条、
/// 反查回源、摘要陈旧拒用。取经 Source Map v3（变化点＋增量；取证档在 build/）、
/// DWARF 5／Go pclntab（行属工具面）、GCC 行标记（弃内联，护产物）。
#[test]
fn d382_line_map() {
    tansnow::interp::with_big_stack(|| {
        use std::process::Command;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let run = |args: &[&str]| -> std::process::Output {
            Command::new(env!("CARGO_BIN_EXE_tansnow"))
                .args(args)
                .current_dir(root)
                .env("TANSNOW_LIB", root)
                .output()
                .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
        };
        let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
        let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

        let dir = root.join("build/vm-sandbox/d382");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("源.tsnow");
        std::fs::write(
            &src,
            "名 v = 2\n名 r = 匹配 (v) {\n  0 则 {\n    结果 0\n  }\n  否则 {\n    结果 9\n  }\n}\n文本：r\n",
        )
        .unwrap();
        let prod = dir.join("出.tsnow");
        let prod_s = prod.to_string_lossy().to_string();
        let src_s = src.to_string_lossy().to_string();

        // ① 版本与库面
        let v = run(&["示例/脱糖.tsnow", "--版本"]);
        assert!(v.status.success(), "--版本 应成功：{}", err(&v));
        assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
        let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
        for needle in ["名 版本 = 【19】", "函数 脱映", "函数 _发多", "函数 _精映"] {
            assert!(lib.contains(needle), "库/匹配 v14 应含 {needle}");
        }

        // ② 生成侧车；产物与不带 --映射 逐字节同
        let d = run(&["示例/脱糖.tsnow", &src_s, &prod_s, "--映射"]);
        assert!(d.status.success(), "--映射 应成功：{}", err(&d));
        let plain = dir.join("平.tsnow");
        let plain_s = plain.to_string_lossy().to_string();
        let d2 = run(&["示例/脱糖.tsnow", &src_s, &plain_s]);
        assert!(d2.status.success(), "平跑应成功：{}", err(&d2));
        let product = std::fs::read(&prod).unwrap();
        assert_eq!(
            product,
            std::fs::read(&plain).unwrap(),
            "侧车不得改产物字节"
        );

        // ③ 每产物行恰一条映射；行号域
        let map = std::fs::read_to_string(format!("{prod_s}.映射")).unwrap();
        assert!(map.contains("# 行映射 v1"), "映射头版本");
        assert!(map.contains("# 源摘要："), "映射头源摘要");
        assert!(map.contains("# 产物摘要："), "映射头产物摘要");
        let n_prod = std::str::from_utf8(&product).unwrap().lines().count();
        let mut rows: Vec<(usize, usize, String)> = vec![];
        for l in map.lines() {
            if l.starts_with('#') || l.is_empty() {
                continue;
            }
            let c: Vec<&str> = l.split('\t').collect();
            assert_eq!(c.len(), 3, "映射行须三列：{l}");
            rows.push((
                c[0].parse().unwrap(),
                c[1].parse().unwrap(),
                c[2].to_string(),
            ));
        }
        assert_eq!(rows.len(), n_prod, "每条产物行须恰一条映射");
        for (i, r) in rows.iter().enumerate() {
            assert_eq!(r.0, i + 1, "产物行号须从 1 连续");
            assert!((1..=10).contains(&r.1), "源行号越域：{r:?}");
        }
        // ④ 精确回源：臂体 7⇒4、11⇒7、}() 14⇒2、末行 15⇒10
        let at = |n: usize| {
            rows.iter()
                .find(|r| r.0 == n)
                .map(|r| (r.1, r.2.as_str()))
                .unwrap()
        };
        assert_eq!(at(7), (4, "展"), "臂体须回源第 4 行");
        assert_eq!(at(11), (7, "展"), "第二臂须回源第 7 行");
        assert_eq!(at(14), (2, "展"), "IIFE 尾巴锚块首");
        assert_eq!(at(15), (10, "原"), "照抄行须为 原");

        // ⑤ 反查
        let t = run(&[
            "示例/脱糖.tsnow",
            "--译行",
            &format!("{prod_s}.映射"),
            "7",
        ]);
        assert!(t.status.success(), "译行应成功：{}", err(&t));
        assert!(
            out(&t).contains("产物第 7 行 ← 源第 4 行（展）"),
            "译行输出：{}",
            out(&t)
        );
        let t2 = run(&[
            "示例/脱糖.tsnow",
            "--译行",
            &format!("{prod_s}.映射"),
            "99",
        ]);
        assert!(!t2.status.success(), "越界行须失败");
        assert!(
            err(&t2).contains("映射无第 99 行"),
            "越界文案：{}",
            err(&t2)
        );

        // ⑥ 陈旧拒用
        let mut changed = product.clone();
        changed.push(b'\n');
        std::fs::write(&prod, &changed).unwrap();
        let t3 = run(&[
            "示例/脱糖.tsnow",
            "--译行",
            &format!("{prod_s}.映射"),
            "7",
        ]);
        assert!(!t3.status.success(), "产物变后译行须拒用");
        assert!(err(&t3).contains("映射已陈旧"), "陈旧文案：{}", err(&t3));
        std::fs::write(&prod, product).unwrap();

        eprintln!(
            "D382 行映射 v1：每行恰一条、臂体回源、IIFE 锚块首、照抄为原、陈旧拒用；产物字节不变；零换种"
        );
    });
}

/// D381：值匹配静态告警 v13——W1 臂无交值、W2 穿臂跳转、W3 保留前缀占用；
/// `--检查` 同时打印告警（stderr），出口语义不变。取经 Java JEP 361
/// （须以值正常完成／禁止穿臂跳转）与 Rust 宏卫生（文本层以保留前缀近似）。
#[test]
fn d381_value_warnings() {
    tansnow::interp::with_big_stack(|| {
        use std::process::Command;

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let run = |args: &[&str]| -> std::process::Output {
            Command::new(env!("CARGO_BIN_EXE_tansnow"))
                .args(args)
                .current_dir(root)
                .env("TANSNOW_LIB", root)
                .output()
                .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
        };
        let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
        let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

        let dir = root.join("build/vm-sandbox/d381");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = |name: &str, text: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().to_string()
        };
        let prod_of = |name: &str| dir.join(name).to_string_lossy().to_string();

        // ① 版本面与库面
        let v = run(&["示例/脱糖.tsnow", "--版本"]);
        assert!(v.status.success(), "--版本 应成功：{}", err(&v));
        assert_eq!(out(&v).trim(), "脱糖版本 19", "版本面");
        let lib = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
        for needle in ["名 版本 = 【19】", "函数 _臂警", "函数 _占前缀", "函数 _末行"] {
            assert!(lib.contains(needle), "库/匹配 v13 应含 {needle}");
        }

        // ② W1：臂体无 结果／错 → 脱糖期告警（不硬错），运行期兜底仍在
        let nov = w(
            "未交值.tsnow",
            "函数 f(v) {\n  名 r = 匹配 (v) {\n    0 则 { 文本：【零】 }\n    否则 { 文本：【他】 }\n  }\n  结果 r\n}\n文本：f(1)\n",
        );
        let nov_out = prod_of("未交值.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &nov, &nov_out]);
        assert!(d.status.success(), "W1 只告警不硬错：{}", err(&d));
        assert!(
            err(&d).contains("第 3 行：值匹配臂未交值"),
            "W1 须报臂源行：{}",
            err(&d)
        );
        assert!(
            err(&d).contains("第 4 行：值匹配臂未交值"),
            "W1 须逐臂报：{}",
            err(&d)
        );
        let r = run(&[&nov_out]);
        assert_eq!(r.status.code(), Some(1), "运行期兜底仍须非零");
        assert!(
            err(&r).contains("值匹配未交值·源第 2 行"),
            "兜底文案不变：{}",
            err(&r)
        );

        // ③ W1 豁免：末句 错： → 该臂不会正常完成，不告警
        let die = w(
            "末句错.tsnow",
            "函数 f(v) {\n  名 r = 匹配 (v) {\n    否则 { 错：【不交值】 }\n  }\n  结果 r\n}\n",
        );
        let d = run(&["示例/脱糖.tsnow", &die, &prod_of("末句错.平.tsnow")]);
        assert!(d.status.success(), "末句错例应脱糖成功：{}", err(&d));
        assert_eq!(err(&d), "", "末句 错： 不应触发 W1：{}", err(&d));

        // ④ W2：跳出穿臂告警；臂内自建循环不告警
        let brk = w(
            "穿臂.tsnow",
            "函数 f(v) {\n  循环 i 从 0 到 3 {\n    名 r = 匹配 (v) {\n      否则 { 跳出 }\n    }\n  }\n  结果 0\n}\n",
        );
        let d = run(&["示例/脱糖.tsnow", &brk, &prod_of("穿臂.平.tsnow")]);
        assert!(d.status.success(), "W2 只告警不硬错：{}", err(&d));
        assert!(
            err(&d).contains("第 4 行：值匹配臂内 跳出 将穿出"),
            "W2 跳出文案：{}",
            err(&d)
        );
        let lc = w(
            "环内跳.tsnow",
            "函数 f(v) {\n  名 r = 匹配 (v) {\n    否则 {\n      循环 i 从 0 到 1 { 跳出 }\n      结果 1\n    }\n  }\n  结果 r\n}\n",
        );
        let d = run(&["示例/脱糖.tsnow", &lc, &prod_of("环内跳.平.tsnow")]);
        assert!(d.status.success(), "环内跳应成功：{}", err(&d));
        assert!(
            !err(&d).contains("将穿出"),
            "臂内自建循环不得误报 W2：{}",
            err(&d)
        );

        // ⑤ W3：臂体内占用保留前缀
        let rsv = w(
            "保留前缀.tsnow",
            "函数 f(v) {\n  名 _匹配1 = 9\n  名 r = 匹配 (v) {\n    否则 { 结果 _匹配1 }\n  }\n  结果 r\n}\n文本：f(1)\n",
        );
        let d = run(&["示例/脱糖.tsnow", &rsv, &prod_of("保留前缀.平.tsnow")]);
        assert!(d.status.success(), "W3 只告警不硬错：{}", err(&d));
        assert!(
            err(&d).contains("第 4 行：标识符 _匹配1 占用脱糖保留前缀"),
            "W3 文案与行号：{}",
            err(&d)
        );

        // ⑥ --检查：源 → 警告 + 文件名 + 非零；产物 → 0、无警告、无文件名
        let ok = w(
            "正例.tsnow",
            "函数 f(v) {\n  名 r = 匹配 (v) {\n    0 则 { 结果 1 }\n    否则 { 结果 2 }\n  }\n  结果 r\n}\n文本：f(1)\n",
        );
        let ok_out = prod_of("正例.平.tsnow");
        let d = run(&["示例/脱糖.tsnow", &ok, &ok_out]);
        assert!(d.status.success(), "正例脱糖应成功：{}", err(&d));
        assert_eq!(err(&d), "", "全臂交值不应告警：{}", err(&d));
        let chk_ok = run(&["示例/脱糖.tsnow", "--检查", &ok]);
        assert!(!chk_ok.status.success(), "源应判需脱糖（出口语义不变）");
        assert!(
            !err(&chk_ok).contains("脱糖 警告："),
            "正例 --检查 不应告警：{}",
            err(&chk_ok)
        );
        assert!(
            err(&chk_ok).contains("1 个文件需要脱糖"),
            "计数文案不变：{}",
            err(&chk_ok)
        );
        assert!(out(&chk_ok).contains("正例.tsnow"), "须点名需脱糖文件");
        let chk_nov = run(&["示例/脱糖.tsnow", "--检查", &nov]);
        assert!(!chk_nov.status.success(), "未交值源应判需脱糖");
        assert!(
            err(&chk_nov).contains("值匹配臂未交值"),
            "--检查 须打印 W1：{}",
            err(&chk_nov)
        );
        assert!(out(&chk_nov).contains("未交值.tsnow"), "--检查 仍点名文件");
        let chk_out = run(&["示例/脱糖.tsnow", "--检查", &ok_out]);
        assert!(chk_out.status.success(), "产物应判已脱糖：{}", err(&chk_out));
        assert_eq!(err(&chk_out), "", "已脱糖产物不应有告警");
        assert_eq!(out(&chk_out), "", "已脱糖产物不应点名");

        // ⑦ 库与薄壳恒规范
        let norm = run(&["示例/规范.tsnow", "--检查", "库/匹配.tsnow", "示例/脱糖.tsnow"]);
        assert!(norm.status.success(), "库与薄壳应恒规范：{}", err(&norm));
        eprintln!(
            "D381 值匹配告警 v13：W1 未交值／W2 穿臂／W3 保留前缀；--检查 打诊断不改出口；零换种"
        );
    });
}

/// D020 简洁预算：宪法层「25 对关键字、1 个打印动词、1 套转义机制」的机器锚。
/// 取经 Go `api/go1.txt`（导出面冻结、超面即红）与 Rust tidy（具名检查可枚举）：
/// 简洁不是形容词，是可枚举、可对账的封闭集；超预算须先修宪（D020 修订），
/// 不得在功能批里静默生长。
#[test]
fn d020_simplicity_budget() {
    // 25 对＝23 关键字对（KEYWORD_PAIRS）＋注释/错 两冒号家族。
    assert_eq!(
        tansnow::lexer::KEYWORD_PAIRS.len(),
        23,
        "关键字对应为 23（另 2 冒号家族单列）"
    );
    assert!(
        !tansnow::lexer::KEYWORD_PAIRS
            .iter()
            .any(|(zh, en)| *zh == "印" || *en == "print"),
        "打印动词只许 文本/text；印/print 不得入关键字（D017 一扇门）"
    );
    // 两冒号家族须可词法：注释/comment、错/error。
    assert!(lexer::lex("注释：x\n文本：1").is_ok(), "注释：家族须可词法");
    assert!(lexer::lex("错：【x】").is_ok(), "错：家族须可词法");
    // 内置对 70、错误 slug 56：表源/errcode 单一事实源。
    assert_eq!(
        tansnow::builtins::BUILTIN_PAIRS.len(),
        70,
        "内置对应为 70（超预算须修宪）"
    );
    assert_eq!(
        tansnow::errcode::slug_list().len(),
        56,
        "错误 slug 应为 56（封闭集）"
    );
    // 双语名唯一：简洁的另一个可机器面（重名即歧义）。
    let mut zh = std::collections::BTreeSet::new();
    let mut en = std::collections::BTreeSet::new();
    for (a, b) in tansnow::builtins::BUILTIN_PAIRS {
        assert!(zh.insert(*a), "内置中文名重复：{}", a);
        assert!(en.insert(*b), "内置英文名重复：{}", b);
    }
}

/// D385：形参个数上限 65535——Proto.nparams 是 u16：70000 个形参曾回绕成 4464，
/// 少传 62536 个实参时 VM 静默打印结果（树端正确报「缺少参数」——三端分裂且是
/// 静默错值）。解析期显式停，三端同文。重名查表同时改线性（旧 O(n²)：宿主
/// 6.5 万形参 5 秒、自举解析器 5 分半——上限守到了也等不起）。
#[test]
fn d385_param_count_u16_wrap() {
    let names: Vec<String> = (0..65536).map(|i| format!("p{i}")).collect();
    // 上限内自由区：65535 个形参照常（函数未被调用——体内的寄存器栏不触发）
    let ok = format!(
        "函数 f({}) {{\n  结果 1\n}}\n文本：【已声明】\n",
        names[..65535].join(", ")
    );
    assert_parity(&ok, &["已声明"], None);
    // 恰越栏：65536 个 → 双端同文
    let over = format!("函数 f({}) {{\n  结果 1\n}}\n", names.join(", "));
    assert_parity_soft(&over, &[], Some("函数参数个数超出上限 65535"));
    // 诊断落点＝越栏形参之后的记号（第 1 行）；重名诊断不回退
    tansnow::interp::with_big_stack(|| {
        let lx = lexer::lex(&over).unwrap();
        let d = parser::parse(&lx.toks, &lx.lines, &lx.cols).expect_err("应落形参上限");
        assert_eq!(d.line, 1);
        assert!(d.col.unwrap() > 1, "列号应落在越栏形参之后：{:?}", d.col);
    });
    assert_parity_soft("函数 f(a, a) {\n  结果 1\n}\n", &[], Some("参数名重复：a"));
}

/// D386 2a-1：parser 直降第一幕——顶层 `类型` 声明 → `契.立(...)`。
/// twin 口径：AST 结构（去 `@行:列`）逐字同＋运行输出同；2b-5 起翻默认，
/// 无开关即直降，`--直降` 只作兼容哑旗标（两路 AST 须逐字节同）。
#[test]
fn d386_parser_type_decl_direct() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dir = root.join("build/vm-sandbox/d386");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("类型.tsnow");
    std::fs::write(
        &src,
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           方(边, 高)\n\
           点\n\
         }\n\
         名 a = 契.造(形, 【圆】, [3])\n\
         文本：a\n",
    )
    .unwrap();
    let sp = src.to_string_lossy().to_string();

    // D386 2b-5 翻默认：无开关亦走直降（`类型` 块被接受，且与带旗标逐字节同）
    let plain = run(&["--ast", &sp]);
    assert!(
        plain.status.success(),
        "翻默认后无开关应接受类型块：{}",
        err(&plain)
    );

    // 开关开：直降 AST 成功
    let direct = run(&["--ast", "--直降", &sp]);
    assert!(direct.status.success(), "直降失败：{}", err(&direct));
    assert_eq!(
        out(&plain),
        out(&direct),
        "`--直降` 已是兼容哑旗标，AST 不应有别"
    );

    // 脱糖→AST 作为 twin 基线
    let dout = dir.join("类型.out.tsnow");
    let dop = dout.to_string_lossy().to_string();
    let de = run(&["示例/脱糖.tsnow", &sp, &dop]);
    assert!(de.status.success(), "脱糖失败：{}", err(&de));
    let des = run(&["--ast", &dop]);
    assert!(des.status.success(), "脱糖产物 AST 失败：{}", err(&des));

    // AST 结构同：每语句一行；只比本夹具最后 3 句（首行是 `库` 内联的大型 AST）。
    // 去前缀 `(@行:列 `——行号因脱糖折叠类型块而必然不同（D382 行映射同因）。
    let tail = |s: &str| -> Vec<String> {
        s.lines()
            .rev()
            .take(3)
            .map(|l| {
                l.split_once(' ')
                    .map(|(_, rest)| rest.to_string())
                    .unwrap_or_else(|| l.to_string())
            })
            .collect()
    };
    assert_eq!(tail(&out(&direct)), tail(&out(&des)), "AST 结构应逐字同");

    // dump 去 `Line` 指令后逐字同（行号因脱糖折叠必移；结构／常量／指令不动）
    let dd = run(&["--dump", "--直降", &sp]);
    let dp = run(&["--dump", &dop]);
    assert!(dd.status.success(), "直降 dump 失败：{}", err(&dd));
    assert!(dp.status.success(), "脱糖 dump 失败：{}", err(&dp));
    let norm_dump = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| {
                let t = l.trim_start();
                if let Some((idx, rest)) = t.split_once("  ") {
                    if rest.starts_with("Line ") {
                        return format!("{}  Line _", idx);
                    }
                }
                l.to_string()
            })
            .collect()
    };
    assert_eq!(norm_dump(&out(&dd)), norm_dump(&out(&dp)), "dump 去行号应同");

    // 运行行为同：`契.造` 读回 `["形·圆", 3]`
    let rd = run(&["--直降", &sp]);
    let rp = run(&[&dop]);
    assert!(rd.status.success(), "直降运行失败：{}", err(&rd));
    assert!(rp.status.success(), "脱糖产物运行失败：{}", err(&rp));
    assert_eq!(out(&rd), "[\"形·圆\", 3]\n");
    assert_eq!(out(&rd), out(&rp));

    // 类型块错误面：空块 / 构造重复 / 字段不得为 `_`
    let bad = |name: &str, text: &str, needle: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        let o = run(&["--ast", "--直降", &p.to_string_lossy()]);
        assert!(!o.status.success(), "{name} 应失败");
        assert!(err(&o).contains(needle), "{name}：{}", err(&o));
    };
    bad("空块.tsnow", "类型 虚 {\n}\n", "类型块无构造");
    bad(
        "重复构造.tsnow",
        "类型 形 {\n  圆(半径)\n  圆(直径)\n}\n",
        "构造「圆」重复",
    );
    bad(
        "字段下划线.tsnow",
        "类型 形 {\n  圆(_)\n}\n",
        "字段名不得为「_」",
    );
}


/// D386 2a-2／2b／2c：语句位 `匹配` 直降核心形——构造（限定/短名）、绑定、字面量、
/// 守卫、否则、或、剩。twin：AST 去位置＋dump 去 Line＋运行输出；2c 起值匹配
/// 亦直降（`(调 (函 () …))` 立即调用），与脱糖逐字同形。
#[test]
fn d386_match_stmt_direct_core() {
    use std::process::Command;
    fn strip_pos(s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 {
                        out.push('@');
                        i = k;
                        continue;
                    }
                }
            }
            out.push(cs[i]);
            i += 1;
        }
        out
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dir = root.join("build/vm-sandbox/d386-match");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let norm_tail = |s: &str, n: usize| -> Vec<String> {
        s.lines()
            .rev()
            .take(n)
            .map(|l| {
                let l = strip_pos(l);
                l.split_once(' ')
                    .map(|(_, rest)| rest.to_string())
                    .unwrap_or(l)
            })
            .collect()
    };

    let src = w(
        "核心.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           方(边, 高)\n\
           点\n\
         }\n\
         名 x = 契.造(形, 【方】, [5, 4])\n\
         匹配 (x) {\n\
           形.圆(名 r) 则 { 文本：r }\n\
           形.方(名 a, 名 b) 且 a > b 则 { 文本：a }\n\
           形.点() 则 { 文本：【点】 }\n\
           否则 { 文本：【他】 }\n\
         }\n",
    );
    let dout = dir.join("核心.out.tsnow");
    let dop = dout.to_string_lossy().to_string();
    let de = run(&["示例/脱糖.tsnow", &src, &dop]);
    assert!(de.status.success(), "脱糖失败：{}", err(&de));
    let da = run(&["--ast", "--直降", &src]);
    let pa = run(&["--ast", &dop]);
    assert!(da.status.success(), "直降 AST 失败：{}", err(&da));
    assert!(pa.status.success(), "脱糖 AST 失败：{}", err(&pa));
    // 夹具语句数：类型＋名 x＋主＋臂＋四臂 = 8 行；两侧末 8 行结构应同。
    assert_eq!(norm_tail(&out(&da), 8), norm_tail(&out(&pa), 8), "匹配 AST 应同");

    let dd = run(&["--dump", "--直降", &src]);
    let pd = run(&["--dump", &dop]);
    assert!(dd.status.success() && pd.status.success(), "dump 失败");
    let norm_dump = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| {
                let t = l.trim_start();
                if let Some((idx, rest)) = t.split_once("  ") {
                    if rest.starts_with("Line ") {
                        return format!("{}  Line _", idx);
                    }
                }
                l.to_string()
            })
            .collect()
    };
    assert_eq!(norm_dump(&out(&dd)), norm_dump(&out(&pd)), "dump 去行号应同");

    let rd = run(&["--直降", &src]);
    let rp = run(&[&dop]);
    assert!(rd.status.success() && rp.status.success(), "运行失败");
    assert_eq!(out(&rd), "5\n");
    assert_eq!(out(&rd), out(&rp));

    // 函数体内的匹配（块路径也要走 stmt_multi）
    let fsrc = w(
        "函数内.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           点\n\
         }\n\
         函数 f(v) {\n\
           匹配 (v) {\n\
             形.圆(名 r) 则 { 结果 r }\n\
             否则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：f(契.造(形, 【圆】, [7]))\n",
    );
    let fdout = dir.join("函数内.out.tsnow");
    let fdop = fdout.to_string_lossy().to_string();
    assert!(run(&["示例/脱糖.tsnow", &fsrc, &fdop]).status.success());
    let fa = run(&["--ast", "--直降", &fsrc]);
    let fpa = run(&["--ast", &fdop]);
    assert!(fa.status.success() && fpa.status.success());
    assert_eq!(norm_tail(&out(&fa), 3), norm_tail(&out(&fpa), 3));
    let fr = run(&["--直降", &fsrc]);
    assert!(fr.status.success());
    assert_eq!(out(&fr), "7\n");

    // 2c：值匹配——直降直接生成匿名函数立即调用（与脱糖逐字同形），不再要求先脱糖
    let vsrc = w(
        "值匹配.tsnow",
        "名 y = 匹配 (3) {\n  否则 { 结果 3 }\n}\n文本：y\n",
    );
    let vout = dir.join("值匹配.out.tsnow");
    let vop = vout.to_string_lossy().to_string();
    assert!(run(&["示例/脱糖.tsnow", &vsrc, &vop]).status.success());
    let va = run(&["--ast", "--直降", &vsrc]);
    let vpa = run(&["--ast", &vop]);
    assert!(va.status.success(), "值匹配应被直降接受：{}", err(&va));
    assert!(vpa.status.success(), "值匹配脱糖 AST 失败：{}", err(&vpa));
    assert_eq!(
        strip_pos(&out(&va)),
        strip_pos(&out(&vpa)),
        "值匹配 AST 去位置应同"
    );
    let vr = run(&["--直降", &vsrc]);
    let vpr = run(&[&vop]);
    assert!(vr.status.success() && vpr.status.success(), "值匹配运行失败");
    assert_eq!(out(&vr), "3\n");
    assert_eq!(out(&vr), out(&vpr), "值匹配运行输出应同");

    // 2a-2b：数组「剩」与「或」已抬——不再拒绝，行为与脱糖同
    let asrc = w(
        "剩模式.tsnow",
        "匹配 ([1, 2]) {\n  [名 a, 剩 名 b] 则 { 文本：a }\n}\n",
    );
    let a = run(&["--直降", &asrc]);
    assert!(a.status.success(), "剩模式应被直降接受：{}", err(&a));
    assert_eq!(out(&a), "1\n");

    let osrc = w(
        "或模式.tsnow",
        "匹配 (1) {\n  1 或 2 则 { 文本：1 }\n}\n",
    );
    let o = run(&["--直降", &osrc]);
    assert!(o.status.success(), "或模式应被直降接受：{}", err(&o));
    assert_eq!(out(&o), "1\n");

    // 同一模式内重复绑定：解析期硬错
    let bsrc = w(
        "重复绑定.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 { 方(边, 高) }\n\
         匹配 (契.造(形, 【方】, [1, 2])) {\n\
           形.方(名 a, 名 a) 则 { 文本：a }\n\
         }\n",
    );
    let b = run(&["--直降", &bsrc]);
    assert!(!b.status.success(), "重复绑定应失败");
    assert!(err(&b).contains("重复绑定「a」"), "{}", err(&b));

    let esrc = w("空臂.tsnow", "匹配 (1) {\n}\n");
    let e = run(&["--直降", &esrc]);
    assert!(!e.status.success(), "空匹配臂应失败");
    assert!(err(&e).contains("匹配 无臂"), "{}", err(&e));
}


/// D386 2a-2：匹配扩展形——穷尽、字段重排、固定数组、字典、范围、作。
/// 每个夹具都走「直降 vs 先脱糖」的 AST 去位置＋运行输出双核。
#[test]
fn d386_match_stmt_direct_ext() {
    use std::process::Command;
    fn strip_pos(s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 {
                        out.push('@');
                        i = k;
                        continue;
                    }
                }
            }
            out.push(cs[i]);
            i += 1;
        }
        out
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let dir = root.join("build/vm-sandbox/d386-match-ext");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let check = |name: &str, text: &str, expect: &str| {
        let sp = dir.join(name);
        std::fs::write(&sp, text).unwrap();
        let sp = sp.to_string_lossy().to_string();
        let op = dir.join(format!("{name}.out.tsnow"));
        let op = op.to_string_lossy().to_string();
        assert!(
            run(&["示例/脱糖.tsnow", &sp, &op]).status.success(),
            "{name} 脱糖失败"
        );
        let da = run(&["--ast", "--直降", &sp]);
        let pa = run(&["--ast", &op]);
        assert!(da.status.success(), "{name} 直降 AST 失败：{}", err(&da));
        assert!(pa.status.success(), "{name} 脱糖 AST 失败：{}", err(&pa));
        assert_eq!(strip_pos(&out(&da)), strip_pos(&out(&pa)), "{name} AST 应同");
        let rd = run(&["--直降", &sp]);
        let rp = run(&[&op]);
        assert!(rd.status.success(), "{name} 直降运行失败：{}", err(&rd));
        assert!(rp.status.success(), "{name} 脱糖运行失败：{}", err(&rp));
        assert_eq!(out(&rd), expect, "{name} 直降输出");
        assert_eq!(out(&rd), out(&rp), "{name} 两路输出应同");
    };

    check(
        "裸构造.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
         }\n\
         匹配 (契.造(形, 【圆】, [3])) {\n\
           圆(名 r) 则 { 文本：r }\n\
           否则 { 文本：0 }\n\
         }\n",
        "3\n",
    );
    check(
        "穷尽.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           点\n\
         }\n\
         名 x = 契.造(形, 【圆】, [3])\n\
         匹配 (x) 穷尽 形 {\n\
           形.圆(名 r) 则 { 文本：r }\n\
           形.点() 则 { 文本：【点】 }\n\
         }\n",
        "3\n",
    );
    check(
        "字段.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           方(边, 高)\n\
         }\n\
         名 x = 契.造(形, 【方】, [5, 4])\n\
         匹配 (x) {\n\
           形.方{高: 名 h, 边: 名 w} 则 { 文本：w }\n\
           否则 { 文本：【他】 }\n\
         }\n",
        "5\n",
    );
    check(
        "数组.tsnow",
        "匹配 ([1, 2]) {\n\
           [1, 名 b] 则 { 文本：b }\n\
           否则 { 文本：0 }\n\
         }\n",
        "2\n",
    );
    check(
        "字典.tsnow",
        "名 d = {【a】: 1, 【b】: 2}\n\
         匹配 (d) {\n\
           {【b】: 名 b} 则 { 文本：b }\n\
           否则 { 文本：0 }\n\
         }\n",
        "2\n",
    );
    check(
        "范围作.tsnow",
        "匹配 (3) {\n\
           1 到 5 作 名 全 则 { 文本：全 }\n\
           否则 { 文本：0 }\n\
         }\n",
        "3\n",
    );

    // 穷尽缺构造 / 穷尽带否则：解析期硬错
    let miss = dir.join("穷尽缺.tsnow");
    std::fs::write(
        &miss,
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           点\n\
         }\n\
         匹配 (契.造(形, 【圆】, [1])) 穷尽 形 {\n\
           形.圆(名 r) 则 { 文本：r }\n\
         }\n",
    )
    .unwrap();
    let m = run(&["--直降", &miss.to_string_lossy()]);
    assert!(!m.status.success());
    assert!(err(&m).contains("穷尽匹配缺构造「点」"), "{}", err(&m));

    let els = dir.join("穷尽否则.tsnow");
    std::fs::write(
        &els,
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           点\n\
         }\n\
         匹配 (契.造(形, 【圆】, [1])) 穷尽 形 {\n\
           形.圆(名 r) 则 { 文本：r }\n\
           否则 { 文本：0 }\n\
         }\n",
    )
    .unwrap();
    let e = run(&["--直降", &els.to_string_lossy()]);
    assert!(!e.status.success());
    assert!(err(&e).contains("穷尽匹配不得有否则"), "{}", err(&e));
}


/// D386 2c：表达式位值匹配直降——`匹配 (…) { … }` 出现在赋值／结果／实参／
/// 构造实参／字段值／穷尽／嵌套七语境时，直接生成 `(调 (函 () …))` 匿名函数
/// 立即调用，与 `库/匹配` 脱糖逐字同形（AST 去位置／dump 去 Line／运行输出三核）。
/// 臂未交值不产静态告警（直降边界），运行期由尾部 `错：【值匹配未交值…】` 兜底。
#[test]
fn d386_value_match_direct_2c() {
    use std::process::Command;
    fn strip_pos(s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 {
                        out.push('@');
                        i = k;
                        continue;
                    }
                }
            }
            out.push(cs[i]);
            i += 1;
        }
        out
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let norm_dump = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| {
                let t = l.trim_end();
                if let Some((head, tail)) = t.split_once("  Line ") {
                    if !tail.is_empty()
                        && tail.chars().all(|c| c.is_ascii_digit() || c == ':')
                    {
                        return format!("{head}  Line _");
                    }
                }
                l.to_string()
            })
            .collect()
    };
    let dir = root.join("build/vm-sandbox/d386-vmatch-2c");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let check = |name: &str, text: &str, expect: &str| {
        let sp = dir.join(name);
        std::fs::write(&sp, text).unwrap();
        let sp = sp.to_string_lossy().to_string();
        let op = dir.join(format!("{name}.out.tsnow"));
        let op = op.to_string_lossy().to_string();
        let de = run(&["示例/脱糖.tsnow", &sp, &op]);
        assert!(de.status.success(), "{name} 脱糖失败：{}", err(&de));
        let da = run(&["--ast", "--直降", &sp]);
        let pa = run(&["--ast", &op]);
        assert!(da.status.success(), "{name} 直降 AST 失败：{}", err(&da));
        assert!(pa.status.success(), "{name} 脱糖 AST 失败：{}", err(&pa));
        assert_eq!(
            strip_pos(&out(&da)),
            strip_pos(&out(&pa)),
            "{name} AST 去位置应同"
        );
        let ck = run(&["--check", &sp]);
        assert!(ck.status.success(), "{name} --check 应通过：{}", err(&ck));
        let dd = run(&["--dump", "--直降", &sp]);
        let pd = run(&["--dump", &op]);
        assert!(dd.status.success() && pd.status.success(), "{name} dump 失败");
        assert_eq!(norm_dump(&out(&dd)), norm_dump(&out(&pd)), "{name} dump 去 Line 应同");
        let rd = run(&["--直降", &sp]);
        let rp = run(&[&op]);
        assert!(rd.status.success(), "{name} 直降运行失败：{}", err(&rd));
        assert!(rp.status.success(), "{name} 脱糖运行失败：{}", err(&rp));
        assert_eq!(out(&rd), expect, "{name} 直降输出");
        assert_eq!(out(&rd), out(&rp), "{name} 运行输出应同");
    };

    let head = "库 契 = 【库/契约.tsnow】\n\
                类型 形 {\n\
                  圆(半径)\n\
                  方(边, 高)\n\
                  点\n\
                }\n";

    // ① 赋值位
    check(
        "赋值.tsnow",
        &format!(
            "{head}名 y = 匹配 (3) {{\n  3 则 {{ 结果 30 }}\n  否则 {{ 结果 0 }}\n}}\n文本：y\n"
        ),
        "30\n",
    );

    // ② 结果位（函数返回式）
    check(
        "结果位.tsnow",
        &format!(
            "{head}函数 f(v) {{\n  结果 匹配 (v) {{\n    4 则 {{ 结果 40 }}\n    否则 {{ 结果 0 }}\n  }}\n}}\n文本：f(4)\n"
        ),
        "40\n",
    );

    // ③ 实参位
    check(
        "实参位.tsnow",
        &format!(
            "{head}文本：匹配 (5) {{\n  5 则 {{ 结果 50 }}\n  否则 {{ 结果 0 }}\n}}\n"
        ),
        "50\n",
    );

    // ④ 构造实参位
    check(
        "构造实参.tsnow",
        &format!(
            "{head}名 c = 形.圆(匹配 (6) {{\n  6 则 {{ 结果 60 }}\n  否则 {{ 结果 0 }}\n}})\n文本：c\n"
        ),
        "[\"形·圆\", 60]\n",
    );

    // ⑤ 字段值位
    check(
        "字段值.tsnow",
        &format!(
            "{head}名 d = 形.方{{边: 匹配 (7) {{\n  7 则 {{ 结果 70 }}\n  否则 {{ 结果 0 }}\n}}, 高: 8}}\n文本：d\n"
        ),
        "[\"形·方\", 70, 8]\n",
    );

    // ⑥ 穷尽位
    check(
        "穷尽位.tsnow",
        &format!(
            "{head}函数 f(v) {{\n  结果 匹配 (v) 穷尽 形 {{\n    形.圆(名 r) 则 {{ 结果 【圆】 }}\n    形.方(名 a, 名 b) 则 {{ 结果 【方】 }}\n    形.点() 则 {{ 结果 【点】 }}\n  }}\n}}\n文本：f(形.点())\n"
        ),
        "点\n",
    );

    // ⑦ 嵌套位（臂体里再来一层值匹配）
    check(
        "嵌套位.tsnow",
        &format!(
            "{head}函数 f(v) {{\n  结果 匹配 (v) {{\n    形.方(名 a, 名 b) 则 {{\n      结果 匹配 (a) {{\n        7 则 {{ 结果 b * 7 }}\n        否则 {{ 结果 0 }}\n      }}\n    }}\n    否则 {{ 结果 1 }}\n  }}\n}}\n文本：f(形.方(7, 15))\n"
        ),
        "105\n",
    );

    // 未交值：直降与脱糖同为运行期 `匹配失败`（脱糖侧另有 W1 静态告警——直降边界）
    let nsp = dir.join("未交值.tsnow");
    std::fs::write(&nsp, "名 f = 匹配 (1) {\n  2 则 { 结果 5 }\n}\n文本：f\n").unwrap();
    let nsp = nsp.to_string_lossy().to_string();
    let nop = dir.join("未交值.out.tsnow");
    let nop = nop.to_string_lossy().to_string();
    assert!(run(&["示例/脱糖.tsnow", &nsp, &nop]).status.success());
    let nd = run(&["--直降", &nsp]);
    let np = run(&[&nop]);
    assert_eq!(nd.status.code(), Some(1), "直降应运行期失败");
    assert_eq!(np.status.code(), Some(1), "脱糖应运行期失败");
    for (tag, e) in [("直降", err(&nd)), ("脱糖", err(&np))] {
        assert!(e.contains("匹配失败·源第 1 行"), "{tag} 报错面：{e}");
        assert!(!e.contains("值匹配未交值"), "{tag} 不应越过不可驳臂：{e}");
    }
    // 尾部兜底句存在：不可驳臂缺省时直降产物含 `值匹配未交值` 抛句
    let nda = run(&["--ast", "--直降", &nsp]);
    assert!(nda.status.success());
    assert!(
        out(&nda).contains("值匹配未交值·源第\\s1\\s行"),
        "尾部兜底句缺失：{}",
        out(&nda)
    );
}


/// D386 2a-2b：或／剩／开／视——直降与先脱糖的 AST、dump（去 Line）、运行输出三核。
/// 或做构造/数组叉积，剩做中段绑定与弃绑，开做四端点组合，视做嵌套/子结构。
#[test]
fn d386_match_stmt_direct_2b() {
    use std::process::Command;
    fn strip_pos(s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 {
                        out.push('@');
                        i = k;
                        continue;
                    }
                }
            }
            out.push(cs[i]);
            i += 1;
        }
        out
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let dir = root.join("build/vm-sandbox/d386-match-2b");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let norm_dump = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| {
                let t = l.trim_start();
                if let Some((idx, rest)) = t.split_once("  ") {
                    if rest.starts_with("Line ") {
                        return format!("{}  Line _", idx);
                    }
                }
                l.to_string()
            })
            .collect()
    };
    let check = |name: &str, text: &str, expect: &str| {
        let sp = dir.join(name);
        std::fs::write(&sp, text).unwrap();
        let sp = sp.to_string_lossy().to_string();
        let op = dir.join(format!("{name}.out.tsnow"));
        let op = op.to_string_lossy().to_string();
        assert!(
            run(&["示例/脱糖.tsnow", &sp, &op]).status.success(),
            "{name} 脱糖失败"
        );
        let da = run(&["--ast", "--直降", &sp]);
        let pa = run(&["--ast", &op]);
        assert!(da.status.success(), "{name} 直降 AST 失败：{}", err(&da));
        assert!(pa.status.success(), "{name} 脱糖 AST 失败：{}", err(&pa));
        assert_eq!(strip_pos(&out(&da)), strip_pos(&out(&pa)), "{name} AST 应同");
        let dd = run(&["--dump", "--直降", &sp]);
        let pd = run(&["--dump", &op]);
        assert!(dd.status.success() && pd.status.success(), "{name} dump 失败");
        assert_eq!(norm_dump(&out(&dd)), norm_dump(&out(&pd)), "{name} dump 应同");
        let rd = run(&["--直降", &sp]);
        let rp = run(&[&op]);
        assert!(rd.status.success(), "{name} 直降运行失败：{}", err(&rd));
        assert!(rp.status.success(), "{name} 脱糖运行失败：{}", err(&rp));
        assert_eq!(out(&rd), expect, "{name} 直降输出");
        assert_eq!(out(&rd), out(&rp), "{name} 两路输出应同");
    };

    check(
        "或.tsnow",
        "函数 示(v) {\n\
           匹配 (v) {\n\
             1 或 2 或 3 则 { 结果 【A】 }\n\
             4 或 5 且 v > 4 则 { 结果 【B】 }\n\
             否则 { 结果 【Z】 }\n\
           }\n\
         }\n\
         文本：示(2)\n文本：示(4)\n文本：示(5)\n文本：示(9)\n",
        "A\nZ\nB\nZ\n",
    );
    check(
        "或构造.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 { 方(边, 高) }\n\
         函数 示(v) {\n\
           匹配 (v) {\n\
             形.方(1 或 2, 名 x) 则 { 结果 x }\n\
             否则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：示(契.造(形, 【方】, [2, 8]))\n",
        "8\n",
    );
    check(
        "构造糖.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           点\n\
         }\n\
         函数 示(v) {\n\
           匹配 (v) {\n\
             形.圆(名 r) 则 { 结果 r }\n\
             形.点() 则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：示(形.圆(7))\n文本：示(形.点())\n",
        "7\n0\n",
    );
    // D386 2a-4：构造糖余形——值形态 `形.圆`／`形.点`（η 展开）与字段糖
    // `形.方{…}`（同序直造／异序 IIFE，源码序求值、声明序载荷）。
    check(
        "值形态字段糖.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           方(边, 高)\n\
           点\n\
           圆(半径)\n\
         }\n\
         函数 记(x) {\n\
           文本：x\n\
           结果 x\n\
         }\n\
         名 面 = 形.方{高: 记(【高】), 边: 记(【边】)}\n\
         文本：面\n\
         名 面二 = 形.方{边: 2, 高: 4}\n\
         文本：面二\n\
         名 点 = 形.点\n\
         文本：点\n\
         名 圆 = 形.圆\n\
         文本：圆(5)\n",
        "高\n边\n[\"形·方\", \"边\", \"高\"]\n[\"形·方\", 2, 4]\n〈函数〉\n[\"形·圆\", 5]\n",
    );
    // 语句位以构造名起头（`形.圆(7)` 单语句）：与脱糖文本重写同判，不再走
    // 成员调用 place 链（曾与 `契.造(…)` 分叉）。
    check(
        "语句位构造糖.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 { 圆(半径) }\n\
         形.圆(7)\n",
        "",
    );
    check(
        "剩.tsnow",
        "函数 示(v) {\n\
           匹配 (v) {\n\
             [名 头, 剩 名 中, 名 尾] 则 { 结果 中 }\n\
             [剩 _, 名 末] 则 { 结果 末 }\n\
             否则 { 结果 【无】 }\n\
           }\n\
         }\n\
         文本：示([1, 2, 3, 4])\n文本：示([7])\n",
        "[2, 3]\n7\n",
    );
    check(
        "开.tsnow",
        "函数 示(v) {\n\
           匹配 (v) {\n\
             1 开 到 3 开 则 { 结果 【双】 }\n\
             1 开 到 3 则 { 结果 【低】 }\n\
             1 到 3 开 则 { 结果 【高】 }\n\
             否则 { 结果 【无】 }\n\
           }\n\
         }\n\
         文本：示(1)\n文本：示(2)\n文本：示(3)\n文本：示(4)\n",
        "高\n双\n低\n无\n",
    );
    check(
        "视.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 { 圆(半径) }\n\
         函数 取(v) {\n\
           如果 v == 8 { 结果 [【有】, [4, 9]] }\n\
           如果 v == 9 { 结果 [【有】, 契.造(形, 【圆】, [6])] }\n\
           如果 v == 10 { 结果 [【有】, 1] }\n\
           结果 [【无】]\n\
         }\n\
         函数 取2(v) {\n\
           如果 v == 4 { 结果 [【有】, 7] }\n\
           结果 [【无】]\n\
         }\n\
         函数 示(v) {\n\
           匹配 (v) {\n\
             视 取([名 x, 9]) 则 { 结果 x }\n\
             视 取(形.圆(名 r)) 则 { 结果 r }\n\
             视 取(视 取2(名 y)) 则 { 结果 y }\n\
             视 取(1 或 2) 则 { 结果 【V】 }\n\
             否则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：示(8)\n文本：示(9)\n文本：示(10)\n",
        "4\n6\nV\n",
    );
    check(
        "穷尽或.tsnow",
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           圆(半径)\n\
           点\n\
         }\n\
         函数 示(v) {\n\
           匹配 (v) 穷尽 形 {\n\
             形.圆(_) 或 形.点() 则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：示(契.造(形, 【点】, []))\n",
        "0\n",
    );
    // 视图函数名的 `.` 路径：与脱糖产物的 `模.取(...)` 同形。
    std::fs::write(
        dir.join("视图库.tsnow"),
        "函数 取(v) {\n  名 有 = 【有】\n  名 无 = 【无】\n  如果 v == 4 { 结果 [有, v + 1] }\n  结果 [无]\n}\n",
    )
    .unwrap();
    check(
        "视点路径.tsnow",
        "库 模 = 【build/vm-sandbox/d386-match-2b/视图库.tsnow】\n\
         函数 示(v) {\n\
           匹配 (v) {\n\
             视 模.取(名 x) 则 { 结果 x }\n\
             否则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：示(4)\n",
        "5\n",
    );

    // 错误面：或绑名不等 / 剩重复或越位 / 视空或双核，均须解析期硬错
    let bad = |name: &str, text: &str, needle: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        let o = run(&["--直降", &p.to_string_lossy()]);
        assert!(!o.status.success(), "{name} 应失败");
        assert!(err(&o).contains(needle), "{name}：{}", err(&o));
    };
    bad(
        "或绑名.tsnow",
        "匹配 (1) {\n  1 或 名 x 则 { 文本：1 }\n}\n",
        "或模式各支须绑定同一组名",
    );
    bad(
        "剩重复.tsnow",
        "匹配 ([1]) {\n  [剩 名 a, 剩 名 b] 则 { 文本：1 }\n}\n",
        "数组模式「剩」至多一处",
    );
    bad(
        "剩越位.tsnow",
        "匹配 ([1]) {\n  剩 名 a 则 { 文本：1 }\n}\n",
        "「剩」只能出现在数组模式项内",
    );
    bad(
        "视空.tsnow",
        "匹配 (1) {\n  视 取() 则 { 文本：1 }\n}\n",
        "视图模式缺子模式",
    );
    bad(
        "视双.tsnow",
        "匹配 (1) {\n  视 取(1, 2) 则 { 文本：1 }\n}\n",
        "视图模式只收一个子模式",
    );
    // D386 2a-4：字段糖错误面（零元／缺／未知／重复／`_` 值）
    bad(
        "字段糖零元.tsnow",
        "类型 形 {\n  点\n}\n名 x = 形.点{ }\n",
        "零元构造「形.点」不写字段",
    );
    bad(
        "字段糖缺.tsnow",
        "类型 形 {\n  方(边, 高)\n}\n名 x = 形.方{边: 1}\n",
        "的字段缺「高」",
    );
    bad(
        "字段糖未知.tsnow",
        "类型 形 {\n  方(边, 高)\n}\n名 x = 形.方{边: 1, 高: 2, 顶: 3}\n",
        "没有字段「顶」",
    );
    bad(
        "字段糖重.tsnow",
        "类型 形 {\n  方(边, 高)\n}\n名 x = 形.方{边: 1, 边: 2, 高: 3}\n",
        "的字段「边」重复",
    );
    bad(
        "字段糖下划线.tsnow",
        "类型 形 {\n  方(边, 高)\n}\n名 x = 形.方{边: _, 高: 3}\n",
        "的值不得为「_」",
    );
}

/// D386 2b-5／2c：直降翻默认——无任何开关时 `类型`／语句位 `匹配`／构造糖／
/// 表达式位值匹配即按直降解析；与脱糖文本两路 AST（去 `@行:列`）／dump
/// （去 `Line`）／运行输出同。`--直降` 只作兼容哑旗标（与无开关逐字节同）。
#[test]
fn d386_direct_default_2b5() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    // 去 `@行:列`（脱糖折叠类型块必然改行号；结构比对的既有口径）
    let strip_pos = |s: &str| -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut r = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 {
                        i = k;
                        continue;
                    }
                }
            }
            r.push(cs[i]);
            i += 1;
        }
        r
    };
    let norm_dump = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| {
                let t = l.trim_start();
                if let Some((idx, rest)) = t.split_once("  ") {
                    if rest.starts_with("Line ") {
                        return format!("{}  Line _", idx);
                    }
                }
                l.to_string()
            })
            .collect()
    };

    let dir = root.join("build/vm-sandbox/d386-default-2b5");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("翻默认.tsnow");
    std::fs::write(
        &src,
        "库 契 = 【库/契约.tsnow】\n\
         类型 形 {\n\
           方(边, 高)\n\
           点\n\
           圆(半径)\n\
         }\n\
         函数 示(v) {\n\
           匹配 (v) {\n\
             形.方(名 a, 名 b) 则 { 结果 a + b }\n\
             形.圆(名 r) 则 { 结果 r * 2 }\n\
             否则 { 结果 0 }\n\
           }\n\
         }\n\
         文本：示(形.方{边: 2, 高: 3})\n\
         名 圆 = 形.圆\n\
         文本：示(圆(5))\n\
         文本：形.点\n",
    )
    .unwrap();
    let sp = src.to_string_lossy().to_string();

    // ① 无开关即直降：AST／dump／运行三面
    let plain_ast = run(&["--ast", &sp]);
    assert!(
        plain_ast.status.success(),
        "翻默认后无开关应接受类型＋匹配＋构造糖：{}",
        err(&plain_ast)
    );
    let flag_ast = run(&["--ast", "--直降", &sp]);
    assert!(flag_ast.status.success(), "哑旗标 AST 失败：{}", err(&flag_ast));
    assert_eq!(
        out(&plain_ast),
        out(&flag_ast),
        "`--直降` 已是哑旗标，AST 应逐字节同"
    );

    // ② 脱糖文本作 twin 基线（AST 去位置／dump 去 Line／运行输出）
    let dop = dir.join("翻默认.out.tsnow");
    let dop = dop.to_string_lossy().to_string();
    assert!(
        run(&["示例/脱糖.tsnow", &sp, &dop]).status.success(),
        "脱糖失败"
    );
    let deg_ast = run(&["--ast", &dop]);
    assert!(deg_ast.status.success(), "脱糖 AST 失败：{}", err(&deg_ast));
    assert_eq!(
        strip_pos(&out(&plain_ast)),
        strip_pos(&out(&deg_ast)),
        "直降与脱糖 AST 应同（去位置）"
    );
    let plain_dump = run(&["--dump", &sp]);
    let deg_dump = run(&["--dump", &dop]);
    assert!(
        plain_dump.status.success() && deg_dump.status.success(),
        "dump 失败"
    );
    assert_eq!(
        norm_dump(&out(&plain_dump)),
        norm_dump(&out(&deg_dump)),
        "直降与脱糖 dump 应同（去 Line）"
    );
    let plain_run = run(&[&sp]);
    assert!(plain_run.status.success(), "直降运行失败：{}", err(&plain_run));
    assert_eq!(out(&plain_run), "5\n10\n〈函数〉\n", "运行输出");
    assert_eq!(out(&plain_run), out(&run(&[&dop])), "两路输出应同");

    // ③ 2c 起值匹配亦直降：无开关即接受，与脱糖同形同输出
    let v = dir.join("值匹配.tsnow");
    std::fs::write(&v, "名 x = 匹配 (1) { 1 则 { 结果 1 } }\n文本：x\n").unwrap();
    let vp = v.to_string_lossy().to_string();
    let vo = run(&[&vp]);
    assert!(vo.status.success(), "值匹配应被直降接受：{}", err(&vo));
    assert_eq!(out(&vo), "1\n", "值匹配输出");
    let vop = dir.join("值匹配.out.tsnow");
    let vop = vop.to_string_lossy().to_string();
    assert!(
        run(&["示例/脱糖.tsnow", &vp, &vop]).status.success(),
        "值匹配脱糖失败"
    );
    assert_eq!(out(&run(&[&vop])), "1\n", "脱糖侧输出应同");
    assert_eq!(
        strip_pos(&out(&run(&["--ast", &vp]))),
        strip_pos(&out(&run(&["--ast", &vop]))),
        "值匹配直降与脱糖 AST 应同"
    );

    // ③b `--check` 与直降默认同面：值匹配不再误报语法错
    let chk = run(&["--check", &vp]);
    assert!(chk.status.success(), "--check 须接受值匹配：{}", err(&chk));
}
/// D385：两处诊断落点——`}` 换行再写 `否则` 给路标（最常见的块排版错，从前只说
/// 「此处不应出现」）；实参/形参表的「需要 , 或 )」取越栏记号自身的行列（旧取
/// 「(」所在行配下一记号的列——多行实参表里 caret 画错行）。
#[test]
fn d385_diag_anchors() {
    let els = "名 x = 1\n如果 x == 1 {\n  文本：【一】\n}\n否则 {\n  文本：【二】\n}\n";
    assert_parity_soft(
        els,
        &[],
        Some("此处不应出现 关键字「否则」——它须紧跟在上一个 } 的同一行"),
    );
    let eli = "名 x = 2\n如果 x == 1 {\n  文本：【一】\n}\n否则若 x == 2 {\n  文本：【二】\n}\n";
    assert_parity_soft(
        eli,
        &[],
        Some("此处不应出现 关键字「否则若」——它须紧跟在上一个 } 的同一行"),
    );
    // 同行的 `} 否则 {` 照常合法
    assert_parity(
        "名 x = 2\n如果 x == 1 {\n  文本：【一】\n} 否则 {\n  文本：【二】\n}\n",
        &["二"],
        None,
    );
    // 多行实参表：漏逗号后断行——越栏记号是那个换行（第 4 行第 7 列），行与列须
    // 同属它（旧取「(」所在行配下一实参的列 3——caret 画到别的行）
    let multi = "函数 f(a, b) {\n  结果 a\n}\n文本：f(1\n  2)\n";
    tansnow::interp::with_big_stack(|| {
        let lx = lexer::lex(multi).unwrap();
        let d = parser::parse(&lx.toks, &lx.lines, &lx.cols).expect_err("应报参数表错");
        assert!(d.msg.contains("参数表需要 , 或 )"), "{}", d.msg);
        assert_eq!((d.line, d.col), (4, Some(7)), "落点＝越栏记号（换行）自身");
    });
}

/// D385：标准库错误族补洞——模板 `{{` 收尾、TOML 串尾残 `\u`：从前分别是
/// 「数组下标越界：4（长度 4）」与不含输入行号的「十六进制位坏」。标记串经
/// 拼接构造（字面量里 `{{` 与 `\u` 由词法层先行拦下）。
#[test]
fn d385_library_error_family() {
    let tpl = concat!(
        "库 模板 = 【库/模板.tsnow】\n",
        "名 花 = 字符(123)\n",
        "名 模 = 【你好】 + 花 + 花\n",
        "名 出 = 模板.渲染(模, {})\n",
    );
    assert_parity_soft(tpl, &[], Some("模板 无效：标记未闭合"));
    let toml = concat!(
        "库 TOML = 【库/TOML.tsnow】\n",
        "名 斜 = 字符(92)\n",
        "名 引 = 字符(34)\n",
        "名 文 = 【a = 】 + 引 + 【x】 + 斜 + 【u12】 + 引\n",
        "名 出 = TOML.解(文)\n",
    );
    assert_parity_soft(
        toml,
        &[],
        Some("TOML 无效：\\u 转义需要四位十六进制（第 1 行）"),
    );
    let tpl_unclosed = concat!(
        "库 模板 = 【库/模板.tsnow】\n",
        "名 左 = 字符(123)\n",
        "名 右 = 字符(125)\n",
        "名 模 = 左 + 左 + 【#a】 + 右 + 右 + 【x】\n",
        "尝试 { 模板.渲染(模, {【a】: 真}) } 接住 (e, 码) { 文本：码 + 【:】 + e }\n",
    );
    assert_parity_soft(tpl_unclosed, &["自定:模板 无效：缺少闭合标记：a"], None);
    let date = concat!(
        "库 日期 = 【库/日期.tsnow】\n",
        "尝试 { 日期.星期(2024, 2, 30) } 接住 (e, 码) { 文本：码 + 【:】 + e }\n",
    );
    assert_parity_soft(date, &["自定:日期 无效：日需 1..29，得到 30"], None);
    let diff = concat!(
        "库 差异 = 【库/差异.tsnow】\n",
        "尝试 { 差异.应用(【a】, []) } 接住 (e, 码) { 文本：码 + 【:】 + e }\n",
    );
    assert_parity_soft(diff, &["自定:差异 无效：脚本未覆盖原文（剩余 1 行）"], None);
    let json = concat!(
        "库 JSON = 【库/JSON.tsnow】\n",
        "尝试 { JSON.解(【1e999】) } 接住 (e, 码) { 文本：码 + 【:】 + e }\n",
    );
    assert_parity_soft(json, &["自定:JSON 无效：数值超出范围"], None);
    let toml_sur = concat!(
        "库 TOML = 【库/TOML.tsnow】\n",
        "名 斜 = 字符(92)\n",
        "名 引 = 字符(34)\n",
        "名 文 = 【a = 】 + 引 + 斜 + 【uD800】 + 引\n",
        "尝试 { TOML.解(文) } 接住 (e, 码) { 文本：码 + 【:】 + e }\n",
    );
    assert_parity_soft(
        toml_sur,
        &["自定:TOML 无效：\\u 转义不是合法标量值（第 1 行）"],
        None,
    );
}

/// 修订批次（2026-12-13）：文档指针锚——活文档里**必须带号**的指针，机器对事实源。
///
/// 缘起＝D385 收口后复核：`d356_status_block` 只锚现状块，`d217_ledger_range_uniqueness`
/// 只锚「D001–Dmax」全量区间与「增量见」区间，`d217_version_uniqueness` 只认「版本 `x`」
/// 与「版本：**x**」两形——其余复制的指针全在闸外：契约层规划的免责声明停在「上界 D381」
/// （台账已 D385），档案标题停在「· **2.112.0**」（现状块已 2.113.0），零换种批指针的
/// 右端停在 D381／D374（D382–D384 已落）。根因同 D356：手工复制机器可判的事实。
///
/// 三条规则，事实源→文档，零手写常量：
/// ① 「为准（上界 D<n>）」免责声明：规划稿头部的法律上界声明，n 须＝台账 max；
/// ② 档案标题版本：`docs/工作区档案.md` 首行「· **x.y.z**」须＝`VERSION`；
/// ③ 零换种批指针不带右端：三份入口文档里「零换种批」所在行不得出现 `D<lo>–D<hi>`
///    区间——右端是易腐数，改「D340 起」指针形后，落多少批都不必回写。
///
/// 取经：Rust tidy `src/tools/tidy`（unstable book 页与 feature gate 双向，缺一即红）；
/// mdBook 锚块（单源抗行漂移）；Go `api/README`（基线只许一个）。
/// 弃：全文扫「上界 D」（时点记录合法带旧值——档案 §八 的「上界 D370→D381」）；把右端
/// 锚成「最后一个零换种批」（零换种批不保证连续——换种批之后的零换种批即断链）。
#[test]
fn doc_pointer_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| -> String {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读取 {} 失败: {}", p, e))
    };
    let mut bad: Vec<String> = vec![];

    // ① 免责声明式上界：仓根两份入口＋docs/ 顶层全部 .md（docs/历史/ 是时点原貌，不收）
    let max_d = *ledger_numbers(&read("设计决策.md")).last().expect("台账非空");
    let needle = "为准（上界 D";
    let mut hits = 0usize;
    let mut docs: Vec<String> = vec!["README.md".into(), "手册.md".into()];
    let mut entries: Vec<String> = std::fs::read_dir(root.join("docs"))
        .expect("docs/ 目录在册")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "md"))
        .map(|e| format!("docs/{}", e.file_name().to_string_lossy()))
        .collect();
    entries.sort();
    docs.extend(entries);
    for name in &docs {
        for (i, line) in read(name).lines().enumerate() {
            let mut from = 0;
            while let Some(p) = line[from..].find(needle) {
                let at = from + p + needle.len();
                let digits: String = line[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                let n: u64 = digits.parse().unwrap_or_else(|_| {
                    panic!("{}:{} 免责声明上界非数字：{}", name, i + 1, line)
                });
                hits += 1;
                if n != max_d {
                    bad.push(format!(
                        "{}:{} 免责声明「上界 D{}」≠ 台账 max D{}",
                        name, i + 1, n, max_d
                    ));
                }
                from = at;
            }
        }
    }
    assert!(
        hits > 0,
        "未找到任何「为准（上界 D」免责声明——措辞若改，本闸须同批改"
    );

    // ② 档案标题版本（现状块之外唯一还写版本的标题行；公开导出树无档案时免）
    let ver = read("VERSION").trim().to_string();
    if root.join("docs/工作区档案.md").exists() {
        let title = read("docs/工作区档案.md")
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let pat = "· **";
        let got = title.find(pat).and_then(|p| {
            let rest = &title[p + pat.len()..];
            rest.find("**").map(|q| &rest[..q])
        });
        match got {
            Some(g) if g == ver => {}
            Some(g) => bad.push(format!("docs/工作区档案.md:1 标题版本 {} ≠ {}", g, ver)),
            None => panic!(
                "档案首行缺「· **版本**」段——格式若改，本闸须同批改：{}",
                title
            ),
        }
    }

    // ③ 零换种批指针不带区间右端
    for name in ["README.md", "docs/版本史.md", "docs/文档地图.md"] {
        for (i, line) in read(name).lines().enumerate() {
            if line.contains("零换种批") && !d_ranges(line).is_empty() {
                bad.push(format!(
                    "{}:{} 零换种批指针带批次区间（右端是易腐数，D217）——改「D340 起」指针形：{}",
                    name,
                    i + 1,
                    line
                ));
            }
        }
    }

    assert!(
        bad.is_empty(),
        "文档指针漂移（台账 max=D{}，VERSION {}）——须同批回对：\n{:#?}",
        max_d,
        ver,
        bad
    );
}

/// 2026-12-14 审查清欠：宿主整读帽（`TANSNOW_READ_MAX`）——读文件／读字节／
/// 标准输入／读行／运行 捕获共用同一帽：缺省＝原生用户堆帽同值（native::HEAP）；
/// 可调十进制字节数；超帽显式停「堆耗尽」（可接住，56 slug 不扩员），不静默截断。
/// 边界＝恰 cap 过、cap+1 拒；坏档位显式报（不静默回退）。
#[test]
fn host_read_cap_guard() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_tansnow"));
    let exe_s = exe.to_str().unwrap().replace('\\', "/");
    let dir = root.join("build/vm-sandbox/host-read-cap");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pj = |name: &str| dir.join(name).to_str().unwrap().replace('\\', "/");
    std::fs::write(dir.join("恰16.txt"), "0123456789abcdef").unwrap();
    std::fs::write(dir.join("超16.txt"), "0123456789abcdefg").unwrap();
    let child_src = dir.join("子.tsnow");
    std::fs::write(&child_src, "文本：【0123456789abcde】\n").unwrap();
    let child_s = child_src.to_str().unwrap().replace('\\', "/");
    let run = |program: &str, cap: Option<&str>, stdin_data: Option<&str>| -> String {
        let sp = dir.join("主.tsnow");
        std::fs::write(&sp, program).unwrap();
        let mut cmd = Command::new(&exe);
        cmd.arg(&sp).current_dir(root).env("TANSNOW_LIB", root);
        match cap {
            Some(v) => {
                cmd.env("TANSNOW_READ_MAX", v);
            }
            None => {
                cmd.env_remove("TANSNOW_READ_MAX");
            }
        }
        cmd.stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("启动 tansnow");
        if let Some(d) = stdin_data {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(d.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "宿主应以 0 收场（错被接住）：{:?} / stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let too_big = |cap: &str| format!("单次读入超过上限 {cap} 字节；TANSNOW_READ_MAX 可调");

    // ① 读文件：恰 16 过；17 拒（可接住 码＝堆耗尽）；缺省无帽照常读
    let fprog = format!(
        "文本：长度(读文件(【{}】))\n\
         尝试 {{ 读文件(【{}】) }} 接住 (e, 码) {{ 文本：e\n文本：码 }}\n",
        pj("恰16.txt"),
        pj("超16.txt")
    );
    assert_eq!(
        run(&fprog, Some("16"), None),
        format!("16\n{}\n堆耗尽\n", too_big("16"))
    );
    assert_eq!(
        run(
            &format!("文本：长度(读文件(【{}】))\n", pj("超16.txt")),
            None,
            None
        ),
        "17\n",
        "缺省帽下小文件不受影响（读 17 字节成功）"
    );
    // ② 读字节：同界
    let bprog = format!(
        "文本：长度(读字节(【{}】))\n\
         尝试 {{ 读字节(【{}】) }} 接住 (e, 码) {{ 文本：e\n文本：码 }}\n",
        pj("恰16.txt"),
        pj("超16.txt")
    );
    assert_eq!(
        run(&bprog, Some("16"), None),
        format!("16\n{}\n堆耗尽\n", too_big("16"))
    );
    // ③ 标准输入：16 字节过、17 字节拒
    let sprog = "尝试 {\n  名 s = 标准输入()\n  文本：长度(s)\n} 接住 (e, 码) {\n  文本：e\n  文本：码\n}\n";
    assert_eq!(run(sprog, Some("16"), Some("0123456789abcdef")), "16\n");
    assert_eq!(
        run(sprog, Some("16"), Some("0123456789abcdefg")),
        format!("{}\n堆耗尽\n", too_big("16"))
    );
    // ④ 读行：帽计原始读入字节（含换行）——15 字＋换行＝16 过；16 字＋换行＝17 拒
    let lprog = "尝试 {\n  名 s = 读行()\n  文本：s\n} 接住 (e, 码) {\n  文本：e\n  文本：码\n}\n";
    assert_eq!(
        run(lprog, Some("16"), Some("0123456789abcde\n")),
        "0123456789abcde\n"
    );
    assert_eq!(
        run(lprog, Some("16"), Some("0123456789abcdef\n")),
        format!("{}\n堆耗尽\n", too_big("16"))
    );
    // ⑤ 运行 捕获：子进程 stdout 16 字节（15 字＋换行）在 cap=16 过、cap=15 拒
    let rprog = format!(
        "尝试 {{\n  名 r = 运行(【{exe_s}】, [【{child_s}】])\n  文本：长度(r【1】)\n  文本：r【0】\n}} 接住 (e, 码) {{\n  文本：e\n  文本：码\n}}\n"
    );
    assert_eq!(run(&rprog, Some("16"), None), "16\n0\n");
    assert_eq!(
        run(&rprog, Some("15"), None),
        format!("{}\n堆耗尽\n", too_big("15"))
    );
    // ⑥ 坏档位显式报错（不静默回退缺省）
    let iprog = format!(
        "尝试 {{ 读文件(【{}】) }} 接住 (e, 码) {{ 文本：e }}\n",
        pj("恰16.txt")
    );
    assert_eq!(
        run(&iprog, Some("abc"), None),
        "TANSNOW_READ_MAX 须为十进制字节数（不能为空或含非数字），得到：abc\n"
    );
    assert_eq!(
        run(&iprog, Some("1099511627777"), None),
        "TANSNOW_READ_MAX 范围过大（须 ≤ 1TiB）：1099511627777\n"
    );
}

/// 2026-12-14 审查清欠：换种最小编排入仓（`自举/reseed/round.sh`＋`run_reseed.sh`）。
/// 锚：两脚本在册、无本机硬编码路径、单轮幕级 timeout＋字节非空断言、三轮未收敛
/// 非零退出、支持 TANSNOW_REPO 改指；运维手册指向入仓副本。
#[test]
fn reseed_scripts_in_repo() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let round =
        std::fs::read_to_string(root.join("自举/reseed/round.sh")).expect("round.sh 在册");
    let run = std::fs::read_to_string(root.join("自举/reseed/run_reseed.sh"))
        .expect("run_reseed.sh 在册");
    let readme = std::fs::read_to_string(root.join("自举/reseed/README.md"))
        .expect("reseed README 在册");
    let local_path = format!("/mnt/{}/langu", "e");
    for (name, s) in [("round.sh", &round), ("run_reseed.sh", &run)] {
        assert!(
            !s.contains(&local_path),
            "{} 硬编码本机路径（须参数化——TANSNOW_REPO/相对定位）",
            name
        );
    }
    assert!(
        round.contains("timeout 60") && round.contains("timeout 1800"),
        "round.sh 缺幕级 timeout 护栏"
    );
    assert!(
        round.contains("[ \"$B\" -gt 0 ]"),
        "round.sh 缺字节非空断言"
    );
    assert!(
        run.contains("RESEED FAILED") && run.contains("exit 1"),
        "run_reseed.sh 未收敛须非零退出"
    );
    assert!(
        run.contains("TANSNOW_REPO"),
        "run_reseed.sh 须支持 TANSNOW_REPO 改指"
    );
    assert!(readme.contains("run_reseed.sh"), "README 须给用法");
    if root.join("docs/运维手册.md").exists() {
        let ops = std::fs::read_to_string(root.join("docs/运维手册.md")).expect("运维手册在册");
        assert!(
            ops.contains("自举/reseed/"),
            "运维手册须指向入仓换种编排（自举/reseed/）"
        );
    }
}

/// 审阅修复批（2026-12-26）：换种单文件保险丝的余量守卫。`round.sh` 的 `ulimit -f` 是
/// 失控写的盘量上限，同时是合法产物的硬顶——cgen.elf 增长逼近上限时换种会在写盘处
/// 被斩断，而旧注释仍写「合法最大单件 ~14.2MB」（实际已 17.4MB、余量不足 3MB）。
/// 守：上限 ≥ 64MiB 且 ≥ 仓库 cgen 种子尺寸的 2 倍——逼近即红，同批抬上限。
#[test]
fn reseed_fuse_headroom_over_cgen_seed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let round =
        std::fs::read_to_string(root.join("自举/reseed/round.sh")).expect("round.sh 在册");
    let fuse = round
        .lines()
        .find_map(|l| l.trim().strip_prefix("ulimit -f "))
        .and_then(|n| n.trim().parse::<u64>().ok())
        .expect("round.sh 须设 ulimit -f 保险丝");
    let cap = fuse * 512;
    assert!(cap >= 64 * 1024 * 1024, "保险丝上限 {cap} 字节低于 64MiB");
    let cgen = std::fs::metadata(root.join("自举/elf/cgen.elf"))
        .expect("cgen 种子在册")
        .len();
    assert!(
        cgen * 2 <= cap,
        "cgen.elf {cgen} 字节已逾保险丝上限 {cap} 的一半——同批抬高 ulimit -f"
    );
}

/// 2026-12-14 双语库面批（混编清欠）：33 件库每个公开顶层成员（非 `_`）恰一个英文别名。
/// 三方对账：库内 `名 <英> = <中>` 别名块 ↔ docs/库双语名表.md ↔ 库公开成员全集；
/// 约束：英文别名小写 snake_case、不占英文关键字、同模块唯一、目标须为公开成员；
/// 末尾附英文全名程序的 VM/树双后端真跑（含易撞英文内置的成员名也须用别名 `split_path`）。
#[test]
fn lib_member_bilingual_aliases() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let keywords: BTreeSet<&str> = "text comment name if elif else while loop from to in continue break fn result and or not true false try catch error null mod"
        .split(' ')
        .collect();
    // 英文内置名（表源 70 对英文列）——库别名不得撞内置名，免得转写器把成员名当内置名译走
    let biao = std::fs::read_to_string(root.join("自举/表源.tsnow")).expect("表源在册");
    let blk = biao
        .split("名 内置对 = [")
        .nth(1)
        .and_then(|x| x.split("名 关键字对").next())
        .expect("表源内置对块");
    let mut builtin_en: BTreeSet<String> = BTreeSet::new();
    for l in blk.lines() {
        let parts: Vec<&str> = l
            .split('【')
            .skip(1)
            .filter_map(|x| x.split('】').next())
            .collect();
        if parts.len() == 2 {
            builtin_en.insert(parts[1].to_string());
        }
    }
    assert_eq!(builtin_en.len(), 70, "表源内置对解析须 70 对");
    let doc = std::fs::read_to_string(root.join("docs/库双语名表.md")).expect("库双语名表在册");
    let mut doc_rows: Vec<(String, String, String)> = vec![];
    for l in doc.lines() {
        if !l.starts_with("| ") {
            continue;
        }
        let cols: Vec<&str> = l.trim_matches('|').split('|').map(|c| c.trim()).collect();
        if cols.len() != 4 || cols[0] == "库" {
            continue;
        }
        let en = cols[2].trim_matches('`');
        doc_rows.push((cols[0].to_string(), cols[1].to_string(), en.to_string()));
    }
    let mut libs: Vec<String> = std::fs::read_dir(root.join("库"))
        .expect("库目录")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "tsnow"))
        .map(|p| p.file_stem().unwrap().to_string_lossy().to_string())
        .collect();
    libs.sort();
    assert_eq!(libs.len(), 43, "库件数应为 43");
    let mut all_pairs: Vec<(String, String, String)> = vec![];
    let mut errs: Vec<String> = vec![];
    for lib in &libs {
        let src = std::fs::read_to_string(root.join("库").join(format!("{lib}.tsnow"))).unwrap();
        // 公开成员＝别名块之前的顶层函数/名（别名块本身是实现，不计入公开面全集）
        let body = src.split("注释：── 英名别名开始").next().unwrap_or(&src);
        let mut public: Vec<String> = vec![];
        for l in body.lines() {
            if let Some(rest) = l.strip_prefix("函数 ") {
                let n = rest
                    .split(|c: char| c.is_whitespace() || c == '(')
                    .next()
                    .unwrap_or("");
                if !n.is_empty() && !n.starts_with('_') {
                    public.push(n.to_string());
                }
            } else if let Some(rest) = l.strip_prefix("名 ") {
                let n = rest
                    .split(|c: char| c.is_whitespace() || c == '=')
                    .next()
                    .unwrap_or("");
                if !n.is_empty() && !n.starts_with('_') {
                    public.push(n.to_string());
                }
            }
        }
        let Some(after) = src.split("注释：── 英名别名开始").nth(1) else {
            errs.push(format!("{lib}: 缺「英名别名开始」块"));
            continue;
        };
        let after = after.split_once('\n').map(|x| x.1).unwrap_or("");
        let Some(blk) = after.split("注释：── 英名别名结束").next() else {
            errs.push(format!("{lib}: 缺「英名别名结束」"));
            continue;
        };
        let mut alias: BTreeMap<String, String> = BTreeMap::new();
        let mut target: BTreeMap<String, String> = BTreeMap::new();
        for l in blk.lines() {
            let t = l.trim();
            if t.is_empty() || t.starts_with("注释：") {
                continue;
            }
            let Some(rest) = t.strip_prefix("名 ") else {
                errs.push(format!("{lib}: 别名块杂行：{l}"));
                continue;
            };
            let Some((en, cn)) = rest.split_once(" = ") else {
                errs.push(format!("{lib}: 别名行缺 =：{l}"));
                continue;
            };
            if !en
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                || en.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
                || keywords.contains(en)
            {
                errs.push(format!("{lib}: 英文别名不合规：{en}"));
            }
            if builtin_en.contains(en) {
                errs.push(format!("{lib}: 英文别名撞英文内置名：{en}（转写器会把成员当内置名译走）"));
            }
            if alias.insert(en.to_string(), cn.to_string()).is_some() {
                errs.push(format!("{lib}: 英文别名重复：{en}"));
            }
            if target.insert(cn.to_string(), en.to_string()).is_some() {
                errs.push(format!("{lib}: 中文成员多别名：{cn}"));
            }
            all_pairs.push((lib.clone(), cn.to_string(), en.to_string()));
        }
        let pubset: BTreeSet<&String> = public.iter().collect();
        for cn in &public {
            if !target.contains_key(cn) {
                errs.push(format!("{lib}: 公开成员缺英文别名：{cn}"));
            }
        }
        for (cn, en) in &target {
            if !pubset.contains(cn) {
                errs.push(format!("{lib}: 别名 {en} 指向非公开成员：{cn}"));
            }
            if public.contains(en) {
                errs.push(format!("{lib}: 英文别名撞本地公开名：{en}"));
            }
        }
    }
    assert!(errs.is_empty(), "库双语名三方对账失败：\n{}", errs.join("\n"));
    let mut doc_sorted = doc_rows.clone();
    doc_sorted.sort();
    all_pairs.sort();
    assert_eq!(
        doc_sorted.len(),
        all_pairs.len(),
        "库双语名表行数 {} ≠ 别名绑定数 {}",
        doc_sorted.len(),
        all_pairs.len()
    );
    assert_eq!(
        doc_sorted, all_pairs,
        "docs/库双语名表.md 与库内别名块不一致（以库内绑定为准，同批回对）"
    );

    // Runtime Oracle：英文形态全名程序（含与英文内置同名的成员别名 split）VM/树同输出
    let dir = root.join("build/vm-sandbox/lib-bilingual");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let prog = "\
mod CSV = `库/CSV.tsnow`
mod JSON = `库/JSON.tsnow`
mod Math = `库/数学.tsnow`
mod Path = `库/路径.tsnow`
mod Crc = `库/校验.tsnow`
text: CSV.encode([[`a`, `b,c`]])
text: JSON.decode(JSON.encode([1, 2]))[1]
text: Math.isqrt(16)
text: Path.split_path(`a/b/c`)
text: Crc.crc32([49, 50, 51, 52, 53, 54, 55, 56, 57])
text: length(Crc.crc_table) > 0
";
    let p = dir.join("en.tsnow");
    std::fs::write(&p, prog).unwrap();
    let want = "a,\"b,c\"\n2\n4\n[\"a/b/\", \"c\"]\n3421780262\ntrue\n";
    for (tag, extra) in [("vm", None::<&str>), ("tree", Some("--tree"))] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        if let Some(f) = extra {
            c.arg(f);
        }
        let o = c
            .arg(&p)
            .env("TANSNOW_LIB", root)
            .current_dir(root)
            .output()
            .expect("跑英文别名程序");
        assert!(
            o.status.success(),
            "{tag} 英文库别名程序失败：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            want,
            "{tag} 英文库别名输出"
        );
    }
}

/// 2026-12-14 审查清欠：仓内唯一验证入口（自举/验证.sh；两轮 TANSNOW_LIB 语义编码）
/// ＋发布前真机闸（TANSNOW_REQUIRE_REAL=1：WSL/qemu 缺席即红，不再缺席即绿）。
#[test]
fn verify_runner_and_real_gate() {
    if internal_docs_absent() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读 {p}: {e}"));
    let sh = read("自举/验证.sh");
    for s in [
        "lib",
        "tiku",
        "regressions",
        "phase4_native",
        "phase4_a64",
        "phase4_real",
        "phase4_spike",
        "phase5_bootstrap",
        "phase5_retire",
        "fuzz",
    ] {
        assert!(sh.contains(s), "验证入口缺套件：{s}");
    }
    assert!(sh.contains("unset TANSNOW_LIB"), "验证入口缺自举对拍：TANSNOW_LIB 缺席轮");
    assert!(
        sh.contains("TANSNOW_LIB=\"$LIB_ROOT\"") && sh.contains("LIB_ROOT=\"$REPO\""),
        "验证入口缺其余套件：TANSNOW_LIB＝LIB_ROOT（仓根经宿主可读形转换）轮"
    );
    assert!(
        sh.contains("cygpath -m") && sh.contains("wslpath -m"),
        "验证入口缺跨宿主路径适配（MSYS cygpath -m／WSL wslpath -m）"
    );
    assert!(sh.contains("TANSNOW_REQUIRE_REAL"), "验证入口须透传真机闸");
    // 2026-12-27：WSL 调 Windows cargo 时 Linux 环境缺省不跨界（只认 WSLENV 清单）——入口须
    // 自桥接其按套件导出的两变量，否则真机闸在 WSL 跑道上退回「缺席即跳过」（假绿面）。
    // 须带 /w 旗标（仅 WSL→Windows 方向）：无旗标则 Windows 侧测试进程再起 wsl.exe 时值倒灌
    // 回发行版（首版实证：构建配方的种子词法器报「库搜索路径必须是绝对路径（TANSNOW_LIB）：E」）。
    // 行为闸：phase5_retire::verify_runner_env_crosses_wsl_interop（桩 cargo 真跑入口，正向可见＋反向不倒灌）。
    assert!(
        sh.contains("export WSLENV")
            && sh.contains("for _v in TANSNOW_LIB TANSNOW_REQUIRE_REAL")
            && sh.contains("$_v/w"),
        "验证入口缺 WSLENV 桥接（/w 形）：WSL 跑道上 TANSNOW_LIB／TANSNOW_REQUIRE_REAL 到不了 Windows 侧测试进程，或会倒灌回发行版"
    );
    let common = read("tests/common/mod.rs");
    assert!(common.contains("pub fn require_real"), "common 缺 require_real 真机闸助");
    let real = read("tests/phase4_real.rs");
    assert!(
        real.matches("common::require_real()").count() >= 2,
        "phase4_real 的 wsl_ok/qemu_ok 均须接真机闸"
    );
    let retire = read("tests/phase5_retire.rs");
    assert!(
        retire.matches("common::require_real()").count() >= 4,
        "phase5_retire 的 wsl_ok＋三处内嵌 qemu 跳过（d256／d280／d261）均须接真机闸"
    );
    let ops = read("docs/运维手册.md");
    assert!(
        ops.contains("自举/验证.sh") && ops.contains("TANSNOW_REQUIRE_REAL"),
        "运维手册须记载验证入口与真机闸"
    );
    // 2026-12-15 广度 review：档案 §十 常用命令须含新入口与仓内换种编排
    let hans = read("docs/工作区档案.md");
    let sec10 = hans
        .split("## 十、常用命令")
        .nth(1)
        .and_then(|x| x.split("## 十一").next())
        .expect("档案 §十 常用命令在册");
    for key in [
        "sh 自举/验证.sh",
        "TANSNOW_REQUIRE_REAL=1",
        "自举/reseed/run_reseed.sh",
        "自举/reseed/round.sh",
    ] {
        assert!(sec10.contains(key), "档案 §十 常用命令缺：{key}");
    }
}

/// 2026-12-17 审查修复：醒锚闸进验证入口——「记在账上」须等于「跑得到」。
/// 缺省十套件不跑 `#[ignore]`，清单里标「发布前」的闸此前只能靠手工加 `--ignored`；
/// 现 `自举/验证.sh 发布`／`换种` 按清单第 3 列正向选闸并逐名核 ok。本闸三面：
/// ①清单 ↔ 源码：每名在 tests/*.rs 归属唯一且归属处带 `#[ignore`，两触发器下均非空；
/// ②真实执行只列单模式：宿主侧 sh 与 WSL busybox sh 的选闸结果与清单逐名全等；
/// ③证红：清单名无归属、触发器下零闸，入口一律非零退出。
/// 取经 LLVM lit（UNRESOLVED 与筛选后零运行皆算失败）、NUnit Explicit（只因正向选中而运行）。
#[test]
fn release_gate_selects_wakeup_triggers() {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &Path| {
        std::fs::read_to_string(p).unwrap_or_else(|e| panic!("读 {}: {e}", p.display()))
    };
    let sh = read(&root.join("自举/验证.sh"));
    for key in [
        "发布|换种) GATE=",
        "tests/ignore_manifest.txt",
        "--ignored --exact",
        "--test-threads=1",
        "TANSNOW_GATE_LIST",
        "TANSNOW_REQUIRE_REAL=1",
        "不得空跑即绿",
        "未报 ok",
    ] {
        assert!(sh.contains(key), "验证入口缺醒锚闸要件：{key}");
    }

    // ① 清单 ↔ 源码：归属唯一、归属处带 #[ignore
    let mut by_trigger: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for ln in read(&root.join("tests/ignore_manifest.txt")).lines() {
        let t = ln.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = t.split('｜').map(str::trim).collect();
        assert_eq!(c.len(), 4, "清单列数须 4：{t}");
        let (name, trig) = (c[0], c[2]);
        let mut owners = Vec::new();
        for e in std::fs::read_dir(root.join("tests")).expect("tests/ 在册") {
            let p = e.expect("列 tests").path();
            if p.extension().map(|x| x == "rs").unwrap_or(false) {
                let text = read(&p);
                let lines: Vec<&str> = text.lines().collect();
                let head = format!("fn {name}(");
                if let Some(i) = lines.iter().position(|l| l.trim_start().starts_with(&head)) {
                    let has_ignore = lines[i.saturating_sub(6)..=i]
                        .iter()
                        .any(|l| l.trim_start().starts_with("#[ignore"));
                    assert!(has_ignore, "{} 的 {name} 不带 #[ignore", p.display());
                    owners.push(p.file_stem().unwrap().to_string_lossy().to_string());
                }
            }
        }
        assert_eq!(owners.len(), 1, "{name} 的归属套件须唯一，实得 {owners:?}");
        for key in ["发布前", "换种后", "收尾"] {
            if trig.contains(key) {
                by_trigger
                    .entry(key)
                    .or_default()
                    .push(format!("{} {}", owners[0], name));
            }
        }
    }
    assert_eq!(by_trigger.len(), 3, "三触发器各须有闸：{by_trigger:?}");
    for (k, v) in &by_trigger {
        assert!(!v.is_empty(), "触发器「{k}」下零闸");
    }

    // ② 真实执行只列单模式——两种 POSIX sh 栖息地
    fn win_to_wsl(p: &Path) -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        let b = s.as_bytes();
        if b.len() > 2 && b[1] == b':' {
            format!("/mnt/{}{}", (b[0] as char).to_lowercase(), &s[2..])
        } else {
            s
        }
    }
    fn posix_sh() -> Option<PathBuf> {
        if std::process::Command::new("sh")
            .args(["-c", "true"])
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(PathBuf::from("sh"));
        }
        let git = std::process::Command::new("git")
            .arg("--exec-path")
            .output()
            .ok()?;
        let mut base = PathBuf::from(String::from_utf8_lossy(&git.stdout).trim());
        for _ in 0..3 {
            base = base.parent()?.to_path_buf();
        }
        ["bin/sh.exe", "usr/bin/sh.exe"]
            .iter()
            .map(|r| base.join(r))
            .find(|p| p.is_file())
    }
    let script_wsl = win_to_wsl(&root.join("自举/验证.sh"));
    let run_host = |repo: Option<String>, mode: &str| -> std::process::Output {
        let mut c = std::process::Command::new(posix_sh().expect("缺 POSIX sh"));
        c.current_dir(root).env("TANSNOW_GATE_LIST", "1");
        if let Some(r) = &repo {
            c.env("TANSNOW_REPO", r);
        }
        c.arg("自举/验证.sh")
            .arg(mode)
            .output()
            .expect("跑验证入口只列单（宿主 sh）")
    };
    let run_host_cargo = |repo: Option<String>, mode: &str, cargo: &str| -> std::process::Output {
        let mut c = std::process::Command::new(posix_sh().expect("缺 POSIX sh"));
        c.current_dir(root).env("CARGO", cargo);
        if let Some(r) = &repo {
            c.env("TANSNOW_REPO", r);
        }
        c.arg("自举/验证.sh")
            .arg(mode)
            .output()
            .expect("跑验证入口（假 cargo）")
    };
    let run_wsl = |repo: Option<String>, mode: &str| -> std::process::Output {
        let mut c = std::process::Command::new("wsl");
        c.args([
            "-d",
            &common::wsl_distro(),
            "--",
            "/bin/busybox",
            "env",
            "TANSNOW_GATE_LIST=1",
        ]);
        if let Some(r) = &repo {
            c.arg(format!("TANSNOW_REPO={}", win_to_wsl(Path::new(r))));
        }
        c.arg("sh").arg(&script_wsl).arg(mode).output().expect("跑验证入口只列单（WSL）")
    };
    fn sorted_lines(o: &std::process::Output) -> Vec<String> {
        let mut v: Vec<String> = String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        v.sort();
        v
    }
    fn check_lists(
        label: &str,
        by_trigger: &std::collections::BTreeMap<&str, Vec<String>>,
        list: &dyn Fn(&str) -> std::process::Output,
    ) {
        for (key, mode) in [("发布前", "发布"), ("换种后", "换种"), ("收尾", "换种全")] {
            let o = list(mode);
            assert!(
                o.status.success(),
                "{label}「{mode}」只列单须成功：{}",
                String::from_utf8_lossy(&o.stderr)
            );
            let mut want = by_trigger[key].clone();
            want.sort();
            assert_eq!(sorted_lines(&o), want, "{label}「{mode}」选闸与清单不符");
        }
    }
    // ③ 证红用的假仓：build/ 类暂存区（不入库）
    struct ProbeCleanup(std::path::PathBuf);
    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let probe = root
        .join("build_tmp")
        .join(format!("gate_probe_{}", std::process::id()));
    std::fs::create_dir_all(probe.join("tests")).unwrap();
    // 失败/panic 也清：旧版仅在末尾 remove_dir_all，一次失败留下 build_tmp/gate_probe_<pid>
    let _probe_cleanup = ProbeCleanup(probe.clone());
    std::fs::write(
        probe.join("tests").join("fake.rs"),
        "#[test]\n#[ignore = \"probe\"]\nfn real_gate() {}\n",
    )
    .unwrap();
    fn expect_red(
        probe: &Path,
        label: &str,
        run: &dyn Fn(Option<String>, &str) -> std::process::Output,
        manifest: &str,
        mode: &str,
        needle: &str,
    ) {
        std::fs::write(probe.join("tests").join("ignore_manifest.txt"), manifest).unwrap();
        let o = run(Some(probe.to_string_lossy().replace('\\', "/")), mode);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "{label}「{mode}」应红却绿（{needle}）");
        assert!(err.contains(needle), "{label}「{mode}」红得不对：{err}");
    }
    let real_or_skip = |note: &str| {
        if common::require_real() {
            panic!("TANSNOW_REQUIRE_REAL=1：{note}——验证入口只列单不得缺席即绿");
        }
        eprintln!("〔跳过〕{note}");
    };

    if posix_sh().is_some() {
        check_lists("宿主 sh", &by_trigger, &|m| run_host(None, m));
        expect_red(
            &probe,
            "宿主 sh",
            &run_host,
            "real_gate｜x｜发布前｜y\nghost_gate｜x｜发布前｜y\n",
            "发布",
            "无归属",
        );
        expect_red(&probe, "宿主 sh", &run_host, "real_gate｜x｜发布前｜y\n", "换种", "清单为空");
        // 红线：假 cargo 退出 0 但不报 `test ... ok` → 必红「未执行到位」
        std::fs::write(
            probe.join("tests").join("ignore_manifest.txt"),
            "real_gate｜x｜发布前｜y\n",
        )
        .unwrap();
        let repo_s = probe.to_string_lossy().replace('\\', "/");
        let o = run_host_cargo(Some(repo_s.clone()), "发布", "true");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "假 cargo 未报 ok 应红却绿");
        assert!(err.contains("未执行到位"), "缺 ok 行红得不对：{err}");
        // 红线：假 cargo 非零退出 → 必红「套件报红」
        let o = run_host_cargo(Some(repo_s), "发布", "false");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "假 cargo 非零退出应红却绿");
        assert!(err.contains("套件报红"), "非零退出红得不对：{err}");
    } else {
        real_or_skip("宿主侧无 POSIX sh——验证入口只列单未实跑");
    }
    let wsl_ok = std::process::Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "--",
            "/bin/busybox",
            "echo",
            "PROBE_OK",
        ])
        .output()
        .map(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "PROBE_OK"
        })
        .unwrap_or(false);
    if wsl_ok {
        check_lists("WSL busybox sh", &by_trigger, &|m| run_wsl(None, m));
        expect_red(
            &probe,
            "WSL busybox sh",
            &run_wsl,
            "real_gate｜x｜发布前｜y\nghost_gate｜x｜发布前｜y\n",
            "发布",
            "无归属",
        );
        expect_red(
            &probe,
            "WSL busybox sh",
            &run_wsl,
            "real_gate｜x｜发布前｜y\n",
            "换种",
            "清单为空",
        );
    } else {
        real_or_skip("本机无 WSL 发行版——验证入口只列单的 busybox sh 面未实跑");
    }
}

/// 2026-12-14 审查清欠：生成器环境矩阵——`docs/生成器环境.md` ↔ 七个 `自举/*.py`
/// 脚本内版本钉 ↔ 夹具目录存在。双 Python 钉（15.1／16.0）显式化，不静默缩表。
#[test]
fn generator_env_matrix() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读 {p}: {e}"));
    let doc = read("docs/生成器环境.md");
    let scripts = [
        "生成词法表.py",
        "生成大小写表.py",
        "生成规范表.py",
        "生成域名表.py",
        "生成字素表.py",
        "生成拼音表.py",
        "生成简繁表.py",
        "生成GB18030表.py",
        "gen_tntab.py",
    ];
    for s in scripts {
        assert!(doc.contains(s), "生成器环境矩阵缺 {s}");
        let src = read(&format!("自举/{s}"));
        assert!(src.contains("生成器环境.md"), "{s} 头注须指向 docs/生成器环境.md");
        assert!(
            src.contains("ROOT = Path(__file__).resolve().parents[1]"),
            "{s} 须以仓库根为路径基准（任意 cwd 可运行）"
        );
    }
    let lex = read("自举/生成词法表.py");
    assert!(
        lex.contains("EXPECTED_UNICODE = '15.1.0'"),
        "生成词法表.py 版本钉须为 15.1.0（同批回对矩阵）"
    );
    let case = read("自举/生成大小写表.py");
    assert!(
        case.contains("EXPECTED_UNIDATA = \"16.0.0\""),
        "生成大小写表.py 版本钉须为 16.0.0（同批回对矩阵）"
    );
    let norm = read("自举/生成规范表.py");
    assert!(
        norm.contains("EXPECTED_UNIDATA = '16.0.0'"),
        "生成规范表.py 版本钉须为 16.0.0（同批回对矩阵）"
    );
    let py = read("自举/生成拼音表.py");
    assert!(
        py.contains("EXPECTED_UNIDATA = '16.0.0'"),
        "生成拼音表.py 版本钉须为 16.0.0（同批回对矩阵）"
    );
    let jf = read("自举/生成简繁表.py");
    assert!(
        jf.contains("Simplified-Traditional.xml"),
        "生成简繁表.py 须读 CLDR 简繁规则夹具"
    );
    let gb = read("自举/生成GB18030表.py");
    assert!(
        gb.contains("whatwg-gb18030/index-gb18030.txt") && gb.contains("whatwg-gb18030/index-gb18030-ranges.txt"),
        "生成GB18030表.py 须读 WHATWG 双夹具"
    );
    for f in [
        "tests/fixtures/idna-15.1.0",
        "tests/fixtures/grapheme-15.1.0",
        "tests/fixtures/unihan-16.0.0",
        "tests/fixtures/cldr-46",
        "tests/fixtures/whatwg-gb18030",
    ] {
        assert!(root.join(f).is_dir(), "夹具目录缺失：{f}");
    }
    assert!(
        doc.contains("15.1.0") && doc.contains("16.0.0"),
        "环境矩阵须显式写出 15.1／16.0 两套钉"
    );
}

/// BT 弧（规划稿 2026-12-15 §5.1）：英文软关键字孪生——`type/match/then/
/// exhaustive/view/as/rest/open` 与中文直降同 AST、同树/VM 行为；上下文外仍是
/// 普通标识符（零词法改动）。混合写法（D008 零切换）同判。
#[test]
fn bt_dialect_english_twin() {
    use std::process::Command;

    let parse_direct = |src: &str| -> Vec<tansnow::ast::Stmt> {
        let lexed = lexer::lex_in(src, "bt.tsnow").expect("词法失败");
        parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).expect("直降解析失败")
    };
    let ast_of = |src: &str| -> Vec<String> {
        parser::ast_lines(&parse_direct(src))
            .iter()
            .map(|l| {
                let cs: Vec<char> = l.chars().collect();
                let mut r = String::new();
                let mut i = 0;
                while i < cs.len() {
                    if cs[i] == '@' {
                        let mut j = i + 1;
                        while j < cs.len() && cs[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j > i + 1 && j < cs.len() && cs[j] == ':' {
                            let mut k = j + 1;
                            while k < cs.len() && cs[k].is_ascii_digit() {
                                k += 1;
                            }
                            if k > j + 1 && k < cs.len() && cs[k] == ' ' {
                                i = k + 1;
                                continue;
                            }
                        }
                    }
                    r.push(cs[i]);
                    i += 1;
                }
                r
            })
            .collect()
    };
    let run_tree_direct = |src: &str| -> Vec<String> {
        tansnow::interp::with_big_stack(move || {
            let lexed = lexer::lex_in(src, "bt.tsnow").expect("词法失败");
            let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true)
                .expect("直降解析失败");
            let mut it = Interp::new();
            it.run(&stmts).expect("树运行失败");
            it.out
        })
    };
    let run_vm_direct = |src: &str| -> Vec<String> {
        let lexed = lexer::lex_in(src, "bt.tsnow").expect("词法失败");
        let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true)
            .expect("直降解析失败");
        let fp = bytecode::compile(&stmts);
        let mut out = vec![];
        vm::run(&fp, &mut out).expect("VM 运行失败");
        out
    };

    let zh = r#"类型 形 {
  圆(半径)
  | 方(边, 高)
  | 点
}

函数 头(v) {
  结果 [真, v]
}

函数 判(v) {
  匹配 (v) {
    形.圆(名 r) 则 { 结果 r }
    形.方{边: 名 a, 高: 名 b} 则 { 结果 a + b }
    形.点() 则 { 结果 0 }
  }
}

函数 抽(v) {
  匹配 (v) {
    [名 a, 剩 名 r, 名 z] 则 { 结果 [a, r, z] }
    1 或 2 则 { 结果 11 }
    1 开 到 5 则 { 结果 12 }
    3 到 9 开 则 { 结果 13 }
    5 开 到 8 开 则 { 结果 14 }
    {【k】: 名 x} 且 x > 0 则 { 结果 x }
    [1, 2] 作 名 all 则 { 结果 all }
    视 头(名 y) 则 { 结果 y }
    否则 { 结果 -1 }
  }
}

函数 穷(v) {
  匹配 (v) 穷尽 形 {
    形.圆(_) 则 { 结果 1 }
    形.方(_, _) 则 { 结果 2 }
    形.点() 则 { 结果 3 }
  }
}

名 值 = 匹配 (7) {
  7 则 { 结果 70 }
  否则 { 结果 0 }
}

文本：判(契.造(形, 【圆】, [3]))
文本：判(契.造(形, 【方】, [2, 4]))
文本：判(契.造(形, 【点】, []))
文本：抽([1, 2, 3])
文本：抽(2)
文本：抽(4)
文本：抽(7)
文本：抽(6)
文本：抽({【k】: 5})
文本：抽([1, 2])
文本：抽([9])
文本：穷(契.造(形, 【圆】, [1]))
文本：穷(契.造(形, 【方】, [1, 2]))
文本：穷(契.造(形, 【点】, []))
文本：值
"#;
    let en = r#"type 形 {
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

text: 判(契.造(形, 【圆】, [3]))
text: 判(契.造(形, 【方】, [2, 4]))
text: 判(契.造(形, 【点】, []))
text: 抽([1, 2, 3])
text: 抽(2)
text: 抽(4)
text: 抽(7)
text: 抽(6)
text: 抽({【k】: 5})
text: 抽([1, 2])
text: 抽([9])
text: 穷(契.造(形, 【圆】, [1]))
text: 穷(契.造(形, 【方】, [1, 2]))
text: 穷(契.造(形, 【点】, []))
text: 值
"#;

    // ① AST：中英两形直降逐字同（同缩进同语句锚）。
    assert_eq!(ast_of(zh), ast_of(en), "中英双形直降 AST 应逐字同");

    // ② 混用（D008 零切换）：英文软词＋中文硬词混写同判。
    let mixed = zh
        .replace("函数 判(v) {", "fn 判(v) {")
        .replace("  匹配 (v) {\n    形.圆(名 r) 则", "  match (v) {\n    形.圆(name r) then")
        .replace("名 值 = 匹配 (7) {", "name 值 = match (7) {");
    assert_eq!(ast_of(zh), ast_of(&mixed), "中英混写 AST 应同");

    // ③ 行为：CLI 实跑（直降默认开；带 `库/契`）——中英两形 × 树/VM 四跑同判。
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bt-twin");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zh_run = format!("库 契 = 【库/契约.tsnow】\n{zh}");
    let en_run = format!("mod 契 = `库/契约.tsnow`\n{en}");
    let zh_p = dir.join("zh.tsnow");
    let en_p = dir.join("en.tsnow");
    std::fs::write(&zh_p, zh_run).unwrap();
    std::fs::write(&en_p, en_run).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let stdout = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let stderr = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let mut ref_out = String::new();
    for backend in [vec![], vec!["--tree"]] {
        let mut zargs: Vec<&str> = backend.clone();
        zargs.push(zh_p.to_str().unwrap());
        let mut eargs: Vec<&str> = backend.clone();
        eargs.push(en_p.to_str().unwrap());
        let zo = run(&zargs);
        let eo = run(&eargs);
        assert!(zo.status.success(), "中文 CLI 失败：{}", stderr(&zo));
        assert!(eo.status.success(), "英文 CLI 失败：{}", stderr(&eo));
        assert_eq!(stdout(&zo), stdout(&eo), "CLI 中英输出应逐字同（{backend:?}）");
        if ref_out.is_empty() {
            ref_out = stdout(&eo);
        } else {
            assert_eq!(stdout(&eo), ref_out, "树/VM 输出应逐字同");
        }
    }
    let lines: Vec<&str> = ref_out.lines().collect();
    assert_eq!(&lines[..3], &["3", "6", "0"], "构造模式直降输出");
    assert_eq!(lines.last().copied(), Some("70"), "值匹配直降输出");

    // 容忍解析路径（`--check`／LSP 共用 parse_tolerant）与执行路径同语法。
    let ck = run(&["--check", en_p.to_str().unwrap()]);
    assert!(ck.status.success(), "英文直降源 --check 应通过：{}", stderr(&ck));

    // ④ 碰撞面：软词在非语法位仍是普通标识符／函数名／字面键成员名。
    let collide = r#"name match = 5
name type = 2
name then = 1
name rest = 3
name as = 4
fn open(x) { result x + 1 }
fn view(x) { result x * 2 }
name d = {【type】: 9, 【match】: 8}
text: match
text: type + then + rest + as
text: open(type) + view(then)
text: d.type
text: d.match
name 匹配 = 6
text: 匹配
type = 7
text: type
"#;
    let want_collide = vec![
        "5".to_string(),
        "10".to_string(),
        "5".to_string(),
        "9".to_string(),
        "8".to_string(),
        "6".to_string(),
        "7".to_string(),
    ];
    assert_eq!(run_tree_direct(collide), want_collide, "碰撞面树输出");
    assert_eq!(run_vm_direct(collide), want_collide, "碰撞面 VM 输出");

    let call_names = r#"fn type(x) { result x + 1 }
fn match(x) { result x * 2 }
name open = 3
text: type(5)
text: match(4)
text: open
"#;
    assert_eq!(
        run_tree_direct(call_names),
        vec!["6".to_string(), "8".to_string(), "3".to_string()],
        "软词作函数名/变量名调用应合法"
    );

    // ⑤ 语法位缺英文形关键字仍按既有中文规范报错（D080 单一规范形）。
    let bad = "type 形 { 圆(半径) }\nfn 判(v) { match (v) { 形.圆(name r) { result r } } }\n";
    let lexed = lexer::lex_in(bad, "bt.tsnow").unwrap();
    let err = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true)
        .expect_err("缺 then 应报语法错");
    assert!(err.to_string().contains("则"), "缺 then 诊断应沿用规范消息：{err}");
}

/// R 弧（规划稿 2026-12-15 §5.2）：记录与字段面 P1——`记录/record` 声明、
/// 短构造糖 `点{…}`、字段选择器 `点.x`、记录模式；中英孪生 AST 去位置同构、
/// CLI 双后端同输出；负例与动态属性边界。
#[test]
fn bt_record_fields_twin() {
    use std::process::Command;
    let parse_direct = |src: &str| -> Vec<tansnow::ast::Stmt> {
        let lexed = lexer::lex_in(src, "rec.tsnow").expect("词法失败");
        parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).expect("直降解析失败")
    };
    let strip = |l: &str| -> String {
        let cs: Vec<char> = l.chars().collect();
        let mut r = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 && k < cs.len() && cs[k] == ' ' {
                        i = k + 1;
                        continue;
                    }
                }
            }
            r.push(cs[i]);
            i += 1;
        }
        r
    };
    let ast_of = |src: &str| -> Vec<String> {
        parser::ast_lines(&parse_direct(src))
            .iter()
            .map(|l| strip(l))
            .collect()
    };

    let zh = r#"记录 点 {
  x,
  y
}
记录 方 { 边, 高 }

名 p = 点{ x: 3, y: 4 }
文本：点.x(p) + 点.y(p)
文本：p
名 q = 点{ y: 7, x: 8 }
文本：点.x(q) + 点.y(q)
名 取y = 点.y
文本：取y(q)
匹配 (p) {
  点{ y: 名 b, x: 名 a } 则 { 文本：a * 10 + b }
  否则 { 文本：0 }
}
文本：匹配 (q) {
  点{ x: 名 a, y: 名 b } 则 { 结果 a + b }
  否则 { 结果 0 }
}
名 r = 方{ 高: 2, 边: 5 }
文本：方.边(r)
名 p2 = 点{ 随 p, y: 9 }
文本：p2
文本：点.x(p2) + 点.y(p2)
名 p3 = 点{ 随 p }
文本：p3
名 p4 = 点{ 随 p, y: 9, x: 1 }
文本：p4
函数 钉(序, 标, 值) {
  push(序, 标)
  结果 值
}
名 序 = []
名 p5 = 点{ 随 钉(序, 【基】, p), y: 钉(序, 【改y】, 8), x: 钉(序, 【改x】, 6) }
文本：序
文本：p5
尝试 {
  名 坏 = 方{ 随 p, 边: 1 }
  文本：坏
} 接住 (e) {
  文本：【捕获】
}
"#;
    let en = r#"record 点 {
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
    assert_eq!(ast_of(zh), ast_of(en), "记录中英两形 AST 去位置应同");
    assert_eq!(ast_of(zh), ast_of(&zh.replace("记录 点", "record 点")));

    // CLI 真跑：中英 × 树/VM 四跑同输出。
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bt-record");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zh_p = dir.join("zh.tsnow");
    let en_p = dir.join("en.tsnow");
    std::fs::write(&zh_p, format!("库 契 = 【库/契约.tsnow】\n{zh}")).unwrap();
    std::fs::write(&en_p, format!("mod 契 = `库/契约.tsnow`\n{en}")).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let stdout = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let stderr = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let want = "7\n[\"点·点\", 3, 4]\n15\n7\n34\n15\n5\n[\"点·点\", 3, 9]\n12\n[\"点·点\", 3, 4]\n[\"点·点\", 1, 9]\n[\"基\", \"改y\", \"改x\"]\n[\"点·点\", 6, 8]\n捕获\n";
    for backend in [vec![], vec!["--tree"]] {
        let mut zargs: Vec<&str> = backend.clone();
        zargs.push(zh_p.to_str().unwrap());
        let mut eargs: Vec<&str> = backend.clone();
        eargs.push(en_p.to_str().unwrap());
        let zo = run(&zargs);
        let eo = run(&eargs);
        assert!(zo.status.success(), "中文 CLI 失败：{}", stderr(&zo));
        assert!(eo.status.success(), "英文 CLI 失败：{}", stderr(&eo));
        assert_eq!(stdout(&zo), want, "记录中文输出（{backend:?}）");
        assert_eq!(stdout(&eo), want, "记录英文输出（{backend:?}）");
    }

    // 容忍路径（--check）与执行同语法。
    let ck = run(&["--check", en_p.to_str().unwrap()]);
    assert!(ck.status.success(), "记录英文源 --check 应通过：{}", stderr(&ck));

    // 负例：声明/构造/选择器/模式错误面。
    let err_of = |src: &str| -> String {
        let lexed = lexer::lex_in(src, "rec.tsnow").unwrap();
        parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true)
            .expect_err("应报语法错")
            .to_string()
    };
    assert!(err_of("记录 空记录 { }\n").contains("记录块无字段"));
    assert!(err_of("记录 点 { x, x }\n").contains("字段「x」重复"));
    assert!(err_of("记录 点 { _ }\n").contains("不得为「_」"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1 }\n").contains("缺「y」"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n文本：点.z(p)\n")
        .contains("没有字段「z」"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1, y: 2, z: 3 }\n")
        .contains("没有字段「z」"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n匹配 (p) { 点{ x: 名 a } 则 { 文本：a } }\n")
        .contains("缺"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n名 q = 点{ 随 p, z: 1 }\n")
        .contains("没有字段「z」"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n名 q = 点{ 随 p, y: 1, y: 2 }\n")
        .contains("字段「y」重复"));
    assert!(err_of("记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n名 q = 点{ 随 p y: 1 }\n")
        .contains("记录更新需要 , 或 }"));
    // 字段名恰叫 `with`：`带{ with: 1, … }` 是构造，不是更新；`带.with(a)` 是选择器。
    let edge_src = "记录 带 { with, 值 }\n名 a = 带{ with: 1, 值: 2 }\n文本：带.with(a)\n";
    let edge_ast = ast_of(edge_src).join("\n");
    assert!(
        edge_ast.contains("文:造") && edge_ast.contains("文:取") && !edge_ast.contains("文:更"),
        "字段名 with 不得误判为记录更新：{edge_ast}"
    );
    // 动态属性 `p.x` 不做糖：`p` 是变量而非记录类型名，按普通成员下标解析成功。
    let dyn_src = "记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n名 v = p.x\n";
    let stmts = parse_direct(dyn_src);
    assert_eq!(stmts.len(), 3, "动态属性行按普通成员访问解析");
    assert!(
        !parser::ast_lines(&stmts).join("\n").contains("契 文:取"),
        "`p.x` 不得降为 契.取 访问器"
    );
}

/// D 弧 P1（2026-12-15 创新规划 §5.3）：诊断机读 NDJSON（`--诊断=json`）＋
/// 首批 lint（不可达代码／字典重复键／浮点判等）。警告不改出口；词法/语法错
/// 仍 exit 1；机读面/人读面同数同源；干净源零输出。
#[test]
fn diag_json_and_lint_p1() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/diag-p1");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();

    let warn_src = "函数 f() {\n  结果 1\n  文本：【不可达】\n}\n名 d = {【a】: 1, 【a】: 2}\n文本：3.0 == 3.0\n文本：1 == 1\n";
    let warn_p = dir.join("warn.tsnow");
    std::fs::write(&warn_p, warn_src).unwrap();
    let wp = warn_p.to_string_lossy().to_string();

    // ① 机读面：一行一对象，码/级别/span 稳定；警告不改出口。
    let jo = run(&["--check", "--诊断=json", &wp]);
    assert_eq!(jo.status.code(), Some(0), "警告不应改出口：{}", err(&jo));
    assert!(out(&jo).is_empty(), "诊断只走 stderr：{}", out(&jo));
    let je = err(&jo);
    let lines: Vec<&str> = je.lines().collect();
    assert_eq!(lines.len(), 3, "应恰三条告警：{lines:?}");
    assert!(
        lines[0].starts_with(
            "{\"kind\":\"diagnostic\",\"version\":1,\"level\":\"warning\",\"code\":\"unreachable-code\","
        ) && lines[0].contains(
            "\"message\":\"不可达代码：此语句位于 结果／错／跳出／继续 之后\""
        ) && lines[0].contains("\"span\":{\"line\":3,\"col\":3,\"end_line\":null,\"end_col\":null}")
            && lines[0].contains(
                "\"notes\":[{\"line\":2,\"col\":3,\"message\":\"控制流在此语句已结束\"}]"
            )
            && lines[0].ends_with("\"notes\":[{\"line\":2,\"col\":3,\"message\":\"控制流在此语句已结束\"}],\"suggestion\":null,\"rendered\":null}"),
        "不可达诊断行不符：{}",
        lines[0]
    );
    assert!(
        lines[1].starts_with(
            "{\"kind\":\"diagnostic\",\"version\":1,\"level\":\"warning\",\"code\":\"duplicate-key\","
        ) && lines[1].contains("\"span\":{\"line\":5,\"col\":null,\"end_line\":null,\"end_col\":null}")
            && lines[1].contains("重复（后者覆盖前者）"),
        "重复键诊断行不符：{}",
        lines[1]
    );
    assert!(
        lines[2].starts_with(
            "{\"kind\":\"diagnostic\",\"version\":1,\"level\":\"warning\",\"code\":\"float-equality\","
        ) && lines[2].contains("\"span\":{\"line\":6,\"col\":1,\"end_line\":null,\"end_col\":null}"),
        "浮点判等诊断行不符：{}",
        lines[2]
    );
    for l in &lines {
        assert!(l.contains("warn.tsnow"), "诊断须带文件名：{l}");
        assert!(l.contains("\"kind\":\"diagnostic\",\"version\":1"), "诊断头缺：{l}");
    }

    // ② 人读面与机读面同源同数；警告仍走 stderr、stdout 空。
    let ho = run(&["--check", &wp]);
    assert_eq!(ho.status.code(), Some(0), "人读 --check 应 exit 0");
    assert!(out(&ho).is_empty());
    let herr = err(&ho);
    assert_eq!(herr.matches("警告：").count(), 3, "人读告警数应 3：{herr}");
    assert!(herr.contains("不可达代码") && herr.contains("字典字面量键") && herr.contains("浮点字面量"));
    assert!(!herr.contains("\"kind\":\"diagnostic\""), "非 json 模式不得出 NDJSON");

    // ③ 仅 `--诊断=json` 隐含 check；干净源零输出；语法错走 error 且 exit 1。
    let clean_p = dir.join("clean.tsnow");
    std::fs::write(&clean_p, "文本：【好】\n").unwrap();
    let co = run(&["--诊断=json", clean_p.to_str().unwrap()]);
    assert_eq!(co.status.code(), Some(0), "干净源应 exit 0：{}", err(&co));
    assert!(err(&co).is_empty(), "干净源应零诊断：{}", err(&co));
    let bad_p = dir.join("bad.tsnow");
    std::fs::write(&bad_p, "文本：1 +\n").unwrap();
    let bo = run(&["--check", "--诊断=json", bad_p.to_str().unwrap()]);
    assert_eq!(bo.status.code(), Some(1), "语法错应 exit 1");
    let be = err(&bo);
    assert!(
        be.lines().any(|l| l.contains("\"level\":\"error\"")
            && l.contains("\"code\":\"syntax-error\"")
            && l.contains("\"kind\":\"diagnostic\"")),
        "语法错 NDJSON 不符：{be}"
    );
}

/// 2026-12-14 深度 review 清欠：v1 内联无命名空间——标准库一律以 v2 命名空间使用。
/// 库内公开英文别名会被 v1 内联吸入调用方作用域（D096「同名冲突自负」）；
/// 本锚：手册/题集/名表有边界声明，且仓内活文档/示例/库不出现 v1 内联标准库写法。
#[test]
fn v1_inline_stdlib_boundary() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| {
        std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("读 {p}: {e}"))
    };
    let shouce = read("手册.md");
    let tiku = read("梦码题集.md");
    assert!(shouce.contains("v1 内联与标准库边界"), "手册缺 v1 内联标准库边界声明");
    assert!(tiku.contains("v1 内联与标准库边界"), "题集缺 v1 内联标准库边界声明");
    let doc = read("docs/库双语名表.md");
    assert!(
        doc.contains("v2 命名空间") && doc.contains("v1 内联"),
        "库双语名表缺使用形态边界"
    );
    let mut files = vec![
        "README.md".to_string(),
        "手册.md".to_string(),
        "梦码题集.md".to_string(),
    ];
    for dir in ["docs", "示例"] {
        for e in std::fs::read_dir(root.join(dir)).unwrap_or_else(|e| panic!("读 {dir}: {e}")) {
            let e = e.unwrap();
            let n = e.file_name().to_string_lossy().to_string();
            if e.path().is_file() && (n.ends_with(".md") || n.ends_with(".tsnow")) {
                files.push(format!("{dir}/{n}"));
            }
        }
    }
    let pats = ["库 【库/", "库【库/", "mod `库/", "mod 【库/"];
    for f in &files {
        let s = read(f);
        for p in pats {
            assert!(
                !s.contains(p),
                "{f} 出现 v1 内联标准库写法（标准库须用 v2 命名空间）：{p}"
            );
        }
    }
}

/// P 弧（规划 2026-12-15 之二 §5.1）：管道 `|>` 仅解析器降糖（零词法新记号）。
/// 复核：`lhs |> f(a)` ≡ `f(lhs, a)`；裸函数值/字段选择器 ≡ `f(lhs)`；链式左结合；
/// 绑定力 2.5（高于 且/或、低于比较/位/算术）；RHS 只取后缀表达式（`+ 1` 在外）；
/// `|` 与 `>` 必须同行紧邻（`| >` 非管道，位或/模式或不受影响）。
#[test]
fn pipe_operator_twin() {
    use std::process::Command;
    let parse_direct = |src: &str| -> Vec<tansnow::ast::Stmt> {
        let lexed = lexer::lex_in(src, "pipe.tsnow").expect("词法失败");
        parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).expect("直降解析失败")
    };
    let strip = |l: &str| -> String {
        let cs: Vec<char> = l.chars().collect();
        let mut r = String::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i] == '@' {
                let mut j = i + 1;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < cs.len() && cs[j] == ':' {
                    let mut k = j + 1;
                    while k < cs.len() && cs[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > j + 1 && k < cs.len() && cs[k] == ' ' {
                        i = k + 1;
                        continue;
                    }
                }
            }
            r.push(cs[i]);
            i += 1;
        }
        r
    };
    let ast_of = |src: &str| -> Vec<String> {
        parser::ast_lines(&parse_direct(src))
            .iter()
            .map(|l| strip(l))
            .collect()
    };

    let pipe_src = r#"名 双 = 函数(x) { 结果 x * 2 }
函数 加(a, b) { 结果 a + b }
函数 是正(x) { 结果 x > 0 }
函数 记(x, 序, 标) {
  追加(序, 标)
  结果 x + 长度(序)
}
名 序 = []
文本：3 |> 双
文本：5 |> 加(3)
文本：3 |> 双 |> 加(4)
文本：5 |> 加(3) + 1
文本：1 + 2 |> 双
文本：真 且 5 |> 是正
文本：5 |> 是正 且 真
文本：5 |> 记(序, 【P】)
文本：序
"#;
    let hand_src = r#"名 双 = 函数(x) { 结果 x * 2 }
函数 加(a, b) { 结果 a + b }
函数 是正(x) { 结果 x > 0 }
函数 记(x, 序, 标) {
  追加(序, 标)
  结果 x + 长度(序)
}
名 序 = []
文本：双(3)
文本：加(5, 3)
文本：加(双(3), 4)
文本：加(5, 3) + 1
文本：双(1 + 2)
文本：真 且 是正(5)
文本：是正(5) 且 真
文本：记(5, 序, 【P】)
文本：序
"#;
    assert_eq!(ast_of(pipe_src), ast_of(hand_src), "管道降糖 AST 应等于手写调用");

    // 负向：`| >` 有空格不作管道（退回位或后右值 `>` 报语法错）。
    let bad = "文本：1 | > 2\n";
    let lx = lexer::lex_in(bad, "pipe_bad.tsnow").expect("词法失败");
    assert!(
        parser::parse_with(&lx.toks, &lx.lines, &lx.cols, true).is_err(),
        "`| >` 不应被当作管道"
    );

    // CLI 真跑：中英同符号 + 记录选择器协同 + 模式 `|` 回归。
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/pipe");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("pipe.tsnow");
    let src = format!(
        "库 契 = 【库/契约.tsnow】\n记录 点 {{ x, y }}\n名 p = 点{{ x: 3, y: 4 }}\n{pipe_src}文本：p |> 点.x\n文本：点{{ 随 p, y: 9 }} |> 点.y\n匹配 (2) {{\n  1 或 2 则 {{ 文本：【命中】 }}\n  否则 {{ 文本：【未命中】 }}\n}}\n"
    );
    std::fs::write(&p, src).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let want = "6\n8\n10\n9\n6\ntrue\ntrue\n6\n[\"P\"]\n3\n9\n命中\n";
    for backend in [vec![], vec!["--tree"]] {
        let mut a: Vec<&str> = backend.clone();
        a.push(p.to_str().unwrap());
        let o = run(&a);
        assert_eq!(o.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(String::from_utf8_lossy(&o.stdout), want, "backend {backend:?}");
    }
    let ck = run(&["--check", p.to_str().unwrap()]);
    assert_eq!(ck.status.code(), Some(0), "--check 应接受管道：{}", String::from_utf8_lossy(&ck.stderr));
}

/// D 弧 P2（诊断契约）：lint 家族扩面＋稳定建议＋`--严` 严格模式。
/// 新码：`unused-binding` / `unused-param` / `self-assignment`；
/// `unused-*` 带 machine-applicable 的 `_名` 建议；`--严` 使告警 exit 1（隐含 --check）。
#[test]
fn lint_family_p2() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/diag-p2");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();

    let src = "函数 丢(未用参) {\n  名 孤 = 1\n  名 _静 = 2\n  名 用 = 3\n  结果 用\n}\n函数 闭(x) {\n  名 y = x + 10\n  结果 函数() { 结果 y }()\n}\n函数 自(n) {\n  n = n\n  结果 n\n}\n文本：丢(1)\n";
    let p = dir.join("lint.tsnow");
    std::fs::write(&p, src).unwrap();
    let ps = p.to_string_lossy().to_string();

    let j = run(&["--check", "--诊断=json", &ps]);
    assert_eq!(j.status.code(), Some(0), "默认警告应 exit 0：{}", err(&j));
    assert!(out(&j).is_empty(), "诊断不得污染 stdout");
    let lines: Vec<String> = err(&j).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 3, "应恰三条新告警：{lines:?}");
    assert!(
        lines[0].contains("\"code\":\"unused-param\"")
            && lines[0].contains("\"message\":\"未使用的参数「未用参」\"")
            && lines[0].contains("\"end_line\":1,\"end_col\":9")
            && lines[0].contains("\"suggestion\":{\"replacement\":\"_未用参\",\"applicability\":\"machine-applicable\",\"span\":{\"line\":1,\"col\":6,\"end_line\":1,\"end_col\":9}}"),
        "unused-param 行不符：{}",
        lines[0]
    );
    assert!(
        lines[1].contains("\"code\":\"unused-binding\"")
            && lines[1].contains("\"message\":\"未使用的局部变量「孤」\"")
            && lines[1].contains("\"end_line\":2,\"end_col\":6")
            && lines[1].contains("\"suggestion\":{\"replacement\":\"_孤\",\"applicability\":\"machine-applicable\",\"span\":{\"line\":2,\"col\":5,\"end_line\":2,\"end_col\":6}}"),
        "unused-binding 行不符：{}",
        lines[1]
    );
    assert!(
        lines[2].contains("\"code\":\"self-assignment\"")
            && lines[2].contains("\"message\":\"把变量「n」赋给自身（无效果）\"")
            && lines[2].ends_with("\"notes\":[],\"suggestion\":null,\"rendered\":null}"),
        "self-assignment 行不符：{}",
        lines[2]
    );
    assert!(lines.iter().all(|l| l.starts_with("{\"kind\":\"diagnostic\",\"version\":1")));
    assert!(lines.iter().all(|l| l.contains("lint.tsnow")));

    // 人读面：建议替换旁白出现；默认 exit 0。
    let h = run(&["--check", &ps]);
    assert_eq!(h.status.code(), Some(0), "人读 --check 应 exit 0");
    let he = err(&h);
    assert!(he.contains("未使用的参数「未用参」") && he.contains("建议改为「_未用参」"), "{he}");
    assert!(he.contains("未使用的局部变量「孤」") && he.contains("把变量「n」赋给自身"), "{he}");

    // --严：警告→exit 1（隐含 --check，不执行脚本）；JSON 与人读同判。
    let s1 = run(&["--check", "--诊断=json", "--严", &ps]);
    assert_eq!(s1.status.code(), Some(1), "strict JSON 应 exit 1：{}", err(&s1));
    assert_eq!(err(&s1).lines().count(), 3, "strict 仍出同三条诊断");
    let s2 = run(&["--严", &ps]);
    assert_eq!(s2.status.code(), Some(1), "裸 --严 应隐含 --check 并 exit 1：{}", err(&s2));
    assert!(out(&s2).is_empty(), "strict 不应执行脚本（stdout 空）");

    // 干净源：默认与严格均 exit 0、零 stderr。
    let c = dir.join("clean.tsnow");
    std::fs::write(&c, "函数 用参(x) {\n  结果 x + 1\n}\n文本：用参(2)\n").unwrap();
    let cs = c.to_string_lossy().to_string();
    let co = run(&["--严", &cs]);
    assert_eq!(co.status.code(), Some(0), "干净源严格模式应 exit 0：{}", err(&co));
    assert!(err(&co).is_empty(), "干净源不应有诊断：{}", err(&co));
}

/// D 弧 P3 首批：诊断精确跨度／相关位置（notes）／建议范围＋LSP quickfix codeAction。
/// CLI NDJSON：unused-param/binding 的 span 与 suggestion.span 精确到标识符，
/// unreachable-code 带终止语句相关位置；LSP：能力声明 codeActionProvider，诊断带
/// data（replacement/applicability），空 context 时按文档重算并产出 quickfix 编辑。
#[test]
fn diag_spans_and_code_actions() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/diag-p3");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let src = "函数 丢(未用参) {\n  名 孤 = 1\n  结果 2\n  文本：【不可达】\n}\n文本：丢(1)\n";
    let p = dir.join("diag.tsnow");
    std::fs::write(&p, src).unwrap();
    let ps = p.to_string_lossy().to_string();
    let jo = run(&["--check", "--诊断=json", &ps]);
    assert_eq!(jo.status.code(), Some(0), "警告应 exit 0：{}", String::from_utf8_lossy(&jo.stderr));
    let err_s = String::from_utf8_lossy(&jo.stderr).to_string();
    let lines: Vec<&str> = err_s.lines().collect();
    assert_eq!(lines.len(), 3, "应三条诊断：{lines:?}");
    assert!(
        lines[0].contains("\"code\":\"unused-param\"")
            && lines[0].contains("\"span\":{\"line\":1,\"col\":6,\"end_line\":1,\"end_col\":9}")
            && lines[0].contains("\"suggestion\":{\"replacement\":\"_未用参\",\"applicability\":\"machine-applicable\",\"span\":{\"line\":1,\"col\":6,\"end_line\":1,\"end_col\":9}}"),
        "unused-param 跨度/建议范围不符：{}",
        lines[0]
    );
    assert!(
        lines[1].contains("\"code\":\"unused-binding\"")
            && lines[1].contains("\"span\":{\"line\":2,\"col\":5,\"end_line\":2,\"end_col\":6}")
            && lines[1].contains("\"suggestion\":{\"replacement\":\"_孤\",\"applicability\":\"machine-applicable\",\"span\":{\"line\":2,\"col\":5,\"end_line\":2,\"end_col\":6}}"),
        "unused-binding 跨度/建议范围不符：{}",
        lines[1]
    );
    assert!(
        lines[2].contains("\"code\":\"unreachable-code\"")
            && lines[2].contains("\"span\":{\"line\":4,\"col\":3,\"end_line\":null,\"end_col\":null}")
            && lines[2].contains("\"notes\":[{\"line\":3,\"col\":3,\"message\":\"控制流在此语句已结束\"}]"),
        "unreachable-code 相关位置不符：{}",
        lines[2]
    );

    // LSP 端到端：initialize → didOpen → codeAction（空 context 重算）→ shutdown/exit
    let uri = "file:///tmp/diag-p3.tsnow";
    let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"general\":{\"positionEncodings\":[\"utf-8\"]}}}}";
    let open = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        tansnow::lsp::json::write_str(uri),
        tansnow::lsp::json::write_str(src)
    );
    let action = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"textDocument/codeAction\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":0,\"character\":0}}}},\"context\":{{\"diagnostics\":[]}}}}}}",
        tansnow::lsp::json::write_str(uri)
    );
    let wire = [
        f(init),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
        f(&open),
        f(&action),
        f("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"shutdown\",\"params\":null}"),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
    ]
    .concat();
    let mut out: Vec<u8> = vec![];
    let code = tansnow::lsp::serve(std::io::Cursor::new(wire.into_bytes()), &mut out);
    assert_eq!(code, 0, "LSP 会话应正常退出");
    let raw = String::from_utf8(out).expect("LSP 输出须 UTF-8");
    assert!(raw.contains("\"codeActionProvider\""), "缺 codeActionProvider：{raw}");
    assert!(
        raw.contains("\"data\":{\"replacement\":\"_未用参\",\"applicability\":\"machine-applicable\"}"),
        "诊断缺 data：{raw}"
    );
    assert!(raw.contains("\"kind\":\"quickfix\""), "缺 quickfix：{raw}");
    assert!(
        raw.contains("\"newText\":\"_未用参\"") && raw.contains("\"newText\":\"_孤\""),
        "codeAction 编辑应覆盖未用参数与局部变量：{raw}"
    );
    assert!(
        raw.contains("\"range\":{\"start\":{\"line\":0,\"character\":11},\"end\":{\"line\":0,\"character\":20}}"),
        "未用参数替换范围（utf-8 字节列）不符：{raw}"
    );
}

/// Go 取经批（2026-12-18）：LSP 全文件格式化＋codeAction 扩面。
/// 格式化经 `示例/规范.tsnow` 单源（精确输出、忽略 FormattingOptions、语法错返
/// null、已规范返 []）；codeAction 按 `context.only` 层级过滤，缺省 quickfix，
/// `source.fixAll` 合并两个安全编辑且不混入 quickfix。
#[test]
fn lsp_formatting_and_code_action_only() {
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let js = |s: &str| tansnow::lsp::json::write_str(s);
    let uri = "file:///tmp/go-fmt-batch.tsnow";
    let src = "函数 丢(未用参) {\n    名 孤 = 1   \n    结果 2\n}\n文本：丢(1)\n";
    let want = "函数 丢(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：丢(1)\n";
    let clean_uri = "file:///tmp/go-fmt-clean.tsnow";
    let bad_uri = "file:///tmp/go-fmt-bad.tsnow";
    let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{\"general\":{\"positionEncodings\":[\"utf-8\"]}}}}";
    let open = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        js(uri),
        js(src)
    );
    let fmt_dirty = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"textDocument/formatting\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"options\":{{\"tabSize\":4,\"insertSpaces\":true}}}}}}",
        js(uri)
    );
    let act = |id: u64, ctx: &str| {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"textDocument/codeAction\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":0,\"character\":0}}}},\"context\":{ctx}}}}}",
            js(uri)
        )
    };
    let open_clean = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        js(clean_uri),
        js(want)
    );
    let fmt_clean = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"textDocument/formatting\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"options\":{{}}}}}}",
        js(clean_uri)
    );
    let open_bad = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        js(bad_uri),
        js("函数 ( {\n")
    );
    let fmt_bad = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"textDocument/formatting\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"options\":{{}}}}}}",
        js(bad_uri)
    );
    let wire = [
        f(init),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
        f(&open),
        f(&fmt_dirty),
        f(&act(4, "{\"diagnostics\":[]}")),
        f(&act(5, "{\"diagnostics\":[],\"only\":[\"source.fixAll\"]}")),
        f(&act(6, "{\"diagnostics\":[],\"only\":[\"source\"]}")),
        f(&act(7, "{\"diagnostics\":[],\"only\":[\"quickfix\"]}")),
        f(&open_clean),
        f(&fmt_clean),
        f(&open_bad),
        f(&fmt_bad),
        f("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"shutdown\",\"params\":null}"),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
    ]
    .concat();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("启动 --lsp 失败");
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(wire.as_bytes())
            .unwrap();
    }
    let lsp_out = child.wait_with_output().expect("等待 --lsp 退出失败");
    assert_eq!(
        lsp_out.status.code(),
        Some(0),
        "LSP 会话应正常退出：{}",
        String::from_utf8_lossy(&lsp_out.stderr)
    );
    let raw = String::from_utf8_lossy(&lsp_out.stdout).to_string();
    let body = |id: u64| -> String {
        let needle = format!("\"id\":{},", id);
        let p = raw
            .find(&needle)
            .unwrap_or_else(|| panic!("缺 id {id} 响应：{raw}"));
        let rest = &raw[p..];
        let end = rest.find("Content-Length:").unwrap_or(rest.len());
        rest[..end].to_string()
    };

    let init_body = body(1);
    assert!(
        init_body.contains("\"documentFormattingProvider\":true"),
        "缺 documentFormattingProvider：{init_body}"
    );
    assert!(
        init_body.contains("\"codeActionKinds\":[\"quickfix\",\"source.fixAll\"]"),
        "缺 codeActionKinds：{init_body}"
    );

    let b3 = body(3);
    assert!(
        b3.contains(&format!("\"newText\":{}", js(want))),
        "格式化应输出规范单源精确结果：{b3}"
    );
    assert!(
        b3.contains("\"end\":{\"line\":5,\"character\":0}"),
        "全文档替换范围应到末行行尾：{b3}"
    );

    let b4 = body(4);
    assert_eq!(
        b4.matches("\"kind\":\"quickfix\"").count(),
        2,
        "缺省 context 应只给两个 quickfix：{b4}"
    );
    assert!(!b4.contains("source.fixAll"), "缺省不应混入 source.fixAll：{b4}");
    assert!(b4.contains("\"newText\":\"_未用参\"") && b4.contains("\"newText\":\"_孤\""));

    let b5 = body(5);
    assert!(
        b5.contains("\"kind\":\"source.fixAll\"") && !b5.contains("\"kind\":\"quickfix\""),
        "only=source.fixAll 应只给 source 动作：{b5}"
    );
    assert_eq!(b5.matches("\"newText\"").count(), 2, "fixAll 应合并两个编辑：{b5}");
    assert!(b5.contains("\"newText\":\"_未用参\"") && b5.contains("\"newText\":\"_孤\""));

    let b6 = body(6);
    assert!(
        b6.contains("\"kind\":\"source.fixAll\"") && !b6.contains("\"kind\":\"quickfix\""),
        "only=[source] 应按层级前缀匹配 source.fixAll：{b6}"
    );

    let b7 = body(7);
    assert_eq!(
        b7.matches("\"kind\":\"quickfix\"").count(),
        2,
        "only=quickfix 应只给 quickfix：{b7}"
    );
    assert!(!b7.contains("source.fixAll"), "only=quickfix 不应给 source：{b7}");

    let b8 = body(8);
    assert!(b8.contains("\"result\":[]"), "已规范文档应返回空编辑：{b8}");
    let b9 = body(9);
    assert!(b9.contains("\"result\":null"), "语法错源码应拒格式化：{b9}");
}

/// BT2（2026-12-16）：双语工具链对齐——`库/双语` 在语法位翻译 10 个软关键字
/// （类型/记录/匹配/穷尽/则/视/作/剩/开/随），非语法位/成员/声明名/用户同名不误译；
/// X16/Q058/Q065 左右栏语料中→英→中往返＋运行等价＋碰撞夹具。
#[test]
fn bt_bilingual_soft_keywords() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bt2");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let tr = |src: &str, form: &str, tag: &str| -> String {
        let inp = dir.join(format!("{tag}.in.tsnow"));
        let out = dir.join(format!("{tag}.out.tsnow"));
        std::fs::write(&inp, src).unwrap();
        let p = run(&[
            "示例/双语转写.tsnow",
            form,
            inp.to_str().unwrap(),
            out.to_str().unwrap(),
        ]);
        assert!(
            p.status.success(),
            "{tag} 转写失败：{}",
            String::from_utf8_lossy(&p.stderr)
        );
        std::fs::read_to_string(&out).unwrap()
    };
    let cases = common::extract_cases();
    let find = |id: &str| -> &common::Case {
        cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("题集缺 {id}"))
    };
    let needles: [(&str, &[&str]); 3] = [
        (
            "X16",
            &[
                "type 形 {",
                "match (v) exhaustive 形 {",
                "then {",
                "rest name r",
                "open to",
                "view 视者(name y)",
                "as name 全",
            ],
        ),
        (
            "Q058",
            &[
                "record 点 { x, y }",
                "with p, y: 7",
                "match (q) {",
                "then { text：a * 10 + b }",
            ],
        ),
        ("Q065", &["text：3 |> 双", "text：3 |> 双 |> 加(4)"]),
    ];
    for (id, ns) in needles {
        let c = find(id);
        let en = tr(&c.program, "英", &format!("{id}_en"));
        for n in ns {
            assert!(en.contains(n), "{id} 译英缺「{n}」：{en}");
        }
        let back = tr(&en, "中", &format!("{id}_back"));
        assert_eq!(back, c.program, "{id} 中→英→中应逐字往返");
        let op = dir.join(format!("{id}_orig.tsnow"));
        let ep = dir.join(format!("{id}_en.tsnow"));
        std::fs::write(&op, &c.program).unwrap();
        std::fs::write(&ep, &en).unwrap();
        let ro = run(&[op.to_str().unwrap()]);
        let re = run(&[ep.to_str().unwrap()]);
        assert!(ro.status.success(), "{id} 原程序运行失败：{}", String::from_utf8_lossy(&ro.stderr));
        assert!(re.status.success(), "{id} 译英程序运行失败：{}", String::from_utf8_lossy(&re.stderr));
        assert_eq!(
            String::from_utf8_lossy(&ro.stdout),
            String::from_utf8_lossy(&re.stdout),
            "{id} 译英前后运行输出应同"
        );
    }

    // 碰撞面：声明名/成员点/无花括号调用/已绑定名/跨行不误译；内置与软词同词分流。
    let collide = "库 匹配 = 【库/路径.tsnow】\n函数 匹配(模式, 目标名) {\n  结果 模式\n}\n文本：类型(1)\n名 类型 = 5\n名 则 = 1\n文本：类型\n文本：则\n如果 路径.匹配(1, 2) {\n  文本：匹配(1, 2)\n}\n函数 f(v) {\n  结果 匹配 (v) {\n    1 则 { 结果 9 }\n    否则 { 结果 0 }\n  }\n}\n";
    let en = tr(collide, "英", "collide_en");
    for keep in [
        "mod 匹配 = 【库/路径.tsnow】",
        "fn 匹配(模式, 目标名) {",
        "name 类型 = 5",
        "name 则 = 1",
        "text：类型",
        "text：则",
        "text：typeof(1)",
        "if 路径.匹配(1, 2) {",
        "text：匹配(1, 2)",
        "result match (v) {",
        "1 then { result 9 }",
    ] {
        assert!(en.contains(keep), "碰撞面须保持「{keep}」：{en}");
    }
    let back = tr(&en, "中", "collide_back");
    assert_eq!(back, collide, "碰撞夹具中→英→中应逐字往返");
}

/// D387 前哨／D361 记债：`规范 --差异` 统一 diff（复用 `库/差异.行差`）。
/// 语义：只读不改写；有差异 stdout 出 `---`/`+++`＋`@@` 分段＋3 行上下文，exit 1；
/// 无差异零输出 exit 0；树/VM 同产物。
#[test]
fn formatter_diff_cli() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/fmt-diff");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dirty = dir.join("dirty.tsnow");
    let src = "注释：保留行\n名 甲   = 1\n名 乙 = 2\n文本：甲 + 乙\n";
    std::fs::write(&dirty, src).unwrap();
    let dp = dirty.to_string_lossy().to_string();
    let want = format!(
        "--- {dp}\n+++ {dp}\n@@ -1,4 +1,4 @@\n 注释：保留行\n-名 甲   = 1\n+名 甲 = 1\n 名 乙 = 2\n 文本：甲 + 乙\n"
    );
    let o = run(&["示例/规范.tsnow", "--差异", &dp]);
    assert_eq!(o.status.code(), Some(1), "有差异应 exit 1：{}", err(&o));
    assert_eq!(out(&o), want, "统一 diff 输出不符：{}", out(&o));
    assert!(err(&o).contains("规范 差异：1 个文件需要规范化"), "{}", err(&o));
    assert_eq!(std::fs::read_to_string(&dirty).unwrap(), src, "--差异 不得改写源文件");

    // 树/VM 双后端同产物
    let o2 = run(&["--tree", "示例/规范.tsnow", "--差异", &dp]);
    assert_eq!(o2.status.code(), Some(1));
    assert_eq!(out(&o2), want, "树/VM --差异 应同产物");

    // 洁净文件：零输出、exit 0
    let clean = dir.join("clean.tsnow");
    std::fs::write(&clean, "注释：保留行\n名 甲 = 1\n名 乙 = 2\n文本：甲 + 乙\n").unwrap();
    let cp = clean.to_string_lossy().to_string();
    let co = run(&["示例/规范.tsnow", "--差异", &cp]);
    assert_eq!(co.status.code(), Some(0), "洁净文件应 exit 0：{}", err(&co));
    assert!(out(&co).is_empty() && err(&co).is_empty(), "洁净文件应零输出");

    // 多 hunk：两处远隔改动 → 两段 @@，上下文各 3 行
    let mut lines = vec![];
    for i in 1..=12 {
        lines.push(if i == 2 {
            format!("名 x{i}   = {i}")
        } else if i == 11 {
            format!("名 y{i} =   {i}")
        } else {
            format!("名 v{i} = {i}")
        });
    }
    let multi = dir.join("multi.tsnow");
    std::fs::write(&multi, lines.join("\n") + "\n").unwrap();
    let mp = multi.to_string_lossy().to_string();
    let mo = run(&["示例/规范.tsnow", "--差异", &mp]);
    assert_eq!(mo.status.code(), Some(1));
    let mo_out = out(&mo);
    assert_eq!(mo_out.matches("@@ ").count(), 2, "应两段 hunk：{mo_out}");
    assert!(mo_out.contains("@@ -1,5 +1,5 @@") && mo_out.contains("@@ -8,5 +8,5 @@"), "{mo_out}");
    assert!(mo_out.contains("-名 x2   = 2\n+名 x2 = 2") && mo_out.contains("-名 y11 =   11\n+名 y11 = 11"));

    // 缺输入文件：用法错 exit 1
    let na = run(&["示例/规范.tsnow", "--差异"]);
    assert_eq!(na.status.code(), Some(1), "缺文件应 exit 1");
    assert!(err(&na).contains("--差异 需要至少一个输入文件"), "{}", err(&na));
}

/// D387 前哨①：`规范 --超宽` 显示宽检查（UAX #11 经 库/排版.显示宽；目标 100 列）。
#[test]
fn formatter_width_cli() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/fmt-width");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let dirty_src = format!(
        "{}\n{}\n{}\n{}\n",
        "a".repeat(100),
        "b".repeat(101),
        "汉".repeat(51),
        "注释：正常行"
    );
    let dirty = dir.join("wide.tsnow");
    std::fs::write(&dirty, &dirty_src).unwrap();
    let dp = dirty.to_string_lossy().to_string();
    let o = run(&["示例/规范.tsnow", "--超宽", &dp]);
    assert_eq!(o.status.code(), Some(1), "有超宽应 exit 1：{}", err(&o));
    let want = format!("{dp}:2: 宽 101 > 100\n{dp}:3: 宽 102 > 100\n");
    assert_eq!(out(&o), want, "超宽输出不符：{}", out(&o));
    assert!(err(&o).contains("规范 超宽：2 行超过 100 显示列"), "{}", err(&o));
    assert_eq!(std::fs::read_to_string(&dirty).unwrap(), dirty_src, "--超宽 不得改写源文件");

    // 恰好 100 列：ASCII 100 与全角 50 均不报
    let clean = dir.join("edge.tsnow");
    std::fs::write(&clean, format!("{}\n{}\n", "a".repeat(100), "汉".repeat(50))).unwrap();
    let cp = clean.to_string_lossy().to_string();
    let co = run(&["示例/规范.tsnow", "--超宽", &cp]);
    assert_eq!(co.status.code(), Some(0), "恰好 100 列应 exit 0：{}", err(&co));
    assert!(out(&co).is_empty() && err(&co).is_empty(), "边界不应有输出");

    let na = run(&["示例/规范.tsnow", "--超宽"]);
    assert_eq!(na.status.code(), Some(1));
    assert!(err(&na).contains("--超宽 需要至少一个输入文件"), "{}", err(&na));
}

/// D387 折行本体：`规范 --折`（Doc IR / 显示宽 100 / 零选项 / 只改空白 / 幂等）
/// 与通用行映射（`.映射` 同 D382 格式；规范/脱糖 --译行 互认；摘要陈旧拒用）。
#[test]
fn d387_formatter_fold() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/fmt-fold");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let src = r#"名 甲 = 5
名 表 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30]
函数 示(甲, 乙, 丙, 丁, 戊, 己, 庚, 辛, 壬, 癸, 子, 丑, 寅) {
  结果 甲 + 乙 + 丙 + 丁 + 戊 + 己 + 庚 + 辛 + 壬 + 癸 + 子 + 丑 + 寅
}
如果 甲 == 1 或 甲 == 2 或 甲 == 3 或 甲 == 4 或 甲 == 5 或 甲 == 6 或 甲 == 7 或 甲 == 8 或 甲 == 9 或 甲 == 10 {
  文本：长度(表)
}
文本：【结果 】 + 转字(长度(表))
名 串 = 【甲, 乙, 丙, 丁, 戊, 己, 庚, 辛, 壬, 癸, 子, 丑, 寅, 卯, 辰, 巳, 午, 未, 申, 酉, 戌, 亥, 甲乙丙丁】
名 字典 = {【甲】: 1, 【乙】: 2, 【丙】: 3, 【丁】: 4, 【戊】: 5, 【己】: 6, 【庚】: 7, 【辛】: 8, 【壬】: 9, 【癸】: 10}
注释：这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释
名 短 = [1, 2]
"#;
    let want = r#"名 甲 = 5
名 表 = [
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
  28, 29, 30
]
函数 示(甲, 乙, 丙, 丁, 戊, 己, 庚, 辛, 壬, 癸, 子, 丑, 寅) {
  结果 甲 + 乙 + 丙 + 丁 + 戊 + 己 + 庚 + 辛 + 壬 + 癸 + 子 + 丑 + 寅
}
如果 甲 == 1 或 甲 == 2 或 甲 == 3 或 甲 == 4 或 甲 == 5 或 甲 == 6 或 甲 == 7 或 甲 == 8 或
  甲 == 9 或 甲 == 10 {
  文本：长度(表)
}
文本：【结果 】 + 转字(长度(表))
名 串 = 【甲, 乙, 丙, 丁, 戊, 己, 庚, 辛, 壬, 癸, 子, 丑, 寅, 卯, 辰, 巳, 午, 未, 申, 酉, 戌, 亥, 甲乙丙丁】
名 字典 = {
  【甲】: 1, 【乙】: 2, 【丙】: 3, 【丁】: 4, 【戊】: 5, 【己】: 6, 【庚】: 7, 【辛】: 8, 【壬】: 9,
  【癸】: 10
}
注释：这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释这是一条非常长的注释
名 短 = [1, 2]
"#;
    let sp = dir.join("源.tsnow");
    std::fs::write(&sp, src).unwrap();
    let op = dir.join("折.tsnow");
    let op2 = dir.join("折2.tsnow");
    let sps = sp.to_string_lossy().to_string();
    let ops = op.to_string_lossy().to_string();
    let op2s = op2.to_string_lossy().to_string();

    // ① 折行产物黄金形（数组/条件/字典/长串与长注释不动/短行不动）
    let f = run(&["示例/规范.tsnow", "--折", &sps, &ops]);
    assert_eq!(f.status.code(), Some(0), "--折 失败：{}", err(&f));
    assert_eq!(std::fs::read_to_string(&op).unwrap(), want, "折行产物须逐字");
    let map = std::fs::read_to_string(format!("{ops}.映射")).expect("应写 .映射");
    for needle in [
        "# 行映射 v1",
        "# 源：",
        "# 源摘要：",
        "# 产物：",
        "# 产物摘要：",
        "# 变换：折行 1",
        "1\t1\t原",
        "2\t2\t折",
        "3\t2\t续",
        "15\t11\t折",
        "18\t11\t续",
        "19\t12\t原",
    ] {
        assert!(map.contains(needle), "映射缺 {needle}：{map}");
    }

    // ② 幂等：折(折(x)) == 折(x)
    let f2 = run(&["示例/规范.tsnow", "--折", &ops, &op2s]);
    assert_eq!(f2.status.code(), Some(0), "--折 二次失败：{}", err(&f2));
    assert_eq!(
        std::fs::read_to_string(&op).unwrap(),
        std::fs::read_to_string(&op2).unwrap(),
        "折行须幂等"
    );

    // ③ 折行产物规范检查通过；运行行为与原程序同
    let c = run(&["示例/规范.tsnow", "--检查", &ops]);
    assert_eq!(c.status.code(), Some(0), "折行产物应已规范：{}", err(&c));
    let r0 = run(&[&sps]);
    let r1 = run(&[&ops]);
    assert_eq!(r0.status.code(), Some(0), "原程序运行失败：{}", err(&r0));
    assert_eq!(r1.status.code(), Some(0), "折行程序运行失败：{}", err(&r1));
    assert_eq!(out(&r0), "30\n结果 30\n", "原程序输出");
    assert_eq!(out(&r0), out(&r1), "折行前后运行输出须同");

    // ④ 行映射反查：规范与脱糖互认同一 .映射（同 D382 v1 TSV）
    let t1 = run(&["示例/规范.tsnow", "--译行", &format!("{ops}.映射"), "9"]);
    assert_eq!(t1.status.code(), Some(0), "--译行 失败：{}", err(&t1));
    assert_eq!(out(&t1).trim(), "产物第 9 行 ← 源第 6 行（折）");
    let want16 = "产物第 16 行 ← 源第 11 行（续）";
    let t2 = run(&["示例/规范.tsnow", "--译行", &format!("{ops}.映射"), "16"]);
    let t3 = run(&["示例/脱糖.tsnow", "--译行", &format!("{ops}.映射"), "16"]);
    assert_eq!(out(&t2).trim(), want16, "规范 --译行");
    assert_eq!(t3.status.code(), Some(0), "脱糖 --译行 读折行映射失败：{}", err(&t3));
    assert_eq!(out(&t3).trim(), want16, "脱糖应认折行映射");

    // ⑤ 脱糖映射可由规范 --译行 读取（同格式双产）
    let dout = dir.join("脱.tsnow");
    let douts = dout.to_string_lossy().to_string();
    let dm = run(&["示例/脱糖.tsnow", &sps, &douts, "--映射"]);
    assert_eq!(dm.status.code(), Some(0), "脱糖 --映射 失败：{}", err(&dm));
    let xs = run(&["示例/规范.tsnow", "--译行", &format!("{douts}.映射"), "1"]);
    assert_eq!(xs.status.code(), Some(0), "规范 --译行 读脱糖映射失败：{}", err(&xs));
    assert!(out(&xs).contains("产物第 1 行 ← 源第 1 行（"), "{}", out(&xs));

    // ⑥ 陈旧映射：产物改一字节即拒用（规范/脱糖同判）
    let mut modified = std::fs::read_to_string(&op).unwrap();
    modified.push('\n');
    std::fs::write(&op, modified).unwrap();
    for tool in ["示例/规范.tsnow", "示例/脱糖.tsnow"] {
        let stale = run(&[tool, "--译行", &format!("{ops}.映射"), "9"]);
        assert_eq!(stale.status.code(), Some(1), "{tool} 陈旧映射应 exit 1");
        assert!(err(&stale).contains("映射已陈旧"), "{tool}：{}", err(&stale));
    }

    // ⑦ 库 API 与英名别名：折/折映 ≡ wrap/wrap_with_map
    let api = dir.join("api.tsnow");
    std::fs::write(
        &api,
        "库 规范 = 【库/规范.tsnow】\n名 源 = 【名 表 = [1, 2, 3]】\n名 a = 规范.折(源)\n名 b = 规范.wrap(源)\n文本：a == b\n名 r = 规范.折映(源)\n文本：r[0] == a\n文本：规范.wrap_with_map(源)[1] == r[1]\n",
    )
    .unwrap();
    let ar = run(&[api.to_str().unwrap()]);
    assert_eq!(ar.status.code(), Some(0), "库 API 调用失败：{}", err(&ar));
    assert_eq!(out(&ar), "true\ntrue\ntrue\n");

    // ⑧ 用法错
    let u1 = run(&["示例/规范.tsnow", "--折"]);
    assert_eq!(u1.status.code(), Some(1));
    assert!(err(&u1).contains("--折 需要 输入.tsnow 输出.tsnow"), "{}", err(&u1));
    let u2 = run(&["示例/规范.tsnow", "--译行"]);
    assert_eq!(u2.status.code(), Some(1));
    assert!(err(&u2).contains("--译行 需要 映射文件 行号"), "{}", err(&u2));
}

/// Z 弧 v1：`库/压缩.tsnow`——RFC 1951 inflate（stored/fixed/dynamic）＋deflate v1
/// （LZ77＋定长 Huffman／stored 取短）＋zlib/gzip 封装（Adler-32／CRC-32）。
/// 固定向量由本机 Python 3.13 zlib 1.3.1/gzip 生成后固化（测试期零外部依赖）；
/// 编码产物在开发期已由 Python zlib/gzip 解压对拍通过。
#[test]
fn z_compression_library() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zlib");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().to_string()
    };
    let head = "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n";
    let dec_raw = write("dec_raw.tsnow", &format!("{head}文本：编码.编16(压缩.解(组))\n"));
    let dec_zlib = write("dec_zlib.tsnow", &format!("{head}文本：编码.编16(压缩.解zlib(组))\n"));
    let dec_gz = write("dec_gz.tsnow", &format!("{head}文本：编码.编16(压缩.解gz(组))\n"));
    let round = write(
        "round.tsnow",
        &format!(
            "{head}文本：编码.编16(压缩.解(压缩.压(组)))\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n文本：转字(长度(压缩.压(组)) < 长度(组))\n"
        ),
    );
    let run = |script: &str, arg: &str| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args([script, arg])
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let hex_of = |s: &str| -> String {
        let mut o = String::new();
        for b in s.as_bytes() {
            o.push_str(&format!("{b:02x}"));
        }
        o
    };
    let ok_out = |o: &std::process::Output| -> String {
        assert_eq!(
            o.status.code(),
            Some(0),
            "CLI 失败：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };

    // ① 解码固定向量：stored / 定长 / 动态 / zlib / gzip（普通与带 FEXTRA+FNAME+FCOMMENT+FHCRC）
    let raw_fixed = "cb48cdc9c957c84027b900";
    let hello = hex_of("hello hello hello hello\n");
    assert_eq!(ok_out(&run(&dec_raw, raw_fixed)), hello, "raw fixed 解码");
    let fox = "The quick brown fox jumps over the lazy dog. ".repeat(3);
    assert_eq!(
        ok_out(&run(
            &dec_raw,
            "0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb2984d04c3100"
        )),
        hex_of(&fox),
        "raw dynamic 解码"
    );
    let abc = hex_of("abc");
    assert_eq!(ok_out(&run(&dec_raw, "010300fcff616263")), abc, "raw stored 解码");
    let zh = "你好，压缩！昙雪\n".repeat(3);
    assert_eq!(
        ok_out(&run(&dec_zlib, "78da7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b0000f332348d")),
        hex_of(&zh),
        "zlib 解码"
    );
    assert_eq!(
        ok_out(&run(&dec_gz, "1f8b08000000000002ff7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b000018e44c0b4b000000")),
        hex_of(&zh),
        "gzip 解码"
    );
    assert_eq!(
        ok_out(&run(&dec_gz, "1f8b081e0000000000030600414202007879782e74736e6f7700686900877e7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b000018e44c0b4b000000")),
        hex_of(&zh),
        "gzip 带头标志解码"
    );

    // ② 编码往返（raw/zlib/gz）＋重复数据压得动
    let rep = "abcabcabc".repeat(20);
    let ro = ok_out(&run(&round, &hex_of(&rep)));
    let lines: Vec<&str> = ro.lines().collect();
    assert_eq!(lines.len(), 4, "往返输出行数：{ro}");
    assert_eq!(lines[0], hex_of(&rep), "raw 往返");
    assert_eq!(lines[1], hex_of(&rep), "zlib 往返");
    assert_eq!(lines[2], hex_of(&rep), "gz 往返");
    assert_eq!(lines[3], "true", "重复数据应压缩变短");

    // ③ 错误族：坏输入/坏校验/保留块型/非字节
    let err_of = |script: &str, arg: &str| -> String {
        let o = run(script, arg);
        assert_eq!(o.status.code(), Some(1), "应运行期报错");
        String::from_utf8_lossy(&o.stderr).to_string()
    };
    assert!(err_of(&dec_raw, "07").contains("压缩 无效：DEFLATE 块类型保留值"));
    // 动态树合法性：符号数越界／码长树超额／缺块结束码（RFC 1951 §3.2.7 与 zlib 同判）
    assert!(err_of(&dec_raw, "f50000").contains("压缩 无效：动态树符号数越界"));
    assert!(err_of(&dec_raw, "05009204").contains("压缩 无效：哈夫曼码长超额"));
    assert!(
        err_of(
            &dec_raw,
            "05200024000000000000000000000000000000000000000000000000000000000000000000"
        )
        .contains("压缩 无效：动态树缺块结束码")
    );
    assert!(err_of(&dec_raw, "0100000000").contains("压缩 无效：存储块长度反码不符"));
    assert!(err_of(&dec_raw, "010300fcff").contains("压缩 无效：输入数据截断"));
    assert!(err_of(&dec_zlib, "78db7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b0000f332348d").contains("压缩 无效：zlib 头校验失败"));
    assert!(err_of(&dec_zlib, "78da7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b0000f332348e").contains("压缩 无效：Adler-32 校验不符"));
    assert!(err_of(&dec_gz, "1f8b08000000000002ff7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b000019e44c0b4b000000").contains("压缩 无效：CRC-32 校验不符"));
    assert!(err_of(&dec_gz, "1f8c08000000000002ff7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b000018e44c0b4b000000").contains("压缩 无效：gzip 魔数或压缩方法不符"));
    assert!(err_of(&dec_zlib, "ff").contains("压缩 无效：zlib 流过短"));
    // 压非字节
    let bad_byte = write(
        "bad_byte.tsnow",
        "库 压缩 = 【库/压缩.tsnow】\n文本：压缩.压([256])\n",
    );
    assert!(err_of(&bad_byte, "").contains("压缩 无效：压 只收字节（0..255）"));
}

/// Z 弧 v2（2026-12-16 之二十五）：DEFLATE 动态 Huffman 编码（RFC 1951 §3.2.7）——
/// 限长包合（max 15；码长树 max 7）＋规范码＋码长 RLE（0/16/17/18）＋三块型取最短。
/// 偏斜随机流动态块应显著短于定长（旧路径 ~4000 B → <2000 B），raw/zlib/gz 往返全等；
/// 所有输出另已用 Python zlib 解码对拍（不在测试内依赖 Python）。
#[test]
fn z_compression_dynamic_v2() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zdyn");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut data: Vec<u8> = Vec::new();
    let mut x: u32 = 0x1234_5678;
    for _ in 0..3000 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let k = (x >> 16) % 12;
        data.push(match k {
            0..=4 => 0u8,
            5..=6 => 1,
            7 => 2,
            8 => 3,
            9 => 4,
            10 => 5,
            _ => 6,
        });
    }
    for _ in 0..100 {
        data.extend_from_slice(b"hello ");
    }
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("dyn.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：转字(裸[0])\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "输出行数：{s}");
    assert_eq!(lines[0], hex, "动态块 raw 往返");
    let first: u8 = lines[1].parse().expect("首字节应为数");
    assert_eq!((first >> 1) & 3, 2, "应选动态块 BTYPE=2（首字节 {first}）");
    let comp_len = lines[2].len() / 2;
    assert!(
        comp_len < 2000,
        "偏斜流动态压应明显短于定长/存储（实际 {comp_len} 字节，原流 {} 字节）",
        data.len()
    );
    assert_eq!(lines[3], hex, "动态块 zlib 往返");
    assert_eq!(lines[4], hex, "动态块 gzip 往返");
    eprintln!(
        "Z v2 动态块：输入 {} B → 裸压 {} B（BTYPE=2），raw/zlib/gz 往返全等",
        data.len(),
        comp_len
    );
}

/// Z 弧 v4（2026-12-16 之二十八）：动态块惰性匹配——确定性 LCG 夹具（3790 B：
/// 前缀偏斜流＋70 组「3 字符短匹配对 4 字符长匹配」模式）；v3 贪心裸压 2364 B，
/// v4 动静双扫取短后 ≤2335 B（实测 2326 B，省 38 B），BTYPE=2，raw/zlib/gz 全等。
/// 取经 RFC 1951 压缩算法 lazy matching 描述；双扫取短为自创不劣化保证；固定块字节路径不动。
#[test]
fn z_compression_lazy_v4() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zlazy");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 188;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..1200 {
        let k = nxt() % 7;
        data.push([0u8, 0, 0, 1, 1, 2, 3][k as usize]);
    }
    for _ in 0..70 {
        let mut t = [0u8; 5];
        for b in &mut t {
            *b = 16 + nxt() % 48;
        }
        let mut x = 16 + nxt() % 48;
        if x == t[3] {
            x = 16 + (x - 16 + 1) % 48;
        }
        data.extend_from_slice(&[t[0], t[1], t[2], x]);
        for _ in 0..7 {
            data.push(16 + nxt() % 48);
        }
        data.extend_from_slice(&[t[1], t[2], t[3], t[4]]);
        for _ in 0..7 {
            data.push(16 + nxt() % 48);
        }
        data.extend_from_slice(&t);
        for _ in 0..10 {
            data.push(16 + nxt() % 48);
        }
    }
    assert_eq!(data.len(), 3790, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("lazy.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：转字(裸[0])\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "输出行数：{s}");
    assert_eq!(lines[0], hex, "惰性动态块 raw 往返");
    let first: u8 = lines[1].parse().expect("首字节应为数");
    assert_eq!((first >> 1) & 3, 2, "应选动态块 BTYPE=2（首字节 {first}）");
    let comp_len = lines[2].len() / 2;
    assert!(
        comp_len <= 2335,
        "惰性匹配应把旧贪心 2364 B 压到 ≤2335 B（实际 {comp_len} B）"
    );
    assert_eq!(lines[3], hex, "惰性动态块 zlib 往返");
    assert_eq!(lines[4], hex, "惰性动态块 gzip 往返");
    eprintln!(
        "Z v4 惰性匹配：输入 {} B → 裸压 {} B（BTYPE=2；v3 贪心 2364 B），raw/zlib/gz 往返全等",
        data.len(),
        comp_len
    );
}

/// Z 弧 v5（2026-12-16 之二十九）：动态块哈希链多候选——确定性 LCG 夹具（5220 B：
/// 60 组「长串 S＋近期短前缀候选＋查询 S」模式，单候选只命中 3 字节，链式可回看长串）；
/// v4 单候选裸压 3730 B，v5 链式（深度 ≤16、近距优先、≥128 早停）实测 ≤3670 B，
/// BTYPE=2，raw/zlib/gz 全等。取经 RFC 1951 压缩算法段 chained hash table 与
/// zlib doc/algorithm.txt（最近优先、链长截断）；固定块路径不动。
#[test]
fn z_compression_chain_v5() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zchain");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 277;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..60 {
        let pre: Vec<u8> = (0..3).map(|_| nxt()).collect();
        let rest: Vec<u8> = (0..24).map(|_| nxt()).collect();
        let mut s = Vec::new();
        s.extend_from_slice(&pre);
        s.extend_from_slice(&rest);
        data.extend_from_slice(&s);
        for _ in 0..5 {
            data.push(nxt());
        }
        data.extend_from_slice(&pre);
        for _ in 0..8 {
            data.push(nxt());
        }
        for _ in 0..5 {
            data.push(nxt());
        }
        data.extend_from_slice(&s);
        for _ in 0..12 {
            data.push(nxt());
        }
    }
    assert_eq!(data.len(), 5220, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("chain.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：转字(裸[0])\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "输出行数：{s}");
    assert_eq!(lines[0], hex, "哈希链动态块 raw 往返");
    let first: u8 = lines[1].parse().expect("首字节应为数");
    assert_eq!((first >> 1) & 3, 2, "应选动态块 BTYPE=2（首字节 {first}）");
    let comp_len = lines[2].len() / 2;
    assert!(
        comp_len <= 3670,
        "哈希链应把 v4 单候选 3730 B 压到 ≤3670 B（实际 {comp_len} B）"
    );
    assert_eq!(lines[3], hex, "哈希链动态块 zlib 往返");
    assert_eq!(lines[4], hex, "哈希链动态块 gzip 往返");
    eprintln!(
        "Z v5 哈希链：输入 {} B → 裸压 {} B（BTYPE=2；v4 单候选 3730 B），raw/zlib/gz 往返全等",
        data.len(),
        comp_len
    );
}

/// Z 弧 v6（2026-12-16 之三十）：多动态块切换＋跨块回溯——确定性 LCG 夹具（8192 B：
/// 两半各 4096 B，分别取 0..31 与 224..255 两个 32 符号偏斜分布，头 16 B 共用同一标记
/// 使第二块起始匹配跨块回溯距离 4096）；v5 单块裸压 6158 B，v6 多块（`_块量=4096`
/// token 边界刷新树、共享位流）实测 ≤5350 B，首字节 BFINAL=0／BTYPE=2（多块+动态），
/// raw/zlib/gz 全等。取经 RFC 1951 块终止语义与 zlib memLevel 块缓冲折衷；单块候选
/// 同时在 `_压动` 取短，保证不劣化；固定块路径不动。
#[test]
fn z_compression_split_v6() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zsplit");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 512;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for i in 0..4096 {
        if i < 16 {
            data.push((224 + i) as u8);
        } else {
            data.push(nxt() % 32);
        }
    }
    for i in 0..4096 {
        if i < 16 {
            data.push((224 + i) as u8);
        } else {
            data.push(224 + (nxt() % 32));
        }
    }
    assert_eq!(data.len(), 8192, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("split.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：转字(裸[0])\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "输出行数：{s}");
    assert_eq!(lines[0], hex, "多块动态 raw 往返");
    let first: u8 = lines[1].parse().expect("首字节应为数");
    assert_eq!(first & 1, 0, "多块首块 BFINAL 应为 0（首字节 {first}）");
    assert_eq!((first >> 1) & 3, 2, "应选动态块 BTYPE=2（首字节 {first}）");
    let comp_len = lines[2].len() / 2;
    assert!(
        comp_len <= 5350,
        "多动态块应把 v5 单块 6158 B 压到 ≤5350 B（实际 {comp_len} B）"
    );
    assert_eq!(lines[3], hex, "多块动态 zlib 往返");
    assert_eq!(lines[4], hex, "多块动态 gzip 往返");
    eprintln!(
        "Z v6 多块动态：输入 {} B → 裸压 {} B（首块 BFINAL=0／BTYPE=2；v5 单块 6158 B），raw/zlib/gz 往返全等",
        data.len(),
        comp_len
    );
}

/// Z 弧 v7（2026-12-16 之三十一）：多档块量自适应选优——确定性 LCG 夹具（8192 B：
/// 四段各 2048 B，0..31 与 224..255 两套 32 符号分布交替）；v6 固定 4096 档
/// 两块各混两种分布，裸压 6180 B；v7 `_块量档=[1024,2048,4096,8192,16384]`
/// 逐档试编取短，2048 档对齐分段后实测 ≤5370 B，首块 BFINAL=0／BTYPE=2，
/// raw/zlib/gz 全等。取经 RFC 1951 块大小任意与 zlib algorithm.txt 新树有益换块；
/// 单块与全部候选全局取短，保证不劣于 v6；固定块路径不动。
#[test]
fn z_compression_blocksize_v7() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zbsize");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 613;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for seg in 0..4 {
        let hi = seg % 2 == 1;
        for _ in 0..2048 {
            if hi {
                data.push(224 + (nxt() % 32));
            } else {
                data.push(nxt() % 32);
            }
        }
    }
    assert_eq!(data.len(), 8192, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("bsize.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：转字(裸[0])\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "输出行数：{s}");
    assert_eq!(lines[0], hex, "多档块量动态 raw 往返");
    let first: u8 = lines[1].parse().expect("首字节应为数");
    assert_eq!(first & 1, 0, "多块首块 BFINAL 应为 0（首字节 {first}）");
    assert_eq!((first >> 1) & 3, 2, "应选动态块 BTYPE=2（首字节 {first}）");
    let comp_len = lines[2].len() / 2;
    assert!(
        comp_len <= 5370,
        "多档块量应把 v6 固定 4K 的 6180 B 压到 ≤5370 B（实际 {comp_len} B）"
    );
    assert_eq!(lines[3], hex, "多档块量动态 zlib 往返");
    assert_eq!(lines[4], hex, "多档块量动态 gzip 往返");
    eprintln!(
        "Z v7 多档块量：输入 {} B → 裸压 {} B（首块 BFINAL=0／BTYPE=2；v6 固定 4K 6180 B），raw/zlib/gz 往返全等",
        data.len(),
        comp_len
    );
}

/// Z 弧 v8（2026-12-16 之三十二）：内容自适应递归切分——LCG seed 701 造
/// 8192 B 五段非对齐夹具（1300/1700/1500/1900/1792 B 交替 0..31 与 224..255
/// 两套 32 符号分布）；v7 仅枚举固定档位网格，裸压 5798 B；v8 用 256 B 粒级
/// token 边界＋Q8 分数对数估计段熵费（含 800 bits 块头）递归二分至多 8 块，
/// 实测 ≤5560 B，首块 BFINAL=0／BTYPE=2，raw/zlib/gz 全等。取经 Zopfli block
/// splitter 递归切分思路，自创整数 Q8 估费；与单块及 v7 全候选取短，保证不劣化。
#[test]
fn z_compression_adaptive_v8() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zadaptive");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 701;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for (seg, span) in [1300usize, 1700, 1500, 1900, 1792].iter().enumerate() {
        let hi = seg % 2 == 1;
        for _ in 0..*span {
            if hi {
                data.push(224 + (nxt() % 32));
            } else {
                data.push(nxt() % 32);
            }
        }
    }
    assert_eq!(data.len(), 8192, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("adaptive.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：转字(裸[0])\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "输出行数：{s}");
    assert_eq!(lines[0], hex, "内容自适应切分 raw 往返");
    let first: u8 = lines[1].parse().expect("首字节应为数");
    assert_eq!(first & 1, 0, "多块首块 BFINAL 应为 0（首字节 {first}）");
    assert_eq!((first >> 1) & 3, 2, "应选动态块 BTYPE=2（首字节 {first}）");
    let comp_len = lines[2].len() / 2;
    assert!(
        comp_len <= 5560,
        "内容自适应切分应把 v7 固定网格的 5798 B 压到 ≤5560 B（实际 {comp_len} B）"
    );
    assert_eq!(lines[3], hex, "内容自适应切分 zlib 往返");
    assert_eq!(lines[4], hex, "内容自适应切分 gzip 往返");
    eprintln!(
        "Z v8 内容自适应：输入 {} B → 裸压 {} B（首块 BFINAL=0／BTYPE=2；v7 固定网格 5798 B），raw/zlib/gz 往返全等",
        data.len(),
        comp_len
    );
}

/// Z 弧 v9（2026-12-16 之三十三）：混合块型（stored＋dynamic）——LCG seed 811
/// 造 8192 B 夹具（首 3300 B 全 0..255 随机不可压，中 2600 B 0..31、尾 2292 B
/// 224..255）；v8 全动态自适应裸压 6537 B；v9 按块估费把首块 3328 B 选为 stored
/// （BFINAL=0／BTYPE=0，raw[0]==0，LEN=3328 且 NLEN 按位取反），后续可压段仍
/// 动态，总长 ≤6510 B；raw/zlib/gz 全等。取经 zlib／Go compress/flate 按块选
/// stored／dynamic 与 RFC 1951 stored 对齐格式；有 stored 时与全动态候选比短，
/// 保证不劣于 v8；固定块／容器／API 不动。
#[test]
fn z_compression_mixed_v9() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zmixed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 811;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..3300 {
        data.push(nxt());
    }
    for _ in 0..2600 {
        data.push(nxt() % 32);
    }
    for _ in 0..2292 {
        data.push(224 + (nxt() % 32));
    }
    assert_eq!(data.len(), 8192, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("mixed.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 4, "输出行数：{s}");
    assert_eq!(lines[0], hex, "混合块型 raw 往返");
    assert_eq!(lines[2], hex, "混合块型 zlib 往返");
    assert_eq!(lines[3], hex, "混合块型 gzip 往返");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(raw[0], 0, "首块应为非末 stored（BFINAL=0／BTYPE=0，首字节 0）");
    let blen = raw[1] as usize | ((raw[2] as usize) << 8);
    let nlen = raw[3] as usize | ((raw[4] as usize) << 8);
    assert_eq!(blen, 3328, "混合切分首块应覆盖 3328 B 随机前缀");
    assert_eq!(nlen, blen ^ 0xffff, "NLEN 应为 LEN 按位取反");
    assert!(
        raw.len() <= 6510,
        "混合块型应把 v8 全动态的 6537 B 压到 ≤6510 B（实际 {} B）",
        raw.len()
    );
    eprintln!(
        "Z v9 混合块型：输入 {} B → 裸压 {} B（首块 stored {} B，LEN/NLEN 校验通过；v8 全动态 6537 B），raw/zlib/gz 往返全等",
        data.len(),
        raw.len(),
        blen
    );
}

/// Z 弧 v10（2026-12-16 之三十四）：块型感知自适应切分＋混合流 fixed 块。
/// `_估段` 在动态 Q8 熵费之外，按前缀频次精确计入 fixed 码长／附位与 stored
/// 对齐头开销取最小，使切分器愿意切出「小到 dynamic 树头不划算、但 fixed 正合适」
/// 的微块；`_压动混扫` 在 stored／dynamic 之外加入 `_固词位`＋`_写固词块`（RFC 1951
/// §3.2.6 固定 Huffman，BTYPE=01）。取经 RFC 1951 固定码表与 zlib 小块选型思路；
/// 自创前缀频次直算 fixed 位费，复用同一套切分递归，不新增公开 API。
#[test]
fn z_compression_fixed_v10() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zfixed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 911;
    let mut nxt = || -> u8 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((st >> 16) & 0xff) as u8
    };
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..256 {
        data.push(nxt() % 144);
    }
    for _ in 0..1024 {
        data.push(224 + (nxt() % 32));
    }
    for _ in 0..1024 {
        data.push(nxt() % 32);
    }
    assert_eq!(data.len(), 2304, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("fixed.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 4, "输出行数：{s}");
    assert_eq!(lines[0], hex, "fixed 混合块 raw 往返");
    assert_eq!(lines[2], hex, "fixed 混合块 zlib 往返");
    assert_eq!(lines[3], hex, "fixed 混合块 gzip 往返");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(
        raw[0] & 7,
        2,
        "首块应为非末 fixed（BFINAL=0／BTYPE=01，低三位 010）"
    );
    assert!(
        raw.len() <= 1595,
        "块型感知切分＋fixed 混块应把 v9 的 1599 B 压到 ≤1595 B（实际 {} B）",
        raw.len()
    );
    eprintln!(
        "Z v10 块型感知切分＋fixed 混块：输入 {} B → 裸压 {} B（首块非末 fixed，BFINAL=0／BTYPE=1；v9 首块 stored 1599 B），raw/zlib/gz 往返全等",
        data.len(),
        raw.len()
    );
}

/// Z 弧 v11（2026-12-16 之三十五）：逐块三型精确试编码——取经 libdeflate／zlib
/// 按块以实际编码位费选 dynamic／fixed／stored 最短型，替换混扫对 dynamic 的 Q8
/// 估费近似；`_存块位` 按当前 bit 偏移精确算 stored 头位费并计入 >65535 子块头。
/// 夹具：LCG seed 101 造 768 B 随机前缀（stored）＋seed 55 造 512 B 0..127 分布且
/// 复制首 16 B 至 128..144（fixed 可借重复标记胜 stored 约 30 bits）；v10 第二块
/// 按 Q8 估费选 fixed（总 1273 B），v11 试写 `_写动块` 得精确动态位费更短，第二块
/// 改 BTYPE=2（总 1247 B，省 26 B）；raw/zlib/gz 全等。
#[test]
fn z_compression_exact_v11() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zexact");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st: u32 = 101;
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..768 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push(((st >> 16) & 0xff) as u8);
    }
    let mut seg: Vec<u8> = Vec::new();
    st = 55;
    for _ in 0..512 {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        seg.push((((st >> 16) & 0xff) % 128) as u8);
    }
    let first16: Vec<u8> = seg[..16].to_vec();
    seg[128..144].copy_from_slice(&first16);
    data.extend_from_slice(&seg);
    assert_eq!(data.len(), 1280, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("exact.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 4, "输出行数：{s}");
    assert_eq!(lines[0], hex, "逐块试编码 raw 往返");
    assert_eq!(lines[2], hex, "逐块试编码 zlib 往返");
    assert_eq!(lines[3], hex, "逐块试编码 gzip 往返");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(raw[0], 0, "首块应为非末 stored（BFINAL=0／BTYPE=0，首字节 0）");
    let blen = raw[1] as usize | ((raw[2] as usize) << 8);
    let nlen = raw[3] as usize | ((raw[4] as usize) << 8);
    assert_eq!(blen, 768, "首块 stored 应覆盖 768 B 随机前缀");
    assert_eq!(nlen, blen ^ 0xffff, "NLEN 应为 LEN 按位取反");
    assert_eq!(
        raw[773] & 7,
        5,
        "第二块应为末 dynamic（BFINAL=1／BTYPE=10，低三位 101；v10 为 fixed 低三位 011）"
    );
    assert!(
        raw.len() <= 1247,
        "逐块三型试编码应把 v10 的 1273 B 压到 ≤1247 B（实际 {} B）",
        raw.len()
    );
    eprintln!(
        "Z v11 逐块三型试编码：输入 {} B → 裸压 {} B（首块 stored 768 B，第二块 dynamic BTYPE=2；v10 第二块 fixed 总长 1273 B，省 {} B），raw/zlib/gz 往返全等",
        data.len(),
        raw.len(),
        1273 - raw.len()
    );
}

/// Z 弧 v12（2026-12-16 之三十六）：全局 DP 最优切分＋去重双候选（DP 边＋
/// v11 贪心边），清 v11 记债 ②「递归贪心二分非全局 DP」；取经 Zopfli 块切分
/// 按编码代价搜边界与经典分段 DP（最优子结构＋逆推），自创先缓存全部
/// `0<=a<b<=K` 段 `_估段` 费矩阵，再在至多 `_块顶=8` 块内做 `值[b][c]` 全局 DP
/// （同费保更少块）回溯切点；`_分划贪` 保留旧贪心边，`_自适应双` 去重返回
/// `[DP 边, 贪心边]`，`_压动` 逐候选试编取短，保证不劣于 v11。
/// 主夹具：4 段 4440 B（1350 B 0..31／640 B 64..79／1350 B 0..31／1100 B
/// 128..143，LCG seed 17473／16831／40175／3801）；v11 贪心切出 5 个动态块
/// 总 2954 B，v12 DP 切出 4 个动态块总 **2818 B**（省 136 B）。
/// 防劣化夹具：5 段 4020 B（seed 47041 等），DP 估费诱导的切法实际 2738 B
/// 比 v11 贪心 2665 B 差，验证双候选回退保留 2665 B。raw/zlib/gz 全等。
#[test]
fn z_compression_dp_v12() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zdp");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    fn gen(segs: &[(usize, u8, u8, u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for &(len, modv, off, seed) in segs {
            let mut st = seed;
            for _ in 0..len {
                st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = ((st >> 16) & 0xff) as u8;
                out.push(off + (u % modv));
            }
        }
        out
    }
    let data = gen(&[
        (1350, 32, 0, 17473),
        (640, 16, 64, 16831),
        (1350, 32, 0, 40175),
        (1100, 16, 128, 3801),
    ]);
    let guard = gen(&[
        (1350, 32, 0, 47041),
        (300, 32, 224, 37239),
        (170, 16, 0, 12319),
        (1100, 16, 64, 72021),
        (1100, 32, 224, 53758),
    ]);
    assert_eq!(data.len(), 4440, "主夹具长度");
    assert_eq!(guard.len(), 4020, "防劣化夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let guard_hex: String = guard.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("dp.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n名 护组 = 编码.解16(参[1])\n名 护裸 = 压缩.压(护组)\n文本：转字(长度(护裸))\n文本：编码.编16(压缩.解(护裸))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .arg(&guard_hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 6, "输出行数：{s}");
    assert_eq!(lines[0], hex, "全局 DP 切分 raw 往返");
    assert_eq!(lines[2], hex, "全局 DP 切分 zlib 往返");
    assert_eq!(lines[3], hex, "全局 DP 切分 gzip 往返");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(raw[0] & 7, 4, "首块应为非末 dynamic（BFINAL=0／BTYPE=10）");
    assert!(
        raw.len() <= 2818,
        "全局 DP 切分应把 v11 贪心的 2954 B 压到 ≤2818 B（实际 {} B）",
        raw.len()
    );
    let guard_len: usize = lines[4].parse().expect("防劣化裸压长度应为数");
    assert_eq!(lines[5], guard_hex, "防劣化夹具 raw 往返");
    assert!(
        guard_len <= 2665,
        "双候选回退应保留 v11 贪心 2665 B（实际 {} B）",
        guard_len
    );
    eprintln!(
        "Z v12 全局 DP 最优切分：主夹具 {} B → 裸压 {} B（v11 贪心 2954 B，省 {} B）；防劣化夹具 {} B → 裸压 {} B（≤v11 2665 B），raw/zlib/gz 往返全等",
        data.len(),
        raw.len(),
        2954 - raw.len(),
        guard.len(),
        guard_len
    );
}

/// Z 弧 v13（2026-12-17 之三十七）：多粒级自适应切分——≤4096 B 流在旧粗粒度
/// （256 B）之外追加 128 B 细粒度 DP／贪心去重候选（K≤32），粗候选完整保留，实际试编
/// 取短保证不劣于 v12。夹具 3330 B：v12 粗粒度 2353 B → v13 细粒度 2246 B（省 107 B）。
#[test]
fn z_compression_fine_v13() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zfine");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    fn gen(segs: &[(usize, u8, u8, u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for &(len, modv, off, seed) in segs {
            let mut st = seed;
            for _ in 0..len {
                st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = ((st >> 16) & 0xff) as u8;
                out.push(off + (u % modv));
            }
        }
        out
    }
    let data = gen(&[
        (170, 16, 128, 67724),
        (1100, 32, 0, 14099),
        (230, 16, 64, 48657),
        (170, 16, 128, 97811),
        (900, 32, 224, 48325),
        (760, 16, 128, 58874),
    ]);
    let guard = gen(&[
        (1350, 32, 0, 17473),
        (640, 16, 64, 16831),
        (1350, 32, 0, 40175),
        (1100, 16, 128, 3801),
    ]);
    assert_eq!(data.len(), 3330, "主夹具长度");
    assert_eq!(guard.len(), 4440, "防劣化夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let guard_hex: String = guard.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("fine.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n名 护组 = 编码.解16(参[1])\n名 护裸 = 压缩.压(护组)\n文本：转字(长度(护裸))\n文本：编码.编16(压缩.解(护裸))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .arg(&guard_hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 6, "输出行数：{s}");
    assert_eq!(lines[0], hex, "多粒级切分 raw 往返");
    assert_eq!(lines[2], hex, "多粒级切分 zlib 往返");
    assert_eq!(lines[3], hex, "多粒级切分 gzip 往返");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(raw[0] & 7, 4, "首块应为非末 dynamic（BFINAL=0／BTYPE=10）");
    assert!(
        raw.len() <= 2246,
        "128 B 细粒度应把 v12 粗粒度的 2353 B 压到 ≤2246 B（实际 {} B）",
        raw.len()
    );
    let guard_len: usize = lines[4].parse().expect("防劣化裸压长度应为数");
    assert_eq!(lines[5], guard_hex, "防劣化夹具 raw 往返");
    assert!(
        guard_len <= 2818,
        "旧粗粒度候选保留应不劣于 v12 的 2818 B（实际 {} B）",
        guard_len
    );
    eprintln!(
        "Z v13 多粒级自适应切分：主夹具 {} B → 裸压 {} B（v12 粗粒度 2353 B，省 {} B）；防劣化夹具 {} B → 裸压 {} B（≤v12 2818 B），raw/zlib/gz 往返全等",
        data.len(),
        raw.len(),
        2353 - raw.len(),
        guard.len(),
        guard_len
    );
}

/// Z 弧 v14（2026-12-17 之三十八）：切点局部实际位费精化——对最终最优自适应边
/// （≤4096 B 且 2..4 块）逐切点在 ±1..±3 token 邻域实际试编取短；其余候选全保留，
/// 保证不劣于 v13。主夹具 3330 B：v13 2246 B → v14 2234 B（省 12 B）；
/// 防劣化夹具 4020 B：v13 2660 B → v14 2656 B（省 4 B）。
#[test]
fn z_compression_refine_v14() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zrefine");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    fn gen(segs: &[(usize, u8, u8, u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for &(len, modv, off, seed) in segs {
            let mut st = seed;
            for _ in 0..len {
                st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = ((st >> 16) & 0xff) as u8;
                out.push(off + (u % modv));
            }
        }
        out
    }
    let data = gen(&[
        (170, 16, 128, 67724),
        (1100, 32, 0, 14099),
        (230, 16, 64, 48657),
        (170, 16, 128, 97811),
        (900, 32, 224, 48325),
        (760, 16, 128, 58874),
    ]);
    let guard = gen(&[
        (1350, 32, 0, 47041),
        (300, 32, 224, 37239),
        (170, 16, 0, 12319),
        (1100, 16, 64, 72021),
        (1100, 32, 224, 53758),
    ]);
    assert_eq!(data.len(), 3330, "主夹具长度");
    assert_eq!(guard.len(), 4020, "防劣化夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let guard_hex: String = guard.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("refine.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 裸 = 压缩.压(组)\n文本：编码.编16(压缩.解(裸))\n文本：编码.编16(裸)\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组)))\n名 护组 = 编码.解16(参[1])\n名 护裸 = 压缩.压(护组)\n文本：转字(长度(护裸))\n文本：编码.编16(压缩.解(护裸))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .arg(&guard_hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 6, "输出行数：{s}");
    assert_eq!(lines[0], hex, "切点精化 raw 往返");
    assert_eq!(lines[2], hex, "切点精化 zlib 往返");
    assert_eq!(lines[3], hex, "切点精化 gzip 往返");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(raw[0] & 7, 4, "首块应为非末 dynamic（BFINAL=0／BTYPE=10）");
    assert!(
        raw.len() <= 2234,
        "切点精化应把 v13 的 2246 B 压到 ≤2234 B（实际 {} B）",
        raw.len()
    );
    let guard_len: usize = lines[4].parse().expect("防劣化裸压长度应为数");
    assert_eq!(lines[5], guard_hex, "防劣化夹具 raw 往返");
    assert!(
        guard_len <= 2656,
        "旧候选全保留应不劣于 v13 的 2660 B（实际 {} B）",
        guard_len
    );
    eprintln!(
        "Z v14 切点局部实际位费精化：主夹具 {} B → 裸压 {} B（v13 2246 B，省 {} B）；防劣化夹具 {} B → 裸压 {} B（≤v13 2660 B），raw/zlib/gz 往返全等",
        data.len(),
        raw.len(),
        2246 - raw.len(),
        guard.len(),
        guard_len
    );
}

/// Z 弧 v15（2026-12-17 之三十九）：大流常驻回归＋精化门控泛化——`_切精` 由
/// 「≤4096 B」放宽为「≤4096 B 或 token 数≤2048」，让 >64K 的低 token 流也走局部
/// 实际位费精化；70000 B 三段周期流覆盖 >16384 粗粒级、>65535 stored 子块写入与
/// 多块动态（裸压 190 B，与 v14 持平），raw/zlib/gz 往返全等。
#[test]
fn z_compression_large_v15() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zlarge");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("large.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n函数 和值(组) {\n  名 s = 0\n  循环 b 于 组 {\n    s = (s * 131 + b) % 1000000007\n  }\n  结果 s\n}\n名 组 = []\n名 i = 0\n当 i < 20000 {\n  追加(组, 65 + i % 7)\n  i += 1\n}\ni = 0\n当 i < 25000 {\n  追加(组, 10 + (i % 5) * 40)\n  i += 1\n}\ni = 0\n当 i < 25000 {\n  追加(组, 250 - (i % 11) * 20)\n  i += 1\n}\n名 裸 = 压缩.压(组)\n名 解 = 压缩.解(裸)\n文本：转字(长度(组))\n文本：转字(长度(裸))\n文本：转字(和值(解))\n名 解z = 压缩.解zlib(压缩.压zlib(组))\n文本：转字(长度(解z))\n文本：转字(和值(解z))\n名 解g = 压缩.解gz(压缩.压gz(组))\n文本：转字(长度(解g))\n文本：转字(和值(解g))\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 7, "输出行数：{s}");
    assert_eq!(lines[0], "70000", "大流原长度");
    let raw_len: usize = lines[1].parse().expect("裸压长度应为数");
    assert!(raw_len <= 190, "大流裸压应 ≤v14 的 190 B（实际 {raw_len} B）");
    assert_eq!(lines[2], "888461168", "raw 解压校验和");
    assert_eq!(lines[3], "70000", "zlib 解压长度");
    assert_eq!(lines[4], "888461168", "zlib 解压校验和");
    assert_eq!(lines[5], "70000", "gz 解压长度");
    assert_eq!(lines[6], "888461168", "gz 解压校验和");
    eprintln!(
        "Z v15 大流常驻回归：原 70000 B（三段周期流）→ 裸压 {raw_len} B（≤v14 190 B），raw/zlib/gz 均解回 70000 B 且校验和一致（>16384 粗粒级／>65535 stored 子块覆盖）"
    );
}

/// Z 弧 v16（2026-12-17 之四十）：压缩级别／档位预设——按现有候选层级映射
/// 四档：级 0 仅 stored；级 1–3 速档（固定＋贪心单块动态＋stored）；级 4–8
/// 衡档（速档候选＋惰性单块动态＋>4096 B 时贪／懒 4096 B 多块）；级 9 极档
/// 保持 v15 全候选路径；默认 `级=9` 与显式 9 逐字节同；候选严格嵌套保证
/// 长度单调，raw/zlib/gz 往返全等；非法级别统一报错。
#[test]
fn z_compression_levels_v16() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zlevels");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    fn gen(segs: &[(usize, u8, u8, u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for &(len, modv, off, seed) in segs {
            let mut st = seed;
            for _ in 0..len {
                st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = ((st >> 16) & 0xff) as u8;
                out.push(off + (u % modv));
            }
        }
        out
    }
    // 4440 B 夹具（同 v12 主夹具）：>4096 B，覆盖衡档 4096 多块分支；
    // 小夹具仅供缺省／显式 9 等值检查，避免重复跑极档大搜索。
    let data = gen(&[
        (1350, 32, 0, 17473),
        (640, 16, 64, 16831),
        (1350, 32, 0, 40175),
        (1100, 16, 128, 3801),
    ]);
    let small = gen(&[(140, 16, 32, 777), (160, 32, 0, 888)]);
    assert_eq!(data.len(), 4440, "夹具长度");
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    let small_hex: String = small.iter().map(|b| format!("{b:02x}")).collect();
    let script = dir.join("levels.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n名 小 = 编码.解16(参[1])\n名 裸0 = 压缩.压(组, 0)\n名 裸1 = 压缩.压(组, 1)\n名 裸4 = 压缩.压(组, 4)\n名 裸9 = 压缩.压(组, 9)\n文本：转字(长度(裸0))\n文本：转字(长度(裸1))\n文本：转字(长度(裸4))\n文本：转字(长度(裸9))\n文本：转字(裸0[0] % 8)\n文本：编码.编16(压缩.解(裸0))\n文本：编码.编16(压缩.解(裸1))\n文本：编码.编16(压缩.解(裸4))\n文本：编码.编16(压缩.解(裸9))\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组, 4)))\n文本：编码.编16(压缩.解gz(压缩.压gz(组, 4)))\n文本：转字(长度(压缩.压zlib(组, 4)) - 长度(裸4))\n文本：转字(长度(压缩.压gz(组, 4)) - 长度(裸4))\n文本：编码.编16(压缩.压(小))\n文本：编码.编16(压缩.压(小, 9))\n文本：编码.编16(压缩.压zlib(小))\n文本：编码.编16(压缩.压zlib(小, 9))\n文本：编码.编16(压缩.压gz(小))\n文本：编码.编16(压缩.压gz(小, 9))\n尝试 { 压缩.压([1, 2, 3], -1) } 接住 (e) { 文本：e }\n尝试 { 压缩.压([1, 2, 3], 10) } 接住 (e) { 文本：e }\n尝试 { 压缩.压([1, 2, 3], 1.5) } 接住 (e) { 文本：e }\n尝试 { 压缩.压zlib([1, 2, 3], 10) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz([1, 2, 3], 10) } 接住 (e) { 文本：e }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(&hex)
        .arg(&small_hex)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 24, "输出行数：{s}");
    let len0: usize = lines[0].parse().expect("级0长度应为数");
    let len1: usize = lines[1].parse().expect("级1长度应为数");
    let len4: usize = lines[2].parse().expect("级4长度应为数");
    let len9: usize = lines[3].parse().expect("级9长度应为数");
    assert_eq!(lines[4], "1", "级0 首块应为末 stored（BFINAL=1／BTYPE=0，低三位 001）");
    assert_eq!(lines[5], hex, "级0 raw 往返");
    assert_eq!(lines[6], hex, "级1 raw 往返");
    assert_eq!(lines[7], hex, "级4 raw 往返");
    assert_eq!(lines[8], hex, "级9 raw 往返");
    assert_eq!(lines[9], hex, "级4 zlib 往返");
    assert_eq!(lines[10], hex, "级4 gzip 往返");
    assert_eq!(lines[11], "6", "zlib 容器固定 6 B 差值");
    assert_eq!(lines[12], "18", "gzip 容器固定 18 B 差值");
    assert_eq!(lines[13], lines[14], "缺省压 应与显式级9逐字节同");
    assert_eq!(lines[15], lines[16], "缺省压zlib 应与显式级9逐字节同");
    assert_eq!(lines[17], lines[18], "缺省压gz 应与显式级9逐字节同");
    assert!(
        len0 >= len1 && len1 >= len4 && len4 >= len9,
        "候选嵌套应满足 长度(级0)≥长度(级1)≥长度(级4)≥长度(级9)，实际 {len0}/{len1}/{len4}/{len9}"
    );
    assert!(
        len9 <= 2818,
        "级9 极档应保持 v12/v14 的 ≤2818 B（实际 {len9} B）"
    );
    for (i, expect) in [
        (19usize, "压 级别须为 0..9 的整数，得到 -1"),
        (20, "压 级别须为 0..9 的整数，得到 10"),
        (21, "压 级别须为 0..9 的整数，得到 1.5"),
        (22, "压zlib 级别须为 0..9 的整数，得到 10"),
        (23, "压gz 级别须为 0..9 的整数，得到 10"),
    ] {
        assert!(
            lines[i].contains(expect),
            "非法级别报错第 {i} 行应含「{expect}」，实际：{}",
            lines[i]
        );
    }
    eprintln!(
        "Z v16 压缩级别：{} B 夹具 级0={} B／级1={} B／级4={} B／级9={} B（单调不劣化，默认=级9逐字节同；zlib/gz 级4 与非法级别报错全通过）",
        data.len(),
        len0,
        len1,
        len4,
        len9
    );
}

/// Z 弧 v17（2026-12-17 之四十一）：gzip 编码端头扩展——`压gz(组, 级=9, 头={})`
/// 支持 FNAME（名，Latin-1 禁 NUL）／FCOMMENT（注）／FEXTRA（扩，≤65535 B）／
/// MTIME（时，0..4294967295）／FHCRC（头校验）／OS（系统，缺省 3）／XFL（速标，
/// 缺省 0）：缺省空字典头部逐字节不变；有头时逐字段解析与 CRC16 核验，空扩／空名
/// 边界与各类非法头选项报错全命中；`解gz` 往返全等。
#[test]
fn z_compression_gzip_header_v17() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zgzhdr");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("gzheader.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 组 = [7, 8, 9, 10, 11]\n文本：编码.编16(压缩.压gz(组))\n文本：编码.编16(压缩.压gz(组, 9, {}))\n名 头 = {【名】: 【é.txt】, 【注】: 【café】, 【扩】: [1, 2, 3, 250], 【时】: 1700000000, 【头校验】: 真, 【系统】: 255, 【速标】: 4}\n名 有 = 压缩.压gz(组, 1, 头)\n文本：编码.编16(有)\n文本：编码.编16(压缩.解gz(有))\n名 空扩 = 压缩.压gz(组, 1, {【扩】: []})\n文本：编码.编16(空扩)\n文本：编码.编16(压缩.解gz(空扩))\n名 空名 = 压缩.压gz(组, 1, {【名】: 【】, 【注】: 【】})\n文本：编码.编16(空名)\n文本：编码.编16(压缩.解gz(空名))\n尝试 { 压缩.压gz(组, 1, {【错】: 1}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【名】: 123}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【名】: 【a】 + 字符(0)}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【名】: 【例】}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【时】: -1}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【时】: 4294967296}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【系统】: 256}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【速标】: -1}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【头校验】: 1}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, {【扩】: [256]}) } 接住 (e) { 文本：e }\n尝试 { 压缩.压gz(组, 1, []) } 接住 (e) { 文本：e }\n名 大扩 = []\n名 i = 0\n当 i < 65536 {\n  追加(大扩, 0)\n  i += 1\n}\n尝试 { 压缩.压gz(组, 1, {【扩】: 大扩}) } 接住 (e) { 文本：e }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 20, "输出行数：{s}");
    let hex = "0708090a0b";
    let unhex = |h: &str| -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    };
    let crc32 = |data: &[u8]| -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    };
    assert_eq!(lines[0], lines[1], "缺省头应与空字典头逐字节相同");
    assert_eq!(lines[3], hex, "有头 gzip 解压往返");
    assert_eq!(lines[5], hex, "空扩展 gzip 解压往返");
    assert_eq!(lines[7], hex, "空名注 gzip 解压往返");
    let default_raw = unhex(lines[0]);
    assert_eq!(&default_raw[..10], &[31, 139, 8, 0, 0, 0, 0, 0, 0, 3], "缺省头仍为 10 B 固定头");
    let raw = unhex(lines[2]);
    assert_eq!(&raw[..3], &[31, 139, 8], "gzip 魔数与 CM");
    assert_eq!(raw[3], 30, "FLG=FHCRC|FEXTRA|FNAME|FCOMMENT");
    let mtime = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    assert_eq!(mtime, 1_700_000_000, "MTIME 小端 32 位");
    assert_eq!(raw[8], 4, "XFL=4");
    assert_eq!(raw[9], 255, "OS=255");
    let mut p = 10;
    assert_eq!(u16::from_le_bytes([raw[p], raw[p + 1]]), 4, "XLEN=4");
    p += 2;
    assert_eq!(&raw[p..p + 4], &[1, 2, 3, 250], "FEXTRA 字节");
    p += 4;
    let name_end = p + raw[p..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(&raw[p..name_end], &[0xe9, b'.', b't', b'x', b't'], "FNAME Latin-1（é→0xE9）");
    p = name_end + 1;
    let comment_end = p + raw[p..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(&raw[p..comment_end], &[b'c', b'a', b'f', 0xe9], "FCOMMENT Latin-1（café）");
    p = comment_end + 1;
    let got_crc16 = u16::from_le_bytes([raw[p], raw[p + 1]]);
    let want_crc16 = (crc32(&raw[..p]) & 0xffff) as u16;
    assert_eq!(got_crc16, want_crc16, "FHCRC 低 16 位 CRC-32");
    let raw_ext = unhex(lines[4]);
    assert_eq!(raw_ext[3], 4, "空扩仍置 FEXTRA");
    assert_eq!(&raw_ext[10..12], &[0, 0], "空 FEXTRA XLEN=0");
    let raw_empty = unhex(lines[6]);
    assert_eq!(raw_empty[3], 24, "空名注仍置 FNAME|FCOMMENT");
    assert_eq!(&raw_empty[10..12], &[0, 0], "空 FNAME／FCOMMENT 为两个 NUL");
    for (idx, expect) in [
        (8usize, "压gz 头选项未知：错"),
        (9, "gzip 头 名 须为文字，得到 数"),
        (10, "gzip 头 名 不能含 NUL"),
        (11, "gzip 头 名 只收 Latin-1 字符（码点 1..255）"),
        (12, "头 时须为 0..4294967295 整数"),
        (13, "头 时须为 0..4294967295 整数"),
        (14, "头 系统须为 0..255 整数"),
        (15, "头 速标须为 0..255 整数"),
        (16, "头 头校验须为真假值"),
        (17, "压gz 扩展 只收字节（0..255）"),
        (18, "压gz 头选项须为字典，得到 数组"),
        (19, "gzip 扩展头过长（≤65535 字节）"),
    ] {
        assert!(
            lines[idx].contains(expect),
            "头选项报错第 {idx} 行应含「{expect}」，实际：{}",
            lines[idx]
        );
    }
    eprintln!(
        "Z v17 gzip 编码头扩展：缺省头 10 B 不变（与空字典逐字节同）；FEXTRA/FNAME/FCOMMENT/FHCRC/MTIME/XFL/OS 全字段解析与 CRC16 核验通过，空扩／空名边界与 12 类非法选项报错全命中，解gz 往返全等"
    );
}

/// Z 弧 v18（2026-12-17 之四十二）：预设字典（zlib FDICT／RFC 1950 §2.2 与 §8.1）。
/// `压/解` 增可选字典参（raw DEFLATE，解码端以前缀恢复历史）；`压zlib/解zlib`
/// 增可选字典参：置 FDICT、写整本字典 Adler-32（大字典取全量校验、窗口仅用末 32768 B）；
/// 缺省空字典逐字节不变；错字典／缺字典／非字节字典报错；大字典 33000 B 往返与头部核验。
#[test]
fn z_compression_preset_dict_v18() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zgzdict");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("dict.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 字典 = 编码.解16(参[0])\n名 组 = 编码.解16(参[1])\n名 错典 = 编码.解16(参[2])\n名 无典 = 压缩.压(组, 4)\n名 有典 = 压缩.压(组, 4, 字典)\n文本：转字(长度(无典))\n文本：转字(长度(有典))\n文本：编码.编16(压缩.解(有典, 字典))\n名 流 = 压缩.压zlib(组, 4, 字典)\n文本：编码.编16(压缩.解zlib(流, 字典))\n文本：编码.编16(流)\n名 流无 = 压缩.压zlib(组, 4)\n文本：编码.编16(流无)\n文本：编码.编16(压缩.解zlib(流无, 错典))\n尝试 { 压缩.解(有典) } 接住 (e) { 文本：e }\n尝试 { 压缩.解zlib(流) } 接住 (e) { 文本：e }\n尝试 { 压缩.解zlib(流, 错典) } 接住 (e) { 文本：e }\n尝试 { 压缩.压([1], 4, 123) } 接住 (e) { 文本：e }\n文本：编码.编16(压缩.解(压缩.压(组, 9, 字典), 字典))\n名 大典 = []\n名 大i = 0\n当 大i < 33000 {\n  追加(大典, (大i * 7 + 3) % 256)\n  大i += 1\n}\n名 大组 = []\n大i = 32920\n当 大i < 33000 {\n  追加(大组, (大i * 7 + 3) % 256)\n  大i += 1\n}\n名 大流 = 压缩.压zlib(大组, 2, 大典)\n文本：编码.编16(大流)\n文本：编码.编16(压缩.解zlib(大流, 大典))\n文本：编码.编16(压缩.压zlib(组, 4, []))\n文本：编码.编16(压缩.解(压缩.压(组, 0, 字典), 字典))\n文本：编码.编16(压缩.解zlib(压缩.压zlib(组, 0, 字典), 字典))\n",
    )
    .unwrap();
    let gen = |segs: &[(usize, u8, u8, u32)]| -> Vec<u8> {
        let mut out = Vec::new();
        for &(len, modv, off, seed) in segs {
            let mut st = seed;
            for _ in 0..len {
                st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = ((st >> 16) & 0xff) as u8;
                out.push(off.wrapping_add(u % modv));
            }
        }
        out
    };
    let hex_of = |b: &[u8]| -> String {
        let mut s = String::new();
        for x in b {
            s.push_str(&format!("{x:02x}"));
        }
        s
    };
    let dict = gen(&[(1024, 64, 0, 12345)]);
    let payload = dict[300..900].to_vec();
    let wrong = gen(&[(1024, 64, 0, 54321)]);
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args([
            script.to_string_lossy().as_ref(),
            &hex_of(&dict),
            &hex_of(&payload),
            &hex_of(&wrong),
        ])
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 17, "输出行数：{s}");
    let unhex = |h: &str| -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    };
    let adler = |data: &[u8]| -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &x in data {
            a = (a + x as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    };
    let ph = hex_of(&payload);
    let no_len: usize = lines[0].parse().unwrap();
    let yes_len: usize = lines[1].parse().unwrap();
    assert!(
        yes_len * 2 < no_len,
        "字典应显著缩短随机切片负载：无典 {no_len} B，有典 {yes_len} B"
    );
    assert_eq!(lines[2], ph, "raw 预设字典解压往返");
    assert_eq!(lines[3], ph, "zlib 预设字典解压往返");
    let z = unhex(lines[4]);
    assert_eq!(&z[..2], &[120, 32], "FDICT 头：CMF=0x78 FLG=0x20");
    assert_eq!((z[0] as u32 * 256 + z[1] as u32) % 31, 0, "FCHECK 合规");
    assert_eq!(
        u32::from_be_bytes([z[2], z[3], z[4], z[5]]),
        adler(&dict),
        "DICTID 为整本字典 Adler-32（MSB）"
    );
    let z0 = unhex(lines[5]);
    assert_eq!(&z0[..2], &[120, 1], "无字典 zlib 头仍为 120,1");
    assert_eq!(lines[6], ph, "无 FDICT 流忽略额外字典");
    assert!(lines[7].contains("回溯距离越界"), "raw 缺字典应越界：{}", lines[7]);
    assert!(
        lines[8].contains("zlib 预设字典校验不符"),
        "zlib 缺字典应校验不符：{}",
        lines[8]
    );
    assert!(
        lines[9].contains("zlib 预设字典校验不符"),
        "zlib 错字典应校验不符：{}",
        lines[9]
    );
    assert!(lines[10].contains("压 需要字节数组"), "字典类型校验：{}", lines[10]);
    assert_eq!(lines[11], ph, "级 9 raw 预设字典往返");
    let big_dict: Vec<u8> = (0..33000usize).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    let big_payload: Vec<u8> = (32920..33000usize).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    let bz = unhex(lines[12]);
    assert_eq!(&bz[..2], &[120, 32], "大字典 zlib 也置 FDICT");
    assert_eq!(
        u32::from_be_bytes([bz[2], bz[3], bz[4], bz[5]]),
        adler(&big_dict),
        "33000 B 超窗字典 DICTID 仍校验整本"
    );
    assert_ne!(
        adler(&big_dict),
        adler(&big_dict[33000 - 32768..]),
        "整本与末 32768 B 校验应不同（证明取全量）"
    );
    assert!(
        bz.len() < 120,
        "大字典尾部 80 B 负载应压至 <120 B，实际 {} B",
        bz.len()
    );
    assert_eq!(lines[13], hex_of(&big_payload), "33000 B 大字典 zlib 往返");
    assert_eq!(lines[14], lines[5], "空字典与无字典 zlib 逐字节相同");
    assert_eq!(lines[15], ph, "级 0 raw 预设字典往返");
    assert_eq!(lines[16], ph, "级 0 zlib 预设字典往返");
    eprintln!(
        "Z v18 预设字典：raw 600 B 切片无典 {no_len} B→有典 {yes_len} B；FDICT 头 120,32 与整本 Adler-32 校验、33000 B 超窗字典末 32768 窗口、缺／错／非字节字典报错、级 0/4/9 往返与空字典逐字节不变全通过"
    );
}

/// Z 弧 v19（2026-12-17 之四十三）：gzip 头读取 API ＋ FTEXT 标志对称。
/// `压gz` 头字典新增 `文本`（真假值，FLG bit0 FTEXT）；`解gz头(组)` 逐成员校验并返回
/// 头字典数组：`文本`／`时`／`速标`／`系统`／`头校验` 恒在，`名`／`注`／`扩` 仅标志位
/// 置位时出现（保留「未给」与「空串／空扩展」区别），解析结果可直接回喂 `压gz` 逐字节
/// 复现；多成员按序返回；保留位／尾随截断／短输入／坏字典报错；英文别名 `gzip_headers`。
#[test]
fn z_compression_gzip_header_read_v19() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zgzhdrread");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("gzread.tsnow");
    std::fs::write(
        &script,
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n函数 判(v) {\n  如果 v {\n    结果 【1】\n  }\n  结果 【0】\n}\n名 组 = [104, 101, 108, 108, 111]\n名 头0 = {【文本】: 真, 【名】: 【é.txt】, 【注】: 【café】, 【扩】: [1, 2, 3, 250], 【时】: 1700000000, 【速标】: 4, 【系统】: 255, 【头校验】: 真}\n名 流0 = 压缩.压gz(组, 4, 头0)\n名 表0 = 压缩.解gz头(流0)\n文本：转字(长度(表0))\n文本：判(表0[0][【文本】])\n文本：判(表0[0][【名】] == 【é.txt】)\n文本：判(表0[0][【注】] == 【café】)\n文本：编码.编16(表0[0][【扩】])\n文本：转字(表0[0][【时】])\n文本：转字(表0[0][【速标】])\n文本：转字(表0[0][【系统】])\n文本：判(表0[0][【头校验】])\n文本：编码.编16(压缩.压gz(组, 4, 表0[0]))\n文本：编码.编16(流0)\n名 流无 = 压缩.压gz(组, 4)\n名 表无 = 压缩.解gz头(流无)[0]\n文本：判(表无[【文本】])\n文本：判(含(表无, 【名】))\n文本：判(含(表无, 【注】))\n文本：判(含(表无, 【扩】))\n文本：判(表无[【头校验】])\n文本：转字(表无[【时】])\n文本：转字(表无[【速标】])\n文本：转字(表无[【系统】])\n名 头空 = {【文本】: 假, 【名】: 【】, 【注】: 【】, 【扩】: [], 【时】: 0, 【速标】: 0, 【系统】: 3, 【头校验】: 假}\n名 流空 = 压缩.压gz(组, 4, 头空)\n名 表空 = 压缩.解gz头(流空)[0]\n文本：判(含(表空, 【名】))\n文本：判(表空[【名】] == 【】)\n文本：判(含(表空, 【注】))\n文本：判(表空[【注】] == 【】)\n文本：判(含(表空, 【扩】))\n文本：转字(长度(表空[【扩】]))\n文本：编码.编16(压缩.压gz(组, 4, 表空))\n文本：编码.编16(流空)\n名 流甲 = 压缩.压gz([1, 2, 3], 4, {【名】: 【alpha.txt】, 【文本】: 真})\n名 流乙 = 压缩.压gz([4, 5], 4, {【注】: 【beta.txt】, 【时】: 123})\n名 流合 = []\n循环 b 于 流甲 {\n  追加(流合, b)\n}\n循环 b 于 流乙 {\n  追加(流合, b)\n}\n名 表合 = 压缩.解gz头(流合)\n文本：转字(长度(表合))\n文本：判(表合[0][【名】] == 【alpha.txt】)\n文本：判(表合[0][【文本】])\n文本：判(表合[1][【注】] == 【beta.txt】)\n文本：判(表合[1][【文本】])\n文本：转字(表合[1][【时】])\n文本：编码.编16(压缩.解gz(流合))\n文本：判(长度(压缩.gzip_headers(流合)) == 2)\n尝试 { 压缩.压gz(组, 4, {【文本】: 1}) } 接住 (e) { 文本：e }\n名 流坏旗 = []\n循环 b 于 流无 {\n  追加(流坏旗, b)\n}\n流坏旗[3] = 位或(流坏旗[3], 32)\n尝试 { 压缩.解gz头(流坏旗) } 接住 (e) { 文本：e }\n名 流垃圾 = []\n循环 b 于 流无 {\n  追加(流垃圾, b)\n}\n追加(流垃圾, 99)\n尝试 { 压缩.解gz头(流垃圾) } 接住 (e) { 文本：e }\n尝试 { 压缩.解gz头([]) } 接住 (e) { 文本：e }\n尝试 { 压缩.解gz头(123) } 接住 (e) { 文本：e }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args([script.to_string_lossy().as_ref()])
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 40, "输出行数：{s}");
    assert_eq!(lines[0], "1", "单成员头表长度");
    assert_eq!(lines[1], "1", "文本=真回读");
    assert_eq!(lines[2], "1", "名 Latin-1 回读");
    assert_eq!(lines[3], "1", "注 Latin-1 回读");
    assert_eq!(lines[4], "010203fa", "扩回读");
    assert_eq!(lines[5], "1700000000", "时回读");
    assert_eq!(lines[6], "4", "速标回读");
    assert_eq!(lines[7], "255", "系统回读");
    assert_eq!(lines[8], "1", "头校验=真回读");
    assert_eq!(lines[9], lines[10], "解gz头结果回喂压gz 逐字节复现");
    let st0 = (0..lines[10].len() / 2)
        .map(|i| u8::from_str_radix(&lines[10][i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<u8>>();
    assert_eq!(st0[..4], [31, 139, 8, 31], "FLG=FTEXT|FHCRC|FEXTRA|FNAME|FCOMMENT=31");
    assert_eq!(lines[11], "0", "缺省头文本=假");
    assert_eq!(&lines[12..=14], &["0", "0", "0"], "缺省头无名注扩键");
    assert_eq!(&lines[15..=18], &["0", "0", "0", "3"], "缺省头头校验假/时0/速标0/系统3");
    assert_eq!(&lines[19..=24], &["1", "1", "1", "1", "1", "0"], "空可选字段保留标志与空值");
    assert_eq!(lines[25], lines[26], "空可选字段头回喂逐字节复现");
    assert_eq!(lines[27], "2", "多成员头表长度");
    assert_eq!(&lines[28..=32], &["1", "1", "1", "0", "123"], "多成员异头字段");
    assert_eq!(lines[33], "0102030405", "解gz多成员拼接");
    assert_eq!(lines[34], "1", "英文别名 gzip_headers");
    assert!(lines[35].contains("文本须为真假值"), "文本类型校验：{}", lines[35]);
    assert!(lines[36].contains("gzip 头保留位非零"), "保留位报错：{}", lines[36]);
    assert!(lines[37].contains("gzip 成员截断"), "尾随垃圾报错：{}", lines[37]);
    assert!(lines[38].contains("gzip 流过短"), "短输入报错：{}", lines[38]);
    assert!(lines[39].contains("解gz头 需要字节数组"), "类型校验：{}", lines[39]);
    eprintln!(
        "Z v19 gzip 头读取：全标志头（FLG=31）逐字段回读＋回喂压gz逐字节复现、缺省头与空可选字段区分、多成员异头列表、gzip_headers 别名、5 类报错全通过；单测 0 秒级"
    );
}

/// Z 弧 v20（2026-12-17 之四十四）：压缩策略预设——取经 zlib Manual
/// `deflateInit2` 策略 0..4（DEFAULT／FILTERED／HUFFMAN_ONLY／RLE／FIXED）、
/// Python zlib 同名常量、Java Deflater、.NET ZCompressionStrategy；弃「策略仅提示」，
/// 严格实现：过滤拒长 3..5 匹配、仅哈夫曼零匹配、游程仅距离 1（含跨字典末字节）、
/// 固定禁动态块仅定长／stored（含自适应切分与切点精化）；策略表双语键；默认策略
/// 逐字节不变；五策略三容器（含 zlib FDICT）往返、Python zlib/gzip 对拍、4 类报错。
#[test]
fn z_compression_strategy_v20() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zstrategy");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("strategy.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
库 编码 = 【库/编码.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
名 跑 = []
名 i = 0
当 i < 1500 {
  追加(跑, 65)
  i += 1
}
名 短重 = []
i = 0
当 i < 30 {
  追加(短重, 1)
  追加(短重, 2)
  追加(短重, 3)
  追加(短重, 4)
  追加(短重, 10 + i)
  i += 1
}
名 双周 = []
i = 0
当 i < 500 {
  追加(双周, 7)
  追加(双周, 8)
  i += 1
}
名 混组 = []
i = 0
当 i < 360 {
  追加(混组, 65 + (i % 7))
  i += 1
}
i = 0
当 i < 200 {
  追加(混组, 90)
  i += 1
}
名 x = 12345
i = 0
当 i < 320 {
  x = (x * 1103515245 + 12345) % 65536
  追加(混组, x % 251)
  i += 1
}
i = 0
当 i < 150 {
  追加(混组, 1 + (i % 6))
  i += 1
}
名 小 = [7, 8, 9, 7, 8, 9, 7, 8, 9]
名 三A = [65, 65, 65]
名 四A = [65, 65, 65, 65]
名 典 = [1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3]
名 对 = 0
如果 压缩.策略表[【默认】] == 0 且 压缩.策略表[【过滤】] == 1 且 压缩.策略表[【哈夫曼】] == 2 且 压缩.策略表[【游程】] == 3 且 压缩.策略表[【固定】] == 4 {
  对 += 1
}
如果 压缩.策略表[【default】] == 0 且 压缩.策略表[【filtered】] == 1 且 压缩.策略表[【huffman】] == 2 且 压缩.策略表[【rle】] == 3 且 压缩.策略表[【fixed】] == 4 {
  对 += 1
}
如果 压缩.strategies[【固定】] == 4 且 压缩.strategies[【default】] == 0 {
  对 += 1
}
文本：转字(对)
文本：判(压缩.压(小, 9) == 压缩.压(小, 9, [], 0))
文本：判(压缩.压zlib(小, 9) == 压缩.压zlib(小, 9, [], 0))
文本：判(压缩.压gz(小, 9) == 压缩.压gz(小, 9, {}, 0))
文本：判(压缩.压([1, 2, 3, 4], 0, [], 3) == 压缩.压([1, 2, 3, 4], 0))
名 过 = 0
循环 s 于 [0, 1, 2, 3, 4] {
  如果 压缩.解(压缩.压(小, 9, [], s)) == 小 {
    过 += 1
  }
  如果 压缩.解zlib(压缩.压zlib(小, 6, [], s)) == 小 {
    过 += 1
  }
  如果 压缩.解gz(压缩.压gz(小, 6, {}, s)) == 小 {
    过 += 1
  }
}
文本：转字(过)
名 典过 = 0
循环 s 于 [0, 1, 2, 3, 4] {
  如果 压缩.解zlib(压缩.压zlib(小, 6, 典, s), 典) == 小 {
    典过 += 1
  }
}
文本：转字(典过)
文本：转字(长度(压缩.压(跑, 9, [], 0)))
文本：转字(长度(压缩.压(跑, 9, [], 1)))
文本：转字(长度(压缩.压(跑, 9, [], 2)))
文本：转字(长度(压缩.压(跑, 9, [], 3)))
文本：转字(长度(压缩.压(跑, 9, [], 4)))
名 跑游 = 压缩.压(跑, 9, [], 3)
文本：判(压缩.解(跑游) == 跑)
文本：判(压缩.压(跑, 9, [], 4) == 压缩.压(跑, 9, [], 0))
名 短0 = 压缩.压(短重, 9, [], 0)
名 短1 = 压缩.压(短重, 9, [], 1)
名 短2 = 压缩.压(短重, 9, [], 2)
文本：转字(长度(短0))
文本：转字(长度(短1))
文本：转字(长度(短2))
文本：编码.编16(短0)
文本：判(短1 == 短2)
文本：判(长度(短0) < 长度(短1))
名 双0 = 压缩.压(双周, 9, [], 0)
名 双2 = 压缩.压(双周, 9, [], 2)
名 双3 = 压缩.压(双周, 9, [], 3)
文本：转字(长度(双0))
文本：转字(长度(双3))
文本：转字(长度(双2))
文本：判(双3 == 双2)
文本：判(长度(双0) < 长度(双3))
名 有典 = 压缩.压(三A, 9, 四A, 3)
名 无典 = 压缩.压(三A, 9, [], 3)
文本：转字(长度(有典))
文本：转字(长度(无典))
文本：判(压缩.解(有典, 四A) == 三A)
文本：判(长度(有典) < 长度(无典))
名 混4 = 压缩.压(混组, 9, [], 4)
文本：判(压缩.解(混4) == 混组)
文本：编码.编16(混4)
名 混4中 = 压缩.压(混组, 4, [], 4)
文本：判(压缩.解(混4中) == 混组)
文本：编码.编16(混4中)
名 混4速 = 压缩.压(混组, 1, [], 4)
文本：判(压缩.解(混4速) == 混组)
文本：编码.编16(混4速)
文本：转字(长度(混4))
尝试 { 压缩.压(小, 9, [], 5) } 接住 (e) { 文本：e }
尝试 { 压缩.压zlib(小, 9, [], -1) } 接住 (e) { 文本：e }
尝试 { 压缩.压gz(小, 9, {}, 1.5) } 接住 (e) { 文本：e }
尝试 { 压缩.压(小, 9, [], 【默认】) } 接住 (e) { 文本：e }
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args([script.to_string_lossy().as_ref()])
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 40, "输出行数：{s}");
    assert_eq!(lines[0], "3", "策略表中英键映射");
    assert_eq!(&lines[1..=4], &["1", "1", "1", "1"], "默认策略兼容＋级0忽略策略");
    assert_eq!(lines[5], "15", "五策略×三容器往返");
    assert_eq!(lines[6], "5", "五策略×zlib FDICT 字典往返");
    assert_eq!(&lines[7..=11], &["13", "13", "200", "13", "13"], "1500 A 游程：过滤/游程/固定与默认同小，仅哈夫曼 200");
    assert_eq!(&lines[12..=13], &["1", "1"], "游程往返＋固定/默认同字节");
    assert_eq!(&lines[14..=16], &["58", "83", "83"], "短重：默认 58，过滤/哈夫曼 83");
    assert_eq!(&lines[18..=19], &["1", "1"], "短重：过滤=仅哈夫曼＋默认更短");
    assert_eq!(&lines[20..=22], &["11", "201", "201"], "双周：默认 11，游程/仅哈夫曼 201");
    assert_eq!(&lines[23..=24], &["1", "1"], "双周：游程=仅哈夫曼＋默认更短");
    assert_eq!(&lines[25..=26], &["3", "5"], "RLE 跨字典末字节：有典 3 B／无典 5 B");
    assert_eq!(&lines[27..=28], &["1", "1"], "RLE 跨典往返＋更短");
    assert_eq!(lines[29], "1", "固定策略 1030 B 混组往返");
    assert_eq!(lines[31], "1", "固定策略中档往返");
    assert_eq!(lines[33], "1", "固定策略速档往返");
    assert_eq!(lines[35], "355", "固定策略 1030 B 混组输出 355 B");
    for (i, tag) in [(36, "压"), (37, "压zlib"), (38, "压gz"), (39, "压")] {
        assert!(
            lines[i].contains("策略须为 0..4 的整数") && lines[i].contains(tag),
            "策略校验：{}",
            lines[i]
        );
    }
    assert!(lines[39].contains("得到 默认"), "策略类型校验：{}", lines[39]);

    fn unhex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "十六进制长度");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }
    fn bget(data: &[u8], pos: &mut usize, n: usize) -> u32 {
        let mut v = 0u32;
        for i in 0..n {
            let bit = ((data[*pos / 8] >> (*pos % 8)) & 1) as u32;
            v |= bit << i;
            *pos += 1;
        }
        v
    }
    fn canonical(lengths: &[u8]) -> Vec<u32> {
        let mut count = [0u32; 16];
        for &l in lengths {
            if l > 0 {
                count[l as usize] += 1;
            }
        }
        let mut next = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..16 {
            code = (code + count[bits - 1]) << 1;
            next[bits] = code;
        }
        let mut out = vec![0u32; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                out[sym] = next[l as usize];
                next[l as usize] += 1;
            }
        }
        out
    }
    fn decode(data: &[u8], pos: &mut usize, lengths: &[u8], codes: &[u32]) -> usize {
        let mut code = 0u32;
        for len in 1..16 {
            code = (code << 1) | bget(data, pos, 1);
            for (sym, &l) in lengths.iter().enumerate() {
                if l as usize == len && codes[sym] == code {
                    return sym;
                }
            }
        }
        panic!("固定 Huffman 码无效");
    }
    fn block_types(raw: &[u8]) -> Vec<u8> {
        let lit_l: Vec<u8> = (0..288)
            .map(|s| if s <= 143 { 8 } else if s <= 255 { 9 } else if s <= 279 { 7 } else { 8 })
            .collect();
        let lit_c = canonical(&lit_l);
        let dist_l = vec![5u8; 32];
        let dist_c = canonical(&dist_l);
        let len_extra = [0usize, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
        let dist_extra = [0usize, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
        let mut pos = 0usize;
        let mut out = Vec::new();
        loop {
            let bfinal = bget(raw, &mut pos, 1);
            let btype = bget(raw, &mut pos, 2) as u8;
            out.push(btype);
            match btype {
                0 => {
                    pos = (pos + 7) & !7;
                    let len = bget(raw, &mut pos, 16) as usize;
                    let nlen = bget(raw, &mut pos, 16) as usize;
                    assert_eq!(len ^ 0xffff, nlen, "存储块长度反码");
                    pos += len * 8;
                }
                1 => loop {
                    let sym = decode(raw, &mut pos, &lit_l, &lit_c);
                    if sym < 256 {
                        continue;
                    }
                    if sym == 256 {
                        break;
                    }
                    let li = sym - 257;
                    assert!(li < 29, "长度符越界");
                    pos += len_extra[li];
                    let ds = decode(raw, &mut pos, &dist_l, &dist_c);
                    assert!(ds < 30, "距离符越界");
                    pos += dist_extra[ds];
                },
                2 => break,
                _ => panic!("DEFLATE 保留块型"),
            }
            if bfinal == 1 {
                break;
            }
        }
        out
    }

    let short_types = block_types(&unhex(lines[17]));
    assert!(short_types.contains(&2), "默认短重应为动态块，验证块型解析器：{short_types:?}");
    for (idx, label) in [(30, "固定策略极档"), (32, "固定策略中档"), (34, "固定策略速档")] {
        let bt = block_types(&unhex(lines[idx]));
        assert!(!bt.is_empty(), "{label}块型为空");
        assert!(bt.iter().all(|&t| t == 0 || t == 1), "{label}出现动态块：{bt:?}");
        assert!(bt.contains(&1), "{label}应含定长块：{bt:?}");
    }
    eprintln!(
        "Z v20 压缩策略：策略表双语 3 项、默认兼容＋级0忽略策略、五策略×三容器 15 往返＋FDICT 5 往返、过滤=仅哈夫曼/游程=仅哈夫曼反证、RLE 跨字典、固定策略三档无动态块（块型解析器实证）、4 类策略报错全通过；单测秒级"
    );
}

/// Z 弧 v21（2026-12-17 之四十五）：级别预算细分——`_级表` 逐级只追加候选
/// （严格包含）：级 1 贪心单块／级 2 加惰性单块／级 3 加 4096 B 多块（旧衡档基线）／
/// 级 4 加 2048／级 5 加 8192／级 6 加 1024／级 7 加 16384（全块量档）／级 8 加
/// 多粒级自适应边（不精化）／级 9 保持原 `_压动` 完整路径与切点精化（逐字节不变）。
/// 回归闸：4440 B 同 v16 主夹具逐级长度与往返；全部策略 1..9 单调不劣且往返；
/// 字典 1..9 单调与往返；17000 B 周期流触发 8192／16384 多块分支；默认=级9、
/// zlib／gzip 容器往返与 6／18 B 差值。
#[test]
fn z_compression_level_ladder_v21() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zlevels21");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    fn gen(segs: &[(usize, u8, u8, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(len, modv, off, seed) in segs {
            let mut st = seed;
            for _ in 0..len {
                st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = ((st >> 16) & 0xff) as u8;
                out.push(off.wrapping_add(u % modv));
            }
        }
        out
    }
    let data = gen(&[
        (1350, 32, 0, 17473),
        (640, 16, 64, 16831),
        (1350, 32, 0, 40175),
        (1100, 16, 128, 3801),
    ]);
    let small = gen(&[(60, 16, 32, 777), (100, 32, 0, 888)]);
    let medium = gen(&[(400, 16, 32, 111), (550, 32, 0, 222), (550, 16, 64, 333)]);
    assert_eq!(data.len(), 4440, "4440 B 主夹具");
    assert_eq!(small.len(), 160, "160 B 小夹具");
    assert_eq!(medium.len(), 1500, "1500 B 中夹具");
    let hex_of = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    let script = dir.join("ladder.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
库 编码 = 【库/编码.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
名 参 = 参数表()
名 组 = 编码.解16(参[0])
名 小 = 编码.解16(参[1])
名 中 = 编码.解16(参[2])
文本：【组长=】 + 转字(长度(组))
名 级序 = [1, 2, 3, 4]
循环 级 于 级序 {
  名 流 = 压缩.压(组, 级)
  文本：转字(级) + 【:】 + 转字(长度(流)) + 【:】 + 判(压缩.解(流) == 组)
}
文本：【默等=】 + 判(压缩.压(小) == 压缩.压(小, 9)) + 判(压缩.压zlib(小) == 压缩.压zlib(小, 9)) + 判(压缩.压gz(小) == 压缩.压gz(小, 9))
文本：【容往=】 + 判(压缩.解zlib(压缩.压zlib(小, 6)) == 小) + 判(压缩.解gz(压缩.压gz(小, 8)) == 小)
文本：【容差=】 + 转字(长度(压缩.压zlib(小, 6)) - 长度(压缩.压(小, 6))) + 【,】 + 转字(长度(压缩.压gz(小, 8)) - 长度(压缩.压(小, 8)))
名 小级 = [1, 2, 4, 6, 8, 9]
名 策 = 0
当 策 <= 4 {
  名 行 = 转字(策) + 【:】
  名 前 = 0
  循环 级策 于 小级 {
    名 流策 = 压缩.压(小, 级策, [], 策)
    名 龙 = 长度(流策)
    如果 前 > 0 且 龙 > 前 {
      行 = 行 + 【升!】
    }
    行 = 行 + 转字(龙) + 【/】 + 判(压缩.解(流策) == 小) + 【,】
    前 = 龙
  }
  文本：行
  策 += 1
}
名 典 = []
名 i = 0
当 i < 256 {
  追加(典, (i * 7 + 3) % 256)
  i += 1
}
名 载 = []
i = 40
当 i < 200 {
  追加(载, 典[i])
  i += 1
}
名 行典 = 【典:】
名 前典 = 0
循环 级典 于 [1, 3, 4, 8, 9] {
  名 流典 = 压缩.压(载, 级典, 典)
  名 龙典 = 长度(流典)
  如果 前典 > 0 且 龙典 > 前典 {
    行典 = 行典 + 【升!】
  }
  行典 = 行典 + 转字(龙典) + 【/】 + 判(压缩.解(流典, 典) == 载) + 【,】
  前典 = 龙典
}
文本：行典
文本：【中长=】 + 转字(长度(中))
循环 中级 于 [6, 7, 8] {
  名 中流 = 压缩.压(中, 中级)
  文本：【中】 + 转字(中级) + 【:】 + 转字(长度(中流)) + 【:】 + 判(压缩.解(中流) == 中)
}
名 大 = []
名 基 = [65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81]
名 k = 0
当 k < 1000 {
  循环 b 于 基 {
    追加(大, b)
  }
  k += 1
}
文本：【大长=】 + 转字(长度(大))
循环 大级 于 [4, 5, 7] {
  名 大流 = 压缩.压(大, 大级)
  文本：【大】 + 转字(大级) + 【:】 + 转字(长度(大流)) + 【:】 + 判(压缩.解(大流) == 大)
}
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .arg(hex_of(&data))
        .arg(hex_of(&small))
        .arg(hex_of(&medium))
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI 失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 22, "输出行数：{s}");
    assert_eq!(lines[0], "组长=4440");
    let want = [(1usize, 3299usize), (2, 3299), (3, 3265), (4, 3131)];
    let mut prev = usize::MAX;
    for (i, &(lv, expect)) in want.iter().enumerate() {
        let parts: Vec<&str> = lines[1 + i].split(':').collect();
        assert_eq!(parts.len(), 3, "级行格式：{}", lines[1 + i]);
        assert_eq!(parts[0], lv.to_string(), "级号");
        let got: usize = parts[1].parse().expect("级长度应为数");
        assert_eq!(got, expect, "级 {lv} 长度");
        assert_eq!(parts[2], "1", "级 {lv} 往返");
        assert!(got <= prev, "级别长度应单调不劣：前 {prev} B，级 {lv} {got} B");
        prev = got;
    }
    assert_eq!(lines[5], "默等=111", "默认=级9（raw／zlib／gz）");
    assert_eq!(lines[6], "容往=11", "zlib 级6／gzip 级8 往返");
    assert_eq!(lines[7], "容差=6,18", "zlib／gzip 固定容器差值");
    for (ci, line) in lines[8..13].iter().enumerate() {
        let body = line.strip_prefix(&format!("{ci}:")).unwrap_or_else(|| panic!("策略行前缀：{line}"));
        assert!(!body.contains("升!"), "策略 {ci} 级别长度出现上升：{line}");
        let items: Vec<&str> = body.trim_end_matches(',').split(',').collect();
        assert_eq!(items.len(), 6, "策略 {ci} 应有六关键级：{line}");
        let mut last = usize::MAX;
        for it in items {
            let (len_s, ok_s) = it.split_once('/').expect("策略项应含 /");
            let len_v: usize = len_s.parse().expect("策略项长度应为数");
            assert_eq!(ok_s, "1", "策略 {ci} 往返");
            assert!(len_v <= last, "策略 {ci} 长度应单调不劣：{last}→{len_v}");
            last = len_v;
        }
    }
    let dict_body = lines[13].strip_prefix("典:").unwrap_or_else(|| panic!("字典行前缀：{}", lines[13]));
    assert!(!dict_body.contains("升!"), "字典级别长度出现上升：{}", lines[13]);
    let items: Vec<&str> = dict_body.trim_end_matches(',').split(',').collect();
    assert_eq!(items.len(), 5, "字典行应有五个关键级");
    let mut last = usize::MAX;
    for it in items {
        let (len_s, ok_s) = it.split_once('/').expect("字典项应含 /");
        let len_v: usize = len_s.parse().expect("字典项长度应为数");
        assert_eq!(ok_s, "1", "字典项往返");
        assert!(len_v <= last, "字典长度应单调不劣：{last}→{len_v}");
        last = len_v;
    }
    assert_eq!(lines[14], "中长=1500");
    let mid_want = [(6usize, 1048usize), (7, 1048), (8, 1031)];
    let mut mid_prev = usize::MAX;
    for (i, &(lv, expect)) in mid_want.iter().enumerate() {
        let parts: Vec<&str> = lines[15 + i].split(':').collect();
        assert_eq!(parts.len(), 3, "中流行格式：{}", lines[15 + i]);
        assert_eq!(parts[0], format!("中{lv}"), "中流级名");
        let got: usize = parts[1].parse().expect("中流长度应为数");
        assert_eq!(got, expect, "1500 B 中流级 {lv} 长度");
        assert_eq!(parts[2], "1", "中流级 {lv} 往返");
        assert!(got <= mid_prev, "中流级别长度应单调不劣：{mid_prev}→{got}");
        mid_prev = got;
    }
    assert_eq!(lines[18], "大长=17000");
    for (i, lv) in [4usize, 5, 7].iter().enumerate() {
        let parts: Vec<&str> = lines[19 + i].split(':').collect();
        assert_eq!(parts.len(), 3, "大流行格式：{}", lines[19 + i]);
        assert_eq!(parts[0], format!("大{lv}"), "大流级名");
        assert_eq!(parts[1], "73", "17000 B 周期流级 {lv} 长度");
        assert_eq!(parts[2], "1", "大流级 {lv} 往返");
    }
    eprintln!(
        "Z v21 级别预算：4440 B 级1–4 = 3299/3299/3265/3131 B（逐级单调不劣），1500 B 级6/7/8 = 1048/1048/1031 B（级8 多粒级自适应边取短），五策略×六关键级＋字典五关键级单调往返，17000 B 周期流级4/5/7=73 B 触发 8192/16384 多块，默认=级9、容器往返与差值全通过"
    );
}

/// Z 弧 v3（2026-12-16 之二十七）：gzip RFC 1952 合规补齐——FHCRC 逐成员
/// 校验（头字节 CRC-32 低 16 位）、多成员串联（§2.2；含空成员与带标志成员）、
/// 尾随截断／垃圾报错。取经 RFC 1952 §2.2／§2.3.1、Go compress/gzip 默认
/// Multistream 与 Python gzip.decompress 多成员语义；弃「忽略尾随字节」。
#[test]
fn z_compression_gzip_v3() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zgzip");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().to_string()
    };
    let dec = write(
        "dec.tsnow",
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n名 参 = 参数表()\n名 组 = 编码.解16(参[0])\n文本：编码.编16(压缩.解gz(组))\n",
    );
    let multi = write(
        "multi.tsnow",
        "库 压缩 = 【库/压缩.tsnow】\n库 编码 = 【库/编码.tsnow】\n\
名 员1 = 压缩.压gz([1, 2, 3])\n名 员2 = 压缩.压gz([4, 5, 6])\n名 合 = []\n\
循环 x1 于 员1 {\n  追加(合, x1)\n}\n循环 x2 于 员2 {\n  追加(合, x2)\n}\n\
文本：编码.编16(压缩.解gz(合))\n\
名 空员 = 压缩.压gz([])\n名 三 = []\n\
循环 x3 于 空员 {\n  追加(三, x3)\n}\n循环 x4 于 员2 {\n  追加(三, x4)\n}\n循环 x5 于 空员 {\n  追加(三, x5)\n}\n\
文本：编码.编16(压缩.解gz(三))\n",
    );
    let run = |script: &str, arg: &str| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args([script, arg])
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let ok_out = |o: &std::process::Output| -> String {
        assert_eq!(
            o.status.code(),
            Some(0),
            "CLI 失败：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let err_of = |arg: &str| -> String {
        let o = run(&dec, arg);
        assert_eq!(o.status.code(), Some(1), "应运行期报错：{arg}");
        String::from_utf8_lossy(&o.stderr).to_string()
    };
    let hex_of = |s: &str| -> String {
        let mut o = String::new();
        for b in s.as_bytes() {
            o.push_str(&format!("{b:02x}"));
        }
        o
    };
    let zh = hex_of(&"你好，压缩！昙雪\n".repeat(3));
    let simple = "1f8b08000000000002ff7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b000018e44c0b4b000000";
    let hdr = "1f8b081e0000000000030600414202007879782e74736e6f7700686900877e7bb277c1d3a57bdfefe979dad7fd7ccfcaf77b1a9fcd98f972f62aae27244b000018e44c0b4b000000";
    // ① 单成员（FEXTRA+FNAME+FCOMMENT+FHCRC 全开）仍可解
    assert_eq!(ok_out(&run(&dec, hdr)), zh, "带标志单成员解码");
    // ② 多成员：自产成员串联、空成员夹心；标准向量异头串联（第二成员 FHCRC 以成员起算）
    let mo = ok_out(&run(&multi, ""));
    let ml: Vec<&str> = mo.lines().collect();
    assert_eq!(ml.len(), 2, "自产多成员输出行数：{mo}");
    assert_eq!(ml[0], "010203040506", "两成员拼接");
    assert_eq!(ml[1], "040506", "空成员夹心");
    assert_eq!(
        ok_out(&run(&dec, &format!("{simple}{hdr}"))),
        format!("{zh}{zh}"),
        "两成员异头串联"
    );
    // ③ FHCRC 坏（单成员／第二成员）与第二成员校验尾坏必拒
    let bad_hdr = hdr.replacen("877e7bb2", "877f7bb2", 1);
    assert_ne!(bad_hdr, hdr, "构造坏 FHCRC 向量失败");
    assert!(err_of(&bad_hdr).contains("压缩 无效：gzip 头校验不符"));
    assert!(err_of(&format!("{simple}{bad_hdr}")).contains("压缩 无效：gzip 头校验不符"));
    let bad_crc = hdr.replacen("18e44c0b4b000000", "19e44c0b4b000000", 1);
    assert_ne!(bad_crc, hdr, "构造坏 CRC 向量失败");
    assert!(err_of(&format!("{simple}{bad_crc}")).contains("压缩 无效：CRC-32 校验不符"));
    // ④ 尾随字节：不足 18 或成员截断→成员截断；≥18 且非魔数→魔数不符；空输入仍流过短
    assert!(err_of(&format!("{simple}010203")).contains("压缩 无效：gzip 成员截断"));
    assert!(err_of(&format!("{simple}{}", &simple[..10])).contains("压缩 无效：gzip 成员截断"));
    assert!(err_of(&format!("{simple}{}", "00".repeat(18))).contains("压缩 无效：gzip 魔数或压缩方法不符"));
    assert!(err_of("").contains("压缩 无效：gzip 流过短"));
    eprintln!("Z v3 gzip：FHCRC 核验＋多成员串联（含空成员／带标志成员）＋尾随垃圾拒收全绿");
}

/// D387–D392 收口锚：确保每条新法条在 `d340_law_radar` 里都有 named 锚（测试名 dNNN_）。
#[test]
fn d387_formatter_precursors_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let s = std::fs::read_to_string(root.join("示例/规范.tsnow")).unwrap();
    assert!(
        s.contains("--差异") && s.contains("--超宽") && s.contains("库 排版")
            && s.contains("--折") && s.contains("--译行"),
        "D387 前哨/折行 CLI 缺失"
    );
    let lib = std::fs::read_to_string(root.join("库/规范.tsnow")).unwrap();
    assert!(lib.contains("函数 折(") && lib.contains("函数 折映("), "D387 规范库折行 API 缺失");
}

#[test]
fn d388_bilingual_soft_keywords_anchor() {
    let src = "type 形 {\n  圆(半径)\n}\nfn f(v) {\n  match (v) {\n    形.圆(name r) then { result r }\n    else { result 0 }\n  }\n}\n";
    let lx = lexer::lex_in(src, "d388.tsnow").unwrap();
    let st = parser::parse_with(&lx.toks, &lx.lines, &lx.cols, true).unwrap();
    assert!(!st.is_empty(), "英文软关键字应可直接解析");
}

#[test]
fn d389_record_fields_anchor() {
    let src = "record 点 { x, y }\nname p = 点{ x: 3, y: 4 }\ntext: 点.x(p)\n";
    let lx = lexer::lex_in(src, "d389.tsnow").unwrap();
    let st = parser::parse_with(&lx.toks, &lx.lines, &lx.cols, true).unwrap();
    assert!(!st.is_empty(), "record 应可直接解析");
}

#[test]
fn d390_diagnostics_contract_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tiku = std::fs::read_to_string(root.join("梦码题集.md")).unwrap();
    assert!(tiku.contains("## 附二：静态诊断码契约（D390）"), "题集缺诊断码附表");
    for c in tansnow::lint::LINT_CODES {
        assert!(tiku.contains(c), "诊断码表缺 {c}");
    }
    assert!(tiku.contains("lex-error") && tiku.contains("syntax-error") && tiku.contains("lex-warning"));
    assert_eq!(tansnow::lint::LINT_CODES.len(), 10);
}

#[test]
fn d391_pipe_operator_anchor() {
    let src = "fn 双(x) { result x * 2 }\ntext: 3 |> 双\n";
    let lx = lexer::lex_in(src, "d391.tsnow").unwrap();
    let st = parser::parse_with(&lx.toks, &lx.lines, &lx.cols, true).unwrap();
    assert!(!st.is_empty(), "管道应可解析");
}

#[test]
fn d392_compression_library_anchor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(root.join("库/压缩.tsnow")).unwrap();
    let doc = tansnow::doc::extract(&src);
    let ex: usize = doc.entries.iter().map(|e| e.examples.len()).sum();
    assert_eq!(ex, 1, "压缩库应恰 1 个例块");
    assert!(src.contains("函数 解(") && src.contains("函数 压(") && src.contains("名 decompress_gzip = 解gz"));
}

/// D386 2d：宿主 CLI `--契`／`--契表` 直接编译（跨文件契约表注入 parser）。
/// 验收：同一组契约 `--契` 与 `--契表` 直接编译产物（AST/dump/stdout）逐字节同；
/// 表头/摘要/互斥/跨文件重复/缺文件错误面；`--check`/`--tree` 同走契约表。
#[test]
fn d386_cross_file_contracts_direct_2d() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/d386-2d");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };

    let xing = w("形.tsnow", "类型 形 {\n  圆(半径)\n  方(边、高)\n  点\n}\n");
    let se = w("色.tsnow", "类型 色 {\n  红\n  绿\n}\n");
    let main = w(
        "主.tsnow",
        r#"库 契 = 【库/契约.tsnow】
名 形 = 契.立(【形】, [[【圆】, 【半径】], [【方】, 【边】, 【高】], [【点】]])
名 色 = 契.立(【色】, [[【红】], [【绿】]])
函数 示(v) {
  匹配 (v) 穷尽 形 {
    形.圆(名 r) 则 { 结果 r }
    形.方{边: 名 w, 高: 名 h} 则 { 结果 w + h }
    形.点() 则 { 结果 0 }
  }
}
文本：示(形.圆(3))
文本：示(形.方(4, 5))
文本：示(形.点())
文本：色.绿()
"#,
    );

    // 用 脱糖 --表 生成契约表（D383 派生缓存）
    let tg = run(&["示例/脱糖.tsnow", "--表", &xing, &se]);
    assert_eq!(tg.status.code(), Some(0), "--表 失败：{}", err(&tg));
    let table = out(&tg);
    let table_p = w("表.txt", &table);

    // 无 --契 时：外部类型不可见（直接编译失败）
    let no = run(&[&main]);
    assert_eq!(no.status.code(), Some(1), "无契约应失败");

    // ① --契 与 --契表 直接执行输出同（3/9/0/绿）
    let a = run(&["--契", &xing, "--契", &se, &main]);
    assert_eq!(a.status.code(), Some(0), "--契 执行失败：{}", err(&a));
    let b = run(&["--契表", &table_p, &main]);
    assert_eq!(b.status.code(), Some(0), "--契表 执行失败：{}", err(&b));
    assert_eq!(out(&a), "3\n9\n0\n[\"色·绿\"]\n", "--契 输出");
    assert_eq!(out(&a), out(&b), "--契 与 --契表 执行输出同");

    // ② --ast / --dump 直接编译产物逐字节同
    for flag in ["--ast", "--dump"] {
        let aa = run(&[flag, "--契", &xing, "--契", &se, &main]);
        let bb = run(&[flag, "--契表", &table_p, &main]);
        assert_eq!(aa.status.code(), Some(0), "{flag} --契 失败：{}", err(&aa));
        assert_eq!(bb.status.code(), Some(0), "{flag} --契表 失败：{}", err(&bb));
        assert_eq!(
            out(&aa),
            out(&bb),
            "{flag} --契 与 --契表 产物须逐字节同"
        );
        assert!(!out(&aa).is_empty(), "{flag} 产物非空");
    }

    // ③ --check / --tree 同走契约表
    for args in [
        vec!["--check", "--契", &xing, "--契", &se, &main],
        vec!["--check", "--契表", &table_p, &main],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(0), "{args:?} 应成功：{}", err(&o));
    }
    let tr = run(&["--tree", "--契表", &table_p, &main]);
    assert_eq!(tr.status.code(), Some(0), "树后端失败：{}", err(&tr));
    assert_eq!(out(&tr), out(&b), "树/VM 同输出");

    // ④ 同文件重复 --契 自动去重
    let dd = run(&["--契", &xing, "--契", &xing, "--契", &se, &main]);
    assert_eq!(dd.status.code(), Some(0), "重复 --契 应去重：{}", err(&dd));
    assert_eq!(out(&dd), out(&a));

    // ⑤ 同名类型跨文件冲突：硬错文案同 D376
    let xing2 = w("形2.tsnow", "类型 形 {\n  三角(边长)\n}\n");
    let cf = run(&["--契", &xing, "--契", &xing2, &main]);
    assert_eq!(cf.status.code(), Some(1));
    assert!(err(&cf).contains("跨文件重复声明"), "冲突文案：{}", err(&cf));

    // ⑥ 缺文件（契约/表）：读文件失败
    let miss = run(&["--契", &dir.join("无.tsnow").to_string_lossy(), &main]);
    assert_eq!(miss.status.code(), Some(1));
    assert!(err(&miss).contains("读文件失败"), "{}", err(&miss));
    let mt = run(&["--契表", &dir.join("无.txt").to_string_lossy(), &main]);
    assert_eq!(mt.status.code(), Some(1));
    assert!(err(&mt).contains("读文件失败"), "{}", err(&mt));

    // ⑦ 表头/摘要/互斥错误面（文案同 D383）
    let bad_ver = w("坏版.txt", &table.replace("# 契约表 v2", "# 契约表 v0"));
    let v = run(&["--契表", &bad_ver, &main]);
    assert_eq!(v.status.code(), Some(1));
    assert!(err(&v).contains("缺「# 契约表 v2」头"), "{}", err(&v));
    let bad_sum = w(
        "坏摘.txt",
        &table.replace("形|方|2|边,高|0", "形|方|2|边|0"),
    );
    let s = run(&["--契表", &bad_sum, &main]);
    assert_eq!(s.status.code(), Some(1));
    assert!(err(&s).contains("表摘要不符"), "{}", err(&s));
    let mut no_sum_src = table.clone();
    no_sum_src = no_sum_src
        .lines()
        .filter(|l| !l.starts_with("# 表摘要："))
        .collect::<Vec<_>>()
        .join("\n");
    let no_sum = w("缺摘.txt", &no_sum_src);
    let ns = run(&["--契表", &no_sum, &main]);
    assert_eq!(ns.status.code(), Some(1));
    assert!(err(&ns).contains("缺「# 表摘要」"), "{}", err(&ns));
    let both = run(&["--契", &xing, "--契表", &table_p, &main]);
    assert_eq!(both.status.code(), Some(1));
    assert!(err(&both).contains("互斥"), "{}", err(&both));

    // ⑤ 脚本操作数之后的 `--契` 属程序实参（脱糖/规范工具面），宿主不吞
    let tui = dir.join("脱.tsnow").to_string_lossy().to_string();
    let sc = run(&["示例/脱糖.tsnow", &main, &tui, "--契", &xing, "--契", &se]);
    assert_eq!(sc.status.code(), Some(0), "脚本后 --契 应透传：{}", err(&sc));
    let run_out = run(&[&tui]);
    assert_eq!(out(&run_out), "3\n9\n0\n[\"色·绿\"]\n", "脚本后 --契 透传产物");
}

/// Q2a 首批（2026-12-16 之十九，零换种）：一致性运行器 v1.3——`--清单` manifest 与
/// `--起 m/n` 稳定哈希分片（取经 cargo-nextest hashed sharding／Playwright `--shard`）。
/// 面：真题清单层计数与字段、分片并集＝全量且互斥、增删题不挪旧桶、m=n=1 同默认、
/// JSON 附 shard/manifest、非法分片文案、旧三形自检仍绿。
#[test]
fn runner_shard_manifest_q2a() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_tansnow");
    fn run(args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .env("TANSNOW_LIB", std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    }
    fn out(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stdout).to_string()
    }
    fn err(o: &std::process::Output) -> String {
        String::from_utf8_lossy(&o.stderr).to_string()
    }

    let dir = root.join("build/vm-sandbox/q2a");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let trace = dir.join("痕迹");
    let trace_s = trace.to_str().unwrap();

    // ① 版本 1.3（v1.2 的旧能力面保持）
    let v = run(&["示例/一致.tsnow", "--版本"]);
    assert!(v.status.success(), "--版本 应成功：{}", err(&v));
    assert!(out(&v).contains("一致 1.8"), "版本面：{}", out(&v));

    // ② 真题集 --清单：211 题；层计数＝120/11/4/11/4/1/60；关键题字段（含新入法题）
    let m = run(&["示例/一致.tsnow", "--清单"]);
    assert!(m.status.success(), "--清单 应成功：{}", err(&m));
    let mj = out(&m);
    for want in [
        r#""suite":"梦码题集""#,
        r#""version":"一致 1.8""#,
        r#""total":211"#,
        r#""layers":{ "白名单":120,"外部":11,"专项":4,"多文件":11,"基准":4,"留白":1,"库":60 }"#,
        r#"{"id":"Q058","class":"Q","name":"记录·字段与复制更新","layer":"白名单","basis":"D389","phase":"","code":"","fixtures":0,"expect":3,"program":true}"#,
        r#"{"id":"X16","class":"X","name":"双语方言·英文软词","layer":"白名单","basis":"D388","phase":"","code":"","fixtures":0,"expect":11,"program":true}"#,
        r#"{"id":"Q070","class":"Q","name":"除以零","layer":"白名单","basis":"D042","phase":"运行期","code":"除零","fixtures":0,"expect":1,"program":true}"#,
        r#"{"id":"Q082","class":"Q","name":"听见参数","layer":"外部","basis":"—（待裁）","phase":"","code":"","fixtures":0,"expect":3,"program":true}"#,
        r#"{"id":"X02","class":"X","name":"双胞胎文件","layer":"专项","basis":"D002","phase":"","code":"","fixtures":0,"expect":0,"program":false}"#,
        r#"{"id":"U01","class":"U","name":"基本内联","layer":"多文件","basis":"D096","phase":"","code":"","fixtures":0,"expect":1,"program":true}"#,
        r#"{"id":"Y01","class":"Y","name":"菲波那契压力","layer":"基准","basis":"D221","phase":"","code":"","fixtures":0,"expect":0,"program":true}"#,
        r#"{"id":"Q099","class":"Q","name":"你的招牌程序（留白题）","layer":"留白","basis":"—（留白）","phase":"","code":"","fixtures":0,"expect":1,"program":false}"#,
        r#"{"id":"L49","class":"L","name":"压缩·往返","layer":"库","basis":"D334、D392","phase":"","code":"","fixtures":0,"expect":1,"program":true}"#,
    ] {
        assert!(mj.contains(want), "真题清单缺「{want}」：{mj}");
    }
    let digest_of = |s: &str| -> String {
        let p = s.find(r#""manifest":""#).expect("清单须含 manifest 摘要");
        s[p + 12..].chars().take_while(|c| c.is_ascii_hexdigit()).collect()
    };
    let d0 = digest_of(&mj);
    assert!(!d0.is_empty(), "manifest 摘要须为十六进制");
    assert_eq!(d0, digest_of(&out(&run(&["示例/一致.tsnow", "--清单"]))), "清单摘要须确定");
    // --清单 不跑题、不受 --章／--限 影响
    let m_lim = run(&["示例/一致.tsnow", "--清单", "--章", "Q", "--限", "1"]);
    assert_eq!(mj, out(&m_lim), "--清单 应忽略 --章/--限（不跑题）");

    // ③ 夹具：6 题白名单；再加一题成 7 题（验增删题不挪旧桶）
    let mk = |ids: &[(&str, &str)]| -> String {
        let mut s = String::from("## 第 0 章 夹具（分片）\n\n");
        for (id, name) in ids {
            let n: usize = id[1..].parse().unwrap();
            let v = n - 920;
            s.push_str(&format!(
                "### {id} {name}\n- 依据：D999\n- 结果意向：\n  ```\n  {v}\n  ```\n- 梦码：\n文本：{v}\n\n"
            ));
        }
        s
    };
    let six: Vec<(&str, &str)> = vec![
        ("Q921", "一"),
        ("Q922", "二"),
        ("Q923", "三"),
        ("Q924", "四"),
        ("Q925", "五"),
        ("Q926", "六"),
    ];
    let mut seven = six.clone();
    seven.push(("Q927", "七"));
    let f6 = dir.join("六题.md");
    let f7 = dir.join("七题.md");
    std::fs::write(&f6, mk(&six)).unwrap();
    std::fs::write(&f7, mk(&seven)).unwrap();

    // 夹具清单：层只有白名单（固定序、零层不列）；摘要随题集变
    let mf6 = out(&run(&["示例/一致.tsnow", "--题集", f6.to_str().unwrap(), "--清单"]));
    assert!(mf6.contains(r#""total":6"#), "夹具清单总数：{mf6}");
    assert!(mf6.contains(r#""layers":{ "白名单":6 }"#), "夹具清单层计数：{mf6}");
    assert!(mf6.contains(r#""id":"Q921","class":"Q","name":"一","layer":"白名单","basis":"D999""#), "夹具清单题项：{mf6}");
    let mf7 = out(&run(&["示例/一致.tsnow", "--题集", f7.to_str().unwrap(), "--清单"]));
    assert!(mf7.contains(r#""total":7"#), "七题清单：{mf7}");
    assert_ne!(digest_of(&mf6), digest_of(&mf7), "增题须改 manifest 摘要");

    // 归类（外部）与负向相（运行期＋码）在清单里可读
    let f_layer = dir.join("层与相.md");
    std::fs::write(
        &f_layer,
        "## 第 0 章 夹具\n\n### Q931 外\n- 归类：外部（夹具）\n- 结果意向：\n  ```\n  1\n  ```\n- 梦码：\n文本：1\n\n### Q932 负\n- 码：除零\n- 结果意向：\n  ```\n  运行时错误：除以零（第 1 行）\n  ```\n- 梦码：\n文本：1 / 0\n",
    )
    .unwrap();
    let ml = out(&run(&["示例/一致.tsnow", "--题集", f_layer.to_str().unwrap(), "--清单"]));
    assert!(ml.contains(r#""layers":{ "白名单":1,"外部":1 }"#), "归类层计数：{ml}");
    assert!(ml.contains(r#""id":"Q931","class":"Q","name":"外","layer":"外部""#), "归类层：{ml}");
    assert!(
        ml.contains(r#""id":"Q932","class":"Q","name":"负","layer":"白名单","basis":"","phase":"运行期","code":"除零""#),
        "负向相与码：{ml}"
    );

    // ④ 分片：1/3..3/3 并集＝全量（6 题）、两两互斥、计划行仍 1..6、自检不红、退出 0
    let shard_map = |fixture: &std::path::Path, n: usize, total: usize| -> BTreeMap<String, usize> {
        let mut map = BTreeMap::new();
        for m in 1..=n {
            let tag = format!("{m}/{n}");
            let o = run(&[
                "示例/一致.tsnow",
                "--题集",
                fixture.to_str().unwrap(),
                "--起",
                &tag,
                "--被测",
                bin,
                "--留痕",
                trace_s,
            ]);
            let s = out(&o);
            assert!(o.status.success(), "分片 {tag} 应退出 0：{s} {}", err(&o));
            assert!(!err(&o).contains("自检失败"), "分片 {tag} 自检：{}", err(&o));
            assert!(
                s.starts_with(&format!("TAP version 14\n1..{total}\n")),
                "分片 {tag} 计划行：{s}"
            );
            let skip_mark = format!(" # SKIP 分片 {tag}");
            let mut hits = 0usize;
            for line in s.lines() {
                if !(line.starts_with("ok ") || line.starts_with("not ok ")) {
                    continue;
                }
                let id = line
                    .split(" - ")
                    .nth(1)
                    .and_then(|r| r.split(' ').next())
                    .expect("TAP 行须含题号")
                    .to_string();
                if line.ends_with(&skip_mark) {
                    continue;
                }
                hits += 1;
                assert!(
                    !map.contains_key(&id),
                    "题 {id} 落在多个桶（{tag} 与 {}）",
                    map[&id]
                );
                map.insert(id, m);
            }
            let total_skip = s.matches(&skip_mark).count();
            assert_eq!(hits + total_skip, total, "分片 {tag} 每行非跑即跳：{s}");
        }
        map
    };
    let map6 = shard_map(&f6, 3, 6);
    assert_eq!(map6.len(), 6, "三桶并集须覆盖全量 6 题：{map6:?}");
    let map7 = shard_map(&f7, 3, 7);
    for (id, bucket) in &map6 {
        assert_eq!(map7.get(id), Some(bucket), "增题后旧题 {id} 的桶不得漂移");
    }

    // ⑤ m=n=1 与缺省逐字同（默认不启用分片跳过）
    let plain = run(&[
        "示例/一致.tsnow",
        "--题集",
        f6.to_str().unwrap(),
        "--被测",
        bin,
        "--留痕",
        trace_s,
    ]);
    let one = run(&[
        "示例/一致.tsnow",
        "--题集",
        f6.to_str().unwrap(),
        "--起",
        "1/1",
        "--被测",
        bin,
        "--留痕",
        trace_s,
    ]);
    assert_eq!(out(&plain), out(&one), "--起 1/1 应与缺省逐字同");
    assert!(plain.status.success(), "缺省夹具应全过：{}", err(&plain));

    // ⑥ JSON：shard 与 manifest 字段；分片跳为 status=skip＋detail「分片 m/n」；三形自检仍绿
    let j1 = out(&run(&[
        "示例/一致.tsnow",
        "--题集",
        f6.to_str().unwrap(),
        "--起",
        "1/2",
        "--格式",
        "json",
        "--被测",
        bin,
        "--留痕",
        trace_s,
    ]));
    assert!(j1.contains(r#""shard":"1/2""#), "JSON shard：{j1}");
    assert!(j1.contains(r#""version":"一致 1.8""#), "JSON 版本：{j1}");
    assert!(j1.contains(&format!(r#""manifest":"{}""#, digest_of(&mf6))), "JSON manifest 摘要：{j1}");
    assert!(j1.contains(r#""status":"skip""#) && j1.contains(r#""detail":"分片 1/2""#), "分片跳态：{j1}");
    let skipped = j1.matches(r#""detail":"分片 1/2""#).count();
    let passed = j1.matches(r#""status":"pass","kind""#).count();
    assert_eq!(passed + skipped, 6, "JSON 分片计数：{j1}");
    // 1/2 与 2/2 的通过集互斥且并集＝全量（分片 JSON 可被 CI 矩阵汇总）
    let pass_ids = |s: &str| -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for seg in s.split("{\"id\":\"").skip(1) {
            let id: String = seg.chars().take_while(|c| *c != '"').collect();
            if seg.contains(r#""status":"pass","kind""#) {
                set.insert(id);
            }
        }
        set
    };
    let j2 = out(&run(&[
        "示例/一致.tsnow",
        "--题集",
        f6.to_str().unwrap(),
        "--起",
        "2/2",
        "--格式",
        "json",
        "--被测",
        bin,
        "--留痕",
        trace_s,
    ]));
    assert!(j2.contains(r#""shard":"2/2""#), "JSON 2/2 shard：{j2}");
    let p1 = pass_ids(&j1);
    let p2 = pass_ids(&j2);
    assert_eq!(p1.len(), passed, "JSON 通过集与计数一致：{j1}");
    assert_eq!(skipped, 6 - p1.len(), "JSON 分片跳过数＝总数−本桶数");
    assert!(p1.is_disjoint(&p2), "1/2 与 2/2 通过集须互斥：{p1:?} {p2:?}");
    let u: BTreeSet<String> = p1.union(&p2).cloned().collect();
    assert_eq!(u.len(), 6, "1/2∪2/2 须＝全量 6 题：{u:?}");
    let jd = out(&run(&[
        "示例/一致.tsnow",
        "--题集",
        f6.to_str().unwrap(),
        "--格式",
        "json",
        "--被测",
        bin,
        "--留痕",
        trace_s,
    ]));
    assert!(jd.contains(r#""shard":"1/1""#), "缺省 JSON shard 1/1：{jd}");
    assert!(!jd.contains("分片 1/1"), "缺省不得出分片跳理由：{jd}");

    // ⑦ 非法 --起：越界／非数字／缺斜杠／多斜杠／缺值 皆显式 Invalid＋非零出口
    for bad in ["0/2", "3/2", "1/0", "1/", "/2", "a/b", "1", "1/2/3", "1/ 2"] {
        let o = run(&["示例/一致.tsnow", "--起", bad]);
        assert!(!o.status.success(), "--起 {bad} 应失败");
        assert!(
            err(&o).contains("一致 无效：--起 需要 m/n（1≤m≤n）"),
            "--起 {bad} 文案：{}",
            err(&o)
        );
    }
    let miss = run(&["示例/一致.tsnow", "--起"]);
    assert!(!miss.status.success(), "--起 缺值应失败");
    assert!(
        err(&miss).contains("一致 无效：--起 需要 m/n（1≤m≤n）"),
        "--起 缺值文案：{}",
        err(&miss)
    );

    // ⑧ 分片下自检恒激活仍闭合（JUnit skipped 计数＝跳总和）
    let x1 = out(&run(&[
        "示例/一致.tsnow",
        "--题集",
        f6.to_str().unwrap(),
        "--起",
        "2/3",
        "--格式",
        "junit",
        "--被测",
        bin,
        "--留痕",
        trace_s,
    ]));
    assert!(x1.contains(r#"tests="6""#), "JUnit 计划数：{x1}");
    assert!(x1.contains(r#"<property name="runner" value="一致 1.8"#), "JUnit runner：{x1}");
    let junit_skip = x1.matches(r#"<skipped type="tansnow.skip""#).count();
    assert_eq!(junit_skip, 6 - map6.values().filter(|&&b| b == 2).count(), "JUnit 分片跳过数：{x1}");

    // ⑨ 并集覆盖检查（显式）：三桶题号集合
    let set: BTreeSet<&String> = map6.keys().collect();
    assert_eq!(set.len(), 6, "并集题号数");
    let _ = &seven;
    eprintln!("Q2a 一致 v1.3：--清单（211 题七层计数＋摘要）／--起 m/n 稳定哈希分片并集＝全量、增删题不挪桶、非法文案、JSON shard/manifest、三形自检绿");
}

/// D 弧 P3 续作（2026-12-16 之二十）：LSP 诊断扩展字段按客户端能力协商 +
/// `接住`/`catch` 捕获绑定纳入 unused-binding 精确跨度。
/// CLI：接住 (捕获, 码) 中未用的 码 定位到 4:13-4:14、建议 _码；英文 catch 形态同；
/// LSP：未声明 publishDiagnostics 能力→不发 tags/relatedInformation；声明后→
/// 四条 lint 带 tags:[1]，unreachable-code 带 relatedInformation 指向终止语句（零宽），
/// quickfix 覆盖捕获绑定（newText _码）。
#[test]
fn p3_related_info_tags_and_catch_unused() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/diag-p3b");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let src = "函数 外(未用参) {\n  尝试 {\n    错：【坏】\n  } 接住 (捕获, 码) {\n    文本：捕获\n  }\n  名 孤 = 1\n  结果 2\n  文本：【不可达】\n}\n文本：外(1)\n";
    let p = dir.join("catch.tsnow");
    std::fs::write(&p, src).unwrap();
    let ps = p.to_string_lossy().to_string();
    let jo = run(&["--check", "--诊断=json", &ps]);
    assert_eq!(jo.status.code(), Some(0), "警告应 exit 0：{}", String::from_utf8_lossy(&jo.stderr));
    let err_s = String::from_utf8_lossy(&jo.stderr).to_string();
    let lines: Vec<&str> = err_s.lines().collect();
    assert_eq!(lines.len(), 4, "应四条诊断：{lines:?}");
    assert!(
        lines[1].contains("\"code\":\"unused-binding\"")
            && lines[1].contains("\"message\":\"未使用的捕获变量「码」\"")
            && lines[1].contains("\"span\":{\"line\":4,\"col\":13,\"end_line\":4,\"end_col\":14}")
            && lines[1].contains("\"suggestion\":{\"replacement\":\"_码\",\"applicability\":\"machine-applicable\",\"span\":{\"line\":4,\"col\":13,\"end_line\":4,\"end_col\":14}}"),
        "捕获绑定 unused-binding 行不符：{}",
        lines[1]
    );
    assert!(
        lines[2].contains("\"message\":\"未使用的局部变量「孤」\"")
            && lines[2].contains("\"span\":{\"line\":7,\"col\":5,\"end_line\":7,\"end_col\":6}"),
        "局部变量行不符：{}",
        lines[2]
    );
    assert!(
        lines[3].contains("\"span\":{\"line\":9,\"col\":3,\"end_line\":null,\"end_col\":null}")
            && lines[3].contains("\"notes\":[{\"line\":8,\"col\":3,\"message\":\"控制流在此语句已结束\"}]"),
        "unreachable 行不符：{}",
        lines[3]
    );
    let h = run(&["--check", &ps]);
    let he = String::from_utf8_lossy(&h.stderr).to_string();
    assert!(he.contains("未使用的捕获变量「码」") && he.contains("建议改为「_码」"), "{he}");

    // 英文 catch 形态：未使用第二捕获名 码2 定位到 2:27-2:29
    let en = "函数 英(x) {\n  尝试 { 错：【x】 } catch (错e, 码2) {\n    文本：错e\n  }\n  结果 x\n}\n文本：英(1)\n";
    let pe = dir.join("catch-en.tsnow");
    std::fs::write(&pe, en).unwrap();
    let joe = run(&["--check", "--诊断=json", &pe.to_string_lossy()]);
    let erre = String::from_utf8_lossy(&joe.stderr).to_string();
    let le: Vec<&str> = erre.lines().collect();
    assert_eq!(le.len(), 1, "英文形态应只一条：{le:?}");
    assert!(
        le[0].contains("\"message\":\"未使用的捕获变量「码2」\"")
            && le[0].contains("\"span\":{\"line\":2,\"col\":27,\"end_line\":2,\"end_col\":29}")
            && le[0].contains("\"replacement\":\"_码2\""),
        "英文 catch 定位不符：{}",
        le[0]
    );

    // 嵌套同名捕获：内层 码 已用、外层 码 未用——跨度须指外层 catch（第 4 行），
    // 不再命中文本扫描遇到的第一个「接住 (e, 码)」（内层第 3 行）。
    let nest = "函数 嵌() {\n  尝试 {\n    尝试 { 错：【内】 } 接住 (e, 码) { 文本：e + 码 }\n  } 接住 (e2, 码) {\n    文本：e2\n  }\n}\n文本：嵌()\n";
    let pn = dir.join("catch-nest.tsnow");
    std::fs::write(&pn, nest).unwrap();
    let jon = run(&["--check", "--诊断=json", &pn.to_string_lossy()]);
    let errn = String::from_utf8_lossy(&jon.stderr).to_string();
    let ln: Vec<&str> = errn.lines().collect();
    assert_eq!(ln.len(), 1, "嵌套同名应只报外层 码：{ln:?}");
    assert!(
        ln[0].contains("\"message\":\"未使用的捕获变量「码」\"")
            && ln[0].contains("\"span\":{\"line\":4,\"col\":13,\"end_line\":4,\"end_col\":14}"),
        "嵌套外层捕获跨度不符：{}",
        ln[0]
    );
    // 壳内假 `接住 (e, 码)` 不得被当真实 catch（结构扫描跳壳）
    let decoy = "函数 诱() {\n  尝试 {\n    文本：【接住 (e, 码)】\n    错：【x】\n  } 接住 (e, 码) {\n    文本：e\n  }\n}\n文本：诱()\n";
    let pd = dir.join("catch-decoy.tsnow");
    std::fs::write(&pd, decoy).unwrap();
    let jod = run(&["--check", "--诊断=json", &pd.to_string_lossy()]);
    let errd = String::from_utf8_lossy(&jod.stderr).to_string();
    let ldd: Vec<&str> = errd.lines().collect();
    assert_eq!(ldd.len(), 1, "壳内假 catch 不应影响定位：{ldd:?}");
    assert!(
        ldd[0].contains("\"message\":\"未使用的捕获变量「码」\"")
            && ldd[0].contains("\"span\":{\"line\":5,\"col\":12,\"end_line\":5,\"end_col\":13}"),
        "壳内假 catch 诱导致跨度不符：{}",
        ldd[0]
    );

    // LSP 端到端：能力协商双面
    let uri = "file:///tmp/diag-p3b.tsnow";
    let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let open = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        tansnow::lsp::json::write_str(uri),
        tansnow::lsp::json::write_str(src)
    );
    let action = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"textDocument/codeAction\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":0,\"character\":0}}}},\"context\":{{\"diagnostics\":[]}}}}}}",
        tansnow::lsp::json::write_str(uri)
    );
    let session = |caps: &str| -> String {
        let init = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"capabilities\":{}}}}}",
            caps
        );
        let wire = [
            f(&init),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            f(&open),
            f(&action),
            f("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"shutdown\",\"params\":null}"),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut out: Vec<u8> = vec![];
        let code = tansnow::lsp::serve(std::io::Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0, "LSP 会话应正常退出");
        String::from_utf8(out).expect("LSP 输出须 UTF-8")
    };
    let plain = session("{\"general\":{\"positionEncodings\":[\"utf-8\"]}}");
    assert!(plain.contains("\"newText\":\"_码\""), "quickfix 应覆盖捕获绑定：{plain}");
    assert!(!plain.contains("\"tags\""), "未声明 tagSupport 不得发 tags：{plain}");
    assert!(!plain.contains("\"relatedInformation\""), "未声明 relatedInformation 不得发该字段：{plain}");
    let caps = "{\"general\":{\"positionEncodings\":[\"utf-8\"]},\"textDocument\":{\"publishDiagnostics\":{\"relatedInformation\":true,\"tagSupport\":{\"valueSet\":[1,2]}}}}";
    let full = session(caps);
    assert_eq!(full.matches("\"tags\":[1]").count(), 4, "四条 lint 均带 Unnecessary 标签：{full}");
    assert!(
        full.contains("\"relatedInformation\":[{\"location\":{\"uri\":\"file:///tmp/diag-p3b.tsnow\",\"range\":{\"start\":{\"line\":7,\"character\":2},\"end\":{\"line\":7,\"character\":2}}},\"message\":\"控制流在此语句已结束\"}]"),
        "relatedInformation 定位/消息不符：{full}"
    );
    assert!(
        full.contains("\"range\":{\"start\":{\"line\":3,\"character\":20},\"end\":{\"line\":3,\"character\":23}}"),
        "捕获绑定 quickfix 范围不符：{full}"
    );
}

/// D 弧 P3 续作（2026-12-16 之二十一）：unused 分析升级为词法作用域敏感——
/// 遮蔽（内层同名只遮蔽后续引用、外层不再被顺带救活）、声明点生效
/// （`名 x = x + 1` 右值归外层）、循环体／捕获体独立子域、闭包捕获外层后置变量、
/// 默认参数读前参、块级提升函数占位、只写不算使用（`x = e` 不救活 x）。
#[test]
fn p3_scope_aware_unused() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint-p3c");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let check_json = |name: &str, src: &str| -> Vec<String> {
        let p = dir.join(name);
        std::fs::write(&p, src).unwrap();
        let ps = p.to_string_lossy().to_string();
        let o = run(&["--check", "--诊断=json", &ps]);
        assert_eq!(o.status.code(), Some(0), "警告应 exit 0：{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stderr).lines().map(|s| s.to_string()).collect()
    };

    // ① 遮蔽与声明点：影 外层参被内层遮蔽→报外层参；暗 内层声明未读→报内层；
    //    初 右值读外层参→内外都算已用（零告警）。
    let a = "\
函数 影(x) {
  如果 真 {
    名 x = 1
    文本：x
  }
}
函数 暗(y) {
  如果 真 {
    名 y = 2
  }
  结果 y
}
函数 初(x) {
  如果 真 {
    名 x = x + 1
    文本：x
  }
}
文本：影(1)
文本：暗(2)
文本：初(3)
";
    let la = check_json("shadow.tsnow", a);
    assert_eq!(la.len(), 2, "遮蔽例应恰两条：{la:?}");
    assert!(
        la[0].contains("\"code\":\"unused-param\"")
            && la[0].contains("\"message\":\"未使用的参数「x」\"")
            && la[0].contains("\"span\":{\"line\":1,\"col\":6,\"end_line\":1,\"end_col\":7}"),
        "影 外层参数应报未使用：{}",
        la[0]
    );
    assert!(
        la[1].contains("\"code\":\"unused-binding\"")
            && la[1].contains("\"message\":\"未使用的局部变量「y」\"")
            && la[1].contains("\"span\":{\"line\":9,\"col\":7,\"end_line\":9,\"end_col\":8}"),
        "暗 内层遮蔽声明应报未使用：{}",
        la[1]
    );

    // ② 循环体／只写不算使用／写参不算使用；闭包捕获循环变量算已用。
    let b = "\
函数 环(n) {
  循环 i 从 1 到 n {
    文本：n
  }
}
函数 闭环(xs) {
  循环 v 于 xs {
    名 f = 函数() { 结果 v }
    文本：f()
  }
}
函数 只写() {
  名 x = 1
  x = 2
  结果 0
}
函数 写参(p) {
  p = 1
  结果 0
}
文本：环(3)
";
    let lb = check_json("loops.tsnow", b);
    assert_eq!(lb.len(), 3, "循环/只写例应恰三条：{lb:?}");
    assert!(
        lb[0].contains("\"message\":\"未使用的局部变量「i」\"")
            && lb[0].contains("\"span\":{\"line\":2,\"col\":6,\"end_line\":2,\"end_col\":7}"),
        "循环变量 i 应报未使用：{}",
        lb[0]
    );
    assert!(
        lb[1].contains("\"code\":\"unused-binding\"")
            && lb[1].contains("\"message\":\"未使用的局部变量「x」\"")
            && lb[1].contains("\"span\":{\"line\":13,\"col\":5,\"end_line\":13,\"end_col\":6}"),
        "只写变量 x 应报未使用：{}",
        lb[1]
    );
    assert!(
        lb[2].contains("\"code\":\"unused-param\"")
            && lb[2].contains("\"message\":\"未使用的参数「p」\"")
            && lb[2].contains("\"span\":{\"line\":17,\"col\":7,\"end_line\":17,\"end_col\":8}"),
        "只写参数 p 应报未使用：{}",
        lb[2]
    );

    // ③ 闭包捕获后置外层变量、默认参数读前参→不报；块级提升函数占位同名引用
    //    →外层参 f 不再被 `f()` 误救活，报未使用参数。
    let c = "\
函数 捕获() {
  名 f = 函数() { 结果 晚 }
  名 晚 = 7
  结果 f()
}
函数 默(a, b = a) {
  结果 b
}
函数 名撞(f) {
  如果 真 {
    文本：f()
    函数 f() { 结果 1 }
  }
}
文本：捕获()
";
    let lc = check_json("closure.tsnow", c);
    assert_eq!(lc.len(), 1, "闭包/默认/提升例应恰一条：{lc:?}");
    assert!(
        lc[0].contains("\"code\":\"unused-param\"")
            && lc[0].contains("\"message\":\"未使用的参数「f」\"")
            && lc[0].contains("\"span\":{\"line\":9,\"col\":7,\"end_line\":9,\"end_col\":8}"),
        "名撞 参数 f 应报未使用：{}",
        lc[0]
    );
    // ④ 默认参数只看前参：后参未绑定不得被缺省式「顺带」标为已用（旧实现先声明全参）。
    let d = "\
函数 默后(a = b, b = 2) {
  结果 a
}
函数 默后2(a = b2, b2 = 2) {
  结果 a
}
文本：默后()
文本：默后2()
";
    let ld = check_json("default_scope.tsnow", d);
    assert_eq!(ld.len(), 2, "默认参数后参不可见应恰报两个未用参数：{ld:?}");
    assert!(
        ld[0].contains("\"message\":\"未使用的参数「b」\"")
            && ld[0].contains("\"span\":{\"line\":1,\"col\":14,\"end_line\":1,\"end_col\":15}"),
        "默后 后参 b 应报未使用：{}",
        ld[0]
    );
    assert!(
        ld[1].contains("\"message\":\"未使用的参数「b2」\"")
            && ld[1].contains("\"span\":{\"line\":4,\"col\":16,\"end_line\":4,\"end_col\":18}"),
        "默后2 后参 b2 应报未使用：{}",
        ld[1]
    );
}

/// D 弧 P3 续作（2026-12-16 之二十二）：LSP `textDocument/inlayHint` 参数名内联提示。
/// 仅 >1 形参调用、同名实参剪枝、默认参数单实参提示、内置多参、嵌套调用、
/// 壳字面量不误报、壳槽内可报、注释不误报、range 裁剪、utf-8/utf-16 列换算、
/// 能力协商声明 `inlayHintProvider:true`。
#[test]
fn p3_inlay_hints_params() {
    use tansnow::lsp::json::{self, Json};
    let src = "\
函数 面积(长, 宽) {
  结果 长 * 宽
}
函数 画(色, 宽 = 10) {
  结果 0
}
函数 单(值) {
  结果 值
}
函数 外(甲, 乙) {
  结果 甲 + 乙
}
名 长 = 2
名 宽 = 3
文本：面积(4, 5)
文本：面积(长, 宽)
文本：画(【红】)
文本：单(1)
文本：外(外(1, 2), 3)
文本：【面积(1, 2)】
文本：【{面积(6, 7)}】
注释：面积(8, 9)
文本：段(【甲乙丙】, 1, 2)
";
    let uri = "file:///tmp/inlay-p3d.tsnow";
    let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let session = |enc: &str, id: i64, start_line: i64, start_ch: i64, end_line: i64, end_ch: i64| {
        let init = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"capabilities\":{{\"general\":{{\"positionEncodings\":[\"{}\"]}}}}}}}}",
            enc
        );
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
            json::write_str(uri),
            json::write_str(src)
        );
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"textDocument/inlayHint\",\"params\":{{\"textDocument\":{{\"uri\":{}}},\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}}}}}",
            id,
            json::write_str(uri),
            start_line,
            start_ch,
            end_line,
            end_ch
        );
        let wire = [
            f(&init),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            f(&open),
            f(&req),
            f("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut out: Vec<u8> = vec![];
        let code = tansnow::lsp::serve(std::io::Cursor::new(wire.into_bytes()), &mut out);
        assert_eq!(code, 0, "LSP 会话应正常退出");
        let raw = String::from_utf8(out).expect("LSP 输出须 UTF-8");
        // 拆 Content-Length 帧并解析
        let mut msgs = vec![];
        let mut rest = raw.as_str();
        while let Some(pos) = rest.find("Content-Length: ") {
            let after = &rest[pos + 16..];
            let sep = after.find("\r\n\r\n").expect("缺头体分隔");
            let n: usize = after[..sep].trim().parse().expect("长度须为十进制");
            let body = &after[sep + 4..sep + 4 + n];
            let parsed = json::parse(body);
            assert!(matches!(parsed, Json::Obj(_)), "LSP 帧须为 JSON 对象：{body}");
            msgs.push(parsed);
            rest = &after[sep + 4 + n..];
        }
        let init_res = msgs
            .iter()
            .find(|m| m.get("id").and_then(json::as_i64) == Some(1))
            .expect("缺 initialize 响应");
        assert_eq!(
            init_res
                .get("result")
                .and_then(|r| r.get("capabilities"))
                .and_then(|c| c.get("inlayHintProvider")),
            Some(&Json::Bool(true)),
            "initialize 应声明 inlayHintProvider:true"
        );
        let resp = msgs
            .iter()
            .find(|m| m.get("id").and_then(json::as_i64) == Some(id))
            .expect("缺 inlayHint 响应");
        let arr = match resp.get("result") {
            Some(Json::Arr(a)) => a,
            other => panic!("inlayHint result 应为数组：{other:?}"),
        };
        let mut rows = vec![];
        for it in arr {
            let pos = it.get("position").expect("缺 position");
            let line = pos.get("line").and_then(json::as_i64).expect("缺 line");
            let ch = pos.get("character").and_then(json::as_i64).expect("缺 character");
            let label = it.get("label").and_then(json::as_str).expect("缺 label");
            let kind = it.get("kind").and_then(json::as_i64).expect("缺 kind");
            let padding = matches!(it.get("paddingRight"), Some(Json::Bool(true)));
            let tooltip = it.get("tooltip").and_then(json::as_str).expect("缺 tooltip");
            rows.push((line, ch, label.to_string(), kind, padding, tooltip.to_string()));
        }
        rows
    };
    let mk = |line: i64, ch: i64, label: &str, tip: &str| {
        (line, ch, label.to_string(), 2i64, true, tip.to_string())
    };

    // utf-8：全文
    let u8_rows = session("utf-8", 3, 0, 0, 23, 0);
    let expect8 = vec![
        mk(14, 16, "长:", "面积(长, 宽)"),
        mk(14, 19, "宽:", "面积(长, 宽)"),
        mk(16, 13, "色:", "画(色, 宽 = 10)"),
        mk(18, 13, "甲:", "外(甲, 乙)"),
        mk(18, 17, "甲:", "外(甲, 乙)"),
        mk(18, 20, "乙:", "外(甲, 乙)"),
        mk(18, 24, "乙:", "外(甲, 乙)"),
        mk(20, 20, "长:", "面积(长, 宽)"),
        mk(20, 23, "宽:", "面积(长, 宽)"),
        mk(22, 13, "串:", "段(串, 起, 止)"),
        mk(22, 30, "起:", "段(串, 起, 止)"),
        mk(22, 33, "止:", "段(串, 起, 止)"),
    ];
    assert_eq!(u8_rows, expect8, "utf-8 参数名提示不符");

    // utf-16：同文档列改为 UTF-16 码元（BMP 字符即字符列）
    let u16_rows = session("utf-16", 4, 0, 0, 23, 0);
    let expect16 = vec![
        mk(14, 6, "长:", "面积(长, 宽)"),
        mk(14, 9, "宽:", "面积(长, 宽)"),
        mk(16, 5, "色:", "画(色, 宽 = 10)"),
        mk(18, 5, "甲:", "外(甲, 乙)"),
        mk(18, 7, "甲:", "外(甲, 乙)"),
        mk(18, 10, "乙:", "外(甲, 乙)"),
        mk(18, 14, "乙:", "外(甲, 乙)"),
        mk(20, 8, "长:", "面积(长, 宽)"),
        mk(20, 11, "宽:", "面积(长, 宽)"),
        mk(22, 5, "串:", "段(串, 起, 止)"),
        mk(22, 12, "起:", "段(串, 起, 止)"),
        mk(22, 15, "止:", "段(串, 起, 止)"),
    ];
    assert_eq!(u16_rows, expect16, "utf-16 参数名提示不符");

    // range 裁剪：仅第 14 行 → 只剩该行两条；注释/壳字面量/单参/同名实参均无提示
    let cropped = session("utf-16", 5, 14, 0, 14, 11);
    assert_eq!(
        cropped,
        vec![
            mk(14, 6, "长:", "面积(长, 宽)"),
            mk(14, 9, "宽:", "面积(长, 宽)"),
        ],
        "range 裁剪后应仅本行两条"
    );
}

/// D 弧 P3 续作第 5 批（2026-12-16 之二十三）：直降面值匹配告警 W1–W3 汇流——
/// 三个稳定码进 `--check --诊断=json`、人读 `--check`、`--严`、LSP publishDiagnostics；
/// 与 `库/匹配._臂警` 对拍 W1 未交值／W2 跳出穿臂／W3 保留前缀，正例不误报。
#[test]
fn p3_value_match_warnings_flow() {
    use std::process::Command;
    use tansnow::lsp::json::{self, Json};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let src = "\
函数 未值(v) {
  名 r = 匹配 (v) {
    0 则 { 文本：【零】 }
    否则 { 文本：【他】 }
  }
  结果 r
}
函数 穿臂(v) {
  循环 i 从 0 到 3 {
    文本：i
    名 r = 匹配 (v) {
      否则 { 跳出 }
    }
    文本：r
  }
  结果 0
}
函数 环内(v) {
  名 r = 匹配 (v) {
    否则 {
      循环 i 从 0 到 1 { 文本：i }
      结果 1
    }
  }
  结果 r
}
函数 末错(v) {
  名 r = 匹配 (v) {
    否则 { 错：【不交值】 }
  }
  结果 r
}
函数 前缀(v) {
  名 _匹配1 = 9
  名 _匹配甲 = 1
  名 r = 匹配 (v) {
    否则 { 结果 _匹配1 + _匹配甲 }
  }
  结果 r
}
函数 语匹(v) {
  名 _视2 = 1
  匹配 (v) {
    否则 { 文本：_视2 }
  }
}
文本：未值(1)
文本：穿臂(1)
文本：环内(1)
文本：末错(1)
文本：前缀(1)
文本：语匹(1)
";
    let dir = root.join("build/vm-sandbox/p3-wmatch");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("告警.tsnow");
    std::fs::write(&path, src).unwrap();
    let p = path.to_string_lossy().to_string();

    // ① --诊断=json：恰六条 value-match-* 告警，行号与库 W1/W2/W3 对齐
    let j = run(&["--check", "--诊断=json", &p]);
    assert_eq!(j.status.code(), Some(0), "warning 默认不改出口：{}", err(&j));
    let mut got: Vec<(String, i64)> = vec![];
    for line in err(&j).lines() {
        if !line.starts_with("{\"kind\":\"diagnostic\"") {
            continue;
        }
        let v = json::parse(line);
        let code = v.get("code").and_then(json::as_str).unwrap_or("");
        if !code.starts_with("value-match-") {
            continue;
        }
        let ln = v
            .get("span")
            .and_then(|s| s.get("line"))
            .and_then(json::as_i64)
            .unwrap();
        assert_eq!(v.get("level").and_then(json::as_str), Some("warning"));
        assert!(v.get("suggestion").is_none() || matches!(v.get("suggestion"), Some(Json::Null)));
        got.push((code.to_string(), ln));
    }
    got.sort();
    let mut want = vec![
        ("value-match-no-result".to_string(), 3i64),
        ("value-match-no-result".to_string(), 4i64),
        ("value-match-no-result".to_string(), 12i64),
        ("value-match-jump".to_string(), 12i64),
        ("value-match-reserved-prefix".to_string(), 37i64),
        ("value-match-reserved-prefix".to_string(), 44i64),
    ];
    want.sort();
    assert_eq!(got, want, "W1–W3 码与行号不符");

    // ② 人读 --check：警告可读、默认出口 0；--严 改 exit 1
    let h = run(&["--check", &p]);
    assert_eq!(h.status.code(), Some(0), "人读 warning 出口应 0");
    let he = err(&h);
    for needle in [
        "警告：值匹配臂未交值（无 结果／错）",
        "警告：值匹配臂内 跳出 将穿出（未被循环包裹）",
        "警告：标识符 _匹配1 占用脱糖保留前缀",
        "警告：标识符 _视2 占用脱糖保留前缀",
    ] {
        assert!(he.contains(needle), "人读诊断缺 {needle}：{he}");
    }
    let s = run(&["--check", "--严", &p]);
    assert_eq!(s.status.code(), Some(1), "--严 应让告警 exit 1");

    // ③ 与 库/匹配._臂警 对拍（脱糖 --检查 走库侧 W1/W2/W3）
    let d = run(&["示例/脱糖.tsnow", "--检查", &p]);
    assert!(!d.status.success(), "源应判需脱糖");
    let de = err(&d);
    for needle in [
        "第 3 行：值匹配臂未交值",
        "第 4 行：值匹配臂未交值",
        "第 12 行：值匹配臂内 跳出 将穿出",
        "第 37 行：标识符 _匹配1 占用脱糖保留前缀",
        "第 44 行：标识符 _视2 占用脱糖保留前缀",
    ] {
        assert!(de.contains(needle), "库侧告警缺 {needle}：{de}");
    }
    assert!(!de.contains("第 29 行：值匹配臂未交值"), "末句 错： 应豁免 W1");
    assert!(!de.contains("第 21 行"), "臂内循环不得报 W2");

    // ④ LSP publishDiagnostics 同源带新码（severity 2，无 suggestion）——
    // 经真 CLI `--lsp` 启动（main 会开直降；纯库 serve 默认直降关，夹具不达直降面）
    let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let lsp_src = "函数 f(v) {\n  名 r = 匹配 (v) {\n    否则 { 文本：【x】 }\n  }\n  结果 r\n}\n文本：f(1)\n";
    let uri = "file:///tmp/p3-wmatch.tsnow";
    let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}";
    let open = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        json::write_str(uri),
        json::write_str(lsp_src)
    );
    let wire = [
        f(init),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
        f(&open),
        f("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
    ]
    .concat();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("启动 --lsp 失败");
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(wire.as_bytes())
            .unwrap();
    }
    let lsp_out = child.wait_with_output().expect("等待 --lsp 退出失败");
    assert_eq!(lsp_out.status.code(), Some(0), "LSP 会话应正常退出：{}", String::from_utf8_lossy(&lsp_out.stderr));
    let raw = String::from_utf8_lossy(&lsp_out.stdout).to_string();
    assert!(raw.contains("\"code\":\"value-match-no-result\""), "LSP 缺 W1 诊断：{raw}");
    assert!(raw.contains("\"severity\":2"), "LSP 告警 severity 应为 2");
    assert!(!raw.contains("\"code\":\"value-match-jump\""), "该 LSP 夹具无 W2");
    let _ = out(&j);
}

/// Q2b 首批（2026-12-16 之二十四，零换种）：宿主对账一致性夹具——读同一《梦码题集》
/// `- 宿主：q2b_host_consistency` 元数据，落多文件夹具，捕获 CLI `--诊断=json` 与
/// 运行期 stderr，核数据面（code／message／line），剥 caret／调用栈呈现面。
/// 取经：Rust compiletest UI（源内注解单源＋stderr 规范化）／LLVM lit（未支持标跳必带因）。
/// 覆盖 U03/U05/U06 词法（中英 6 例）＋U09 运行期（中英 2 例）；一致 v1.4 四题标
/// `# SKIP 宿主对账：q2b_host_consistency`、U 章待办 0，清单 phase 回填＋host 字段；
/// v1.5：题面 4 个 `- 宿主：` 名均有 `fn <名>(` 锚、X03／X05／X11 宿主跳且 X 章待办 0。
#[test]
fn q2b_host_consistency() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::process::Command;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_tansnow");
    let md = std::fs::read_to_string(root.join("梦码题集.md")).expect("题集在册");
    let all: Vec<&str> = md.lines().collect();

    fn split_line_suffix(s: &str) -> (&str, Option<usize>) {
        if s.ends_with(" 行）") {
            if let Some(pos) = s.rfind("（第 ") {
                let num = &s[pos + "（第 ".len()..s.len() - " 行）".len()];
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    return (&s[..pos], num.parse().ok());
                }
            }
        }
        (s, None)
    }

    // 切节：`### ID 名` 到下一 `### `
    let mut sections: Vec<(String, Vec<&str>)> = vec![];
    let mut cur: Option<(String, Vec<&str>)> = None;
    for &line in &all {
        if let Some(rest) = line.strip_prefix("### ") {
            if let Some(prev) = cur.take() {
                sections.push(prev);
            }
            let id = rest.split_whitespace().next().unwrap_or("").to_string();
            cur = Some((id, vec![]));
        } else if let Some((_, body)) = cur.as_mut() {
            body.push(line);
        }
    }
    if let Some(prev) = cur.take() {
        sections.push(prev);
    }

    let base = root.join("build/vm-sandbox/q2b_host");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    // v1.5：题面全部 `- 宿主：` 名须有对应 `fn <名>(` 回归锚；当前 4 个专项
    let mut owners: BTreeSet<String> = BTreeSet::new();
    for line in &all {
        if let Some(v) = line.trim_start().strip_prefix("- 宿主：") {
            let v = v.trim();
            assert!(!v.is_empty(), "题面出现空宿主名");
            owners.insert(v.to_string());
        }
    }
    fn collect_rs(dir: &std::path::Path, out: &mut String) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                collect_rs(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push_str(&std::fs::read_to_string(&p).unwrap());
                out.push('\n');
            }
        }
    }
    let mut test_blob = String::new();
    collect_rs(&root.join("tests"), &mut test_blob);
    for o in &owners {
        assert!(
            test_blob.contains(&format!("fn {o}(")),
            "题面宿主名「{o}」缺对应 fn {o}( 回归锚"
        );
    }
    for o in [
        "q2b_host_consistency",
        "x03_confusable",
        "d329_invisible_char_policy",
        "x11_defense_messages_exact",
    ] {
        assert!(owners.contains(o), "题面宿主题缺专项 {o}：{owners:?}");
    }
    assert_eq!(owners.len(), 4, "不同宿主专项应为 4 个：{owners:?}");

    let mut host_qids: BTreeSet<String> = BTreeSet::new();
    let mut total_cases = 0usize;
    let mut english_cases = 0usize;
    for (qid, body) in &sections {
        let is_host = body
            .iter()
            .any(|l| l.trim_start().starts_with("- 宿主：") && l.contains("q2b_host_consistency"));
        if !is_host {
            continue;
        }
        host_qids.insert(qid.clone());
        let mut fixtures: BTreeMap<String, String> = BTreeMap::new();
        let mut checks: Vec<(String, String, String)> = vec![]; // (main, kind, msg)
        let mut j = 0usize;
        while j < body.len() {
            let t = body[j].trim();
            if let Some(name) = t.strip_prefix("```tsnow 文件=") {
                let name = name.trim().to_string();
                let mut content = String::new();
                j += 1;
                while j < body.len() && body[j].trim() != "```" {
                    content.push_str(body[j]);
                    content.push('\n');
                    j += 1;
                }
                assert!(!name.is_empty(), "{qid} 夹具名空");
                fixtures.insert(name, content);
            } else if t.starts_with("```对账") {
                let mut main = "主.tsnow".to_string();
                let mut kind = String::new();
                let mut msg = String::new();
                j += 1;
                while j < body.len() && body[j].trim() != "```" {
                    let b = body[j].trim();
                    if let Some(v) = b.strip_prefix("编译：") {
                        main = v.trim().to_string();
                    } else if let Some(v) = b.strip_prefix("词法错误：") {
                        kind = "lex".to_string();
                        msg = v.trim().to_string();
                    } else if let Some(v) = b.strip_prefix("运行期错误：") {
                        kind = "run".to_string();
                        msg = v.trim().to_string();
                    }
                    j += 1;
                }
                if !kind.is_empty() {
                    checks.push((main, kind, msg));
                }
            } else if t == "```" {
                let mut content = String::new();
                j += 1;
                while j < body.len() && body[j].trim() != "```" {
                    content.push_str(body[j]);
                    content.push('\n');
                    j += 1;
                }
                fixtures.insert("主.tsnow".to_string(), content);
            }
            j += 1;
        }
        assert!(!checks.is_empty(), "{qid} 宿主节缺负向对账围栏");
        for (idx, (main, kind, msg)) in checks.iter().enumerate() {
            total_cases += 1;
            if main.ends_with("en.tsnow") {
                english_cases += 1;
            }
            let dir = base.join(format!("{qid}_{idx}"));
            std::fs::create_dir_all(&dir).unwrap();
            for (name, content) in &fixtures {
                assert!(!name.contains('/') && !name.contains('\\'), "{qid} 夹具名须裸文件名：{name}");
                std::fs::write(dir.join(name), content).unwrap();
            }
            let mut cmd = Command::new(bin);
            if kind == "lex" {
                cmd.arg("--check").arg("--诊断=json");
            }
            let out = cmd
                .arg(dir.join(main))
                .current_dir(&dir)
                .env("TANSNOW_LIB", root)
                .output()
                .unwrap_or_else(|e| panic!("跑 {qid} {main} 失败：{e}"));
            assert!(!out.status.success(), "{qid} {main} 负向题应非零出口");
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            assert!(stdout.is_empty(), "{qid} {main} 负向题 stdout 应为空：{stdout}");
            if kind == "lex" {
                let (want_msg, want_line) = split_line_suffix(msg);
                let hit = stderr
                    .lines()
                    .find(|l| l.contains("\"code\":\"lex-error\""))
                    .unwrap_or_else(|| panic!("{qid} {main} 缺 lex-error NDJSON：{stderr}"));
                assert!(hit.contains("\"kind\":\"diagnostic\""), "{qid} NDJSON kind：{hit}");
                assert!(hit.contains("\"level\":\"error\""), "{qid} NDJSON level：{hit}");
                let needle = format!("\"message\":\"{want_msg}\"");
                assert!(
                    hit.contains(&needle),
                    "{qid} {main} 词法消息不符：期望 {want_msg:?}，行 {hit}"
                );
                if let Some(n) = want_line {
                    let line_needle = format!("\"line\":{n},");
                    assert!(
                        hit.contains(&line_needle),
                        "{qid} {main} 词法行号不符：期望第 {n} 行，行 {hit}"
                    );
                }
            } else {
                let rest = msg.strip_prefix("运行期错误：").unwrap_or(msg);
                let want_data = format!("运行时错误：{rest}");
                let first = stderr.lines().next().unwrap_or("");
                let (data, loc) = split_line_suffix(first);
                assert_eq!(data, want_data, "{qid} {main} 运行期数据面不符：{stderr}");
                assert!(loc.is_some(), "{qid} {main} 运行期首行须带行号（呈现面）：{first}");
                assert!(
                    stderr.contains("调用栈（内→外）："),
                    "{qid} {main} 呈现面缺调用栈块（提示数据面/呈现面分离）：{stderr}"
                );
            }
        }
    }
    assert_eq!(host_qids.len(), 4, "宿主题数应为 U03/U05/U06/U09：{host_qids:?}");
    for q in ["U03", "U05", "U06", "U09"] {
        assert!(host_qids.contains(q), "宿主题缺 {q}：{host_qids:?}");
    }
    assert_eq!(total_cases, 8, "宿主负向对账应覆盖 4 题×中英＝8 例");
    assert_eq!(english_cases, 4, "宿主英语形态应覆盖 4 例");

    // 一致 v1.4：--版本、U 章四题标宿主跳且待办 0、清单 phase 回填＋host 字段
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(bin)
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("跑 {args:?} 失败：{e}"))
    };
    let ver = run(&["示例/一致.tsnow", "--版本"]);
    assert!(ver.status.success(), "--版本 应成功");
    assert!(
        String::from_utf8_lossy(&ver.stdout).contains("一致 1.8"),
        "--版本 应为 1.5：{}",
        String::from_utf8_lossy(&ver.stdout)
    );
    let manifest = run(&["示例/一致.tsnow", "--清单"]);
    assert!(manifest.status.success(), "--清单 应成功");
    let mj = String::from_utf8_lossy(&manifest.stdout).to_string();
    assert!(mj.contains(r#""version":"一致 1.8""#), "清单 version：{mj}");
    assert!(
        mj.contains(r#"{"id":"U03","class":"U","name":"循环导入显式停","layer":"多文件","basis":"D098","phase":"词法","code":"","fixtures":0,"expect":0,"program":true,"host":"q2b_host_consistency"}"#),
        "清单 U03：{mj}"
    );
    assert!(
        mj.contains(r#"{"id":"U09","class":"U","name":"私有名（D097）","layer":"多文件","basis":"D097","phase":"运行期","code":"","fixtures":0,"expect":0,"program":true,"host":"q2b_host_consistency"}"#),
        "清单 U09：{mj}"
    );
    let tap = run(&[
        "示例/一致.tsnow",
        "--被测",
        bin,
        "--章",
        "U",
        "--格式",
        "tap",
        "--留痕",
        root.join("build/vm-sandbox/q2b_host/一致留痕").to_str().unwrap(),
    ]);
    assert!(
        tap.status.success(),
        "U 章一致应退出 0：{} {}",
        String::from_utf8_lossy(&tap.stdout),
        String::from_utf8_lossy(&tap.stderr)
    );
    let t = String::from_utf8_lossy(&tap.stdout).to_string();
    assert_eq!(
        t.matches("# SKIP 宿主对账：q2b_host_consistency").count(),
        4,
        "U 章四道宿主题应标宿主跳：{t}"
    );
    assert!(!t.contains("# TODO"), "v1.5 U 章不得再有待办：{t}");
    assert!(t.contains("# 通过 7 失败 0 跳过 5 待办 0"), "U 章四态计数：{t}");
    // v1.5：X03／X05／X11 归各自专项测试，X 章待办归零（过 12／跳 4／待办 0）
    let xtap = run(&[
        "示例/一致.tsnow",
        "--被测",
        bin,
        "--章",
        "X",
        "--格式",
        "tap",
        "--留痕",
        root.join("build/vm-sandbox/q2b_host/一致留痕X").to_str().unwrap(),
    ]);
    assert!(
        xtap.status.success(),
        "X 章一致应退出 0：{} {}",
        String::from_utf8_lossy(&xtap.stdout),
        String::from_utf8_lossy(&xtap.stderr)
    );
    let xt = String::from_utf8_lossy(&xtap.stdout).to_string();
    for o in ["x03_confusable", "d329_invisible_char_policy", "x11_defense_messages_exact"] {
        assert!(
            xt.contains(&format!("# SKIP 宿主对账：{o}")),
            "X 章缺宿主跳 {o}：{xt}"
        );
    }
    assert_eq!(
        xt.matches("# SKIP 宿主对账：").count(),
        3,
        "X 章应恰三题宿主跳：{xt}"
    );
    assert!(!xt.contains("# TODO"), "v1.5 X 章不得再有待办：{xt}");
    assert!(xt.contains("# 通过 12 失败 0 跳过 4 待办 0"), "X 章四态计数：{xt}");
    eprintln!("Q2b 收尾：U03/U05/U06/U09 中英 8 例词法 NDJSON 与运行期 stderr 数据面核绿；一致 v1.5 宿主题 U 章 4＋X 章 3 标宿主跳且两章待办 0；题面 4 个宿主名均有 fn 锚");
}

/// 2026-12-17 审查修复：契约表 v2（五列含录标志）、记录表生成、
/// NFC 归一与 XID 标识符统一（--契≡--契表 对记录等价；v1 明确拒用）。
#[test]
fn contract_table_v2_record_nfc_xid() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/review_contract_v2");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let contract = w("contract.tsnow", "记录 点 { x, y }\n");
    let main = w(
        "main.tsnow",
        "库 契 = 【库/契约.tsnow】\n名 点 = 契.立(【点】, [[【点】, 【x】, 【y】]])\n名 p = 点{ x: 3, y: 4 }\n文本：点.x(p)\n",
    );

    // ① 脱糖 --表：记录类型产出五列行（末列录=1）
    let tg = run(&["示例/脱糖.tsnow", "--表", &contract]);
    assert!(tg.status.success(), "--表 失败：{}", err(&tg));
    let table = out(&tg);
    assert!(table.starts_with("# 契约表 v2\n"), "表头须 v2：{table}");
    assert!(table.contains("点|点|2|x,y|1"), "记录行须带录=1：{table}");
    let table_p = w("table.txt", &table);

    // ② --契 与 --契表 对记录等价
    let a = run(&["--契", &contract, "--tree", &main]);
    assert!(a.status.success(), "--契 失败：{}", err(&a));
    let b = run(&["--契表", &table_p, "--tree", &main]);
    assert!(b.status.success(), "--契表 失败：{}", err(&b));
    assert_eq!(out(&a), "3\n", "--契 输出");
    assert_eq!(out(&b), "3\n", "--契表 输出（记录应与 --契 等价）");

    // ③ 手工 v2 表 NFC：NFD 类型名经表解析归一后接受（摘要由库/哈希算出）
    let nfd = "a\u{0301}";
    let body = format!("{nfd}|甲|0|-|0");
    let body_p = w("nfd_body.txt", &body);
    let sum_src = w(
        "sum.tsnow",
        &format!(
            "库 哈希 = 【库/哈希.tsnow】\n文本：哈希.摘要(读文件(【{}】))\n",
            body_p.replace('\\', "/")
        ),
    );
    let sr = run(&[&sum_src]);
    assert!(sr.status.success(), "算摘要失败：{}", err(&sr));
    let digest = out(&sr).trim().to_string();
    let nfd_table = w(
        "nfd_table.txt",
        &format!("# 契约表 v2\n# 表摘要：{digest}\n{body}\n"),
    );
    let trivial = w("trivial.tsnow", "文本：1\n");
    let nr = run(&["--契表", &nfd_table, "--tree", &trivial]);
    assert!(nr.status.success(), "NFD 表应归一后接受：{}", err(&nr));

    // ④ XID：上标 ² 不是 XID_Continue（旧 is_alphanumeric 误收）→ 拒
    let bad_body = "x\u{00b2}|甲|0|-|0";
    let bad_p = w("bad_body.txt", bad_body);
    let bad_sum_src = w(
        "bad_sum.tsnow",
        &format!(
            "库 哈希 = 【库/哈希.tsnow】\n文本：哈希.摘要(读文件(【{}】))\n",
            bad_p.replace('\\', "/")
        ),
    );
    let bs = run(&[&bad_sum_src]);
    assert!(bs.status.success(), "算摘要失败：{}", err(&bs));
    let bad_table = w(
        "bad_table.txt",
        &format!("# 契约表 v2\n# 表摘要：{}\n{bad_body}\n", out(&bs).trim()),
    );
    let xr = run(&["--契表", &bad_table, &trivial]);
    assert!(!xr.status.success(), "非 XID 标识符须拒");
    assert!(err(&xr).contains("类型名非标识符"), "{}", err(&xr));

    // ⑤ v1 旧表明确拒用（请重生成）
    let v1 = w("v1.txt", "# 契约表 v1\n# 表摘要：x\n");
    let vr = run(&["--契表", &v1, &trivial]);
    assert!(!vr.status.success(), "v1 须拒");
    assert!(err(&vr).contains("缺「# 契约表 v2」头"), "{}", err(&vr));
}

/// 2026-12-17 审查修复：日期/日志/校验整值浮点归一与 CRC 域、集合合并浅拷口径。
#[test]
fn libs_integral_float_crc_and_merge() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/review_libs");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("probe.tsnow");
    std::fs::write(
        &src,
        r#"库 日期 = 【库/日期.tsnow】
库 日志 = 【库/日志.tsnow】
库 校验 = 【库/校验.tsnow】
库 集合 = 【库/集合.tsnow】
文本：日期.当月天(2024, 2.0)
文本：日期.星期(2024.0, 1.0, 1.0)
文本：日期.加天(2024.0, 1.0, 1.0, 1.0)
文本：日期.合法判(2024.0, 2.0, 29.0)
文本：日期.合法判(2024.0, 2.5, 29.0)
文本：日志.级名(1.0)
文本：日志.行(0, 1.0, 【x】)
文本：日志.设级(2.0)
文本：日志.现级()
尝试 { 日志.级名(1.5) } 接住 (e, 码) { 文本：e }
文本：校验.十六(1.0)
文本：校验.累计(0.0, [])
文本：校验.十六(4294967295)
尝试 { 校验.十六(-1) } 接住 (e, 码) { 文本：e }
尝试 { 校验.十六(4294967296) } 接住 (e, 码) { 文本：e }
尝试 { 校验.累计(-1, []) } 接住 (e, 码) { 文本：e }
名 p = [1]
名 r = 集合.合并({}, p)
追加(r, 2)
文本：p
文本：r
名 q = 集合.合并({}, [1, 2])
追加(q, 3)
文本：q
"#,
    )
    .unwrap();
    let run = |extra: &[&str]| -> std::process::Output {
        let mut args: Vec<&str> = extra.to_vec();
        args.push(src.to_str().unwrap());
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let tree = run(&["--tree"]);
    let vm = run(&[]);
    assert!(tree.status.success(), "tree 失败：{}", String::from_utf8_lossy(&tree.stderr));
    assert!(vm.status.success(), "vm 失败：{}", String::from_utf8_lossy(&vm.stderr));
    let ot = String::from_utf8_lossy(&tree.stdout).to_string();
    let ov = String::from_utf8_lossy(&vm.stdout).to_string();
    assert_eq!(ot, ov, "库边界行为树/VM 应同");
    let want = "\
29
0
[2024, 1, 2]
true
false
信息
1970-01-01 00:00:00 [信息] x
空
2
日志 无效：级别需要整数，得到 1.5
00000001
0
ffffffff
校验 无效：校验初值需 0..4294967295（32 位无符号），得到 -1
校验 无效：校验初值需 0..4294967295（32 位无符号），得到 4294967296
校验 无效：校验初值需 0..4294967295（32 位无符号），得到 -1
[1]
[1, 2]
[1, 2, 3]
";
    assert_eq!(ot, want, "库修复输出");
}

/// 2026-12-17 审查修复：LSP 畸形 JSON/非法 UTF-8 帧按 JSON-RPC ParseError
/// 响应并继续；树端写路径非法下标文案对齐 VM（容器专属文案）。
#[test]
fn lsp_protocol_errors_and_tree_write_diag() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let frame = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(
        frame("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}")
            .as_bytes(),
    );
    wire.extend_from_slice(frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}").as_bytes());
    wire.extend_from_slice(frame("{bad json").as_bytes());
    wire.extend_from_slice(b"Content-Length: 2\r\n\r\n\xff\xfe");
    wire.extend_from_slice(
        frame("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"shutdown\",\"params\":null}").as_bytes(),
    );
    wire.extend_from_slice(frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}").as_bytes());
    let mut out: Vec<u8> = Vec::new();
    let code = tansnow::lsp::serve(std::io::Cursor::new(wire), &mut out);
    let text = String::from_utf8_lossy(&out);
    assert_eq!(code, 0, "收到 shutdown+exit 应 0（ParseError 后仍继续）：{text}");
    assert_eq!(text.matches("\"code\":-32700").count(), 2, "两帧各一 ParseError：{text}");
    assert_eq!(text.matches("\"id\":null").count(), 2, "ParseError id 须 null：{text}");
    assert!(text.contains("\"id\":2,\"result\":null"), "ParseError 后 shutdown 仍应响应：{text}");

    // 树端写路径：按目标容器报错，与 VM 逐字同
    let dir = root.join("build/vm-sandbox/review_write_diag");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("w.tsnow");
    std::fs::write(
        &src,
        "名 a = [1]\n尝试 { a[0.0] = 2 } 接住 (e, 码) { 文本：e }\n名 d = {}\n尝试 { d[0.0] = 2 } 接住 (e, 码) { 文本：e }\n",
    )
    .unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        let mut v = args.to_vec();
        v.push(src.to_str().unwrap());
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(v)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let tree = run(&["--tree"]);
    let vm = run(&[]);
    assert!(tree.status.success());
    assert!(vm.status.success());
    assert_eq!(
        String::from_utf8_lossy(&tree.stdout),
        String::from_utf8_lossy(&vm.stdout),
        "树/VM 写路径文案应同"
    );
    assert_eq!(
        String::from_utf8_lossy(&tree.stdout),
        "数组下标需要整数\n字典的键需要文字\n"
    );
}

/// 2026-12-18 审查线索 B：回退脱糖（`库/匹配` v17）与宿主直降在 R 弧与 XID 上对齐——
/// ① 记录声明/短构造 `点{…}`/选择器 `点.x`/复制更新 `随`·`with`/记录模式 全部在文本层下沉；
/// ② `record`/`with` 英文软词与字段名 `with` 消歧；③ XID 全集（Hangul/拉丁重音等）标识符；
/// ④ 脱糖产物与原程序树/VM 输出逐字同、二次脱糖幂等；⑤ `--契` 与 `--契表` 产物逐字节同；
/// ⑥ 缺字段/未知字段/坏选择器/重复/声明前使用/非 XID 字段六负例。
#[test]
fn bt_fallback_xid_record_sugar_parity() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/review_fallback_xid");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    // ⓪ XID 起/续表须与自举词法器同源（逐字节同，防两处漂移）
    let mat = std::fs::read_to_string(root.join("库/匹配.tsnow")).unwrap();
    let lex = std::fs::read_to_string(root.join("自举/词法器.tsnow")).unwrap();
    for (a, b) in [
        ("名 _表XID起 = [", "名 表XID起 = ["),
        ("名 _表XID续 = [", "名 表XID续 = ["),
    ] {
        let la = mat
            .lines()
            .find(|l| l.starts_with(a))
            .unwrap_or_else(|| panic!("库/匹配缺 {a}"))
            .replacen(a, b, 1);
        let lb = lex
            .lines()
            .find(|l| l.starts_with(b))
            .unwrap_or_else(|| panic!("自举/词法器缺 {b}"));
        assert_eq!(la, lb, "XID 表须与自举词法器逐字节同：{b}");
    }

    let sugar_src = "库 契 = 【库/契约.tsnow】\n\
记录 点 { x, y }\n\
记录 한글 { 값, 이름 }\n\
名 p = 点{ x: 3, y: 4 }\n\
文本：点.x(p) + 点.y(p)\n\
名 q = 点{ 随 p, y: 9 }\n\
文本：q\n\
名 r = 点{ with p, x: 7 }\n\
文本：r\n\
名 s = 点{ 随 p }\n\
文本：s\n\
名 h = 한글{ 값: 1, 이름: 2 }\n\
文本：한글.값(h) + 한글.이름(h)\n\
名 u = 한글{ with h, 이름: 5 }\n\
文本：u\n\
record 盒 { 值, with }\n\
名 b = 盒{ 值: 5, with: 6 }\n\
文本：盒.with(b)\n\
名 c = 盒{ with b, 值: 8 }\n\
文本：c\n\
匹配 (p) {\n\
  点{ x: 名 a, y: 名 b2 } 则 { 文本：a + b2 }\n\
  否则 { 文本：0 }\n\
}\n";
    let src_p = w("sugar.tsnow", sugar_src);

    // ① 直降基线（树/VM 双后端）
    let vm = run(&[&src_p]);
    assert!(vm.status.success(), "直降 VM 失败：{}", err(&vm));
    let tree = run(&["--tree", &src_p]);
    assert!(tree.status.success(), "直降树失败：{}", err(&tree));
    let want = out(&vm);
    assert_eq!(out(&tree), want, "直降树/VM 输出应同");
    assert_eq!(
        want,
        "7\n[\"点·点\", 3, 9]\n[\"点·点\", 7, 4]\n[\"点·点\", 3, 4]\n3\n[\"한글·한글\", 1, 5]\n6\n[\"盒·盒\", 8, 6]\n7\n",
        "直降记录糖基线输出"
    );

    // ② 脱糖：全部记录糖下沉、无残留关键字；产物与原程序树/VM 输出逐字同；幂等
    let o1 = dir.join("sugar.out.tsnow");
    let d1 = run(&["示例/脱糖.tsnow", &src_p, o1.to_str().unwrap()]);
    assert!(d1.status.success(), "脱糖失败：{}", err(&d1));
    let o1s = std::fs::read_to_string(&o1).unwrap();
    assert!(!o1s.contains("记录 "), "记录声明应已下沉为 契.立：{o1s}");
    assert!(!o1s.contains("随 "), "随 更新应已下沉为 契.更：{o1s}");
    assert!(!o1s.contains("点{"), "短构造糖应已下沉：{o1s}");
    assert!(o1s.contains("契.立("), "应生成 契.立");
    assert!(o1s.contains("契.改") || o1s.contains("契.更("), "应生成 契.更");
    assert!(o1s.contains("契.取("), "选择器应下沉为 契.取 闭包");
    for args in [vec![], vec!["--tree"]] {
        let mut a = args.clone();
        a.push(o1.to_str().unwrap());
        let r = run(&a);
        assert!(r.status.success(), "脱糖产物执行失败（{args:?}）：{}", err(&r));
        assert_eq!(out(&r), want, "脱糖产物应与直降输出逐字同（{args:?}）");
    }
    let o2 = dir.join("sugar.out2.tsnow");
    let d2 = run(&["示例/脱糖.tsnow", o1.to_str().unwrap(), o2.to_str().unwrap()]);
    assert!(d2.status.success(), "二次脱糖失败：{}", err(&d2));
    assert_eq!(std::fs::read_to_string(&o2).unwrap(), o1s, "脱糖应幂等");

    // ③ 外部契约：--契 与 --契表 产物逐字节同（记录契约经表往返）
    let ct = w("ct.tsnow", "记录 点 { x, y }\n");
    let m2 = w(
        "m2.tsnow",
        "库 契 = 【库/契约.tsnow】\n名 点 = 契.立(【点】, [[【点】, 【x】, 【y】]])\n名 p = 点{ x: 3, y: 4 }\n文本：点.x(p)\n名 q = 点{ 随 p, y: 8 }\n文本：q\n",
    );
    let tg = run(&["示例/脱糖.tsnow", "--表", &ct]);
    assert!(tg.status.success(), "--表 失败：{}", err(&tg));
    let tbl = w("ct.txt", &out(&tg));
    let mo1 = dir.join("m2.a.tsnow");
    let mo2 = dir.join("m2.b.tsnow");
    let da = run(&["示例/脱糖.tsnow", &m2, mo1.to_str().unwrap(), "--契", &ct]);
    assert!(da.status.success(), "--契 脱糖失败：{}", err(&da));
    let db = run(&["示例/脱糖.tsnow", &m2, mo2.to_str().unwrap(), "--契表", &tbl]);
    assert!(db.status.success(), "--契表 脱糖失败：{}", err(&db));
    assert_eq!(
        std::fs::read_to_string(&mo1).unwrap(),
        std::fs::read_to_string(&mo2).unwrap(),
        "--契 与 --契表 脱糖产物应逐字节同"
    );
    let rm = run(&[mo1.to_str().unwrap()]);
    assert!(rm.status.success(), "外部契约产物执行失败：{}", err(&rm));
    assert_eq!(out(&rm), "3\n[\"点·点\", 3, 8]\n", "外部契约记录糖输出");

    // ④ 负例六面：回退脱糖期硬错
    let bad = |name: &str, src: &str, needle: &str| {
        let p = w(name, src);
        let o = dir.join(format!("{name}.out"));
        let r = run(&["示例/脱糖.tsnow", &p, o.to_str().unwrap()]);
        assert!(!r.status.success(), "[{name}] 应报错");
        assert!(err(&r).contains(needle), "[{name}] 期待「{needle}」，得到：{}", err(&r));
    };
    bad(
        "e_missing.tsnow",
        "库 契 = 【库/契约.tsnow】\n记录 点 { x, y }\n名 p = 点{ x: 1 }\n",
        "字段缺「y」",
    );
    bad(
        "e_unknown.tsnow",
        "库 契 = 【库/契约.tsnow】\n记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n名 q = 点{ 随 p, z: 1 }\n",
        "没有字段「z」",
    );
    bad(
        "e_selector.tsnow",
        "库 契 = 【库/契约.tsnow】\n记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n文本：点.z(p)\n",
        "记录「点」没有字段「z」",
    );
    bad(
        "e_dup.tsnow",
        "库 契 = 【库/契约.tsnow】\n记录 点 { x, y }\n名 p = 点{ x: 1, y: 2 }\n名 q = 点{ 随 p, y: 1, y: 2 }\n",
        "重复",
    );
    bad(
        "e_before.tsnow",
        "库 契 = 【库/契约.tsnow】\n名 p = 点.点{ x: 1 }\n记录 点 { x }\n",
        "在声明前使用",
    );
    bad(
        "e_xid.tsnow",
        "库 契 = 【库/契约.tsnow】\n记录 点 { x\u{00b2} }\n",
        "字段名须是标识符",
    );
}

/// 2026-12-18 之五：审查线索 B 残项——回退脱糖 NFC 归一（宿主先 NFC，组合字符记录名/字段名两侧对齐）、
/// 行号线性化（大文件回退检查不再分钟级）与记录短构造声明前诊断。
#[test]
fn bt_fallback_nfc_linearity_and_short_before() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/review_fallback_nfc");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };

    let decl_t = "cafe\u{0301}";
    let decl_f = "na\u{0301}me";
    let pre_t = "caf\u{00e9}";
    let pre_f = "n\u{00e1}me";
    let nfc_src = format!(
        "库 契 = 【库/契约.tsnow】\n\
记录 {decl_t} {{ {decl_f}, y }}\n\
名 p = {pre_t}{{ {pre_f}: 3, y: 4 }}\n\
名 q = {pre_t}{{ 随 p, y: 8 }}\n\
文本：{pre_t}.{decl_f}(q) + {decl_t}.{pre_f}(p)\n\
匹配 (p) {{\n\
  {pre_t}{{ {decl_f}: 名 a, y: 名 b }} 则 {{ 文本：a + b }}\n\
  否则 {{ 文本：0 }}\n\
}}\n"
    );
    let src_p = w("nfc_sugar.tsnow", &nfc_src);
    let vm = run(&[&src_p]);
    assert!(vm.status.success(), "NFC 直降 VM 失败：{}", err(&vm));
    let want = out(&vm);
    assert_eq!(want, "6\n7\n", "NFC 直降基线输出");

    let o1 = dir.join("nfc_sugar.out.tsnow");
    let d1 = run(&["示例/脱糖.tsnow", &src_p, o1.to_str().unwrap()]);
    assert!(d1.status.success(), "NFC 脱糖失败：{}", err(&d1));
    let o1s = std::fs::read_to_string(&o1).unwrap();
    assert!(o1s.contains(&format!("名 {pre_t} = 契.立")), "声明名应 NFC 归一：{o1s}");
    assert!(o1s.contains(&format!("【{pre_f}】")), "字段名应 NFC 归一：{o1s}");
    assert!(!o1s.contains(decl_t), "脱糖产物不应残留分解形类型名：{o1s}");
    for args in [vec![], vec!["--tree"]] {
        let mut a = args.clone();
        a.push(o1.to_str().unwrap());
        let r = run(&a);
        assert!(r.status.success(), "NFC 脱糖产物执行失败（{args:?}）：{}", err(&r));
        assert_eq!(out(&r), want, "NFC 脱糖产物应与直降输出逐字同（{args:?}）");
    }
    let o2 = dir.join("nfc_sugar.out2.tsnow");
    let d2 = run(&["示例/脱糖.tsnow", o1.to_str().unwrap(), o2.to_str().unwrap()]);
    assert!(d2.status.success(), "NFC 二次脱糖失败：{}", err(&d2));
    assert_eq!(std::fs::read_to_string(&o2).unwrap(), o1s, "NFC 脱糖应幂等");

    let tbl_o = run(&["示例/脱糖.tsnow", "--表", &src_p]);
    assert!(tbl_o.status.success(), "--表 失败：{}", err(&tbl_o));
    let tbl = out(&tbl_o);
    assert!(
        tbl.contains(&format!("{pre_t}|{pre_t}|2|{pre_f},y|1")),
        "--表 记录行应 NFC 归一：{tbl}"
    );

    let sb = w(
        "e_short_before.tsnow",
        "库 契 = 【库/契约.tsnow】\n名 p = 点{ x: 1 }\n记录 点 { x }\n",
    );
    let sb_o = dir.join("e_short_before.out.tsnow");
    let r_sb = run(&["示例/脱糖.tsnow", &sb, sb_o.to_str().unwrap()]);
    assert!(!r_sb.status.success(), "声明前记录短构造应报错");
    assert!(
        err(&r_sb).contains("记录「点」在声明前使用"),
        "声明前记录短构造诊断：{}",
        err(&r_sb)
    );

    let line_src = "库 契 = 【库/契约.tsnow】\n\
名 s = 文本：【第一行\n\
第二行】\n\
记录 点 { x, y }\n\
名 p = 点{ x: 1, y: 2 }\n\
文本：点.z(p)\n";
    let line_p = w("line_diag.tsnow", line_src);
    let line_o = dir.join("line_diag.out.tsnow");
    let rl = run(&["示例/脱糖.tsnow", &line_p, line_o.to_str().unwrap()]);
    assert!(!rl.status.success(), "多行壳后错误应报错");
    assert!(err(&rl).contains("第 6 行"), "行号应随多行壳后移：{}", err(&rl));

    let t0 = std::time::Instant::now();
    let perf = run(&["示例/脱糖.tsnow", "--检查", "库/路径.tsnow"]);
    let dt = t0.elapsed();
    assert!(perf.status.success(), "路径库回退检查失败：{}", err(&perf));
    assert!(
        dt.as_secs() < 45,
        "路径库回退检查仍疑似二次复杂度：耗时 {:?}（应 <45s）",
        dt
    );
}

/// 2026-12-18 之四：宿主直降面「查契」非穷尽匹配 lint 汇入诊断面（D 弧 P3 续 6）——
/// 与 `库/匹配.查契` 同口径：涉及恰一个契约类型时按声明序列缺构造；有 `否则` 亦报；
/// `穷尽 类型` 已硬错不重复；值匹配同报；NDJSON 稳定码 `non-exhaustive-match`。
#[test]
fn host_nonexhaustive_match_lint() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/review_nonexhaustive");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let w = |name: &str, text: &str| -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    };
    let head = "类型 形 {\n  圆(半径)\n  方(边, 高)\n  点\n}\n函数 f(v) {\n";
    let partial = w(
        "partial.tsnow",
        &format!(
            "{head}  结果 匹配 (v) {{\n    圆(名 r) 则 {{ 结果 r }}\n    方(名 w, 名 h) 则 {{ 结果 w + h }}\n  }}\n}}\n文本：f(形.圆(1))\n"
        ),
    );
    // ① NDJSON：恰一条 warning，码/消息/行号；exit 0
    let j = run(&["--check", "--诊断=json", &partial]);
    assert_eq!(j.status.code(), Some(0), "只警告应 exit 0：{}", err(&j));
    let js = err(&j);
    let lines: Vec<&str> = js.lines().collect();
    assert_eq!(lines.len(), 1, "应恰一条诊断：{js}");
    assert!(
        lines[0].contains("\"level\":\"warning\"")
            && lines[0].contains("\"code\":\"non-exhaustive-match\"")
            && lines[0].contains("\"message\":\"匹配未穷尽类型「形」：缺「点」\"")
            && lines[0].contains("\"span\":{\"line\":7,\"col\":6,"),
        "非穷尽诊断行不符：{}",
        lines[0]
    );
    // ② 人读同源；--严 把告警变 exit 1
    let h = run(&["--check", &partial]);
    assert_eq!(h.status.code(), Some(0));
    assert!(
        err(&h).contains("警告：匹配未穷尽类型「形」：缺「点」（第 7 行）"),
        "人读告警：{}",
        err(&h)
    );
    let st = run(&["--严", "--check", &partial]);
    assert_eq!(st.status.code(), Some(1), "严格模式告警升 exit 1");

    // ③ 有 否则 仍列缺口（弃「兜底吞新增构造」，与 库/匹配.查契 同判）
    let with_else = w(
        "with_else.tsnow",
        &format!(
            "{head}  结果 匹配 (v) {{\n    圆(名 r) 则 {{ 结果 r }}\n    方(名 w, 名 h) 则 {{ 结果 w + h }}\n    否则 {{ 结果 0 }}\n  }}\n}}\n文本：f(形.圆(1))\n"
        ),
    );
    let je = run(&["--check", "--诊断=json", &with_else]);
    assert_eq!(
        err(&je).matches("\"code\":\"non-exhaustive-match\"").count(),
        1,
        "有 否则 亦须报：{}",
        err(&je)
    );

    // ④ 穷尽三臂不报；穷尽 形 完整不报；穷尽 形 缺构造仍硬错
    let full = w(
        "full.tsnow",
        &format!(
            "{head}  结果 匹配 (v) {{\n    圆(名 r) 则 {{ 结果 r }}\n    方(名 w, 名 h) 则 {{ 结果 w + h }}\n    点() 则 {{ 结果 0 }}\n  }}\n}}\n文本：f(形.圆(1))\n"
        ),
    );
    let jf = run(&["--check", "--诊断=json", &full]);
    assert!(jf.status.success(), "完整臂应干净：{}", err(&jf));
    assert!(!err(&jf).contains("non-exhaustive-match"), "{}", err(&jf));
    let ex_ok = w(
        "ex_ok.tsnow",
        &format!(
            "{head}  结果 匹配 (v) 穷尽 形 {{\n    圆(名 r) 则 {{ 结果 r }}\n    方(名 w, 名 h) 则 {{ 结果 w + h }}\n    点() 则 {{ 结果 0 }}\n  }}\n}}\n文本：f(形.圆(1))\n"
        ),
    );
    let jo = run(&["--check", "--诊断=json", &ex_ok]);
    assert!(jo.status.success(), "穷尽完整应干净：{}", err(&jo));
    assert!(err(&jo).is_empty(), "穷尽匹配不应出告警：{}", err(&jo));
    let ex_bad = w(
        "ex_bad.tsnow",
        &format!(
            "{head}  结果 匹配 (v) 穷尽 形 {{\n    圆(名 r) 则 {{ 结果 r }}\n  }}\n}}\n文本：f(形.圆(1))\n"
        ),
    );
    let jb = run(&["--check", "--诊断=json", &ex_bad]);
    assert_eq!(jb.status.code(), Some(1), "穷尽缺构造应硬错");
    assert!(
        err(&jb).contains("穷尽匹配缺构造「方」「点」"),
        "穷尽硬错文案：{}",
        err(&jb)
    );

    // ⑤ 值匹配位置同报；重命名同类型仍按声明序产缺
    let val = w(
        "val.tsnow",
        "库 契 = 【库/契约.tsnow】\n类型 色 {\n  红\n  蓝\n}\n函数 g(v) {\n  名 s = 匹配 (v) {\n    红() 则 { 结果 1 }\n  }\n  结果 s\n}\n文本：g(色.红())\n",
    );
    let jv = run(&["--check", "--诊断=json", &val]);
    assert_eq!(jv.status.code(), Some(0), "{}", err(&jv));
    assert!(
        err(&jv).contains("\"code\":\"non-exhaustive-match\"")
            && err(&jv).contains("\"message\":\"匹配未穷尽类型「色」：缺「蓝」\""),
        "值匹配非穷尽：{}",
        err(&jv)
    );
    // 运行输出不变
    let rv = run(&[&val]);
    assert!(rv.status.success(), "运行失败：{}", err(&rv));
    assert_eq!(out(&rv), "1\n");
}

/// D357 方案 A（2026-12-18 之七）：宿主 `--native --span-map` 侧车——
/// `<elf>.spanmap` 文本 TSV（format=1＋artifact_sha256＋逐语句锚 proto/ip/行/列）；
/// 正常 `--native` 字节不变且不产侧车；缺 `--native` 拒绝；锚覆盖 main/函数与分支行。
#[test]
fn d357_span_map_sidecar() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/d357_span_map");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("s.tsnow");
    std::fs::write(
        &src,
        "函数 f(a) {\n  如果 a > 0 {\n    结果 a\n  }\n  结果 0\n}\n名 r = f(2)\n文本：r\n",
    )
    .unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .output()
            .expect("启动 CLI 失败")
    };
    let elf = dir.join("s.elf");
    let mp = dir.join("s.elf.spanmap");
    // ① 仅 --native：产 ELF、不产侧车
    let a = run(&["--native", src.to_str().unwrap()]);
    assert!(a.status.success(), "native 失败：{}", String::from_utf8_lossy(&a.stderr));
    assert!(elf.is_file() && !mp.exists(), "仅 --native 不应产侧车");
    let elf_a = std::fs::read(&elf).unwrap();
    // ② --native --span-map：ELF 逐字节不变；侧车头/摘要/锚逐项
    let b = run(&["--native", "--span-map", src.to_str().unwrap()]);
    assert!(b.status.success(), "span-map 失败：{}", String::from_utf8_lossy(&b.stderr));
    assert_eq!(std::fs::read(&elf).unwrap(), elf_a, "加 --span-map 不得改 ELF 字节");
    let text = std::fs::read_to_string(&mp).expect("侧车应在册");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "# 昙雪 span 侧车 v1", "侧车头");
    assert_eq!(lines[1], "# format=1", "侧车格式版本");
    assert_eq!(
        lines[2],
        format!("# artifact_sha256={}", tansnow::sha256::sha256_hex(&elf_a)),
        "侧车摘要须绑定产物"
    );
    assert_eq!(lines[3], "# proto\tip_offset\tline\tcol", "列头");
    let mut rows: Vec<(&str, u32, u32, u32)> = vec![];
    for l in &lines[4..] {
        assert!(!l.starts_with('#'), "表头后不应再有注释行：{l}");
        let p: Vec<&str> = l.split('\t').collect();
        assert_eq!(p.len(), 4, "四列 TSV：{l}");
        rows.push((
            p[0],
            p[1].parse().unwrap(),
            p[2].parse().unwrap(),
            p[3].parse().unwrap(),
        ));
    }
    assert_eq!(rows.len(), 6, "六条语句锚：{rows:?}");
    // 同 proto 内 ip_offset 递增；main＝主，函数＝f
    for w in rows.windows(2) {
        if w[0].0 == w[1].0 {
            assert!(w[0].1 < w[1].1, "同 proto ip_offset 须递增：{:?}", w);
        }
    }
    let has = |name: &str, line: u32, col: u32| rows.iter().any(|r| r.0 == name && r.2 == line && r.3 == col);
    for (n, l, c) in [
        ("主", 1, 1),
        ("主", 7, 1),
        ("主", 8, 1),
        ("f", 2, 3),
        ("f", 3, 5),
        ("f", 5, 3),
    ] {
        assert!(has(n, l, c), "缺锚 {n}@{l}:{c}：{rows:?}");
    }
    // ③ --span-map 缺 --native 拒绝
    let c = run(&["--span-map", src.to_str().unwrap()]);
    assert!(!c.status.success(), "缺 --native 应拒");
    assert!(
        String::from_utf8_lossy(&c.stderr).contains("--span-map 须与 --native 联用"),
        "组合诊断：{}",
        String::from_utf8_lossy(&c.stderr)
    );
}

/// 2026-12-18 之八（性能）：字符串字符边界缓存（`段`/`长度`）语义回归——
/// ASCII／Unicode 混排、单字符与区间、空串/越界报错同旧（D119 严格界），
/// 多串交替（超过缓存 4 条触发淘汰）结果稳定；树/VM 双后端输出同。
#[test]
fn seg_len_bounds_cache_semantics() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/seg_cache");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("s.tsnow");
    std::fs::write(
        &src,
        "名 a = 【abc中文123】\n\
文本：段(a, 0, 2)\n\
文本：段(a, 3, 4)\n\
文本：段(a, 3, 3)\n\
文本：长度(a)\n\
名 b = 【xyza】\n\
名 c = 【甲】\n\
名 d = 【】\n\
文本：段(b, 2, 2) + 段(a, 1, 1) + 段(c, 0, 0) + 转字(长度(d))\n\
名 e = 【qwerty】\n\
文本：段(e, 4, 5) + 段(a, 5, 6) + 段(b, 0, 0) + 段(c, 0, 0) + 段(d, 0, 0)\n",
    )
    .unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let mut outs = vec![];
    for extra in [vec![], vec!["--tree"]] {
        let mut args = extra.clone();
        args.push(src.to_str().unwrap());
        let o = run(&args);
        // 最后一行故意触发越界（空串取段）→ 检查错误面与退出码同旧
        assert!(
            !o.status.success(),
            "空串取段应严格越界 die（{extra:?}）：{}",
            String::from_utf8_lossy(&o.stdout)
        );
        outs.push(String::from_utf8_lossy(&o.stdout).to_string());
    }
    assert_eq!(outs[0], outs[1], "缓存路径树/VM 输出须同");
    assert!(
        outs[0].starts_with("abc\n中文\n中\n8\nzb甲0\n"),
        "前五行段/长度结果：{}",
        outs[0]
    );
    // 越界错误是同一文案（空串长度 0：段(空,0,0) 永不合法——D119 旧判）
    let err = {
        let o = run(&[src.to_str().unwrap()]);
        String::from_utf8_lossy(&o.stderr).to_string()
    };
    assert!(
        err.contains("段 越界：0..0（长度 0）"),
        "越界文案须同旧：{err}"
    );
}

/// 2026-12-18 之九：回退脱糖（`库/匹配` v19）英文软词全量——X16 型英文源经 `示例/脱糖`
/// 后与直降逐字同输出、幂等、产物不再含 match/then/else/exhaustive/as/rest/view/open 等
/// 未脱糖关键字；覆盖 name 捕获、or、as、rest、view、and 守卫、开区间、穷尽、值匹配。
#[test]
fn bt_fallback_english_soft_keywords() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bt_fallback_english");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src_text = "mod 契 = `库/契约.tsnow`\n\
type 形 {\n\
  圆(半径)\n\
  | 方(边, 高)\n\
  | 点\n\
}\n\
fn 视者(v) { result [【有】, v] }\n\
fn 判(v) {\n\
  match (v) {\n\
    形.圆(name r) then { result r }\n\
    形.方{边: name a, 高: name b} then { result a + b }\n\
    形.点() then { result 0 }\n\
  }\n\
}\n\
fn 抽(v) {\n\
  match (v) {\n\
    [name a, rest name r, name z] then { result a + z }\n\
    1 or 2 then { result 11 }\n\
    1 open to 5 then { result 12 }\n\
    3 to 9 open then { result 13 }\n\
    5 open to 8 open then { result 14 }\n\
    {【k】: name x} and x > 0 then { result x }\n\
    [1, 2] as name all then { result all }\n\
    view 视者(name y) then { result y }\n\
    else { result -1 }\n\
  }\n\
}\n\
fn 穷(v) {\n\
  match (v) exhaustive 形 {\n\
    形.圆(_) then { result 1 }\n\
    形.方(_, _) then { result 2 }\n\
    形.点() then { result 3 }\n\
  }\n\
}\n\
name 值 = match (7) {\n\
  7 then { result 70 }\n\
  else { result 0 }\n\
}\n\
text: 判(契.造(形, 【圆】, [3]))\n\
text: 判(契.造(形, 【方】, [2, 4]))\n\
text: 判(契.造(形, 【点】, []))\n\
text: 抽([1, 2, 3])\n\
text: 抽(2)\n\
text: 抽(4)\n\
text: 抽(7)\n\
text: 抽(6)\n\
text: 抽({【k】: 5})\n\
text: 抽([1, 2])\n\
text: 抽([9])\n\
text: 穷(契.造(形, 【圆】, [1]))\n\
text: 穷(契.造(形, 【方】, [1, 2]))\n\
text: 穷(契.造(形, 【点】, []))\n\
text: 值\n";
    let src = dir.join("e.tsnow");
    std::fs::write(&src, src_text).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let want = "3\n6\n0\n4\n11\n12\n13\n13\n5\n3\n[9]\n1\n2\n3\n70\n";
    for extra in [vec![], vec!["--tree"]] {
        let mut a = extra.clone();
        a.push(src.to_str().unwrap());
        let o = run(&a);
        assert!(o.status.success(), "直降失败：{}", err(&o));
        assert_eq!(out(&o), want, "直降输出（{extra:?}）");
    }
    let outp = dir.join("o.tsnow");
    let d = run(&["示例/脱糖.tsnow", src.to_str().unwrap(), outp.to_str().unwrap()]);
    assert!(d.status.success(), "脱糖失败：{}", err(&d));
    let o1 = std::fs::read_to_string(&outp).unwrap();
    for bad in ["match (", " then {", "else {", "exhaustive ", "rest name", "view ", "as name", " open to ", " to 9", " or "] {
        assert!(!o1.contains(bad), "脱糖产物不应残留「{bad}」：{o1}");
    }
    for extra in [vec![], vec!["--tree"]] {
        let mut a = extra.clone();
        a.push(outp.to_str().unwrap());
        let o = run(&a);
        assert!(o.status.success(), "脱糖产物运行失败（{extra:?}）：{}", err(&o));
        assert_eq!(out(&o), want, "脱糖产物输出应与直降逐字同（{extra:?}）");
    }
    let o2 = dir.join("o2.tsnow");
    let dd = run(&["示例/脱糖.tsnow", outp.to_str().unwrap(), o2.to_str().unwrap()]);
    assert!(dd.status.success(), "二次脱糖失败：{}", err(&dd));
    assert_eq!(std::fs::read_to_string(&o2).unwrap(), o1, "英文脱糖产物应幂等");
}

/// Rust 取经批（2026-12-18 之十二）：rustfix／cargo fix 式 `--修复`／`--修复=预览`。
/// 只应用 machine-applicable；预览不写盘；写盘前重解析校验；幂等；`--诊断=json`
/// 与 `--严` 报剩余诊断；语法错误源码拒绝修复。
#[test]
fn fix_cli_machine_applicable_roundtrip() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/rustfix_cli");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let src = dir.join("fixme.tsnow");
    let before = "函数 丢(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：丢(1)\n";
    let after = "函数 丢(_未用参) {\n  名 _孤 = 1\n  结果 2\n}\n文本：丢(1)\n";
    std::fs::write(&src, before).unwrap();
    let ps = src.to_str().unwrap();

    // 1) 预览：列计划但不写盘。
    let o = run(&["--修复=预览", ps]);
    assert!(o.status.success(), "预览应 exit 0：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&src).unwrap(), before, "预览不得改文件");
    let e = err(&o);
    assert!(e.contains("预览：将修复 2 项（未写文件）"), "预览摘要：{e}");
    assert!(
        e.contains("未用参") && e.contains("_未用参") && e.contains("孤") && e.contains("_孤"),
        "预览细目应含旧/新：{e}"
    );

    // 2) 正式修复：写回、语义不变、二次幂等。
    let o = run(&["--修复", ps]);
    assert!(o.status.success(), "正式修复应 exit 0：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&src).unwrap(), after, "修复结果");
    assert!(err(&o).contains("已修复 2 项"), "修复摘要：{}", err(&o));
    let ro = run(&[ps]);
    assert!(ro.status.success(), "修复后运行失败：{}", err(&ro));
    assert_eq!(String::from_utf8_lossy(&ro.stdout), "2\n", "修复不应改变语义");
    let o = run(&["--修复", ps]);
    assert!(o.status.success(), "二次修复应 exit 0：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&src).unwrap(), after, "二次修复应幂等");
    assert!(err(&o).contains("无需修复"), "幂等摘要：{}", err(&o));

    // 3) 语法错误：拒绝修复、不写盘、exit 1。
    let bad = dir.join("bad.tsnow");
    let bad_src = "函数 ( {\n";
    std::fs::write(&bad, bad_src).unwrap();
    let o = run(&["--修复", bad.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "语法错应 exit 1");
    assert_eq!(std::fs::read_to_string(&bad).unwrap(), bad_src, "语法错不得改文件");

    // 4) 修复后仅报剩余诊断；--严 剩余 self-assignment 收 exit 1，默认 exit 0。
    let mix_before = "函数 丢(未用参) {\n  名 x = 1\n  x = x\n  文本：x\n}\n文本：丢(1)\n";
    let mix = dir.join("mix.tsnow");
    std::fs::write(&mix, mix_before).unwrap();
    let o = run(&["--修复", "--诊断=json", "--严", mix.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "严格模式剩余告警应 exit 1：{}", err(&o));
    let fixed_mix = std::fs::read_to_string(&mix).unwrap();
    assert!(
        fixed_mix.contains("_未用参") && fixed_mix.contains(" 名 x = 1"),
        "应只应用 param 安全修复：{fixed_mix}"
    );
    let ej = err(&o);
    assert!(ej.contains("\"code\":\"self-assignment\""), "应报剩余 NDJSON 诊断：{ej}");
    assert!(!ej.contains("\"code\":\"unused-param\""), "已修诊断不应再报：{ej}");
    assert!(!ej.contains("已修复"), "JSON 模式不得混人读摘要：{ej}");

    let mix2 = dir.join("mix2.tsnow");
    std::fs::write(&mix2, mix_before).unwrap();
    let o2 = run(&["--修复", "--诊断=json", mix2.to_str().unwrap()]);
    assert!(o2.status.success(), "非严格剩余告警应 exit 0：{}", err(&o2));
    assert!(err(&o2).contains("\"code\":\"self-assignment\""));

    // 5) 干净源码：无需修复、exit 0、文件不动。
    let clean = dir.join("clean.tsnow");
    std::fs::write(&clean, after).unwrap();
    let o = run(&["--修复", clean.to_str().unwrap()]);
    assert!(o.status.success(), "干净源修复应 exit 0：{}", err(&o));
    assert!(err(&o).contains("无需修复"));
    assert_eq!(std::fs::read_to_string(&clean).unwrap(), after);
}

/// 源文件头 UTF-8 BOM（D30）与列号同源：词法器剥 BOM 后才计列，CLI 的 `read_src` 曾把
/// 带 BOM 的原文交给 caret 渲染、`--修复` 的跨度换算与 `--doc` 抽取——第 1 行整体错位
/// （caret 左移一格、修复定位右移一格后把源码改坏靠重解析拦下、首行例块被静默跳过却报
/// 「例检：0 例，0 通过」）。修后：读源出口统一剥 BOM、`--修复` 写回时原样保留 BOM。
/// 同批收 `--doc`（D137）五处：注释四形同收、未闭合例块遇代码行即收束、`库`／`mod`
/// 整词识别、传递依赖按被引库自身目录递归寻源。
#[test]
fn bom_line1_columns_fix_doc_caret() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bom_columns");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let bom = "\u{FEFF}";

    // 1) caret：带 BOM 与不带 BOM 的同一份源，诊断逐字相同；caret 落在出错字符处
    //    （前缀「名 a」显示宽 4，栏宽「    | 」6 ⇒ ^ 在下标 10）。
    let plain = "名 a\u{200B}b = 1\n";
    let f_plain = dir.join("plain.tsnow");
    let f_bom = dir.join("bom_caret.tsnow");
    std::fs::write(&f_plain, plain).unwrap();
    std::fs::write(&f_bom, format!("{bom}{plain}")).unwrap();
    let a = run(&["--check", f_plain.to_str().unwrap()]);
    let b = run(&["--check", f_bom.to_str().unwrap()]);
    assert_eq!(a.status.code(), Some(1));
    assert_eq!(b.status.code(), Some(1));
    assert_eq!(err(&a), err(&b), "BOM 文件的诊断应与无 BOM 逐字相同");
    let eb = err(&b);
    let caret = eb.lines().nth(2).expect("caret 行");
    assert_eq!(caret.find('^'), Some(10), "caret 应指在零宽字符处：{caret:?}");

    // 2) --修复：第 1 行的未用参数与第 2 行的未用局部量定位正确、写回保留 BOM、
    //    修后可运行、二次幂等。
    let src = dir.join("bom_fix.tsnow");
    let before = format!("{bom}函数 测试(未用参) {{\n  名 未用 = 1\n  结果 2\n}}\n文本：测试(1)\n");
    std::fs::write(&src, &before).unwrap();
    let ps = src.to_str().unwrap();
    let o = run(&["--修复=预览", ps]);
    let e = err(&o);
    assert!(o.status.success() && e.contains("预览：将修复 2 项"), "{e}");
    assert!(
        e.contains("「未用参」→「_未用参」") && e.contains("「未用」→「_未用」"),
        "预览细目应点名正确的旧/新：{e}"
    );
    assert_eq!(std::fs::read_to_string(&src).unwrap(), before, "预览不得改文件");
    let o = run(&["--修复", ps]);
    assert!(o.status.success(), "正式修复应 exit 0：{}", err(&o));
    let after = format!("{bom}函数 测试(_未用参) {{\n  名 _未用 = 1\n  结果 2\n}}\n文本：测试(1)\n");
    assert_eq!(std::fs::read_to_string(&src).unwrap(), after, "修复结果（BOM 保留、定位正确）");
    let ro = run(&[ps]);
    assert!(ro.status.success(), "修复后运行失败：{}", err(&ro));
    assert_eq!(out(&ro), "2\n");
    let o = run(&["--修复", ps]);
    assert!(err(&o).contains("无需修复"), "二次修复应幂等：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&src).unwrap(), after);

    // 3) --doc：首行例块不再被静默跳过（曾报「例检：0 例，0 通过」且 exit 0）。
    let doc = |name: &str, text: String| -> std::process::Output {
        let f = dir.join(name);
        std::fs::write(&f, text).unwrap();
        run(&["--doc", f.to_str().unwrap()])
    };
    let green = |o: &std::process::Output| {
        assert!(
            o.status.success() && out(o).contains("例检：1 例，1 通过"),
            "{}｜{}",
            out(o),
            err(o)
        )
    };
    green(&doc(
        "bom_doc.tsnow",
        format!("{bom}注释：例：\n注释：文本：1 + 1\n注释：出：\n注释：2\n"),
    ));
    // 4) 注释四形同收（英文形态零差别）：comment: 形的例块照跑（曾报「无文档注释」）。
    green(&doc(
        "comment_doc.tsnow",
        "comment: 例：\ncomment: 文本：2 * 3\ncomment: 出:\ncomment: 6\ncomment:\n".to_string(),
    ));
    // 5) 例块未闭合即遇代码行：后一处文档不被吞进期望输出，宿名归位。
    let o = doc(
        "unclosed_doc.tsnow",
        "注释：例：\n注释：文本：1 + 1\n注释：出：\n注释：2\n函数 加(a, b) { 结果 a + b }\n注释：求和\n函数 乙() { 结果 0 }\n"
            .to_string(),
    );
    green(&o);
    let so = out(&o);
    assert!(so.contains("──（加） 第 1 行") && so.contains("──（乙） 第 6 行"), "{so}");
    // 6) 行首标识符以 库 开头的例句不误判为导入（曾报「例引库缺失：梨」）。
    green(&doc(
        "kucun_doc.tsnow",
        "注释：例：\n注释：名 库存 = {}\n注释：库存 = {【梨】: 5}\n注释：文本：长度(库存)\n注释：出：\n注释：1\n注释：\n名 库存 = {}\n"
            .to_string(),
    ));
    // 7) 子目录库的裸名传递依赖按库自身目录递归寻源（曾报「例引库缺失（传递依赖）」）。
    let sub = dir.join("proj/库/sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("A.tsnow"), "库 B = 【B.tsnow】\n函数 甲() { 结果 B.乙() + 1 }\n").unwrap();
    std::fs::write(sub.join("B.tsnow"), "函数 乙() { 结果 20 }\n").unwrap();
    green(&doc(
        "proj/doc.tsnow",
        "注释：例：\n注释：库 A = 【库/sub/A.tsnow】\n注释：文本：A.甲()\n注释：出：\n注释：21\n".to_string(),
    ));
}

/// 契约表（D383 v2）文件头 UTF-8 BOM 与无 BOM 同读：表由 `脱糖 --表` 真生成后前置
/// BOM，`--契表` 两种形直接执行的输出逐字相同。曾：`load_contract_table` 不剥 BOM——
/// 首行成 `\u{FEFF}# 契约表 v2`，`trim` 不剥 U+FEFF，头认不出又落进正文，报「缺头」
/// 并把根因指向「旧表请重生成」。类型对象按 D376 由主程序 `契.立` 绑定。
#[test]
fn contract_table_leading_bom_cli() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/contract_table_bom");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let xing = dir.join("形.tsnow");
    std::fs::write(&xing, "类型 形 {\n  圆(半径)\n}\n").unwrap();
    let prog = dir.join("契约主.tsnow");
    std::fs::write(
        &prog,
        "库 契 = 【库/契约.tsnow】\n名 形 = 契.立(【形】, [[【圆】, 【半径】]])\n函数 面积(s) {\n  匹配 (s) {\n    形.圆(名 r) 则 { 结果 3 * r * r }\n    否则 { 结果 0 }\n  }\n}\n文本：面积(形.圆(2))\n",
    )
    .unwrap();
    let tg = run(&["示例/脱糖.tsnow", "--表", xing.to_str().unwrap()]);
    assert!(tg.status.success(), "--表 失败：{}", err(&tg));
    let table = out(&tg);
    assert!(table.starts_with("# 契约表 v2\n"), "契约表形：{table}");
    let mut outs: Vec<String> = vec![];
    for (name, head) in [("表.txt", ""), ("表_bom.txt", "\u{FEFF}")] {
        let f = dir.join(name);
        std::fs::write(&f, format!("{head}{table}")).unwrap();
        let o = run(&["--契表", f.to_str().unwrap(), prog.to_str().unwrap()]);
        assert!(o.status.success(), "{name} --契表 失败：{}", err(&o));
        outs.push(out(&o));
    }
    assert_eq!(outs, vec!["12\n".to_string(), "12\n".to_string()]);
}

/// C++/C# 取经批（2026-12-18 之十三）：源内诊断抑制指令。
/// clang-tidy `NOLINT*` 四作用域＋可选码表 × C# `#pragma warning disable` 窄域纪律；
/// CLI `--check`/`--诊断=json`/`--严`/`--修复` 共享过滤单源（LSP `diags` 同源）。
#[test]
fn lint_suppress_directives_cli_and_fix_scope() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint_suppress");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let sup = dir.join("sup.tsnow");
    let before = "函数 算(未用参) { 注释：忽略诊断(unused-param)\n  名 留 = 1 注释：忽略诊断(unused-binding)\n  名 修 = 2\n  结果 0\n}\n文本：算(1)\n";
    let after_fix = "函数 算(未用参) { 注释：忽略诊断(unused-param)\n  名 留 = 1 注释：忽略诊断(unused-binding)\n  名 _修 = 2\n  结果 0\n}\n文本：算(1)\n";
    std::fs::write(&sup, before).unwrap();
    let ps = sup.to_str().unwrap();

    // 1) 诊断面：只报未抑制的「修」，同行/参数抑制生效。
    let o = run(&["--check", "--诊断=json", "--严", ps]);
    assert_eq!(o.status.code(), Some(1), "剩余未抑制告警在 --严 下应 exit 1：{}", err(&o));
    let ej = err(&o);
    assert!(ej.contains("\"code\":\"unused-binding\""), "应报未抑制 unused-binding：{ej}");
    assert_eq!(ej.matches("\"code\":\"unused-binding\"").count(), 1, "只应报一条：{ej}");
    assert!(ej.contains("「修」"), "应指未抑制变量「修」：{ej}");
    assert!(!ej.contains("「留」"), "同行抑制的「留」不得报：{ej}");
    assert!(!ej.contains("unused-param"), "同行抑制的参数告警不得报：{ej}");

    // 2) 预览：只计划未抑制的「修」一项，不写盘。
    let o = run(&["--修复=预览", ps]);
    assert!(o.status.success(), "预览应 exit 0：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&sup).unwrap(), before, "预览不得改文件");
    let e = err(&o);
    assert!(e.contains("预览：将修复 1 项"), "应只计划 1 项：{e}");
    assert!(e.contains("修") && e.contains("_修"), "应计划「修」→「_修」：{e}");
    assert!(!e.contains("留") && !e.contains("未用参"), "被抑制项不得进入修复计划：{e}");

    // 3) 正式修复：只改「修」；抑制注释与「留／未用参」原样保留；修复后 --严 归零。
    let o = run(&["--修复", ps]);
    assert!(o.status.success(), "修复应 exit 0：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&sup).unwrap(), after_fix, "只应改未抑制绑定");
    let o = run(&["--check", "--严", ps]);
    assert!(o.status.success(), "抑制+修复后应无告警 exit 0：{}", err(&o));
    assert!(err(&o).is_empty(), "无告警时 stderr 应空：{}", err(&o));
    let o = run(&["--修复", ps]);
    assert!(o.status.success(), "二次修复应 exit 0：{}", err(&o));
    assert!(err(&o).contains("无需修复"), "二次修复应幂等：{}", err(&o));

    // 4) 英文区块指令（nolint-begin/end）按栈配对；区外「丙」仍报。
    let blk = dir.join("block.tsnow");
    let blk_src = "函数 块() {\n  comment: nolint-begin(unused-binding)\n  名 甲 = 1\n  名 乙 = 2\n  comment: nolint-end(unused-binding)\n  名 丙 = 3\n  结果 0\n}\n";
    std::fs::write(&blk, blk_src).unwrap();
    let o = run(&["--check", "--诊断=json", "--严", blk.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "区外「丙」应触发 --严 exit 1：{}", err(&o));
    let eb = err(&o);
    assert_eq!(eb.matches("\"code\":\"unused-binding\"").count(), 1, "区块内应全抑制：{eb}");
    assert!(eb.contains("「丙」") && !eb.contains("「甲」") && !eb.contains("「乙」"), "{eb}");
}

/// Python/Kotlin 取经批（2026-12-18 之十四）：项目级 `.tansnowlint` 配置。
/// Ruff `ignore`／`per-file-ignores`＋最近配置发现（不合并父配置）× ktlint 目录 glob
/// 逐规则开关；CLI `--check`/`--诊断=json`/`--严`/`--修复` 同源生效，无效配置显式 exit 1。
#[test]
fn lint_config_discovery_and_fix_scope() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint_config");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let two = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";

    // 根配置：全局关 unused-param；旧目录下文件模式再关 unused-binding。
    std::fs::write(
        dir.join(".tansnowlint"),
        "# 昙雪 lint 配置 v1\n关 unused-param\n文件 旧/*.tsnow: 关 unused-binding\n",
    )
    .unwrap();

    // 1) 根目录源：只报未被全局关掉的 unused-binding；--严 exit 1。
    let main = dir.join("main.tsnow");
    std::fs::write(&main, two).unwrap();
    let mps = main.to_str().unwrap();
    let o = run(&["--check", "--诊断=json", "--严", mps]);
    assert_eq!(o.status.code(), Some(1), "unused-binding 在 --严 下应 exit 1：{}", err(&o));
    let ej = err(&o);
    assert_eq!(ej.matches("\"code\":\"unused-binding\"").count(), 1, "只应报一条 unused-binding：{ej}");
    assert!(ej.contains("「孤」"), "应指未抑制变量：{ej}");
    assert!(!ej.contains("unused-param") && !ej.contains("未用参"), "全局忽略的 unused-param 不得报：{ej}");

    // 2) 预览/正式修复同受配置过滤：只改「孤」，不动「未用参」。
    let o = run(&["--修复=预览", mps]);
    assert!(o.status.success(), "预览应 exit 0：{}", err(&o));
    let e = err(&o);
    assert!(e.contains("预览：将修复 1 项"), "只应计划 1 项：{e}");
    assert!(e.contains("孤") && e.contains("_孤") && !e.contains("未用参"), "计划范围：{e}");
    let o = run(&["--修复", mps]);
    assert!(o.status.success(), "修复应 exit 0：{}", err(&o));
    let fixed = std::fs::read_to_string(&main).unwrap();
    assert!(fixed.contains("名 _孤 = 1") && fixed.contains("算(未用参)"), "只改绑定不改参数：{fixed}");
    let o = run(&["--check", "--严", mps]);
    assert!(o.status.success(), "修复后无告警应 exit 0：{}", err(&o));

    // 3) 文件模式：旧/*.tsnow 同时命中全局 unused-param 与文件级 unused-binding → 全静默。
    let old = dir.join("旧");
    std::fs::create_dir_all(&old).unwrap();
    let legacy = old.join("legacy.tsnow");
    std::fs::write(&legacy, two).unwrap();
    let lps = legacy.to_str().unwrap();
    let o = run(&["--check", "--严", lps]);
    assert!(o.status.success(), "文件模式忽略后应 exit 0：{}", err(&o));
    assert!(err(&o).is_empty(), "全静默时 stderr 应空：{}", err(&o));
    let o = run(&["--修复", lps]);
    assert!(o.status.success() && err(&o).contains("无需修复"), "被配置忽略项不得进入修复：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&legacy).unwrap(), two, "被忽略源不得被改");

    // 4) 最近配置优先且不合并父配置：子目录配置只关 unused-binding，父级 unused-param 恢复上报。
    let nested = old.join("子");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join(".tansnowlint"), "关 unused-binding\n").unwrap();
    let nfile = nested.join("nested.tsnow");
    std::fs::write(&nfile, two).unwrap();
    let o = run(&["--check", "--诊断=json", "--严", nfile.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "子配置不继承父级全局忽略：{}", err(&o));
    let en = err(&o);
    assert_eq!(en.matches("\"code\":\"unused-param\"").count(), 1, "应报 unused-param：{en}");
    assert!(!en.contains("\"code\":\"unused-binding\"") && !en.contains("「孤」"), "子配置应忽略 unused-binding：{en}");

    // 5) 英文指令：file/ignore 同律。
    let en_dir = dir.join("英");
    std::fs::create_dir_all(&en_dir).unwrap();
    std::fs::write(en_dir.join(".tansnowlint"), "ignore unused-param\nfile *.tsnow: ignore unused-binding\n").unwrap();
    let efile = en_dir.join("a.tsnow");
    std::fs::write(&efile, two).unwrap();
    let o = run(&["--check", "--严", efile.to_str().unwrap()]);
    assert!(o.status.success() && err(&o).is_empty(), "英文配置应全静默：{}", err(&o));

    // 6) 无效配置显式失败（不静默失效）：未知码报路径:行号；--修复 亦拒绝且不改文件。
    let bad_dir = dir.join("坏");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::write(bad_dir.join(".tansnowlint"), "关 nope\n").unwrap();
    let bfile = bad_dir.join("a.tsnow");
    std::fs::write(&bfile, "文本：1\n").unwrap();
    let o = run(&["--check", "--严", bfile.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "无效配置应 exit 1：{}", err(&o));
    let eb = err(&o);
    assert!(eb.contains("lint 配置错误") && eb.contains(".tansnowlint:1:") && eb.contains("未知诊断码「nope」"), "错误定位：{eb}");
    let o = run(&["--修复", bfile.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "无效配置下 --修复 亦应 exit 1：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&bfile).unwrap(), "文本：1\n", "无效配置不得改文件");
}

/// 极冷门个人语言与鸿蒙语言取经批（2026-12-18 之十五）：`.tansnowlint` 严重级别 v2。
/// 取经 ArkTS Code Linter `off/warn/error`＋`overrides`、Odin `#+vet` 文件级反向开关、
/// Janet `-w`/`-x` 双阈值：`错`／`error` 无 `--严` 也 exit 1，NDJSON `level:error`、人读
/// 「错误：」、LSP severity 1；`文件` 规则可对单目录降级/升级/重新启用，后写胜。
#[test]
fn lint_config_severity_levels_cli_fix_and_lsp() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint_severity");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let two = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";
    std::fs::write(
        dir.join(".tansnowlint"),
        "# 昙雪 lint 配置 v2\n错 unused-binding\n关 unused-param\n文件 旧/*.tsnow: 警 unused-binding\n文件 严/*.tsnow: 错 unused-param\n",
    )
    .unwrap();

    // 1) 根文件：unused-binding 为错误级（无 --严 exit 1、NDJSON level:error、人读 错误：），
    //    全局关掉的 unused-param 不出现。
    let main = dir.join("main.tsnow");
    std::fs::write(&main, two).unwrap();
    let mps = main.to_str().unwrap();
    let o = run(&["--check", "--诊断=json", mps]);
    assert_eq!(o.status.code(), Some(1), "错误级无 --严 也应 exit 1：{}", err(&o));
    let j = err(&o);
    assert_eq!(j.matches("\"code\":\"unused-binding\"").count(), 1, "应有一行 unused-binding：{j}");
    assert!(j.contains("\"level\":\"error\""), "NDJSON level 应为 error：{j}");
    assert!(!j.contains("unused-param") && !j.contains("未用参"), "全局关项不得出现：{j}");
    let o = run(&["--check", mps]);
    assert_eq!(o.status.code(), Some(1), "人读错误级也 exit 1：{}", err(&o));
    let h = err(&o);
    assert!(h.contains("错误：未使用的局部变量「孤」"), "人读前缀应为 错误：{h}");
    assert!(!h.contains("未用参"), "全局关项不得出现：{h}");

    // 2) LSP 同源：main 的 unused-binding 为 severity 1，unused-param 被全局关不出现。
    let uri = format!(
        "file:///{}",
        main.to_string_lossy().replace('\\', "/").trim_start_matches('/')
    );
    let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}";
    let open = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        tansnow::lsp::json::write_str(&uri),
        tansnow::lsp::json::write_str(two)
    );
    let wire = [
        f(init),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
        f(&open),
        f("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
        f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
    ]
    .concat();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("启动 --lsp 失败");
    {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(wire.as_bytes()).unwrap();
    }
    let lsp_out = child.wait_with_output().expect("等待 --lsp 退出失败");
    assert_eq!(lsp_out.status.code(), Some(0), "LSP 会话应正常退出：{}", String::from_utf8_lossy(&lsp_out.stderr));
    let raw = String::from_utf8_lossy(&lsp_out.stdout).to_string();
    assert!(raw.contains("\"code\":\"unused-binding\""), "LSP 缺 unused-binding：{raw}");
    assert!(raw.contains("\"severity\":1"), "错误级在 LSP 应为 severity 1：{raw}");
    assert!(!raw.contains("\"code\":\"unused-param\""), "全局关项不应进 LSP：{raw}");

    // 3) --修复=预览：错误级未清仍 exit 1，但计划只含 1 项且不写盘；--修复 后错误级清 0 exit 0。
    let o = run(&["--修复=预览", mps]);
    assert_eq!(o.status.code(), Some(1), "错误级未清时预览应 exit 1：{}", err(&o));
    let p = err(&o);
    assert!(p.contains("预览：将修复 1 项") && p.contains("「孤」→「_孤」") && !p.contains("未用参"), "预览范围：{p}");
    assert_eq!(std::fs::read_to_string(&main).unwrap(), two, "预览不得写盘");
    let o = run(&["--修复", mps]);
    assert!(o.status.success(), "修复错误级后无剩余应 exit 0：{}", err(&o));
    let fixed = std::fs::read_to_string(&main).unwrap();
    assert!(fixed.contains("名 _孤 = 1") && fixed.contains("算(未用参)"), "只改绑定不动参数：{fixed}");
    let o = run(&["--check", mps]);
    assert!(o.status.success() && err(&o).is_empty(), "修复后 --check 应干净：{}", err(&o));

    // 4) 文件覆盖降级：旧/*.tsnow 把全局错误级 unused-binding 降为警告 → 默认 exit 0，--严 exit 1。
    let old = dir.join("旧");
    std::fs::create_dir_all(&old).unwrap();
    let legacy = old.join("legacy.tsnow");
    std::fs::write(&legacy, two).unwrap();
    let lps = legacy.to_str().unwrap();
    let o = run(&["--check", "--诊断=json", lps]);
    assert_eq!(o.status.code(), Some(0), "降级为警告后默认应 exit 0：{}", err(&o));
    let lj = err(&o);
    assert!(lj.contains("\"level\":\"warning\"") && lj.contains("\"code\":\"unused-binding\""), "覆盖后应为 warning：{lj}");
    assert!(!lj.contains("unused-param") && !lj.contains("未用参"), "全局关项仍关：{lj}");
    let o = run(&["--check", lps]);
    assert!(o.status.success() && err(&o).contains("警告：未使用的局部变量「孤」"), "人读应回 警告：{}", err(&o));
    let o = run(&["--check", "--严", lps]);
    assert_eq!(o.status.code(), Some(1), "--严 仍使剩余警告 exit 1：{}", err(&o));

    // 5) 文件覆盖重新启用：严/*.tsnow 把全局关掉的 unused-param 升为错误级；两项错误级同时报。
    let strict_dir = dir.join("严");
    std::fs::create_dir_all(&strict_dir).unwrap();
    let enforce = strict_dir.join("enforce.tsnow");
    std::fs::write(&enforce, two).unwrap();
    let eps = enforce.to_str().unwrap();
    let o = run(&["--check", "--诊断=json", eps]);
    assert_eq!(o.status.code(), Some(1), "重新启用的错误级应 exit 1：{}", err(&o));
    let ej = err(&o);
    assert_eq!(ej.matches("\"level\":\"error\"").count(), 2, "应有两项 error：{ej}");
    assert!(ej.contains("\"code\":\"unused-param\"") && ej.contains("\"code\":\"unused-binding\""), "重复启用码缺失：{ej}");
    let o = run(&["--check", eps]);
    let eh = err(&o);
    assert!(eh.contains("错误：未使用的参数「未用参」") && eh.contains("错误：未使用的局部变量「孤」"), "人读双错误：{eh}");
}

// ── 审查修复（2026-12-19 之一）：lint 配置解析、LSP 格式化闸与格式化器执行面、修复落盘 ──

/// LSP 会话辅助（2026-12-19 之一各闸共用）：一帧；didOpen／formatting 请求体（拼串而非
/// `format!` 嵌套花括号——JSON 的 `{`／`}` 与格式串转义互扰，数错一个即请求残缺）。
fn lsp_frame(body: &str) -> String {
    format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
}

fn lsp_open(uri: &str, text: &str) -> String {
    let mut b = String::from("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":");
    b.push_str(&tansnow::lsp::json::write_str(uri));
    b.push_str(",\"languageId\":\"tansnow\",\"version\":1,\"text\":");
    b.push_str(&tansnow::lsp::json::write_str(text));
    b.push_str("}}}");
    b
}

fn lsp_format(uri: &str, id: u64) -> String {
    let mut b = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"textDocument/formatting\",\"params\":{{\"textDocument\":{{\"uri\":");
    b.push_str(&tansnow::lsp::json::write_str(uri));
    b.push_str("},\"options\":{\"tabSize\":4,\"insertSpaces\":true}}}");
    b
}

/// initialize → initialized → … → shutdown → exit 的会话骨架。
fn lsp_session_wire(middle: &[String]) -> String {
    let mut wire = lsp_frame("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}");
    wire.push_str(&lsp_frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"));
    for m in middle {
        wire.push_str(&lsp_frame(m));
    }
    wire.push_str(&lsp_frame("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"));
    wire.push_str(&lsp_frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"));
    wire
}

/// 起一次 `--lsp` 子进程并整段喂入 wire，返回进程输出、会话耗时与子进程号。`env` 逐项
/// 设置，值为 `None` 即从子进程环境移除（如未设 `TANSNOW_LIB` 的独立安装场景）。
fn lsp_session(
    exe: &std::path::Path,
    cwd: &std::path::Path,
    env: &[(&str, Option<&str>)],
    wire: &str,
) -> (std::process::Output, std::time::Duration, u32) {
    use std::io::Write;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--lsp")
        .current_dir(cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in env {
        match v {
            Some(v) => {
                cmd.env(k, v);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    let t0 = std::time::Instant::now();
    let mut child = cmd.spawn().expect("启动 --lsp 失败");
    let pid = child.id();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(wire.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("等待 --lsp 退出失败");
    (out, t0.elapsed(), pid)
}

/// 某个语言服务子进程名下的格式化工作目录残留（系统临时目录下 `tansnow-fmt-<进程号>-`）。
/// 按进程号核对——并行运行的其他格式化闸各有自己的目录，全局快照对比会被它们
/// 瞬时创建的目录误伤（2026-12-19 全量回归首跑即此形假红）。
fn fmt_temp_leftovers(pid: u32) -> Vec<String> {
    let prefix = format!("tansnow-fmt-{pid}-");
    let mut v: Vec<String> = std::fs::read_dir(std::env::temp_dir())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with(&prefix))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// 从整段 LSP 输出里取某 id 的响应体（到下一帧帧头为止）。
fn lsp_response(raw: &str, id: u64) -> &str {
    let needle = format!("\"id\":{id},");
    let p = raw
        .find(&needle)
        .unwrap_or_else(|| panic!("缺 id {id} 响应：{raw}"));
    let rest = &raw[p..];
    let end = rest.find("Content-Length:").unwrap_or(rest.len());
    &rest[..end]
}

/// 审查修复（2026-12-19 之一）：`.tansnowlint` 文件规则的全角冒号与文件头 BOM。
/// 手册 §3.4 承诺冒号 `:`／`：` 皆可——旧解析按字节下标 `+ 1` 切片，全角（三字节）即
/// 切在字符中间（CLI exit 101；LSP 每请求 -32603）；带 BOM 的配置（Windows 记事本会
/// 无条件写入）被当作未知指令。取经 Git `config.c`（只在文件头跳过 BOM）＋D003 输入法
/// 镜像（入口一次归一，解析器只认半角）。
#[test]
fn lint_config_fullwidth_colon_bom_cli_and_lsp() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint_fw");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let two = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";

    // 配置：文件头 BOM（U+FEFF 以转义书写）＋全角冒号——中文标点模式下写配置不改输入法。
    let mut cfg: Vec<u8> = "\u{feff}".as_bytes().to_vec();
    cfg.extend_from_slice(
        "# 昙雪 lint 配置 v2\n文件 *.tsnow：错 unused-binding\n文件 *.tsnow：关 unused-param\n".as_bytes(),
    );
    std::fs::write(dir.join(".tansnowlint"), cfg).unwrap();
    let main = dir.join("main.tsnow");
    std::fs::write(&main, two).unwrap();
    let mps = main.to_str().unwrap();

    // 1) CLI --check：规则生效（错误级 exit 1＋人读），不再 panic、不误报配置错误。
    let o = run(&["--check", mps]);
    assert_eq!(o.status.code(), Some(1), "全角冒号＋BOM 配置应生效而非崩溃：{}", err(&o));
    let h = err(&o);
    assert!(h.contains("错误：未使用的局部变量「孤」") && !h.contains("未用参"), "规则应按配置生效：{h}");
    assert!(!h.contains("panicked") && !h.contains("lint 配置错误"), "不得 panic 或误报配置错误：{h}");

    // 2) --修复=预览／--修复 同受该配置约束：只计划／只改「孤」。
    let o = run(&["--修复=预览", mps]);
    assert_eq!(o.status.code(), Some(1), "错误级未清时预览应 exit 1：{}", err(&o));
    let p = err(&o);
    assert!(p.contains("预览：将修复 1 项") && p.contains("「孤」→「_孤」") && !p.contains("未用参"), "预览范围：{p}");
    let o = run(&["--修复", mps]);
    assert!(o.status.success(), "修复后无剩余应 exit 0：{}", err(&o));
    let fixed = std::fs::read_to_string(&main).unwrap();
    assert!(fixed.contains("名 _孤 = 1") && fixed.contains("算(未用参)"), "只改绑定不动参数：{fixed}");

    // 3) LSP 同源：配置生效（unused-binding severity 1、unused-param 不出现），请求不再 -32603。
    let uri = format!(
        "file:///{}",
        dir.join("b.tsnow").to_string_lossy().replace('\\', "/").trim_start_matches('/')
    );
    let wire = lsp_session_wire(&[lsp_open(&uri, two)]);
    let (out, _, _) = lsp_session(
        std::path::Path::new(env!("CARGO_BIN_EXE_tansnow")),
        root,
        &[("TANSNOW_LIB", Some(root.to_str().unwrap()))],
        &wire,
    );
    assert_eq!(out.status.code(), Some(0), "LSP 会话应正常退出");
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !raw.contains("-32603") && !String::from_utf8_lossy(&out.stderr).contains("panicked"),
        "全角冒号配置不得令 LSP 内部错误：{raw}"
    );
    assert!(raw.contains("\"code\":\"unused-binding\"") && raw.contains("\"severity\":1"), "文件规则应生效为错误级：{raw}");
    assert!(!raw.contains("\"code\":\"unused-param\""), "被文件规则关掉的码不得出现：{raw}");
}

/// 审查修复（2026-12-19 之一）：LSP 格式化闸只看「词法与语法是否通过」。
/// 之十五起 `.tansnowlint` 的 `错` 级 lint 也输出 severity 1，旧闸按「任一 severity 1」
/// 判语法错误——把 `unused-binding` 配成错误级即连带禁用格式化（合法源返 null）。
/// 取经 Go `format.Source`：只有语法错才拒绝格式化；lint 级别与格式化无关。
#[test]
fn lsp_format_gate_is_syntax_only() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint_fmt_gate");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(".tansnowlint"), "错 unused-binding\n").unwrap();
    let js = |s: &str| tansnow::lsp::json::write_str(s);
    let uri = |name: &str| {
        format!(
            "file:///{}",
            dir.join(name).to_string_lossy().replace('\\', "/").trim_start_matches('/')
        )
    };
    let src = "函数 丢(未用参) {\n    名 孤 = 1\n    结果 2\n}\n文本：丢(1)\n";
    let want = "函数 丢(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：丢(1)\n";
    let good = uri("a.tsnow");
    let bad = uri("bad.tsnow");
    let miss = uri("miss.tsnow");
    let wire = lsp_session_wire(&[
        lsp_open(&good, src),
        lsp_format(&good, 3),
        lsp_open(&bad, "函数 ( {\n"),
        lsp_format(&bad, 4),
        lsp_open(&miss, "库 【绝不存在.tsnow】\n文本：1\n"),
        lsp_format(&miss, 5),
    ]);
    let (out, _, _) = lsp_session(
        std::path::Path::new(env!("CARGO_BIN_EXE_tansnow")),
        root,
        &[("TANSNOW_LIB", Some(root.to_str().unwrap()))],
        &wire,
    );
    assert_eq!(out.status.code(), Some(0), "LSP 会话应正常退出：{}", String::from_utf8_lossy(&out.stderr));
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        raw.contains("\"code\":\"unused-binding\"") && raw.contains("\"severity\":1"),
        "诊断面不变：错误级 lint 仍为 severity 1——{raw}"
    );
    let b3 = lsp_response(&raw, 3);
    assert!(
        b3.contains(&format!("\"newText\":{}", js(want))) && !b3.contains("\"result\":null"),
        "错误级 lint 不得禁用格式化：{b3}"
    );
    assert!(lsp_response(&raw, 4).contains("\"result\":null"), "语法错仍拒绝格式化：{raw}");
    assert!(
        lsp_response(&raw, 5).contains("\"result\":null"),
        "词法错（库解析不了）仍拒绝格式化——格式化器子进程走同一库搜索路径：{raw}"
    );
}

/// 审查修复（2026-12-19 之一）：格式化器的可信来源、私有临时目录与子进程时限。
/// 旧实现根定位回退到 cwd 祖先：独立安装（可执行文件不在任何含 `示例/规范.tsnow` 的
/// 目录下）且未设 `TANSNOW_LIB` 时，打开自带 `示例/规范.tsnow` 的工作区、触发格式化
/// 即执行工作区脚本。取经 VS Code「工作区信任」（Prettier 在不可信工作区只用自带版本是
/// 同向旁证）：格式化器只取 `TANSNOW_LIB` 声明环或可执行文件所在的检出／安装树；
/// `安装.sh` 随树装 `示例/规范.tsnow`，安装布局无需 `TANSNOW_LIB` 即可格式化。临时件入
/// 独占私有目录（CWE-379）；子进程带时限（长跑即终止并降级 null，服务保持响应）。
#[test]
fn lsp_formatter_trusted_root_temp_and_timeout() {
    use std::time::Duration;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_tansnow"));
    let base = std::env::temp_dir().join(format!("tansnow-gate-fmt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let host = base.join("host");
    std::fs::create_dir_all(ws.join("示例")).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    std::fs::copy(exe, host.join("tansnow.exe")).unwrap();
    // 哨兵：工作区自带的「格式化器」——被执行即落标记文件。
    let marker = ws.join("标记.txt");
    std::fs::write(ws.join("示例").join("规范.tsnow"), "写文件(【标记.txt】, 【ran】)\n").unwrap();
    let js = |s: &str| tansnow::lsp::json::write_str(s);
    let uri = |name: &str| {
        format!(
            "file:///{}",
            ws.join(name).to_string_lossy().replace('\\', "/").trim_start_matches('/')
        )
    };
    let src = "函数 试() {\n    名 甲 = 1\n    结果 甲\n}\n文本：试()\n";
    let want = "函数 试() {\n  名 甲 = 1\n  结果 甲\n}\n文本：试()\n";
    let host_exe = host.join("tansnow.exe");

    // 1) 可执行文件在仓外（任何祖先都不含 示例/规范.tsnow）＋未设 TANSNOW_LIB＋工作区自带
    //    哨兵：不得执行工作区脚本，无可靠格式化器即降级 null。
    let a = uri("a.tsnow");
    let wire = lsp_session_wire(&[lsp_open(&a, src), lsp_format(&a, 3)]);
    let (out, _, _) = lsp_session(&host_exe, &ws, &[("TANSNOW_LIB", None)], &wire);
    assert_eq!(out.status.code(), Some(0), "LSP 会话应正常退出");
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!marker.exists(), "工作区的 示例/规范.tsnow 不得被执行（cwd 不是可信来源）");
    assert!(lsp_response(&raw, 3).contains("\"result\":null"), "无可信根应降级 null：{raw}");

    // 2) 安装树布局（安装.sh 随树装 示例/规范.tsnow 与 库/；可执行文件在 <树>/host/）：
    //    未设 TANSNOW_LIB、cwd 仍是带哨兵的工作区——格式化器取自安装树，规范结果精确。
    let tree = base.join("tree");
    std::fs::create_dir_all(tree.join("示例")).unwrap();
    std::fs::create_dir_all(tree.join("库")).unwrap();
    std::fs::create_dir_all(tree.join("host")).unwrap();
    std::fs::copy(root.join("示例").join("规范.tsnow"), tree.join("示例").join("规范.tsnow")).unwrap();
    for entry in std::fs::read_dir(root.join("库")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "tsnow") {
            std::fs::copy(&p, tree.join("库").join(p.file_name().unwrap())).unwrap();
        }
    }
    let tree_exe = tree.join("host").join("tansnow.exe");
    // 上一步刚退出的可执行文件在并行负载下偶发仍被占用——改名带短重试。
    let mut moved = false;
    for _ in 0..50 {
        if std::fs::rename(&host_exe, &tree_exe).is_ok() {
            moved = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(moved, "应能把宿主副本移入安装树");
    let (out, _, pid2) = lsp_session(&tree_exe, &ws, &[("TANSNOW_LIB", None)], &wire);
    assert_eq!(out.status.code(), Some(0), "LSP 会话应正常退出");
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!marker.exists(), "安装树布局下同样不得执行工作区脚本");
    let b3 = lsp_response(&raw, 3);
    assert!(
        b3.contains(&format!("\"newText\":{}", js(want))),
        "安装树自带格式化器应生效（不依赖 TANSNOW_LIB 与 cwd）：{b3}"
    );
    let left = fmt_temp_leftovers(pid2);
    assert!(left.is_empty(), "格式化临时件应随会话清理干净：{left:?}");

    // 3) 时限：TANSNOW_LIB 指向长跑的格式化器（按墙钟自停 20 秒——测试自身有界，不依赖
    //    被测的时限逻辑）、时限 1 秒：应终止子进程并在限时内降级 null，随后 shutdown 照常应答。
    //    判据阈 12 秒——正常约 1 秒余，并行负载下留足余量；未设时限须等子进程自停的 20 秒。
    let hang = base.join("hang");
    std::fs::create_dir_all(hang.join("示例")).unwrap();
    std::fs::write(
        hang.join("示例").join("规范.tsnow"),
        "名 止 = 时钟() + 20\n当 时钟() < 止 { }\n",
    )
    .unwrap();
    let c = uri("c.tsnow");
    let wire = lsp_session_wire(&[lsp_open(&c, "文本：1\n"), lsp_format(&c, 3), lsp_format(&c, 4)]);
    let hang_dir = hang.to_string_lossy().to_string();
    let (out, took, pid3) = lsp_session(
        exe,
        &ws,
        &[
            ("TANSNOW_LIB", Some(hang_dir.as_str())),
            ("TANSNOW_FORMAT_TIMEOUT", Some("1")),
        ],
        &wire,
    );
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(lsp_response(&raw, 3).contains("\"result\":null"), "超时应降级 null：{raw}");
    assert!(lsp_response(&raw, 4).contains("\"result\":null"), "再次超时同样降级 null：{raw}");
    assert!(lsp_response(&raw, 9).contains("\"result\":null"), "超时后服务应继续应答 shutdown：{raw}");
    // 审查修复：超时不再完全静默——window/showMessage（type=2 Warning）说明一次，
    // 同会话第二次超时去重（恰 1 次）。
    assert_eq!(
        raw.matches("\"method\":\"window/showMessage\"").count(),
        1,
        "超时提示应恰弹一次（同态去重）：{raw}"
    );
    assert!(
        raw.contains("\"type\":2") && raw.contains("格式化超时（时限 1 秒）") && raw.contains("TANSNOW_FORMAT_TIMEOUT"),
        "超时提示须为 Warning 且含时限与调参线索：{raw}"
    );
    assert!(
        took < Duration::from_secs(12),
        "子进程超时后应在限时内返回（实得 {took:?}；未设时限须等子进程自停的 20 秒）"
    );
    let left = fmt_temp_leftovers(pid3);
    assert!(left.is_empty(), "超时路径同样须清理临时件：{left:?}");
    let _ = std::fs::remove_dir_all(&base);
}

/// 审查修复（2026-12-19 之一）：`--修复` 写回走「同目录独占临时件 → 原子改名」，不留临时件；
/// 目标只读时明确失败、原文件分毫不动（旧实现直接整写目标——写入中途崩溃即截断源文件）。
#[allow(clippy::permissions_set_readonly_false)] // Windows 专用清只读位（非 Unix 语义）
#[test]
fn fix_write_back_is_atomic() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/fix_atomic");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let two = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";
    let names = || -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        v.sort();
        v
    };
    let main = dir.join("a.tsnow");
    std::fs::write(&main, two).unwrap();
    let o = run(&["--修复", main.to_str().unwrap()]);
    assert!(o.status.success(), "修复应 exit 0：{}", err(&o));
    let fixed = std::fs::read_to_string(&main).unwrap();
    assert!(
        fixed.contains("算(_未用参)") && fixed.contains("名 _孤 = 1"),
        "修复内容：{fixed}"
    );
    assert_eq!(names(), vec!["a.tsnow".to_string()], "原子写回不得留临时件");

    let ro = dir.join("ro.tsnow");
    std::fs::write(&ro, two).unwrap();
    let mut perm = std::fs::metadata(&ro).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&ro, perm).unwrap();
    let o = run(&["--修复", ro.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "只读目标写回应明确失败：{}", err(&o));
    assert!(err(&o).contains("写回文件失败"), "失败文案：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&ro).unwrap(), two, "只读原文件不得被改动");
    let mut left = names();
    left.retain(|n| n != "a.tsnow" && n != "ro.tsnow");
    assert!(left.is_empty(), "失败路径不得留临时件：{left:?}");
    let mut perm = std::fs::metadata(&ro).unwrap().permissions();
    perm.set_readonly(false);
    std::fs::set_permissions(&ro, perm).unwrap();
}

/// 表达式库（2026-12-19 之二）：`库/表达式.tsnow`——安全表达式求值（规则当数据）。
/// 黄金＝宿主直算：同一段表达式文本，左侧交宿主解释器直接求值（独立实现面），右侧经库
/// 求值，逐行比对 `转字([真, 值])`／`转字([假, 消息])`；语料＝确定性 LCG 生成器（每条
/// 必终止），树／VM 双后端各跑一遍。另证：编∘显∘编 恒等、双语同构（中英两形态显出同一
/// 规范形）、编期负向面的文案与码点列、函数表封闭集（IO／环境／随机／原地修改类不可调）、
/// 深度上限两侧、用户表覆盖与跨表求值、节点树可 JSON.编。
/// 唯一有意差异＝字典缺键文案（宿主「字典没有键：k」／库「表达式 缺键：<键>」）——比对前
/// 归一，并断言该归一确被走到（防「归一后恒等」的空转）。
#[test]
fn expr_library_safe_evaluation() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/exprlib");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |name: &str, body: &str, extra: &[&str]| -> std::process::Output {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(&p)
            .args(extra)
            .current_dir(root)
            .env("TANSNOW_LIB", root);
        let o = c.output().unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "{name} 失败：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        o
    };
    let lines = |o: &std::process::Output| -> Vec<String> {
        String::from_utf8_lossy(&o.stdout)
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };
    // 把一段文字写成昙雪字面量（外层 【】 壳；规则源里的 \ 】 { } 须转义——模板/JSON 类文本同诫）
    fn lit(s: &str) -> String {
        let mut o = String::from("【");
        for ch in s.chars() {
            match ch {
                '\\' => o.push_str("\\\\"),
                '】' => o.push_str("\\】"),
                '{' => o.push_str("\\{"),
                '}' => o.push_str("\\}"),
                _ => o.push(ch),
            }
        }
        o.push('】');
        o
    }

    // ── 一、差分对拍：宿主直算 vs 库求值（确定性生成器；两条后端）──────────────
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 17
        }
        fn rnd(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    fn gen(r: &mut Lcg, t: &str, d: u32) -> String {
        let leaf = d > 3 || r.rnd(100) < 25;
        if leaf {
            return match t {
                "int" => match r.rnd(8) {
                    0 => ["甲", "0", "1", "2", "7", "100", "-3"][r.rnd(7) as usize].to_string(),
                    1 => "0".to_string(),
                    2 => r.rnd(70).to_string(),
                    k => k.to_string(),
                },
                "float" => ["乙", "0.5", "1.5", "2.25", "1e3", "0.1", "100.0", "-2.5"]
                    [r.rnd(8) as usize]
                    .to_string(),
                "str" => ["丙", "【中】", "【a】", "【你好】", "【x.y】", "``"][r.rnd(6) as usize]
                    .to_string(),
                "bool" => ["己", "真", "假"][r.rnd(3) as usize].to_string(),
                "arr" => ["丁", "[1, 2, 3]", "[]", "[【a】, 【b】]", "[10, 20]"][r.rnd(5) as usize]
                    .to_string(),
                "dict" => [
                    "戊",
                    "{【k】: 1}",
                    "{【k】: 【v】, 【j】: 2}",
                    "{}",
                ][r.rnd(4) as usize]
                .to_string(),
                "bigint" => [
                    "庚",
                    "100000000000000000000",
                    "2 ^ 70",
                    "123456789012345678901234567890",
                ][r.rnd(4) as usize]
                .to_string(),
                _ => unreachable!(),
            };
        }
        match t {
            "int" => {
                let a = gen(r, "int", d + 1);
                let b = gen(r, "int", d + 1);
                match r.rnd(14) {
                    0 => format!("({a} + {b})"),
                    1 => format!("({a} - {b})"),
                    2 => format!("({a} * {b})"),
                    3 => format!("({a} // {b})"),
                    4 => format!("({a} % {b})"),
                    5 => format!("(-{a})"),
                    6 => format!("(~{a})"),
                    7 => format!("({a} & {b})"),
                    8 => format!("({a} | {b})"),
                    9 => format!("({a} ^ {})", r.rnd(6)),
                    10 => format!("({a} << {})", r.rnd(4)),
                    11 => format!("({a} >> {})", r.rnd(4)),
                    12 => format!("({a} &^ {b})"),
                    _ => format!("取整({})", gen(r, "float", d + 1)),
                }
            }
            "float" => {
                let a = gen(r, "float", d + 1);
                let b = gen(r, "float", d + 1);
                match r.rnd(5) {
                    0 => format!("({a} + {b})"),
                    1 => format!("({a} * {b})"),
                    2 => format!("({a} / {b})"),
                    3 => format!("({} + {a})", gen(r, "int", d + 1)),
                    _ => format!("(-{a})"),
                }
            }
            "str" => {
                let a = gen(r, "str", d + 1);
                let b = gen(r, "str", d + 1);
                match r.rnd(6) {
                    0 => format!("({a} + {b})"),
                    1 => format!("【前{}后】", gen(r, "int", d + 1)),
                    2 => format!("段({a}, 0, 0)"),
                    3 => format!("大写({a})"),
                    4 => format!("转字({})", gen(r, "int", d + 1)),
                    _ => format!("【头{{{a}}}尾】"),
                }
            }
            "bool" => match r.rnd(10) {
                0 => format!("({} < {})", gen(r, "int", d + 1), gen(r, "int", d + 1)),
                1 => format!("({} <= {})", gen(r, "int", d + 1), gen(r, "int", d + 1)),
                2 => format!("({} > {})", gen(r, "int", d + 1), gen(r, "int", d + 1)),
                3 => format!("({} >= {})", gen(r, "int", d + 1), gen(r, "int", d + 1)),
                4 => format!("({} == {})", gen(r, "str", d + 1), gen(r, "str", d + 1)),
                5 => format!("({} != {})", gen(r, "str", d + 1), gen(r, "str", d + 1)),
                6 => format!("({} 且 {})", gen(r, "bool", d + 1), gen(r, "bool", d + 1)),
                7 => format!("({} 或 {})", gen(r, "bool", d + 1), gen(r, "bool", d + 1)),
                8 => format!("(非 {})", gen(r, "bool", d + 1)),
                _ => format!(
                    "({} < {} < {})",
                    gen(r, "int", d + 1),
                    gen(r, "int", d + 1),
                    gen(r, "int", d + 1)
                ),
            },
            "arr" => match r.rnd(5) {
                0 => format!("({}[{}])", gen(r, "arr", d + 1), r.rnd(6) as i64 - 2),
                1 => format!("长度({})", gen(r, "arr", d + 1)),
                2 => format!("含({}, {})", gen(r, "arr", d + 1), gen(r, "int", d + 1)),
                3 => format!("是空({})", gen(r, "arr", d + 1)),
                _ => format!("列({}, {})", gen(r, "int", d + 1), gen(r, "int", d + 1)),
            },
            "dict" => match r.rnd(4) {
                0 => format!("({})[【k】]", gen(r, "dict", d + 1)),
                1 => format!("长度({})", gen(r, "dict", d + 1)),
                2 => format!("含({}, 【k】)", gen(r, "dict", d + 1)),
                _ => format!("(({}).k)", gen(r, "dict", d + 1)),
            },
            "bigint" => {
                let a = gen(r, "bigint", d + 1);
                let b = gen(r, "int", d + 1);
                match r.rnd(4) {
                    0 => format!("({a} + {b})"),
                    1 => format!("({a} * {a})"),
                    2 => format!("({a} // {b})"),
                    _ => format!("({a} == {})", gen(r, "int", d + 1)),
                }
            }
            _ => unreachable!(),
        }
    }
    let mut r = Lcg(20261219);
    let types = ["int", "float", "str", "bool", "arr", "dict", "bigint"];
    // 奇数号语料换成英文拼写（且/或/非/真/假 → and/or/not/true/false），四分之一再换全角比较符
    // （≥ ≠ ≤）——同一棵树、两种形态，差分面盖住双语（D008/D031）。
    let cases: Vec<String> = (0..560)
        .map(|i| {
            let e = gen(&mut r, types[i % 7], 0);
            if i % 2 == 0 {
                return e;
            }
            let e = e
                .replace('且', "and")
                .replace('或', "or")
                .replace('非', "not")
                .replace('真', "true")
                .replace('假', "false");
            if i % 4 == 3 {
                e.replace(">=", "≥").replace("!=", "≠").replace("<=", "≤")
            } else {
                e
            }
        })
        .collect();
    let decl = "名 甲 = 7\n名 乙 = 2.5\n名 丙 = 【中a】\n名 丁 = [10, 20, 30]\n名 戊 = {【k】: 1, 【j】: 【v】}\n名 己 = 真\n名 庚 = 1180591620717411303424\n";
    let env = "名 环境 = {【甲】: 7, 【乙】: 2.5, 【丙】: 【中a】, 【丁】: [10, 20, 30], 【戊】: {【k】: 1, 【j】: 【v】}, 【己】: 真, 【庚】: 1180591620717411303424}\n";
    let mut left = String::from(decl);
    let mut right = String::from("库 表达式 = 【库/表达式.tsnow】\n");
    right.push_str(env);
    for e in &cases {
        left.push_str(&format!(
            "尝试 {{\n文本：转字([真, {e}])\n}} 接住 (e) {{\n文本：转字([假, e])\n}}\n"
        ));
        let l = lit(e);
        right.push_str(&format!(
            "文本：转字(表达式.试(表达式.编({l}), 环境))\n文本：转字(表达式.编(表达式.显(表达式.编({l}))) == 表达式.编({l}))\n"
        ));
    }
    let backends: [&[&str]; 2] = [&[], &["--tree"]];
    let mut norm_hits = 0usize;
    for extra in backends {
        let l = lines(&run("diff_left.tsnow", &left, extra));
        let rj = lines(&run("diff_right.tsnow", &right, extra));
        assert_eq!(l.len(), cases.len(), "宿主直算行数（{extra:?}）");
        assert_eq!(rj.len(), cases.len() * 2, "库求值行数（{extra:?}）");
        for (i, (a, b)) in l.iter().zip(rj.chunks(2)).enumerate() {
            let norm = b[0].replace("表达式 缺键：", "字典没有键：");
            if norm != b[0] {
                norm_hits += 1;
            }
            assert_eq!(&norm, a, "规则「{}」宿主≠库（{extra:?}）", cases[i]);
            assert_eq!(b[1], "true", "编∘显∘编 恒等不成立：「{}」", cases[i]);
        }
    }
    assert!(norm_hits >= 2, "缺键文案差异未被语料走到（归一空转）");

    // ── 二、人工清单：钉值、负向面文案与码点列、双语同构、函数表、深度、JSON ─────────
    fn emit(cur: &mut String, want: &mut Vec<String>, src: &str, out: &str) {
        cur.push_str(src);
        cur.push('\n');
        want.push(out.to_string());
    }
    let mut cur = String::from(
        "库 表达式 = 【库/表达式.tsnow】\n库 JSON = 【库/JSON.tsnow】\n名 规则 = 表达式.编(【数量 >= 3 或 会员 且 金额 >= 100】)\n",
    );
    let mut want: Vec<String> = Vec::new();
    emit(
        &mut cur, &mut want,
        "文本：转字(长度(表达式.名集(规则)))",
        "3",
    );
    emit(
        &mut cur, &mut want,
        "文本：表达式.名集(表达式.编(【金额 * 数量 >= 1000 或 会员 且 金额 >= 100】))",
        "[\"会员\", \"数量\", \"金额\"]",
    );
    emit(
        &mut cur, &mut want,
        "文本：表达式.跑(规则, {【数量】: 1, 【金额】: 300, 【会员】: 真})",
        "true",
    );
    emit(
        &mut cur, &mut want,
        "文本：表达式.跑(规则, {【数量】: 1, 【金额】: 20, 【会员】: 假})",
        "false",
    );
    emit(
        &mut cur, &mut want,
        "文本：表达式.显(规则)",
        "((数量 >= 3) 或 (会员 且 (金额 >= 100)))",
    );
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【金额 / (数量 - 1)】), {【数量】: 1, 【金额】: 300, 【会员】: 真}))",
        "[false, \"除以零\"]",
    );
    emit(&mut cur, &mut want, "文本：转字(表达式.试(表达式.编(【1 / 0】), {}))", "[false, \"除以零\"]");
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【a + 1】), {}))",
        "[false, \"表达式 未定义：变量「a」\"]",
    );
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【a.b】), {【a】: {}}))",
        "[false, \"表达式 缺键：a.b\"]",
    );
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【3 < 2 < (1 / 0)】), {}))",
        "[true, false]",
    );
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【1 < 2 < (1 / 0)】), {}))",
        "[false, \"除以零\"]",
    );
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【假 且 (1 / 0)】), {}))",
        "[true, false]",
    );
    emit(
        &mut cur, &mut want,
        "文本：转字(表达式.试(表达式.编(【真 或 (1 / 0)】), {}))",
        "[true, true]",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：转字(表达式.求值({}, {{}}))",
            lit("【真：{真}】 + 转字([1, 【2】])")
        ),
        "真：true[1, \"2\"]",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：转字(表达式.缺名(表达式.编({}), {{【a】: 1}}))",
            lit("a + b.c * d")
        ),
        "[\"b\", \"d\"]",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：转字(表达式.函集(表达式.编({})))",
            lit("长度(a) + 含(b, 1) + 长度(a)")
        ),
        "[\"含\", \"长度\"]",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：表达式.显(表达式.编({}))",
            lit("-2 ^ 2 + 1.0 * x[【k】]")
        ),
        "((- (2 ^ 2)) + (1.0 * x[【k】]))",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：表达式.显(表达式.编({}))",
            lit(r"【a\{b} c\】 d\\ e\n】 + 字符(13)")
        ),
        r"(【a\{b\} c\】 d\\ e\n】 + 字符(13))",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：表达式.显(表达式.编({}))",
            lit("{【a】: [真, 假, 空], 【b】: {}}")
        ),
        "{【a】: [真, 假, 空], 【b】: {}}",
    );
    emit(
        &mut cur, &mut want,
        &format!("文本：表达式.显(表达式.编({}))", lit("`x` + 2.5e3")),
        "(【x】 + 2500.0)",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：转字(表达式.求值({}, {{}}))",
            lit("【abc】 |> 长度()")
        ),
        "3",
    );
    cur.push_str("名 表 = {【长度】: 函数(a, b) { 结果 a * b }, 【组】: {【加一】: 函数(x) { 结果 x + 1 }}}\n");
    emit(
        &mut cur, &mut want,
        &format!("文本：转字(表达式.求值({}, {{}}, 表))", lit("长度(3, 4) + 组.加一(1)")),
        "14",
    );
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：转字(表达式.试(表达式.编({}, 表), {{}}))",
            lit("组.加一(1)")
        ),
        "[false, \"表达式 未知函数：「组.加一」\"]",
    );
    emit(
        &mut cur, &mut want,
        &format!("文本：JSON.编(表达式.编({}))", lit("a + 1")),
        "{\"类\":\"二\",\"算\":\"+\",\"左\":{\"类\":\"名\",\"名\":\"a\"},\"右\":{\"类\":\"整\",\"值\":1}}",
    );
    emit(&mut cur, &mut want, "文本：表达式.版本", "1");
    emit(&mut cur, &mut want, "文本：转字(长度(表达式.基础表))", "58");
    emit(
        &mut cur, &mut want,
        &format!(
            "文本：转字(表达式.execute(表达式.compile({}), {{【a】: 1, 【b】: 2}}))",
            lit("a + b")
        ),
        "3",
    );
    let deep_ok = format!("{}1{}", "(".repeat(150), ")".repeat(150));
    emit(
        &mut cur, &mut want,
        &format!("文本：转字(表达式.求值({}, {{}}))", lit(&deep_ok)),
        "1",
    );
    let deep_bad = format!("{}1{}", "(".repeat(250), ")".repeat(250));
    cur.push_str(&format!(
        "尝试 {{\n名 x = 表达式.编({})\n文本：【编成】\n}} 接住 (e) {{\n文本：开头是(e, 【表达式 无效：嵌套或链长超过 200 层】)\n}}\n",
        lit(&deep_bad)
    ));
    want.push("true".to_string());
    // 双语同构：中英两形态显出同一规范形
    for (zh, en) in [
        ("a 且 b 或 非 c", "a and b or not c"),
        ("【中】 + x", "`中` + x"),
        ("１２３ + 1.５", "123 + 1.5"),
        ("a ≥ 3 且 b ≠ c", "a >= 3 and b != c"),
        ("（a）", "(a)"),
        ("{【k】: [真, 假, 空]}", "{`k`: [true, false, null]}"),
        ("【甲{a}乙】", "`甲{a}乙`"),
        ("非 非 真", "not not true"),
        ("a【0】", "a[0]"),
        ("a.b.c【0】 且 非 d", "a.b.c[0] and not d"),
    ] {
        cur.push_str(&format!(
            "文本：转字(表达式.显(表达式.编({})) == 表达式.显(表达式.编({})))\n",
            lit(zh),
            lit(en)
        ));
        want.push("true".to_string());
    }
    // 负向面：文案与码点列逐字钉（函数表封闭集——IO／环境／随机／原地修改类不可调）
    let neg: &[(&str, &str)] = &[
        ("", "表达式 无效：此处不应出现 文件结束（第 1 列）"),
        ("1 +", "表达式 无效：此处不应出现 文件结束（第 4 列）"),
        ("(1 + 2", "表达式 无效：此处不应出现 文件结束——期待「)」（第 7 列）"),
        ("1 + + 2", "表达式 无效：此处不应出现 「+」（第 5 列）"),
        ("a = 1", "表达式 无效：赋值不是表达式——比较请写 ==（第 3 列）"),
        ("1.", "表达式 无效：小数点后需要数字（第 1 列）"),
        (".5", "表达式 无效：数字不能以点开头（第 1 列）"),
        ("1e", "表达式 无效：数字后不能直接跟字母（第 1 列）"),
        ("1__0", "表达式 无效：下划线只能放在数字之间（如 1_000_000）（第 1 列）"),
        ("0x10", "表达式 无效：数字后不能直接跟字母（第 1 列）"),
        ("1e400", "表达式 无效：浮点超出范围（第 1 列）"),
        ("名 x = 1", "表达式 无效：关键字「名」不是表达式——规则只收表达式，不含语句（第 1 列）"),
        ("函数(x) { 结果 x }", "表达式 无效：关键字「函数」不是表达式——规则只收表达式，不含语句（第 1 列）"),
        ("\"a\"", "表达式 无效：未知的符号 \"（第 1 列）"),
        ("3 ＞ 2", "表达式 无效：未知的符号 ＞（第 3 列）"),
        ("1 + é", "表达式 无效：未知的符号 é（第 5 列）"),
        ("【a", "表达式 无效：壳没有闭合（第 1 列）"),
        ("【a\\q】", "表达式 无效：未知转义 \\q（第 3 列）"),
        ("【a\\r】", "表达式 无效：未知转义 \\r（第 3 列）"),
        ("写文件(【x】, 【y】)", "表达式 无效：未知函数「写文件」——规则函数须在基础表或函数表里（第 4 列）"),
        ("运行(【ls】, [], [], 【/】)", "表达式 无效：未知函数「运行」——规则函数须在基础表或函数表里（第 3 列）"),
        ("排序([1])", "表达式 无效：未知函数「排序」——规则函数须在基础表或函数表里（第 3 列）"),
        ("长度(【a】, 【b】)", "表达式 无效：函数「长度」收 1..1 个参数，得到 2 个（第 3 列）"),
        ("(1 + 2)(3)", "表达式 无效：只能调用函数表里的函数——被调用者须是名字路径（第 8 列）"),
        ("1 2", "表达式 无效：此处不应出现 数字 2——表达式已结束（第 3 列）"),
        ("a.[0]", "表达式 无效：成员点后须是名字，得到 「[」（第 3 列）"),
        ("3 |> 4", "表达式 无效：管道右侧须是函数调用（第 3 列）"),
        ("列(1,2,3,4,5,6,7,8,9)", "表达式 无效：函数「列」收 0..8 个参数，得到 9 个（第 2 列）"),
        ("真或假 且 真", "编成：(真或假 且 真)"),
        ("９９e９", "编成：99000000000.0"),
        ("1 << 2 + 3", "编成：(1 << (2 + 3))"),
    ];
    for name in [
        "读文件", "标准输入", "参数表", "警告", "随机", "设种子", "时钟", "删文件", "建目录",
        "改名", "改目录", "出口", "设环境变量", "环境变量", "断言", "断言等", "追加", "弹出",
    ] {
        cur.push_str(&format!(
            "尝试 {{\n名 n = 表达式.编({})\n文本：【编成】\n}} 接住 (e) {{\n文本：开头是(e, 【表达式 无效：未知函数「{name}」】)\n}}\n",
            lit(&format!("{name}()"))
        ));
        want.push("true".to_string());
    }
    for (i, (src, msg)) in neg.iter().enumerate() {
        cur.push_str(&format!(
            "尝试 {{\n名 n{i} = 表达式.编({})\n文本：【编成：】 + 表达式.显(n{i})\n}} 接住 (e) {{\n文本：e\n}}\n",
            lit(src)
        ));
        want.push(msg.to_string());
    }
    for extra in backends {
        let got = lines(&run("curated.tsnow", &cur, extra));
        assert_eq!(got.len(), want.len(), "人工清单行数（{extra:?}）");
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            assert_eq!(g, w, "人工清单第 {i} 行（{extra:?}）");
        }
    }
}

/// 拼音库（2026-12-19 之三）：`库/拼音.tsnow`——汉字读音、全拼简拼、拼音排序键。
/// 黄金＝官方数据原文直读（独立解析、独立编码，不复用库数据区）：①`tests/fixtures/
/// unihan-16.0.0/Unihan_Readings.txt` 的 kMandarin 首值——一次调用喂整段文字，全表 41,692 字
/// 逐字比对，并夹无读音汉字与非汉字验原样直通；②`tests/fixtures/cldr-46/zh.xml` 拼音整理表
/// 的音节序——每个音节取代表字，库的排序键须逐对严格递增（字典序复现 CLDR 拼音序）；
/// 两源音节全集相等（1,462）。另证：音节的去调形／调号／首字母、词表（最长匹配、去调形、
/// 排序键）、同音按原文定序、错误面文案逐字、中英同构、树／VM 双后端。
#[test]
fn pinyin_library_unihan_cldr() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/pinyinlib");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |name: &str, body: &str, extra: &[&str]| -> String {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(&p)
            .args(extra)
            .current_dir(&dir)
            .env("TANSNOW_LIB", root);
        let o = c.output().unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "{name} 失败：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let lines = |o: &str| -> Vec<String> {
        o.split('\n')
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };

    // ── 黄金一：Unihan 16.0.0 kMandarin（双值取首——UAX #38：首值为 zh-Hans 首选）──
    let unihan =
        std::fs::read_to_string(root.join("tests/fixtures/unihan-16.0.0/Unihan_Readings.txt"))
            .unwrap();
    assert!(
        unihan.lines().take(4).any(|l| l == "# Unicode Version 16.0.0"),
        "Unihan 夹具须为 16.0.0"
    );
    let mut rows: Vec<(u32, String)> = Vec::new();
    for line in unihan.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let mut f = line.split('\t');
        let (cp, field, value) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
        if field == "kMandarin" {
            rows.push((
                u32::from_str_radix(&cp[2..], 16).unwrap(),
                value.split(' ').next().unwrap().to_string(),
            ));
        }
    }
    rows.sort();
    let table: BTreeMap<u32, String> = rows.into_iter().collect();
    assert_eq!(
        table.len(),
        41692,
        "kMandarin 读音数锚——表源升级须同批回对本锚与库数据区"
    );
    assert_eq!(table[&0x5730], "de", "双值取首（地 de dì）");
    assert_eq!(table[&0x90FD], "dōu", "双值取首（都 dōu dū）");

    // ── 黄金二：CLDR 46 汉语拼音排序整理表的音节序 ──
    let zh = std::fs::read_to_string(root.join("tests/fixtures/cldr-46/zh.xml")).unwrap();
    let start = zh
        .find("<collation type='pinyin'>")
        .expect("CLDR 拼音排序块");
    let seg = &zh[start..start + zh[start..].find("</collation>").unwrap()];
    let mut order: Vec<String> = Vec::new();
    for line in seg.lines() {
        // 行形：`<*吖𱚱阿啊… # ā`；同音节可按次级差异再分组（注尾形如 `bì (p1)`）——只取音节、只取首见
        if let Some(rest) = line.trim_start().strip_prefix("<*") {
            if let Some(s) = rest.rsplit('#').next().and_then(|t| t.split_whitespace().next()) {
                if !s.is_empty() && !order.iter().any(|x| x == s) {
                    order.push(s.to_string());
                }
            }
        }
    }
    let syls: BTreeSet<&str> = table.values().map(String::as_str).collect();
    assert_eq!(order.len(), 1462, "CLDR 46 拼音整理表音节组数锚");
    assert_eq!(syls.len(), 1462, "表内带调音节数锚");
    assert!(
        order.iter().all(|s| syls.contains(s.as_str())),
        "CLDR 音节须全在表内（两源音节全集相等）"
    );
    let mut rep: BTreeMap<String, u32> = BTreeMap::new();
    for (cp, s) in &table {
        rep.entry(s.clone()).or_insert(*cp);
    }
    assert_eq!(rep.len(), 1462);

    // 去调参照（参照侧独立手写 28 个声调字母——与库内表互为实现）
    const MARKS: &[(char, char, u32)] = &[
        ('ā', 'a', 1),
        ('ē', 'e', 1),
        ('ī', 'i', 1),
        ('ō', 'o', 1),
        ('ū', 'u', 1),
        ('ǖ', 'ü', 1),
        ('á', 'a', 2),
        ('é', 'e', 2),
        ('í', 'i', 2),
        ('ó', 'o', 2),
        ('ú', 'u', 2),
        ('ǘ', 'ü', 2),
        ('ń', 'n', 2),
        ('ḿ', 'm', 2),
        ('ǎ', 'a', 3),
        ('ě', 'e', 3),
        ('ǐ', 'i', 3),
        ('ǒ', 'o', 3),
        ('ǔ', 'u', 3),
        ('ǚ', 'ü', 3),
        ('ň', 'n', 3),
        ('à', 'a', 4),
        ('è', 'e', 4),
        ('ì', 'i', 4),
        ('ò', 'o', 4),
        ('ù', 'u', 4),
        ('ǜ', 'ü', 4),
        ('ǹ', 'n', 4),
    ];
    fn plain_tone(s: &str) -> (String, u32) {
        let mut out = String::new();
        let mut tone = 0;
        for ch in s.chars() {
            match MARKS.iter().find(|m| m.0 == ch) {
                Some((_, b, t)) => {
                    out.push(*b);
                    tone = *t;
                }
                None => out.push(ch),
            }
        }
        (out, tone)
    }

    // ── 全表文字：表内全部＋无读音汉字全部＋边界与非汉字 ──
    let no_reading: Vec<u32> = (0x3400..=0x4DBF)
        .chain(0x4E00..=0x9FFF)
        .filter(|c| !table.contains_key(c))
        .collect();
    assert_eq!(no_reading.len(), 882, "无读音汉字数锚（基本区 68＋扩展 A 814）");
    let extras: Vec<u32> = vec![
        0x20, 0x41, 0x61, 0x3007, 0x30FC, 0xFF21, 0x1F600, 0x3400 - 1, 0x4DC0, 0xA000, 0xFA17,
        0x1FFFF, 0x3238A, 0x10FFFD,
    ];
    let mut all = String::new();
    let mut want_read: Vec<String> = Vec::new();
    for cp in table.keys().copied().chain(extras.iter().copied()).chain(no_reading.iter().copied()) {
        let ch = char::from_u32(cp).unwrap();
        all.push(ch);
        want_read.push(table.get(&cp).cloned().unwrap_or_else(|| ch.to_string()));
    }
    let n_all = all.chars().count();
    std::fs::write(dir.join("全.txt"), &all).unwrap();
    std::fs::write(dir.join("节.txt"), order.join("\n")).unwrap();
    let reps: Vec<String> = order
        .iter()
        .map(|s| char::from_u32(rep[s]).unwrap().to_string())
        .collect();
    std::fs::write(dir.join("代.txt"), reps.join("\n")).unwrap();

    // ── 人工面（中英同构——两程序字面量逐项对仗，输出须逐行相同）──
    let zh_face = concat!(
        "库 拼音 = 【库/拼音.tsnow】\n",
        "文本：连接(拼音.取音(【重庆人 Call 了吗? 𠀀𪚥女绿略嗯】), 【|】)\n",
        "文本：拼音.全拼(【重庆人 Call 了吗? 𠀀𪚥女绿略嗯】)\n",
        "文本：拼音.简拼(【重庆人 Call 了吗? 𠀀𪚥女绿略嗯】)\n",
        "文本：拼音.无调(【nǚ lǜ lüè ń ḿ Ünïcode àéǐò ü】)\n",
        "文本：转字(拼音.声调(【nǚ】)) + 转字(拼音.声调(【lǜ】)) + 转字(拼音.声调(【lüè】)) + 转字(拼音.声调(【ḿ】)) + 转字(拼音.声调(【ba】)) + 转字(拼音.声调(【abc】))\n",
        "文本：拼音.首字母(【zhōng】) + 拼音.首字母(【ń】) + 拼音.首字母(【A】) + 引(拼音.首字母(【】))\n",
        "文本：引(拼音.排序键(【女略重庆】))\n",
        "文本：引(拼音.排序键(【A中】)) + 引(拼音.排序键(【a中】))\n",
        "文本：引(拼音.排序键(【张】)) + 引(拼音.排序键(【章】))\n",
        "名 名单 = [【重庆】, 【安康】, 【白居易】, 【李白】, 【杜甫】, 【乐山】, 【西安】, 【先】, 【先知】]\n",
        "排序(名单, 拼音.排序键)\n",
        "文本：连接(名单, 【、】)\n",
        "名 表 = {【重庆】: 【chóng qìng】, 【音乐】: 【yīn yuè】}\n",
        "文本：连接(拼音.取音(【重庆的音乐】, 表), 【 】) + 拼音.全拼(【重庆的音乐】, 表) + 拼音.简拼(【重庆的音乐】, 表)\n",
        "文本：引(拼音.排序键(【重庆】, 表)) + 引(拼音.排序键(【重庆】))\n",
        "名 表二 = {【重庆】: 【chong qing】}\n",
        "文本：连接(拼音.取音(【重庆】, 表二), 【 】) + 引(拼音.排序键(【重庆】, 表二))\n",
        "文本：转字(拼音.有音(【中】)) + 转字(拼音.有音(【龪】)) + 转字(拼音.有音(【a】)) + 转字(拼音.版本)\n",
        "文本：转字(长度(拼音.取音(【】))) + 转字(长度(拼音.全拼(【】))) + 转字(长度(拼音.简拼(【】)))\n",
        "尝试 { 拼音.取音(5) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.取音(【中】, [【重庆】]) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.取音(【中】, {【】: 【zhōng】}) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.取音(【中】, {【中】: 【zhōng guó】}) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.取音(【中】, {【中】: 5}) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.取音(【中】, {【中】: 【zhongg】}) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.有音(【中a】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.无调([1]) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 拼音.首字母(空) } 接住 (e, 码) { 文本：e 文本：码 }\n",
    );
    let en_face = concat!(
        "mod Pinyin = `库/拼音.tsnow`\n",
        "text: join(Pinyin.pinyin(`重庆人 Call 了吗? 𠀀𪚥女绿略嗯`), `|`)\n",
        "text: Pinyin.spelling(`重庆人 Call 了吗? 𠀀𪚥女绿略嗯`)\n",
        "text: Pinyin.acronym(`重庆人 Call 了吗? 𠀀𪚥女绿略嗯`)\n",
        "text: Pinyin.plain(`nǚ lǜ lüè ń ḿ Ünïcode àéǐò ü`)\n",
        "text: to_str(Pinyin.tone(`nǚ`)) + to_str(Pinyin.tone(`lǜ`)) + to_str(Pinyin.tone(`lüè`)) + to_str(Pinyin.tone(`ḿ`)) + to_str(Pinyin.tone(`ba`)) + to_str(Pinyin.tone(`abc`))\n",
        "text: Pinyin.first_letter(`zhōng`) + Pinyin.first_letter(`ń`) + Pinyin.first_letter(`A`) + quote(Pinyin.first_letter(``))\n",
        "text: quote(Pinyin.sort_key(`女略重庆`))\n",
        "text: quote(Pinyin.sort_key(`A中`)) + quote(Pinyin.sort_key(`a中`))\n",
        "text: quote(Pinyin.sort_key(`张`)) + quote(Pinyin.sort_key(`章`))\n",
        "name who = [`重庆`, `安康`, `白居易`, `李白`, `杜甫`, `乐山`, `西安`, `先`, `先知`]\n",
        "sort(who, Pinyin.sort_key)\n",
        "text: join(who, `、`)\n",
        "name tab = {`重庆`: `chóng qìng`, `音乐`: `yīn yuè`}\n",
        "text: join(Pinyin.pinyin(`重庆的音乐`, tab), ` `) + Pinyin.spelling(`重庆的音乐`, tab) + Pinyin.acronym(`重庆的音乐`, tab)\n",
        "text: quote(Pinyin.sort_key(`重庆`, tab)) + quote(Pinyin.sort_key(`重庆`))\n",
        "name tab2 = {`重庆`: `chong qing`}\n",
        "text: join(Pinyin.pinyin(`重庆`, tab2), ` `) + quote(Pinyin.sort_key(`重庆`, tab2))\n",
        "text: to_str(Pinyin.has_reading(`中`)) + to_str(Pinyin.has_reading(`龪`)) + to_str(Pinyin.has_reading(`a`)) + Pinyin.version\n",
        "text: to_str(length(Pinyin.pinyin(``))) + to_str(length(Pinyin.spelling(``))) + to_str(length(Pinyin.acronym(``)))\n",
        "try { Pinyin.pinyin(5) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.pinyin(`中`, [`重庆`]) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.pinyin(`中`, {``: `zhōng`}) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.pinyin(`中`, {`中`: `zhōng guó`}) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.pinyin(`中`, {`中`: 5}) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.pinyin(`中`, {`中`: `zhongg`}) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.has_reading(`中a`) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.plain([1]) } catch (e, code) { text: e text: code }\n",
        "try { Pinyin.first_letter(null) } catch (e, code) { text: e text: code }\n",
    );
    let want_face: Vec<String> = [
        "zhòng|qìng|rén| |C|a|l|l| |le|ma|?| |hē|zhé|nǚ|lǜ|lüè|ǹg",
        "zhongqingren Call lema? hezhenvlvlveng",
        "zqr Call lm? hznlln",
        "nü lü lüe n m Ünïcode aeio ü",
        "344200",
        "znA\"\"",
        "\"nu:3 lue:4 zhong4 qing4\u{1f}女略重庆\"",
        "\"a zhong1\u{1f}A中\"\"a zhong1\u{1f}a中\"",
        "\"zhang1\u{1f}张\"\"zhang1\u{1f}章\"",
        "安康、白居易、杜甫、乐山、李白、西安、先、先知、重庆",
        "chóng qìng de yīn yuèchongqingdeyinyuecqdyy",
        "\"chong2 qing4\u{1f}重庆\"\"zhong4 qing4\u{1f}重庆\"",
        "chong qing\"chong5 qing5\u{1f}重庆\"",
        "truetruefalse1",
        "000",
        "拼音 无效：需要是文字，得到 数",
        "自定",
        "拼音 无效：词表须是字典，得到 数组",
        "自定",
        "拼音 无效：词表的词不能为空",
        "自定",
        "拼音 无效：词表「中」有 1 个字，须给 1 个音节，得到 2 个",
        "自定",
        "拼音 无效：词表「中」的音须是文字，得到 数",
        "自定",
        "拼音 无效：词表「中」的音节「zhongg」不在表内",
        "自定",
        "拼音 无效：有音需要单个文字，得到 2 个",
        "自定",
        "拼音 无效：需要是文字，得到 数组",
        "自定",
        "拼音 无效：需要是文字，得到 空",
        "自定",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let full_prog = concat!(
        "库 拼音 = 【库/拼音.tsnow】\n",
        "名 全 = 读文件(【全.txt】)\n",
        "名 音 = 拼音.取音(全)\n",
        "文本：转字(长度(音)) + 【|】 + 转字(长度(全))\n",
        "文本：连接(音, 【\\n】)\n",
        "名 样 = 段(全, 0, 4999) + 段(全, 26702, 28701)\n",
        "文本：转字(长度(拼音.全拼(样))) + 【|】 + 转字(长度(拼音.简拼(样)))\n",
    );
    let syl_prog = concat!(
        "库 拼音 = 【库/拼音.tsnow】\n",
        "名 隔 = 字符(9)\n",
        "循环 音 于 拆行(读文件(【节.txt】)) {\n",
        "  文本：音 + 隔 + 拼音.无调(音) + 隔 + 转字(拼音.声调(音)) + 隔 + 拼音.首字母(音)\n",
        "}\n",
    );
    let key_prog = concat!(
        "库 拼音 = 【库/拼音.tsnow】\n",
        "循环 字 于 拆行(读文件(【代.txt】)) {\n",
        "  文本：引(拼音.排序键(字))\n",
        "}\n",
    );
    // 全拼／简拼抽样段：扩展 A 前 5,000 字（密区）＋稀疏区前 2,000 字（0xFA18 与扩展 B 起头）——
    // 全拼每位＝其拼写（ü 作 v）或原样一字符；简拼每位恰一字符（音节首字母恒 ASCII）
    let all_codes: Vec<u32> = all.chars().map(|c| c as u32).collect();
    let mut sample: Vec<u32> = all_codes[..5000].to_vec();
    sample.extend_from_slice(&all_codes[26702..28702]);
    assert!(table.contains_key(&sample[5000]) && sample[5000] == 0xFA18, "抽样段起点须是稀疏区首字");
    let mut n_letters = 0usize;
    for cp in &sample {
        n_letters += match table.get(cp) {
            Some(s) => plain_tone(s).0.replace('ü', "v").chars().count(),
            None => 1,
        };
    }
    let want_head = format!("{}|{}", n_all, n_all);
    let want_tail = format!("{}|{}", n_letters, sample.len());
    let want_syl: Vec<String> = order
        .iter()
        .map(|s| {
            let (p, t) = plain_tone(s);
            format!(
                "{s}\t{p}\t{t}\t{}",
                p.chars().next().unwrap()
            )
        })
        .collect();

    let backends: [&[&str]; 2] = [&[], &["--tree"]];
    for extra in backends {
        // ① 全表：一次调用喂整段文字——逐字比对首值读音、长度守恒与非汉字直通；
        //    全拼／简拼走抽样段（密区＋稀疏区各一段）
        let got = lines(&run("全.tsnow", full_prog, extra));
        assert_eq!(got.len(), want_read.len() + 2, "全表行数（{extra:?}）");
        assert_eq!(got[0], want_head, "长度守恒（{extra:?}）");
        assert_eq!(
            got[got.len() - 1], want_tail,
            "全拼／简拼抽样段总长（{extra:?}）"
        );
        let all_chars: Vec<char> = all.chars().collect();
        let mut bad: Vec<String> = Vec::new();
        for (i, (g, w)) in got[1..got.len() - 1]
            .iter()
            .zip(want_read.iter())
            .enumerate()
        {
            if g != w && bad.len() < 8 {
                bad.push(format!(
                    "U+{:04X}({}) 得 {g:?} 期 {w:?}",
                    all_chars[i] as u32, all_chars[i]
                ));
            }
        }
        assert!(bad.is_empty(), "全表读音不符（{extra:?}）：{}", bad.join("；"));
        // ② 音节面：去调形／调号／首字母
        let got = lines(&run("节.tsnow", syl_prog, extra));
        assert_eq!(got.len(), want_syl.len(), "音节行数（{extra:?}）");
        for (i, (g, w)) in got.iter().zip(want_syl.iter()).enumerate() {
            assert_eq!(g, w, "音节第 {i} 行 {}（{extra:?}）", order[i]);
        }
        // ③ 排序键逐对严格递增＝CLDR 音节序；键尾带原文
        let got = lines(&run("键.tsnow", key_prog, extra));
        assert_eq!(got.len(), reps.len(), "排序键行数（{extra:?}）");
        for i in 1..got.len() {
            assert!(
                got[i - 1] < got[i],
                "排序键在 CLDR 第 {i} 组逆序：{} → {}（{extra:?}）",
                order[i - 1],
                order[i]
            );
        }
        for (g, r) in got.iter().zip(reps.iter()) {
            assert!(g.starts_with('"') && g.ends_with(&format!("\u{1f}{r}\"")), "排序键须以原文收尾：{g}");
        }
        // ④ 人工面＋中英同构
        let got = lines(&run("面.tsnow", zh_face, extra));
        assert_eq!(got.len(), want_face.len(), "人工面行数（{extra:?}）");
        for (i, (g, w)) in got.iter().zip(want_face.iter()).enumerate() {
            assert_eq!(g, w, "人工面第 {i} 行（{extra:?}）");
        }
        assert_eq!(
            lines(&run("面en.tsnow", en_face, extra)),
            got,
            "中英同构：英文形态程序输出须与中文形态逐行相同（{extra:?}）"
        );
    }
}

/// 文法库（2026-12-19 之五）：`库/文法.tsnow`——解析表达式文法带捕获（语法即数据）。
/// ①人工清单：全节点构造器、捕获（捕／组／弃／标／典／调）、整配／寻／全寻、规则递归、左递归（直接与间接）
///   显式报错、零宽重复即止、入参与校验错误面逐字（含数据路径）、数据形文法与 JSON 往返、2000 层嵌套
///   （显式帧栈——宿主递归深度恒定）与 3000 轮重复；中英两形态程序由同一份结构化定义生成，输出逐行相同；
///   树／VM 双后端。②差分：黄金＝本测试内独立的递归匹配器（识别＋捕获，与库的显式帧栈实现互为独立面），
///   确定性生成器产 600 份随机文法与输入，逐份比对本库的成败、止位、捕获与左递归判定。
#[test]
fn grammar_library_peg_data() {
    use std::collections::{BTreeMap, HashSet};
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/peglib");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |name: &str, body: &str, extra: &[&str]| -> String {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(&p)
            .args(extra)
            .current_dir(&dir)
            .env("TANSNOW_LIB", root);
        let o = c.output().unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "{name} 失败：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let lines = |o: &str| -> Vec<String> {
        o.split('\n')
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };

    // ── ① 人工清单（中英程序与 122 行期望由结构化定义生成——手写期望先在四路上逐行核对过）──
        let zh = r#"库 文法 = 【库/文法.tsnow】
库 JSON = 【库/JSON.tsnow】
名 尝试面 = 函数(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
文本：文法.配(文法.若干(文法.域(【0】, 【9】)), 【42abc】)
文本：文法.配(【abc】, 【xabc】, 1)
文本：文法.配(【abc】, 【xabc】, 2)
文本：文法.配(【abc】, 【abc】)
文本：文法.配(【】, 【abc】, 1)
文本：文法.配(3, 【xabc】, 1)
文本：文法.配(4, 【xabc】, 1)
文本：文法.配(0, 【abc】, 3)
文本：文法.配(文法.尾(), 【xabc】, 4)
文本：文法.配(文法.尾(), 【xabc】, 3)
文本：文法.配(文法.任(), 【xabc】, 4)
文本：文法.配(文法.集(【b】), 【abc】)
文本：文法.配(文法.集(【b】), 【abc】, 1)
文本：文法.配(文法.域(【b】, 【c】), 【abc】)
文本：文法.配(文法.域(【b】, 【c】), 【abc】, 1)
文本：文法.配(文法.域(【一】, 【龥】), 【中】)
文本：文法.配(文法.集(【中文】), 【文中】, 1)
文本：文法.配(文法.序(【a】, 文法.可选(【b】), 文法.集(【c】)), 【abc】)
文本：文法.配(文法.序(【a】, 文法.可选(【b】), 文法.集(【c】)), 【ac】)
文本：文法.配(文法.序(【a】, 文法.可选(【b】), 文法.集(【c】)), 【abd】)
文本：文法.配(文法.择(【x】, 【ab】, 【a】), 【abc】)
文本：文法.配(文法.择(【x】, 【ab】), 【abc】)
文本：文法.配(文法.择(【x】, 【bc】), 【abc】)
文本：文法.配(文法.任意(【a】), 【aaab】)
文本：文法.配(文法.若干(【a】), 【b】)
文本：文法.配(文法.若干(【a】), 【aa】)
文本：文法.配(文法.重复(2, 【a】), 【aaab】)
文本：文法.配(文法.重复(2, 【a】), 【a】)
文本：文法.配(文法.之间(2, 3, 【a】), 【aaaa】)
文本：文法.配(文法.之间(2, 3, 【a】), 【aa】)
文本：文法.配(文法.之间(2, 3, 【a】), 【a】)
文本：文法.配(文法.之间(0, 2, 【a】), 【bbb】)
文本：文法.配(文法.序(【a】, 文法.逆(【b】), 文法.任()), 【acb】)
文本：文法.配(文法.序(【a】, 文法.逆(【b】), 文法.任()), 【abc】)
文本：文法.配(文法.序(【a】, 文法.前瞻(【b】), 【b】), 【ab】)
文本：文法.配(文法.序(【a】, 文法.前瞻(【b】), 【b】), 【ac】)
文本：文法.配(文法.任意(文法.可选(【a】)), 【aaa】)
文本：文法.配(文法.任意(文法.可选(【a】)), 【】)
文本：文法.配(文法.序(文法.常量(1), 文法.常量(【x】), 文法.位(), 【ab】, 文法.位()), 【ab】)
文本：文法.配(文法.组(文法.序(文法.常量(1), 文法.常量(2))), 【】)
文本：文法.配(文法.弃(文法.组(文法.序(文法.常量(1), 文法.常量(2)))), 【】)
文本：文法.配(文法.任意(文法.组(文法.捕(文法.序(文法.域(【a】, 【c】), 文法.可选(【!】))))), 【ab!c】)
文本：文法.配(文法.捕(文法.任意(【a】)), 【aaab】)
文本：文法.配(文法.序(文法.捕(文法.任意(【a】)), 文法.捕(文法.任意(【b】))), 【aabbb】)
文本：文法.配(文法.典(文法.序(文法.标(【甲】, 文法.捕(【a】)), 文法.标(【甲】, 文法.捕(【b】)), 文法.标(【乙】, 文法.组(文法.序(文法.常量(1), 文法.常量(2)))))), 【ab】)
文本：文法.配(文法.典(文法.任意(文法.标(【项】, 文法.捕(文法.域(【a】, 【c】))))), 【abc】)
文本：文法.配(文法.典(文法.标(【甲】, 文法.捕(【a】))), 【a】)
文本：文法.配(文法.典(文法.任意(文法.组(文法.常量(1)))), 【】)
文本：文法.配(文法.典(文法.标(【甲】, 文法.组(文法.序(文法.常量(1), 文法.常量(2))))), 【】)
文本：文法.配(文法.调(文法.捕(文法.若干(文法.域(【0】, 【9】))), 函数(件) { 结果 文转数(件[0]) * 2 }), 【21x】)
文本：文法.配(文法.调(【a】, 函数(件) { 结果 假 }), 【a】)
文本：文法.配(文法.调(文法.常量(1), 函数(件) { 结果 件 }), 【】)
文本：文法.配(文法.调(文法.常量(【甲】), 函数(件) { 结果 件[0] }), 【】)
文本：文法.整配(文法.若干(文法.域(【a】, 【c】)), 【abcd】)
文本：文法.整配(文法.若干(文法.域(【a】, 【c】)), 【abc】)
文本：文法.整配(【abc】, 【ab】)
文本：文法.整配(【ab】, 【abc】)
文本：文法.寻(文法.捕(文法.若干(文法.域(【0】, 【9】))), 【ab12cd345】)
文本：文法.寻(文法.捕(文法.若干(文法.域(【0】, 【9】))), 【ab12cd345】, 4)
文本：文法.寻(【z】, 【ab12cd345】)
文本：文法.寻(【z】, 【ab12cd345】, 9)
文本：文法.寻(【】, 【abc】, 1)
文本：文法.全寻(文法.捕(文法.若干(文法.域(【a】, 【z】))), 【ab 12 cd!ef】)
文本：文法.全寻(文法.可选(【a】), 【aab】)
文本：文法.全寻(【aa】, 【aaaa】)
文本：文法.全寻(【a】, 【bbb】)
名 典法 = {【主】: 文法.引(【式】), 【式】: 文法.序(【(】, 文法.任意(文法.引(【式】)), 【)】)}
文本：文法.配(典法, 【()】)
文本：文法.配(典法, 【(())】)
文本：文法.配(典法, 【()()】)
文本：文法.配(典法, 【(()())】)
文本：文法.配(典法, 【((()))】)
文本：文法.配(典法, 【(()),x】)
文本：文法.配(典法, 【x(()),x】)
文本：文法.配(典法, 【x(()),x】, 1)
名 平法 = {【主】: 文法.引(【式】), 【式】: 文法.择(文法.序(【(】, 文法.任意(文法.引(【式】)), 【)】), 文法.若干(文法.域(【a】, 【z】)))}
文本：文法.配(平法, 【a(bc)d】)
文本：文法.配(平法, 【(ab(cd)ef)gh】)
文本：文法.配(平法, 【(ab(cd)ef)gh】, 4)
名 左 = {【主】: 文法.引(【甲】), 【甲】: 文法.择(文法.序(文法.引(【甲】), 【a】), 【b】)}
文本：尝试面(函数() { 结果 文法.配(左, 【ba】) })
名 间左 = {【主】: 文法.引(【甲】), 【甲】: 文法.序(文法.引(【乙】), 【a】), 【乙】: 文法.引(【甲】)}
文本：尝试面(函数() { 结果 文法.配(间左, 【】) })
名 非左 = {【主】: 文法.引(【甲】), 【甲】: 文法.择(文法.序(【b】, 文法.引(【甲】), 【a】), 【b】)}
文本：文法.配(非左, 【bbba】)
文本：文法.配(非左, 【bbbaa】)
文本：尝试面(函数() { 结果 文法.验({【主】: 【a】, 【乙】: [【域】, 【c】, 【a】]}) })
文本：文法.配(文法.任意(文法.可选(文法.常量(【x】))), 【】)
文本：尝试面(函数() { 结果 文法.配(【x】, 【a】, 5) })
文本：尝试面(函数() { 结果 文法.配(【x】, 【a】, -1) })
文本：尝试面(函数() { 结果 文法.配(【x】, 5) })
文本：文法.配(【x】, 【x】)
文本：尝试面(函数() { 结果 文法.验([【甲】, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【域】, 【a】, 【bc】]) })
文本：尝试面(函数() { 结果 文法.验([【域】, 【c】, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【集】, 5]) })
文本：尝试面(函数() { 结果 文法.验([【重复】, -1, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【之间】, 3, 2, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【引】, 【甲】]) })
文本：尝试面(函数() { 结果 文法.验({【乙】: 【a】}) })
文本：尝试面(函数() { 结果 文法.验({【主】: 文法.引(【乙】)}) })
文本：尝试面(函数() { 结果 文法.验([【标】, 5, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【调】, 【a】, 【非函数】]) })
文本：尝试面(函数() { 结果 文法.验([【序】]) })
文本：尝试面(函数() { 结果 文法.验([【任】, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【域】, 【a】]) })
文本：尝试面(函数() { 结果 文法.验([【标】, 【甲】, 【a】, 【b】]) })
文本：尝试面(函数() { 结果 文法.验(-2) })
文本：尝试面(函数() { 结果 文法.验([【序】, 【a】, [【择】]]) })
文本：尝试面(函数() { 结果 文法.验(1.5) })
文本：尝试面(函数() { 结果 文法.验([【标】, 【甲】, [【集】, 1]]) })
文本：尝试面(函数() { 结果 文法.验([【调】, [【域】, 【a】], 【f】]) })
文本：尝试面(函数() { 结果 文法.验([【调】, [【域】, 【a】], 函数(件) { 结果 件 }]) })
文本：尝试面(函数() { 结果 文法.验(空) })
文本：尝试面(函数() { 结果 文法.验([]) })
文本：文法.验(文法.序(【a】, 文法.择(【b】, 【c】)))
文本：尝试面(函数() { 结果 文法.配(文法.标(【甲】, 文法.序(文法.常量(1), 文法.常量(2))), 【】) })
文本：尝试面(函数() { 结果 文法.配(文法.标(【甲】, 【a】), 【a】) })
文本：尝试面(函数() { 结果 文法.配([【引】, 【甲】], 【a】) })
文本：文法.配([【若干】, [【域】, 【0】, 【9】]], 【42abc】)
名 数字 = 文法.若干(文法.域(【0】, 【9】))
名 项 = 文法.典(文法.序(文法.标(【项】, 文法.捕(数字)), 文法.可选(文法.集(【+-】))))
名 列 = 文法.任意(项)
文本：文法.配(列, 【12+7-3】)
文本：文法.验(列)
名 法文 = JSON.编(列)
名 法二 = JSON.解(法文)
文本：文法.配(法二, 【12+7-3】)
文本：长度(法文)
文本：文法.版本
名 深文 = 【】
名 i = 0
当 i < 2000 {
  深文 = 深文 + 【(】
  i += 1
}
名 j = 0
当 j < 2000 {
  深文 = 深文 + 【)】
  j += 1
}
文本：文法.配(典法, 深文)
名 长串 = 【】
名 k = 0
当 k < 3000 {
  长串 = 长串 + 【ab】
  k += 1
}
名 计 = 文法.典(文法.任意(文法.标(【对】, 文法.捕(【ab】))))
名 计果 = 文法.配(计, 长串)
文本：长度(计果[1][0][【对】])
"#;
    let en = r#"mod Grammar = `库/文法.tsnow`
mod JSON = `库/JSON.tsnow`
name attempt = fn(f) {
  name out = ``
  try { out = to_str(f()) } catch (e, code) { out = e + `｜` + code }
  result out
}
text: Grammar.match_at(Grammar.some(Grammar.range(`0`, `9`)), `42abc`)
text: Grammar.match_at(`abc`, `xabc`, 1)
text: Grammar.match_at(`abc`, `xabc`, 2)
text: Grammar.match_at(`abc`, `abc`)
text: Grammar.match_at(``, `abc`, 1)
text: Grammar.match_at(3, `xabc`, 1)
text: Grammar.match_at(4, `xabc`, 1)
text: Grammar.match_at(0, `abc`, 3)
text: Grammar.match_at(Grammar.eos(), `xabc`, 4)
text: Grammar.match_at(Grammar.eos(), `xabc`, 3)
text: Grammar.match_at(Grammar.any_char(), `xabc`, 4)
text: Grammar.match_at(Grammar.set(`b`), `abc`)
text: Grammar.match_at(Grammar.set(`b`), `abc`, 1)
text: Grammar.match_at(Grammar.range(`b`, `c`), `abc`)
text: Grammar.match_at(Grammar.range(`b`, `c`), `abc`, 1)
text: Grammar.match_at(Grammar.range(`一`, `龥`), `中`)
text: Grammar.match_at(Grammar.set(`中文`), `文中`, 1)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.opt(`b`), Grammar.set(`c`)), `abc`)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.opt(`b`), Grammar.set(`c`)), `ac`)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.opt(`b`), Grammar.set(`c`)), `abd`)
text: Grammar.match_at(Grammar.choice(`x`, `ab`, `a`), `abc`)
text: Grammar.match_at(Grammar.choice(`x`, `ab`), `abc`)
text: Grammar.match_at(Grammar.choice(`x`, `bc`), `abc`)
text: Grammar.match_at(Grammar.many(`a`), `aaab`)
text: Grammar.match_at(Grammar.some(`a`), `b`)
text: Grammar.match_at(Grammar.some(`a`), `aa`)
text: Grammar.match_at(Grammar.times(2, `a`), `aaab`)
text: Grammar.match_at(Grammar.times(2, `a`), `a`)
text: Grammar.match_at(Grammar.between(2, 3, `a`), `aaaa`)
text: Grammar.match_at(Grammar.between(2, 3, `a`), `aa`)
text: Grammar.match_at(Grammar.between(2, 3, `a`), `a`)
text: Grammar.match_at(Grammar.between(0, 2, `a`), `bbb`)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.neg(`b`), Grammar.any_char()), `acb`)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.neg(`b`), Grammar.any_char()), `abc`)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.look(`b`), `b`), `ab`)
text: Grammar.match_at(Grammar.seq(`a`, Grammar.look(`b`), `b`), `ac`)
text: Grammar.match_at(Grammar.many(Grammar.opt(`a`)), `aaa`)
text: Grammar.match_at(Grammar.many(Grammar.opt(`a`)), ``)
text: Grammar.match_at(Grammar.seq(Grammar.const(1), Grammar.const(`x`), Grammar.pos(), `ab`, Grammar.pos()), `ab`)
text: Grammar.match_at(Grammar.group(Grammar.seq(Grammar.const(1), Grammar.const(2))), ``)
text: Grammar.match_at(Grammar.drop(Grammar.group(Grammar.seq(Grammar.const(1), Grammar.const(2)))), ``)
text: Grammar.match_at(Grammar.many(Grammar.group(Grammar.cap(Grammar.seq(Grammar.range(`a`, `c`), Grammar.opt(`!`))))), `ab!c`)
text: Grammar.match_at(Grammar.cap(Grammar.many(`a`)), `aaab`)
text: Grammar.match_at(Grammar.seq(Grammar.cap(Grammar.many(`a`)), Grammar.cap(Grammar.many(`b`))), `aabbb`)
text: Grammar.match_at(Grammar.as_dict(Grammar.seq(Grammar.tag(`甲`, Grammar.cap(`a`)), Grammar.tag(`甲`, Grammar.cap(`b`)), Grammar.tag(`乙`, Grammar.group(Grammar.seq(Grammar.const(1), Grammar.const(2)))))), `ab`)
text: Grammar.match_at(Grammar.as_dict(Grammar.many(Grammar.tag(`项`, Grammar.cap(Grammar.range(`a`, `c`))))), `abc`)
text: Grammar.match_at(Grammar.as_dict(Grammar.tag(`甲`, Grammar.cap(`a`))), `a`)
text: Grammar.match_at(Grammar.as_dict(Grammar.many(Grammar.group(Grammar.const(1)))), ``)
text: Grammar.match_at(Grammar.as_dict(Grammar.tag(`甲`, Grammar.group(Grammar.seq(Grammar.const(1), Grammar.const(2))))), ``)
text: Grammar.match_at(Grammar.apply(Grammar.cap(Grammar.some(Grammar.range(`0`, `9`))), fn(v) { result to_num(v[0]) * 2 }), `21x`)
text: Grammar.match_at(Grammar.apply(`a`, fn(v) { result false }), `a`)
text: Grammar.match_at(Grammar.apply(Grammar.const(1), fn(v) { result v }), ``)
text: Grammar.match_at(Grammar.apply(Grammar.const(`甲`), fn(v) { result v[0] }), ``)
text: Grammar.match_all(Grammar.some(Grammar.range(`a`, `c`)), `abcd`)
text: Grammar.match_all(Grammar.some(Grammar.range(`a`, `c`)), `abc`)
text: Grammar.match_all(`abc`, `ab`)
text: Grammar.match_all(`ab`, `abc`)
text: Grammar.search(Grammar.cap(Grammar.some(Grammar.range(`0`, `9`))), `ab12cd345`)
text: Grammar.search(Grammar.cap(Grammar.some(Grammar.range(`0`, `9`))), `ab12cd345`, 4)
text: Grammar.search(`z`, `ab12cd345`)
text: Grammar.search(`z`, `ab12cd345`, 9)
text: Grammar.search(``, `abc`, 1)
text: Grammar.search_all(Grammar.cap(Grammar.some(Grammar.range(`a`, `z`))), `ab 12 cd!ef`)
text: Grammar.search_all(Grammar.opt(`a`), `aab`)
text: Grammar.search_all(`aa`, `aaaa`)
text: Grammar.search_all(`a`, `bbb`)
name parens = {`主`: Grammar.ref(`式`), `式`: Grammar.seq(`(`, Grammar.many(Grammar.ref(`式`)), `)`)}
text: Grammar.match_at(parens, `()`)
text: Grammar.match_at(parens, `(())`)
text: Grammar.match_at(parens, `()()`)
text: Grammar.match_at(parens, `(()())`)
text: Grammar.match_at(parens, `((()))`)
text: Grammar.match_at(parens, `(()),x`)
text: Grammar.match_at(parens, `x(()),x`)
text: Grammar.match_at(parens, `x(()),x`, 1)
name flat = {`主`: Grammar.ref(`式`), `式`: Grammar.choice(Grammar.seq(`(`, Grammar.many(Grammar.ref(`式`)), `)`), Grammar.some(Grammar.range(`a`, `z`)))}
text: Grammar.match_at(flat, `a(bc)d`)
text: Grammar.match_at(flat, `(ab(cd)ef)gh`)
text: Grammar.match_at(flat, `(ab(cd)ef)gh`, 4)
name left = {`主`: Grammar.ref(`甲`), `甲`: Grammar.choice(Grammar.seq(Grammar.ref(`甲`), `a`), `b`)}
text: attempt(fn() { result Grammar.match_at(left, `ba`) })
name indirect = {`主`: Grammar.ref(`甲`), `甲`: Grammar.seq(Grammar.ref(`乙`), `a`), `乙`: Grammar.ref(`甲`)}
text: attempt(fn() { result Grammar.match_at(indirect, ``) })
name notleft = {`主`: Grammar.ref(`甲`), `甲`: Grammar.choice(Grammar.seq(`b`, Grammar.ref(`甲`), `a`), `b`)}
text: Grammar.match_at(notleft, `bbba`)
text: Grammar.match_at(notleft, `bbbaa`)
text: attempt(fn() { result Grammar.validate({`主`: `a`, `乙`: [`域`, `c`, `a`]}) })
text: Grammar.match_at(Grammar.many(Grammar.opt(Grammar.const(`x`))), ``)
text: attempt(fn() { result Grammar.match_at(`x`, `a`, 5) })
text: attempt(fn() { result Grammar.match_at(`x`, `a`, -1) })
text: attempt(fn() { result Grammar.match_at(`x`, 5) })
text: Grammar.match_at(`x`, `x`)
text: attempt(fn() { result Grammar.validate([`甲`, `a`]) })
text: attempt(fn() { result Grammar.validate([`域`, `a`, `bc`]) })
text: attempt(fn() { result Grammar.validate([`域`, `c`, `a`]) })
text: attempt(fn() { result Grammar.validate([`集`, 5]) })
text: attempt(fn() { result Grammar.validate([`重复`, -1, `a`]) })
text: attempt(fn() { result Grammar.validate([`之间`, 3, 2, `a`]) })
text: attempt(fn() { result Grammar.validate([`引`, `甲`]) })
text: attempt(fn() { result Grammar.validate({`乙`: `a`}) })
text: attempt(fn() { result Grammar.validate({`主`: Grammar.ref(`乙`)}) })
text: attempt(fn() { result Grammar.validate([`标`, 5, `a`]) })
text: attempt(fn() { result Grammar.validate([`调`, `a`, `非函数`]) })
text: attempt(fn() { result Grammar.validate([`序`]) })
text: attempt(fn() { result Grammar.validate([`任`, `a`]) })
text: attempt(fn() { result Grammar.validate([`域`, `a`]) })
text: attempt(fn() { result Grammar.validate([`标`, `甲`, `a`, `b`]) })
text: attempt(fn() { result Grammar.validate(-2) })
text: attempt(fn() { result Grammar.validate([`序`, `a`, [`择`]]) })
text: attempt(fn() { result Grammar.validate(1.5) })
text: attempt(fn() { result Grammar.validate([`标`, `甲`, [`集`, 1]]) })
text: attempt(fn() { result Grammar.validate([`调`, [`域`, `a`], `f`]) })
text: attempt(fn() { result Grammar.validate([`调`, [`域`, `a`], fn(v) { result v }]) })
text: attempt(fn() { result Grammar.validate(null) })
text: attempt(fn() { result Grammar.validate([]) })
text: Grammar.validate(Grammar.seq(`a`, Grammar.choice(`b`, `c`)))
text: attempt(fn() { result Grammar.match_at(Grammar.tag(`甲`, Grammar.seq(Grammar.const(1), Grammar.const(2))), ``) })
text: attempt(fn() { result Grammar.match_at(Grammar.tag(`甲`, `a`), `a`) })
text: attempt(fn() { result Grammar.match_at([`引`, `甲`], `a`) })
text: Grammar.match_at([`若干`, [`域`, `0`, `9`]], `42abc`)
name digit = Grammar.some(Grammar.range(`0`, `9`))
name item = Grammar.as_dict(Grammar.seq(Grammar.tag(`项`, Grammar.cap(digit)), Grammar.opt(Grammar.set(`+-`))))
name list = Grammar.many(item)
text: Grammar.match_at(list, `12+7-3`)
text: Grammar.validate(list)
name gtext = JSON.encode(list)
name g2 = JSON.decode(gtext)
text: Grammar.match_at(g2, `12+7-3`)
text: length(gtext)
text: Grammar.version
name deep = ``
name i = 0
while i < 2000 {
  deep = deep + `(`
  i += 1
}
name j = 0
while j < 2000 {
  deep = deep + `)`
  j += 1
}
text: Grammar.match_at(parens, deep)
name long_text = ``
name k = 0
while k < 3000 {
  long_text = long_text + `ab`
  k += 1
}
name count = Grammar.as_dict(Grammar.many(Grammar.tag(`对`, Grammar.cap(`ab`))))
name count_out = Grammar.match_at(count, long_text)
text: length(count_out[1][0][`对`])
"#;
    let want = [
        "[true, [], 2]",
        "[true, [], 4]",
        "[false, 2]",
        "[true, [], 3]",
        "[true, [], 1]",
        "[true, [], 4]",
        "[false, 1]",
        "[true, [], 3]",
        "[true, [], 4]",
        "[false, 3]",
        "[false, 4]",
        "[false, 0]",
        "[true, [], 2]",
        "[false, 0]",
        "[true, [], 2]",
        "[true, [], 1]",
        "[true, [], 2]",
        "[true, [], 3]",
        "[true, [], 2]",
        "[false, 2]",
        "[true, [], 2]",
        "[true, [], 2]",
        "[false, 0]",
        "[true, [], 3]",
        "[false, 0]",
        "[true, [], 2]",
        "[true, [], 2]",
        "[false, 1]",
        "[true, [], 3]",
        "[true, [], 2]",
        "[false, 1]",
        "[true, [], 0]",
        "[true, [], 2]",
        "[false, 2]",
        "[true, [], 2]",
        "[false, 1]",
        "[true, [], 3]",
        "[true, [], 0]",
        "[true, [1, \"x\", 0, 2], 2]",
        "[true, [[1, 2]], 0]",
        "[true, [], 0]",
        "[true, [[\"a\"], [\"b!\"], [\"c\"]], 4]",
        "[true, [\"aaa\"], 3]",
        "[true, [\"aa\", \"bbb\"], 5]",
        "[true, [{\"甲\": [\"a\", \"b\"], \"乙\": [1, 2]}], 2]",
        "[true, [{\"项\": [\"a\", \"b\", \"c\"]}], 3]",
        "[true, [{\"甲\": \"a\"}], 1]",
        "[true, [{}], 0]",
        "[true, [{\"甲\": [1, 2]}], 0]",
        "[true, [42], 2]",
        "[false, 1]",
        "[true, [[1]], 0]",
        "[true, [\"甲\"], 0]",
        "[false, 3]",
        "[true, [], 3]",
        "[false, 0]",
        "[false, 2]",
        "[true, [\"12\"], 2, 4]",
        "[true, [\"345\"], 6, 9]",
        "[false, 9]",
        "[false, 9]",
        "[true, [], 1, 1]",
        "[[0, 2, [\"ab\"]], [6, 8, [\"cd\"]], [9, 11, [\"ef\"]]]",
        "[[0, 1, []], [1, 2, []], [2, 2, []], [3, 3, []]]",
        "[[0, 2, []], [2, 4, []]]",
        "[]",
        "[true, [], 2]",
        "[true, [], 4]",
        "[true, [], 2]",
        "[true, [], 6]",
        "[true, [], 6]",
        "[true, [], 4]",
        "[false, 0]",
        "[true, [], 5]",
        "[true, [], 1]",
        "[true, [], 10]",
        "[true, [], 6]",
        "文法 无效：左递归——规则「甲」在位 0 处又引用自己｜自定",
        "文法 无效：左递归——规则「甲」在位 0 处又引用自己｜自定",
        "[true, [], 1]",
        "[true, [], 5]",
        "文法 无效：乙「域」须是 起 止 两个单字且起不晚于止｜自定",
        "[true, [\"x\"], 0]",
        "文法 无效：起须在 0..长度（长度 1），得到 5｜自定",
        "文法 无效：起须在 0..长度（长度 1），得到 -1｜自定",
        "文法 无效：文须是文字，得到 数｜自定",
        "[true, [], 1]",
        "文法 无效：主 的标签「甲」未知｜自定",
        "文法 无效：主「域」须是 起 止 两个单字且起不晚于止｜自定",
        "文法 无效：主「域」须是 起 止 两个单字且起不晚于止｜自定",
        "文法 无效：主「集」须是文字，得到 数｜自定",
        "文法 无效：主「重复」的次数须是非负整数｜自定",
        "文法 无效：主「之间」须是 少 多 两个非负整数且少不多于多｜自定",
        "文法 无效：主 引用了未定义的规则「甲」｜自定",
        "文法 无效：文法缺「主」规则｜自定",
        "文法 无效：主 引用了未定义的规则「乙」｜自定",
        "文法 无效：主「标」的键须是文字，得到 数｜自定",
        "文法 无效：主「调」的第二项须是函数，得到 文字｜自定",
        "文法 无效：主「序」须至少 1 项，得到 0 项｜自定",
        "文法 无效：主「任」须恰 0 项，得到 1 项｜自定",
        "文法 无效：主「域」须恰 2 项，得到 1 项｜自定",
        "文法 无效：主「标」须恰 2 项，得到 3 项｜自定",
        "文法 无效：主 的整数式须是非负整数，得到 -2｜自定",
        "文法 无效：主/2「择」须至少 1 项，得到 0 项｜自定",
        "文法 无效：主 的整数式须是非负整数，得到 1.5｜自定",
        "文法 无效：主/标「集」须是文字，得到 数｜自定",
        "文法 无效：主「调」的第二项须是函数，得到 文字｜自定",
        "文法 无效：主/调「域」须恰 2 项，得到 1 项｜自定",
        "文法 无效：主 须是式（文字／非负整数／以标签开头的数组），得到 空｜自定",
        "文法 无效：主 须是式（文字／非负整数／以标签开头的数组），得到 数组｜自定",
        "true",
        "文法 无效：「标」须恰得一值，得到 2 个（位 0）｜自定",
        "文法 无效：「标」须恰得一值，得到 0 个（位 0）｜自定",
        "文法 无效：主 引用了未定义的规则「甲」｜自定",
        "[true, [], 2]",
        "[true, [{\"项\": \"12\"}, {\"项\": \"7\"}, {\"项\": \"3\"}], 6]",
        "true",
        "[true, [{\"项\": \"12\"}, {\"项\": \"7\"}, {\"项\": \"3\"}], 6]",
        "73",
        "1",
        "[true, [], 4000]",
        "3000",
    ];

    let backends: [&[&str]; 2] = [&[], &["--tree"]];
    for extra in backends {
        let got = lines(&run("面.tsnow", zh, extra));
        assert_eq!(got.len(), want.len(), "人工清单行数（{extra:?}）");
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            assert_eq!(g, w, "人工清单第 {i} 行（{extra:?}）");
        }
        assert_eq!(
            lines(&run("面en.tsnow", en, extra)),
            got,
            "中英同构：英文形态程序输出须与中文形态逐行相同（{extra:?}）"
        );
    }

    // ── ② 差分：独立的递归匹配器 ──
    #[derive(Clone, Debug, PartialEq)]
    enum Cap {
        S(String),
        I(i64),
        A(Vec<Cap>),
    }
    #[derive(Clone, Debug)]
    enum P {
        Lit(String),
        Chars(usize),
        Seq(Vec<P>),
        Choice(Vec<P>),
        Many(Box<P>),
        Some_(Box<P>),
        Opt(Box<P>),
        Times(usize, Box<P>),
        Between(usize, usize, Box<P>),
        Not(Box<P>),
        Look(Box<P>),
        Set(String),
        Range(char, char),
        Any,
        Eos,
        Cap(Box<P>),
        Group(Box<P>),
        Drop(Box<P>),
        Const(Cap),
        Pos,
        Ref(String),
    }
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 17
        }
        fn rnd(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    type Act = HashSet<(String, usize)>;
    struct Ctx<'a> {
        g: &'a Rules,
        t: &'a [char],
        act: Act,
    }
    type Rules = BTreeMap<String, P>;

    fn rep(
        q: &P,
        lo: i64,
        hi: i64,
        cx: &mut Ctx,
        pos: usize,
        caps: &mut Vec<Cap>,
    ) -> Result<Option<usize>, ()> {
        let base = caps.len();
        if hi == 0 {
            return Ok(Some(pos));
        }
        let mut p = pos;
        let mut count = 0i64;
        loop {
            match m(q, cx, p, caps)? {
                None => break,
                Some(nq) => {
                    if nq == p {
                        // 零宽轮（该轮捕获保留）：无界（hi<0，任意／若干）即止；
                        // 有界（可选／重复／之间）计次并须做满下限才止。
                        if hi < 0 {
                            return Ok(Some(nq));
                        }
                        count += 1;
                        if count >= lo {
                            return Ok(Some(p));
                        }
                        continue;
                    }
                    p = nq;
                    count += 1;
                    if hi >= 0 && count >= hi {
                        return Ok(Some(p));
                    }
                }
            }
        }
        if count >= lo {
            Ok(Some(p))
        } else {
            caps.truncate(base);
            Ok(None)
        }
    }

    fn m(
        p: &P,
        cx: &mut Ctx,
        pos: usize,
        caps: &mut Vec<Cap>,
    ) -> Result<Option<usize>, ()> {
        let g = cx.g;
        let t = cx.t;
        let base = caps.len();
        let r = match p {
            P::Lit(s) => {
                let n = s.chars().count();
                if pos + n <= t.len() && t[pos..pos + n].iter().collect::<String>() == *s {
                    Some(pos + n)
                } else {
                    None
                }
            }
            P::Chars(n) => {
                if pos + n <= t.len() {
                    Some(pos + n)
                } else {
                    None
                }
            }
            P::Seq(ps) => {
                let mut q = pos;
                let mut ok = true;
                for x in ps {
                    match m(x, cx, q, caps)? {
                        Some(nq) => q = nq,
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    Some(q)
                } else {
                    None
                }
            }
            P::Choice(ps) => {
                let mut hit = None;
                for x in ps {
                    if let Some(nq) = m(x, cx, pos, caps)? {
                        hit = Some(nq);
                        break;
                    }
                }
                hit
            }
            P::Many(q) => rep(q, 0, -1, cx, pos, caps)?,
            P::Some_(q) => rep(q, 1, -1, cx, pos, caps)?,
            P::Opt(q) => rep(q, 0, 1, cx, pos, caps)?,
            P::Times(n, q) => rep(q, *n as i64, *n as i64, cx, pos, caps)?,
            P::Between(lo, hi, q) => rep(q, *lo as i64, *hi as i64, cx, pos, caps)?,
            P::Not(q) => match m(q, cx, pos, caps)? {
                Some(_) => {
                    caps.truncate(base);
                    None
                }
                None => Some(pos),
            },
            P::Look(q) => match m(q, cx, pos, caps)? {
                Some(_) => {
                    caps.truncate(base);
                    Some(pos)
                }
                None => None,
            },
            P::Set(s) => {
                if pos < t.len() && s.contains(t[pos]) {
                    Some(pos + 1)
                } else {
                    None
                }
            }
            P::Range(a, b) => {
                if pos < t.len() && *a <= t[pos] && t[pos] <= *b {
                    Some(pos + 1)
                } else {
                    None
                }
            }
            P::Any => {
                if pos < t.len() {
                    Some(pos + 1)
                } else {
                    None
                }
            }
            P::Eos => {
                if pos == t.len() {
                    Some(pos)
                } else {
                    None
                }
            }
            P::Cap(q) => match m(q, cx, pos, caps)? {
                Some(nq) => {
                    let s: String = t[pos..nq].iter().collect();
                    caps.truncate(base);
                    caps.push(Cap::S(s));
                    Some(nq)
                }
                None => None,
            },
            P::Group(q) => match m(q, cx, pos, caps)? {
                Some(nq) => {
                    let inner = caps[base..].to_vec();
                    caps.truncate(base);
                    caps.push(Cap::A(inner));
                    Some(nq)
                }
                None => None,
            },
            P::Drop(q) => match m(q, cx, pos, caps)? {
                Some(nq) => {
                    caps.truncate(base);
                    Some(nq)
                }
                None => None,
            },
            P::Const(c) => {
                caps.push(c.clone());
                Some(pos)
            }
            P::Pos => {
                caps.push(Cap::I(pos as i64));
                Some(pos)
            }
            P::Ref(name) => {
                let key = (name.clone(), pos);
                if cx.act.contains(&key) {
                    return Err(()); // 左递归：同规则同位再入
                }
                cx.act.insert(key);
                let body = g.get(name).unwrap().clone();
                let r = m(&body, cx, pos, caps);
                cx.act.remove(&(name.clone(), pos));
                r?
            }
        };
        if r.is_none() {
            caps.truncate(base); // 报失败的节点只留下它进来时已有的捕获
        }
        Ok(r)
    }

    /// 文法生成：depth＝还可下探的层数；scope＝可引用的规则数（序号小于 scope 的规则 r0…；为 0 时改产常量捕获）
    fn gen(r: &mut Lcg, depth: u32, scope: usize) -> P {
        let leaf = depth == 0 || r.rnd(100) < 32;
        if leaf {
            let abc = ['a', 'b', 'c'];
            return match r.rnd(4) {
                0 => {
                    let k = r.rnd(3) as usize;
                    P::Lit((0..k).map(|_| abc[r.rnd(3) as usize]).collect())
                }
                1 => P::Chars(r.rnd(3) as usize),
                2 => P::Set((0..1 + r.rnd(3) as usize).map(|_| abc[r.rnd(3) as usize]).collect()),
                _ => P::Range('a', abc[r.rnd(3) as usize]),
            };
        }
        let d = depth - 1;
        match r.rnd(18) {
            0 | 1 => P::Seq((0..1 + r.rnd(3)).map(|_| gen(r, d, scope)).collect()),
            2 => P::Choice((0..1 + r.rnd(3)).map(|_| gen(r, d, scope)).collect()),
            3 => P::Many(Box::new(gen(r, d, scope))),
            4 => P::Some_(Box::new(gen(r, d, scope))),
            5 => P::Opt(Box::new(gen(r, d, scope))),
            6 => P::Times(r.rnd(3) as usize, Box::new(gen(r, d, scope))),
            7 => {
                let lo = r.rnd(3) as usize;
                P::Between(lo, lo + r.rnd(3) as usize, Box::new(gen(r, d, scope)))
            }
            8 => P::Not(Box::new(gen(r, d, scope))),
            9 => P::Look(Box::new(gen(r, d, scope))),
            10 => P::Any,
            11 => P::Eos,
            12 => P::Cap(Box::new(gen(r, d, scope))),
            13 => P::Group(Box::new(gen(r, d, scope))),
            14 => P::Drop(Box::new(gen(r, d, scope))),
            15 => P::Const(Cap::I(r.rnd(3) as i64)),
            16 => P::Pos,
            _ => {
                if scope > 0 {
                    let name = format!("r{}", r.rnd(scope as u64));
                    match r.rnd(4) {
                        // 左递归形：引用落在序列之首（直接，或经择落在首备选之首）——同位再入须判左递归
                        0 => P::Seq(vec![P::Ref(name), P::Lit("a".to_string())]),
                        1 => P::Choice(vec![
                            P::Seq(vec![P::Ref(name), P::Lit("b".to_string())]),
                            P::Lit("c".to_string()),
                        ]),
                        _ => P::Ref(name),
                    }
                } else {
                    P::Const(Cap::S(format!("k{}", r.rnd(3))))
                }
            }
        }
    }

    fn lit(s: &str) -> String {
        format!("【{}】", s)
    }
    fn node(tag: &str, items: Vec<String>) -> String {
        format!("[【{}】{}]", tag, items.iter().map(|s| format!(", {s}")).collect::<String>())
    }
    fn cap_text(c: &Cap) -> String {
        match c {
            Cap::S(s) => format!("\"{s}\""),
            Cap::I(i) => i.to_string(),
            Cap::A(v) => format!("[{}]", v.iter().map(cap_text).collect::<Vec<_>>().join(", ")),
        }
    }
    fn emit(p: &P) -> String {
        match p {
            P::Lit(s) => lit(s),
            P::Chars(n) => n.to_string(),
            P::Seq(v) => node("序", v.iter().map(emit).collect()),
            P::Choice(v) => node("择", v.iter().map(emit).collect()),
            P::Many(q) => node("任意", vec![emit(q)]),
            P::Some_(q) => node("若干", vec![emit(q)]),
            P::Opt(q) => node("可选", vec![emit(q)]),
            P::Times(n, q) => node("重复", vec![n.to_string(), emit(q)]),
            P::Between(lo, hi, q) => node("之间", vec![lo.to_string(), hi.to_string(), emit(q)]),
            P::Not(q) => node("逆", vec![emit(q)]),
            P::Look(q) => node("前瞻", vec![emit(q)]),
            P::Set(s) => node("集", vec![lit(s)]),
            P::Range(a, b) => node("域", vec![lit(&a.to_string()), lit(&b.to_string())]),
            P::Any => node("任", vec![]),
            P::Eos => node("尾", vec![]),
            P::Cap(q) => node("捕", vec![emit(q)]),
            P::Group(q) => node("组", vec![emit(q)]),
            P::Drop(q) => node("弃", vec![emit(q)]),
            P::Const(c) => node("常量", vec![match c {
                Cap::S(s) => lit(s),
                Cap::I(i) => i.to_string(),
                Cap::A(_) => unreachable!(),
            }]),
            P::Pos => node("位", vec![]),
            P::Ref(name) => node("引", vec![lit(name)]),
        }
    }

    let mut r = Lcg(0x5EED_2026_1219);
    let mut cur = String::from(
        "库 文法 = 【库/文法.tsnow】\n名 尝试面 = 函数(函) {\n  名 果 = 【】\n  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }\n  结果 果\n}\n",
    );
    let mut want: Vec<String> = Vec::new();
    let (mut n_ok, mut n_fail, mut n_lr) = (0usize, 0usize, 0usize);
    for _ in 0..600 {
        let any_ref = r.rnd(6) as usize;
        // 任意引用（可成环——触发左递归）或只引用序号更小的规则（无环）
        let nrules = if any_ref > 0 { 1 + r.rnd(2) as usize } else { r.rnd(3) as usize };
        let mut rules: Rules = BTreeMap::new();
        for i in 0..nrules {
            let reach = if any_ref > 0 { nrules } else { i };
            let mut body = gen(&mut r, 3, reach);
            if any_ref > 0 {
                // 三分之一：自身引用居首（直接左递归形）；三分之一：引用下一规则居首——相邻两条规则都如此即首尾成环（间接左递归形）
                match r.rnd(3) {
                    0 => body = P::Choice(vec![
                        P::Seq(vec![P::Ref(format!("r{i}")), P::Lit("a".to_string())]),
                        body,
                    ]),
                    1 if nrules >= 2 => {
                        let nxt = format!("r{}", (i + 1) % nrules);
                        body = P::Choice(vec![
                            P::Seq(vec![P::Ref(nxt), P::Lit("b".to_string())]),
                            body,
                        ]);
                    }
                    _ => {}
                }
            }
            rules.insert(format!("r{i}"), body);
        }
        let root = gen(&mut r, 3, nrules);
        rules.insert("主".to_string(), root);
        let text: String = (0..r.rnd(9)).map(|_| ['a', 'b', 'c'][r.rnd(4) as usize % 3]).collect();
        let t: Vec<char> = text.chars().collect();
        let mut caps = Vec::new();
        let act: Act = HashSet::new();
        let expect = match m(&rules["主"], &mut Ctx { g: &rules, t: &t, act }, 0, &mut caps) {
            Err(()) => {
                n_lr += 1;
                "LR".to_string()
            }
            Ok(None) => {
                n_fail += 1;
                "FAIL".to_string()
            }
            Ok(Some(k)) => {
                n_ok += 1;
                format!(
                    "[true, [{}], {k}]",
                    caps.iter().map(cap_text).collect::<Vec<_>>().join(", ")
                )
            }
        };
        let grammar = format!(
            "{{{}}}",
            rules
                .iter()
                .map(|(k, v)| format!("{}: {}", lit(k), emit(v)))
                .collect::<Vec<_>>()
                .join(", ")
        );
        cur.push_str(&format!(
            "文本：尝试面(函数() {{ 结果 文法.配({grammar}, {}) }})\n",
            lit(&text)
        ));
        want.push(expect);
    }
    assert!(n_ok >= 200 && n_fail >= 100 && n_lr >= 10, "差分语料分布须三类皆备：成 {n_ok} 败 {n_fail} 左递归 {n_lr}");
    eprintln!("文法库差分：成 {n_ok} 败 {n_fail} 左递归 {n_lr}（600 份随机文法）");
    for extra in backends {
        let got = lines(&run("差分.tsnow", &cur, extra));
        assert_eq!(got.len(), want.len(), "差分行数（{extra:?}）");
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            match w.as_str() {
                "LR" => assert!(g.contains("左递归"), "差分第 {i} 份应判左递归，得 {g}（{extra:?}）"),
                "FAIL" => assert!(g.starts_with("[false, "), "差分第 {i} 份应失败，得 {g}（{extra:?}）"),
                _ => assert_eq!(g, w, "差分第 {i} 份（{extra:?}）"),
            }
        }
    }
}

/// JSONPath 子集库（`库/JSON路径.tsnow`，第三十八件）——RFC 9535 一致性套件差分闸＋人工面。
/// 夹具：`tests/fixtures/jsonpath-cts/cts.json`（BSD-2 原文，SHA-256 钉）＋ LICENSE／NOTICE。
/// 753 例：749 通过＋4 明示未支持（`\p{Lu}`／`\P{Lu}` 四例，逐名在册）；无效例比 `验` 报错；
/// 有效例比 `查`／`查路径` 与预期（多合法结果例任一相符）；树／VM 双后端输出逐字节同。
/// 人工面：规范路径转义、I-JSON 精确范围两侧、良型错例、未支持扩展显式报错、`查节点`。
#[test]
fn jsonpath_library_rfc9535_cts() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let fix = root.join("tests/fixtures/jsonpath-cts");
    let cts = std::fs::read(fix.join("cts.json")).expect("cts.json 在册");
    assert_eq!(cts.len(), 246_479, "cts.json 字节数锚");
    assert_eq!(
        tansnow::sha256::sha256_hex(&cts),
        "9041d15d892e65c6ded600581abed3c2fa988c3987e4dff91db90e5a2eede858",
        "cts.json SHA-256 锚——套件版本变更须同批重钉"
    );
    for f in ["LICENSE", "NOTICE"] {
        assert!(fix.join(f).is_file(), "套件许可文件须在册：{f}");
    }
    const DRIVER: &str = r####"库 JSON = 【库/JSON.tsnow】
库 JSON路径 = 【库/JSON路径.tsnow】

函数 深等(a, b) {
  如果 类型(a) != 类型(b) {
    结果 假
  }
  名 类 = 类型(a)
  如果 类 == 【空】 {
    结果 真
  }
  如果 类 == 【数】 或 类 == 【文字】 或 类 == 【真假值】 {
    结果 a == b
  }
  如果 类 == 【数组】 {
    如果 长度(a) != 长度(b) {
      结果 假
    }
    名 i = 0
    当 i < 长度(a) {
      如果 非 深等(a[i], b[i]) {
        结果 假
      }
      i += 1
    }
    结果 真
  }
  如果 类 == 【字典】 {
    如果 长度(a) != 长度(b) {
      结果 假
    }
    循环 k 于 a {
      如果 非 含(b, k) {
        结果 假
      }
      如果 非 深等(a[k], b[k]) {
        结果 假
      }
    }
    结果 真
  }
  结果 假
}

名 键selector = 【selector】
名 键tests = 【tests】
名 键name = 【name】
名 键inv = 【invalid_selector】
名 键doc = 【document】
名 键results = 【results】
名 键rpaths = 【results_paths】
名 键result = 【result】
名 键path = 【result_paths】
名 全 = JSON.解(读文件(【cts.json】))
名 列 = 全【键tests】
名 总数 = 长度(列)
名 过 = 0
名 未支 = []
名 败 = []
循环 例 于 列 {
  名 例名 = 例【键name】
  名 择 = 例【键selector】
  名 无效 = 含(例, 键inv)
  如果 无效 {
    名 抛 = 假
    尝试 { JSON路径.验(择) } 接住 (e, 码) { 抛 = 真 }
    如果 抛 {
      过 += 1
    } 否则 {
      追加(败, 例名 + 【（无效例未报错）】)
    }
    继续
  }
  名 抛 = 假
  尝试 { JSON路径.验(择) } 接住 (e, 码) { 抛 = 真 }
  如果 抛 {
    追加(败, 例名 + 【（有效例验错）】)
    继续
  }
  名 数据 = 例【键doc】
  名 跳 = 假
  名 实值 = []
  名 实路 = []
  尝试 {
    实值 = JSON路径.查(择, 数据)
    实路 = JSON路径.查路径(择, 数据)
  } 接住 (e, 码) {
    如果 查找(e, 【暂不支持】) >= 0 {
      追加(未支, 例名)
    } 否则 {
      追加(败, 例名 + 【（求值抛错）】)
    }
    跳 = 真
  }
  如果 跳 {
    继续
  }
  如果 含(例, 键results) {
    名 中 = 假
    名 选 = 例【键results】
    名 路选 = 例【键rpaths】
    名 i = 0
    当 i < 长度(选) {
      如果 深等(实值, 选[i]) 且 深等(实路, 路选[i]) {
        中 = 真
        跳出
      }
      i += 1
    }
    如果 中 {
      过 += 1
    } 否则 {
      追加(败, 例名 + 【（多结果不符）】)
    }
  } 否则 {
    如果 深等(实值, 例【键result】) 且 深等(实路, 例【键path】) {
      过 += 1
    } 否则 {
      追加(败, 例名 + 【（结果不符）】)
    }
  }
}
文本：转字(总数)
文本：转字(过)
文本：JSON.编(未支)
文本：JSON.编(败)
"####;
    const FACE: &str = r####"库 JSON路径 = 【库/JSON路径.tsnow】
库 JSON = 【库/JSON.tsnow】
名 数据 = {}
数据[【a'b】] = 1
数据[【a】 + 【\\】 + 【b】] = 2
数据[【x】 + 字符(10) + 【y】] = 3
数据[【t】 + 字符(9)] = 4
数据[字符(1)] = 5
数据[【é】] = 6
文本：连接(JSON路径.查路径(【$.*】, 数据), 【|】)
文本：JSON.编(JSON路径.查节点(【$.a[1]】, {【a】: [10, 20]}))
文本：JSON.编(JSON路径.查(【$[9007199254740991]】, [1, 2]))
文本：JSON.编(JSON路径.查(【$[-9007199254740991]】, [1, 2]))
文本：JSON.编(JSON路径.查(【$[::9007199254740991]】, [1, 2, 3]))
文本：JSON.编(JSON路径.查(【$[::-9007199254740991]】, [1, 2, 3]))
文本：JSON.编(JSON路径.查(【$[?@ > 1]】, [1, 2, 3]))
尝试 { JSON路径.验(【$[9007199254740992]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.验(【$[-9007199254740992]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.验(【$[?length(@.*) < 3]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.验(【$[?count(1) == 1]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.验(【$[?match(@.a, 'x') == true]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.验(【$[?value(@.a)]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.验(【$[?bar(@)]】) } 接住 (e, 码) { 文本：e }
尝试 { JSON路径.查(【$[?match(@, '\\\\p\{Lu\}')]】, [【A】]) } 接住 (e, 码) { 文本：e }
尝试 { 文本：转字(JSON路径.验(【$.a[0:2]?@.b】)) } 接住 (e, 码) { 文本：e }
文本：JSON.编(JSON路径.查(【$[?search(@, 'b')]】, [【ab】, 【c】, 【b】]))
"####;
    const EXPECT_UNSUP: &str = r####"["functions, match, filter, match function, unicode char class, uppercase","functions, match, filter, match function, unicode char class negated, uppercase","functions, search, filter, search function, unicode char class, uppercase","functions, search, filter, search function, unicode char class negated, uppercase"]"####;
    const FACE_OUT: &str = r####"$['a\'b']|$['a\\b']|$['x\ny']|$['t\t']|$['\u0001']|$['é']
[["$['a'][1]",20]]
[]
[]
[1]
[3]
[2,3]
JSON路径 无效：整数超出精确范围（第 19 列）
JSON路径 无效：整数超出精确范围（第 20 列）
JSON路径 无效：函数 length 第 1 个实参类型不符（第 15 列）
JSON路径 无效：函数 count 第 1 个实参类型不符（第 12 列）
JSON路径 无效：比较项须为值类型（第 22 列）
JSON路径 无效：函数不可作存在测试（第 14 列）
JSON路径 无效：未知函数 bar（第 7 列）
JSON路径 暂不支持：I-Regexp 扩展构造
JSON路径 无效：查询残留未识别内容（第 9 列）
["ab","b"]
"####;
    let dir = root.join("build/vm-sandbox/jsonpathcts");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cts.json"), &cts).unwrap();
    std::fs::write(dir.join("driver.tsnow"), DRIVER).unwrap();
    std::fs::write(dir.join("face.tsnow"), FACE).unwrap();
    let run = |file: &str, extra: &[&str]| -> (String, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(file)
            .args(extra)
            .current_dir(&dir)
            .env("TANSNOW_LIB", root);
        let o = c.output().unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    for extra in [vec![], vec!["--tree"]] {
        let (o, e) = run("driver.tsnow", &extra);
        assert!(e.is_empty(), "驱动 stderr 须空（{extra:?}）：{e}");
        let ls: Vec<&str> = o.lines().collect();
        assert_eq!(ls.len(), 4, "驱动输出四行（{extra:?}）：{o}");
        assert_eq!(ls[0], "753", "套件总例数");
        assert_eq!(ls[1], "749", "通过数须＝753−4（明示未支持）");
        assert_eq!(ls[2], EXPECT_UNSUP, "未支持例须逐名在册（{extra:?}）");
        assert_eq!(ls[3], "[]", "失败例须空（{extra:?}）");
        let (fo, fe) = run("face.tsnow", &extra);
        assert!(fe.is_empty(), "人工面 stderr 须空（{extra:?}）：{fe}");
        assert_eq!(fo, FACE_OUT, "人工面输出逐行（{extra:?}）");
    }
}

/// 简繁库（2026-12-20 简繁批）：CLDR 46 Simplified-Traditional.xml 官方夹具差分。
/// 夹具钉：tests/fixtures/cldr-46/Simplified-Traditional.xml（56,108 B；SHA-256 由 自举/生成简繁表.py 固定）。
/// 黄金：独立解析 4,212 条无变量直接规则（↔ 双向、→ 仅简转繁、← 仅繁转简），拆出
/// 简→繁 2,789 字／857 词、繁→简 3,080 字／878 词；全表逐项跑 `库/简繁.tsnow`；
/// 9 条上下文规则显式记债（不静默当已支持）；树／VM 双后端逐行一致。
#[test]
fn chinese_variant_library_cldr() {
    use std::collections::BTreeMap;
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/jianfan_cldr");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let xml = std::fs::read_to_string(root.join("tests/fixtures/cldr-46/Simplified-Traditional.xml")).unwrap();
    assert!(xml.contains("source=\"Hans\" target=\"Hant\""), "CLDR 简繁规则夹具头形");
    let block = xml.split("<tRule>").nth(1).expect("tRule 起").split("</tRule>").next().unwrap();
    let mut simple: Vec<(String, char, String)> = Vec::new();
    let mut complex: Vec<String> = Vec::new();
    for raw in block.lines() {
        let ln = raw.split('#').next().unwrap().trim();
        if ln.is_empty() {
            continue;
        }
        for part in ln.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if part.chars().any(|c| "$[]{}<>\"\\&|".contains(c)) {
                complex.push(part.to_string());
                continue;
            }
            let chars: Vec<char> = part.chars().collect();
            let arrows: Vec<(usize, char)> = chars
                .iter()
                .enumerate()
                .filter(|(_, c)| "↔→←".contains(**c))
                .map(|(i, c)| (i, *c))
                .collect();
            assert_eq!(arrows.len(), 1, "未识别规则：{part}");
            let (idx, arrow) = arrows[0];
            if idx == 0 || idx + 1 == chars.len() {
                panic!("空边规则：{part}");
            }
            let a: String = chars[..idx].iter().collect();
            let b: String = chars[idx + 1..].iter().collect();
            simple.push((a, arrow, b));
        }
    }
    assert_eq!(simple.len(), 4212, "CLDR 46 无变量直接规则数锚");
    assert_eq!(complex.len(), 9, "CLDR 46 上下文/变量规则数锚");
    for need in ["$SCDigit = [零一二三四五六七八九十百千万亿两]", "$SCDigit { 只 → 隻"] {
        assert!(complex.iter().any(|s| s == need), "上下文规则缺：{need}");
    }
    let mut fwd_c: BTreeMap<char, char> = BTreeMap::new();
    let mut fwd_p: BTreeMap<String, String> = BTreeMap::new();
    let mut rev_c: BTreeMap<char, char> = BTreeMap::new();
    let mut rev_p: BTreeMap<String, String> = BTreeMap::new();
    for (a, arrow, b) in &simple {
        let ac: Vec<char> = a.chars().collect();
        let bc: Vec<char> = b.chars().collect();
        if (*arrow == '↔' || *arrow == '→') && a != b {
            if ac.len() == 1 && bc.len() == 1 {
                if let Some(old) = fwd_c.insert(ac[0], bc[0]) {
                    assert_eq!(old, bc[0], "简→繁字冲突：{a}");
                }
            } else if let Some(old) = fwd_p.insert(a.clone(), b.clone()) {
                assert_eq!(&old, b, "简→繁词冲突：{a}");
            }
        }
        if (*arrow == '↔' || *arrow == '←') && a != b {
            if ac.len() == 1 && bc.len() == 1 {
                if let Some(old) = rev_c.insert(bc[0], ac[0]) {
                    assert_eq!(old, ac[0], "繁→简字冲突：{b}");
                }
            } else if let Some(old) = rev_p.insert(b.clone(), a.clone()) {
                assert_eq!(&old, a, "繁→简词冲突：{b}");
            }
        }
    }
    assert_eq!(fwd_c.len(), 2789, "简→繁字表数锚");
    assert_eq!(rev_c.len(), 3080, "繁→简字表数锚");
    assert_eq!(fwd_p.len(), 857, "简→繁词表数锚");
    assert_eq!(rev_p.len(), 878, "繁→简词表数锚");
    assert_eq!(fwd_c.get(&'万'), Some(&'萬'));
    assert_eq!(fwd_c.get(&'发'), Some(&'發'));
    assert_eq!(fwd_c.get(&'干'), Some(&'乾'));
    assert_eq!(fwd_c.get(&'只'), None, "只 须由短语／调用方词表决定，不硬改");
    assert_eq!(rev_c.get(&'發'), Some(&'发'));
    assert_eq!(rev_c.get(&'隻'), Some(&'只'));
    assert_eq!(rev_c.get(&'乾'), Some(&'干'));
    assert_eq!(fwd_p.get("头发").map(String::as_str), Some("頭髮"));
    assert_eq!(fwd_p.get("船只").map(String::as_str), Some("船隻"));
    assert_eq!(fwd_p.get("台风").map(String::as_str), Some("颱風"));
    assert_eq!(fwd_p.get("干面").map(String::as_str), Some("乾麵"));
    let lib = std::fs::read_to_string(root.join("库/简繁.tsnow")).unwrap();
    std::fs::write(dir.join("简繁.tsnow"), &lib).unwrap();
    let write_list = |name: &str, items: Vec<String>| {
        std::fs::write(dir.join(name), items.join("\n")).unwrap();
    };
    write_list("繁字.txt", fwd_c.keys().map(|c| c.to_string()).collect());
    write_list("简字.txt", rev_c.keys().map(|c| c.to_string()).collect());
    write_list("繁词.txt", fwd_p.keys().cloned().collect());
    write_list("简词.txt", rev_p.keys().cloned().collect());
    let prog = r#"库 简繁 = 【简繁.tsnow】
名 隔 = 字符(9)
循环 字 于 拆行(读文件(【繁字.txt】)) {
  文本：简繁.繁(字) + 隔 + 转字(简繁.有繁(字))
}
循环 字 于 拆行(读文件(【简字.txt】)) {
  文本：简繁.简(字) + 隔 + 转字(简繁.有简(字))
}
循环 词 于 拆行(读文件(【繁词.txt】)) {
  文本：简繁.繁(词)
}
循环 词 于 拆行(读文件(【简词.txt】)) {
  文本：简繁.简(词)
}"#;
    std::fs::write(dir.join("主.tsnow"), prog).unwrap();
    let mut want: Vec<String> = Vec::new();
    for target in fwd_c.values() {
        want.push(format!("{target}\t{}", true));
    }
    for target in rev_c.values() {
        want.push(format!("{target}\t{}", true));
    }
    for v in fwd_p.values() {
        want.push(v.clone());
    }
    for v in rev_p.values() {
        want.push(v.clone());
    }
    assert_eq!(want.len(), 2789 + 3080 + 857 + 878);
    let backends: [&[&str]; 2] = [&[], &["--tree"]];
    for extra in backends {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(dir.join("主.tsnow"))
            .args(extra)
            .current_dir(&dir)
            .env("TANSNOW_LIB", root);
        let o = c.output().unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "简繁全表运行失败（{extra:?}）：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        let got: Vec<String> = out
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        assert_eq!(got.len(), want.len(), "简繁全表行数（{extra:?}）");
        let mut bad: Vec<String> = Vec::new();
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            if g != w && bad.len() < 8 {
                bad.push(format!("第 {i} 行得 {g:?} 期 {w:?}"));
            }
        }
        assert!(bad.is_empty(), "简繁全表不符（{extra:?}）：{}", bad.join("；"));
    }
}

#[test]
fn gb18030_library_whatwg() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/gb18030_whatwg");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let idx_text = std::fs::read_to_string(root.join("tests/fixtures/whatwg-gb18030/index-gb18030.txt")).unwrap();
    assert!(
        idx_text.contains("Identifier: ff1c9a923b5d24f9761b3a2de2c0f07b395f9f6f36519508944de4f0415be81c"),
        "WHATWG index-gb18030 标识头锚"
    );
    let mut index = vec![0u32; 23940];
    let mut seen = vec![false; 23940];
    let mut bycp: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut n = 0usize;
    for raw in idx_text.lines() {
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = raw.trim().split('\t').collect();
        assert!(parts.len() >= 2, "索引行形：{raw}");
        let ptr: usize = parts[0].parse().unwrap();
        let cp = u32::from_str_radix(parts[1].trim_start_matches("0x"), 16).unwrap();
        assert!(ptr < 23940 && !seen[ptr], "索引指针越界或重复：{ptr}");
        seen[ptr] = true;
        index[ptr] = cp;
        bycp.entry(cp).or_default().push(ptr as u32);
        n += 1;
    }
    assert_eq!(n, 23940, "双字节索引条数");
    assert!(seen.iter().all(|&x| x), "索引指针须连续 0..23939");
    assert_eq!(bycp.len(), 23939, "双字节唯一码点");
    assert_eq!(bycp.get(&0x3000), Some(&vec![6176, 6555]), "U+3000 重复指针（A1A1／A3A0）");
    let rng_text =
        std::fs::read_to_string(root.join("tests/fixtures/whatwg-gb18030/index-gb18030-ranges.txt")).unwrap();
    assert!(
        rng_text.contains("Identifier: f963aaa1653f630c523e7b04729fb4e4458f35806c45eb5c179445623138f0c0"),
        "WHATWG index-gb18030-ranges 标识头锚"
    );
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for raw in rng_text.lines() {
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        let mut it = raw.trim().split('\t');
        let p: u32 = it.next().unwrap().parse().unwrap();
        let c = u32::from_str_radix(it.next().unwrap().trim_start_matches("0x"), 16).unwrap();
        ranges.push((p, c));
    }
    assert_eq!(ranges.len(), 207, "四字节范围段数锚");
    assert_eq!(ranges.first(), Some(&(0, 0x80)));
    assert_eq!(ranges.last(), Some(&(189000, 0x10000)));
    assert!(ranges.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 < w[1].1), "范围须指针／码点双升序");

    fn range_cp(ptr: u32, ranges: &[(u32, u32)]) -> Option<u32> {
        if ptr > 39419 && ptr < 189000 {
            return None;
        }
        if ptr > 1237575 {
            return None;
        }
        if ptr == 7457 {
            return Some(0xE7C7);
        }
        let k = ranges.partition_point(|&(p, _)| p <= ptr);
        if k == 0 {
            return None;
        }
        let (bp, bc) = ranges[k - 1];
        Some(bc + (ptr - bp))
    }
    fn range_ptr(cp: u32, ranges: &[(u32, u32)]) -> u32 {
        if cp == 0xE7C7 {
            return 7457;
        }
        let k = ranges.partition_point(|&(_, c)| c <= cp);
        let (bp, bc) = ranges[k - 1];
        bp + (cp - bc)
    }
    let ptr_of = |b1: u32, b2: u32| -> u32 {
        (b1 - 0x81) * 190 + (b2 - if b2 < 0x7F { 0x40 } else { 0x41 })
    };
    let bytes2 = |ptr: u32| -> (u32, u32) {
        let lead = ptr / 190 + 0x81;
        let trail = ptr % 190;
        (lead, trail + if trail < 63 { 0x40 } else { 0x41 })
    };
    let bytes4 = |ptr: u32| -> (u32, u32, u32, u32) {
        let b1 = ptr / 12600 + 0x81;
        let r1 = ptr % 12600;
        let b2 = r1 / 1260 + 0x30;
        let r2 = r1 % 1260;
        (b1, b2, r2 / 10 + 0x81, r2 % 10 + 0x30)
    };
    // WHATWG 兼容侧表 18 条：旧 PUA → 旧双字节（解码回到 2022 指定字符）。
    let side: [(u32, u32, u32); 18] = [
        (0xE78D, 0xA6, 0xD9), (0xE78E, 0xA6, 0xDA), (0xE78F, 0xA6, 0xDB),
        (0xE790, 0xA6, 0xDC), (0xE791, 0xA6, 0xDD), (0xE792, 0xA6, 0xDE),
        (0xE793, 0xA6, 0xDF), (0xE794, 0xA6, 0xEC), (0xE795, 0xA6, 0xED),
        (0xE796, 0xA6, 0xF3), (0xE81E, 0xFE, 0x59), (0xE826, 0xFE, 0x61),
        (0xE82B, 0xFE, 0x66), (0xE82C, 0xFE, 0x67), (0xE832, 0xFE, 0x6D),
        (0xE843, 0xFE, 0x7E), (0xE854, 0xFE, 0x90), (0xE864, 0xFE, 0xA0),
    ];
    let mut enc_map: BTreeMap<u32, u32> = bycp.iter().map(|(&cp, ps)| (cp, ps[0])).collect();
    for &(cp, b1, b2) in &side {
        let ptr = ptr_of(b1, b2);
        assert!(!enc_map.contains_key(&cp), "侧表码点与双字节表冲突：{cp:X}");
        assert_ne!(index[ptr as usize], cp, "侧表字节不应仍解回旧 PUA：{cp:X}");
        enc_map.insert(cp, ptr);
    }
    assert_eq!(enc_map.len(), 23957, "编码表（双字节唯一＋侧表）条数");
    assert!(!enc_map.contains_key(&0xE5E5), "U+E5E5 不可编码");
    assert!(!enc_map.contains_key(&0xE7C7), "U+E7C7 走四字节特殊指针");
    assert_eq!(enc_map.get(&0x3000), Some(&6176), "U+3000 编码首指针 A1A1");
    assert_eq!(enc_map.get(&0x20AC), Some(&6432), "U+20AC 编码 A2E3");
    assert_eq!(enc_map.get(&0x4E2D), Some(&16293), "中=D6D0");
    assert_eq!(enc_map.get(&0x6587), Some(&14761), "文=C4CE");
    assert_eq!(enc_map.get(&0x1E3F), Some(&7533), "ḿ=A8BC（2005 互换后）");
    assert_eq!(bytes2(enc_map[&0x1E3F]), (0xA8, 0xBC));
    assert_eq!(enc_map.get(&0xFE10), Some(&7182), "FE10=A6D9");
    assert_eq!(enc_map.get(&0x9FB4), Some(&23775), "9FB4=FE59");
    assert_eq!(bytes2(7182), (0xA6, 0xD9));
    assert_eq!(bytes2(23775), (0xFE, 0x59));
    assert_eq!(enc_map.get(&0xE78D), Some(&7182), "旧 PUA E78D 兼容编为 A6D9");
    assert_eq!(range_cp(39419, &ranges), Some(0xFFFF), "四字节空洞左界");
    assert_eq!(range_cp(39420, &ranges), None);
    assert_eq!(range_cp(189000, &ranges), Some(0x10000));
    assert_eq!(range_cp(1237575, &ranges), Some(0x10FFFF));
    assert_eq!(range_cp(1237576, &ranges), None);
    assert_eq!(range_cp(7457, &ranges), Some(0xE7C7));
    assert_ne!(range_cp(7458, &ranges), Some(0xE7C7));
    assert_eq!(range_ptr(0xE7C7, &ranges), 7457);

    // Rust 侧独立穷举夹具不变量：4 字节空洞、覆盖、18 重叠、19 缺失、全标量逆映射。
    let mut nulls = 0usize;
    let mut four_cps: BTreeSet<u32> = BTreeSet::new();
    for ptr in 0..1_587_600u32 {
        match range_cp(ptr, &ranges) {
            Some(cp) => {
                assert!(!(0xD800..=0xDFFF).contains(&cp), "四字节不得解出代理区：{cp:X}");
                four_cps.insert(cp);
            }
            None => nulls += 1,
        }
    }
    assert_eq!(nulls, 499_604, "四字节空洞指针数");
    assert_eq!(four_cps.len(), 1_087_996, "四字节有效唯一码点数");
    assert!(!four_cps.contains(&0xE5E5));
    assert!(four_cps.contains(&0xE7C7));
    let overlap = four_cps.iter().filter(|cp| bycp.contains_key(cp)).count();
    assert_eq!(overlap, 18, "四字节与双字节重叠的 2022 非 PUA 字符数");
    let mut missing: Vec<u32> = Vec::new();
    for cp in 0..=0x10FFFFu32 {
        if (0xD800..=0xDFFF).contains(&cp) || cp < 128 || bycp.contains_key(&cp) || four_cps.contains(&cp) {
            continue;
        }
        missing.push(cp);
    }
    assert_eq!(missing.len(), 19, "全标量缺口应为 19 个 PUA：{missing:?}");
    assert!(missing.contains(&0xE5E5));
    for &(cp, _, _) in &side {
        assert!(missing.contains(&cp), "侧表旧 PUA 应不可解码：{cp:X}");
    }
    let mut round_cps = 0usize;
    for cp in 0..=0x10FFFFu32 {
        if (0xD800..=0xDFFF).contains(&cp) || cp < 128 || enc_map.contains_key(&cp) || cp == 0xE5E5 {
            continue;
        }
        let ptr = range_ptr(cp, &ranges);
        assert_eq!(range_cp(ptr, &ranges), Some(cp), "范围逆映射失败：U+{cp:04X}");
        round_cps += 1;
    }
    assert_eq!(round_cps, 1_087_996 - 18, "范围往返非双字节码点数");

    // 生成逐项差分输入：双字节全表 23,940 解码＋23,957 编码＋四字节区间端点／中点。
    let write_list = |name: &str, items: Vec<String>| {
        std::fs::write(dir.join(name), items.join("\n")).unwrap();
    };
    let mut two_dec = Vec::with_capacity(23940);
    let mut want: Vec<String> = Vec::with_capacity(50000);
    for (ptr, &cp) in index.iter().enumerate() {
        let (b1, b2) = bytes2(ptr as u32);
        two_dec.push(format!("{b1}\t{b2}\t{cp}"));
        want.push(cp.to_string());
    }
    let mut two_enc = Vec::with_capacity(enc_map.len());
    for (&cp, &ptr) in &enc_map {
        let (b1, b2) = bytes2(ptr);
        two_enc.push(format!("{cp}\t{b1}\t{b2}"));
        want.push(format!("{b1},{b2}:2"));
    }
    let mut points: BTreeSet<u32> = BTreeSet::new();
    for i in 0..ranges.len() {
        let (sp, sc) = ranges[i];
        let np = if i + 1 < ranges.len() { ranges[i + 1].0 } else { 1_237_576 };
        let ec = sc + (np - sp - 1);
        points.insert(sc);
        points.insert(ec);
        points.insert(sc + (ec - sc) / 2);
    }
    for cp in [0x80u32, 0xFFE6, 0xFFE7, 0xFFFF, 0x10000, 0x1F600, 0x20000, 0xE7C7, 0x10FFFF] {
        points.insert(cp);
    }
    let mut four_dec = Vec::new();
    let mut four_enc = Vec::new();
    let mut four_enc_want: Vec<String> = Vec::new();
    for &cp in &points {
        let ptr = range_ptr(cp, &ranges);
        assert_eq!(range_cp(ptr, &ranges), Some(cp), "边界点逆映射失败：U+{cp:04X}");
        let (b1, b2, b3, b4) = bytes4(ptr);
        four_dec.push(format!("{b1}\t{b2}\t{b3}\t{b4}\t{cp}"));
        want.push(cp.to_string());
        if !enc_map.contains_key(&cp) {
            four_enc.push(format!("{cp}\t{b1}\t{b2}\t{b3}\t{b4}"));
            four_enc_want.push(format!("{b1},{b2},{b3},{b4}:4"));
        }
    }
    // 脚本先跑完「四解码」再跑「四编码」，期望序须一致。
    want.extend(four_enc_want);
    write_list("双解码.txt", two_dec);
    write_list("双编码.txt", two_enc);
    write_list("四解码.txt", four_dec);
    write_list("四编码.txt", four_enc);
    let lib = std::fs::read_to_string(root.join("库/GB18030.tsnow")).unwrap();
    std::fs::write(dir.join("GB18030.tsnow"), &lib).unwrap();
    let prog = r#"库 GB18030 = 【GB18030.tsnow】
名 隔 = 字符(9)
名 逗 = 【,】
循环 行 于 拆行(读文件(【双解码.txt】)) {
  名 片 = 切分(行, 隔)
  名 组 = [文转数(片[0]), 文转数(片[1])]
  文本：转字(转码(GB18030.解(组)))
}
循环 行 于 拆行(读文件(【双编码.txt】)) {
  名 片 = 切分(行, 隔)
  名 组 = GB18030.编(字符(文转数(片[0])))
  文本：连接([转字(组[0]), 转字(组[1])], 逗) + 【:】 + 转字(长度(组))
}
循环 行 于 拆行(读文件(【四解码.txt】)) {
  名 片 = 切分(行, 隔)
  名 组 = [文转数(片[0]), 文转数(片[1]), 文转数(片[2]), 文转数(片[3])]
  文本：转字(转码(GB18030.解(组)))
}
循环 行 于 拆行(读文件(【四编码.txt】)) {
  名 片 = 切分(行, 隔)
  名 组 = GB18030.编(字符(文转数(片[0])))
  文本：连接([转字(组[0]), 转字(组[1]), 转字(组[2]), 转字(组[3])], 逗) + 【:】 + 转字(长度(组))
}"#;
    std::fs::write(dir.join("主.tsnow"), prog).unwrap();
    let backends: [&[&str]; 2] = [&[], &["--tree"]];
    for extra in backends {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(dir.join("主.tsnow"))
            .args(extra)
            .current_dir(&dir)
            .env("TANSNOW_LIB", root);
        let o = c.output().unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "GB18030 全表运行失败（{extra:?}）：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        let got: Vec<String> = out.split('\n').filter(|l| !l.is_empty()).map(str::to_string).collect();
        assert_eq!(got.len(), want.len(), "GB18030 全表行数（{extra:?}）");
        let mut bad: Vec<String> = Vec::new();
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            if g != w && bad.len() < 8 {
                bad.push(format!("第 {i} 行得 {g:?} 期 {w:?}"));
            }
        }
        assert!(bad.is_empty(), "GB18030 全表不符（{extra:?}）：{}", bad.join("；"));
    }
}

/// 性质库独立对拍（2026-12-20 性质批）：Rust 侧独立重算 Park–Miller LCG 与
/// `种子＋试号` 派生（不引用库内实现），逐行对照 `库/性质.tsnow` 的 源／抽／检；
/// 另以固定种验证收缩最小性（整／文／组／对／择／滤／映／布尔／自定链）、
/// 异常捕获为反例、空通过、报典字段与同种重放；树／VM 双后端逐字相同。
#[test]
fn property_library_reference() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/property_reference");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    const MOD: i128 = 2_147_483_647;
    const MODM1: i128 = 2_147_483_646;
    fn normalize(seed: i128) -> i128 {
        let mut x = seed % MODM1;
        if x < 0 {
            x += MODM1;
        }
        x + 1
    }
    fn draw(state: &mut i128, lo: i128, hi: i128) -> i128 {
        *state = (*state * 48271) % MOD;
        lo + (*state - 1) % (hi - lo + 1)
    }
    fn mix(seed: i128, seq: i128) -> i128 {
        seed * 6_364_136_223_846_793_005 + seq * 1_442_695_040_888_963_407
    }

    let mut prog = String::from("库 性质 = 【性质.tsnow】\n");
    let mut want: Vec<String> = Vec::new();
    let seeds: &[i128] = &[
        1,
        2,
        42,
        -7,
        0,
        2_147_483_646,
        2_147_483_647,
        -2_147_483_646,
        1_234_567_890_123_456_789,
    ];
    let ranges: &[(i128, i128)] = &[
        (1, 10),
        (-10, -3),
        (0, 0),
        (0, 2_147_483_645),
        (1, 2_147_483_646),
    ];
    for (i, &seed) in seeds.iter().enumerate() {
        prog.push_str(&format!("名 流{i} = 性质.源({seed})\n"));
        let mut st = normalize(seed);
        let mut vals = vec![];
        let mut exprs = vec![];
        for &(lo, hi) in ranges {
            vals.push(draw(&mut st, lo, hi).to_string());
            exprs.push(format!("转字(性质.抽(流{i}, {lo}, {hi}))"));
        }
        prog.push_str(&format!("文本：{}\n", exprs.join(" + 【,】 + ")));
        want.push(vals.join(","));
    }
    let mix_seeds: &[i128] = &[1, 2, 5, 11, -3, 42];
    for (i, &seed) in mix_seeds.iter().enumerate() {
        prog.push_str(&format!(
            "名 混{i} = 性质.检(函数(x) {{ 结果 假 }}, 性质.整(0, 20), 1, {seed})\n"
        ));
        prog.push_str(&format!("文本：转字(混{i}【【反例】】)\n"));
        let mut st = normalize(mix(seed, 1));
        want.push(draw(&mut st, 0, 20).to_string());
    }
    prog.push_str(r#"名 报甲 = 性质.检(函数(x) { 结果 x < 9 }, 性质.整(-20, 20), 200, 5)
文本：转字(报甲【【过】】) + 【/】 + 转字(报甲【【最小】】) + 【/】 + 转字(报甲【【最小】】 < 9) + 【/】 + 转字(报甲【【错】】)
名 报乙 = 性质.检(函数(x) { 结果 x >= -7 }, 性质.整(-20, 20), 200, 5)
文本：转字(报乙【【过】】) + 【/】 + 转字(报乙【【最小】】) + 【/】 + 转字(报乙【【最小】】 >= -7)
名 报文 = 性质.检(函数(t) { 结果 查找(t, 【乙】) < 0 }, 性质.文(4, 【甲乙】), 1, 7)
文本：转字(报文【【反例】】) + 【/】 + 转字(报文【【最小】】) + 【/】 + 转字(报文【【收缩】】)
名 报组 = 性质.检(函数(xs) { 结果 长度(xs) < 3 }, 性质.组(性质.整(0, 5), 6), 100, 1)
文本：转字(报组【【最小】】) + 【/】 + 转字(报组【【收缩】】)
函数 缩链(x) {
  如果 x == 100 { 结果 [50] }
  如果 x == 50 { 结果 [25] }
  如果 x == 25 { 结果 [12] }
  如果 x == 12 { 结果 [6] }
  如果 x == 6 { 结果 [3] }
  如果 x == 3 { 结果 [2] }
  如果 x == 2 { 结果 [1] }
  如果 x == 1 { 结果 [0] }
  结果 []
}
名 报链 = 性质.检(函数(x) { 结果 x < 1 }, 性质.自定(函数(_s) { 结果 100 }, 缩链), 2, 1)
文本：转字(报链【【过】】) + 【/】 + 转字(报链【【反例】】) + 【/】 + 转字(报链【【最小】】) + 【/】 + 转字(报链【【收缩】】)
名 报炸 = 性质.检(函数(x) { 错：【自定义错】 }, 性质.整(0, 2), 1, 1)
文本：转字(报炸【【过】】) + 【/】 + 转字(报炸【【反例】】) + 【/】 + 转字(报炸【【最小】】) + 【/】 + 报炸【【错】】
名 报过 = 性质.检(函数(x) { 结果 x * x >= 0 }, 性质.整(-5, 5), 20, 9)
文本：转字(报过【【过】】) + 【/】 + 转字(报过【【次数】】) + 【/】 + 转字(报过【【试】】) + 【/】 + 转字(报过【【收缩】】) + 【/】 + 转字(类型(报过【【反例】】) == 【空】) + 【/】 + 转字(类型(报过【【最小】】) == 【空】) + 【/】 + 转字(类型(报过【【错】】) == 【文字】) + 【/】 + 转字(长度(报过【【错】】))
名 报布 = 性质.检(函数(b) { 结果 假 }, 性质.布尔(), 1, 3)
文本：转字(报布【【反例】】) + 【/】 + 转字(报布【【最小】】) + 【/】 + 转字(报布【【收缩】】)
名 报对 = 性质.检(函数(p) { 结果 p[0] + p[1] < 5 }, 性质.对(性质.整(0, 10), 性质.整(0, 10)), 100, 1)
文本：转字(报对【【最小】】)
名 报择 = 性质.检(函数(x) { 结果 x < 50 }, 性质.择([性质.整(0, 10), 性质.常(99)]), 100, 1)
文本：转字(报择【【最小】】) + 【/】 + 转字(报择【【收缩】】)
名 报滤 = 性质.检(函数(x) { 结果 x < 8 }, 性质.滤(性质.整(0, 20), 函数(x) { 结果 x >= 5 }), 100, 1)
文本：转字(报滤【【最小】】)
名 报映 = 性质.检(函数(x) { 结果 x < 100 }, 性质.映(性质.整(0, 10), 函数(x) { 结果 x + 100 }), 10, 1)
文本：转字(报映【【最小】】 == 报映【【反例】】) + 【/】 + 转字(报映【【收缩】】)
名 重甲 = 性质.检(函数(x) { 结果 x < 5 }, 性质.整(0, 20), 50, 11)
名 重乙 = 性质.检(函数(x) { 结果 x < 5 }, 性质.整(0, 20), 50, 11)
文本：转字(重甲【【过】】) + 【/】 + 转字(重甲【【反例】】 == 重乙【【反例】】) + 【/】 + 转字(重甲【【最小】】 == 重乙【【最小】】) + 【/】 + 转字(重甲【【收缩】】 == 重乙【【收缩】】)"#);
    want.extend(
        [
            "false/9/false/性质返回 假",
            "false/-8/false",
            "乙甲甲乙/乙/2",
            "[0, 0, 0]/4",
            "false/100/1/7",
            "false/1/0/自定义错",
            "true/20/20/0/true/true/true/0",
            "true/false/1",
            "[2, 3]",
            "99/0",
            "8",
            "true/0",
            "false/true/true/true",
        ]
        .into_iter()
        .map(str::to_string),
    );

    let lib = std::fs::read_to_string(root.join("库/性质.tsnow")).unwrap();
    std::fs::write(dir.join("性质.tsnow"), &lib).unwrap();
    std::fs::write(dir.join("主.tsnow"), &prog).unwrap();
    for extra in [&[][..], &["--tree"][..]] {
        let o = Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg(dir.join("主.tsnow"))
            .args(extra)
            .current_dir(&dir)
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap_or_else(|e| panic!("启动 CLI 失败：{e}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "性质库参考脚本失败（{extra:?}）：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
        let got: Vec<&str> = stdout.split('\n').filter(|l| !l.is_empty()).collect();
        assert_eq!(got.len(), want.len(), "性质库参考输出行数（{extra:?}）");
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            assert_eq!(g, w, "性质库参考第 {} 行（{extra:?}）", i + 1);
        }
    }
}

/// 项目自体调研批（2026-12-20）：`.tansnowlint` 显式 `继承`／`extend` 与 CLI `--配置`
/// 显式覆盖。取经 Ruff `extend`／`--config`（基配置路径相对声明配置、显式配置顶层
/// 文件模式以 cwd 为根）与 RuboCop `inherit_from`（多继承按序展开、后写胜）；CLI
/// `--check`／`--诊断=json`／`--严`／`--修复` 同源，无效/缺失/成环显式 exit 1。
#[test]
fn lint_config_extend_and_explicit_override_cli() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lint_extend_explicit");
    let _ = std::fs::remove_dir_all(&dir);
    let shared = dir.join("shared");
    let proj = dir.join("proj");
    let app = dir.join("app");
    let configs = dir.join("configs");
    for d in [
        shared.join("sub"),
        proj.join("sub"),
        app.join("sub"),
        configs.clone(),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let run_in = |cwd: &std::path::Path, args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(cwd)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let has_level_code = |text: &str, level: &str, code: &str| {
        text.lines()
            .any(|l| l.contains(&format!("\"level\":\"{level}\"")) && l.contains(&format!("\"code\":\"{code}\"")))
    };
    let two = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";

    // 基配置：全局给 unused-param 警；文件规则相对基配置所在 shared 目录。
    std::fs::write(
        shared.join("shared.tansnowlint"),
        "警 unused-param\n文件 sub/*.tsnow: 错 unused-binding\n",
    )
    .unwrap();
    // 发现配置：先关 unused-param，继承基配置→基的「警」覆盖此前「关」。
    std::fs::write(
        proj.join(".tansnowlint"),
        "关 unused-param\n继承 ../shared/shared.tansnowlint\n",
    )
    .unwrap();
    let pmain = proj.join("main.tsnow");
    std::fs::write(&pmain, two).unwrap();
    let psub = proj.join("sub/a.tsnow");
    std::fs::write(&psub, two).unwrap();

    // 1) discover 自动展开继承：main 恢复 unused-param 警告（默认 exit 0）。
    let o = run_in(&proj, &["--check", "--诊断=json", "main.tsnow"]);
    assert_eq!(o.status.code(), Some(0), "继承后仅警告应 exit 0：{}", err(&o));
    let j = err(&o);
    assert!(has_level_code(&j, "warning", "unused-param"), "基配置应覆盖前面的「关」：{j}");
    assert!(has_level_code(&j, "warning", "unused-binding"), "默认绑定告警仍在：{j}");

    // 2) 基配置的 `文件 sub/*.tsnow` 相对 shared 而非 proj：proj/sub 不得被基规则升级为错误。
    let o = run_in(&proj, &["--check", "--诊断=json", "sub/a.tsnow"]);
    assert_eq!(o.status.code(), Some(0), "基文件规则不得错配到 proj/sub：{}", err(&o));
    let j = err(&o);
    assert!(has_level_code(&j, "warning", "unused-binding"), "proj/sub 仍应是警告：{j}");
    assert!(!has_level_code(&j, "error", "unused-binding"), "不得被基目录规则命中：{j}");

    // 2b) LSP 同源：discover 自动展开继承；基全局规则生效，基文件规则不误伤 proj/sub → 均 severity 2。
    let uri = format!(
        "file:///{}",
        psub.to_string_lossy().replace('\\', "/").trim_start_matches('/')
    );
    let frame = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}";
    let open = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
        tansnow::lsp::json::write_str(&uri),
        tansnow::lsp::json::write_str(two)
    );
    let wire = [
        frame(init),
        frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
        frame(&open),
        frame("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
        frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
    ]
    .concat();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("启动 --lsp 失败");
    {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(wire.as_bytes()).unwrap();
    }
    let lsp_out = child.wait_with_output().expect("等待 --lsp 退出失败");
    assert_eq!(
        lsp_out.status.code(),
        Some(0),
        "LSP 会话应正常退出：{}",
        String::from_utf8_lossy(&lsp_out.stderr)
    );
    let raw = String::from_utf8_lossy(&lsp_out.stdout).to_string();
    assert!(
        raw.contains("\"code\":\"unused-param\"") && raw.contains("\"code\":\"unused-binding\""),
        "LSP 继承配置缺告警：{raw}"
    );
    assert!(raw.contains("\"severity\":2"), "LSP 应为警告级：{raw}");
    assert!(!raw.contains("\"severity\":1"), "基目录规则不得在 LSP 误升级：{raw}");

    // 3) 显式 --配置 覆盖最近发现（app/.tansnowlint 全关，但不得被合并/采用）。
    std::fs::write(app.join(".tansnowlint"), "关 unused-param unused-binding\n").unwrap();
    std::fs::write(
        configs.join("strict.tansnowlint"),
        "继承 ../shared/shared.tansnowlint\n文件 sub/*.tsnow: 错 unused-param\n",
    )
    .unwrap();
    let app_sub = app.join("sub/x.tsnow");
    std::fs::write(&app_sub, two).unwrap();
    // 顶层显式配置文件模式相对 cwd=app：app/sub 的 unused-param 升错误 → exit 1；
    // 基规则相对 shared：不命中 app/sub，unused-binding 仍警告。
    let o = run_in(
        &app,
        &["--check", "--诊断=json", "--配置", "../configs/strict.tansnowlint", "sub/x.tsnow"],
    );
    assert_eq!(o.status.code(), Some(1), "--配置 顶层规则应相对 cwd 生效：{}", err(&o));
    let j = err(&o);
    assert!(has_level_code(&j, "error", "unused-param"), "cwd 根的顶层文件规则应命中：{j}");
    assert!(has_level_code(&j, "warning", "unused-binding"), "基规则不得错配到 app/sub：{j}");
    assert!(!has_level_code(&j, "error", "unused-binding"), "unused-binding 不应错误升级：{j}");
    // `--配置=…` 等号形式同律。
    let o = run_in(
        &app,
        &["--check", "--诊断=json", "--配置=../configs/strict.tansnowlint", "sub/x.tsnow"],
    );
    assert_eq!(o.status.code(), Some(1), "--配置= 形式应同律：{}", err(&o));
    assert!(has_level_code(&err(&o), "error", "unused-param"), "等号形式缺错误级：{}", err(&o));

    // 4) 显式覆盖下，基 `文件 sub/*.tsnow` 仍相对 shared：源在 shared/sub 时被升错误，
    //    而顶层 cwd 规则（相对 app）不命中它 → unused-param 留警告，unused-binding 错误。
    let shared_sub = shared.join("sub/b.tsnow");
    std::fs::write(&shared_sub, two).unwrap();
    let rel_shared = "../shared/sub/b.tsnow";
    let o = run_in(
        &app,
        &["--check", "--诊断=json", "--配置", "../configs/strict.tansnowlint", rel_shared],
    );
    assert_eq!(o.status.code(), Some(1), "基规则命中应升错误：{}", err(&o));
    let j = err(&o);
    assert!(has_level_code(&j, "error", "unused-binding"), "基规则应相对 shared 命中：{j}");
    assert!(has_level_code(&j, "warning", "unused-param"), "顶层规则不得错配到 shared/sub：{j}");
    assert!(!has_level_code(&j, "error", "unused-param"), "unused-param 不应错误升级：{j}");

    // 5) --修复=预览 同走显式配置（否则 app 的发现配置会全关）；预览不写盘且错误级未清 exit 1。
    let before = std::fs::read_to_string(&app_sub).unwrap();
    let o = run_in(
        &app,
        &["--修复=预览", "--配置", "../configs/strict.tansnowlint", "sub/x.tsnow"],
    );
    assert_eq!(o.status.code(), Some(1), "预览遇错误级未清应 exit 1：{}", err(&o));
    let p = err(&o);
    assert!(p.contains("预览：将修复 2 项"), "显式配置下预览应含两项：{p}");
    assert!(p.contains("未用参") && p.contains("孤"), "预览缺项：{p}");
    assert_eq!(std::fs::read_to_string(&app_sub).unwrap(), before, "预览不得写盘");

    // 6) CLI 用法/坏配置显式失败：重复 --配置、离群联用、缺文件、缺失继承、成环。
    let o = run_in(
        &app,
        &["--check", "--配置", "../configs/strict.tansnowlint", "--配置", "x", "sub/x.tsnow"],
    );
    assert_eq!(o.status.code(), Some(1), "重复 --配置 应拒绝");
    assert!(err(&o).contains("只能指定一次"), "重复提示：{}", err(&o));
    let o = run_in(&app, &["--配置", "../configs/strict.tansnowlint", "sub/x.tsnow"]);
    assert_eq!(o.status.code(), Some(1), "--配置 单独使用应拒绝");
    assert!(err(&o).contains("须与 --check"), "联用提示：{}", err(&o));
    let o = run_in(&app, &["--check", "--配置", "不存在.tansnowlint", "sub/x.tsnow"]);
    assert_eq!(o.status.code(), Some(1), "缺失 --配置 文件应 exit 1");
    assert!(err(&o).contains("lint 配置读取失败"), "读取失败提示：{}", err(&o));
    assert!(
        err(&o).contains("文件不存在") && !err(&o).contains("os error"),
        "读取失败应为稳定规范文案（不泄 OS 文案）：{}",
        err(&o)
    );

    let bad = dir.join("bad");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join(".tansnowlint"), "继承 不存在.tansnowlint\n").unwrap();
    let bad_src = bad.join("a.tsnow");
    std::fs::write(&bad_src, two).unwrap();
    let o = run_in(&bad, &["--修复", "a.tsnow"]);
    assert_eq!(o.status.code(), Some(1), "缺失继承应 exit 1：{}", err(&o));
    assert!(err(&o).contains("继承配置无法读取"), "缺失继承提示：{}", err(&o));
    assert_eq!(std::fs::read_to_string(&bad_src).unwrap(), two, "坏继承不得改文件");

    let cyc = dir.join("cyc");
    std::fs::create_dir_all(&cyc).unwrap();
    std::fs::write(cyc.join("a.tansnowlint"), "继承 b.tansnowlint\n").unwrap();
    std::fs::write(cyc.join("b.tansnowlint"), "继承 a.tansnowlint\n").unwrap();
    let cyc_src = cyc.join("a.tsnow");
    std::fs::write(&cyc_src, "文本：1\n").unwrap();
    let o = run_in(&cyc, &["--check", "--配置", "a.tansnowlint", "a.tsnow"]);
    assert_eq!(o.status.code(), Some(1), "继承成环应 exit 1：{}", err(&o));
    assert!(err(&o).contains("继承成环"), "成环提示：{}", err(&o));

    // 7) LSP 无效配置不再静默回退无配置：window/showMessage（type=1 Error）报因；
    //    同错去重一次；合法文档恢复清态后再坏会再报；主文档发布才检查（导入树不弹）。
    let bad_lsp = dir.join("lsp_bad_cfg");
    std::fs::create_dir_all(&bad_lsp).unwrap();
    let bad_ts = bad_lsp.join("m.tsnow");
    std::fs::write(&bad_ts, two).unwrap();
    std::fs::write(bad_lsp.join(".tansnowlint"), "继承 没这文件.tansnowlint\n").unwrap();
    let bad_uri = tansnow::lsp::path_to_uri(&bad_ts);
    let ok_uri = tansnow::lsp::path_to_uri(&pmain);
    let change = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{{\"textDocument\":{{\"uri\":{},\"version\":2}},\"contentChanges\":[{{\"text\":{}}}]}}}}",
        tansnow::lsp::json::write_str(&bad_uri),
        tansnow::lsp::json::write_str(two)
    );
    let wire = lsp_session_wire(&[
        lsp_open(&bad_uri, two),
        change.clone(),
        lsp_open(&ok_uri, two),
        change,
    ]);
    let (lo, _, _) = lsp_session(
        std::path::Path::new(env!("CARGO_BIN_EXE_tansnow")),
        root,
        &[("TANSNOW_LIB", Some(root.to_str().unwrap()))],
        &wire,
    );
    assert_eq!(
        lo.status.code(),
        Some(0),
        "LSP 无效配置会话应正常退出：{}",
        String::from_utf8_lossy(&lo.stderr)
    );
    let lraw = String::from_utf8_lossy(&lo.stdout).to_string();
    assert_eq!(
        lraw.matches("\"method\":\"window/showMessage\"").count(),
        2,
        "坏配置开/改去重一次＋合法文档恢复清态后再坏再报＝2 次：{lraw}"
    );
    assert!(
        lraw.contains("\"type\":1") && lraw.contains("继承配置无法读取"),
        "showMessage 须为 Error 且带配置因：{lraw}"
    );
    assert!(
        lraw.contains("\"code\":\"unused-binding\""),
        "无效配置仍按无配置出源诊断（不静默丢弃诊断）：{lraw}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}


/// lint baseline 批（2026-12-21）：`--生成基线` 多文件聚合生成确定性快照＋`.tansnowlint`
/// `基线` 指令在 CLI（`--check`／`--诊断=json`／`--严`）与 LSP 同源抑制既有诊断；
/// 行移动不失效、改写行/新增发现重报；缺旧基线不挡重生成；坏快照在 LSP 走 showMessage。
#[test]
fn lint_baseline_generate_apply_cli_and_lsp() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let rel_dir = "build/vm-sandbox/lint_baseline";
    let dir = root.join(rel_dir);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::create_dir_all(dir.join(".hidden")).unwrap();
    std::fs::create_dir_all(dir.join("build")).unwrap();
    let a_src = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";
    let b_src = "函数 丙() {\n  名 留 = 1\n  结果 0\n}\n文本：丙()\n";
    let c_src = "函数 乙() {\n  名 残 = 3\n  结果 0\n}\n文本：乙()\n";
    std::fs::write(dir.join("a.tsnow"), a_src).unwrap();
    std::fs::write(dir.join("sub/b.tsnow"), b_src).unwrap();
    std::fs::write(dir.join("c.tsnow"), c_src).unwrap();
    std::fs::write(dir.join(".hidden/x.tsnow"), "名 隐 = 1\n").unwrap();
    std::fs::write(dir.join("build/y.tsnow"), "名 建 = 1\n").unwrap();
    std::fs::write(dir.join(".tansnowlint"), "基线 baseline.tsv\n").unwrap();
    let rel_out = format!("{}/baseline.tsv", rel_dir);
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    // 1) 配置已写 `基线 baseline.tsv` 而文件尚不存在：生成跳过旧基线照常成功；目录递归
    //    收 .tsnow，跳过隐藏项与 build；4 条／3 文件（a 2＋b 1＋c 1）。
    let o = run(&["--生成基线", &rel_out, rel_dir]);
    assert_eq!(o.status.code(), Some(0), "生成基线应成功：{}", err(&o));
    assert!(err(&o).contains("已生成基线") && err(&o).contains("4 条，3 文件"), "生成摘要：{}", err(&o));
    let base = std::fs::read_to_string(dir.join("baseline.tsv")).unwrap();
    assert!(base.starts_with("# 昙雪 lint baseline v1\n# format=1\n# entries=4\n"), "{base}");
    assert!(base.contains("a.tsnow\tunused-binding\t未使用的局部变量「孤」\t名 孤 = 1\n"), "{base}");
    assert!(base.contains("a.tsnow\tunused-param\t未使用的参数「未用参」\t函数 算(未用参) {\n"), "{base}");
    assert!(base.contains("sub/b.tsnow\tunused-binding\t未使用的局部变量「留」\t名 留 = 1\n"), "{base}");
    assert!(base.contains("c.tsnow\tunused-binding\t未使用的局部变量「残」\t名 残 = 3\n"), "{base}");
    assert!(!base.contains(".hidden") && !base.contains("build/y.tsnow"), "须跳过隐藏与 build：{base}");

    // 2) 既有诊断被基线静默：--check 无 unused-*；--严 仍 exit 0。
    let a_rel = format!("{}/a.tsnow", rel_dir);
    let o = run(&["--check", "--诊断=json", &a_rel]);
    assert_eq!(o.status.code(), Some(0), "基线内应无告警：{}", err(&o));
    assert!(!err(&o).contains("\"code\":\"unused-"), "既有诊断应被抑制：{}", err(&o));
    let o = run(&["--严", &a_rel]);
    assert_eq!(o.status.code(), Some(0), "--严 下无剩余应 exit 0：{}", err(&o));

    // 3) 行移动（首插两行注释，trim 后行文本不变）：仍抑制。
    let a_moved = format!("注释：移动\n\n{}", a_src);
    std::fs::write(dir.join("a.tsnow"), &a_moved).unwrap();
    let o = run(&["--check", "--诊断=json", &a_rel]);
    assert_eq!(o.status.code(), Some(0), "行移动后仍应被基线覆盖：{}", err(&o));
    assert!(!err(&o).contains("\"code\":\"unused-"), "行移动不应使基线失效：{}", err(&o));

    // 4) 改写既有告警行（行文本变、消息变）：该条重报，未被改的仍抑制；--严 exit 1。
    let a_edit = a_moved.replace("名 孤 = 1", "名 新 = 1");
    std::fs::write(dir.join("a.tsnow"), &a_edit).unwrap();
    let o = run(&["--check", "--诊断=json", &a_rel]);
    assert_eq!(o.status.code(), Some(0), "新告警默认只警示：{}", err(&o));
    let e = err(&o);
    assert!(e.contains("\"code\":\"unused-binding\"") && e.contains("未使用的局部变量「新」"), "改写行应重报：{e}");
    assert!(!e.contains("unused-param") && !e.contains("「孤」"), "未改项仍应抑制：{e}");
    let o = run(&["--严", &a_rel]);
    assert_eq!(o.status.code(), Some(1), "--严 有新告警应 exit 1：{}", err(&o));

    // 5) 生成遇词法/语法错：exit 1 且不覆盖既有基线。
    std::fs::write(dir.join("sub/bad.tsnow"), "函数 (\n").unwrap();
    let before = std::fs::read_to_string(dir.join("baseline.tsv")).unwrap();
    let o = run(&["--生成基线", &rel_out, rel_dir]);
    assert_eq!(o.status.code(), Some(1), "坏源应拒绝生成：{}", err(&o));
    assert!(err(&o).contains("源文件有") && err(&o).contains("未生成"), "坏源提示：{}", err(&o));
    assert_eq!(std::fs::read_to_string(dir.join("baseline.tsv")).unwrap(), before, "失败不得覆盖基线");
    std::fs::remove_file(dir.join("sub/bad.tsnow")).unwrap();

    // 6) LSP 同源：打开 c.tsnow 既有「残」被基线静默；didChange 新增「新」→ 只报新。
    let uri = tansnow::lsp::path_to_uri(&dir.join("c.tsnow"));
    let c_new = "函数 乙() {\n  名 残 = 3\n  名 新 = 4\n  结果 0\n}\n文本：乙()\n";
    let change = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{{\"textDocument\":{{\"uri\":{},\"version\":2}},\"contentChanges\":[{{\"text\":{}}}]}}}}",
        tansnow::lsp::json::write_str(&uri),
        tansnow::lsp::json::write_str(c_new)
    );
    let wire = lsp_session_wire(&[lsp_open(&uri, c_src), change]);
    let (lo, _, _) = lsp_session(
        std::path::Path::new(env!("CARGO_BIN_EXE_tansnow")),
        root,
        &[("TANSNOW_LIB", Some(root.to_str().unwrap()))],
        &wire,
    );
    assert_eq!(lo.status.code(), Some(0), "LSP 会话应正常退出：{}", String::from_utf8_lossy(&lo.stderr));
    let lraw = String::from_utf8_lossy(&lo.stdout).to_string();
    assert!(lraw.contains("\"code\":\"unused-binding\"") && lraw.contains("未使用的局部变量「新」"), "LSP 应报新增：{lraw}");
    assert!(!lraw.contains("「残」"), "LSP 应抑制基线内「残」：{lraw}");

    // 7) 坏基线：LSP 经 showMessage（type=1）说明，仍按无配置回退出源诊断。
    std::fs::write(dir.join("baseline.tsv"), "坏\n").unwrap();
    let wire2 = lsp_session_wire(&[lsp_open(&uri, c_src)]);
    let (lo2, _, _) = lsp_session(
        std::path::Path::new(env!("CARGO_BIN_EXE_tansnow")),
        root,
        &[("TANSNOW_LIB", Some(root.to_str().unwrap()))],
        &wire2,
    );
    assert_eq!(lo2.status.code(), Some(0), "坏基线会话应正常退出：{}", String::from_utf8_lossy(&lo2.stderr));
    let lraw2 = String::from_utf8_lossy(&lo2.stdout).to_string();
    assert!(
        lraw2.contains("\"method\":\"window/showMessage\"") && lraw2.contains("\"type\":1") && lraw2.contains("基线格式错误"),
        "坏基线须经 showMessage 报因：{lraw2}"
    );
    assert!(lraw2.contains("\"code\":\"unused-binding\"") && lraw2.contains("「残」"), "坏基线回退无配置仍出源诊断：{lraw2}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Z 弧 v22（2026-12-21）：raw DEFLATE 流式增量压／解——显式状态机（块头/存头/存数/
/// 动头/码长表/长组表/数据/完）、跨块 32K 历史、逐喂自适应块型（固定/动态/存储取短）、
/// 空/单字节/随机/70KB 存块/预设字典/逐字节增量解码/截断与非法块型/重复收束/错误族
/// 与英文别名；流式压缩输出可被本库 `解` 与标准 zlib（Python 实测）解。
#[test]
fn z_compression_stream_v22() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zstream22");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("stream.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
函数 压分(组, 级, 策, 切, 折, 典) {
  名 流 = 压缩.新压(级, 策, 典)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 <= 0 {
      长 = 1
    }
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂压(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收压(流) {
    追加(出, b)
  }
  结果 出
}
函数 解分(组, 切, 折, 典) {
  名 流 = 压缩.新解(典)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 <= 0 {
      长 = 1
    }
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂解(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  名 尾 = 压缩.收解(流)
  循环 b 于 尾 {
    追加(出, b)
  }
  结果 出
}
名 原 = []
名 i = 0
当 i < 400 {
  追加(原, (i * 37 + i // 7) % 17 + 65)
  i += 1
}
名 空流 = 压缩.新压()
名 空压 = 压缩.收压(空流)
名 空解 = 压缩.新解()
压缩.喂解(空解, 空压)
文本：【空:】 + 判(长度(压缩.解(空压)) == 0) + 判(长度(压缩.收解(空解)) == 0) + 判(长度(空压) == 2)
循环 级 于 [0, 1, 4, 9] {
  循环 策 于 [0, 1, 2, 3, 4] {
    名 压 = 压分(原, 级, 策, [1, 7, 100, 333], 4, [])
    文本：【级】 + 转字(级) + 【/】 + 转字(策) + 【:】 + 判(压缩.解(压) == 原) + 判(解分(压, [2, 3, 5, 11, 97, 1001], 6, []) == 原)
  }
}
名 随 = []
名 st = 12345
i = 0
当 i < 3000 {
  st = (st * 1103515245 + 12345) % 2147483648
  追加(随, st // 65536 % 256)
  i += 1
}
循环 级随 于 [0, 4, 9] {
  名 随压 = 压分(随, 级随, 0, [4096], 1, [])
  文本：【随】 + 转字(级随) + 【:】 + 判(压缩.解(随压) == 随) + 判(解分(随压, [777], 1, []) == 随)
}
名 大 = []
i = 0
当 i < 66000 {
  追加(大, i % 256)
  i += 1
}
名 大压 = 压分(大, 0, 0, [70001], 1, [])
文本：【大存:】 + 判(压缩.解(大压) == 大) + 判(解分(大压, [2000], 1, []) == 大) + 判(长度(大压) > 65535)
名 典 = []
i = 0
当 i < 1000 {
  追加(典, (i * 13 + 7) % 251)
  i += 1
}
名 载 = []
i = 300
当 i < 600 {
  追加(载, 典[i])
  i += 1
}
名 压典 = 压分(载, 9, 0, [11], 1, 典)
文本：【典:】 + 判(压缩.解(压典, 典) == 载) + 判(解分(压典, [2], 1, 典) == 载)
名 压测 = 压分(原, 9, 0, [333], 1, [])
名 早流 = 压缩.新解()
名 早出 = []
名 早 = 假
i = 0
当 i < 长度(压测) {
  名 本 = 压缩.喂解(早流, [压测[i]])
  如果 长度(本) > 0 且 i + 1 < 长度(压测) {
    早 = 真
  }
  循环 b 于 本 {
    追加(早出, b)
  }
  i += 1
}
名 早尾 = 压缩.收解(早流)
文本：【早吐:】 + 判(早) + 判(早出 == 原) + 判(长度(早尾) == 0)
名 英流 = 压缩.deflate_stream(9, 0)
名 英出 = []
循环 b 于 压缩.stream_write(英流, 原) {
  追加(英出, b)
}
循环 b 于 压缩.stream_finish(英流) {
  追加(英出, b)
}
名 英解 = 压缩.inflate_stream()
名 英解出 = []
循环 b 于 压缩.stream_read(英解, 英出) {
  追加(英解出, b)
}
名 英尾 = 压缩.stream_close(英解)
文本：【英名:】 + 判(压缩.decompress(英出) == 原) + 判(英解出 == 原) + 判(长度(英尾) == 0)
名 残 = []
i = 0
当 i < 长度(压测) - 1 {
  追加(残, 压测[i])
  i += 1
}
名 截流 = 压缩.新解()
压缩.喂解(截流, 残)
文本：【截:】 + 面(函数() { 压缩.收解(截流) })
名 坏流 = 压缩.新解()
文本：【坏类:】 + 面(函数() { 压缩.喂解(坏流, [7]) })
名 复压流 = 压缩.新压()
名 复压一 = 压缩.收压(复压流)
文本：【复压:】 + 面(函数() { 压缩.收压(复压流) })
名 复解流 = 压缩.新解()
压缩.喂解(复解流, 压测)
名 复解一 = 压缩.收解(复解流)
文本：【复解:】 + 面(函数() { 压缩.收解(复解流) })
文本：【型:】 + 面(函数() { 压缩.新压(10) })
文本：【型策:】 + 面(函数() { 压缩.新压(9, 5) })
文本：【型典:】 + 面(函数() { 压缩.新压(9, 0, 5) })
文本：【型压:】 + 面(函数() { 压缩.喂压(5, []) })
文本：【型解:】 + 面(函数() { 压缩.喂解(5, []) })"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "流式脚本应成功：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    let mut want: Vec<String> = Vec::new();
    want.push("空:111".to_string());
    for lv in [0usize, 1, 4, 9] {
        for st in 0usize..5 {
            want.push(format!("级{lv}/{st}:11"));
        }
    }
    for lv in [0usize, 4, 9] {
        want.push(format!("随{lv}:11"));
    }
    want.push("大存:111".to_string());
    want.push("典:11".to_string());
    want.push("早吐:111".to_string());
    want.push("英名:111".to_string());
    want.push("截:压缩 无效：输入数据截断｜自定".to_string());
    want.push("坏类:压缩 无效：DEFLATE 块类型保留值｜自定".to_string());
    want.push("复压:压缩 无效：压流已收束｜自定".to_string());
    want.push("复解:压缩 无效：解流已收束｜自定".to_string());
    want.push("型:压缩 无效：新压 级别须为 0..9 的整数，得到 10｜自定".to_string());
    want.push("型策:压缩 无效：新压 策略须为 0..4 的整数，得到 5｜自定".to_string());
    want.push("型典:压缩 无效：新压 需要字节数组，得到 数｜自定".to_string());
    want.push("型压:压缩 无效：喂压 需要 压缩.新压(...) 的压流，得到 数｜自定".to_string());
    want.push("型解:压缩 无效：喂解 需要 压缩.新解(...) 的解流，得到 数｜自定".to_string());
    assert_eq!(lines.len(), want.len(), "行数：{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "第 {} 行：得 {:?}", i + 1, lines[i]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}


/// Z 弧 v23（2026-12-21）：流式容器——zlib（RFC 1950）／gzip（RFC 1952）包于 v22 raw 推式流，
/// 喂压/收压/喂解/收解 按流类型派发；空流、级×策略往返、随机、66000 B 存块、zlib 预设字典与
/// 错典、gzip 头选项（名/注/扩/时/速标/文本/头校验/系统）回读、多成员串联（含成员边界分块）、
/// 逐字节早吐、四英文别名，以及截断/坏头/坏尾/重复收束/类型错误全族。
#[test]
fn z_compression_stream_v23() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zstream23");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("stream23.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
函数 喂收(流, 组) {
  压缩.喂解(流, 组)
  结果 压缩.收解(流)
}
函数 压分z(组, 级, 策, 切, 折, 典) {
  名 流 = 压缩.新压zlib(级, 策, 典)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂压(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收压(流) {
    追加(出, b)
  }
  结果 出
}
函数 压分g(组, 级, 策, 头, 切, 折) {
  名 流 = 压缩.新压gz(级, 策, 头)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂压(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收压(流) {
    追加(出, b)
  }
  结果 出
}
函数 解分z(组, 切, 折, 典) {
  名 流 = 压缩.新解zlib(典)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂解(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收解(流) {
    追加(出, b)
  }
  结果 出
}
函数 解分g(组, 切, 折) {
  名 流 = 压缩.新解gz()
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂解(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收解(流) {
    追加(出, b)
  }
  结果 出
}
名 原 = []
名 i = 0
当 i < 400 {
  追加(原, (i * 37 + i // 7) % 17 + 65)
  i += 1
}
名 空流 = 压缩.新压zlib()
名 空喂 = 压缩.喂压(空流, [])
名 空压 = 压缩.收压(空流)
文本：【空z:】 + 判(长度(空喂) == 0) + 判(长度(空压) == 8) + 判(空压[0] == 120 且 空压[1] == 1) + 判(压缩.解zlib(空压) == []) + 判(解分z(空压, [1], 1, []) == [])
名 空g压 = 压缩.收压(压缩.新压gz())
文本：【空g:】 + 判(长度(空g压) == 20) + 判(压缩.解gz(空g压) == []) + 判(解分g(空g压, [1], 1) == [])
循环 级 于 [0, 1, 9] {
  循环 策 于 [0, 2, 4] {
    名 压z = 压分z(原, 级, 策, [1, 7, 100, 333], 4, [])
    文本：【zl】 + 转字(级) + 【/】 + 转字(策) + 【:】 + 判(压缩.解zlib(压z) == 原) + 判(解分z(压z, [2, 3, 5, 11, 97, 1001], 6, []) == 原)
  }
}
循环 级 于 [0, 1, 9] {
  循环 策 于 [0, 2, 4] {
    名 压g = 压分g(原, 级, 策, {}, [1, 7, 100, 333], 4)
    文本：【gz】 + 转字(级) + 【/】 + 转字(策) + 【:】 + 判(压缩.解gz(压g) == 原) + 判(解分g(压g, [2, 3, 5, 11, 97, 1001], 6) == 原)
  }
}
名 随 = []
名 st = 12345
i = 0
当 i < 3000 {
  st = (st * 1103515245 + 12345) % 2147483648
  追加(随, st // 65536 % 256)
  i += 1
}
循环 级随 于 [0, 4, 9] {
  名 压rz = 压分z(随, 级随, 0, [777], 1, [])
  文本：【随z】 + 转字(级随) + 【:】 + 判(压缩.解zlib(压rz) == 随) + 判(解分z(压rz, [13, 61, 257, 1021], 4, []) == 随)
  名 压rg = 压分g(随, 级随, 0, {}, [777], 1)
  文本：【随g】 + 转字(级随) + 【:】 + 判(压缩.解gz(压rg) == 随) + 判(解分g(压rg, [13, 61, 257, 1021], 4) == 随)
}
名 大 = []
i = 0
当 i < 66000 {
  追加(大, i % 256)
  i += 1
}
名 大z = 压分z(大, 0, 0, [70001], 1, [])
文本：【大z:】 + 判(压缩.解zlib(大z) == 大) + 判(解分z(大z, [5000], 1, []) == 大) + 判(长度(大z) > 65535)
名 大g = 压分g(大, 0, 0, {}, [70001], 1)
文本：【大g:】 + 判(压缩.解gz(大g) == 大) + 判(解分g(大g, [5000], 1) == 大) + 判(长度(大g) > 65535)
名 典 = []
i = 0
当 i < 1000 {
  追加(典, (i * 13 + 7) % 251)
  i += 1
}
名 载 = []
i = 300
当 i < 600 {
  追加(载, 典[i])
  i += 1
}
名 压典 = 压分z(载, 9, 0, [11], 1, 典)
文本：【典:】 + 判(压缩.解zlib(压典, 典) == 载) + 判(解分z(压典, [2], 1, 典) == 载)
名 错流 = 压缩.新解zlib([1, 2, 3])
文本：【错典:】 + 面(函数() { 压缩.喂解(错流, 压典) })
名 头 = {【名】: 【a.txt】, 【注】: 【note】, 【扩】: [1, 2, 3], 【时】: 123, 【速标】: 7, 【文本】: 真, 【头校验】: 真, 【系统】: 3}
名 压头 = 压分g(原, 9, 0, 头, [55], 1)
名 元 = 压缩.解gz头(压头)[0]
名 头对1 = 元[【名】] == 【a.txt】 且 元[【注】] == 【note】 且 元[【时】] == 123 且 元[【速标】] == 7
名 头对2 = 元[【系统】] == 3 且 元[【文本】] 且 元[【头校验】] 且 元[【扩】] == [1, 2, 3]
文本：【头g:】 + 判(压缩.解gz(压头) == 原) + 判(解分g(压头, [1], 1) == 原) + 判(头对1 且 头对2)
名 合 = []
循环 b 于 压头 { 追加(合, b) }
循环 b 于 压头 { 追加(合, b) }
名 双双 = []
循环 b 于 原 { 追加(双双, b) }
循环 b 于 原 { 追加(双双, b) }
文本：【多员:】 + 判(压缩.解gz(合) == 双双) + 判(解分g(合, [7, 1, 13], 3) == 双双) + 判(解分g(合, [长度(压头), 长度(压头)], 2) == 双双)
名 压测z = 压分z(原, 9, 0, [333], 1, [])
名 早流z = 压缩.新解zlib()
名 早出z = []
名 早z = 假
i = 0
当 i < 长度(压测z) {
  名 本 = 压缩.喂解(早流z, [压测z[i]])
  如果 长度(本) > 0 且 i + 1 < 长度(压测z) {
    早z = 真
  }
  循环 b 于 本 { 追加(早出z, b) }
  i += 1
}
名 早尾z = 压缩.收解(早流z)
文本：【早z:】 + 判(早z) + 判(早出z == 原) + 判(长度(早尾z) == 0)
名 压测g = 压分g(原, 9, 0, {}, [333], 1)
名 早流g = 压缩.新解gz()
名 早出g = []
名 早g = 假
i = 0
当 i < 长度(压测g) {
  名 本g = 压缩.喂解(早流g, [压测g[i]])
  如果 长度(本g) > 0 且 i + 1 < 长度(压测g) {
    早g = 真
  }
  循环 b 于 本g { 追加(早出g, b) }
  i += 1
}
名 早尾g = 压缩.收解(早流g)
文本：【早g:】 + 判(早g) + 判(早出g == 原) + 判(长度(早尾g) == 0)
名 英流z = 压缩.zlib_deflate_stream(9, 0)
名 英出z = []
循环 b 于 压缩.stream_write(英流z, 原) { 追加(英出z, b) }
循环 b 于 压缩.stream_finish(英流z) { 追加(英出z, b) }
名 英解z = 压缩.zlib_inflate_stream()
名 英解出z = []
循环 b 于 压缩.stream_read(英解z, 英出z) { 追加(英解出z, b) }
压缩.stream_close(英解z)
文本：【英z:】 + 判(压缩.decompress_zlib(英出z) == 原) + 判(英解出z == 原)
名 英流g = 压缩.gzip_deflate_stream(9, 0)
名 英出g = []
循环 b 于 压缩.stream_write(英流g, 原) { 追加(英出g, b) }
循环 b 于 压缩.stream_finish(英流g) { 追加(英出g, b) }
名 英解g = 压缩.gzip_inflate_stream()
名 英解出g = []
循环 b 于 压缩.stream_read(英解g, 英出g) { 追加(英解出g, b) }
压缩.stream_close(英解g)
文本：【英g:】 + 判(压缩.decompress_gzip(英出g) == 原) + 判(英解出g == 原)
名 尾z流 = 压缩.新解zlib()
名 尾z出 = []
循环 b 于 压缩.喂解(尾z流, 压测z) { 追加(尾z出, b) }
名 拖z = 压缩.喂解(尾z流, [1, 2, 3])
名 尾z收 = 压缩.收解(尾z流)
文本：【尾z:】 + 判(尾z出 == 原) + 判(长度(拖z) == 0) + 判(长度(尾z收) == 0)
名 尾g出 = []
名 尾g喂 = 压缩.新解gz()
循环 b 于 压缩.喂解(尾g喂, 压测g) { 追加(尾g出, b) }
名 拖g = 压缩.喂解(尾g喂, [7])
文本：【尾g短:】 + 面(函数() { 压缩.收解(尾g喂) })
名 尾g2流 = 压缩.新解gz()
压缩.喂解(尾g2流, 压测g)
名 零十 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
文本：【尾g长:】 + 面(函数() {
  压缩.喂解(尾g2流, 零十)
  结果 压缩.收解(尾g2流)
})
名 残z = []
i = 0
当 i < 长度(压测z) - 1 {
  追加(残z, 压测z[i])
  i += 1
}
名 截流z = 压缩.新解zlib()
压缩.喂解(截流z, 残z)
文本：【截z:】 + 面(函数() { 压缩.收解(截流z) })
名 残g = []
i = 0
当 i < 长度(压测g) - 1 {
  追加(残g, 压测g[i])
  i += 1
}
名 截流g = 压缩.新解gz()
压缩.喂解(截流g, 残g)
文本：【截g:】 + 面(函数() { 压缩.收解(截流g) })
名 缺头z = 压缩.新解zlib()
压缩.喂解(缺头z, [120])
文本：【截头z:】 + 面(函数() { 压缩.收解(缺头z) })
名 缺头g = 压缩.新解gz()
压缩.喂解(缺头g, [31, 139, 8])
文本：【截头g:】 + 面(函数() { 压缩.收解(缺头g) })
名 坏z = []
循环 b 于 空压 { 追加(坏z, b) }
坏z[长度(坏z) - 1] = 坏z[长度(坏z) - 1] + 1
文本：【坏az:】 + 面(函数() { 喂收(压缩.新解zlib(), 坏z) })
名 坏c = []
循环 b 于 压头 { 追加(坏c, b) }
坏c[长度(坏c) - 8] = 坏c[长度(坏c) - 8] + 1
文本：【坏crc:】 + 面(函数() { 喂收(压缩.新解gz(), 坏c) })
名 坏l = []
循环 b 于 压头 { 追加(坏l, b) }
坏l[长度(坏l) - 4] = 坏l[长度(坏l) - 4] + 1
文本：【坏长:】 + 面(函数() { 喂收(压缩.新解gz(), 坏l) })
名 坏魔 = []
循环 b 于 空g压 { 追加(坏魔, b) }
坏魔[0] = 0
文本：【坏魔:】 + 面(函数() { 喂收(压缩.新解gz(), 坏魔) })
名 坏保 = []
循环 b 于 空g压 { 追加(坏保, b) }
坏保[3] = 坏保[3] + 64
文本：【坏保:】 + 面(函数() { 喂收(压缩.新解gz(), 坏保) })
名 坏头g = []
循环 b 于 压头 { 追加(坏头g, b) }
坏头g[4] = 坏头g[4] + 1
文本：【坏头g:】 + 面(函数() { 喂收(压缩.新解gz(), 坏头g) })
文本：【坏z头:】 + 面(函数() { 喂收(压缩.新解zlib(), [120, 2]) })
名 复压z流 = 压缩.新压zlib()
压缩.收压(复压z流)
文本：【复压z:】 + 面(函数() { 压缩.收压(复压z流) })
名 复压g流 = 压缩.新压gz()
压缩.收压(复压g流)
文本：【复压g:】 + 面(函数() { 压缩.收压(复压g流) })
名 复解z流 = 压缩.新解zlib()
压缩.喂解(复解z流, 空压)
压缩.收解(复解z流)
文本：【复解z:】 + 面(函数() { 压缩.收解(复解z流) })
名 复解g流 = 压缩.新解gz()
压缩.喂解(复解g流, 空g压)
压缩.收解(复解g流)
文本：【复解g:】 + 面(函数() { 压缩.收解(复解g流) })
文本：【型z:】 + 面(函数() { 压缩.新压zlib(10) })
文本：【型gz:】 + 面(函数() { 压缩.新压gz(9, 5) })
文本：【型zd:】 + 面(函数() { 压缩.新解zlib(5) })
文本：【型gz头:】 + 面(函数() { 压缩.新压gz(9, 0, 5) })
文本：【型压g:】 + 面(函数() { 压缩.喂压(压缩.新解gz(), []) })
文本：【型解z:】 + 面(函数() { 压缩.喂解(压缩.新压zlib(), []) })
文本：【型典z:】 + 面(函数() { 压缩.新压zlib(9, 0, 5) })"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "v23 流式容器脚本应成功：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    let mut want: Vec<String> = Vec::new();
    want.push("空z:11111".to_string());
    want.push("空g:111".to_string());
    for lv in [0usize, 1, 9] {
        for st in [0usize, 2, 4] {
            want.push(format!("zl{lv}/{st}:11"));
        }
    }
    for lv in [0usize, 1, 9] {
        for st in [0usize, 2, 4] {
            want.push(format!("gz{lv}/{st}:11"));
        }
    }
    for lv in [0usize, 4, 9] {
        want.push(format!("随z{lv}:11"));
        want.push(format!("随g{lv}:11"));
    }
    want.push("大z:111".to_string());
    want.push("大g:111".to_string());
    want.push("典:11".to_string());
    want.push("错典:压缩 无效：zlib 预设字典校验不符｜自定".to_string());
    want.push("头g:111".to_string());
    want.push("多员:111".to_string());
    want.push("早z:111".to_string());
    want.push("早g:111".to_string());
    want.push("英z:11".to_string());
    want.push("英g:11".to_string());
    want.push("尾z:111".to_string());
    want.push("尾g短:压缩 无效：输入数据截断｜自定".to_string());
    want.push("尾g长:压缩 无效：gzip 魔数或压缩方法不符｜自定".to_string());
    want.push("截z:压缩 无效：输入数据截断｜自定".to_string());
    want.push("截g:压缩 无效：输入数据截断｜自定".to_string());
    want.push("截头z:压缩 无效：输入数据截断｜自定".to_string());
    want.push("截头g:压缩 无效：输入数据截断｜自定".to_string());
    want.push("坏az:压缩 无效：Adler-32 校验不符｜自定".to_string());
    want.push("坏crc:压缩 无效：CRC-32 校验不符｜自定".to_string());
    want.push("坏长:压缩 无效：gzip 长度不符｜自定".to_string());
    want.push("坏魔:压缩 无效：gzip 魔数或压缩方法不符｜自定".to_string());
    want.push("坏保:压缩 无效：gzip 头保留位非零｜自定".to_string());
    want.push("坏头g:压缩 无效：gzip 头校验不符｜自定".to_string());
    want.push("坏z头:压缩 无效：zlib 头校验失败｜自定".to_string());
    want.push("复压z:压缩 无效：压流已收束｜自定".to_string());
    want.push("复压g:压缩 无效：压流已收束｜自定".to_string());
    want.push("复解z:压缩 无效：解流已收束｜自定".to_string());
    want.push("复解g:压缩 无效：解流已收束｜自定".to_string());
    want.push("型z:压缩 无效：新压zlib 级别须为 0..9 的整数，得到 10｜自定".to_string());
    want.push("型gz:压缩 无效：新压gz 策略须为 0..4 的整数，得到 5｜自定".to_string());
    want.push("型zd:压缩 无效：新解zlib 需要字节数组，得到 数｜自定".to_string());
    want.push("型gz头:压缩 无效：压gz 头选项须为字典，得到 数｜自定".to_string());
    want.push("型压g:压缩 无效：喂压 需要 压缩.新压(...) 的压流，得到 字典｜自定".to_string());
    want.push("型解z:压缩 无效：喂解 需要 压缩.新解(...) 的解流，得到 字典｜自定".to_string());
    want.push("型典z:压缩 无效：新压zlib 需要字节数组，得到 数｜自定".to_string());
    assert_eq!(lines.len(), want.len(), "行数：{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "第 {} 行：得 {:?}", i + 1, lines[i]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}


/// lint baseline 余项批（2026-12-21）：`--生成基线` 支持 `--配置` 显式覆盖与 `--契`；
/// `--核对基线` 按当前扫描集合对照旧快照报过期／新增（一致 exit 0、差异 exit 1、不改旧文件）。
#[test]
fn lint_baseline_check_stale_and_config_contract() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let rel_dir = "build/vm-sandbox/lint_baseline_check";
    let dir = root.join(rel_dir);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src/sub")).unwrap();
    std::fs::create_dir_all(dir.join("cfx")).unwrap();
    let a_src = "函数 算(未用参) {\n  名 孤 = 1\n  结果 2\n}\n文本：算(1)\n";
    let b_src = "函数 丙() {\n  名 留 = 1\n  结果 0\n}\n文本：丙()\n";
    std::fs::write(dir.join("src/a.tsnow"), a_src).unwrap();
    std::fs::write(dir.join("src/sub/b.tsnow"), b_src).unwrap();
    std::fs::write(dir.join("alt.cfg"), "关 unused-binding\n").unwrap();
    std::fs::write(dir.join("bad.cfg"), "关 不存在码\n").unwrap();
    std::fs::write(
        dir.join("cfx/contracts.tsnow"),
        "类型 形 {\n  圆(半径)\n  方(边, 高)\n  点\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("cfx/use.tsnow"),
        "函数 f(v) {\n  结果 匹配 (v) {\n    圆(名 r) 则 { 结果 r }\n    方(名 w, 名 h) 则 { 结果 w + h }\n  }\n}\n文本：f(形.圆(1))\n",
    )
    .unwrap();
    let run = |args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(args)
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败")
    };
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let p = |name: &str| format!("{}/{}", rel_dir, name);
    let base = p("base.tsv");
    let src = p("src");

    // 1) 生成（目录递归；含 src 前缀相对路径）→ 3 条 2 文件；核对一致 exit 0。
    let o = run(&["--生成基线", &base, &src]);
    assert_eq!(o.status.code(), Some(0), "生成应成功：{}", err(&o));
    assert!(err(&o).contains("已生成基线") && err(&o).contains("3 条，2 文件"), "{}", err(&o));
    let text = std::fs::read_to_string(dir.join("base.tsv")).unwrap();
    assert!(text.contains("src/a.tsnow\tunused-binding\t未使用的局部变量「孤」\t名 孤 = 1\n"), "{text}");
    assert!(text.contains("src/sub/b.tsnow\tunused-binding\t未使用的局部变量「留」\t名 留 = 1\n"), "{text}");
    let before = text;
    let o = run(&["--核对基线", &base, &src]);
    assert_eq!(o.status.code(), Some(0), "一致应 exit 0：{}", err(&o));
    assert!(err(&o).contains("核对基线：一致（3 条，2 文件）"), "{}", err(&o));
    assert!(!err(&o).contains("基线过期") && !err(&o).contains("基线新增"), "{}", err(&o));
    assert_eq!(std::fs::read_to_string(dir.join("base.tsv")).unwrap(), before, "核对不得改基线文件");

    // 2) 新增一条告警 → 新增 1，过期 0，exit 1；随后把原行改名 → 旧条过期＋新条新增。
    std::fs::write(
        dir.join("src/a.tsnow"),
        "函数 算(未用参) {\n  名 孤 = 1\n  名 新 = 4\n  结果 2\n}\n文本：算(1)\n",
    )
    .unwrap();
    let o = run(&["--核对基线", &base, &src]);
    assert_eq!(o.status.code(), Some(1), "新增应 exit 1：{}", err(&o));
    let e = err(&o);
    assert!(e.contains("基线新增：src/a.tsnow\tunused-binding\t未使用的局部变量「新」\t名 新 = 4\t旧=0 现=1"), "{e}");
    assert!(e.contains("核对基线：过期 0 条，新增 1 条（旧 3 条，现 4 条）"), "{e}");
    std::fs::write(
        dir.join("src/a.tsnow"),
        "函数 算(未用参) {\n  名 旧 = 1\n  名 新 = 4\n  结果 2\n}\n文本：算(1)\n",
    )
    .unwrap();
    let o = run(&["--核对基线", &base, &src]);
    assert_eq!(o.status.code(), Some(1));
    let e = err(&o);
    assert!(e.contains("基线过期：src/a.tsnow\tunused-binding\t未使用的局部变量「孤」\t名 孤 = 1\t旧=1 现=0"), "{e}");
    assert!(e.contains("基线新增：src/a.tsnow\tunused-binding\t未使用的局部变量「新」\t名 新 = 4\t旧=0 现=1"), "{e}");
    assert!(e.contains("基线新增：src/a.tsnow\tunused-binding\t未使用的局部变量「旧」\t名 旧 = 1\t旧=0 现=1"), "{e}");
    assert!(e.contains("核对基线：过期 1 条，新增 2 条（旧 3 条，现 4 条）"), "{e}");

    // 3) 重生成后一致；删掉「新」→ 过期 1、新增 0，exit 1；重生成恢复。
    let o = run(&["--生成基线", &base, &src]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(err(&o).contains("4 条，2 文件"), "{}", err(&o));
    let o = run(&["--核对基线", &base, &src]);
    assert_eq!(o.status.code(), Some(0), "重生成后应一致：{}", err(&o));
    std::fs::write(
        dir.join("src/a.tsnow"),
        "函数 算(未用参) {\n  名 旧 = 1\n  结果 2\n}\n文本：算(1)\n",
    )
    .unwrap();
    let o = run(&["--核对基线", &base, &src]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("核对基线：过期 1 条，新增 0 条（旧 4 条，现 3 条）"), "{}", err(&o));
    assert!(err(&o).contains("基线过期：src/a.tsnow\tunused-binding\t未使用的局部变量「新」\t名 新 = 4\t旧=1 现=0"), "{}", err(&o));
    std::fs::write(dir.join("src/a.tsnow"), a_src).unwrap();
    let o = run(&["--生成基线", &base, &src]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));

    // 3b) 基线文件头 BOM＋缩进注释可解析（与 .tansnowlint 同口径）且核对一致。
    let orig_base = std::fs::read_to_string(dir.join("base.tsv")).unwrap();
    std::fs::write(
        dir.join("bom.tsv"),
        format!("\u{feff}{}  # 缩进注释\n", orig_base),
    )
    .unwrap();
    let o = run(&["--核对基线", &p("bom.tsv"), &src]);
    assert_eq!(o.status.code(), Some(0), "BOM／缩进注释基线应可解析：{}", err(&o));
    assert!(err(&o).contains("核对基线：一致（3 条，2 文件）"), "{}", err(&o));

    // 4) `--配置` 显式覆盖：关 unused-binding → 仅剩 unused-param 1 条；核对同配置一致；
    //    换默认配置核对则报 2 条新增（untracked) exit 1。
    let alt = p("alt.tsv");
    let cfg = p("alt.cfg");
    let o = run(&["--生成基线", &alt, "--配置", &cfg, &src]);
    assert_eq!(o.status.code(), Some(0), "带配置生成应成功：{}", err(&o));
    assert!(err(&o).contains("1 条，2 文件"), "{}", err(&o));
    let at = std::fs::read_to_string(dir.join("alt.tsv")).unwrap();
    assert!(at.contains("src/a.tsnow\tunused-param\t"), "{at}");
    assert!(!at.contains("unused-binding"), "显式配置应关掉 unused-binding：{at}");
    let o = run(&["--核对基线", &alt, "--配置", &cfg, &src]);
    assert_eq!(o.status.code(), Some(0), "同配置核对应一致：{}", err(&o));
    assert!(err(&o).contains("核对基线：一致（1 条，2 文件）"), "{}", err(&o));
    let o = run(&["--核对基线", &alt, &src]);
    assert_eq!(o.status.code(), Some(1), "默认配置应报新增：{}", err(&o));
    assert!(err(&o).contains("核对基线：过期 0 条，新增 2 条（旧 1 条，现 3 条）"), "{}", err(&o));
    // 坏显式配置：exit 1 且不写盘。
    let bad_out = p("badout.tsv");
    let o = run(&["--生成基线", &bad_out, "--配置", &p("bad.cfg"), &src]);
    assert_eq!(o.status.code(), Some(1), "坏配置应拒绝：{}", err(&o));
    assert!(err(&o).contains("lint 配置错误"), "{}", err(&o));
    assert!(!dir.join("badout.tsv").exists(), "坏配置不得写出基线");

    // 4b) 源在输出目录之外：显式拒绝且不写盘。
    std::fs::create_dir_all(dir.join("out")).unwrap();
    let out_out = p("out/o.tsv");
    let o = run(&["--生成基线", &out_out, &src]);
    assert_eq!(o.status.code(), Some(1), "源在输出目录外应拒绝：{}", err(&o));
    assert!(err(&o).contains("源文件在基线输出目录之外"), "{}", err(&o));
    assert!(!dir.join("out/o.tsv").exists(), "越根失败不得写出基线");

    // 5) `--契`：跨文件契约参与 non-exhaustive-match；生成含该条、核对一致；
    //    缺 --契 时源文件不可解析（exit 1）。
    let ctsv = p("cfx/c.tsv");
    let cpath = p("cfx/contracts.tsnow");
    let use_p = p("cfx/use.tsnow");
    let o = run(&["--生成基线", &ctsv, "--契", &cpath, &use_p]);
    assert_eq!(o.status.code(), Some(0), "带契约生成应成功：{}", err(&o));
    let ct = std::fs::read_to_string(dir.join("cfx/c.tsv")).unwrap();
    assert!(ct.contains("use.tsnow\tnon-exhaustive-match\t匹配未穷尽类型「形」：缺「点」\t结果 匹配 (v) {\n"), "{ct}");
    let o = run(&["--核对基线", &ctsv, "--契", &cpath, &use_p]);
    assert_eq!(o.status.code(), Some(0), "带契约核对应一致：{}", err(&o));
    assert!(err(&o).contains("核对基线：一致（1 条，1 文件）"), "{}", err(&o));
    std::fs::remove_file(dir.join("cfx/c.tsv")).unwrap();
    let o = run(&["--生成基线", &ctsv, &use_p]);
    assert_eq!(o.status.code(), Some(1), "缺契约应解析失败：{}", err(&o));
    assert!(err(&o).contains("源文件有语法错误") && !dir.join("cfx/c.tsv").exists(), "{}", err(&o));

    // 6) 错误路径：缺基线／坏格式／互斥／与其它模式联用。
    let o = run(&["--核对基线", &p("missing.tsv"), &src]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("核对基线：基线无法读取"), "{}", err(&o));
    std::fs::write(dir.join("bad.tsv"), "坏\n").unwrap();
    let o = run(&["--核对基线", &p("bad.tsv"), &src]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("基线格式错误"), "{}", err(&o));
    let o = run(&["--生成基线", &base, "--核对基线", &alt, &src]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("--生成基线 与 --核对基线 互斥"), "{}", err(&o));
    let o = run(&["--核对基线", &base, &src, "--check"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("--核对基线 不能与其它模式／旗标联用"), "{}", err(&o));

    let _ = std::fs::remove_dir_all(&dir);
}


/// Z 弧 v24（2026-12-21）：流式压小块合批——`新压／新压zlib／新压gz` 可选末参 `批=0`
/// （0 保持 v22/v23 路径；N∈1..1048576 累计缓存至 ≥N 字节按 N 字节一块，收压冲余量再写末块）；
/// 合批后小块开销下降（同数据输出更小）、蓄满前不吐、空流与错误族、72000 B 存块大流双解。
#[test]
fn z_compression_stream_v24() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zstream24");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("stream24.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
函数 压分(组, 级, 策, 典, 批, 切, 折) {
  名 流 = 压缩.新压(级, 策, 典, 批)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂压(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收压(流) {
    追加(出, b)
  }
  结果 出
}
函数 压分z(组, 级, 策, 典, 批, 切, 折) {
  名 流 = 压缩.新压zlib(级, 策, 典, 批)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂压(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收压(流) {
    追加(出, b)
  }
  结果 出
}
函数 压分g(组, 级, 策, 头, 批, 切, 折) {
  名 流 = 压缩.新压gz(级, 策, 头, 批)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂压(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收压(流) {
    追加(出, b)
  }
  结果 出
}
函数 解分(组, 切, 折) {
  名 流 = 压缩.新解()
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂解(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收解(流) {
    追加(出, b)
  }
  结果 出
}
函数 解分z(组, 切, 折, 典) {
  名 流 = 压缩.新解zlib(典)
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂解(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收解(流) {
    追加(出, b)
  }
  结果 出
}
函数 解分g(组, 切, 折) {
  名 流 = 压缩.新解gz()
  名 出 = []
  名 i = 0
  名 序 = 0
  当 i < 长度(组) {
    名 长 = 切[序 % 折]
    如果 长 > 长度(组) - i {
      长 = 长度(组) - i
    }
    名 块 = []
    名 k = 0
    当 k < 长 {
      追加(块, 组[i + k])
      k += 1
    }
    循环 b 于 压缩.喂解(流, 块) {
      追加(出, b)
    }
    i += 长
    序 += 1
  }
  循环 b 于 压缩.收解(流) {
    追加(出, b)
  }
  结果 出
}
名 原 = []
名 i = 0
当 i < 600 {
  追加(原, i % 5 + 65)
  i += 1
}
名 逐 = 压分(原, 1, 0, [], 0, [61], 1)
名 合 = 压分(原, 1, 0, [], 256, [61], 1)
文本：【合:】 + 判(压缩.解(逐) == 原) + 判(压缩.解(合) == 原) + 判(长度(合) < 长度(逐)) + 判(解分(合, [7, 13], 2) == 原)
名 小流 = 压缩.新压(1, 0, [], 4096)
名 早出 = 假
i = 0
当 i < 长度(原) {
  名 止 = i + 37
  如果 止 > 长度(原) {
    止 = 长度(原)
  }
  名 块 = []
  名 k = 0
  当 i + k < 止 {
    追加(块, 原[i + k])
    k += 1
  }
  如果 长度(压缩.喂压(小流, 块)) > 0 {
    早出 = 真
  }
  i = 止
}
名 余出 = 压缩.收压(小流)
文本：【蓄:】 + 判(早出) + 判(压缩.解(余出) == 原)
名 空压 = 压缩.收压(压缩.新压(1, 0, [], 64))
名 空z = 压缩.收压(压缩.新压zlib(1, 0, [], 64))
名 空g = 压缩.收压(压缩.新压gz(1, 0, {}, 64))
文本：【空批:】 + 判(长度(空压) == 2 且 压缩.解(空压) == []) + 判(长度(空z) == 8 且 压缩.解zlib(空z) == []) + 判(长度(空g) == 20 且 压缩.解gz(空g) == [])
名 大 = []
i = 0
当 i < 72000 {
  追加(大, i % 256)
  i += 1
}
名 大压 = 压分(大, 0, 0, [], 4096, [5000], 1)
文本：【大:】 + 判(压缩.解(大压) == 大) + 判(解分(大压, [4000], 1) == 大) + 判(长度(大压) > 65535)
名 大z = 压分z(大, 0, 0, [], 4096, [5000], 1)
文本：【大z:】 + 判(压缩.解zlib(大z) == 大)
名 大g = 压分g(大, 0, 0, {}, 4096, [5000], 1)
文本：【大g:】 + 判(压缩.解gz(大g) == 大)
名 逐z = 压分z(原, 1, 0, [], 0, [61], 1)
名 合z = 压分z(原, 1, 0, [], 256, [61], 1)
名 合g = 压分g(原, 1, 0, {}, 256, [61], 1)
文本：【容:】 + 判(压缩.解zlib(逐z) == 原) + 判(压缩.解zlib(合z) == 原) + 判(解分z(合z, [17], 1, []) == 原) + 判(压缩.解gz(合g) == 原) + 判(解分g(合g, [17], 1) == 原)
名 单喂 = 压分(原, 1, 0, [], 64, [600], 1)
名 切喂 = 压分(原, 1, 0, [], 64, [61], 1)
文本：【大喂:】 + 判(压缩.解(单喂) == 原) + 判(单喂 == 切喂) + 判(解分(单喂, [17], 1) == 原)
文本：【型1:】 + 面(函数() { 压缩.新压(9, 0, [], -1) })
文本：【型2:】 + 面(函数() { 压缩.新压(9, 0, [], 1048577) })
文本：【型3:】 + 面(函数() { 压缩.新压zlib(9, 0, [], -2) })
文本：【型4:】 + 面(函数() { 压缩.新压gz(9, 0, {}, 2000000) })"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "v24 合批脚本应成功：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    let want = vec![
        "合:1111".to_string(),
        "蓄:01".to_string(),
        "空批:111".to_string(),
        "大:111".to_string(),
        "大z:1".to_string(),
        "大g:1".to_string(),
        "容:11111".to_string(),
        "大喂:111".to_string(),
        "型1:压缩 无效：新压 批须为 0..1048576 的整数，得到 -1｜自定".to_string(),
        "型2:压缩 无效：新压 批须为 0..1048576 的整数，得到 1048577｜自定".to_string(),
        "型3:压缩 无效：新压zlib 批须为 0..1048576 的整数，得到 -2｜自定".to_string(),
        "型4:压缩 无效：新压gz 批须为 0..1048576 的整数，得到 2000000｜自定".to_string(),
    ];
    assert_eq!(lines.len(), want.len(), "行数：{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "第 {} 行：得 {:?}", i + 1, lines[i]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}


/// P2 深水加固批（2026-12-21）：`模式` 与 `状态` 边界矩阵——前缀短于数组／含空表／唯一深等
/// （含 空／2 与 2.0／字典键序）／字典余项模式（非布尔非字典显式错）／可选键／补充平面码点／
/// 正则搜索语义／超 2^53 整数界与浮点 2^60／非空模式／自定空白文回退与抛错传播／自定回调
/// 路径传参／错文三错形／常与枚举键序与空／验式九类非法形；状态批净零不触发、嵌套批单事件、
/// 批抛错仍提交并通知、自撤次事件不再调、同事件撤订快照语义、根目标、缺层新建事件、快照/
/// 还原深隔离与幂等、计算缺依赖后补全重算、还原驱动监听与订算、数组追加事件、回调抛错后
/// 队列不滞、算取返回隔离、回调改变化项不污染邻监听、负下标监听。
#[test]
fn schema_state_deep_edges() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/deep_schema_state");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("deep.tsnow");
    std::fs::write(
        &script,
        r#"库 模式 = 【库/模式.tsnow】
库 状态 = 【库/状态.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
名 前式 = {【类】: 【数组】, 【前缀】: [{【类】: 【数】}, {【类】: 【文字】}], 【项】: {【类】: 【真假】}}
文本：【前1:】 + 判(模式.是(前式, [1])) + 判(模式.是(前式, [1, 【a】])) + 判(模式.是(前式, [1, 【a】, 真])) + 判(模式.是(前式, [1, 【a】, 1])) + 判(模式.是(前式, [1, 2]))
名 含式 = {【类】: 【数组】, 【含】: {【类】: 【数】, 【最小】: 5}}
文本：【含:】 + 判(模式.是(含式, [])) + 判(模式.是(含式, [1])) + 判(模式.是(含式, [1, 5])) + 模式.验(含式, [])[1][0][【码】]
名 唯式 = {【类】: 【数组】, 【唯一】: 真}
文本：【唯:】 + 判(模式.是(唯式, [[1, 空], [1, 空]])) + 判(模式.是(唯式, [[1], [1, 2]])) + 判(模式.是(唯式, [2, 2.0])) + 判(模式.是(唯式, [{【a】: 1, 【b】: 2}, {【b】: 2, 【a】: 1}])) + 判(模式.是(唯式, [空, 空]))
名 余式 = {【类】: 【字典】, 【字段】: {【a】: {【类】: 【数】}}, 【余】: {【类】: 【文字】, 【最短】: 2}}
文本：【余:】 + 判(模式.是(余式, {【a】: 1, 【b】: 【xy】})) + 判(模式.是(余式, {【a】: 1, 【c】: 5})) + 模式.错文(模式.验(余式, {【a】: 1, 【c】: 5})[1])
文本：【余型:】 + 面(函数() { 模式.验式({【类】: 【字典】, 【字段】: {【a】: {【类】: 【数】}}, 【余】: 5}) })
名 选式 = {【类】: 【字典】, 【字段】: {【a】: {【类】: 【数】}, 【b】: {【类】: 【文字】}}, 【选】: [【b】]}
文本：【选:】 + 判(模式.是(选式, {【a】: 1})) + 判(模式.是(选式, {【a】: 1, 【b】: 【x】})) + 判(模式.是(选式, {【a】: 1, 【b】: 3})) + 判(模式.是(选式, {【b】: 【x】})) + 判(模式.是(选式, {【a】: 1, 【外】: 真}))
名 文式 = {【类】: 【文字】, 【最短】: 1, 【最长】: 1}
文本：【码点:】 + 判(模式.是(文式, 【𬜯】)) + 判(模式.是({【类】: 【文字】, 【正则】: 【甲】}, 【乙甲丙】)) + 判(模式.是({【类】: 【文字】, 【正则】: 【^甲$】}, 【乙甲丙】)) + 判(模式.是({【类】: 【文字】, 【正则】: 【^甲$】}, 【甲】))
名 界式 = {【类】: 【数】, 【最小】: 9007199254740993}
文本：【界:】 + 判(模式.是(界式, 9007199254740992)) + 判(模式.是(界式, 9007199254740993)) + 判(模式.是({【类】: 【数】, 【最小】: 1152921504606846976}, 1152921504606846976.0)) + 判(模式.是({【类】: 【数】, 【最大】: 1152921504606846975}, 1152921504606846976.0))
名 非式 = {【类】: 【非】, 【式】: {【类】: 【空】}}
文本：【非:】 + 判(模式.是(非式, 空)) + 判(模式.是(非式, 0)) + 判(模式.是(非式, 假))
名 自空 = {【类】: 【自定】, 【文】: 【自定义】, 【验】: 函数(v, 路) { 结果 【】 }}
名 自无 = {【类】: 【自定】, 【验】: 函数(v, 路) { 结果 【】 }}
名 自爆 = {【类】: 【自定】, 【验】: 函数(v, 路) { 错：【爆炸】 } }
文本：【自定:】 + 模式.错文(模式.验(自空, 0)[1]) + 【/】 + 模式.错文(模式.验(自无, 0)[1])
文本：【自定爆:】 + 面(函数() { 模式.验(自爆, 0) })
名 见路 = []
名 观路 = {【类】: 【自定】, 【验】: 函数(v, 路) {
  追加(见路, 转字(路))
  结果 真
}}
名 套路 = {【类】: 【字典】, 【字段】: {【甲】: {【类】: 【数组】, 【项】: 观路}}}
文本：【路:】 + 判(模式.是(套路, {【甲】: [1, 2]})) + 转字(见路[0]) + 【;】 + 转字(见路[1])
文本：【错文1:】 + 面(函数() { 模式.错文([{【路】: [], 【码】: 1, 【文】: 【x】}]) })
文本：【错文2:】 + 面(函数() { 模式.错文([{【路】: 【a】, 【码】: 【x】, 【文】: 【y】}]) })
文本：【错文3:】 + 面(函数() { 结果 模式.错文([{【路】: [【a】, 0, 真], 【码】: 【c】, 【文】: 【m】}]) })
名 常双 = {【类】: 【常】, 【值】: {【k】: [1, 空]}}
文本：【常:】 + 判(模式.是(常双, {【k】: [1, 空]})) + 判(模式.是(常双, {【k】: [1]})) + 判(模式.是(常双, {【k】: [1, 空, 2]})) + 判(模式.是({【类】: 【枚举】, 【值】: [{【a】: 1, 【b】: 2}]}, {【b】: 2, 【a】: 1}))
文本：【验式1:】 + 面(函数() { 模式.验式({【类】: 【数组】, 【最短】: 2, 【余】: 真}) })
文本：【验式2:】 + 面(函数() { 模式.验式({【类】: 【字典】, 【字段】: 1}) })
文本：【验式3:】 + 面(函数() { 模式.验式({【类】: 【字典】, 【字段】: {【a】: {【类】: 【任】}}, 【选】: 【a】}) })
文本：【验式4:】 + 面(函数() { 模式.验式({【类】: 【非】}) })
文本：【验式5:】 + 面(函数() { 模式.验式({【类】: 【枚举】, 【值】: 1}) })
文本：【验式6:】 + 面(函数() { 模式.验式({【类】: 【数组】, 【前缀】: 1}) })
文本：【验式7:】 + 面(函数() { 模式.验式({【类】: 【文字】, 【正则】: 5}) })
文本：【验式8:】 + 面(函数() { 模式.验式({【类】: 【且】, 【式】: [1]}) })
文本：【验式9:】 + 面(函数() { 模式.验式({【类】: 【自定】, 【验】: 5}) })
名 仓1 = 状态.造({【计数】: 0})
名 事1 = []
状态.订(仓1, [【计数】], 函数(变) { 追加(事1, 转字(变[0][【后】])) })
名 回1 = 状态.批(仓1, 函数() {
  状态.设(仓1, [【计数】], 5)
  状态.设(仓1, [【计数】], 0)
  结果 【ok】
})
文本：【批零:】 + 判(回1 == 【ok】) + 判(长度(事1) == 0)
名 仓2 = 状态.造({【甲】: 0, 【乙】: 0})
名 记2 = []
状态.订(仓2, [[【甲】], [【乙】]], 函数(变) { 追加(记2, 转字(长度(变))) })
状态.批(仓2, 函数() {
  状态.设(仓2, [【甲】], 1)
  状态.批(仓2, 函数() {
    状态.设(仓2, [【乙】], 2)
  })
  状态.设(仓2, [【甲】], 3)
})
文本：【嵌批:】 + 判(长度(记2) == 1) + 记2[0]
名 仓3 = 状态.造({【x】: 0})
名 记3 = []
状态.订(仓3, [【x】], 函数(变) { 追加(记3, 转字(变[0][【后】])) })
文本：【批爆:】 + 面(函数() {
  状态.批(仓3, 函数() {
    状态.设(仓3, [【x】], 1)
    错：【批坏】
  })
})
文本：【批爆后:】 + 转字(状态.取(仓3, [【x】])) + 【/】 + 转字(长度(记3))
名 仓4 = 状态.造({【x】: 0})
名 记4 = []
名 票4 = 0
票4 = 状态.订(仓4, [【x】], 函数(变) {
  追加(记4, 【自】)
  状态.撤订(仓4, 票4)
})
状态.设(仓4, [【x】], 1)
状态.设(仓4, [【x】], 2)
文本：【自撤:】 + 转字(长度(记4)) + 【/】 + 记4[0]
名 仓5 = 状态.造({【x】: 0})
名 记5 = []
名 票5 = 0
票5 = 状态.订(仓5, [【x】], 函数(变) {
  追加(记5, 【甲调】)
  状态.撤订(仓5, 票5)
})
状态.订(仓5, [【x】], 函数(变) {
  追加(记5, 【乙调】)
})
状态.设(仓5, [【x】], 1)
文本：【同撤:】 + 转字(长度(记5)) + 【/】 + 连接(记5, 【,】)
名 仓6 = 状态.造({【a】: 1, 【b】: {【c】: 2}})
名 记6 = []
状态.订(仓6, [], 函数(变) { 追加(记6, 转字(变[0][【路径】])) })
状态.设(仓6, [【b】, 【c】], 5)
文本：【根观:】 + 转字(长度(记6))
名 仓7 = 状态.造({})
名 记7 = []
状态.订(仓7, [【a】, 【b】], 函数(变) {
  追加(记7, 转字(变[0][【有前】]) + 【/】 + 转字(变[0][【有后】]) + 【/】 + 转字(变[0][【后】]))
})
状态.设(仓7, [【a】, 【b】], 7)
文本：【缺建:】 + 连接(记7, 【|】)
名 仓8 = 状态.造({【v】: [1, {【k】: 2}]})
名 快8 = 状态.快照(仓8)
快8[【v】][1][【k】] = 99
文本：【快隔:】 + 转字(状态.取(仓8, [【v】, 1, 【k】]))
文本：【快复:】 + 转字(状态.快照(仓8)[【v】][1][【k】])
名 种8 = 状态.快照(仓8)
文本：【还原1:】 + 转字(状态.还原(仓8, {【v】: [1, {【k】: 7}]})) + 【/】 + 转字(状态.取(仓8, [【v】, 1, 【k】]))
文本：【还原2:】 + 转字(状态.还原(仓8, {【v】: [1, {【k】: 7}]})) + 【/】 + 转字(状态.还原(仓8, 种8)) + 【/】 + 转字(状态.取(仓8, [【v】, 1, 【k】]))
名 仓9 = 状态.造({【a】: 1})
名 算次 = 0
状态.算(仓9, 【和】, [[【缺】], [【a】]], 函数() {
  算次 += 1
  名 r = -1
  尝试 { r = 状态.取(仓9, [【缺】]) } 接住 (e, 码) { r = -1 }
  结果 状态.取(仓9, [【a】]) * 10 + r
})
文本：【算缺1:】 + 转字(状态.算取(仓9, 【和】)) + 【/】 + 转字(算次)
文本：【算缺2:】 + 转字(状态.算取(仓9, 【和】)) + 【/】 + 转字(算次)
状态.设(仓9, [【缺】], 5)
文本：【算缺3:】 + 转字(状态.算取(仓9, 【和】)) + 【/】 + 转字(算次)
名 仓10 = 状态.造({【x】: 0})
名 记10 = []
名 算记10 = []
状态.订(仓10, [【x】], 函数(变) { 追加(记10, 转字(变[0][【前】]) + 【>】 + 转字(变[0][【后】])) })
状态.算(仓10, 【双】, [【x】], 函数() { 结果 状态.取(仓10, [【x】]) * 2 })
状态.订算(仓10, 【双】, 函数(旧, 新) { 追加(算记10, 转字(旧) + 【>】 + 转字(新)) })
状态.还原(仓10, {【x】: 3})
文本：【还原观:】 + 连接(记10, 【,】) + 【/】 + 连接(算记10, 【,】)
状态.还原(仓10, {【x】: 3})
文本：【还原同:】 + 转字(长度(记10)) + 【/】 + 转字(长度(算记10))
名 仓11 = 状态.造({【列】: [1, 2]})
名 记11 = []
状态.订(仓11, [【列】, 2], 函数(变) { 追加(记11, 转字(变[0][【有前】]) + 【/】 + 转字(变[0][【后】])) })
状态.设(仓11, [【列】, 2], 9)
文本：【追:】 + 连接(记11, 【,】) + 【/】 + 转字(状态.取(仓11, [【列】]))
名 仓12 = 状态.造({【x】: 0})
名 计12 = 0
状态.订(仓12, [【x】], 函数(变) {
  计12 += 1
  如果 变[0][【后】] == 1 {
    错：【回调坏】
  }
})
文本：【回调爆:】 + 面(函数() { 状态.设(仓12, [【x】], 1) })
文本：【回调续:】 + 转字(状态.取(仓12, [【x】])) + 【/】 + 转字(计12) + 【/】 + 转字(状态.设(仓12, [【x】], 2)) + 【/】 + 转字(计12)
名 仓13 = 状态.造({【a】: [1, 2]})
状态.算(仓13, 【列】, [【a】], 函数() { 结果 状态.取(仓13, [【a】]) })
名 算拷 = 状态.算取(仓13, 【列】)
算拷[0] = 99
文本：【算拷:】 + 转字(状态.算取(仓13, 【列】))
名 仓14 = 状态.造({【x】: 0})
名 双 = []
状态.订(仓14, [【x】], 函数(变) {
  追加(双, 【甲】 + 转字(变[0][【后】]))
  变[0][【后】] = 77
})
状态.订(仓14, [【x】], 函数(变) { 追加(双, 【乙】 + 转字(变[0][【后】])) })
状态.设(仓14, [【x】], 5)
文本：【共变:】 + 连接(双, 【,】)
名 仓15 = 状态.造({【列】: [1, 2]})
名 负观 = []
状态.订(仓15, [【列】, -1], 函数(变) { 追加(负观, 转字(变[0][【前】]) + 【>】 + 转字(变[0][【后】])) })
状态.设(仓15, [【列】, 1], 3)
文本：【负观:】 + 连接(负观, 【,】)"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "深水脚本应成功：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    let want: Vec<String> = vec![
        "前1:11100".to_string(),
        "含:001含".to_string(),
        "唯:01000".to_string(),
        "余:10$[\"c\"] 类型：期望 文字，得 数".to_string(),
        "余型:模式 无效：$[\"余\"]：模式须为字典，得 数｜自定".to_string(),
        "选:11000".to_string(),
        "码点:1101".to_string(),
        "界:0110".to_string(),
        "非:011".to_string(),
        "自定:$ 自定：自定义/$ 自定：自定规则未通过".to_string(),
        "自定爆:爆炸｜自定".to_string(),
        "路:1[\"甲\", 0];[\"甲\", 1]".to_string(),
        "错文1:模式 无效：错文 第 0 项 码与文须为文字｜自定".to_string(),
        "错文2:模式 无效：错文 第 0 项 路须为数组｜自定".to_string(),
        "错文3:$[\"a\"][0][?] c：m".to_string(),
        "常:1001".to_string(),
        "验式1:模式 无效：$：数组 模式不允许键 \"余\"｜自定".to_string(),
        "验式2:模式 无效：$：字典 的 字段 须为字典｜自定".to_string(),
        "验式3:模式 无效：$：字典 的 选 须为文字数组｜自定".to_string(),
        "验式4:模式 无效：$：非 模式缺 式 键｜自定".to_string(),
        "验式5:模式 无效：$：枚举 的 值 须为非空数组｜自定".to_string(),
        "验式6:模式 无效：$：数组 的 前缀 须为模式数组｜自定".to_string(),
        "验式7:模式 无效：$：文字 的 正则 须为文字｜自定".to_string(),
        "验式8:模式 无效：$[\"式\"][0]：模式须为字典，得 数｜自定".to_string(),
        "验式9:模式 无效：$：自定 模式须提供 验 函数｜自定".to_string(),
        "批零:11".to_string(),
        "嵌批:12".to_string(),
        "批爆:批坏｜自定".to_string(),
        "批爆后:1/1".to_string(),
        "自撤:1/自".to_string(),
        "同撤:2/甲调,乙调".to_string(),
        "根观:1".to_string(),
        "缺建:false/true/7".to_string(),
        "快隔:2".to_string(),
        "快复:2".to_string(),
        "还原1:true/7".to_string(),
        "还原2:false/true/2".to_string(),
        "算缺1:9/1".to_string(),
        "算缺2:9/1".to_string(),
        "算缺3:15/2".to_string(),
        "还原观:0>3/0>6".to_string(),
        "还原同:1/1".to_string(),
        "追:false/9/[1, 2, 9]".to_string(),
        "回调爆:回调坏｜自定".to_string(),
        "回调续:1/1/true/2".to_string(),
        "算拷:[1, 2]".to_string(),
        "共变:甲5,乙5".to_string(),
        "负观:2>3".to_string(),
    ];
    assert_eq!(lines.len(), want.len(), "行数：{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "第 {} 行：得 {:?}", i + 1, lines[i]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}


/// P2 深水加固批之二（2026-12-21）：`文法` 与 `表达式` 边界矩阵——文法左递归直／间接报错、
/// 回滚捕获、零宽重复（修复后：无界遇零宽即止；有界 `重复／之间／可选` 零宽计次并做满下限）、
/// 典同名多值成组、标恰一值运行时错、调回调真值→值／假失败、逆前瞻回撤销、组嵌套、弃、位、
/// 寻／全寻（零宽前进一位）、递归括号、整配余文、补充平面码点与位置、起／式／域／重／引／调
/// 校验错；表达式：^(右结合，一元负低于^) 、// 与 %（负／浮）、且或短路与严格真假、链式比较短
/// 路、位运算、名域／数字下划线／串／模板槽全角归一、管道错误、基础函数元数编期错、未定义变量、
/// 下标、非严格真假。零实现外的边界缺陷已修（有界重复零宽计数）。
#[test]
fn grammar_expr_deep_edges() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/deep_grammar_expr");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("deep2.tsnow");
    std::fs::write(
        &script,
        r#"库 文法 = 【库/文法.tsnow】
库 表达式 = 【库/表达式.tsnow】
函数 判(v) {
  如果 v {
    结果 【1】
  }
  结果 【0】
}
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
名 编f = 表达式.编
文本：【左直:】 + 面(函数() { 结果 文法.配({【主】: 文法.引(【主】)}, 【a】) })
名 回退 = 文法.择(文法.序(文法.捕(【a】), 【b】), 文法.捕(【a】))
文本：【回滚:】 + 转字(文法.配(回退, 【a】))
名 零重 = 文法.重复(3, 文法.捕(文法.可选(【a】)))
文本：【零重:】 + 转字(文法.配(零重, 【aa】)) + 【/】 + 转字(文法.配(零重, 【】))
名 零干 = 文法.若干(文法.捕(文法.前瞻(【a】)))
文本：【零干:】 + 转字(文法.配(零干, 【aa】))
名 典式 = 文法.典(文法.若干(文法.择(文法.标(【项】, 文法.捕(文法.序(【a】, 文法.位()))), 文法.标(【项】, 文法.捕(文法.序(【b】, 文法.位()))), 文法.常量(【杂】), 文法.标(【单】, 文法.捕(【a】)))))
文本：【典:】 + 转字(文法.配(典式, 【aba】))
名 标坏 = 文法.标(【k】, 文法.序(文法.捕(【a】), 文法.捕(【b】)))
文本：【标坏2:】 + 面(函数() { 文法.配(标坏, 【ab】) })
名 调式 = 文法.调(文法.序(文法.捕(【a】), 文法.捕(【b】)), 函数(捕) {
  如果 捕 == [【a】, 【b】] {
    结果 【对】
  }
  结果 假
})
文本：【调:】 + 转字(文法.配(调式, 【ab】)) + 【/】 + 转字(文法.配(调式, 【ac】))
名 逆式 = 文法.序(文法.逆(文法.集(【x】)), 文法.捕(文法.任()))
文本：【逆:】 + 转字(文法.配(逆式, 【a】)) + 【/】 + 转字(文法.配(逆式, 【x】))
名 前式 = 文法.序(文法.前瞻(文法.捕(【a】)), 文法.捕(文法.任()))
文本：【前:】 + 转字(文法.配(前式, 【ab】))
名 组式 = 文法.组(文法.序(文法.捕(【a】), 文法.位()))
文本：【组:】 + 转字(文法.配(组式, 【a】))
名 弃式 = 文法.序(文法.弃(文法.捕(【a】)), 文法.捕(【b】))
文本：【弃:】 + 转字(文法.配(弃式, 【ab】))
名 位式 = 文法.序(文法.位(), 文法.捕(【a】), 文法.位())
文本：【位:】 + 转字(文法.配(位式, 【a】))
名 寻式 = 文法.序(【b】, 文法.位())
文本：【寻:】 + 转字(文法.寻(寻式, 【abcb】, 1)) + 【/】 + 转字(文法.全寻(寻式, 【abcb】, 0))
名 全寻零 = 文法.可选(【a】)
文本：【全寻零:】 + 转字(文法.全寻(全寻零, 【ab】, 0))
名 平 = 文法.择(文法.序(【(】, 文法.引(【主】), 【)】), 【】)
文本：【递归:】 + 转字(文法.配({【主】: 平}, 【((()))】)) + 【/】 + 转字(文法.配({【主】: 平}, 【(()】))
文本：【整配:】 + 转字(文法.整配(文法.序(【a】), 【ab】)) + 【/】 + 转字(文法.整配(文法.序(【a】), 【a】))
名 码式 = 文法.域(【😀】, 【😀】)
文本：【码点:】 + 转字(文法.配(码式, 【😀a】)) + 【/】 + 转字(文法.配(文法.序(码式, 文法.位()), 【😀a】))
文本：【起错:】 + 面(函数() { 文法.配(文法.任(), 【a】, 2) }) + 【/】 + 面(函数() { 文法.配(文法.任(), 【a】, -1) })
文本：【式错:】 + 面(函数() { 文法.验([]) }) + 【/】 + 面(函数() { 文法.验([【无】]) }) + 【/】 + 面(函数() { 文法.验([【序】]) })
文本：【域错:】 + 面(函数() { 文法.验(文法.域(【b】, 【a】)) }) + 【/】 + 面(函数() { 文法.验(文法.域(【ab】, 【b】)) })
文本：【重错:】 + 面(函数() { 文法.验(文法.重复(-1, 文法.任())) }) + 【/】 + 面(函数() { 文法.验(文法.之间(3, 2, 文法.任())) })
文本：【引错:】 + 面(函数() { 文法.验({【主】: 文法.引(【无】)}) }) + 【/】 + 面(函数() { 文法.验({【次】: 文法.任()}) })
文本：【调错:】 + 面(函数() { 文法.验(文法.调(文法.任(), 1)) }) + 【/】 + 面(函数() { 文法.验(文法.标(1, 文法.任())) })
文本：【左间:】 + 面(函数() { 结果 文法.配({【主】: 文法.引(【甲】), 【甲】: 文法.引(【主】)}, 【a】) })
文本：【验好:】 + 转字(文法.验(文法.序(文法.任意(文法.域(【a】, 【z】)), 文法.尾())))
名 界零 = 文法.之间(2, 4, 文法.捕(文法.可选(【a】)))
文本：【之间零:】 + 转字(文法.配(界零, 【】)) + 【/】 + 转字(文法.配(界零, 【a】))
文本：【可选零:】 + 转字(文法.配(文法.可选(文法.捕(文法.可选(【a】))), 【】))
文本：【显1:】 + 表达式.显(编f(【1 + 2 * 3 ^ 2】))
文本：【算1:】 + 转字(表达式.试(编f(【1 + 2 * 3 ^ 2】), {}))
文本：【负幂:】 + 转字(表达式.试(编f(【-2 ^ 2】), {}))
文本：【幂右:】 + 转字(表达式.试(编f(【2 ^ 3 ^ 2】), {}))
文本：【负整:】 + 转字(表达式.试(编f(【-7 // 3】), {})) + 【/】 + 转字(表达式.试(编f(【-7 % 3】), {})) + 【/】 + 转字(表达式.试(编f(【7 % -3】), {})) + 【/】 + 转字(表达式.试(编f(【-7 % -3】), {}))
文本：【浮整:】 + 转字(表达式.试(编f(【-7.5 // 2】), {})) + 【/】 + 转字(表达式.试(编f(【7.5 % 2】), {})) + 【/】 + 转字(表达式.试(编f(【-7.5 % 2】), {}))
文本：【短路:】 + 转字(表达式.试(编f(【假 且 (1 / 0)】), {})) + 【/】 + 转字(表达式.试(编f(【真 或 (1 / 0)】), {})) + 【/】 + 转字(表达式.试(编f(【真 且 1】), {}))
文本：【链比:】 + 转字(表达式.试(编f(【1 < 2 < 3】), {})) + 【/】 + 转字(表达式.试(编f(【1 < 3 < 2】), {})) + 【/】 + 转字(表达式.试(编f(【1 == 1.0 == 2】), {}))
文本：【位:】 + 转字(表达式.试(编f(【1 << 4 >> 1】), {})) + 【/】 + 转字(表达式.试(编f(【-1 >> 1】), {})) + 【/】 + 转字(表达式.试(编f(【5 &^ 3】), {}))
文本：【名域:】 + 表达式.显(编f(【甲 + 乙_1】))
文本：【数字:】 + 表达式.显(编f(【1_000 + 1.5】))
文本：【串:】 + 表达式.显(编f(`【a】 + 【b】`))
名 模源 = 字符(12304) + 【值=】 + 字符(123) + 【x】 + 字符(125) + 字符(12305)
文本：【模板:】 + 转字(表达式.试(编f(模源), {【x】: 7}))
文本：【全角:】 + 表达式.显(编f(【甲 ≥ ２ 且 非 假】))
文本：【管:】 + 转字(表达式.试(编f(【3 |> 长度】), {}))
文本：【函:】 + 转字(表达式.试(编f(【长度([1, 2])】), {})) + 【/】 + 面(函数() { 表达式.编(【长度(1, 2)】) })
文本：【缺:】 + 转字(表达式.试(编f(【x + 1】), {}))
文本：【抄:】 + 转字(表达式.试(编f(【甲[0]】), {【甲】: [5]}))
文本：【非假:】 + 转字(表达式.试(编f(【非 1】), {}))
文本：【次边1:】 + 转字(文法.验(文法.重复(100000, 文法.任())))
文本：【次边2:】 + 面(函数() { 结果 文法.验(文法.重复(100001, 文法.任())) })
文本：【次边3:】 + 面(函数() { 结果 文法.验(文法.之间(0, 100001, 文法.任())) })
文本：【次边4:】 + 面(函数() { 结果 文法.验(文法.之间(100001, 100001, 文法.任())) })"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "深水之二脚本应成功：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    let want: Vec<String> = vec![
        "左直:文法 无效：左递归——规则「主」在位 0 处又引用自己｜自定".to_string(),
        "回滚:[true, [\"a\"], 1]".to_string(),
        "零重:[true, [\"a\", \"a\", \"\"], 2]/[true, [\"\", \"\", \"\"], 0]".to_string(),
        "零干:[true, [\"\"], 0]".to_string(),
        "典:[true, [{\"项\": [\"a\", \"b\", \"a\"]}], 3]".to_string(),
        "标坏2:文法 无效：「标」须恰得一值，得到 2 个（位 0）｜自定".to_string(),
        "调:[true, [\"对\"], 2]/[false, 1]".to_string(),
        "逆:[true, [\"a\"], 1]/[false, 1]".to_string(),
        "前:[true, [\"a\"], 1]".to_string(),
        "组:[true, [[\"a\", 1]], 1]".to_string(),
        "弃:[true, [\"b\"], 2]".to_string(),
        "位:[true, [0, \"a\", 1], 1]".to_string(),
        "寻:[true, [2], 1, 2]/[[1, 2, [2]], [3, 4, [4]]]".to_string(),
        "全寻零:[[0, 1, []], [1, 1, []], [2, 2, []]]".to_string(),
        "递归:[true, [], 6]/[true, [], 0]".to_string(),
        "整配:[false, 1]/[true, [], 1]".to_string(),
        "码点:[true, [], 1]/[true, [1], 1]".to_string(),
        "起错:文法 无效：起须在 0..长度（长度 1），得到 2｜自定/文法 无效：起须在 0..长度（长度 1），得到 -1｜自定".to_string(),
        "式错:文法 无效：主 须是式（文字／非负整数／以标签开头的数组），得到 数组｜自定/文法 无效：主 的标签「无」未知｜自定/文法 无效：主「序」须至少 1 项，得到 0 项｜自定".to_string(),
        "域错:文法 无效：主「域」须是 起 止 两个单字且起不晚于止｜自定/文法 无效：主「域」须是 起 止 两个单字且起不晚于止｜自定".to_string(),
        "重错:文法 无效：主「重复」的次数须是非负整数｜自定/文法 无效：主「之间」须是 少 多 两个非负整数且少不多于多｜自定".to_string(),
        "引错:文法 无效：主 引用了未定义的规则「无」｜自定/文法 无效：文法缺「主」规则｜自定".to_string(),
        "调错:文法 无效：主「调」的第二项须是函数，得到 数｜自定/文法 无效：主「标」的键须是文字，得到 数｜自定".to_string(),
        "左间:文法 无效：左递归——规则「甲」在位 0 处又引用自己｜自定".to_string(),
        "验好:true".to_string(),
        "之间零:[true, [\"\", \"\"], 0]/[true, [\"a\", \"\"], 1]".to_string(),
        "可选零:[true, [\"\"], 0]".to_string(),
        "显1:(1 + (2 * (3 ^ 2)))".to_string(),
        "算1:[true, 19]".to_string(),
        "负幂:[true, -4]".to_string(),
        "幂右:[true, 512]".to_string(),
        "负整:[true, -3]/[true, 2]/[true, -2]/[true, -1]".to_string(),
        "浮整:[true, -4]/[true, 1.5]/[true, 0.5]".to_string(),
        "短路:[true, false]/[true, true]/[false, \"条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？\"]".to_string(),
        "链比:[true, true]/[true, false]/[true, false]".to_string(),
        "位:[true, 8]/[true, -1]/[true, 4]".to_string(),
        "名域:(甲 + 乙_1)".to_string(),
        "数字:(1000 + 1.5)".to_string(),
        "串:(【a】 + 【b】)".to_string(),
        "模板:[true, \"值=7\"]".to_string(),
        "全角:((甲 >= 2) 且 (非 假))".to_string(),
        "管:[false, \"长度的参数需要是文字/数组/字典，得到 数\"]".to_string(),
        "函:[true, 2]/表达式 无效：函数「长度」收 1..1 个参数，得到 2 个（第 3 列）｜自定".to_string(),
        "缺:[false, \"表达式 未定义：变量「x」\"]".to_string(),
        "抄:[true, 5]".to_string(),
        "非假:[false, \"非 只能用于真假值，得到 数\"]".to_string(),
        "次边1:true".to_string(),
        "次边2:文法 无效：主「重复」的次数须 ≤ 100000，得到 100001｜自定".to_string(),
        "次边3:文法 无效：主「之间」的次数须 ≤ 100000，得到 100001｜自定".to_string(),
        "次边4:文法 无效：主「之间」的次数须 ≤ 100000，得到 100001｜自定".to_string(),
    ];
    assert_eq!(lines.len(), want.len(), "行数：{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "第 {} 行：得 {:?}", i + 1, lines[i]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批之一：`_写存块` 曾双定义（v22 无分块版遮蔽 v9 分块版）——>64 KiB stored 块
/// 只写 LEN 低 16 位却写全部字节 → 非法 DEFLATE。本闸用独立 stored 解析器（不走库自解）
/// 核对 LEN/NLEN/块链/BFINAL 与原始字节逐字节一致，并用库解校验和复核。
#[test]
fn z_compression_stored_large_blocks() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/zlargestore");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("large_stored.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
库 编码 = 【库/编码.tsnow】
函数 和值(组) {
  名 s = 0
  循环 b 于 组 {
    s = (s * 131 + b) % 1000000007
  }
  结果 s
}
名 组 = []
名 s = 123456789
名 i = 0
当 i < 66000 {
  s = (s * 1103515245 + 12345) % 2147483648
  s = (s * 1103515245 + 12345) % 2147483648
  追加(组, (s // 65536) % 256)
  i += 1
}
名 裸 = 压缩.压(组, 1, [], 4)
文本：转字(长度(裸))
文本：编码.编16(裸)
文本：转字(长度(压缩.解(裸)))
文本：转字(和值(压缩.解(裸)))
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "脚本失败：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 4, "输出行：{s}");
    let raw: Vec<u8> = (0..lines[1].len() / 2)
        .map(|i| u8::from_str_radix(&lines[1][2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert_eq!(lines[0].parse::<usize>().unwrap(), raw.len(), "长度行");
    let mut orig = Vec::new();
    let mut st: u64 = 123456789;
    let mut chk: u64 = 0;
    for _ in 0..66000 {
        for _ in 0..2 {
            st = (st.wrapping_mul(1103515245).wrapping_add(12345)) % 2147483648;
        }
        let b = ((st / 65536) % 256) as u8;
        orig.push(b);
        chk = (chk * 131 + b as u64) % 1000000007;
    }
    // 独立 stored 块解析（RFC 1951 §3.2.4）：BTYPE=00、LEN/NLEN 互补、末块 BFINAL=1
    let mut p = 0usize;
    let mut blocks = 0;
    let mut out_bytes = Vec::new();
    loop {
        assert!(p + 5 <= raw.len(), "块头越界");
        let b0 = raw[p];
        assert_eq!(b0 & 0b110, 0, "须 stored 块（BTYPE=00），首字节 {b0:#x}");
        let bfinal = b0 & 1;
        assert_eq!(b0 & 0b11111000, 0, "stored 头对齐位须零");
        let len = u16::from_le_bytes([raw[p + 1], raw[p + 2]]);
        let nlen = u16::from_le_bytes([raw[p + 3], raw[p + 4]]);
        assert_eq!(len, !nlen, "LEN/NLEN 须互补（第 {} 块）", blocks + 1);
        let n = len as usize;
        assert!(p + 5 + n <= raw.len(), "块数据越界");
        out_bytes.extend_from_slice(&raw[p + 5..p + 5 + n]);
        p += 5 + n;
        blocks += 1;
        if bfinal == 1 {
            break;
        }
        assert!(blocks < 8, "块数异常");
    }
    assert_eq!(p, raw.len(), "块链恰好覆盖整串（无尾随字节）");
    assert!(blocks >= 2, ">65535 须分子块，实得 {blocks}");
    assert_eq!(out_bytes, orig, "独立解析字节须等于原输入");
    assert_eq!(lines[2], "66000", "库解长度");
    assert_eq!(lines[3].parse::<u64>().unwrap(), chk, "库解校验和");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批之一：三库字节验域放行整值浮点（65.0 过验后漏宿主管家文案）。
/// 现 _验字/_验组 整值归一为整数表征（D198 同律）；本闸钉五编码入口＋校验＋压缩往返＋拒 65.5。
#[test]
fn byte_validation_integral_float_normalized() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bytefloat");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("bytefloat.tsnow");
    std::fs::write(
        &script,
        r#"库 编码 = 【库/编码.tsnow】
库 校验 = 【库/校验.tsnow】
库 压缩 = 【库/压缩.tsnow】
文本：编码.编16([65.0, 255.0, 0.0])
文本：编码.编64([65.0])
文本：转字(编码.编32([65.0]) == 编码.编32([65]))
文本：转字(编码.编58([65.0]) == 编码.编58([65]))
文本：转字(编码.编QP([65.0]) == 编码.编QP([65]))
文本：转字(校验.检([65.0, 0.0, 255.0]) == 校验.检([65, 0, 255]))
名 裸 = 压缩.压([0.0, 1.0, 2.0, 255.0], 1, [], 4)
文本：转字(长度(压缩.解(裸)))
文本：转字(长度(压缩.解gz(压缩.压gz([0.0, 1.0, 255.0]))))
尝试 { 编码.编16([65.5]) } 接住 (e) { 文本：e }
尝试 { 校验.检([256.0]) } 接住 (e) { 文本：e }
尝试 { 压缩.压([1.5]) } 接住 (e) { 文本：e }
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "脚本失败：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    let want = [
        "41ff00",
        "QQ==",
        "true",
        "true",
        "true",
        "true",
        "4",
        "3",
        "编码 只收字节（0..255），得到 65.5",
        "校验 无效：只收字节（0..255），得到 256",
        "压缩 无效：压 只收字节（0..255），得到 1.5",
    ];
    assert_eq!(lines.len(), want.len(), "输出：{s}");
    for (i, w) in want.iter().enumerate() {
        assert_eq!(lines[i], *w, "第 {} 行", i + 1);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批之一：双语转写器成员点后一词不触发绑定且不译（`d.名 + 长度(…)` 曾吞掉
/// 长度 的翻译并把 d.名 译成 d.name）；注释冒号可隔空格（`注释 ：` 正文曾按代码译）。
#[test]
fn bilingual_member_dot_and_spaced_comment() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bilingual_fix");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("in1.tsnow"),
        "名 d = {【名】: 1}\n名 x = d.名 + 长度(【abc】)\n文本：x\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("in2.tsnow"),
        "注释 ： 如果 真 则 文本\n文本：1\n",
    )
    .unwrap();
    let script = dir.join("bi.tsnow");
    std::fs::write(
        &script,
        "库 双语 = 【库/双语.tsnow】\n文本：双语.译(读文件(【build/vm-sandbox/bilingual_fix/in1.tsnow】), 【英】)\n文本：双语.译(读文件(【build/vm-sandbox/bilingual_fix/in2.tsnow】), 【英】)\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "脚本失败：{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let got = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    let want = "name d = {【名】: 1}\nname x = d.名 + length(【abc】)\ntext：x\n\ncomment ： 如果 真 则 文本\ntext：1\n\n";
    assert_eq!(got, want, "双语译出");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之三（H8）立闸、数值语义精确化换种批（D395）改注补例：`/` 真除
/// 对整数按**精确商**半偶舍入到最近 f64（曾「两端先各自转 f64 再相除」双舍入，手册明载
/// 超 2^53 丢精度）；`//` 任意精度整除精确——此前只有「原生==VM」对拍、无精确值锚。
/// 本闸把当前契约逐字钉死（VM 与树双后端；改语义须新 D 号并同步本锚与手册）。
/// 前三例的值修前修后相同（分子皆可被 f64 精确表示——旧路恰正确舍入）；末例
/// `9007199254740993 / 3` 是旧双舍入的错值案（旧得 3002399751580330.5）。
#[test]
fn division_true_float_pin() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/division_pin");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("div.tsnow");
    std::fs::write(
        &script,
        "文本：(2 ^ 60 + 1) / 1\n文本：(2 ^ 60 + 1) // 1\n文本：(2 ^ 80) / 3\n文本：(2 ^ 80) // 3\n文本：1 / 3\n文本：(0 - 7) / 2\n文本：(0 - 7) // 2\n文本：9007199254740993 / 3\n",
    )
    .unwrap();
    let want = "1152921504606847000\n1152921504606846977\n402975273204876400000000\n402975273204876391568725\n0.3333333333333333\n-3.5\n-4\n3002399751580331\n";
    for tree in [false, true] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        if tree {
            c.arg("--tree");
        }
        let out = c.arg(&script).current_dir(root).output().expect("启动 tansnow 失败");
        assert!(out.status.success(), "tree={tree} stderr：{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "tree={tree} 除法锚");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之四：`库/路径.tsnow` glob 回溯失败状态记忆化——`(*a)^20 b` 对抗模式
/// 由指数回溯降为多项式（败表按 (i,j)）；同时钉正常通配语义。
#[test]
fn path_glob_memo_linear() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/pathglob");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("glob.tsnow");
    let hard = format!("{}b", "*a".repeat(20));
    let hit = format!("{}b", "a".repeat(20));
    let miss = "a".repeat(40);
    std::fs::write(
        &script,
        format!(
            "库 路径 = 【库/路径.tsnow】\n文本：转字(路径.匹配(【*.tsnow】, 【foo.tsnow】))\n文本：转字(路径.匹配(【a?c】, 【abc】))\n文本：转字(路径.匹配(【*】, 【a/b】))\n文本：转字(路径.匹配(【{}】, 【{}】))\n文本：转字(路径.匹配(【{}】, 【{}】))\n",
            hard, hit, hard, miss
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "stderr：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = String::from_utf8_lossy(&out.stdout);
    assert_eq!(got, "true\ntrue\nfalse\ntrue\nfalse\n", "glob 输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之四：`库/正则.tsnow` 展开状态上限（嵌套 {n} 乘法放大显式拒）；
/// `库/JSON路径.tsnow` 过滤式数面溢出改报本库错误族（不再漏宿主「浮点超出范围」）。
#[test]
fn regex_state_cap_and_jsonpath_filter_range() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/rejp");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pat.tsnow.lib.txt"), "(a{999}){999}").unwrap();
    std::fs::write(dir.join("empty.txt"), "").unwrap();
    let script = dir.join("rejp.tsnow");
    std::fs::write(
        &script,
        "库 正则 = 【库/正则.tsnow】\n库 JSON路径 = 【库/JSON路径.tsnow】\n文本：转字(正则.试(【a+】, 【aaa】))\n尝试 { 文本：转字(正则.试(读文件(【build/vm-sandbox/rejp/pat.tsnow.lib.txt】), 读文件(【build/vm-sandbox/rejp/empty.txt】))) } 接住 (e) { 文本：e }\n尝试 { 文本：转字(JSON路径.查(【$[?@.x == 1e999]】, {【x】: 1})) } 接住 (e) { 文本：e }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "stderr：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let want = "true\n正则 无效：展开状态数超限（上限 200000）\nJSON路径 无效：数面超出范围「1e999」（第 16 列）\n";
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之四：`库/匹配.tsnow` 端点数字字面量严格形（`1e` 拒）＋跨元素「或」
/// 笛卡尔积分支上限 100000（17 个二选一段 ⇒ 2^17 超限显式错，不再生成 13 万条 if）。
#[test]
fn match_pattern_numeric_and_or_cap() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/matchcap");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("badnum.tsnow.pat"),
        "匹配 (x) {\n  1 到 1e 则 { 文本：1 }\n  否则 { 文本：0 }\n}\n",
    )
    .unwrap();
    let elems = std::iter::repeat_n("1 或 2", 17).collect::<Vec<_>>().join(", ");
    std::fs::write(
        dir.join("orcap.tsnow.pat"),
        format!("匹配 (x) {{\n  [{}] 则 {{ 文本：1 }}\n  否则 {{ 文本：0 }}\n}}\n", elems),
    )
    .unwrap();
    let script = dir.join("mcap.tsnow");
    std::fs::write(
        &script,
        "库 匹配 = 【库/匹配.tsnow】\n尝试 { 文本：转字(匹配.脱(读文件(【build/vm-sandbox/matchcap/badnum.tsnow.pat】))) } 接住 (e) { 文本：e }\n尝试 { 文本：转字(匹配.脱(读文件(【build/vm-sandbox/matchcap/orcap.tsnow.pat】))) } 接住 (e) { 文本：e }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(
        out.status.success(),
        "stderr：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let want = "匹配 无效：第 1 行：范围模式端点须是数，得到「1 到 1e」\n匹配 无效：或组合分支过多（上限 100000），请拆分模式\n";
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之五：`库/正则.tsnow` `换` 单遍多起点 NFA（每态记最早起点，成始定后
/// 只续同起点找最长）——旧逐位置 `_试位` 的 `. *b` 无 b 场景 O(n²)；同时钉
/// Python 空匹配替换语义（`a*` on `ba` → `XbXX`）与锚点/长文正确性。
#[test]
fn regex_replace_linear_multi_start() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/relinear");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("long_a.txt"), "a".repeat(5000)).unwrap();
    let script = dir.join("repl.tsnow");
    std::fs::write(
        &script,
        "库 正则 = 【库/正则.tsnow】\n名 长 = 读文件(【build/vm-sandbox/relinear/long_a.txt】)\n名 果 = 正则.换(【.*b】, 【X】, 长)\n文本：转字(长度(果))\n文本：转字(果 == 长)\n文本：正则.换(【a+】, 【X】, 长)\n名 锚 = 正则.换(【^a】, 【Z】, 长)\n文本：转字(长度(锚))\n文本：转字(开头是(锚, 【Z】))\n文本：正则.换(【a*】, 【X】, 【ba】)\n文本：正则.换(【a*】, 【X】, 【a】)\n文本：正则.换(【x*】, 【Y】, 【ab】)\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    assert_eq!(got, "5000\ntrue\nX\n5000\ntrue\nXbXX\nXX\nYaYbY\n", "replace 输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之六：库安全边界补完——JSONPath 路径括号嵌套上限 512（解析前字面量感知预检）、
/// 数据深度上限 512（`..` 后人展开与深等递归）；契约表元数上限对齐宿主 `usize`（2^64−1）。
#[test]
fn jsonpath_depth_guards_and_contract_arity() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/jpdepth");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let deep_path = format!("$[?{}@.a == 1{}]", "(".repeat(513), ")".repeat(513));
    std::fs::write(dir.join("deep_path.txt"), deep_path).unwrap();
    let ok_path = format!("$[?{}@ == 1{}]", "(".repeat(10), ")".repeat(10));
    std::fs::write(dir.join("ok_path.txt"), ok_path).unwrap();
    std::fs::write(
        dir.join("big_arity.txt"),
        "形|圆|99999999999999999999999999|-|0\n",
    )
    .unwrap();
    let script = dir.join("depth.tsnow");
    std::fs::write(
        &script,
        r#"库 JSON路径 = 【库/JSON路径.tsnow】
库 匹配 = 【库/匹配.tsnow】
尝试 { 文本：转字(JSON路径.验(读文件(【build/vm-sandbox/jpdepth/deep_path.txt】))) } 接住 (e) { 文本：e }
文本：转字(JSON路径.验(读文件(【build/vm-sandbox/jpdepth/ok_path.txt】)))
文本：转字(长度(JSON路径.查(读文件(【build/vm-sandbox/jpdepth/ok_path.txt】), [1])))
名 深 = [1]
名 i = 0
当 i < 520 {
  深 = [深]
  i += 1
}
尝试 { 文本：转字(长度(JSON路径.查(【$..a】, 深))) } 接住 (e) { 文本：e }
尝试 { 文本：转字(长度(JSON路径.查(【$[?@ == @]】, 深))) } 接住 (e) { 文本：e }
尝试 { 文本：转字(长度(匹配.表扫(读文件(【build/vm-sandbox/jpdepth/big_arity.txt】)))) } 接住 (e) { 文本：e }
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "JSON路径 无效：嵌套过深（上限 512）（第 515 列）\ntrue\n1\nJSON路径 无效：数据嵌套过深（上限 512）\nJSON路径 无效：数据嵌套过深（上限 512）\n契约表 无效：第 1 行元数过大「99999999999999999999999999」\n";
    assert_eq!(got, want, "深度/元数边界输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之七：`库/压缩.tsnow` 流式解压输出上限（v25）——raw/zlib/gzip 解流
/// 缺省 64 MiB、可传非负整数、0 不限；超限不物化先报；gzip 多成员跨员合计也受限。
#[test]
fn compression_stream_output_limit_v25() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/stream_limit25");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("limit.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
名 数 = []
名 i = 0
当 i < 300 {
  追加(数, i % 7 + 65)
  i += 1
}
名 压裸 = 压缩.压(数)
名 流 = 压缩.新解([], 300)
名 出 = 压缩.喂解(流, 压裸)
名 收 = 压缩.收解(流)
文本：转字(长度(出) + 长度(收))
文本：转字(出 == 数)
尝试 {
  名 s = 压缩.新解([], 299)
  压缩.喂解(s, 压裸)
} 接住 (e) {
  文本：e
}
名 流0 = 压缩.新解([], 0)
名 出0 = 压缩.喂解(流0, 压裸)
名 收0 = 压缩.收解(流0)
文本：转字(长度(出0) + 长度(收0))
名 流f = 压缩.新解([], 300.0)
名 出f = 压缩.喂解(流f, 压裸)
名 收f = 压缩.收解(流f)
文本：转字(长度(出f) + 长度(收f))
名 压z = 压缩.压zlib(数)
尝试 {
  名 sz = 压缩.新解zlib([], 299)
  压缩.喂解(sz, 压z)
} 接住 (e) {
  文本：e
}
名 sz2 = 压缩.新解zlib([], 300)
名 出z = 压缩.喂解(sz2, 压z)
名 收z = 压缩.收解(sz2)
文本：转字(长度(出z) + 长度(收z))
名 半 = []
名 j = 0
当 j < 150 {
  追加(半, j % 5 + 97)
  j += 1
}
名 g1 = 压缩.压gz(半)
名 g2 = 压缩.压gz(半)
名 双 = []
循环 b 于 g1 { 追加(双, b) }
循环 b 于 g2 { 追加(双, b) }
名 sg = 压缩.新解gz(300)
名 出g = 压缩.喂解(sg, 双)
名 收g = 压缩.收解(sg)
文本：转字(长度(出g) + 长度(收g))
尝试 {
  名 sg2 = 压缩.新解gz(299)
  压缩.喂解(sg2, 双)
} 接住 (e) {
  文本：e
}
尝试 {
  名 坏 = 压缩.新解([], -1)
} 接住 (e) {
  文本：e
}
尝试 {
  名 坏2 = 压缩.新解gz(1.5)
} 接住 (e) {
  文本：e
}
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "300\ntrue\n压缩 无效：解流输出超过上限（上限 299）\n300\n300\n压缩 无效：解流输出超过上限（上限 299）\n300\n300\n压缩 无效：解流输出超过上限（上限 299）\n压缩 无效：新解 上限须为非负整数，得到 -1\n压缩 无效：新解gz 上限须为非负整数，得到 1.5\n";
    assert_eq!(got, want, "流式解压上限输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之七：`库/双语.tsnow` 作用域两修——形参遮蔽自形参名起（后续缺省式可见；
/// 自身缺省式仍回落定义域故译内置名；声明名保持不译）；匹配模式捕获只属该臂体（含守卫，
/// 不漏到后续臂/匹配块外），否则臂与块外照常译内置名；中→英→中逐字往返。
#[test]
fn bilingual_param_scope_and_pattern_captures() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/bilingual_scope25");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let a = "函数 甲(值 = 长度(【abcd】), 长度 = 0) {\n  结果 值 + 长度\n}\n";
    let a_want = "fn 甲(值 = length(【abcd】), 长度 = 0) {\n  result 值 + 长度\n}\n";
    let b = "函数 乙(x) {\n  匹配 (x) {\n    名 长度 则 { 文本：长度 + 1 }\n    否则 { 文本：长度(【abcd】) }\n  }\n  文本：长度(【xy】)\n}\n";
    let b_want = "fn 乙(x) {\n  match (x) {\n    name 长度 then { text：长度 + 1 }\n    else { text：length(【abcd】) }\n  }\n  text：length(【xy】)\n}\n";
    let c = "函数 丙(v) {\n  匹配 (v) {\n    {【k】: 名 长度} 则 { 文本：长度 + 1 }\n    名 长度 且 长度 > 0 则 { 文本：长度 }\n    否则 { 文本：长度(【abcd】) }\n  }\n  文本：长度(【z】)\n}\n\n函数 丁(x) {\n  匹配 (x) {\n    名 甲 则 {\n      匹配 (甲) {\n        名 乙 则 { 文本：甲 + 乙 + 长度(【ab】) }\n        否则 { 文本：长度(【cd】) }\n      }\n    }\n    否则 { 文本：长度(【ef】) }\n  }\n}\n";
    let c_want = "fn 丙(v) {\n  match (v) {\n    {【k】: name 长度} then { text：长度 + 1 }\n    name 长度 and 长度 > 0 then { text：长度 }\n    else { text：length(【abcd】) }\n  }\n  text：length(【z】)\n}\n\nfn 丁(x) {\n  match (x) {\n    name 甲 then {\n      match (甲) {\n        name 乙 then { text：甲 + 乙 + length(【ab】) }\n        else { text：length(【cd】) }\n      }\n    }\n    else { text：length(【ef】) }\n  }\n}\n";
    let d = "函数 己(长度 = 长度(【abcd】)) {\n  结果 长度\n}\n\n函数 庚(甲 = 长度(【ab】), 乙 = 甲 + 1) {\n  结果 乙\n}\n";
    let d_want = "fn 己(长度 = length(【abcd】)) {\n  result 长度\n}\n\nfn 庚(甲 = length(【ab】), 乙 = 甲 + 1) {\n  result 乙\n}\n";
    std::fs::write(dir.join("a.tsnow"), a).unwrap();
    std::fs::write(dir.join("a.want"), a_want).unwrap();
    std::fs::write(dir.join("b.tsnow"), b).unwrap();
    std::fs::write(dir.join("b.want"), b_want).unwrap();
    std::fs::write(dir.join("c.tsnow"), c).unwrap();
    std::fs::write(dir.join("c.want"), c_want).unwrap();
    std::fs::write(dir.join("d.tsnow"), d).unwrap();
    std::fs::write(dir.join("d.want"), d_want).unwrap();
    let script = dir.join("bi.tsnow");
    std::fs::write(
        &script,
        r#"库 双语 = 【库/双语.tsnow】
名 a = 读文件(【build/vm-sandbox/bilingual_scope25/a.tsnow】)
名 ae = 双语.译(a, 【英】)
文本：转字(ae == 读文件(【build/vm-sandbox/bilingual_scope25/a.want】))
文本：转字(双语.译(ae, 【中】) == a)
名 b = 读文件(【build/vm-sandbox/bilingual_scope25/b.tsnow】)
名 be = 双语.译(b, 【英】)
文本：转字(be == 读文件(【build/vm-sandbox/bilingual_scope25/b.want】))
文本：转字(双语.译(be, 【中】) == b)
名 c = 读文件(【build/vm-sandbox/bilingual_scope25/c.tsnow】)
名 ce = 双语.译(c, 【英】)
文本：转字(ce == 读文件(【build/vm-sandbox/bilingual_scope25/c.want】))
文本：转字(双语.译(ce, 【中】) == c)
名 d = 读文件(【build/vm-sandbox/bilingual_scope25/d.tsnow】)
名 de = 双语.译(d, 【英】)
文本：转字(de == 读文件(【build/vm-sandbox/bilingual_scope25/d.want】))
文本：转字(双语.译(de, 【中】) == d)
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    assert_eq!(got, "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n", "双语作用域输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之七：`库/正则.tsnow` 分组嵌套上限 256（四层递推函数栈余量）与
/// `库/路径.tsnow` glob 匹配递归步数上限 512——超限显式本库错误族，边界内照常匹配。
#[test]
fn regex_and_path_depth_caps() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/depthcaps25");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("depth.tsnow");
    std::fs::write(
        &script,
        r#"库 正则 = 【库/正则.tsnow】
库 路径 = 【库/路径.tsnow】
名 模256 = 【】
名 模257 = 【】
名 后256 = 【a】
名 后257 = 【a】
名 i = 0
当 i < 256 {
  模256 = 模256 + 【(】
  后256 = 后256 + 【)】
  i += 1
}
i = 0
当 i < 257 {
  模257 = 模257 + 【(】
  后257 = 后257 + 【)】
  i += 1
}
文本：转字(正则.试(模256 + 后256, 【a】))
尝试 {
  文本：转字(正则.试(模257 + 后257, 【a】))
} 接住 (e) {
  文本：e
}
名 路512 = 【】
i = 0
当 i < 512 {
  路512 = 路512 + 【a】
  i += 1
}
文本：转字(路径.匹配(路512, 路512))
尝试 {
  文本：转字(路径.匹配(路512 + 【a】, 路512 + 【a】))
} 接住 (e) {
  文本：e
}
文本：转字(路径.匹配(【*.tsnow】, 【foo.tsnow】))
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "true\n正则 无效：分组嵌套过深（上限 256）\ntrue\n路径 无效：匹配递归过深（上限 512）\ntrue\n";
    assert_eq!(got, want, "递归上限输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审修复批／之十：`库/压缩.tsnow` v26 一次性解压输出上限——补齐 v25 流式限后的
/// 一次性 `解/解zlib/解gz/解gz头` 缺口：缺省 64 MiB、0 不限、整值浮点归一、字典不计输出、
/// gzip 多成员与解gz头按成员累计、超限报「解压输出超过上限（上限 N）」。
#[test]
fn compression_decompress_output_limit_v26() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/decompress_limit26");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("limit.tsnow");
    std::fs::write(
        &script,
        r#"库 压缩 = 【库/压缩.tsnow】
名 数 = []
名 i = 0
当 i < 300 {
  追加(数, i % 7 + 65)
  i += 1
}
名 压裸 = 压缩.压(数)
文本：压缩.解(压裸, [], 300) == 数
尝试 { 压缩.解(压裸, [], 299) } 接住 (e) { 文本：e }
文本：压缩.解(压裸, [], 0) == 数
文本：压缩.解(压裸, [], 300.0) == 数
名 压z = 压缩.压zlib(数)
尝试 { 压缩.解zlib(压z, [], 299) } 接住 (e) { 文本：e }
文本：压缩.解zlib(压z, [], 300) == 数
名 半 = []
名 j = 0
当 j < 150 {
  追加(半, j % 5 + 97)
  j += 1
}
名 g1 = 压缩.压gz(半)
名 g2 = 压缩.压gz(半)
名 双 = []
循环 b 于 g1 { 追加(双, b) }
循环 b 于 g2 { 追加(双, b) }
尝试 { 压缩.解gz(双, 299) } 接住 (e) { 文本：e }
名 出g = 压缩.解gz(双, 300)
文本：长度(出g)
文本：长度(压缩.解gz头(双, 300))
尝试 { 压缩.解gz头(双, 299) } 接住 (e) { 文本：e }
尝试 { 压缩.解(压裸, [], -1) } 接住 (e) { 文本：e }
尝试 { 压缩.解gz(双, 1.5) } 接住 (e) { 文本：e }
名 典 = []
i = 0
当 i < 300 {
  追加(典, i % 9 + 48)
  i += 1
}
名 压典 = 压缩.压(数, 9, 典)
文本：压缩.解(压典, 典, 300) == 数
尝试 { 压缩.解(压典, 典, 299) } 接住 (e) { 文本：e }
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "true\n压缩 无效：解压输出超过上限（上限 299）\ntrue\ntrue\n压缩 无效：解压输出超过上限（上限 299）\ntrue\n压缩 无效：解压输出超过上限（上限 299）\n300\n2\n压缩 无效：解压输出超过上限（上限 299）\n压缩 无效：解 上限须为非负整数，得到 -1\n压缩 无效：解gz 上限须为非负整数，得到 1.5\ntrue\n压缩 无效：解压输出超过上限（上限 299）\n";
    assert_eq!(got, want, "一次性解压上限输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审余项：`库/正则.tsnow` `.` 换行语义三件统一——`试/找`（`_引擎`）排除 LF，
/// 而 `换` 走的 `_找首`/`_试位` 曾把类 2 当「吃一切」（`.` 误匹配换行）；
/// 现两处同判 `cp != 10`（Python re／RE2 默认）。钉 试/找/换 三件与 `[^x]` 对照。
#[test]
fn regex_dot_excludes_lf_consistent() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/regex_dot_lf");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("dot.tsnow");
    std::fs::write(
        &script,
        r#"库 正则 = 【库/正则.tsnow】
名 换行 = 字符(10)
名 串 = 【a】 + 换行 + 【b】
文本：正则.试(【.】, 换行)
文本：正则.试(【.】, 【a】)
文本：正则.找(【.】, 串)
文本：正则.换(【.】, 【X】, 串) == 【X】 + 换行 + 【X】
文本：正则.换(【a.b】, 【X】, 串) == 串
文本：正则.换(【a.b】, 【X】, 串 + 【c】)
文本：正则.试(【a.b】, 串)
文本：正则.换(【[^x]】, 【Y】, 串) == 【YYY】
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "false\ntrue\n0\ntrue\ntrue\na\nbc\nfalse\ntrue\n";
    assert_eq!(got, want, "点号换行语义输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审余项：`库/正则.tsnow` `_找首` 重写为优先级线程表（种子按起点升序、
/// 每位置每态至多访问一次、单印章；删 `_闭` 字典传播）——钉左端最早起点＋
/// 同位最长末位（POSIX 形）与锚/空匹配语义；`找`/`换` 共用此引擎。
#[test]
fn regex_priority_longest_and_anchors() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/regex_prio");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("prio.tsnow");
    std::fs::write(
        &script,
        r#"库 正则 = 【库/正则.tsnow】
文本：正则.找(【b|bc】, 【abc】)
文本：正则.换(【b|bc】, 【Y】, 【abc】)
文本：正则.找(【a|ab】, 【xab】)
文本：正则.换(【a|ab】, 【X】, 【xab】)
文本：正则.找(【^b】, 【ab】)
文本：正则.找(【^a】, 【ab】)
文本：正则.找(【b$】, 【ab】)
文本：正则.找(【a$】, 【ab】)
文本：正则.换(【^a】, 【X】, 【aa】)
文本：正则.换(【a$】, 【X】, 【aa】)
文本：正则.找(【a*】, 【aaab】)
文本：正则.换(【a*】, 【X】, 【ba】)
文本：正则.找(【】, 【ab】)
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "1\naY\n1\nxX\n-1\n0\n1\n-1\nXa\naX\n0\nXbXX\n0\n";
    assert_eq!(got, want, "优先级引擎语义输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审余项：LSP 跨文件契约装载——`tansnow --契 <契约.tsnow> --lsp` 在启动时
/// 经 `contracts::load_contracts` → `parser::set_contracts` 注入全局契约，LSP
/// `publishDiagnostics` 于是产出 `non-exhaustive-match`（与 CLI 同源）；不给
/// `--契` 时同一源因未知类型名报语法错、不出现该 lint。钉 CLI/LSP 两路与正反对照。
#[test]
fn lsp_contracts_via_cli_flags() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lsp_contracts");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let contract = dir.join("形.tsnow");
    std::fs::write(
        &contract,
        "类型 形 {\n  圆(半径)\n  方(边, 高)\n  点\n}\n",
    )
    .unwrap();
    let src = "函数 f(v) {\n  结果 匹配 (v) {\n    圆(名 r) 则 { 结果 r }\n    方(名 w, 名 h) 则 { 结果 w + h }\n  }\n}\n";
    let use_p = dir.join("use.tsnow");
    std::fs::write(&use_p, src).unwrap();

    // ① CLI --check --诊断=json --契：同一诊断（基线确认）
    let o = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args([
            "--check",
            "--诊断=json",
            "--契",
            contract.to_str().unwrap(),
            use_p.to_str().unwrap(),
        ])
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert_eq!(o.status.code(), Some(0), "只警告应 exit 0");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("\"code\":\"non-exhaustive-match\""),
        "CLI 契约诊断缺失：{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // ② LSP --契 与 ③ LSP 无 --契 对照
    let run_lsp = |with_contract: bool| -> String {
        let uri = format!(
            "file:///{}",
            use_p.to_string_lossy().replace('\\', "/").trim_start_matches('/')
        );
        let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
            tansnow::lsp::json::write_str(&uri),
            tansnow::lsp::json::write_str(src)
        );
        let wire = [
            f(init),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            f(&open),
            f("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        if with_contract {
            cmd.arg("--契").arg(contract.to_str().unwrap());
        }
        cmd.arg("--lsp")
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("启动 --lsp 失败");
        child.stdin.as_mut().unwrap().write_all(wire.as_bytes()).unwrap();
        let out = child.wait_with_output().expect("等待 --lsp 退出失败");
        assert_eq!(
            out.status.code(),
            Some(0),
            "LSP 会话应正常退出：{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let raw = run_lsp(true);
    assert!(
        raw.contains("\"code\":\"non-exhaustive-match\"")
            && raw.contains("\"severity\":2")
            && raw.contains("匹配未穷尽类型「形」：缺「点」"),
        "LSP --契 应产出契约非穷尽诊断：{raw}"
    );
    let raw_nc = run_lsp(false);
    assert!(
        !raw_nc.contains("non-exhaustive-match"),
        "无契约不应产出非穷尽诊断：{raw_nc}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 外审余项：CLI 未知旗标显式报错（首个源文件之前的 `-…` 非已知旗标 ⇒
/// `未知旗标：<词>` exit 1，不再误当路径报「读取文件失败」）；`--` 选项终止符
/// 使 `-` 开头文件名可传；操作数之后的 `-` 开头的词仍归程序参数面。
#[test]
fn cli_unknown_flag_and_dash_dash() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/cli_flags_unknown");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let exe = env!("CARGO_BIN_EXE_tansnow");
    // ① 未知长/短旗标：exit 1＋明确文案，非「读取文件失败」。
    for bad in ["--bogus", "-z"] {
        let o = Command::new(exe)
            .args([bad, "x.tsnow"])
            .current_dir(&dir)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 CLI 失败");
        assert_eq!(o.status.code(), Some(1), "{bad} 应 exit 1");
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(e.contains(&format!("未知旗标：{bad}")), "{bad} stderr：{e}");
        assert!(!e.contains("读取文件失败"), "{bad} 不应走路径错误：{e}");
    }
    // ② `--` 之后 `-` 开头文件名按操作数。
    std::fs::write(dir.join("-t.tsnow"), "文本：7\n").unwrap();
    let o = Command::new(exe)
        .args(["--", "-t.tsnow"])
        .current_dir(&dir)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert!(o.status.success(), "`--` 后文件名应可运行：{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "7\n");
    // ③ 操作数之后：`--bogus` 不按未知旗标拒（属程序参数面）。
    std::fs::write(dir.join("p.tsnow"), "文本：【ok】\n").unwrap();
    let o = Command::new(exe)
        .args(["p.tsnow", "--bogus"])
        .current_dir(&dir)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 CLI 失败");
    assert!(o.status.success(), "操作数后 --bogus 不应报未知旗标：{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "ok\n");
    let _ = std::fs::remove_dir_all(&dir);
}


/// 外审修复批／之十五：库入参类型守卫补齐（正则 试/找、JSON 解、路径 匹配、
/// 编码 编32/编32十六/编58/编QP）——非预期入参报本库错误族而非漏宿主内部文案；
/// 合法调用不受影响。
#[test]
fn library_input_type_guards() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("build/vm-sandbox/lib_guards");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("guards.tsnow");
    std::fs::write(
        &script,
        "库 正则 = 【库/正则.tsnow】\n\
库 JSON = 【库/JSON.tsnow】\n\
库 路径 = 【库/路径.tsnow】\n\
库 编码 = 【库/编码.tsnow】\n\
文本：正则.试(【a+】, 【aaa】)\n\
尝试 { 正则.试(1, 【a】) } 接住 (e) { 文本：e }\n\
尝试 { 正则.找(【a】, 1) } 接住 (e) { 文本：e }\n\
尝试 { JSON.解(1) } 接住 (e) { 文本：e }\n\
尝试 { 路径.匹配(1, 【a】) } 接住 (e) { 文本：e }\n\
尝试 { 编码.编32(1) } 接住 (e) { 文本：e }\n\
尝试 { 编码.编32十六(1) } 接住 (e) { 文本：e }\n\
尝试 { 编码.编58(1) } 接住 (e) { 文本：e }\n\
尝试 { 编码.编QP(1) } 接住 (e) { 文本：e }\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg(&script)
        .current_dir(root)
        .env("TANSNOW_LIB", root)
        .output()
        .expect("启动 tansnow 失败");
    assert!(out.status.success(), "stderr：{}", String::from_utf8_lossy(&out.stderr));
    let got = String::from_utf8_lossy(&out.stdout);
    let want = "true\n\
正则 无效：试 需要两个文字\n\
正则 无效：找 需要两个文字\n\
JSON 无效：解 需要文字，得到 数\n\
路径 无效：匹配 需要两个文字\n\
编码 无效：编32 需要字节数组，得到 数\n\
编码 无效：编32十六 需要字节数组，得到 数\n\
编码 无效：编58 需要字节数组，得到 数\n\
编码 无效：编QP 需要字节数组，得到 数\n";
    assert_eq!(got, want, "库入参守卫输出：{got}");
    let _ = std::fs::remove_dir_all(&dir);
}


/// 2026-12-23 能力补全批 A：`tansnow --native --a64 源.tsnow` 用户面交叉产 AArch64
/// ELF 出口（e_machine=183）＋ A64 文件系统谓词族 7 内置布尔标签修复的 qemu 真机对拍。
/// 同批钉守卫：裸 `--a64`（源前无 --native/--ledger）用法错、`--span-map` 不混 A64、
/// `.elf` 输入拒写、`--a64` 在源后仍作程序实参。
#[test]
fn cli_native_a64_cross_compile_and_predicates() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let base = root.join("build/vm-sandbox/cli_native_a64");
    if base.exists() {
        std::fs::remove_dir_all(&base).unwrap();
    }
    std::fs::create_dir_all(&base).unwrap();
    let exe = env!("CARGO_BIN_EXE_tansnow");
    let run_cwd = |dir: &std::path::Path, args: &[&str]| -> std::process::Output {
        Command::new(exe)
            .args(args)
            .current_dir(dir)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("启动 tansnow 失败")
    };
    // 程序自带 建目录(【p_d】)（已存在会 die）——每个执行面用各自独立干净目录，绝不复用 cwd 跑两遍
    let src = concat!(
        "库 路径 = 【库/路径.tsnow】\n",
        "写文件(【p_a.txt】, 【x】)\n",
        "建目录(【p_d】)\n",
        "文本：判在(【p_a.txt】)\n",
        "文本：判在(【p_missing.txt】)\n",
        "文本：是目录(【p_d】)\n",
        "文本：是目录(【p_a.txt】)\n",
        "文本：是文件(【p_a.txt】)\n",
        "文本：是文件(【p_d】)\n",
        "文本：类型(判在(【p_a.txt】))\n",
        "文本：类型(判在(【p_missing.txt】))\n",
        "文本：类型(是链接(【p_a.txt】))\n",
        "文本：类型(可读(【p_a.txt】))\n",
        "文本：类型(可写(【p_a.txt】))\n",
        "文本：类型(可执行(【p_a.txt】))\n",
        "如果 判在(【p_a.txt】) 且 非 是目录(【p_a.txt】) { 文本：【谓词条件真】 } 否则 { 文本：【错支】 }\n",
        "文本：路径.文件类型(【p_d】)\n"
    );
    let want = "true\nfalse\ntrue\nfalse\ntrue\nfalse\n真假值\n真假值\n真假值\n真假值\n真假值\n真假值\n谓词条件真\n目录\n";
    let dir_vm = base.join("vm");
    let dir_a64 = base.join("a64");
    let dir_x86 = base.join("x86");
    for d in [&dir_vm, &dir_a64, &dir_x86] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("pred.tsnow"), src).unwrap();
    }

    let vm = Command::new(exe)
        .arg(dir_vm.join("pred.tsnow"))
        .current_dir(&dir_vm)
        .env("TANSNOW_LIB", root)
        .output()
        .unwrap();
    assert!(vm.status.success(), "VM 基线退出：{}", String::from_utf8_lossy(&vm.stderr));
    assert_eq!(
        String::from_utf8_lossy(&vm.stdout).replace("\r\n", "\n"),
        want,
        "VM 谓词输出"
    );

    let c_a64 = run_cwd(&dir_a64, &["--native", "--a64", "pred.tsnow"]);
    assert!(
        c_a64.status.success(),
        "A64 交叉编译失败：{}",
        String::from_utf8_lossy(&c_a64.stderr)
    );
    let elf_a64 = std::fs::read(dir_a64.join("pred.elf")).unwrap();
    assert_eq!(&elf_a64[..4], b"\x7fELF", "ELF 魔数");
    assert_eq!(
        u16::from_le_bytes([elf_a64[18], elf_a64[19]]),
        183,
        "AArch64 e_machine=183"
    );

    let c_x86 = run_cwd(&dir_x86, &["--native", "pred.tsnow"]);
    assert!(c_x86.status.success(), "x86 编译失败");
    let elf_x86 = std::fs::read(dir_x86.join("pred.elf")).unwrap();
    assert_eq!(
        u16::from_le_bytes([elf_x86[18], elf_x86[19]]),
        62,
        "x86-64 e_machine=62"
    );

    // qemu 独立面：先用 `q --version` 判可用性（与「客户机 die 退出码 127」彻底解耦）；
    // 确认可用后直交 argv 跑 ELF 一次（在干净 dir_a64 里首次执行，p_d 未建），断言 exit==0 与逐字输出。
    let sr = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:/Windows".to_string());
    let wsl_full = format!("{}\\System32\\wsl.exe", sr);
    let wsl_bin: &str = if std::path::Path::new(&wsl_full).is_file() {
        wsl_full.as_str()
    } else {
        "wsl"
    };
    let win = dir_a64.to_string_lossy().replace('\\', "/");
    let wb = win.as_bytes();
    assert!(wb.len() > 2 && wb[1] == b':', "测试盘符路径形态：{win}");
    let wsl_dir = format!("/mnt/{}{}", (wb[0] as char).to_ascii_lowercase(), &win[2..]);
    let wsl_elf = format!("{}/pred.elf", wsl_dir);
    let mut qemu_bin: Option<&str> = None;
    for q in ["/usr/local/bin/qemu-aarch64-static", "qemu-aarch64-static"] {
        let probe = Command::new(wsl_bin)
            .args(["-d", &common::wsl_distro(), "--", q, "--version"])
            .output();
        if let Ok(o) = probe {
            if o.status.code() == Some(0) {
                qemu_bin = Some(q);
                break;
            }
        }
    }
    if let Some(q) = qemu_bin {
        let out = Command::new(wsl_bin)
            .args(["-d", &common::wsl_distro(), "--cd", &wsl_dir, "--", q, &wsl_elf])
            .output()
            .expect("启动 wsl+qemu 失败");
        assert_eq!(
            out.status.code(),
            Some(0),
            "qemu A64 谓词退出码（非 0 含客户机 die 127）；stderr：{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            want,
            "qemu A64 谓词输出应与 VM 逐字同（7 内置布尔标签修复面）"
        );
    } else {
        assert!(
            !common::require_real(),
            "TANSNOW_REQUIRE_REAL=1：WSL/qemu 缺席，A64 谓词 qemu 面不得跳过"
        );
        eprintln!("WSL/qemu 不可用——跳过 A64 ELF 的 qemu 执行断言（ELF 头检查已过）");
    }

    let bare = run_cwd(&dir_a64, &["--a64", "pred.tsnow"]);
    assert_eq!(bare.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bare.stderr).contains("--a64 须与 --native"));

    let sm = run_cwd(
        &dir_a64,
        &["--native", "--a64", "--span-map", "pred.tsnow"],
    );
    assert_eq!(sm.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sm.stderr).contains("--span-map 暂不支持 --native --a64"));

    std::fs::write(dir_a64.join("dummy.elf"), b"\x7fELF").unwrap();
    let inelf = run_cwd(&dir_a64, &["--native", "--a64", "dummy.elf"]);
    assert_eq!(inelf.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&inelf.stderr).contains("输入应是 .tsnow 源文件"));

    std::fs::write(dir_a64.join("argp.tsnow"), "文本：参数表()\n").unwrap();
    let argp = run_cwd(&dir_a64, &["argp.tsnow", "--a64"]);
    assert!(argp.status.success(), "源后 --a64 应透传：{}", String::from_utf8_lossy(&argp.stderr));
    assert!(String::from_utf8_lossy(&argp.stdout).contains("--a64"));
}

/// 一致运行器 A64 后端对真题集子集（Q001–Q008）与 VM 同绿（交叉编译＋qemu 真跑）。
#[test]
fn runner_a64_backend_subset_parity() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = env!("CARGO_BIN_EXE_tansnow");
    let run = |backend: &str| {
        Command::new(exe)
            .args([
                "示例/一致.tsnow",
                "--被测",
                exe,
                "--后端",
                backend,
                "--章",
                "Q",
                "--限",
                "8",
                "--留痕",
                "build/vm-sandbox/runner_a64_subset/trace",
            ])
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("跑一致失败")
    };
    let vm = run("vm");
    let vt = String::from_utf8_lossy(&vm.stdout).replace("\r\n", "\n");
    assert!(vm.status.success(), "VM 前 8 题应全绿：{vt}");
    assert!(vt.contains("# 通过 8 失败 0 跳过 0 待办 0"), "VM 前 8 题计数：{vt}");

    let a64 = run("a64");
    let at = String::from_utf8_lossy(&a64.stdout).replace("\r\n", "\n");
    if at.contains("a64 环境不可用") {
        assert!(
            !common::require_real(),
            "TANSNOW_REQUIRE_REAL=1：A64 子集不得因环境缺席跳过"
        );
        return;
    }
    assert!(a64.status.success(), "A64 前 8 题应退出 0：{at}");
    assert!(at.contains("# 通过 8 失败 0 跳过 0 待办 0"), "A64 前 8 题计数：{at}");
    assert!(!at.contains("a64 未接"), "A64 不应再走旧的未接跳过");
}

/// `.tansnowlint` `契约` 指令：自动发现、目录隔离、继承覆盖律、`.txt` 表路由、
/// 显式 `--契` 钉住优先，以及 LSP 无 server args 自动发现与 window/showMessage 报错。
#[test]
fn lint_config_contract_directive_and_lsp_autodiscovery() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let base = root.join("build/vm-sandbox/lint_contract_cfg");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let exe = env!("CARGO_BIN_EXE_tansnow");

    std::fs::write(
        base.join("形自动.tsnow"),
        "类型 形 {\n  圆(半径)\n  方(边, 高)\n  点\n}\n",
    )
    .unwrap();
    std::fs::write(base.join("形显式.tsnow"), "类型 形 {\n  圆(半径)\n  方(边, 高)\n}\n").unwrap();
    let body = "形|圆|1|半径|0\n形|方|2|边,高|0\n形|点|0|-|0";
    let sha = tansnow::sha256::sha256_hex(body.as_bytes());
    std::fs::write(
        base.join("形表.txt"),
        format!("# 契约表 v2\n# 表摘要：{}\n{}\n", sha, body),
    )
    .unwrap();

    // sandbox 根放空 .tansnowlint 截断向上发现（与仓库外层配置隔离）
    std::fs::write(base.join(".tansnowlint"), "# 根占位\n").unwrap();
    std::fs::write(base.join("基.tansnowlint"), "契约 形自动.tsnow\n关 unused-param\n").unwrap();

    let mk = |sub: &str, cfg: Option<&str>| -> std::path::PathBuf {
        let d = base.join(sub);
        std::fs::create_dir_all(&d).unwrap();
        if let Some(c) = cfg {
            std::fs::write(d.join(".tansnowlint"), c).unwrap();
        }
        std::fs::write(
            d.join("use.tsnow"),
            "函数 f(v) {\n  结果 匹配 (v) {\n    圆(名 r) 则 { 结果 r }\n    方(名 w, 名 h) 则 { 结果 w + h }\n  }\n}\n",
        )
        .unwrap();
        d
    };
    let d_proj = mk("proj", Some("契约 ../形自动.tsnow\n"));
    let d_other = mk("other", None);
    let d_proj2 = mk("proj2", Some("继承 ../基.tansnowlint\n契约 ../形显式.tsnow\n"));
    let d_proj3 = mk("proj3", Some("继承 ../基.tansnowlint\n"));
    let d_ptab = mk("ptab", Some("契约 ../形表.txt\n"));
    let d_bad = mk("pbad", Some("契约 不存在_契约.tsnow\n"));

    let check_ndjson = |file: &std::path::Path, extra: &[&str]| -> std::process::Output {
        let mut cmd = Command::new(exe);
        cmd.args(["--check", "--诊断=json"]);
        cmd.args(extra);
        cmd.arg(file)
            .current_dir(&base)
            .env("TANSNOW_LIB", root);
        cmd.output().unwrap()
    };
    let has_nonex = |o: &std::process::Output| -> bool {
        String::from_utf8_lossy(&o.stderr).contains("non-exhaustive-match")
    };

    let f_proj = d_proj.join("use.tsnow");
    let o1 = check_ndjson(&f_proj, &[]);
    assert!(o1.status.success(), "proj --check 应 exit 0：{}", String::from_utf8_lossy(&o1.stderr));
    assert!(has_nonex(&o1), "自动发现 .tansnowlint 契约应报缺「点」：{}", String::from_utf8_lossy(&o1.stderr));

    let o2 = check_ndjson(&d_other.join("use.tsnow"), &[]);
    assert!(!has_nonex(&o2), "邻目录无契约配置不得串契约：{}", String::from_utf8_lossy(&o2.stderr));

    // 显式 --契 优先于自动发现（显式 2 构造表 → 不缺点）
    let o3 = check_ndjson(&f_proj, &["--契", base.join("形显式.tsnow").to_str().unwrap()]);
    assert!(o3.status.success(), "显式 --契 应 exit 0：{}", String::from_utf8_lossy(&o3.stderr));
    assert!(!has_nonex(&o3), "显式 --契 必须压过 .tansnowlint 契约：{}", String::from_utf8_lossy(&o3.stderr));

    // 继承律：子有契约覆盖基；子无契约继承基且按基目录解析
    let o4 = check_ndjson(&d_proj2.join("use.tsnow"), &[]);
    assert!(!has_nonex(&o4), "子配置契约应覆盖继承的基契约：{}", String::from_utf8_lossy(&o4.stderr));
    let o5 = check_ndjson(&d_proj3.join("use.tsnow"), &[]);
    assert!(has_nonex(&o5), "子无契约应继承基契约且按基目录解析路径：{}", String::from_utf8_lossy(&o5.stderr));

    // .txt 契约表路由
    let o6 = check_ndjson(&d_ptab.join("use.tsnow"), &[]);
    assert!(o6.status.success(), "契约表 .txt 装载失败：{}", String::from_utf8_lossy(&o6.stderr));
    assert!(has_nonex(&o6), ".txt 契约表应参与穷尽检查：{}", String::from_utf8_lossy(&o6.stderr));

    // 缺契约文件显式报错、稳定文案无 OS 原文
    let o7 = check_ndjson(&d_bad.join("use.tsnow"), &[]);
    assert_eq!(o7.status.code(), Some(1));
    let e7 = String::from_utf8_lossy(&o7.stderr);
    assert!(e7.contains("读文件失败") && !e7.contains("os error"), "坏契约路径报错：{e7}");

    // LSP 会话辅助
    let run_lsp = |extra: &[&str], uri_path: &std::path::Path| -> String {
        let uri = format!(
            "file:///{}",
            uri_path.to_string_lossy().replace('\\', "/").trim_start_matches('/')
        );
        let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let src = std::fs::read_to_string(uri_path).unwrap();
        let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":{},\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
            tansnow::lsp::json::write_str(&uri),
            tansnow::lsp::json::write_str(&src)
        );
        let wire = [
            f(init),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            f(&open),
            f("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut cmd = Command::new(exe);
        cmd.args(extra)
            .arg("--lsp")
            .current_dir(&base)
            .env("TANSNOW_LIB", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child.stdin.as_mut().unwrap().write_all(wire.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "LSP 应正常退出：{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let l1 = run_lsp(&[], &f_proj);
    assert!(l1.contains("\"code\":\"non-exhaustive-match\""), "LSP 自动发现契约失败：{l1}");
    let l2 = run_lsp(&[], &d_other.join("use.tsnow"));
    assert!(!l2.contains("non-exhaustive-match"), "LSP 邻目录不得串契约：{l2}");
    let l3 = run_lsp(&["--契", base.join("形显式.tsnow").to_str().unwrap()], &f_proj);
    assert!(!l3.contains("non-exhaustive-match"), "LSP 显式 --契 须压过 .tansnowlint：{l3}");
    let l4 = run_lsp(&[], &d_bad.join("use.tsnow"));
    assert!(l4.contains("window/showMessage") && l4.contains("读文件失败"), "LSP 契约装载失败应弹窗：{l4}");
}

/// LSP 补全与缺省参可见性对齐 D182（JSON-RPC 端到端）：字面量缺省逗号不误收
/// 幽灵形参、后参不进入缺省式补全而外层可回落、函数体内全参数可见。
#[test]
fn lsp_default_param_completion_scope_d182() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let run_comp = |src: &str, line: usize, ch: usize| -> String {
        let uri = "file:///tmp/lsp_d182_completion.tsnow".to_string();
        let f = |body: &str| format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\",\"languageId\":\"tansnow\",\"version\":1,\"text\":{}}}}}}}",
            uri,
            tansnow::lsp::json::write_str(src)
        );
        let comp = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/completion\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\"}},\"position\":{{\"line\":{},\"character\":{}}}}}}}",
            uri, line, ch
        );
        let wire = [
            f(init),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}"),
            f(&open),
            f(&comp),
            f("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"shutdown\",\"params\":null}"),
            f("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}"),
        ]
        .concat();
        let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("--lsp")
            .current_dir(root)
            .env("TANSNOW_LIB", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(wire.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "LSP 应正常退出");
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let item = |nm: &str| format!("\"label\":{},\"kind\":", tansnow::lsp::json::write_str(nm));

    // ① 合法单行签名含数组/字典字面量缺省：函数体内补全出真形参 a、c，且不冒出字面量内的幽灵参数
    let s1 = "函数 f(a = [外部甲, 外部乙], c = {【k】: 外部丙, 【j】: 外部丁}) {\n  文本：\n}\n";
    let r1 = run_comp(s1, 1, 0);
    assert!(r1.contains(&item("a")), "补全缺形参 a：{r1}");
    assert!(r1.contains(&item("c")), "补全缺形参 c：{r1}");
    assert!(!r1.contains(&item("外部乙")), "外部乙不应被误补为形参：{r1}");
    assert!(!r1.contains(&item("外部丁")), "外部丁不应被误补为形参：{r1}");

    // ② 缺省式内后参不可见（D182 param_vis）；函数体内后参可见
    let s2 = "函数 f(a, b = 后参, 后参 = 2) {\n  文本：\n}\n";
    let line_bytes = s2.lines().next().unwrap();
    let b_byte = line_bytes.find("b = ").unwrap() + 4;
    let b_u16: usize = line_bytes[..b_byte].chars().map(|c| c.len_utf16()).sum();
    let r2 = run_comp(s2, 0, b_u16);
    assert!(r2.contains(&item("a")), "缺省式内前参 a 应补全：{r2}");
    assert!(!r2.contains(&item("后参")), "后参不应在该缺省式内补全：{r2}");
    let r3 = run_comp(s2, 1, 0);
    assert!(r3.contains(&item("后参")), "函数体内后参应补全：{r3}");
}


/// 之二十：`一致 1.7 --后端 原生` 真执行面（先用 --被测 --native 产 ELF，再经 WSL 直跑；
/// 无 WSL 宿主本机 x86-64 直跑；缺环境诚实 SKIP）。钉三面：①真题集 Q001–Q008 与 VM 同绿；
/// ②夹具「BigInt 零乘法 0」＋「除零负向 - 码：除零 判过」四态与 VM 逐字同（大数零乘回正：
/// x86 原生 rt_mag_mul 零分支尾跳 rt_big_norm 曾漏设 rdi 致 SIGSEGV 139）；③不再走只产
/// ELF 不执行的旧路径。
#[test]
fn runner_native_backend_subset_parity() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = env!("CARGO_BIN_EXE_tansnow");
    let base = root.join("build/vm-sandbox/runner_native_subset");
    if base.exists() {
        std::fs::remove_dir_all(&base).unwrap();
    }
    std::fs::create_dir_all(&base).unwrap();
    let run = |backend: &str, extra: &[&str], trace: &std::path::Path| {
        let mut cmd = Command::new(exe);
        cmd.args([
            "示例/一致.tsnow",
            "--被测",
            exe,
            "--后端",
            backend,
            "--留痕",
            trace.to_str().unwrap(),
        ]);
        cmd.args(extra);
        cmd.current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("跑一致失败")
    };
    let t_q = base.join("trace_q");
    let vm = run("vm", &["--章", "Q", "--限", "8"], &t_q.join("vm"));
    let na = run("原生", &["--章", "Q", "--限", "8"], &t_q.join("na"));
    let vt = String::from_utf8_lossy(&vm.stdout).replace("\r\n", "\n");
    let at = String::from_utf8_lossy(&na.stdout).replace("\r\n", "\n");
    assert!(vm.status.success(), "VM 前 8 题应全绿：{vt}");
    assert!(vt.contains("# 通过 8 失败 0 跳过 0 待办 0"), "VM 计数：{vt}");
    if at.contains("native 环境不可用") {
        assert!(
            !common::require_real(),
            "TANSNOW_REQUIRE_REAL=1：原生子集不得因环境缺席跳过"
        );
        return;
    }
    assert!(na.status.success(), "原生前 8 题应退出 0：{at}");
    assert!(at.contains("# 通过 8 失败 0 跳过 0 待办 0"), "原生 Q1–Q8 计数：{at}");

    // 夹具：大数零乘（BigInt 零 × 零）＋除零负向（- 码：除零 走 尝试/接住 标记录）
    let fix = base.join("fix.md");
    std::fs::write(
        &fix,
        concat!(
            "## 第 0 章 夹具\n\n",
            "### N901 大数零乘\n",
            "- 结果意向：\n  ```\n  0\n  ```\n",
            "- 梦码：\n名 a = 100000000000000000000\n名 b = a - a\n文本：b * b\n\n",
            "### N902 除零负向\n",
            "- 码：除零\n",
            "- 结果意向：\n  ```\n  运行时错误：除以零（第 1 行）\n  ```\n",
            "- 梦码：\n文本：1 / 0\n"
        ),
    )
    .unwrap();
    let want = "TAP version 14\n1..2\nok 1 - N901 大数零乘\nok 2 - N902 除零负向\n# 通过 2 失败 0 跳过 0 待办 0\n# 失败细分：断言 0 异常 0\n";
    let fx_vm = run(
        "vm",
        &["--题集", fix.to_str().unwrap()],
        &base.join("fix_vm"),
    );
    let fx_na = run(
        "原生",
        &["--题集", fix.to_str().unwrap()],
        &base.join("fix_na"),
    );
    assert!(fx_vm.status.success(), "夹具 VM 应过：{}", String::from_utf8_lossy(&fx_vm.stdout));
    let fvt = String::from_utf8_lossy(&fx_vm.stdout).replace("\r\n", "\n");
    assert_eq!(fvt, want, "夹具 VM 输出");
    if !String::from_utf8_lossy(&fx_na.stdout).contains("native 环境不可用") {
        assert!(
            fx_na.status.success(),
            "夹具原生应过：{} / {}",
            String::from_utf8_lossy(&fx_na.stdout),
            String::from_utf8_lossy(&fx_na.stderr)
        );
        let fat = String::from_utf8_lossy(&fx_na.stdout).replace("\r\n", "\n");
        assert_eq!(fat, want, "夹具原生输出应与 VM 逐字同");
    }
}

/// 之二十二：`一致 1.8` stdin 喂料解锁——题面 `- 输入（执行器预置 stdin）：` 围栏解析为
/// stdin 文本，真跑经 `运行` 第 5 参喂子进程 stdin 后 EOF；有声明输入的题不再走
/// 「外部题／stdin 面需喂料」跳闸。钉四面：①真题集 Q085（外部·stdin 批式读入）在 VM 与树
/// 由跳转真跑通过，Q083（无输入声明）仍记外部题跳；②夹具 stdin 题（批式 标准输入＋逐行 读行）
/// VM／树／原生同绿且与题面期望逐字同；③无输入声明的 stdin 程序照旧记跳（不冒充过）。
#[test]
fn runner_stdin_feed_unlock() {
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = env!("CARGO_BIN_EXE_tansnow");
    let base = root.join("build/vm-sandbox/runner_stdin");
    if base.exists() {
        std::fs::remove_dir_all(&base).unwrap();
    }
    std::fs::create_dir_all(&base).unwrap();
    let run = |backend: &str, extra: &[&str], trace: &std::path::Path| {
        let mut cmd = Command::new(exe);
        cmd.args([
            "示例/一致.tsnow",
            "--被测",
            exe,
            "--后端",
            backend,
            "--留痕",
            trace.to_str().unwrap(),
        ]);
        cmd.args(extra);
        cmd.current_dir(root)
            .env("TANSNOW_LIB", root)
            .output()
            .expect("跑一致失败")
    };
    let status_of = |j: &str, id: &str| -> String {
        let pat = format!("\"id\":\"{id}\"");
        let i = j.find(&pat).unwrap_or_else(|| panic!("缺题 {id}：{j}"));
        let seg = &j[i..];
        let e = seg.find('}').unwrap_or(seg.len());
        let seg = &seg[..e];
        let k = seg
            .find("\"status\":\"")
            .unwrap_or_else(|| panic!("题 {id} 缺 status：{seg}"));
        let r = &seg[k + 10..];
        r[..r.find('"').unwrap()].to_string()
    };

    // ① 真题集 Q 章：Q085 由跳转真跑通过（VM／树），Q083 无输入声明仍外部题跳
    for be in ["vm", "树"] {
        let o = run(
            be,
            &["--题集", "梦码题集.md", "--章", "Q", "--格式", "json"],
            &base.join(format!("q_{be}")),
        );
        let j = String::from_utf8_lossy(&o.stdout).replace("\r\n", "\n");
        assert!(
            o.status.success(),
            "{be} 真题集 Q 章应绿：{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(
            status_of(&j, "Q085"),
            "pass",
            "{be}：Q085 应真跑通过（stdin 喂料解锁）：{j}"
        );
        assert_eq!(
            status_of(&j, "Q083"),
            "skip",
            "{be}：Q083 无输入声明仍记跳：{j}"
        );
    }

    // ②③ 夹具：有输入声明两题真跑通过、无输入声明一题仍跳
    let fix = base.join("fix.md");
    std::fs::write(
        &fix,
        concat!(
            "## 第 0 章 夹具\n\n",
            "### N901 批式 stdin\n",
            "- 输入（执行器预置 stdin）：\n  ```\n  甲\n  乙\n  ```\n",
            "- 结果意向：\n  ```\n  2\n  >甲\n  >乙\n  ```\n",
            "- 梦码：\n名 全 = 标准输入()\n名 行 = 拆行(全)\n文本：长度(行)\n循环 s 于 行 { 文本：【>】 + s }\n\n",
            "### N902 逐行 stdin\n",
            "- 输入（执行器预置 stdin）：\n  ```\n  丙\n  丁\n  ```\n",
            "- 结果意向：\n  ```\n  丙！\n  丁！\n  ```\n",
            "- 梦码：\n循环 i 从 1 到 2 {\n  名 s = 读行()\n  文本：s + 【！】\n}\n\n",
            "### N903 无输入声明\n",
            "- 结果意向：\n  ```\n  1\n  ```\n",
            "- 梦码：\n文本：长度(标准输入())\n"
        ),
    )
    .unwrap();
    let want = "TAP version 14\n1..3\nok 1 - N901 批式 stdin\nok 2 - N902 逐行 stdin\nok 3 - N903 无输入声明 # SKIP stdin 面需喂料（v1.1 记债）\n# 通过 2 失败 0 跳过 1 待办 0\n# 失败细分：断言 0 异常 0\n";
    for be in ["vm", "树", "原生"] {
        let o = run(
            be,
            &["--题集", fix.to_str().unwrap()],
            &base.join(format!("fix_{be}")),
        );
        let t = String::from_utf8_lossy(&o.stdout).replace("\r\n", "\n");
        if be == "原生" && t.contains("native 环境不可用") {
            assert!(
                !common::require_real(),
                "TANSNOW_REQUIRE_REAL=1：原生夹具不得因环境缺席跳过"
            );
            continue;
        }
        assert!(
            o.status.success(),
            "{be} 夹具应退出 0：{t} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(t, want, "{be} 夹具输出应与题面期望逐字同");
    }
}
