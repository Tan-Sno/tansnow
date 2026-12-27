mod common;
use common::{
    extract_cases, extract_lib_cases, extract_u_cases, left_col, split_cols, UExpect, WHITELIST,
};
use tansnow::{builtins, bytecode, interp::Interp, lexer, parser, vm};

type RunResult = (Vec<String>, Option<String>);

/// 合并输出：stdout 各行 + 末尾错误行（错误题形态，M4 起）。
/// D292：仅保留给展示/兼容面；白名单裁决改用 `same_run`/`expect_run`——
/// 合并串会把「异常」压成 stdout 末行、把「空输出」与「一个空行」压成 ""。
fn combined(r: &RunResult) -> String {
    let mut lines = r.0.clone();
    if let Some(e) = &r.1 {
        lines.push(e.clone());
    }
    lines.join("\n")
}

/// D292：严格结果等——stdout 按**物理行**展开（一条打印可含内嵌换行）后逐行比较，
/// 错误面单独比较（空输出≠一个空行；未捕获异常≠把诊断当正常输出打印）。
fn same_run(a: &RunResult, b: &RunResult) -> bool {
    fn flat(out: &[String]) -> Vec<&str> {
        out.iter().flat_map(|s| s.split('\n')).collect()
    }
    flat(&a.0) == flat(&b.0) && a.1 == b.1
}

/// D292：意向拆解——末行以「运行时错误：」起＝错误面，其余全为 stdout。
fn expect_run(exp: &str) -> RunResult {
    if exp.is_empty() {
        return (vec![], None);
    }
    let mut lines: Vec<String> = exp.split('\n').map(str::to_string).collect();
    if lines
        .last()
        .is_some_and(|l| l.starts_with("运行时错误："))
    {
        let e = lines.pop().expect("末行在");
        (lines, Some(e))
    } else {
        (lines, None)
    }
}

/// 双后端运行：同一 AST 分别走树解释器与字节码 VM，合并输出必须一致（单一事实源）
fn run_both(src: &str, id: &str) -> (RunResult, RunResult) {
    // D313 前置：树/VM 两次运行必须落在同一段 LCG 推进上（可重入守卫——外层持锁者亦安全）
    let _rng = common::rng_guard();
    let lexed = lexer::lex(src).unwrap_or_else(|d| panic!("{} 词法: {}", id, d));
    let stmts = parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true)
        .unwrap_or_else(|d| panic!("{} 语法: {}\n程序：{}", id, d, src));
    // 树＋字节码双后端（大栈线程——D073 尝试护栏 1024 须可达）
    tansnow::interp::with_big_stack(move || {
        let mut t = Interp::new();
        let terr = t.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((t.out, terr), (vout, verr))
    })
}

fn run_src(src: &str) -> (Vec<String>, Vec<(usize, String)>) {
    // D313 前置：与 run_both 同源串行（可重入守卫）
    let _rng = common::rng_guard();
    let lexed =
        lexer::lex(src).unwrap_or_else(|d| panic!("词法失败: {}（第 1 行）\n程序：{}", d, src));
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
        .unwrap_or_else(|d| panic!("语法失败: {}\n程序：{}", d, src));
    let mut it = Interp::new();
    it.run(&stmts)
        .unwrap_or_else(|d| panic!("运行失败: {}\n程序：{}", d, src));
    (it.out, lexed.warns)
}

/// 围栏：TL11
#[test]
fn tiku_stage1() {
    // D211：持 RNG_LOCK——Q084 设种子(42) 的 LCG 全局态不得与 d211 洗采围栏
    // 并行互踩（树/VM 两次运行插进不同推进 → 双后端输出分裂）
    let _rng = common::rng_guard();
    let whitelist = WHITELIST; // 单一事实源：tests/common/mod.rs
    common::env_fixtures(); // D179：E02–E04 在场值面（昙雪题集=1／昙雪空值=）
    common::perm_fixtures("tiku"); // D193：E06 只读面（梦6ro.txt——三端 chmod 同形）
    let cases = extract_cases();
    let mut ran = 0;
    for c in &cases {
        if !whitelist.contains(&c.id.as_str()) {
            continue;
        }
        let prog: Vec<String> = c
            .program
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect();
        let src = prog.join("\n");
        // IO 题路径沙箱化（审计二轮卫生债）：写文件类产物落 build/，repo 根零污染
        // （E01 拼接斜杠留在壳外——只重写裸名【梦e.txt】；D193 名单＝单一参照房规）
        let src = common::sandbox_io(
            &src,
            "tiku",
            &[
                "梦.txt", "梦.bin", "梦2.bin", "梦3.bin", "梦4.bin", "梦e.txt", "梦6.txt",
                "梦6ro.txt", "梦6目",
                // D258 补遗题沙箱名（E10/E11/E13——全字面量匹配，含子路径形）
                "梦10甲.txt", "梦10乙.txt", "梦10目", "梦10目/丙.txt", "梦11目", "梦11目/乙.txt",
                "梦11目/甲.txt", "梦11目/子", "梦13.txt",
            ],
        );
        let (tree_r, vm_r) = run_both(&src, &c.id);
        assert!(
            same_run(&tree_r, &vm_r),
            "题目 {} 双后端输出不一致\n程序：{}\n树：{:?}\nVM：{:?}",
            c.id,
            src,
            tree_r,
            vm_r
        );
        assert!(
            same_run(&tree_r, &expect_run(&c.expected)),
            "题目 {} 输出不符\n程序：{}\n实得：{:?}\n意向：{:?}",
            c.id,
            src,
            tree_r,
            expect_run(&c.expected)
        );
        ran += 1;
    }
    assert_eq!(
        ran,
        whitelist.len(),
        "白名单题应有 {} 题被提取执行",
        whitelist.len()
    );
}

/// X12：文件形态不影响语义（LF / CRLF / BOM 三版同输出）——D030
#[test]
fn x12_file_hygiene() {
    let prog = "文本：【你好，世界】";
    let crlf = prog.replace('\n', "\r\n");
    let bom = format!("\u{FEFF}{}", prog);
    for (name, src) in [("LF", prog), ("CRLF", crlf.as_str()), ("BOM", bom.as_str())] {
        let (out, _) = run_src(src);
        assert_eq!(out, vec!["你好，世界"], "{} 版本", name);
    }
}

/// X03：西里尔 а 冒充拉丁 a → 警告后正常输出（宽进严出）。
/// D075 题面勘误：每个独立成词的混文字标识符各警告一次——本题定义行与使用行
/// 各一条（曾只断非空，把「2 条 vs 意向 1 条」的题面失实抹平）。
#[test]
fn x03_confusable() {
    let src = "名 а = 【hi】\n文本：а";
    let (out, warns) = run_src(src);
    assert_eq!(out, vec!["hi"]);
    assert_eq!(
        warns,
        vec![
            (1, "标识符疑似易混淆文字（形似拉丁字母）".to_string()),
            (2, "标识符疑似易混淆文字（形似拉丁字母）".to_string()),
        ],
        "定义行与使用行各一条警告"
    );
}

/// X04 一字两写（NFC）——题面物化后转正（2026-10-31）：预组合 é 与 e+U+0301
/// 组合形是同一标识符（D031 标识符 NFC；词法器续位收 U+0300–036F 组合附加符，
/// 组装后归一合流）。码点转义构造两种写法——源文件自身不被归一，字节形态确定。
#[test]
fn x04_nfc_guards() {
    let pre = "\u{00E9}";
    let decomp = "e\u{0301}";
    let src = format!("名 caf{pre} = 1\ncaf{decomp} = caf{pre} + 1\n文本：caf{pre}\n");
    let (out, warns) = run_src(&src);
    assert_eq!(out, vec!["2"]);
    assert!(warns.is_empty(), "不应有警告：{:?}", warns);
    // 题集物化直读（提取路径的显式锚：左栏程序＋意向框）
    let case = extract_cases()
        .into_iter()
        .find(|c| c.id == "X04")
        .expect("X04 应可提取");
    let (t, v) = run_both(&case.program, "X04");
    assert_eq!(combined(&t), "2");
    assert_eq!(combined(&t), combined(&v));
}

/// 多文件题运行：主程序按路径 lex_in——库 相对当前文件目录解析（D096 同路，
/// 与正式构建/自举链一致；题面 段【工具.tsnow】 原样，不借 cwd 改写）
fn run_both_path(path: &std::path::Path, id: &str) -> (RunResult, RunResult) {
    let src = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{} 读源: {}", id, e));
    let lexed = lexer::lex_in(&src, &path.to_string_lossy())
        .unwrap_or_else(|d| panic!("{} 词法: {}", id, d));
    assert!(lexed.warns.is_empty(), "{} 警告: {:?}", id, lexed.warns);
    let stmts =
        parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap_or_else(|d| panic!("{} 语法: {}", id, d));
    tansnow::interp::with_big_stack(move || {
        let mut t = Interp::new();
        let terr = t.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((t.out, terr), (vout, verr))
    })
}

/// 多文件题的词法错误取值（Err 预期路径——不走 expect 辅助，D095 同坑三防）
fn lex_err_at(path: &std::path::Path) -> String {
    let src = std::fs::read_to_string(path).unwrap();
    match lexer::lex_in(&src, &path.to_string_lossy()) {
        Ok(_) => panic!("应词法错误：{}", path.display()),
        Err(d) => d.to_string(),
    }
}

/// D296（C-7）：U 章多文件题（U01／U02／U03／U04／U05／U06／U07／U08／U09／U10／U11）——
/// 语料与意向直接取自《梦码题集》的 `tsnow 文件=`／`对账` 围栏（题面即单一事实源）；
/// 物化到独立目录后树/VM 双后端逐题裁决。U12 为 EXTERNAL，由专项围栏承担。
/// 围栏：TL13
#[test]
fn u_chapter_semantics() {
    let base = std::path::Path::new("build/vm-sandbox/tiku_u");
    let cases = extract_u_cases();
    assert_eq!(cases.len(), 11, "U01–U11 应各有对账围栏（U12 EXTERNAL 除外）");
    // D338-0 余债：U 章 11 题全双语（U01 曾缺英文形态；U12 EXTERNAL 另判）。
    for c in &cases {
        assert!(c.en.is_some(), "{} 缺 `对账（英）` 英文形态", c.id);
    }
    for c in cases {
        let d = base.join(&c.id);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for (name, content) in &c.files {
            std::fs::write(d.join(name), content).unwrap();
        }
        let mp = d.join(&c.main);
        match &c.expect {
            UExpect::Lex(needle) => {
                let msg = lex_err_at(&mp);
                assert!(
                    msg.contains(needle.as_str()),
                    "{} 意向「{}」，实得 {msg}",
                    c.id,
                    needle
                );
            }
            UExpect::RunErr(needle) => {
                let (t, v) = run_both_path(&mp, &c.id);
                assert!(t.0.is_empty() && v.0.is_empty(), "{} 不应有输出", c.id);
                assert!(
                    t.1.as_deref().is_some_and(|e| e.contains(needle.as_str())),
                    "{} 树: {:?}",
                    c.id,
                    t.1
                );
                assert!(
                    v.1.as_deref().is_some_and(|e| e.contains(needle.as_str())),
                    "{} VM: {:?}",
                    c.id,
                    v.1
                );
            }
            UExpect::Out(lines) => {
                let (t, v) = run_both_path(&mp, &c.id);
                let want = lines.join("\n");
                assert_eq!(combined(&t), want, "{} 输出（树）", c.id);
                assert_eq!(combined(&t), combined(&v), "{} 树/VM 同判", c.id);
            }
        }
        // D332：英文形态（`对账（英）`）——同 files、独立主文件，树/VM 同判；若中文也是
        // Out，再断言中英同值（D002 双语对仗在模块章的延伸）。
        if let Some(en) = &c.en {
            let en_mp = d.join(&en.main);
            let en_id = format!("{}-en", c.id);
            match &en.expect {
                UExpect::Lex(needle) => {
                    let msg = lex_err_at(&en_mp);
                    assert!(
                        msg.contains(needle.as_str()),
                        "{} 英文意向「{}」，实得 {msg}",
                        c.id,
                        needle
                    );
                }
                UExpect::RunErr(needle) => {
                    let (t, v) = run_both_path(&en_mp, &en_id);
                    assert!(t.0.is_empty() && v.0.is_empty(), "{} 英文不应有输出", c.id);
                    assert!(
                        t.1.as_deref().is_some_and(|e| e.contains(needle.as_str())),
                        "{} 英文树: {:?}",
                        c.id,
                        t.1
                    );
                    assert!(
                        v.1.as_deref().is_some_and(|e| e.contains(needle.as_str())),
                        "{} 英文 VM: {:?}",
                        c.id,
                        v.1
                    );
                }
                UExpect::Out(lines) => {
                    let (t, v) = run_both_path(&en_mp, &en_id);
                    let want = lines.join("\n");
                    assert_eq!(combined(&t), want, "{} 英文输出（树）", c.id);
                    assert_eq!(combined(&t), combined(&v), "{} 英文树/VM 同判", c.id);
                    if let UExpect::Out(zh) = &c.expect {
                        assert_eq!(want, zh.join("\n"), "{} 中英同值（D002）", c.id);
                    }
                }
            }
        }
    }
}

/// D330：U 章英文 `mod` 语义锚——`mod` 与 `库` 同一关键字两形（D002/D096），
/// 标识符可混用（D008）。U01 的伴随文件不变，英文主程序用 `mod` + 英文关键字，
/// 断言与中文形态同值 `14`，树/VM 逐字。
#[test]
fn u_mod_english_semantics() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_u_en");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(
        d.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n",
    )
    .unwrap();
    // 英文关键字 + `mod` + 中文标识符：D008 允许混用；壳内路径照字面。
    std::fs::write(d.join("主.tsnow"), "mod `工具.tsnow`\ntext: 加倍(版本)\n").unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "u_en");
    assert_eq!(combined(&t), "14", "英文 mod 形态（树）");
    assert_eq!(combined(&v), "14", "英文 mod 形态（VM）");
}

/// D334：第 L 章「库例全入法」——逐题物化到沙箱，以**用户真实语境**运行
/// （`TANSNOW_LIB`＝仓库根，`库/X.tsnow` 形；与 `d137`／`d199` 同语境），树/VM
/// 双后端**子进程**裁决，中英双跑同判。子进程而非进程内：TANSNOW_LIB 是进程级
/// 环境变量，进程内 setenv 与并行测试竞态（D176 卫生同旨）。
/// 字面量对仗另走 `literals_in`（合成基路径，不写盘不设环境变量）。
/// 围栏：TL14
#[test]
fn l_chapter_semantics() {
    use std::process::Command;
    let root = env!("CARGO_MANIFEST_DIR");
    let base = std::path::Path::new("build/vm-sandbox/tiku_l");
    let cases = extract_lib_cases();
    assert!(!cases.is_empty(), "第 L 章应在册（库例全入法）");
    let run = |p: &std::path::Path, tree: bool| -> String {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        if tree {
            c.arg("--tree");
        }
        c.arg(p).env("TANSNOW_LIB", root);
        let o = c.output().unwrap();
        assert!(
            o.status.success(),
            "{} 应成功：{}",
            p.display(),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout)
            .replace("\r\n", "\n")
            .trim_end_matches('\n')
            .to_string()
    };
    for c in &cases {
        let d = base.join(&c.id);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for (name, content) in &c.files {
            std::fs::write(d.join(name), content).unwrap();
        }
        let want = match &c.expect {
            UExpect::Out(lines) => lines.join("\n"),
            _ => panic!("{} 库例应皆为输出题", c.id),
        };
        let zh_src = c
            .files
            .iter()
            .find(|(n, _)| n == &c.main)
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| panic!("{} 主文件不在语料", c.id));
        let mp = d.join(&c.main);
        assert_eq!(run(&mp, true), want, "{} 树后端（引证 {} 例 {}）", c.id, c.lib, c.ex);
        assert_eq!(run(&mp, false), want, "{} VM 后端", c.id);

        let en = c
            .en
            .as_ref()
            .unwrap_or_else(|| panic!("{} 缺 `对账（英）`（D334 引证题须中英双形）", c.id));
        let en_want = match &en.expect {
            UExpect::Out(lines) => lines.join("\n"),
            _ => panic!("{} 英文应皆为输出题", c.id),
        };
        assert_eq!(en_want, want, "{} 中英意向须同值（D002）", c.id);
        let en_src = c
            .files
            .iter()
            .find(|(n, _)| n == &en.main)
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| panic!("{} 英文主文件不在语料", c.id));
        let en_mp = d.join(&en.main);
        assert_eq!(run(&en_mp, true), en_want, "{} 英文树后端", c.id);
        assert_eq!(run(&en_mp, false), en_want, "{} 英文 VM 后端", c.id);

        // D002/D216：双语字面量序列逐项相同（合成基路径＝仓库根，不写盘）
        let fake = format!("{}/{}-lit.tsnow", root, c.id);
        assert_eq!(
            literals_in(&zh_src, &fake),
            literals_in(&en_src, &fake),
            "{} 中英字面量不对仗",
            c.id
        );
    }
}

/// D330：非白名单题的双栏字面量对仗（D319 ⑪「11 道 EXTERNAL 无断言」清偿）。
/// 只比字面量序列、不跑程序（EXTERNAL 需环境）；白名单已由 english_twin 全量覆盖。
/// 围栏：TL18
#[test]
fn tiku_external_literals() {
    let cases = extract_cases();
    let mut checked = 0usize;
    let mut bad: Vec<String> = vec![];
    for c in &cases {
        if WHITELIST.contains(&c.id.as_str()) {
            continue;
        }
        let left: Vec<String> = c
            .program_raw
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect();
        let right: Vec<String> = c
            .program_raw
            .lines()
            .map(right_col)
            .filter(|l| !l.trim().is_empty())
            .collect();
        if literals(&left.join("\n")) != literals(&right.join("\n")) {
            bad.push(c.id.clone());
        }
        checked += 1;
    }
    assert!(bad.is_empty(), "非白名单题双语字面量不对仗：{:?}", bad);
    assert!(
        checked >= 8,
        "非白名单字面量对仗覆盖不足：{}（应 ≥8）",
        checked
    );
}

/// D296：U 章语料协议自检——题面机器指令与人类意向同源；主文件在册；
/// U12 保持 EXTERNAL（无对账围栏）。取代 D182 的硬编码期望清单。
#[test]
fn d296_u_corpus_protocol() {
    let text = std::fs::read_to_string("梦码题集.md").expect("读题集");
    let section = |id: &str| -> String {
        let start = text
            .find(&format!("### {} ", id))
            .unwrap_or_else(|| panic!("题集缺 {} 小节", id));
        let rest = &text[start..];
        let end = rest[3..]
            .find("\n### ")
            .map(|i| i + 3)
            .unwrap_or(rest.len());
        rest[..end].to_string()
    };
    let cases = extract_u_cases();
    let ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "U01", "U02", "U03", "U04", "U05", "U06", "U07", "U08", "U09", "U10", "U11"
        ],
        "U 章对账题序"
    );
    for c in &cases {
        assert!(
            c.files.iter().any(|(n, _)| n == &c.main),
            "{} 主文件 {} 未在语料中",
            c.id,
            c.main
        );
        if let Some(en) = &c.en {
            assert!(
                c.files.iter().any(|(n, _)| n == &en.main),
                "{} 英文主文件 {} 未在语料中",
                c.id,
                en.main
            );
        }
        let sec = section(&c.id);
        match &c.expect {
            UExpect::Out(lines) => {
                for l in lines {
                    // 散文可写「输出 `1`、`2`、`3`」——按值锚（反引号内字面）。
                    assert!(
                        sec.contains(&format!("`{l}`")),
                        "{} 意向散文未含「`{}`」——人类意向与机器指令须同源",
                        c.id,
                        l
                    );
                }
            }
            UExpect::Lex(n) | UExpect::RunErr(n) => {
                let head = n.split('（').next().unwrap_or(n);
                assert!(
                    sec.contains(head),
                    "{} 意向散文未含「{}」——人类意向与机器指令须同源",
                    c.id,
                    head
                );
            }
        }
    }
    assert!(
        !section("U12").contains("```对账"),
        "U12 为 EXTERNAL——不应有对账围栏（TANSNOW_LIB 由专项围栏承担）"
    );
}

/// rt_call ABI 自持语义锚（S6 前置债 A 续案）：函数内 BIG 算术／文转数 后返回——
/// 树/VM 期望值（native 层由 phase4_native::rtcall_abi_selfcontained 同案裁决）。
/// 修前原生侧 rt_call 尾部以被玩坏的 r13 写 dst——写穿任意堆址或野址崩。
#[test]
fn rtcall_abi_anchors() {
    assert_eq!(
        run_src("函数 f() {\n  名 b = 2 ^ 100\n  结果 b + 1\n}\n文本：f()").0,
        vec!["1267650600228229401496703205377"]
    );
    assert_eq!(
        run_src("函数 g() {\n  名 n = 文转数(【199】)\n  结果 n\n}\n文本：g()").0,
        vec!["199"]
    );
    assert_eq!(
        run_src(
            "函数 h() {\n  结果 2 ^ 100\n}\n函数 k() {\n  名 x = h()\n  结果 x * 2\n}\n文本：k()"
        )
        .0,
        vec!["2535301200456458802993406410752"]
    );
}

/// D290：位族续行——`& | << >> ~ &^` 与复合赋值 `&= |= <<= >>= &^=` 行末
/// 自动续行（D018「行末是运算符」；D229/D230/D236 加族后未回对续行表）。
#[test]
fn d290_asi_bit_ops() {
    let src = "名 x = 1\nx = x &\n3\n文本：x\n\
名 y = 1\ny = y |\n2\n文本：y\n\
名 z = 1\nz = z <<\n2\n文本：z\n\
名 w = 8\nw = w >>\n1\n文本：w\n\
名 v = 0\nv = ~\nv\n文本：v\n\
名 u = 7\nu = u &^\n3\n文本：u\n\
名 a = 1\na &=\n3\n文本：a\n\
名 b = 1\nb |=\n2\n文本：b\n\
名 c = 1\nc <<=\n2\n文本：c\n\
名 d = 8\nd >>=\n1\n文本：d\n\
名 e = 7\ne &^=\n3\n文本：e\n";
    let (t, v) = run_both(src, "d290");
    assert_eq!(combined(&t), combined(&v), "D290 树/VM 不一致");
    assert_eq!(combined(&t), "1\n3\n4\n4\n-1\n4\n1\n3\n4\n4\n4");
}

/// 反例防线抽查（D021/D028/D029/D033/D042 的机器验证）
#[test]
fn semantics_guards() {
    // 真除与整值省 .0
    assert_eq!(run_src("文本：7/2").0, vec!["3.5"]);
    assert_eq!(run_src("文本：6/3").0, vec!["2"]);
    assert_eq!(run_src("文本：0.1 + 0.2").0, vec!["0.30000000000000004"]);
    // 向下取整与恒等式
    assert_eq!(run_src("文本：-7 // 2").0, vec!["-4"]);
    assert_eq!(run_src("文本：-7 % 2").0, vec!["1"]);
    // 乘方：右结合、一元负号两侧
    assert_eq!(run_src("文本：2 ^ 3 ^ 2").0, vec!["512"]);
    assert_eq!(run_src("文本：-2 ^ 2").0, vec!["-4"]);
    assert_eq!(run_src("文本：2 ^ -1").0, vec!["0.5"]);
    // 链式比较
    assert_eq!(run_src("文本：1 < 2 < 3").0, vec!["true"]);
    assert_eq!(run_src("文本：3 > 2 > 4").0, vec!["false"]);
    // 任意精度
    assert_eq!(
        run_src("文本：2 ^ 100").0,
        vec!["1267650600228229401496703205376"]
    );
    // 除零（错误路径直接验证）
    let lexed = lexer::lex("文本：1 / 0").unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let mut it = Interp::new();
    let err = it.run(&stmts).unwrap_err();
    assert!(err.msg.contains("除以零"));
    // 模板槽
    let (out, _) =
        run_src("名 单价 = 3\n名 count = 4\n文本：【{单价} × {count} = {单价 * count}】");
    assert_eq!(out, vec!["3 × 4 = 12"]);
}

/// 右栏提取：≥2 空格栏界之后的内容（英文形态）——与 left_col 同源 split_cols
/// （此前此处是第三份栏界逻辑；单栏行回落整行，语义与旧实现逐字同）
fn right_col(line: &str) -> String {
    split_cols(line).map_or_else(|| line.trim_end().trim().to_string(), |(_, r)| r)
}


/// D216：双语字面量对仗——两栏的字符串字面量序列逐项相同。
/// 模板槽不参与（槽内标识符本就该译：左 `{名字}` ↔ 右 `{who}`）；
/// 只比 `StrPart::Lit` 段。`english_twin` 曾只比运行输出，放过 Q057 的键名分裂。
fn literals(src: &str) -> Vec<String> {
    let l = lexer::lex(src).unwrap_or_else(|d| panic!("字面量对仗：词法失败 {}", d));
    collect_lits(&l.toks)
}

/// D334：L 章字面量对仗——L 题主程序带库导入，词法器须有一个**基路径**才能解析
/// `库/X.tsnow`（D096 相对当前文件目录）；库内嵌套裸名导入再按库自身目录落位
/// （`cur_file` 随装载更新）。基路径取仓库根下的**合成名**——不写盘、不设环境
/// 变量（进程内 setenv 与并行测试竞态，D176 卫生同旨）。
fn literals_in(src: &str, base: &str) -> Vec<String> {
    let l = lexer::lex_in(src, base).unwrap_or_else(|d| panic!("字面量对仗：词法失败 {}", d));
    collect_lits(&l.toks)
}

fn collect_lits(toks: &[tansnow::token::Tok]) -> Vec<String> {
    let mut out = vec![];
    for t in toks {
        if let tansnow::token::Tok::Str(parts) = t {
            for p in parts {
                if let tansnow::token::StrPart::Lit(s) = p {
                    out.push(s.clone());
                }
            }
        }
    }
    out
}

/// D002 双语对仗全量自证（审查修复批扩面——test262/JSONTestSuite 一致性纪律：
/// 可执行规范须全量自证，不靠抽样）：白名单 117 题逐题取左中文/右英文两形态，
/// 树/VM 双后端实跑，输出逐字一致且各合意向。曾仅硬编码 19 题——其余 92 题右栏
/// 无永久围栏，关键字/内置名/批注破格漏网（Q002/Q031/S09/X04 实锤）。今扩至全量：
/// run_both+combined 容错（错误题诊断行同裁）、双栏沙箱（含右栏 backtick 形）、
/// env/perm 夹具、RNG_LOCK 与 tiku_stage1 串行（Q084 全局种子＋共享 tiku 沙箱）。
/// 围栏：TL12
#[test]
fn english_twin() {
    let _rng = common::rng_guard();
    common::env_fixtures();
    common::perm_fixtures("tiku_en");
    let io_names = [
        "梦.txt", "梦.bin", "梦2.bin", "梦3.bin", "梦4.bin", "梦e.txt", "梦6.txt", "梦6ro.txt",
        "梦6目", "梦10甲.txt", "梦10乙.txt", "梦10目", "梦10目/丙.txt", "梦11目", "梦11目/乙.txt",
        "梦11目/甲.txt", "梦11目/子", "梦13.txt",
    ];
    let cases = extract_cases();
    let mut ran = 0;
    for c in &cases {
        if !WHITELIST.contains(&c.id.as_str()) {
            continue;
        }
        // 双栏原文取左右两形态（M6 修复：此前对 c.program 取右栏——其已是左栏，
        // right_col 无双空格栏界兜底整行返回 ⇒ right==left 恒真，对拍形同虚设）
        let left: Vec<String> = c
            .program_raw
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect();
        let right: Vec<String> = c
            .program_raw
            .lines()
            .map(right_col)
            .filter(|l| !l.trim().is_empty())
            .collect();
        // D339 顺带清偿：与 tiku_stage1 并行时共用套件 "tiku" 会让 E10/E11/E13 的
        // 建目录/删目录互踩（mkdir 撞已存在目录→「建目录失败」）。英文形态独立套件，
        // 沿用 U 章 tiku_u_en 惯例；左/右栏仍同套件（顺序执行、写读同径自洽）。
        let left = common::sandbox_io(&left.join("\n"), "tiku_en", &io_names);
        let right = common::sandbox_io(&right.join("\n"), "tiku_en", &io_names);
        // D216：字面量对仗先于运行——栏义分裂不必等到输出分叉才现形
        assert_eq!(
            literals(&left),
            literals(&right),
            "{} 双语字面量不对仗（Q057 类）\n中文：{}\n英文：{}",
            c.id,
            left,
            right
        );
        let (lt, lv) = run_both(&left, &c.id);
        let (rt, rv) = run_both(&right, &c.id);
        assert_eq!(
            combined(&lt),
            combined(&rt),
            "{} 双胞胎输出不一致\n中文：{}\n英文：{}",
            c.id,
            left,
            right
        );
        // D290：英文栏 VM 面——曾 `_lv/_rv` 丢弃，只比较两栏树结果（英文 VM
        // 全无围栏）；此处补树/VM 双后端一致性（与 tiku_stage1 中文栏同律）
        assert!(
            same_run(&lt, &lv),
            "{} 英文栏树/VM 不一致\n树：{:?}\nVM：{:?}",
            c.id,
            lt,
            lv
        );
        assert!(
            same_run(&lv, &rv),
            "{} 英文栏 VM 双跑不一致\n左：{:?}\n右：{:?}",
            c.id,
            lv,
            rv
        );
        assert!(
            same_run(&lt, &expect_run(&c.expected)),
            "{} 左列与意向不符\n实得：{:?}\n意向：{:?}",
            c.id,
            lt,
            expect_run(&c.expected)
        );
        ran += 1;
    }
    assert_eq!(ran, WHITELIST.len(), "白名单全量双语对仗须逐题执行");
}

/// M1+M2 尸检：新法律的行为围栏
#[test]
fn m1m2_guards() {
    // D053：裸 结果 → 语法错误并教学
    let l = lexer::lex("函数 f() {\n结果\n}").unwrap();
    let e = parser::parse(&l.toks, &l.lines, &l.cols).unwrap_err();
    assert!(e.msg.contains("结果 空"), "实际：{}", e.msg);
    // D036：循环变量出体即不可见
    let l2 = lexer::lex("循环 i 从 1 到 3 { }\n文本：i").unwrap();
    let st = parser::parse(&l2.toks, &l2.lines, &l2.cols).unwrap();
    let mut it = Interp::new();
    let err = it.run(&st).unwrap_err();
    assert!(err.msg.contains("未定义的变量：i"), "实际：{}", err.msg);
    // D010：同层重名报错、内层遮蔽合法
    let l3 = lexer::lex("名 x = 1\n名 x = 2").unwrap();
    let st3 = parser::parse(&l3.toks, &l3.lines, &l3.cols).unwrap();
    let mut it3 = Interp::new();
    assert!(it3.run(&st3).is_err());
    let (out, _) = run_src("名 x = 1\n如果 真 { 名 x = 2 文本：x }\n文本：x");
    assert_eq!(out, vec!["2", "1"]);
    // 用户函数可遮蔽内置（作用域优先于内置）
    let (out2, _) = run_src("函数 长度(a) { 结果 【我占了长度】 }\n文本：长度(【x】)");
    assert_eq!(out2, vec!["我占了长度"]);
}

#[test]
fn audit_edges() {
    // 槽转义：字面花括号（D026）
    assert_eq!(run_src("文本：【\\{名字\\}】").0, vec!["{名字}"]);
    // 槽内嵌壳（D026：槽内表达式可含壳）
    assert_eq!(run_src("文本：【外{长度(【你好】)}内】").0, vec!["外2内"]);
    // 数字分隔符（D027）
    assert_eq!(run_src("文本：1_000_000").0, vec!["1000000"]);
    // 续行：行尾运算符（D018 ASI）
    assert_eq!(run_src("文本：1 +\n2").0, vec!["3"]);
    // 浮点字面量溢出 → 词法错误（D042，Rust 对 1e999 返回 Ok(inf) 须显式拦截）
    assert!(lexer::lex("文本：1e999").is_err());
    // 且 的操作数严格布尔（D025）
    let lexed = lexer::lex("文本：1 且 真").unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let mut it = Interp::new();
    let e = it.run(&stmts).unwrap_err();
    assert!(e.msg.contains("真假值"), "实际：{}", e.msg);
    // D041：表达式中的裸 = → 教学式报错
    let l2 = lexer::lex("文本：x = 5").unwrap();
    let e2 = parser::parse(&l2.toks, &l2.lines, &l2.cols).unwrap_err();
    assert!(e2.msg.contains("=="), "实际：{}", e2.msg);
    // 全角拉丁字母标识符 → 警告（D031）
    let (_, w) = run_src("名 ＡＢＣ = 1\n文本：ＡＢＣ");
    assert!(!w.is_empty(), "应有全角字母警告");
}

/// 2026-10-25 审计修复的机器裁决（D025 深比较落实 / D003 …… 折叠 / 含 与 == 同源）
#[test]
fn audit_fixes() {
    // D025：容器 == 深比较；字典相等与插入序无关（双后端一致）
    let src = "名 a = [1, [2, {【k】: 3}]]\n名 b = [1, [2, {【k】: 3}]]\n名 d1 = {【a】: 1, 【b】: 2}\n名 d2 = {【b】: 2, 【a】: 1}\n文本：a == b\n文本：a != b\n文本：a == [1, [2, {【k】: 4}]]\n文本：d1 == d2";
    let (t, v) = run_both(src, "深比较");
    assert_eq!(combined(&t), "true\nfalse\nfalse\ntrue");
    assert_eq!(combined(&t), combined(&v), "双后端深比较不一致");
    // 别名即相等；互为别名的循环结构比较必须终止且判等（护栏测试）
    let src2 = "名 a = []\n追加(a, a)\n名 b = []\n追加(b, b)\n文本：a == a\n文本：a == b";
    let (t2, v2) = run_both(src2, "循环结构");
    assert_eq!(combined(&t2), "true\ntrue");
    assert_eq!(combined(&t2), combined(&v2), "双后端循环结构比较不一致");
    // 1 == 1.0（D025 附则）；跨类型恒不等；整数对浮点按精确值比较
    assert_eq!(run_src("文本：1 == 1.0").0, vec!["true"]);
    assert_eq!(run_src("文本：【a】 == 1").0, vec!["false"]);
    assert_eq!(
        run_src("文本：2 ^ 1000 == 1.0715086071862673e301").0,
        vec!["true"]
    );
    assert_eq!(
        run_src("文本：123456789012345678901234567890 == 1e29").0,
        vec!["false"]
    );
    // 空 参与比较报错（D037）
    let l = lexer::lex("文本：空 == 空").unwrap();
    let st = parser::parse(&l.toks, &l.lines, &l.cols).unwrap();
    let mut it = Interp::new();
    let e = it.run(&st).unwrap_err();
    assert!(e.msg.contains("空 不能参与比较"), "实际：{}", e.msg);
    // 函数按同一性：f == f → true（此前恒 false，违背 == 自反性）
    assert_eq!(
        run_src("名 f = 函数() { 结果 1 }\n文本：f == f").0,
        vec!["true"]
    );
    // 排序围栏：数组只能判相等
    let l2 = lexer::lex("文本：[1] < [2]").unwrap();
    let st2 = parser::parse(&l2.toks, &l2.lines, &l2.cols).unwrap();
    let mut it2 = Interp::new();
    assert!(it2.run(&st2).unwrap_err().msg.contains("只能判相等"));
    // 含 与 == 同源（单一事实源）：容器深判、1.0 命中 1
    assert_eq!(run_src("文本：含([[1], 2], [1])").0, vec!["true"]);
    assert_eq!(run_src("文本：含([1, 2], 1.0)").0, vec!["true"]);
    assert_eq!(run_src("文本：含([1, 2], 3)").0, vec!["false"]);
    // D003：……（两个 U+2026）折叠为一个乘方符；半角 ^ 不受影响
    assert_eq!(run_src("文本：2……3").0, vec!["8"]);
    assert_eq!(run_src("文本：2 ^ 3").0, vec!["8"]);
    assert_eq!(run_src("文本：-2……2").0, vec!["-4"]);
}

/// D327：题集两处可机器裁决缺口的围栏——Q003 梦码输入侧写回 `1e6`（打印仍全写），
/// 以及范围循环空区间律（起 > 止 零轮、起 = 止 恰一轮，端点各求值一次）。
#[test]
fn d327_range_empty_and_q003_sci() {
    let cases = extract_cases();
    let q003 = cases
        .iter()
        .find(|c| c.id == "Q003")
        .expect("题集应含 Q003");
    assert!(
        q003.program.contains("1e6"),
        "Q003 梦码应保留科学计数法输入侧（D327）——实得：{}",
        q003.program
    );
    let (t0, v0) = run_both(&q003.program, "D327 Q003 1e6");
    assert_eq!(combined(&t0), "42\n-7\n3.14\n1000000");
    assert_eq!(combined(&t0), combined(&v0), "Q003 双后端不一致");

    let src = "名 a = 5\n名 b = 1\n名 n = 0\n循环 i 从 a 到 b { n += 1 }\n文本：n\n循环 i 从 3 到 3 { n += 1 }\n文本：n\n名 c = 0\n函数 端点(x) {\n  c += 1\n  结果 x\n}\n循环 i 从 端点(5) 到 端点(1) { n += 100 }\n循环 i 从 端点(3) 到 端点(3) { n += 1 }\n文本：c\n文本：n";
    let (t1, v1) = run_both(src, "D327 范围空区间");
    assert_eq!(combined(&t1), "0\n1\n4\n2");
    assert_eq!(combined(&t1), combined(&v1), "范围空区间双后端不一致");
}

#[test]
fn v3_guards() {
    // D043 别名试金石：原地拼接绝不波及别名（提取式装载的唯一性门）；自拼走复制
    let alias = "名 s = 【abc】\n名 t = s\ns = s + 【def】\n文本：s\n文本：t\n名 u = 【x】\nu = u + u\n文本：u";
    let (t, v) = run_both(alias, "别名试金石");
    assert_eq!(combined(&t), "abcdef\nabc\nxx");
    assert_eq!(combined(&t), combined(&v), "双后端别名语义不一致");
    // 拼接循环长度恒等（Y04 语义锚）
    let y04 = "名 s = 【】\n名 块 = 【十十十十十十十十十十】\n循环 i 从 1 到 1000 {\n  s = s + 块\n}\n文本：长度(s)";
    let (t2, v2) = run_both(y04, "拼接循环");
    assert_eq!(combined(&t2), "10000");
    assert_eq!(combined(&t2), combined(&v2));
    // LoopStep 边界：空区间零迭代、continue/break 语义不变（Q024 经超指令）
    let ls = "名 c = 0\n循环 i 从 5 到 3 { c += 1 }\n文本：c\n循环 i 从 1 到 6 { 如果 i == 2 { 继续 } 如果 i == 4 { 跳出 } 文本：i }";
    let (t3, v3) = run_both(ls, "循环边界");
    assert_eq!(combined(&t3), "0\n1\n3");
    assert_eq!(combined(&t3), combined(&v3));
    // FuseBin 数值复合赋值经超指令（i64 快路径）：7//2=3 → 3*3=9 → 9+1=10
    let num = "名 n = 7\nn //= 2\nn *= 3\nn += 1\n文本：n";
    let (t4, v4) = run_both(num, "复合赋值");
    assert_eq!(combined(&t4), "10");
    assert_eq!(combined(&t4), combined(&v4));
}

/// 2026-10-27 审计修复的机器裁决（五暗伤围栏转正——探针实锤见工作区档案 §审计）
/// P1 顶层 结果 曾 VM 静默退出｜P2 孤儿 跳出 曾编译期 panic｜P3 浮点循环界曾先跑
/// 一轮 body｜P4 内置遮蔽曾只在树后端生效｜P5 seed/random 越界 BIG 曾静默回退
#[test]
fn audit2_guards() {
    // P1：顶层 结果——stdout 保留 + 末行错误，双后端逐字（含行号）
    let (t, v) = run_both("文本：1\n结果 5\n文本：2", "顶层结果");
    assert_eq!(combined(&t), "1\n运行时错误：结果 不在函数内（第 2 行）");
    assert_eq!(combined(&t), combined(&v));
    // P2：孤儿 跳出/继续——曾 bytecode unwrap panic（非诊断崩溃）
    for (src, msg) in [("跳出", "跳出 不在循环内"), ("继续", "继续 不在循环内")] {
        let (t, v) = run_both(src, "孤儿跳转");
        assert_eq!(combined(&t), format!("运行时错误：{}（第 1 行）", msg));
        assert_eq!(combined(&t), combined(&v));
    }
    // P3：浮点循环界——无副作用泄漏（不打印 1.5），双后端同 die
    let (t, v) = run_both("循环 i 从 1.5 到 2 {\n  文本：i\n}", "浮点循环界");
    assert_eq!(combined(&t), "运行时错误：循环的起止必须是整数（第 1 行）");
    assert_eq!(combined(&t), combined(&v));
    // P4：用户函数遮蔽内置（定义先于使用）——双后端同值（曾 VM 得 1）
    let (t, v) = run_both(
        "函数 长度(a) {\n  结果 【mine】\n}\n文本：长度(【x】)",
        "内置遮蔽",
    );
    assert_eq!(combined(&t), "mine");
    assert_eq!(combined(&t), combined(&v));
    // P5：seed/random 越界 BIG——曾静默回退 42/0（原生 die）——三后端对齐 die
    let (t, v) = run_both("设种子(2 ^ 70)\n文本：随机(1, 6)", "seed 越界");
    assert_eq!(combined(&t), "运行时错误：设种子 需要整数（第 1 行）");
    assert_eq!(combined(&t), combined(&v));
    // BIG 界内的 seed 行为不变（快路径回归锚：Q084 序列）
    assert_eq!(run_src("设种子(42)\n文本：随机(1, 6)").0, vec!["6"]);
}

/// 2026-10-27 审计二波围栏（双后端）：T1 迭代器跨帧冲突（曾 VM 静默少跑）｜
/// T2 多字符 数值 曾静默取首字符（「72」→1，三端一致违反单字符契约）｜
/// T3 文字比大小码点序（D038：甲 U+7532 > 乙 U+4E59）
#[test]
fn audit3_guards() {
    // T1：两帧迭代器寄存器同号（8）——曾 VM 外层被内层覆写、静默只跑一轮
    let (t, v) = run_both(
        "函数 内() {\n  文本：【垫】\n  循环 y 于 [7, 8, 9] {\n    文本：y\n  }\n}\n循环 x 于 [1, 2, 3] {\n  内()\n  文本：x\n}",
        "迭代器跨帧",
    );
    assert_eq!(
        combined(&t),
        "垫\n7\n8\n9\n1\n垫\n7\n8\n9\n2\n垫\n7\n8\n9\n3"
    );
    assert_eq!(combined(&t), combined(&v));
    // T1 加强：外层迭代不因内层而乱序/缺失
    let (t2, v2) = run_both(
        "函数 内() {\n  文本：【垫】\n  循环 y 于 [9] {\n    文本：y\n  }\n}\n循环 x 于 [1, 2] {\n  内()\n  文本：x\n}",
        "迭代器跨帧二",
    );
    assert_eq!(combined(&t2), "垫\n9\n1\n垫\n9\n2");
    assert_eq!(combined(&t2), combined(&v2));
    // T2：数值 单字符契约（曾「12」→1）
    assert_eq!(run_src("文本：数值(【7】)").0, vec!["7"]);
    let (t3, v3) = run_both("文本：数值(【72】)", "数值多字符");
    assert_eq!(
        combined(&t3),
        "运行时错误：数值 需要单个数字字符（第 1 行）"
    );
    assert_eq!(combined(&t3), combined(&v3));
    // T3：文字比大小（码点序；前缀短者小——Rust String::cmp 同为字节序）
    let (t4, v4) = run_both(
        "文本：【乙】 > 【甲】\n文本：【甲】 < 【乙】\n文本：【甲】 > 【甲】\n文本：【乙】 < 【乙】\n文本：【ab】 < 【b】\n文本：【b】 > 【ab】",
        "文字比大小",
    );
    assert_eq!(combined(&t4), "false\nfalse\nfalse\nfalse\ntrue\ntrue");
    assert_eq!(combined(&t4), combined(&v4));
}

/// M9b 字符串家族 die 族：树/VM 诊断同文（原生侧由 phase4_native::m9b_strings_green
/// native_diag 同键裁决——三端同文闭环）。边界语义（空子串/空段/不重叠）已由章 S
/// 题面钉死，此处只锁显式诊断不静默。
#[test]
fn m9b_guards() {
    for (src, needle) in [
        ("文本：切分(【a,b】, 【】)", "切分 的分隔符不能为空"),
        ("文本：替换(【abc】, 【】, 【x】)", "替换 的旧串不能为空"),
        ("文本：查找(1, 【a】)", "查找的第一参数需要是文字，得到 数"),
        ("文本：切分(【a】, 1)", "切分的第二参数需要是文字，得到 数"),
        (
            "文本：替换(【a】, 【b】)",
            "替换 需要 3 个参数：替换(串, 旧, 新)",
        ),
        ("文本：去空白(1)", "去空白 的参数需要是文字，得到 数"),
        ("文本：大写(【a】, 【b】)", "大写 需要 1 个参数"),
        (
            "文本：结尾是(【a】)",
            "结尾是 需要 2 个参数：结尾是(串, 后缀)",
        ),
        // M9b-2 文转数语法族（三端同文；浮点缓付 die 仅原生——native_diag 钉）
        ("文本：文转数(【】)", "文转数 需要合法的数"),
        ("文本：文转数(【abc】)", "文转数 需要合法的数"),
        ("文本：文转数(【+】)", "文转数 需要合法的数"),
        ("文本：文转数(【5.】)", "文转数 需要合法的数"),
        ("文本：文转数(【.5】)", "文转数 需要合法的数"),
        ("文本：文转数(【1e】)", "文转数 需要合法的数"),
        ("文本：文转数(【1 2】)", "文转数 需要合法的数"),
        ("文本：文转数(【１２】)", "文转数 需要合法的数"),
        ("文本：文转数(1)", "文转数 的参数需要是文字，得到 数"),
        ("文本：文转数(【1.5x】)", "文转数 需要合法的数"),
    ] {
        let (t, v) = run_both(src, "m9b");
        assert!(
            t.1.as_ref().is_some_and(|e| e.contains(needle)),
            "树诊断应含「{}」：{:?}",
            needle,
            t.1
        );
        assert!(
            v.1.as_ref().is_some_and(|e| e.contains(needle)),
            "VM 诊断应含「{}」：{:?}",
            needle,
            v.1
        );
    }
}

/// M9b-2 文转数·浮点族（S11/S13）树/VM == 意向——原生 M9b-3（正确舍入十进制→
/// 二进制）落地后并入白名单，本测试届时可退役。die 族另见 m9b_guards 扩展。
#[test]
fn m9b2_float_specs() {
    let cases = extract_cases();
    let mut ran = 0;
    for c in &cases {
        if c.id != "S11" && c.id != "S13" {
            continue;
        }
        let src = c
            .program
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let (t, v) = run_both(&src, &c.id);
        assert!(same_run(&t, &v), "{} 双后端：{:?} vs {:?}", c.id, t, v);
        assert!(
            same_run(&t, &expect_run(&c.expected)),
            "{} 意向：实得 {:?}，意向 {:?}",
            c.id,
            t,
            expect_run(&c.expected)
        );
        ran += 1;
    }
    assert_eq!(ran, 2, "S11/S13 应各提取一题");
}

/// S5-1 前置债三件 die 族（位运算/字节 IO/字符）：树/VM 诊断同文——原生侧由
/// phase4_native::s5_1_prereq_green 的 native_diag 同键裁决（三端同文闭环）。
/// 末尾附边界快路径回归锚（MIN 左移不误伤、-1>>63 带号）。
#[test]
fn s5_1_guards() {
    for (src, needle) in [
        // —— 位运算：argc/类型/域 ——
        ("文本：位与(1)", "位与 需要 2 个参数：位与(数, 数)"),
        ("文本：位与(1.5, 1)", "位与 的参数需要整数"),
        ("文本：位与(【a】, 1)", "位与 的参数需要整数"),
        ("文本：位与(2 ^ 100, 1)", "位与 的参数需要 64 位内的整数"),
        ("文本：位或(1, 2, 3)", "位或 需要 2 个参数：位或(数, 数)"),
        ("文本：位异或(1.5, 1)", "位异或 的参数需要整数"),
        ("文本：位反(1, 2)", "位反 需要 1 个参数"),
        ("文本：位反(2 ^ 100)", "位反 的参数需要 64 位内的整数"),
        // —— 位移：位数域与左移溢出（显式不静默丢位）——
        ("文本：左移(1, -1)", "左移 的位数需要 0..63 的整数"),
        ("文本：左移(1, 64)", "左移 的位数需要 0..63 的整数"),
        ("文本：左移(1, 2 ^ 100)", "左移 的参数需要 64 位内的整数"),
        ("文本：左移(1, 63)", "左移 超出 64 位范围"),
        ("文本：左移(2 ^ 62, 1)", "左移 超出 64 位范围"),
        ("文本：左移(-4611686018427387905, 1)", "左移 超出 64 位范围"),
        ("文本：右移(1, -1)", "右移 的位数需要 0..63 的整数"),
        ("文本：右移(1, 2 ^ 100)", "右移 的参数需要 64 位内的整数"),
        // —— 字节 IO ——
        (
            "文本：写字节(【a】)",
            "写字节 需要 2 个参数：写字节(名, 字节组)",
        ),
        (
            "文本：写字节(1, 列())",
            "写字节 的文件名需要是文字，得到 数",
        ),
        ("文本：写字节(【a】, 1)", "写字节 的内容需要是数组，得到 数"),
        (
            "文本：写字节(【a】, 列(1, 256))",
            "写字节 的字节需要 0..255 的整数",
        ),
        (
            "文本：写字节(【a】, 列(-1))",
            "写字节 的字节需要 0..255 的整数",
        ),
        (
            "文本：写字节(【a】, 列(1.5))",
            "写字节 的字节需要 0..255 的整数",
        ),
        ("文本：读字节(1, 2)", "读字节 需要 1 个参数"),
        ("文本：读字节(1)", "读字节 的文件名需要是文字，得到 数"),
        // —— 字符：码点域 ——
        ("文本：字符(1, 2)", "字符 需要 1 个参数"),
        ("文本：字符(1.5)", "字符 的参数需要整数"),
        ("文本：字符(2 ^ 100)", "字符 的码点需要 64 位内的整数"),
        ("文本：字符(-1)", "字符 的码点超出 Unicode 范围"),
        ("文本：字符(1114112)", "字符 的码点超出 Unicode 范围"),
        ("文本：字符(55296)", "字符 的码点超出 Unicode 范围"),
        ("文本：字符(57343)", "字符 的码点超出 Unicode 范围"),
    ] {
        let (t, v) = run_both(src, "s5_1");
        assert!(
            t.1.as_ref().is_some_and(|e| e.contains(needle)),
            "树诊断应含「{}」：{:?}",
            needle,
            t.1
        );
        assert!(
            v.1.as_ref().is_some_and(|e| e.contains(needle)),
            "VM 诊断应含「{}」：{:?}",
            needle,
            v.1
        );
    }
    // 边界快路径回归锚（不误伤）：MIN 恰达界、全一带号右移、域内乘方（BigInt
    // 表征）经收窄放行——值等价契约（rt_big_to_i64 / to_i64 同判）
    assert_eq!(
        run_src("文本：左移(-4611686018427387904, 1)").0,
        vec!["-9223372036854775808"]
    );
    assert_eq!(run_src("文本：右移(-1, 63)").0, vec!["-1"]);
    assert_eq!(run_src("文本：位与(2 ^ 62, 1)").0, vec!["0"]);
    assert_eq!(
        run_src("文本：位或(2 ^ 40, 位异或(2 ^ 20, 1))").0,
        vec!["1099512676353"]
    );
    // BIG 收窄放行（值等价契约）：文转数 组合面（原生侧 BIG 恒形经收窄——同值同判）
    assert_eq!(run_src("文本：位与(文转数(【12】), 10)").0, vec!["8"]);
    assert_eq!(
        run_src("文本：右移(文转数(【-4294967296】), 8)").0,
        vec!["-16777216"]
    );
}

/// 严查收窄围栏（2026-10-28 P1）：BIG 值喂原 TAG_INT-only 消费点（下标/段/设种子/
/// 随机/写字节元素）——值等价放行后的三端一致面（原生侧由
/// phase4_native::big_narrow_enrolled 同键裁决）。两条可达通道：文转数 BIG 恒形
/// （M9b-2）与整除/取余未归一表征（Int(BigInt)——树/VM 同形）。
#[test]
fn big_narrow_guards() {
    // —— 接受面：双后端一致＋期望值 ——
    let (t, v) = run_both(
        "名 a = 列(10, 20, 30)\n文本：a【文转数(【1】)】\n文本：a【7 // (2 ^ 70)】\n文本：段(【你好世界】, 文转数(【1】), 文转数(【2】))",
        "BIG收窄接受",
    );
    assert_eq!(combined(&t), "20\n10\n好世");
    assert_eq!(combined(&t), combined(&v));
    // 设种子/随机：BIG 界内种子＋BIG 上下界（Q084 锚——种子 42 首掷 6）
    let (t2, v2) = run_both(
        "设种子(文转数(【42】))\n文本：随机(文转数(【1】), 文转数(【6】))",
        "BIG种子随机",
    );
    assert_eq!(combined(&t2), "6");
    assert_eq!(combined(&t2), combined(&v2));
    // 写字节值判（D059 勘误）：循环累加（树端 Int(BigInt) 表征）＋整除零＋文转数
    // ——曾「7 % 7 在树/VM 为 Int(0) 而 die、原生 TAG_INT 而受」的表征分裂闭合
    let src_wb = "名 b = 列()\n名 s = 0\n循环 i 从 65 到 65 {\n  s += i\n  追加(b, s)\n}\n追加(b, 7 % 7)\n追加(b, 文转数(【65】))\n写字节(【build/bn1.bin】, b)\n名 r = 读字节(【build/bn1.bin】)\n文本：长度(r)\n文本：r【0】 + r【1】 + r【2】";
    let (t3, v3) = run_both(src_wb, "写字节值判");
    assert_eq!(combined(&t3), "3\n130");
    assert_eq!(combined(&t3), combined(&v3));
    // —— die 面：BIG 收不得 → 原值诊断（D326；不再 unwrap_or i64::MAX）等 ——
    let (t4, v4) = run_both("名 a = 列(10)\n文本：a【2 ^ 100】", "BIG下标越界");
    assert_eq!(
        combined(&t4),
        "运行时错误：数组下标越界：1267650600228229401496703205376（长度 1）（第 2 行）"
    );
    assert_eq!(combined(&t4), combined(&v4));
    let (t5, v5) = run_both("文本：段(【你好世界】, 2 ^ 100, 2 ^ 100)", "段越界BIG");
    assert_eq!(combined(&t5), "运行时错误：段的起止过大（第 1 行）");
    assert_eq!(combined(&t5), combined(&v5));
    let (t6, v6) = run_both("写字节(【build/bn1.bin】, 列(2 ^ 100))", "写字节BIG越界");
    assert_eq!(
        combined(&t6),
        "运行时错误：写字节 的字节需要 0..255 的整数（第 1 行）"
    );
    assert_eq!(combined(&t6), combined(&v6));
    // 设种子 u64 域：2^63 恰受（序列两后端必同）、2^64 恰 die——s5_1_guards 的
    // 2^70 die 之外的新界锚
    let (t7, v7) = run_both("设种子(2 ^ 64)", "种子2^64die");
    assert!(t7.1.as_ref().unwrap().contains("设种子 需要整数"));
    assert_eq!(combined(&t7), combined(&v7));
    let (t8, v8) = run_both("设种子(2 ^ 63)\n文本：随机(1, 6)", "种子2^63受");
    assert_eq!(combined(&t8), combined(&v8));
}

/// 异号 BIG×BIG 序比较围栏（S6 前置债 A 排障转正——rt_big_cmp 异号分支极性反曾致
/// BIG199 >= 负BIG 误判假；VM 侧本就正确，本围栏锁死树/VM 一致＋题面语义，原生侧由
/// phase4_native::big_cross_sign_enrolled 同案裁决）。覆盖：正 vs 负（Gt/Ge/Lt/Le）、
/// 文转数 BIG 与字面 BIG 混用、且/或复合判定（fits-i64 同形——cgen.tsnow 自举路径）。
#[test]
fn big_cross_sign_guards() {
    let (t, v) = run_both(
        "名 n = 文转数(【199】)\n名 b = -9223372036854775808\n文本：n > b\n文本：n >= b\n文本：n < b\n文本：n <= b\n文本：b < n\n文本：b <= n\n文本：b > n\n文本：b >= n\n如果 n >= -9223372036854775808 且 n <= 9223372036854775807 {\n  文本：【fits】\n} 否则 {\n  文本：【NOT-fits】\n}",
        "异号序比较",
    );
    assert_eq!(
        combined(&t),
        "true\ntrue\nfalse\nfalse\ntrue\ntrue\nfalse\nfalse\nfits"
    );
    assert_eq!(combined(&t), combined(&v));
    // 字面 BIG 与负字面（不经 文转数）：同样异号序
    let (t2, v2) = run_both(
        "文本：2 ^ 100 > -9223372036854775808\n文本：-9223372036854775808 < 2 ^ 100\n文本：2 ^ 100 >= 0 - 2 ^ 63",
        "异号字面序",
    );
    assert_eq!(combined(&t2), "true\ntrue\ntrue");
    assert_eq!(combined(&t2), combined(&v2));
}

/// 严查三端同文围栏（2026-10-28 P2）：运算符/条件/重定义/调用/且或 的诊断文案
/// 树 == VM 逐字（原生侧由 phase4_native::msg_align_enrolled 同键裁决——曾九族
/// 静态短文案与 VM 动态文案不同文）。且/或右操作数补严（D025）：「真 且 1」曾
/// VM/原生得 1、树 die——现三端同 die；短路序不变（左值短路照旧跳过右值）。
#[test]
fn msg_align_guards() {
    for (src, needle) in [
        (
            "文本：真 且 1",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        (
            "文本：1 且 真",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        (
            "文本：假 或 1",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        // 注：「真 或 1」是合法短路（右值不求值、得 true）——右值闸只在右值
        // 被评估时触发；短路保持由本表末的 吵() 用例钉死
        (
            "如果 1 { }",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        (
            "当 1 { }",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        ("文本：-【a】", "负号只能用于数，得到 文字"),
        ("文本：非 1", "非 只能用于真假值，得到 数"),
        ("文本：1 - 【a】", "- 只能用于数（数 与 文字）"),
        ("文本：【a】 * 2", "* 只能用于数（文字 与 数）"),
        ("文本：【a】 / 2", "除法只能用于数（文字 与 数）"),
        ("文本：【a】 // 2", "整除/取余只能用于数（文字 与 数）"),
        ("文本：【a】 % 2", "整除/取余只能用于数（文字 与 数）"),
        ("文本：【a】 ^ 2", "^ 只能用于数（文字 与 数）"),
        (
            "文本：【a】 + 1",
            "+ 不能连接 文字 与 数——文字混排请用模板槽",
        ),
        ("文本：1 < 【a】", "数 与 文字 不能比大小"),
        ("名 x = 1\n名 x = 2", "x 已定义，改值请写 x = …"),
        ("名 a = 列(1)\n文本：a()", "只能调用函数，得到 数组"),
        ("名 d = {}\n文本：d()", "只能调用函数，得到 字典"),
    ] {
        let (t, v) = run_both(src, "msg_align");
        assert!(
            t.1.as_ref().is_some_and(|e| e.contains(needle)),
            "树诊断应含「{}」：{:?}",
            needle,
            t.1
        );
        assert_eq!(combined(&t), combined(&v), "双后端不一致：{}", src);
    }
    // 短路保持（Q016 语义不变）：左假/左真短路——右值（吵）不评估
    let (t9, v9) = run_both(
        "函数 吵(x) {\n  文本：【吵】\n  结果 x\n}\n文本：假 且 吵(真)\n文本：真 或 吵(真)",
        "短路保持",
    );
    assert_eq!(combined(&t9), "false\ntrue");
    assert_eq!(combined(&t9), combined(&v9));
}

/// D042 勘误批（2026-10-31 裁定 ㊀「实现回归意向」）：// 浮点溢出与 / 同判 die——
/// 语言恒无 inf/NaN（D042 铁文「语言中不存在 NaN/Infinity 值」自此全臂成立）。
/// 外部先例：PostgreSQL check_float8_val 对算出的 inf/NaN 一律报溢出——理由
/// 「+Inf 也可能是静默溢出而非合法赋值」；其 gamma() 的「有的路径返 Infinity、
/// 有的报错」不一致正是被当疵点对待的同类。%inf→NaN 通道随最后一个 inf 源
/// （// 浮点溢出）封堵而不可达——原生侧 m9_fmod_enrolled 四案同步翻转。
#[test]
fn d042_float_overflow_guards() {
    for (src, needle) in [
        ("文本：1e308 // 1e-308", "浮点结果溢出"),
        ("文本：-1e308 // 1e-308", "浮点结果溢出"),
        ("文本：3.0 % (1e308 // 1e-308)", "浮点结果溢出"),
        ("文本：(1e308 // 1e-308) % 7", "浮点结果溢出"),
        // 兄弟哨不变锚：/ 的溢出 die 是既有行为（M2 起），// 与之同判即本勘误
        ("文本：1e308 / 1e-308", "浮点结果溢出"),
    ] {
        let (t, v) = run_both(src, "d042");
        assert!(
            t.1.as_ref().is_some_and(|e| e.contains(needle)),
            "树诊断应含「{}」：{:?}",
            needle,
            t.1
        );
        assert_eq!(combined(&t), combined(&v), "双后端不一致：{}", src);
    }
    // 边界锚：界内 // 与 % 行为逐字不变（Guido 语义 D028 不受本勘误影响）
    let (t2, v2) = run_both(
        "文本：7.5 // 2.0\n文本：-7.5 // 2.0\n文本：7.5 % 2.0\n文本：-7.5 % 2.0\n文本：1e308 // 1e308\n文本：1e300 / 1e300",
        "d042 边界",
    );
    assert_eq!(combined(&t2), "3\n-4\n1.5\n0.5\n1\n1");
    assert_eq!(combined(&t2), combined(&v2));
}

/// 0.x 台账清偿围栏（2026-11-01，§八.2）：①随机范围回绕——曾两链异途（VM 溢出
/// panic／原生 div 0 SIGFPE），显式 die「随机的范围过大」同文，域＝range ≤
/// i64::MAX；②前向引用的同名内置遮蔽——预扫顶层定义集：集内名字调用位运行期
/// 解析（用户定义胜内置），顶层先用后定义 → die「未定义的变量」（原生/真机层
/// 见 phase4_native/phase4_real ledger_repay）
#[test]
fn ledger_repay_guards() {
    // —— 债一：随机 span 溢出（两条 OF 路同文 die）——
    for src in [
        "文本：随机(-1, 9223372036854775807)", // span=i64::MAX：+1 溢出
        "文本：随机(-9223372036854775808, 9223372036854775807)", // hi-lo 不入 i64
        "文本：随机(0, 9223372036854775807)",  // 0 基同判
    ] {
        let (tr, vr) = run_both(src, "随机域");
        assert!(
            tr.1.as_deref().unwrap_or("").contains("随机的范围过大"),
            "树 {src}: {:?}",
            tr.1
        );
        assert!(
            vr.1.as_deref().unwrap_or("").contains("随机的范围过大"),
            "VM {src}: {:?}",
            vr.1
        );
    }
    // 域界内活案：range 恰 MAX（span=MAX-1）＋负域小 range——双后端一致且为真
    let (tr, vr) = run_both(
        "设种子(42)
文本：随机(0, 9223372036854775806) >= 0",
        "随机界",
    );
    assert!(tr.1.is_none() && vr.1.is_none(), "{:?} {:?}", tr.1, vr.1);
    assert_eq!(combined(&tr), combined(&vr));
    assert!(combined(&tr).ends_with("true"));
    let (tr, vr) = run_both(
        "设种子(42)
文本：随机(-9223372036854775808, -9223372036854775803) <= -9223372036854775803",
        "随机负域",
    );
    assert!(tr.1.is_none() && vr.1.is_none(), "{:?} {:?}", tr.1, vr.1);
    assert_eq!(combined(&tr), combined(&vr));
    assert!(combined(&tr).ends_with("true"));
    // —— 债二 p4：函数体内前向调用同名后定义函数——用户函数胜内置（曾 3 树 999 分叉）——
    let p4 = "函数 f(a) { 结果 长度(a) }
函数 长度(x) { 结果 999 }
文本：f([1,2,3])";
    let (tr, vr) = run_both(p4, "p4");
    assert!(tr.1.is_none() && vr.1.is_none(), "{:?} {:?}", tr.1, vr.1);
    assert_eq!(combined(&tr), "999");
    assert_eq!(combined(&vr), "999");
    // p3：顶层先用后定义——die 未定义的变量（曾走内置）
    let p3 = "文本：长度([1,2])
函数 长度(x) { 结果 0 }";
    let (tr, vr) = run_both(p3, "p3");
    assert!(
        tr.1.as_deref().unwrap_or("").contains("未定义的变量：长度"),
        "树 {:?}",
        tr.1
    );
    assert!(
        vr.1.as_deref().unwrap_or("").contains("未定义的变量：长度"),
        "VM {:?}",
        vr.1
    );
    // 回归：定义即夺名（先定义后用——LoadGlobal 照旧，内置不短路）
    let (tr, vr) = run_both(
        "名 长度 = 1
文本：长度",
        "夺名",
    );
    assert_eq!(combined(&tr), "1");
    assert_eq!(combined(&vr), "1");
    let (tr, vr) = run_both("文本：长度([1,2])", "纯内置");
    assert_eq!(combined(&tr), "2");
    assert_eq!(combined(&vr), "2");
    let (tr, vr) = run_both(
        "函数 f(a) { 结果 长度(a) }
文本：f([1,2])",
        "内置体内",
    );
    assert_eq!(combined(&tr), "2");
    assert_eq!(combined(&vr), "2");
}

/// D108 排序围栏：argc/类型/混型/同型不可序 die 族（与运算符比较同文）＋原地别名
/// ＋返回 空。键函数形随 D108b。
#[test]
fn d108_sort_guards() {
    // argc 与第一参数类型（文案与 native 逐字——MSG_ST_ARGC/MSG_ST_A）
    for (src, needle) in [
        ("排序()", "排序 需要 1 个参数：排序(数组)"),
        // D108b：三参拒绝与第二参数类型（键形引入后 2 参合法）
        (
            "排序([1], 排序, 3)",
            "排序 最多 2 个参数：排序(数组) 或 排序(数组, 键函数)",
        ),
        ("排序([1], 2)", "排序的第二参数需要是函数，得到 数"),
        ("排序(1)", "排序的第一参数需要是数组，得到 数"),
        ("排序(【s】)", "排序的第一参数需要是数组，得到 文字"),
        ("排序(真)", "排序的第一参数需要是数组，得到 真假值"),
        ("排序(空)", "排序的第一参数需要是数组，得到 空"),
    ] {
        let (tr, vr) = run_both(src, "排序参数");
        let te = tr.1.expect("树应报错");
        let ve = vr.1.expect("VM 应报错");
        assert!(te.contains(needle), "树 {src}：{te}");
        assert!(ve.contains(needle), "VM {src}：{ve}");
    }
    // 混型/同型不可序：与运算符比较同文（ops::order 单一事实源）
    for (src, needle) in [
        ("排序([1, 【a】])", "数 与 文字 不能比大小"),
        ("排序([[1], [2]])", "数组之间只能判相等"),
        ("排序([{【a】: 1}, {【b】: 2}])", "字典之间只能判相等"),
        ("排序([真, 假])", "真假值只能判相等"),
        ("排序([空, 1])", "空 不能参与比较"),
    ] {
        let (tr, vr) = run_both(src, "排序比较");
        let te = tr.1.expect("树应报错");
        let ve = vr.1.expect("VM 应报错");
        assert!(te.contains(needle), "树 {src}：{te}");
        assert!(ve.contains(needle), "VM {src}：{ve}");
    }
    // 原地＋别名立见（D043）；返回 空；空数组/单元素/已序幂等
    let (tr, vr) = run_both(
        "名 a = [3, 1]
名 b = a
排序(a)
文本：b
文本：排序(a)
名 e = []
排序(e)
文本：e
名 f = [7]
排序(f)
文本：f",
        "排序别名",
    );
    assert!(tr.1.is_none() && vr.1.is_none(), "{:?} {:?}", tr.1, vr.1);
    assert_eq!(combined(&tr), "[1, 3]\n空\n[]\n[7]");
    assert_eq!(combined(&vr), combined(&tr));
}

/// D108b 排序键形围栏（树/VM）：键恰一次、稳定、强异常安全、die 族、内置作键、
/// 键函数内自己的 try 就地接住（不冒泡到排序）。
#[test]
fn d108b_sort_key_guards() {
    // 稳定＋恰一次＋内置作键＋空/单元素
    let (tr, vr) = run_both(
        "名 项 = [[【a】, 2], [【b】, 1], [【c】, 2]]
排序(项, 函数(p) { 结果 p[1] })
文本：项
名 次数 = 0
函数 键(x) { 次数 += 1  结果 x }
名 数 = [3, 1, 2]
排序(数, 键)
文本：数
文本：次数
名 词 = [【abc】, 【a】, 【bb】]
排序(词, 长度)
文本：词
名 裸 = []
排序(裸, 长度)
文本：裸
名 单 = [9]
排序(单, 函数(x) { 结果 x })
文本：单",
        "键形基本",
    );
    assert_eq!(
        combined(&tr),
        "[[\"b\", 1], [\"a\", 2], [\"c\", 2]]\n[1, 2, 3]\n3\n[\"a\", \"bb\", \"abc\"]\n[]\n[9]"
    );
    assert_eq!(combined(&vr), combined(&tr), "键形基本 VM 不一致");

    // 强保证：键求值抛错 / 键混型 die → 数组保持调用前状态
    let (tr, vr) = run_both(
        "名 项 = [3, 1, 2]
尝试 { 排序(项, 函数(x) { 如果 x == 2 { 错：【不许2】 }  结果 x }) } 接住 (e) { 文本：e }
文本：项
名 混 = [3, 1, 【x】]
尝试 { 排序(混, 函数(x) { 结果 x }) } 接住 (e) { 文本：e }
文本：混",
        "强保证",
    );
    assert_eq!(
        combined(&tr),
        "不许2\n[3, 1, 2]\n数 与 文字 不能比大小\n[3, 1, \"x\"]"
    );
    assert_eq!(combined(&vr), combined(&tr), "强保证 VM 不一致");

    // die 族：第二参数非函数／三参／第一参数非数组／键为 空
    for (src, needle) in [
        ("排序([1], 2)", "排序的第二参数需要是函数，得到 数"),
        (
            "排序([1], 排序, 3)",
            "排序 最多 2 个参数：排序(数组) 或 排序(数组, 键函数)",
        ),
        ("排序(1, 长度)", "排序的第一参数需要是数组，得到 数"),
        ("排序([1, 2], 函数(x) { 结果 空 })", "空 不能参与比较"),
    ] {
        let (tr, vr) = run_both(src, "键形诊断");
        let te = tr.1.expect("树应报错");
        let ve = vr.1.expect("VM 应报错");
        assert!(te.contains(needle), "树 {src}：{te}");
        assert!(ve.contains(needle), "VM {src}：{ve}");
    }

    // 键函数内自己的 try 就地接住（错误不冒泡到排序）
    let (tr, vr) = run_both(
        "函数 键(x) { 尝试 { 错：【内】 } 接住 (e) { 结果 0 } }
名 项 = [2, 1]
排序(项, 键)
文本：项",
        "键内接住",
    );
    assert_eq!(combined(&tr), "[2, 1]");
    assert_eq!(combined(&vr), combined(&tr));
}

/// D126-A4：模块语句随机差分（多文件 fuzz——D096–D099 库法面的随机网）。
/// 确定性生成主程序＋伴随文件（v1 内联/v2 命名空间/重复导入/别名/私有名），
/// 经 lex_in 按当前文件目录解析（与 D123 同路），树/VM 双后端逐字。
#[test]
fn d126_fuzz_modules() {
    let mnames = ["模一", "模二", "模三"];
    let fnames = ["函一", "函二"];
    let binds = ["绑甲", "绑乙"];
    for seed in 1..=200u64 {
        let mut g = common::fuzz_gen::Rng(seed.wrapping_mul(7919));
        let dir = std::path::Path::new("build/vm-sandbox/tiku_mu").join(seed.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        // 伴随文件：k 个 名 ＋ j 个 函数（互不重名；可能含 _ 前缀私有）
        let comp_name = format!("伴{}.tsnow", g.below(3));
        let n_vals = 1 + g.below(3) as usize;
        let n_fns = g.below(3) as usize;
        let mut comp = String::new();
        let mut val_names: Vec<(String, i64)> = vec![];
        let mut fn_names: Vec<String> = vec![];
        for i in 0..n_vals {
            let privy = g.chance(25);
            let n = if privy {
                format!("_私{}", i)
            } else {
                format!("{}{}", mnames[i % mnames.len()], i)
            };
            let v: i64 = 1 + g.below(50) as i64;
            comp.push_str(&format!("名 {} = {}\n", n, v));
            if !privy {
                val_names.push((n.clone(), v));
            }
        }
        for i in 0..n_fns {
            let n = format!("{}{}", fnames[i % fnames.len()], i);
            let body_v: i64 = g.below(10) as i64;
            comp.push_str(&format!("函数 {}(甲) {{\n  结果 甲 + {}\n}}\n", n, body_v));
            fn_names.push(n);
        }
        std::fs::write(dir.join(&comp_name), &comp).unwrap();
        // 主程序：导入形态与使用序列
        let v2 = g.chance(50);
        let bind = binds[g.below(binds.len() as u64) as usize].to_string();
        let mut main = String::new();
        if v2 {
            main.push_str(&format!("库 {} = 【{}】\n", bind, comp_name));
            if g.chance(30) {
                // 别名：同路径第二绑（共享实例）
                let b2 = binds[g.below(binds.len() as u64) as usize].to_string();
                main.push_str(&format!("库 {} = 【{}】\n", b2, comp_name));
            }
        } else {
            main.push_str(&format!("库 【{}】\n", comp_name));
            if g.chance(30) {
                main.push_str(&format!("库 【{}】\n", comp_name)); // 去重面
            }
        }
        // 使用序列（v1 直名 / v2 经绑；私有名不使用——语义即不可见）
        let uses = 1 + g.below(4) as usize;
        for _ in 0..uses {
            match g.below(4) {
                0..=1 if !val_names.is_empty() => {
                    let (n, _) = g.pick(&val_names).clone();
                    if v2 {
                        main.push_str(&format!("文本：{}.{}\n", bind, n));
                    } else {
                        main.push_str(&format!("文本：{}\n", n));
                    }
                }
                2 if !fn_names.is_empty() => {
                    let n = g.pick(&fn_names).clone();
                    let arg = g.below(10);
                    if v2 {
                        main.push_str(&format!("文本：{}.{}({})\n", bind, n, arg));
                    } else {
                        main.push_str(&format!("文本：{}({})\n", n, arg));
                    }
                }
                _ => {
                    // 函数赋值到名再调（值面）
                    if !fn_names.is_empty() {
                        let n = g.pick(&fn_names).clone();
                        main.push_str(&format!("名 值名 = {}\n", n));
                        main.push_str("文本：值名(2)\n");
                    }
                }
            }
        }
        // 双后端（lex_in 路径解析；期望一致即绿——差分面是树/VM 一致性，
        // 意向由生成结构天然可推但不硬编码：任何不一致即分歧）
        let main_path = dir.join("主.tsnow");
        std::fs::write(&main_path, &main).unwrap();
        let r = std::panic::catch_unwind(|| {
            let src = std::fs::read_to_string(&main_path).unwrap();
            let lexed = lexer::lex_in(&src, &main_path.to_string_lossy())
                .unwrap_or_else(|d| panic!("{} 词法: {}", seed, d));
            let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
                .unwrap_or_else(|d| panic!("{} 语法: {}", seed, d));
            tansnow::interp::with_big_stack(move || {
                let mut t = Interp::new();
                let terr = t.run(&stmts).err().map(|d| d.to_string());
                let fp = bytecode::compile(&stmts);
                let mut vout = vec![];
                let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
                (t.out, terr, vout, verr)
            })
        });
        let (t, terr, v, verr) = match r {
            Ok(x) => x,
            Err(_) => panic!("seed {} 生成器病或词法病（库法面不应词法 die）", seed),
        };
        let join = |o: &Vec<String>, e: &Option<String>| {
            let mut l = o.clone();
            if let Some(e) = e {
                l.push(e.clone());
            }
            l.join("\n")
        };
        assert_eq!(join(&t, &terr), join(&v, &verr), "seed {} 模块差分", seed);
    }
}

/// D128-C4：模块×闭包组合差分（树/VM 逐字；伴随文件物化＋lex_in 相对解析——
/// D123/D126 同法）。两工厂面：工参（捕获参数——上值链跨模块边界）＋
/// 工库（捕获模块级名——同实例写穿：两闭包共享一库计，读回可见）。
/// 调用序/次数/初值/v1 内联 vs v2 绑名 随机；任何不一致即分歧。
#[test]
fn d128_fuzz_module_closures() {
    let binds = ["绑甲", "绑乙"];
    for seed in 1..=120u64 {
        let mut g = common::fuzz_gen::Rng(seed.wrapping_mul(104729));
        let dir = std::path::Path::new("build/vm-sandbox/tiku_mucl").join(seed.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let base: i64 = g.below(20) as i64;
        let comp = format!(
            "名 库计 = {}\n函数 工参(起) {{\n  结果 函数() {{\n    起 += 1\n    结果 起\n  }}\n}}\n函数 工库() {{\n  结果 函数() {{\n    库计 += 1\n    结果 库计\n  }}\n}}\n",
            base
        );
        std::fs::write(dir.join("伴闭.tsnow"), &comp).unwrap();
        // 主程序：导入形态＋取闭包＋交替调用（状态跨调用存续——差分面）
        let v2 = g.chance(50);
        let bind = binds[g.below(binds.len() as u64) as usize].to_string();
        let mut main = String::new();
        let call = |m: &mut String, expr: &str| {
            m.push_str(&format!("文本：{}\n", expr));
        };
        if v2 {
            main.push_str(&format!("库 {} = 【伴闭.tsnow】\n", bind));
        }
        // 工参两闭包（独立捕获——互不串）
        let s1: i64 = 1 + g.below(50) as i64;
        let s2: i64 = 1 + g.below(50) as i64;
        if v2 {
            main.push_str(&format!("名 闭一 = {}.工参({})\n", bind, s1));
            main.push_str(&format!("名 闭二 = {}.工参({})\n", bind, s2));
        } else {
            main.push_str(&format!("名 闭一 = 工参({})\n", s1));
            main.push_str(&format!("名 闭二 = 工参({})\n", s2));
        }
        let mut e1 = s1;
        let mut e2 = s2;
        for _ in 0..(2 + g.below(3)) {
            if g.chance(50) {
                call(&mut main, "闭一()");
                e1 += 1;
            } else {
                call(&mut main, "闭二()");
                e2 += 1;
            }
        }
        call(&mut main, &format!("闭一() == {}", e1 + 1));
        call(&mut main, &format!("闭二() == {}", e2 + 1));
        // 工库双闭包共享模块级名（同实例写穿）——调用后读回 库计
        if v2 {
            main.push_str(&format!("名 闭三 = {}.工库()\n", bind));
            main.push_str(&format!("名 闭四 = {}.工库()\n", bind));
        } else {
            main.push_str("名 闭三 = 工库()\n");
            main.push_str("名 闭四 = 工库()\n");
        }
        let mut e3 = base;
        for _ in 0..(1 + g.below(3)) {
            if g.chance(50) {
                call(&mut main, "闭三()");
            } else {
                call(&mut main, "闭四()");
            }
            e3 += 1;
        }
        if v2 {
            call(&mut main, &format!("{}.库计 == {}", bind, e3));
        } else {
            call(&mut main, &format!("库计 == {}", e3));
        }
        let main_path = dir.join("主.tsnow");
        std::fs::write(&main_path, &main).unwrap();
        let src = std::fs::read_to_string(&main_path).unwrap();
        let lexed = lexer::lex_in(&src, &main_path.to_string_lossy())
            .unwrap_or_else(|d| panic!("seed {} 词法: {}", seed, d));
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
            .unwrap_or_else(|d| panic!("seed {} 语法: {}", seed, d));
        let (t, terr, v, verr) = tansnow::interp::with_big_stack(move || {
            let mut t = Interp::new();
            let terr = t.run(&stmts).err().map(|d| d.to_string());
            let fp = bytecode::compile(&stmts);
            let mut vout = vec![];
            let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
            (t.out, terr, vout, verr)
        });
        let join = |o: &Vec<String>, e: &Option<String>| {
            let mut l = o.clone();
            if let Some(e) = e {
                l.push(e.clone());
            }
            l.join("\n")
        };
        assert_eq!(
            join(&t, &terr),
            join(&v, &verr),
            "seed {} 模块闭包差分",
            seed
        );
    }
}

/// D132 标准库首件（库/JSON.tsnow——编/解，RFC 8259 严式）围栏：
/// 材料化三件（库/JSON.tsnow＋主.tsnow＋数据.json）→ 三端逐字；
/// 编六形/解抽取八面/往返性质（编∘解∘编==编——空 律下值判等不可用的
/// 文本级替代）/错误四面（未闭合/只收/无效转义/值后多余）。
#[test]
fn d132_json_library() {
    let lib = std::fs::read_to_string("库/JSON.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_json");
    std::fs::create_dir_all(d.join("库")).unwrap();
    std::fs::write(d.join("库/JSON.tsnow"), &lib).unwrap();
    let data = r#"{"a": 1, "b": [true, null, 2.5], "c": "x\ny", "d": {"深": [-7, 1.5e3]}, "e": "\u0041\u83ca\\ end"}"#;
    std::fs::write(d.join("数据.json"), data).unwrap();
    let main = r#"库 JSON = 【库/JSON.tsnow】
文本：JSON.编(1)
文本：JSON.编(2.5)
文本：JSON.编(真)
文本：JSON.编(空)
文本：JSON.编([1, [2, 3], {【k】: [真, 空]}])
文本：JSON.编(【甲"乙c】)
名 回 = JSON.解(读文件(【build/vm-sandbox/tiku_json/数据.json】))
文本：回【【a】】
文本：长度(回【【b】】)
文本：回【【b】】【0】
文本：回【【b】】【2】
文本：长度(回【【c】】)
文本：回【【d】】【【深】】【0】
文本：回【【d】】【【深】】【1】
文本：回【【e】】
名 v = [1, 【甲】, 真, 空, 2.5, {【里】: 【外】}]
文本：JSON.编(JSON.解(JSON.编(v))) == JSON.编(v)
尝试 {
  JSON.解(【\{"a": 1】)
} 接住 (e) {
  文本：e
}
尝试 {
  JSON.编(JSON.编)
} 接住 (e) {
  文本：e
}
尝试 {
  JSON.解(连接([【"x】, 字符(92), 【qy"】], 【】))
} 接住 (e) {
  文本：e
}
尝试 {
  JSON.解(【12x】)
} 接住 (e) {
  文本：e
}
尝试 {
  JSON.解(【1e999】)
} 接住 (e) {
  文本：e
}
尝试 {
  JSON.解(【-1e999】)
} 接住 (e) {
  文本：e
}
尝试 {
  JSON.解(【[1e999]】)
} 接住 (e) {
  文本：e
}
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d132");
    let want = "1\n2.5\ntrue\nnull\n[1,[2,3],{\"k\":[true,null]}]\n\"甲\\\"乙c\"\n1\n3\ntrue\n2.5\n3\n-7\n1500\nA菊\\ end\ntrue\nJSON 无效：对象未闭合\nJSON 只收 数/文字/真假值/空/数组/字典，得到 函数\nJSON 无效：无效转义\nJSON 无效：值后有多余内容\nJSON 无效：数值超出范围\nJSON 无效：数值超出范围\nJSON 无效：数值超出范围";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D132 转义对抗围栏（审查修复批）：期望值＝Rust 侧独立参考编码器（RFC 8259 §7 最小
/// 转义集，serde_json 同形），非被测昙雪编码器自指；逐一扫描 32 个控制符＋引号/反斜杠
/// ＋混排/CJK/emoji/空/斜杠/HTML/U+2028；往返 decode(encode(s))==s 值比较＋严格重解析
/// （解码器拒裸控制符）。prove-red：buggy 编码器（裸引号/单反斜杠/真实换行）必红。
#[test]
fn d132_json_escape_adversarial() {
    fn ref_json_str(s: &str) -> String {
        let mut o = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                '\u{08}' => o.push_str("\\b"),
                '\u{09}' => o.push_str("\\t"),
                '\u{0a}' => o.push_str("\\n"),
                '\u{0c}' => o.push_str("\\f"),
                '\u{0d}' => o.push_str("\\r"),
                c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
                c => o.push(c),
            }
        }
        o.push('"');
        o
    }
    let mut inputs: Vec<String> = (0u32..32)
        .map(|c| char::from_u32(c).unwrap().to_string())
        .collect();
    for s in ["\"", "\\", "甲\"乙\\丙\n丁", "😀中🎉", "", "normal", "</script>&", "/", "\u{2028}"] {
        inputs.push(s.to_string());
    }
    let expr = |s: &str| -> String {
        if s.is_empty() {
            "【】".to_string()
        } else {
            let cs: Vec<String> = s.chars().map(|c| format!("字符({})", c as u32)).collect();
            format!("连接([{}], 【】)", cs.join(", "))
        }
    };
    let lib = std::fs::read_to_string("库/JSON.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_json_esc");
    std::fs::create_dir_all(d.join("库")).unwrap();
    std::fs::write(d.join("库/JSON.tsnow"), &lib).unwrap();
    let mut main = String::from("库 JSON = 【库/JSON.tsnow】\n");
    let mut want: Vec<String> = Vec::new();
    for s in &inputs {
        let e = expr(s);
        main.push_str(&format!("文本：JSON.编({})\n", e));
        want.push(ref_json_str(s));
    }
    for s in &inputs {
        let e = expr(s);
        main.push_str(&format!("文本：JSON.解(JSON.编({})) == {}\n", e, e));
        want.push("true".to_string());
    }
    std::fs::write(d.join("主.tsnow"), &main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d132esc");
    assert_eq!(combined(&t), want.join("\n"), "树：转义规范黄金＋往返");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 文本解析族对抗围栏（审查修复批）：正则 {n,m} 上界（原忽略 m 退化为 {n,}）＋
/// {n,}/{n} 边界＋`.` 拒换行（RE2 同构）；TOML \uXXXX 数字位（原缺 −48 腐坏）＋
/// 游标 off-by-one（原吞后一字符）＋表头空键守卫。期望独立于被测库（规范黄金）。
/// prove-red：buggy 库 {2,3} 匹配 aaaa、\u0041→209777、. 吃换行——修后全绿。
#[test]
fn text_parser_adversarial() {
    let rx = std::fs::read_to_string("库/正则.tsnow").unwrap();
    let toml = std::fs::read_to_string("库/TOML.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_parser_adv");
    std::fs::create_dir_all(d.join("库")).unwrap();
    std::fs::write(d.join("库/正则.tsnow"), &rx).unwrap();
    std::fs::write(d.join("库/TOML.tsnow"), &toml).unwrap();
    let main = r#"库 正则 = 【库/正则.tsnow】
库 TOML = 【库/TOML.tsnow】
名 花23 = 连接([【^a】, 字符(123), 【2,3】, 字符(125), 【$】], 【】)
文本：正则.试(花23, 【aaaa】)
文本：正则.试(花23, 【aaa】)
文本：正则.试(花23, 【aa】)
文本：正则.试(花23, 【a】)
名 花12 = 连接([【a】, 字符(123), 【1,2】, 字符(125)], 【】)
文本：正则.换(花12, 【X】, 【aaaa】)
名 花2开 = 连接([【^a】, 字符(123), 【2,】, 字符(125), 【$】], 【】)
文本：正则.试(花2开, 【aaaa】)
名 花2 = 连接([【^a】, 字符(123), 【2】, 字符(125), 【$】], 【】)
文本：正则.试(花2, 【aa】)
文本：正则.试(花2, 【aaa】)
文本：正则.试(【.】, 字符(10))
文本：正则.试(【.】, 【a】)
名 bs = 字符(92)
名 t1 = TOML.解(连接([【k="】, bs, 【u0041!"】], 【】))
文本：t1[【k】]
名 t2 = TOML.解(连接([【k="A】, bs, 【u0042C"】], 【】))
文本：t2[【k】]
名 t3 = TOML.解(连接([【k="】, bs, 【u4E2D"】], 【】))
文本：转码(t3[【k】])
尝试 { 名 z = TOML.解(连接([【[]】, 字符(10), 【k=1】], 【】)) 文本：【收】 } 接住 (e) { 文本：e }
尝试 { 名 z = TOML.解(【[a..b]】) 文本：【收】 } 接住 (e) { 文本：e }
名 q = TOML.解(连接([【["a]b"]】, 字符(10), 【k=1】], 【】))
文本：含(q, 【a]b】)
文本：q[【a]b】][【k】]
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "parser_adv");
    let want = "false\ntrue\ntrue\nfalse\nXX\ntrue\ntrue\nfalse\nfalse\ntrue\nA!\nABC\n20013\nTOML 无效：无效键（第 1 行）\nTOML 无效：无效键（第 1 行）\ntrue\n1";
    assert_eq!(combined(&t), want, "树：解析族规范黄金");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D133 标准库扩员（库/CSV.tsnow——RFC 4180 宽读严写；库/进制.tsnow——基
/// 2..36 编/解）围栏：材料化四件（两库＋主.tsnow＋表.csv）→ 树/VM 逐字；
/// CSV 编三形（括引/引号双写/嵌换行）/解抽取/表级往返/错误三面；进制
/// 编七形（十六/二/三十六/BIG/负/零）/解四形（十六/负十六/大写宽收/往返）
/// /错误两面（非整值/非法数字位）。
#[test]
fn d133_stdlib_csv_jinzhi() {
    let csv_lib = std::fs::read_to_string("库/CSV.tsnow").unwrap();
    let jz_lib = std::fs::read_to_string("库/进制.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_csv_jz");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("CSV.tsnow"), &csv_lib).unwrap();
    std::fs::write(d.join("进制.tsnow"), &jz_lib).unwrap();
    let data = "\"a\",\"b,c\",\"say\"\"hi\"\"\"\r\n\"行\n换\",\"\"\r\n\r\n尾,2\r\n";
    std::fs::write(d.join("表.csv"), data).unwrap();
    let main = r#"库 CSV = 【CSV.tsnow】
库 进制 = 【进制.tsnow】
文本：CSV.编([[【a】, 【b,c】, 【说"hi"】], [【行\n换】, 【】]])
名 表 = CSV.解(读文件(【build/vm-sandbox/tiku_csv_jz/表.csv】))
文本：长度(表)
文本：表【0】【1】
文本：表【0】【2】
文本：长度(表【1】【0】)
文本：表【1】【1】
文本：表【2】【0】
文本：CSV.解(CSV.编(表)) == 表
文本：进制.编(255, 16)
文本：进制.编(8, 2)
文本：进制.编(35, 36)
文本：进制.编(2 ^ 100, 16)
文本：进制.编(-42, 16)
文本：进制.编(0, 8)
文本：进制.解(【ff】, 16)
文本：进制.解(【-1a】, 16)
文本：进制.解(【ABC】, 16)
文本：进制.解(进制.编(2 ^ 100, 16), 16) == 2 ^ 100
尝试 {
  进制.编(2.5, 16)
} 接住 (e) {
  文本：e
}
尝试 {
  进制.解(【g】, 16)
} 接住 (e) {
  文本：e
}
尝试 {
  CSV.解(【"未闭, x】)
} 接住 (e) {
  文本：e
}
尝试 { 进制.编(10, 2.5) } 接住 (e) { 文本：e }
尝试 { 进制.解(【101】, 2.5) } 接住 (e) { 文本：e }
尝试 { 进制.解(【10】, 【16】) } 接住 (e) { 文本：e }
尝试 { 进制.解(5, 16) } 接住 (e) { 文本：e }
文本：进制.编(10, 16.0)
尝试 { CSV.编([【ab】]) } 接住 (e) { 文本：e }
尝试 { CSV.编(【ab】) } 接住 (e) { 文本：e }
尝试 { CSV.解(5) } 接住 (e) { 文本：e }
尝试 { CSV.编([[1]]) } 接住 (e) { 文本：e }
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d133");
    let want = "a,\"b,c\",\"说\"\"hi\"\"\"\r\n\"行\n换\",\n4\nb,c\nsay\"hi\"\n3\n\n\ntrue\nff\n1000\nz\n10000000000000000000000000\n-2a\n0\n255\n-26\n2748\ntrue\n进制 只收整数（浮点请先 取整），得到 浮点\n进制 无效：字符不在基内\nCSV 无效：括引未闭合\n进制 无效：基需要 2..36\n进制 无效：基需要 2..36\n进制 无效：基需要 2..36\n进制 无效：解 需要文字，得到 数\na\nCSV 无效：编 的每行需要数组，得到 文字\nCSV 无效：编 需要行套列（数组），得到 文字\nCSV 无效：解 需要文字，得到 数\nCSV 无效：只收文字字段，得到 数";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D134 标准库正则：Thompson NFA 两集合模拟（库形态第四件，纯昙雪零工具链）。
/// 库拷贝＋主程序物化 build/vm-sandbox/tiku_regex/，树/VM 双后端逐字。
/// 黄金参照（D051 机器裁决）：字面模式上 试==(查找>=0) 且 找==查找——
/// 内置 查找＝左端起点金标准，引擎与语面互证；含多码点模式/文字（码点序
/// 下标）、空模式（零宽匹配）边界。
#[test]
fn d134_regex_library() {
    let lib = std::fs::read_to_string("库/正则.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_regex");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("正则.tsnow"), &lib).unwrap();
    let main = r#"库 正则 = 【正则.tsnow】
文本：正则.试(【abc】, 【xxabcxx】)
文本：正则.试(【a.c】, 【abc】)
文本：正则.试(【a*c】, 【c】)
文本：正则.试(【a+c】, 【c】)
文本：正则.试(【a?c】, 【c】)
文本：正则.试(【a|b】, 【xbx】)
文本：正则.试(【(ab)+】, 【ababab】)
文本：正则.试(【(?:ab)+c】, 【ababc】)
文本：正则.试(【[a-c]+】, 【bbb】)
文本：正则.试(【[^a-c]+】, 【bbb】)
文本：正则.试(【[]a]】, 【]】)
文本：正则.试(【[]a]】, 【b】)
文本：正则.试(【[a-]】, 【-】)
文本：正则.试(【^ab$】, 【ab】)
文本：正则.试(【^ab$】, 【xab】)
文本：正则.试(【^$】, 【】)
文本：正则.试(【^$】, 【x】)
文本：正则.试(【((a))】, 【a】)
文本：正则.试(【a|】, 【xyz】)
文本：正则.试(【(a|)】, 【b】)
文本：正则.试(【a\{】, 【a\{】)
文本：正则.试(【a\{2\}】, 【aa】)
文本：正则.试(【a\{2\}】, 【a】)
名 数字模式 = 连接([字符(92), 【d+】], 【】)
名 电 = 连接([字符(92), 【d\{3\}-】, 字符(92), 【d\{4\}】], 【】)
文本：正则.试(电, 【555-1234】)
文本：正则.试(电, 【55-1234】)
文本：正则.找(数字模式, 【ab7cd42】)
文本：正则.找(电, 【x555-1234y】)
尝试 {
  正则.试(【a**】, 【a】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(【(ab】, 【】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(【[z-a]】, 【】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(【a\{2】, 【】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(连接([字符(92), 【q】], 【】), 【】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(【[a】, 【】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(【)】, 【】)
} 接住 (e) {
  文本：e
}
尝试 {
  正则.试(【a\{1,0\}】, 【】)
} 接住 (e) {
  文本：e
}
文本：正则.找(【a*b】, 【xb】)
文本：正则.找(【b*a】, 【bbba】)
文本：正则.找(【^】, 【x】)
文本：正则.找(【b+】, 【abbba】)
文本：正则.找(【xyz】, 【abc】)
名 模式集 = [【】, 【梦】, 【abc】, 【，世界】]
名 文集 = [【你好，世界，你好】, 【梦码题集】, 【abcabc】, 【】]
循环 m 于 模式集 {
  循环 t 于 文集 {
    文本：正则.试(m, t) == (查找(t, m) >= 0)
    文本：正则.找(m, t) == 查找(t, m)
  }
}
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d134");
    let mut want = String::new();
    // 基本面 23（字面/点/星/加/问/交替/空支/分组/类/锚/花计数/字面花回落）
    for b in [
        true, true, true, false, true, true, true, true, true, false, true, false, true, true,
        false, true, false, true, true, true, true, true, false,
    ] {
        want.push_str(if b { "true\n" } else { "false\n" });
    }
    // 构造模式（\d 经 连接+字符(92)——源转义族无 \d）＋找
    want.push_str("true\nfalse\n2\n1\n");
    // 错误面 8（封闭文案——D107 自定族，D051 逐字）
    for e in [
        "正则 无效：重复叠用",
        "正则 无效：分组未闭合",
        "正则 无效：类区间颠倒",
        "正则 无效：花括号未闭合",
        "正则 无效：无效转义",
        "正则 无效：字符类未闭合",
        "正则 无效：意外字符",
        "正则 无效：重复计数",
    ] {
        want.push_str(e);
        want.push('\n');
    }
    // 找 面 5
    want.push_str("1\n0\n0\n1\n-1\n");
    // 黄金参照 16 对 × 2（试==(查找>=0)＋找==查找——全 true）
    for _ in 0..32 {
        want.push_str("true\n");
    }
    let want = want.trim_end().to_string();
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D136 标准库参数：命令行旗标解析（库形态第五件，纯昙雪零工具链）。
/// API 取长补短（引证三栏见档案 §八）：Go flag 声明式骨架（-x/--x 等价、
/// 布尔不自由取值、止于首个非旗实参、-- 终结）＋ argparse 自动帮助文
/// ＋ clap 默认值展示。库拷贝＋主程序材料化 build/vm-sandbox/tiku_args/，
/// 树/VM 双后端逐字；真 argv 面由原生 ELF＋宿主 CLI 双路真跑验证（开发期）。
#[test]
fn d136_args_library() {
    let lib = std::fs::read_to_string("库/参数.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_args");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("参数.tsnow"), &lib).unwrap();
    let main = r#"库 参数 = 【参数.tsnow】
名 集 = 参数.新(【示例】, 【演示旗标解析】)
参数.文字(集, 【输出】, 【out.txt】, 【输出文件】)
参数.整数(集, 【深】, 3, 【递归深度】)
参数.开关(集, 【详】, 【打印过程】)
名 果 = 参数.解析(集, [【-输出=a.txt】, 【-深】, 【5】, 【-详】, 【甲】, 【乙】])
文本：果[【输出】]
文本：果[【深】]
文本：果[【详】]
文本：果[【余】]
名 果2 = 参数.解析(集, [【--详】, 【-深】, 【-3】])
文本：果2[【详】]
文本：果2[【深】]
文本：果2[【输出】]
名 果3 = 参数.解析(集, [【甲】, 【--】, 【-详】, 【乙】])
文本：果3[【详】]
文本：果3[【余】]
名 果4 = 参数.解析(集, [])
文本：果4[【输出】]
文本：果4[【深】]
名 果5 = 参数.解析(集, [【-h】])
文本：果5[【是帮助】]
文本：果5[【帮助文】]
尝试 { 参数.解析(集, [【-无】]) } 接住 (e) { 文本：e }
尝试 { 参数.解析(集, [【-输出】]) } 接住 (e) { 文本：e }
尝试 { 参数.解析(集, [【-深】, 【2.5】]) } 接住 (e) { 文本：e }
尝试 { 参数.解析(集, [【-深=甲】]) } 接住 (e) { 文本：e }
尝试 { 参数.解析(集, [【-详=maybe】]) } 接住 (e) { 文本：e }
尝试 { 参数.文字(集, 【余】, 【x】, 【y】) } 接住 (e) { 文本：e }
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d136");
    let want = "a.txt
5
true
[\"甲\", \"乙\"]
true
-3
out.txt
false
[\"甲\", \"--\", \"-详\", \"乙\"]
out.txt
3
true
用法：示例 [旗标] [位置实参…]
演示旗标解析

旗标：
  -输出 文字  输出文件（默认 \"out.txt\"）
  -深 整数  递归深度（默认 3）
  -详  打印过程
  -h, -help  显示本帮助
参数 无效：未知旗标 -无
参数 无效：旗标 -输出 需要值
参数 无效：旗标 -深 需要整数，得到 2.5
参数 无效：旗标 -深 需要整数，得到 甲
参数 无效：开关 -详 需要真或假，得到 maybe
参数 无效：保留旗名：余";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D141 标准库编码：base16/base64（RFC 4648——库形态第六件，纯昙雪零
/// 工具链）。黄金参照＝RFC §10 向量（Python base64/binascii 互证）：
/// 填充法（余1→两＝／余2→一＝）／宽读（非典范尾位收、ASCII 空白忽略、
/// 填充必需且数目须合）——CSV 房规同族。树/VM 双后端逐字。
#[test]
fn d141_encoding_library() {
    let lib = std::fs::read_to_string("库/编码.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_encode");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("编码.tsnow"), &lib).unwrap();
    let main = "库 编码 = 【编码.tsnow】
文本：编码.编64([])
文本：编码.编64([102])
文本：编码.编64([102, 111])
文本：编码.编64([102, 111, 111])
文本：编码.编64([102, 111, 111, 98])
文本：编码.编64([102, 111, 111, 98, 97])
文本：编码.编64([102, 111, 111, 98, 97, 114])
文本：编码.编64([229, 165, 189])
文本：编码.解64(【Zg==】)
文本：编码.解64(【Zm9vYmFy】)
文本：编码.解64(【Zh==】)
文本：编码.解64(【Zg\\n==】)
文本：编码.编16([102, 111])
文本：编码.编16([255, 0, 10])
文本：编码.解16(【666F】)
文本：编码.解16(【666f6f】)
文本：编码.解16(编码.编16([0, 1, 128, 255])) == [0, 1, 128, 255]
文本：编码.解64(编码.编64([0, 1, 2, 3, 254, 255])) == [0, 1, 2, 3, 254, 255]
文本：编码.解64(编码.编64([7])) == [7]
文本：编码.解64(编码.编64([7, 8])) == [7, 8]
尝试 { 编码.解64(【Zg=】) } 接住 (e) { 文本：e }
尝试 { 编码.解64(【Z=g=】) } 接住 (e) { 文本：e }
注释：D228——无垫宽读（余 2 尾 0 合法——旧死钉转成功钉）
文本：编码.解64(【Zg】)
尝试 { 编码.解64(【Z】) } 接住 (e) { 文本：e }
尝试 { 编码.解64(【Zg===】) } 接住 (e) { 文本：e }
尝试 { 编码.解64(【@g==】) } 接住 (e) { 文本：e }
尝试 { 编码.解16(【6】) } 接住 (e) { 文本：e }
尝试 { 编码.解16(【zz】) } 接住 (e) { 文本：e }
尝试 { 编码.编64([256]) } 接住 (e) { 文本：e }
尝试 { 编码.编16([1.5]) } 接住 (e) { 文本：e }
尝试 { 编码.编16(5) } 接住 (e) { 文本：e }
尝试 { 编码.解16(5) } 接住 (e) { 文本：e }
尝试 { 编码.编64(5) } 接住 (e) { 文本：e }
尝试 { 编码.解64(5) } 接住 (e) { 文本：e }
";
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d141");
    let want = "\nZg==\nZm8=\nZm9v\nZm9vYg==\nZm9vYmE=\nZm9vYmFy\n5aW9\n[102]\n[102, 111, 111, 98, 97, 114]\n[102]\n[102]\n666f\nff000a\n[102, 111]\n[102, 111, 111]\ntrue\ntrue\ntrue\ntrue\n编码 无效：填充不对\n编码 无效：字符不在字母表\n[102]\n编码 无效：长度余 1\n编码 无效：填充不对\n编码 无效：字符不在字母表\n编码 无效：十六进制长度为奇数\n编码 无效：十六进制字符不在基内\n编码 只收字节（0..255），得到 256\n编码 只收字节（0..255），得到 1.5\n编码 无效：编16 需要字节数组，得到 数\n编码 无效：解16 需要文字，得到 数\n编码 无效：编64 需要字节数组，得到 数\n编码 无效：解64 需要文字，得到 数";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}


/// D341：可见化／还原——库层安全转义。安全集＝C0/C1（终端转义注入）、
/// 双向控制（Trojan Source）、行/段分隔、零宽空格/词连接符/BOM/标签字符；
/// 严格集再加 ZWNJ/ZWJ/软连字符/变体选择符等；JSON/ASCII 各自守
/// RFC 8259／纯 ASCII。核心 repr 不动（D339/D065），本函数是库层能力。
/// 取经：Python isprintable 的「repr 判据与 stdout 无关」、Go IsPrint 的
/// 「语言自定义可打印」、Rust escape_default 的 `\u{...}` 形、RFC 8259 §7
/// 的 MUST 三件、Trojan Source CVE-2021-42574、CWE-150 终端转义注入。
#[test]
fn d341_visible_library() {
    let lib = std::fs::read_to_string("库/编码.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_visible");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("编码.tsnow"), &lib).unwrap();
    let main = r#"库 编码 = 【编码.tsnow】
文本：编码.可见化(【a"b】)
文本：编码.可见化(【a\\b】)
文本：编码.可见化(【a\nb】)
文本：编码.可见化(【a】 + 字符(1) + 【b】)
文本：编码.可见化(【a】 + 字符(8238) + 【b】)
文本：编码.可见化(【a】 + 字符(65279) + 【b】)
文本：编码.可见化(【a】 + 字符(917505) + 【b】)
文本：编码.可见化(【a】 + 字符(8205) + 【b】, 【严格】)
文本：编码.可见化(【a】 + 字符(173) + 【b】, 【严格】)
文本：编码.可见化(【a"b\\c】, 【JSON】)
文本：编码.可见化(【a】 + 字符(1) + 【b】, 【JSON】)
文本：编码.可见化(【你好😀】, 【ASCII】)
文本：编码.还原(编码.可见化(【a】 + 字符(8238) + 【b】)) == 【a】 + 字符(8238) + 【b】
尝试 { 编码.可见化(【x】, 【未知】) } 接住 (e) { 文本：e }
尝试 { 编码.还原(【\\u\{zz\}】) } 接住 (e) { 文本：e }
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d341");
    let want = "a\"b
a\\\\b
a\\nb
a\\u{0001}b
a\\u{202e}b
a\\u{feff}b
a\\u{e0001}b
a\\u{200d}b
a\\u{00ad}b
a\\\"b\\\\c
a\\u0001b
\\u{4f60}\\u{597d}\\u{1f600}
true
编码 无效：可见化模式只收 安全/严格/JSON/ASCII，得到 未知
编码 无效：可见化还原 \\u 含非十六字符";
    assert_eq!(combined(&t), want, "D341 可见化树意向");
    assert_eq!(combined(&t), combined(&v), "D341 树/VM");
}

/// D143 标准库模板：数据注入文本（Mustache 极简——库形态第七件，纯昙雪
/// 零工具链）。Go text/template 本义（数据注入）＋逻辑无极简形（变量/
/// 点径/节/反节/隐元/上下文栈）；pipeline 重逻辑裁弃。宽严裁定：变量
/// 缺键 die（显式好过静默空——D040 精神），节缺键＝跳（节本就是条件）。
/// 树/VM 双后端逐字。
#[test]
fn d143_template_library() {
    let lib = std::fs::read_to_string("库/模板.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_template");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("模板.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 模板 = 【模板.tsnow】\n",
        "文本：模板.渲染(【你好，\\{\\{名\\}\\}！】, {【名】: 【小语】})\n",
        "文本：模板.渲染(【\\{\\{人.城\\}\\}住着\\{\\{人.名\\}\\}。】, {【人】: {【名】: 【小语】, 【城】: 【梦城】}})\n",
        "文本：模板.渲染(【\\{\\{#单\\}\\}[\\{\\{.\\}\\}]\\{\\{/单\\}\\}】, {【单】: [1, 2]})\n",
        "文本：模板.渲染(【\\{\\{#人\\}\\}\\{\\{名\\}\\}住\\{\\{城\\}\\}；\\{\\{/人\\}\\}】, {【人】: {【名】: 【小语】, 【城】: 【梦城】}})\n",
        "文本：模板.渲染(【\\{\\{#单\\}\\}\\{\\{名\\}\\}=\\{\\{值\\}\\}\\n\\{\\{/单\\}\\}】, {【单】: [{【名】: 【甲】, 【值】: 1}, {【名】: 【乙】, 【值】: 2}]})\n",
        "文本：模板.渲染(【\\{\\{^旗\\}\\}无\\{\\{/旗\\}\\}\\{\\{#旗\\}\\}有\\{\\{/旗\\}\\}】, {【旗】: 假})\n",
        "文本：模板.渲染(【\\{\\{^旗\\}\\}无\\{\\{/旗\\}\\}\\{\\{#旗\\}\\}有\\{\\{/旗\\}\\}】, {})\n",
        "文本：模板.渲染(【\\{\\{#单\\}\\}\\{\\{.\\}\\}之\\{\\{总\\}\\}\\{\\{/单\\}\\}】, {【总】: 3, 【单】: [1, 2]})\n",
        "文本：模板.渲染(【\\{\\{#外\\}\\}\\{\\{名\\}\\}:\\{\\{#内\\}\\}\\{\\{.\\}\\}\\{\\{/内\\}\\}；\\{\\{/外\\}\\}】, {【外】: [{【名】: 【a】, 【内】: [1, 2]}, {【名】: 【b】, 【内】: [3]}]})\n",
        "文本：模板.渲染(【\\{\\{#旗\\}\\}有\\{\\{/旗\\}\\}】, {【旗】: 真})\n",
        "文本：模板.渲染(【\\{\\{#单\\}\\}X\\{\\{/单\\}\\}】, {【单】: []})\n",
        "文本：模板.渲染(【\\{\\{ 名 \\}\\}!】, {【名】: 【小语】})\n",
        "文本：模板.渲染(【a\\{b】, {})\n",
        "尝试 { 模板.渲染(【\\{\\{无\\}\\}】, {}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{单\\}\\}】, {【单】: [1]}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{名\\}\\}】, {【名】: 空}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{/名\\}\\}】, {}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{#a\\}\\}体】, {}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{\\}\\}】, {}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【x】, [1]) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{a..b\\}\\}】, {【a】: {【b】: 1}}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{#a\\}\\}体】, {【a】: 真}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{#a\\}\\}体】, {【a】: [1]}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{#a\\}\\}体】, {【a】: {【b】: 1}}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(【\\{\\{^a\\}\\}体】, {【a】: 假}) } 接住 (e) { 文本：e }\n",
        "尝试 { 模板.渲染(5, {}) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d143");
    let want = concat!(
        "你好，小语！\n",
        "梦城住着小语。\n",
        "[1][2]\n",
        "小语住梦城；\n",
        "甲=1\n",
        "乙=2\n",
        "\n",
        "无\n",
        "无\n",
        "1之32之3\n",
        "a:12；b:3；\n",
        "有\n",
        "\n",
        "小语!\n",
        "a{b\n",
        "模板 无效：缺键：无\n",
        "模板 无效：单 需要标量，得到 数组\n",
        "模板 无效：名 需要标量，得到 空\n",
        "模板 无效：多余的闭合标记：名\n",
        "模板 无效：缺少闭合标记：a\n",
        "模板 无效：空标记\n",
        "模板 无效：数据需要字典，得到 数组\n",
        "模板 无效：无效路径：a..b\n",
        "模板 无效：缺少闭合标记：a\n",
        "模板 无效：缺少闭合标记：a\n",
        "模板 无效：缺少闭合标记：a\n",
        "模板 无效：缺少闭合标记：a\n",
        "模板 无效：模板需要文字，得到 数",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D145 标准库路径：文字路径算术（Go filepath 精华——库形态第八件，纯
/// 昙雪零工具链）。黄金参照＝posixpath 对账（三分歧择 Go：尾名去尾斜杠/
/// 隐藏文件扩展/relpath 参数序）。分隔符裁定：`\` 宽读收、产物恒 `/`。
/// 树/VM 双后端逐字。
#[test]
fn d145_path_library() {
    let lib = std::fs::read_to_string("库/路径.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_path");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("路径.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 路径 = 【路径.tsnow】\n",
        "文本：路径.规整(【a/b/../c】)\n",
        "文本：路径.规整(【/../a】)\n",
        "文本：路径.规整(【a//b//】)\n",
        "文本：路径.规整(【a/../../b】)\n",
        "文本：路径.规整(【】)\n",
        "文本：路径.尾名(【a/b/】)\n",
        "文本：路径.尾名(【a//b//】)\n",
        "文本：路径.尾名(【】)\n",
        "文本：路径.目录(【a//b//】)\n",
        "文本：路径.目录(【/a】)\n",
        "文本：路径.目录(【a】)\n",
        "文本：路径.扩展(【a.tar.gz】)\n",
        "文本：路径.扩展(【.bashrc】)\n",
        "文本：路径.扩展(【/a.b/c】)\n",
        "文本：路径.相对(【/a/b】, 【/a/b/c/d】)\n",
        "文本：路径.相对(【/a/b】, 【/a/x】)\n",
        "文本：路径.相对(【/a/b】, 【/】)\n",
        "文本：路径.相对(【/】, 【/a】)\n",
        "文本：路径.拼接([【a】, 【】])\n",
        "文本：路径.拼接([【/a】, 【./b】])\n",
        "文本：路径.分段(【/a/b】)\n",
        "文本：路径.绝对判(【/a】)\n",
        "文本：路径.绝对判(【a】)\n",
        "文本：路径.匹配(【*.tsnow】, 【主.tsnow】)\n",
        "文本：路径.匹配(【*】, 【a/b】)\n",
        "文本：路径.匹配(【?b】, 【ab】)\n",
        "文本：路径.匹配(【[a-c]x】, 【bx】)\n",
        "文本：路径.匹配(【[^a]x】, 【bx】)\n",
        "文本：路径.匹配(【[]a]】, 【]】)\n",
        "尝试 { 路径.相对(【/a】, 【b】) } 接住 (e) { 文本：e }\n",
        "尝试 { 路径.匹配(【[z-a]x】, 【x】) } 接住 (e) { 文本：e }\n",
        "尝试 { 路径.规整(5) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d145");
    let want = concat!(
        "a/c\n",
        "/a\n",
        "a/b\n",
        "../b\n",
        ".\n",
        "b\n",
        "b\n",
        ".\n",
        "a\n",
        "/\n",
        ".\n",
        ".gz\n",
        ".bashrc\n",
        "\n",
        "c/d\n",
        "../x\n",
        "../..\n",
        "a\n",
        "a\n",
        "/a/b\n",
        "[\"a\", \"b\"]\n",
        "true\n",
        "false\n",
        "true\n",
        "false\n",
        "true\n",
        "true\n",
        "true\n",
        "true\n",
        "路径 无效：混合绝对与相对\n",
        "路径 无效：模式坏\n",
        "路径 无效：需要文字，得到 数",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D146 标准库日期：公历日历算术（Hinnant 民历——库形态第九件，纯昙雪
/// 零工具链）。黄金参照＝Python datetime 互证（闰年/星期/历/时/加天）。
/// 宽严裁定：变量级域验 die（显式）；模式尾孤 %＝字面（Python 同判）。
/// 树/VM 双后端逐字。
#[test]
fn d146_date_library() {
    let lib = std::fs::read_to_string("库/日期.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_date");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("日期.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 日期 = 【日期.tsnow】\n",
        "文本：日期.闰年判(2000)\n",
        "文本：日期.闰年判(1900)\n",
        "文本：日期.闰年判(2024)\n",
        "文本：日期.闰年判(2023)\n",
        "文本：日期.当月天(2024, 2)\n",
        "文本：日期.当月天(2023, 2)\n",
        "文本：日期.当月天(2026, 11)\n",
        "文本：日期.合法判(2024, 2, 29)\n",
        "文本：日期.合法判(2023, 2, 29)\n",
        "文本：日期.星期(1970, 1, 1)\n",
        "文本：日期.星期(2026, 11, 8)\n",
        "文本：日期.星期(2000, 1, 1)\n",
        "文本：日期.历(0)\n",
        "文本：日期.历(-1)\n",
        "文本：日期.历(1000000000)\n",
        "文本：日期.历(1.9)\n",
        "文本：日期.历(-0.5)\n",
        "文本：长度(日期.历(时钟()))\n",
        "文本：日期.时(1970, 1, 1, 0, 0, 0)\n",
        "文本：日期.时(2001, 9, 9, 1, 46, 40)\n",
        "文本：日期.时(1969, 12, 31, 23, 59, 59)\n",
        "文本：日期.历(日期.时(2026, 11, 8, 12, 34, 56)) == [2026, 11, 8, 12, 34, 56]\n",
        "文本：日期.加天(2024, 2, 28, 1)\n",
        "文本：日期.加天(2024, 2, 29, 1)\n",
        "文本：日期.加天(2023, 12, 31, 1)\n",
        "文本：日期.格式化(2026, 11, 8, 【%Y-%m-%d】)\n",
        "文本：日期.格式化(2026, 11, 8, 【100%】)\n",
        "文本：日期.格式化(5, 1, 1, 【%Y】)\n",
        "尝试 { 日期.当月天(2026, 13) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.时(2026, 11, 8, 24, 0, 0) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.时(2023, 2, 29, 0, 0, 0) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.格式化(2026, 11, 8, 【%q】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.闰年判(【a】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.历(【0】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.星期(2024, 13, 1) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.星期(2024, 2, 30) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d146");
    let want = concat!(
        "true\n",
        "false\n",
        "true\n",
        "false\n",
        "29\n",
        "28\n",
        "30\n",
        "true\n",
        "false\n",
        "3\n",
        "6\n",
        "5\n",
        "[1970, 1, 1, 0, 0, 0]\n",
        "[1969, 12, 31, 23, 59, 59]\n",
        "[2001, 9, 9, 1, 46, 40]\n",
        "[1970, 1, 1, 0, 0, 1]\n",
        "[1969, 12, 31, 23, 59, 59]\n",
        "6\n",
        "0\n",
        "1000000000\n",
        "-1\n",
        "true\n",
        "[2024, 2, 29]\n",
        "[2024, 3, 1]\n",
        "[2024, 1, 1]\n",
        "2026-11-08\n",
        "100%\n",
        "0005\n",
        "日期 无效：月需 1..12，得到 13\n",
        "日期 无效：时需 0..23，得到 24\n",
        "日期 无效：日需 1..28，得到 29\n",
        "日期 无效：无效码 %q\n",
        "日期 无效：年 需要整数，得到 a\n",
        "日期 无效：秒 需要数，得到 文字\n",
        "日期 无效：月需 1..12，得到 13\n",
        "日期 无效：日需 1..29，得到 30",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D146 扩充（2026-12-20 Python/Kotlin 取经批）：日期模式解析 `解析/parse`。
/// Python datetime.strptime 指令形 × kotlinx-datetime LocalDate.parse 严格
/// 历法/全串/ISO 默认；定宽数字消 `%Y%m%d` 歧义，缺年/缺月日显式报错（裁弃
/// 1900 默认年闰年坑）；`%y` Python 滑动窗，`%F` 速记，`%j` 日序，`%` 字面。
/// 树/VM 双后端逐字。
#[test]
fn d146_date_parse() {
    let lib = std::fs::read_to_string("库/日期.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_date_parse");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("日期.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 日期 = 【日期.tsnow】\n",
        "文本：日期.解析(【2026-12-20】)\n",
        "文本：日期.parse(【2026-12-20】)\n",
        "文本：日期.解析(【2026/12/20】, 【%Y/%m/%d】)\n",
        "文本：日期.解析(【20.12.2026】, 【%d.%m.%Y】)\n",
        "文本：日期.解析(【20261220】, 【%Y%m%d】)\n",
        "文本：日期.解析(【2016-02-29】, 【%F】)\n",
        "文本：日期.解析(【99-12-31】, 【%y-%m-%d】)\n",
        "文本：日期.解析(【68-01-01】, 【%y-%m-%d】)\n",
        "文本：日期.解析(【69-01-01】, 【%y-%m-%d】)\n",
        "文本：日期.解析(【00-02-29】, 【%y-%m-%d】)\n",
        "文本：日期.解析(【2024-060】, 【%Y-%j】)\n",
        "文本：日期.解析(【2023-001】, 【%Y-%j】)\n",
        "文本：日期.解析(【2024-366】, 【%Y-%j】)\n",
        "文本：日期.解析(【-0005-01-02】, 【%Y-%m-%d】)\n",
        "文本：日期.解析(【0000-02-29】, 【%Y-%m-%d】)\n",
        "文本：日期.解析(【年2026月12日20日】, 【年%Y月%m日%d日】)\n",
        "文本：日期.解析(【2026年12月20日%】, 【%Y年%m月%d日%%】)\n",
        "文本：日期.解析(【2026-12-20%】, 【%Y-%m-%d%】)\n",
        "尝试 { 日期.解析(【2023-02-29】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2024-13-01】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【12-20】, 【%m-%d】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026】, 【%Y】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-2027-12-20】, 【%Y-%Y-%m-%d】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-26-12-20】, 【%Y-%y-%m-%d】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-12-20-100】, 【%Y-%m-%d-%j】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2023-366】, 【%Y-%j】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2024-000】, 【%Y-%j】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-1x-20】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-12】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-12-20x】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026/12/20】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-12-20】, 【%Y-%m-%q】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(5) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-12-20】, 5) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【-0000-01-01】) } 接住 (e) { 文本：e }\n",
        "尝试 { 日期.解析(【2026-12】, 【%Y-%m】) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d146p");
    let want = concat!(
        "[2026, 12, 20]\n",
        "[2026, 12, 20]\n",
        "[2026, 12, 20]\n",
        "[2026, 12, 20]\n",
        "[2026, 12, 20]\n",
        "[2016, 2, 29]\n",
        "[1999, 12, 31]\n",
        "[2068, 1, 1]\n",
        "[1969, 1, 1]\n",
        "[2000, 2, 29]\n",
        "[2024, 2, 29]\n",
        "[2023, 1, 1]\n",
        "[2024, 12, 31]\n",
        "[-5, 1, 2]\n",
        "[0, 2, 29]\n",
        "[2026, 12, 20]\n",
        "[2026, 12, 20]\n",
        "[2026, 12, 20]\n",
        "日期 无效：日需 1..28，得到 29\n",
        "日期 无效：月需 1..12，得到 13\n",
        "日期 无效：解析模式缺少年份（%Y 或 %y）\n",
        "日期 无效：解析模式缺少月/日（%m/%d 或 %j）\n",
        "日期 无效：解析字段重复：年\n",
        "日期 无效：解析字段重复：年\n",
        "日期 无效：解析模式 %j 不可与 %m/%d 混用\n",
        "日期 无效：日序需 1..365，得到 366\n",
        "日期 无效：日序需 1..366，得到 0\n",
        "日期 无效：第 7 列需要数字，得到「x」\n",
        "日期 无效：解析文本提前结束（第 8 列）\n",
        "日期 无效：解析文本有剩余「x」（第 11 列）\n",
        "日期 无效：第 5 列期望「-」，得到「/」\n",
        "日期 无效：无效码 %q\n",
        "日期 无效：解析文本需要文字，得到 数\n",
        "日期 无效：模式需要文字，得到 数\n",
        "日期 无效：负年份不可为零\n",
        "日期 无效：解析模式缺少月/日（%m/%d 或 %j）",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D147 标准库集合：数组/字典操作补件（Go slices＋RFC 7396——库形态
/// 第十件，纯昙雪零工具链）。**纯函数式裁定**（全部返回新容器——与
/// 排序原地相反，D108 不变）；Compact＝相邻去重（uniq）；全去重保序
/// （Python 同判）；合并＝RFC 7396（null 删/递归/整体替换）。判空＝
/// 类型（D037：空 比较无通道）。树/VM 双后端逐字。
#[test]
fn d147_collection_library() {
    let lib = std::fs::read_to_string("库/集合.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_coll");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("集合.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 集合 = 【集合.tsnow】\n",
        "文本：集合.相邻去重([1, 1, 2, 3, 3, 1])\n",
        "文本：集合.相邻去重([])\n",
        "文本：集合.全去重([1, 1, 2, 3, 3, 1])\n",
        "文本：集合.全去重([【b】, 【a】, 【b】])\n",
        "名 原 = [1, [2]]\n",
        "名 副 = 集合.克隆(原)\n",
        "副【0】 = 9\n",
        "文本：原【0】\n",
        "文本：副\n",
        "名 典 = {【a】: 1}\n",
        "名 副2 = 集合.克隆(典)\n",
        "副2【【a】】 = 9\n",
        "文本：典【【a】】\n",
        "文本：集合.拼接([[1], [2, 3], []])\n",
        "文本：集合.删段([0, 1, 2, 3, 4], 1, 3)\n",
        "文本：集合.插段([0, 4], 1, [1, 2, 3])\n",
        "文本：集合.合并({【a】: 【b】, 【b】: 【c】}, {【a】: 空, 【b】: 空, 【d】: 4})\n",
        "文本：集合.合并({【x】: {【a】: 1, 【b】: 2}}, {【x】: {【b】: 3}})\n",
        "文本：集合.合并({【a】: 1}, [9])\n",
        "尝试 { 集合.删段([0, 1], 1, 5) } 接住 (e) { 文本：e }\n",
        "尝试 { 集合.克隆(5) } 接住 (e) { 文本：e }\n",
        "尝试 { 集合.拼接([1]) } 接住 (e) { 文本：e }\n",
        "尝试 { 集合.插段([0], 9, []) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d147");
    let want = concat!(
        "[1, 2, 3, 1]\n",
        "[]\n",
        "[1, 2, 3]\n",
        "[\"b\", \"a\"]\n",
        "1\n",
        "[9, [2]]\n",
        "1\n",
        "[1, 2, 3]\n",
        "[0, 3, 4]\n",
        "[0, 1, 2, 3, 4]\n",
        "{\"d\": 4}\n",
        "{\"x\": {\"a\": 1, \"b\": 3}}\n",
        "[9]\n",
        "集合 无效：删段界越界（起 1 止 5 长 2）\n",
        "集合 无效：克隆需要数组或字典，得到 数\n",
        "集合 无效：拼接需要数组组表，得到 数\n",
        "集合 无效：插段位越界（位 9 长 1）",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D148 标准库测试：迷你测试跑器（收集制——库形态第十一件，纯昙雪零
/// 工具链）。Rust「panic 即失败」＝die 即失败；Go 表驱动＋失败才报；
/// should_panic(expected)＝应败表项。**库引库首例**（测试→路径——
/// D096 递归装载）：围栏物化双库。树/VM 双后端逐字。
#[test]
fn d148_test_library() {
    let lib = std::fs::read_to_string("库/测试.tsnow").unwrap();
    let path_lib = std::fs::read_to_string("库/路径.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_test");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("测试.tsnow"), &lib).unwrap();
    std::fs::write(d.join("路径.tsnow"), &path_lib).unwrap();
    let main = concat!(
        "库 测试 = 【测试.tsnow】\n",
        "名 表 = [\n",
        "  [【加法】, 函数() { 断言等(1 + 1, 2) }],\n",
        "  [【除零】, 函数() { 断言等(1 / 0, 0) }],\n",
        "  [【应败】, 函数() { 断言(假) }, 【断言失败】],\n",
        "  [【应败未炸】, 函数() { 断言(真) }, 【断言失败】],\n",
        "  [【应败错文】, 函数() { 错：【完全不同】 }, 【断言失败】]\n",
        "]\n",
        "名 报 = 测试.跑(表)\n",
        "文本：报【【全】】\n",
        "文本：报【【过】】\n",
        "文本：报【【败】】\n",
        "文本：长度(报【【败表】】)\n",
        "测试.印报(报)\n",
        "名 选 = 测试.跑选(表, 【应败*】)\n",
        "文本：选【【全】】\n",
        "文本：选【【过】】\n",
        "尝试 { 测试.跑(【x】) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d148");
    let want = concat!(
        "5\n",
        "2\n",
        "3\n",
        "3\n",
        "测试 5：2 过 / 3 败\n",
        "败：除零——除以零\n",
        "败：应败未炸——未如应败\n",
        "败：应败错文——完全不同\n",
        "3\n",
        "1\n",
        "测试 无效：跑 需要数组，得到 文字",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D149 标准库校验：CRC-32 IEEE（表驱动——库形态第十二件，纯昙雪零
/// 工具链）。黄金参照＝zlib.crc32 互证（四参数：反射式 0xEDB88320／
/// 初值末值双 0xFFFFFFFF／校验值 0xCBF43926）。惰性建表（模块顶语句
/// 按序执行——顶层前调不可，首用建一次）。树/VM 双后端逐字。
#[test]
fn d149_crc_library() {
    let lib = std::fs::read_to_string("库/校验.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_crc");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("校验.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 校验 = 【校验.tsnow】\n",
        "文本：校验.检([])\n",
        "文本：校验.检([49, 50, 51, 52, 53, 54, 55, 56, 57])\n",
        "文本：校验.十六(校验.检([49, 50, 51, 52, 53, 54, 55, 56, 57]))\n",
        "文本：校验.检([72, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100])\n",
        "文本：校验.十六(0)\n",
        "名 半1 = 校验.累计(0, [49, 50, 51, 52, 53])\n",
        "名 全 = 校验.累计(半1, [54, 55, 56, 57])\n",
        "文本：全 == 校验.检([49, 50, 51, 52, 53, 54, 55, 56, 57])\n",
        "尝试 { 校验.检([256]) } 接住 (e) { 文本：e }\n",
        "尝试 { 校验.累计(【a】, []) } 接住 (e) { 文本：e }\n",
        "尝试 { 校验.检(【x】) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d149");
    let want = concat!(
        "0\n",
        "3421780262\n",
        "cbf43926\n",
        "2346098258\n",
        "00000000\n",
        "true\n",
        "校验 无效：只收字节（0..255），得到 256\n",
        "校验 无效：校验 需要整数，得到 a\n",
        "校验 无效：需要字节组（数组），得到 文字",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D150 正则.换：左端最长（POSIX 形——Python 左端优先序分歧记边界；
/// a|ab→ab 长者胜）。替换文为字面（无捕获组故无 \1 展开）；空匹配按
/// Python 法（sub('x*','-','abxd') = '-a-b--d-' 文档逐字）。排障：
/// off-by-one（消耗分支 成末＝i 非 i+1——i 已先行）；_挂 三参 arity。
/// 树/VM 双后端逐字。
#[test]
fn d150_regex_replace() {
    let lib = std::fs::read_to_string("库/正则.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_rerep");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("正则.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 正则 = 【正则.tsnow】\n",
        "文本：正则.换(【a+】, 【X】, 【aaa】)\n",
        "文本：正则.换(【b】, 【X】, 【abcb】)\n",
        "文本：正则.换(【】, 【X】, 【abc】)\n",
        "文本：正则.换(【a*】, 【X】, 【aaaa】)\n",
        "文本：正则.换(【x*】, 【-】, 【abxd】)\n",
        "文本：正则.换(【z】, 【X】, 【abc】)\n",
        "文本：正则.换(【[0-9]+】, 【N】, 【a12b345】)\n",
        "文本：正则.换(【a|ab】, 【X】, 【ab】)\n",
        "文本：正则.试(【a+c】, 【c】)\n",
        "文本：正则.找(【a+c】, 【caac】)\n",
        "尝试 { 正则.换(【a[b】, 【X】, 【abc】) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d150");
    let want = concat!(
        "X\n",
        "aXcX\n",
        "XaXbXcX\n",
        "XX\n",
        "-a-b--d-\n",
        "abc\n",
        "aNbN\n",
        "X\n",
        "false\n",
        "1\n",
        "正则 无效：字符类未闭合",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}


/// D151 标准库 TOML：宽读子集（库形态第十三件，纯昙雪零工具链）。
/// 黄金参照＝本机 tomllib（规范符合实现）互证（hex/bits/深键/字面串）。
/// 只解不编（tomllib 只读先例）；裁弃清单（日期/内联表/数组表/多行串/
/// inf·nan）逐错误面钉死。样本全单引号串（Rust 拼接免双引号转义）。
/// 树/VM 双后端逐字。
/// 算术/逻辑库高危边界回归（第三轮审查验证固化）：数学 Newton isqrt 的 k²±1
/// 与大数 2^64−1、Carmichael/SPRP 合数；日期负秒/世纪闰年/加天溢出/负年 %Y；
/// 编码 RFC 向量/非典范尾位/严填充；路径 Clean 根起 ../join 追加/ext 首点/glob
/// 首位 ] 字面与逆序 die。期望独立于被测库（Python math/datetime/base64 与 Go
/// filepath 黄金，第一手对拍 111 案全符后固化）。
#[test]
fn arith_logic_edges() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_arith_edges");
    std::fs::create_dir_all(d.join("库")).unwrap();
    for lib in ["数学", "日期", "编码", "路径"] {
        let s = std::fs::read_to_string(format!("库/{}.tsnow", lib)).unwrap();
        std::fs::write(d.join(format!("库/{}.tsnow", lib)), s).unwrap();
    }
    let main = r#"库 数学 = 【库/数学.tsnow】
库 日期 = 【库/日期.tsnow】
库 编码 = 【库/编码.tsnow】
库 路径 = 【库/路径.tsnow】
文本：数学.整平方根(2 ^ 64 - 1)
文本：数学.整平方根(15)
文本：数学.整平方根(16)
文本：数学.整平方根(17)
文本：数学.素性(561)
文本：数学.素性(2047)
文本：日期.历(-86400)
文本：日期.闰年判(1900)
文本：日期.闰年判(2000)
文本：日期.闰年判(2100)
文本：日期.加天(2000, 2, 29, 1)
文本：日期.格式化(-5, 1, 1, 【%Y】)
文本：编码.编64([0, 255, 128])
文本：编码.解64(【YR==】)
尝试 { 文本：编码.解64(【YWJj=】) } 接住 (e) { 文本：【ERR】 }
文本：路径.规整(【/..】)
文本：路径.规整(【a/../..】)
文本：路径.扩展(【.bashrc】)
文本：路径.匹配(【[]a]】, 【]】)
尝试 { 文本：路径.匹配(【[z-a]】, 【m】) } 接住 (e) { 文本：【ERR】 }
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "arith_edges");
    let want = "4294967295\n3\n4\n4\nfalse\nfalse\n[1969, 12, 31, 0, 0, 0]\nfalse\ntrue\nfalse\n[2000, 3, 1]\n-0005\nAP+A\n[97]\nERR\n/\n..\n.bashrc\ntrue\nERR";
    assert_eq!(combined(&t), want, "树：算术/逻辑边界黄金");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 第四轮审计修复回归（A7 对抗审计擒获，第一手复核）：编码 base64 位累加器
/// 掩码（原 >7 字节溢出 64 位位域 die）＋解64 VT/FF 空白；路径 glob 类标志
/// （原 在=中【0】 数非假＋k=1 漏首成员→非取反类匹配任意字符）＋相对 . 组件
/// （原多余 ..）；日期 合法判 纯谓词（原小数日收真）。期望独立黄金（Python
/// base64/fnmatch/relpath）。prove-red：旧版长输入 die、[a] 匹配 b 真——修后绿。
#[test]
fn audit4_bugfix_guards() {
    let (src, want) = common::audit4_program();
    let (tree, vm) = run_both(&src, "audit4");
    assert_eq!(tree.1, None);
    assert_eq!(vm.1, None);
    assert_eq!(tree.0, want, "树：审计修复黄金");
    assert_eq!(vm.0, want, "VM：审计修复黄金");
}

#[test]
fn toml_table_definitions() {
    let (src, want) = common::toml_table_program();
    let (tree, vm) = run_both(&src, "toml_tables");
    assert_eq!(tree.1, None);
    assert_eq!(vm.1, None);
    assert_eq!(tree.0, want, "树：TOML 表定义黄金");
    assert_eq!(vm.0, want, "VM：TOML 表定义黄金");
}

#[test]
fn d151_toml_library() {
    let lib = std::fs::read_to_string("库/TOML.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_toml");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("TOML.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 TOML = 【TOML.tsnow】\n",
        "名 配 = TOML.解(【# 注释\\ntitle = '示例'\\ncount = 1_000\\nhex = 0xDEADBEEF\\nneg = -17\\npi = 3.14\\ne = 1e6\\nopen = true\\n'深'.'层'.'键' = true\\nlit = '原样\\\\n'\\nesc = \"a\tb\"\\n[owner]\\nname = '小语'\\n[db.ports]\\nports = [8001, 8002, 8003]\\ndata = [['delta', 'phi'], [3.14]]\\nbits = [0b101, 0o7, 0xff]\\n[db.limits]\\nmax = 5000\\n'引号键' = 1\\n】)\n",
        "文本：配【【title】】\n",
        "文本：配【【count】】\n",
        "文本：配【【hex】】\n",
        "文本：配【【neg】】\n",
        "文本：配【【pi】】\n",
        "文本：配【【e】】\n",
        "文本：配【【open】】\n",
        "文本：配【【lit】】\n",
        "文本：配【【esc】】\n",
        "文本：配【【owner】】【【name】】\n",
        "文本：配【【db】】【【ports】】【【ports】】\n",
        "文本：配【【db】】【【ports】】【【data】】\n",
        "文本：配【【db】】【【ports】】【【bits】】\n",
        "文本：配【【db】】【【limits】】【【max】】\n",
        "文本：配【【db】】【【limits】】【【引号键】】\n",
        "文本：配【【深】】【【层】】【【键】】\n",
        "尝试 { TOML.解(【a = 1\\na = 2】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【[t]\\n[t]】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【d = 2026-11-08】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【t = 07:32:00】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【x = \\{a = 1\\}】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【[[t]]】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【x = 1 余】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【x = '未闭】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【x = inf】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【a = 01】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【a = 0x_1】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【a = 0x1__2】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【a = 0x_】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【a = -0x1】) } 接住 (e) { 文本：e }\n",
        "尝试 { TOML.解(【a = 01.5】) } 接住 (e) { 文本：e }\n",
        "文本：TOML.解(【a = 1.0_0】) == {【a】: 1}\n",
        "文本：TOML.解(【a = 0x1_2】) == {【a】: 18}\n",
        "尝试 { TOML.解(连接([【a = \"】, 字符(92), 【uD800\"】], 【】)) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d151");
    let want = concat!(
        "示例\n",
        "1000\n",
        "3735928559\n",
        "-17\n",
        "3.14\n",
        "1000000\n",
        "true\n",
        "原样\\n\n",
        "a\tb\n",
        "小语\n",
        "[8001, 8002, 8003]\n",
        "[[\"delta\", \"phi\"], [3.14]]\n",
        "[5, 7, 255]\n",
        "5000\n",
        "1\n",
        "true\n",
        "TOML 无效：重复键：a（第 2 行）\n",
        "TOML 无效：表重复：[t]（第 2 行）\n",
        "TOML 无效：日期不收（第 1 行）\n",
        "TOML 无效：日期时间不收（第 1 行）\n",
        "TOML 无效：内联表不收（第 1 行）\n",
        "TOML 无效：数组表不收（第 1 行）\n",
        "TOML 无效：值后余料：余（第 1 行）\n",
        "TOML 无效：串未闭合（第 1 行）\n",
        "TOML 无效：inf/nan 不收（第 1 行）\n",
        "TOML 无效：无效值 01（第 1 行）\n",
        "TOML 无效：无效值 0x_1（第 1 行）\n",
        "TOML 无效：无效值 0x1__2（第 1 行）\n",
        "TOML 无效：无效值 0x_（第 1 行）\n",
        "TOML 无效：无效值 -0x1（第 1 行）\n",
        "TOML 无效：无效值 01.5（第 1 行）\n",
        "true\n",
        "true\n",
        "TOML 无效：\\u 转义不是合法标量值（第 1 行）",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D153 方案 B 阶段 2/3：库/表源.tsnow＝单一事实源（梦码表字面）——
/// **对账仲裁**：①表源逐行求值 == Rust BUILTIN_PAIRS/KEYWORD_PAIRS（全量有序
/// 双向裁决＋首末抽查；期望动态取自 Rust 表，任一侧任一行漂移即红）②③④
/// cgen/编译器/词法器 三源自消费 库 表源（无并行字面量——消费在场＋旧切分形
/// 缺席即结构相等）⑤BUILTIN_NAMES 序 == BUILTIN_PAIRS 中文列。漂移即红。
#[test]
fn d153_table_source() {
    // ── ⑤ 规范序一致 ──
    assert_eq!(builtins::BUILTIN_PAIRS.len(), 70);
    assert_eq!(lexer::KEYWORD_PAIRS.len(), 23);
    for (i, (zh, _)) in builtins::BUILTIN_PAIRS.iter().enumerate() {
        assert_eq!(*zh, builtins::BUILTIN_NAMES[i], "内置对序漂移于 {}", i);
    }

    // ── 阶段 4：三源自消费（旧切分表已由 库 表源 替代）──
    let cgen = std::fs::read_to_string("自举/cgen.tsnow").unwrap();
    let compiler = std::fs::read_to_string("自举/编译器.tsnow").unwrap();
    let lexer_ts = std::fs::read_to_string("自举/词法器.tsnow").unwrap();
    for (name, src) in [("cgen", &cgen), ("编译器", &compiler), ("词法器", &lexer_ts)] {
        assert!(src.contains("库 【表源.tsnow】"), "{} 未消费表源", name);
        assert!(!src.contains("名 内置名表 = 切分"), "{} 残留手写名表", name);
    }
    assert!(!compiler.contains("名 内置表 = 切分"), "编译器 残留手写内置表");
    assert!(!lexer_ts.contains("名 拼法表 = 切分"), "词法器 残留手写拼法表");

    // ── ① 表源求值：长度＋首末条＋内置名表 尾段（D051 抽查裁决）──
    let src = std::fs::read_to_string("自举/表源.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_tables");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("表源.tsnow"), &src).unwrap();
    let main = concat!(
        "库 表源 = 【表源.tsnow】
",
        "文本：长度(表源.内置对)
",
        "文本：长度(表源.关键字对)
",
        "文本：表源.内置对【0】【0】
",
        "文本：表源.内置对【0】【1】
",
        "文本：表源.内置对【45】【0】
",
        "文本：表源.内置对【45】【1】
",
        "文本：表源.内置对【46】【0】
",
        "文本：表源.内置对【46】【1】
",
        "文本：表源.内置对【47】【0】
",
        "文本：表源.内置对【47】【1】
",
        "文本：表源.内置对【48】【0】
",
        "文本：表源.内置对【48】【1】
",
        "文本：表源.内置对【49】【0】
",
        "文本：表源.内置对【49】【1】
",
        "文本：表源.内置对【50】【0】
",
        "文本：表源.内置对【50】【1】
",
        "文本：表源.内置对【51】【0】
",
        "文本：表源.内置对【51】【1】
",
        "文本：表源.内置对【52】【0】
",
        "文本：表源.内置对【52】【1】
",
        "文本：表源.内置对【53】【0】
",
        "文本：表源.内置对【53】【1】
",
        "文本：表源.内置对【54】【0】
",
        "文本：表源.内置对【54】【1】
",
        "文本：表源.内置对【57】【0】
",
        "文本：表源.内置对【57】【1】
",
        "文本：表源.内置对【58】【0】
",
        "文本：表源.内置对【58】【1】
",
        "文本：表源.内置对【59】【0】
",
        "文本：表源.内置对【59】【1】
",
        "文本：表源.内置对【60】【0】
",
        "文本：表源.内置对【60】【1】
",
        "文本：表源.内置对【61】【0】
",
        "文本：表源.内置对【61】【1】
",
        "文本：表源.内置对【62】【0】
",
        "文本：表源.内置对【62】【1】
",
        "文本：表源.内置对【63】【0】
",
        "文本：表源.内置对【63】【1】
",
        "文本：表源.内置对【64】【0】
",
        "文本：表源.内置对【64】【1】
",
        "文本：表源.内置对【65】【0】
",
        "文本：表源.内置对【65】【1】
",
        "文本：表源.内置对【67】【0】
",
        "文本：表源.内置对【67】【1】
",
        "文本：表源.关键字对【0】【0】
",
        "文本：表源.关键字对【22】【1】
",
        "文本：长度(表源.内置名表)
",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d153");
    let want = "70
23
长度
length
断言等
assert_eq
写错流
write_stderr
删文件
remove
建目录
mkdir
删目录
rmdir
改名
rename
列目录
read_dir
判在
exists
是目录
is_dir
是文件
is_file
环境列
environ
是链接
is_link
读链接
read_link
文件大小
file_size
修改时间
mtime
改目录
chdir
可读
readable
可写
writable
可执行
executable
出口
exec
文本
mod
70";
    assert_eq!(combined(&t), want, "表源抽查");
    assert_eq!(combined(&t), combined(&v), "树/VM");

    // ── ① 全量有序值对账（审查修复批强化）：表源逐行求值 == Rust 双表。期望动态
    // 取自 Rust 表（独立于表源），表源取自梦码求值（独立于 Rust）＝双向仲裁；内置
    // 69 对＋关键字 23 对全行全列，任一侧任一行漂移即红（补此前仅首末抽查之盲区）。
    let mut full = String::from("库 表源 = 【表源.tsnow】\n");
    for i in 0..builtins::BUILTIN_PAIRS.len() {
        full.push_str(&format!("文本：表源.内置对【{}】【0】\n文本：表源.内置对【{}】【1】\n", i, i));
    }
    for i in 0..lexer::KEYWORD_PAIRS.len() {
        full.push_str(&format!("文本：表源.关键字对【{}】【0】\n文本：表源.关键字对【{}】【1】\n", i, i));
    }
    std::fs::write(d.join("全量.tsnow"), &full).unwrap();
    let (ft, fv) = run_both_path(&d.join("全量.tsnow"), "d153全量");
    let mut fw: Vec<String> = Vec::new();
    for (zh, en) in builtins::BUILTIN_PAIRS.iter() {
        fw.push(zh.to_string());
        fw.push(en.to_string());
    }
    for (zh, en) in lexer::KEYWORD_PAIRS.iter() {
        fw.push(zh.to_string());
        fw.push(en.to_string());
    }
    assert_eq!(combined(&ft), fw.join("\n"), "表源 ↔ Rust 双表全量有序值漂移");
    assert_eq!(combined(&ft), combined(&fv), "树/VM 全量");
}

/// D160 标准库 INI：库/INI.tsnow（宽读子集——RawConfigParser 形：无插
/// 值、strict 重定义 die、续行/DEFAULT 裁弃、键不折叠——configparser
/// 黄金对照本机实测同文，D160 批台账记）。树/VM 逐字：解六面／错误九
/// 面／编两面＋编卫三面／往返。
#[test]
fn d160_ini_library() {
    let lib = std::fs::read_to_string("库/INI.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_ini");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("INI.tsnow"), &lib).unwrap();
    let data = "[网]\n址 = 例.网\n名: 小语\n[库]\n键=值\n# 注释\n; 也是\n";
    std::fs::write(d.join("样.ini"), data).unwrap();
    let main = concat!(
        "库 INI = 【INI.tsnow】
",
        "名 配 = INI.解(读文件(【build/vm-sandbox/tiku_ini/样.ini】))
",
        "文本：配
",
        "文本：配【【网】】【【址】】
",
        "文本：INI.编(配) == 【[网]\\n址=例.网\\n名=小语\\n\\n[库]\\n键=值\\n\\n】
",
        "文本：INI.解(INI.编(配)) == 配
",
        "文本：INI.解(【】) == {}
",
        "文本：INI.解(【[网]\\n址=http://x/?a=1&b:2】) == {【网】: {【址】: 【http://x/?a=1&b:2】}}
",
        "尝试 { INI.解(【键=值】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[网】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[]】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[DEFAULT]\\n键=值】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[网]\\n键=1\\n[网]\\n键=2】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[网]\\n缺分隔】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[网]\\n=值】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[网]\\n键=1\\n键=2】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(【[网]\\n键=1\\n  缩进=2】) } 接住 (e) { 文本：e }
",
        "尝试 { INI.编({【a]b】: {}}) } 接住 (e) { 文本：e }
",
        "尝试 { INI.编({【节】: {【a=b】: 【v】}}) } 接住 (e) { 文本：e }
",
        "尝试 { INI.编({【节】: {【k】: 【多\\n行】}}) } 接住 (e) { 文本：e }
",
        "尝试 { INI.解(5) } 接住 (e) { 文本：e }
",
        "尝试 { INI.编(5) } 接住 (e) { 文本：e }
",
        "尝试 { INI.编({【a】: 5}) } 接住 (e) { 文本：e }
",
        "尝试 { INI.编({【a】: {【k】: 5}}) } 接住 (e) { 文本：e }
",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d160");
    let want = concat!(
        "{\"网\": {\"址\": \"例.网\", \"名\": \"小语\"}, \"库\": {\"键\": \"值\"}}\n",
        "例.网\n",
        "true\n",
        "true\n",
        "true\n",
        "true\n",
        "INI 无效：节前键\n",
        "INI 无效：节头未闭合\n",
        "INI 无效：空节名\n",
        "INI 无效：DEFAULT 节裁弃（v1 无回退语义）\n",
        "INI 无效：节重定义：网\n",
        "INI 无效：键行缺分隔符\n",
        "INI 无效：空键\n",
        "INI 无效：键重定义：网 的 键\n",
        "INI 无效：续行裁弃（缩进行）\n",
        "INI 无效：编 不收节名内括号或换行\n",
        "INI 无效：编 不收键内分隔符或换行\n",
        "INI 无效：编 不收换行值
",
        "INI 无效：解 需要文字，得到 数
",
        "INI 无效：编 需要字典，得到 数
",
        "INI 无效：编 的节值需要字典，得到 数
",
        "INI 无效：编 的值需要文字，得到 数",
    );
    assert_eq!(combined(&t), want, "INI 库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D163 标准库 数学：库/数学.tsnow（任意精度整数域——isqrt Newton 迭
/// 代 y≥x 终止／gcd·lcm 负数取绝对值／comb 对称化乘式／素性奇数试除／
/// 阶乘。Python math 黄金对照本机逐字同文——D163 批台账记）。树/VM 逐
/// 字：黄金十三连／错误五面／边界八面。
#[test]
fn d163_math_library() {
    let lib = std::fs::read_to_string("库/数学.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_math");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("数学.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 数学 = 【数学.tsnow】
",
        "文本：数学.整平方根(2 ^ 100)
",
        "文本：数学.整平方根(2 ^ 100 - 1)
",
        "文本：数学.整平方根(17)
",
        "文本：数学.整平方根(0)
",
        "文本：数学.整平方根(1)
",
        "文本：数学.整平方根(16.0)
",
        "文本：数学.最大公约数(1071, 462)
",
        "文本：数学.最大公约数(0, 0)
",
        "文本：数学.最大公约数(-12, 18)
",
        "文本：数学.最小公倍数(4, 6)
",
        "文本：数学.最小公倍数(0, 5)
",
        "文本：数学.组合(100, 50)
",
        "文本：数学.组合(5, 7)
",
        "文本：数学.组合(5, -1)
",
        "文本：数学.素性(2147483647)
",
        "文本：数学.素性(2147483645)
",
        "文本：数学.素性(97)
",
        "文本：数学.素性(1)
",
        "文本：数学.阶乘(20)
",
        "文本：数学.阶乘(0)
",
        "文本：数学.绝对值(-2.5)
",
        "文本：数学.绝对值(-3)
",
        "文本：数学.整平方根(数学.整平方根(1000000) * 数学.整平方根(1000000)) == 数学.整平方根(1000000)
",
        "尝试 { 数学.整平方根(-1) } 接住 (e) { 文本：e }
",
        "尝试 { 数学.整平方根(2.5) } 接住 (e) { 文本：e }
",
        "尝试 { 数学.组合(5, 2.5) } 接住 (e) { 文本：e }
",
        "尝试 { 数学.阶乘(-2) } 接住 (e) { 文本：e }
",
        "尝试 { 数学.绝对值(【文】) } 接住 (e) { 文本：e }
",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d163");
    let want = concat!(
        "1125899906842624
",
        "1125899906842623
",
        "4
",
        "0
",
        "1
",
        "4
",
        "21
",
        "0
",
        "6
",
        "12
",
        "0
",
        "100891344545564193334812497256
",
        "0
",
        "0
",
        "true
",
        "false
",
        "true
",
        "false
",
        "2432902008176640000
",
        "1
",
        "2.5
",
        "3
",
        "true
",
        "数学 无效：负数无整数平方根
",
        "数学 无效：整平方根 需要整数，得到 2.5
",
        "数学 无效：组合 需要整数，得到 2.5
",
        "数学 无效：负数无阶乘
",
        "数学 无效：绝对值 需要数，得到 文字",
    );
    assert_eq!(combined(&t), want, "数学库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D165 标准库 差异：库/差异.tsnow（行级 LCS diff——DP 回溯删除优先
/// tie-break；difflib 分歧记账——Ratcliff-Obershelp 非最小 vs 本库最小）。
/// 树/VM 逐字：LCS 脚本逐字／往返／恒等／空界／严校三 die。
#[test]
fn d165_diff_library() {
    let lib = std::fs::read_to_string("库/差异.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_diff");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("差异.tsnow"), &lib).unwrap();
    // 数据文件法（d133 同款——驱动零转义；新/丙乙丙 无尾终止符＝应用 归一形）
    std::fs::write(d.join("旧.txt"), "甲
乙
丙
丁
戊
").unwrap();
    std::fs::write(d.join("新.txt"), "甲
丙
丁己
戊
庚").unwrap();
    std::fs::write(d.join("新行.txt"), "新
行").unwrap();
    std::fs::write(d.join("丙乙.txt"), "丙
乙").unwrap();
    std::fs::write(d.join("丙乙丙.txt"), "丙
乙
丙").unwrap();
    let main = concat!(
        "库 差异 = 【差异.tsnow】
",
        "名 旧 = 读文件(【build/vm-sandbox/tiku_diff/旧.txt】)
",
        "名 新 = 读文件(【build/vm-sandbox/tiku_diff/新.txt】)
",
        "名 本 = 差异.行差(旧, 新)
",
        "文本：长度(本)
",
        "循环 步 于 本 {
",
        "  文本：步【0】 + 步【1】
",
        "}
",
        "文本：差异.应用(旧, 本) == 新
",
        "文本：差异.行差(【同文】, 【同文】)
",
        "文本：差异.应用(【】, 差异.行差(【】, 读文件(【build/vm-sandbox/tiku_diff/新行.txt】)))
",
        "文本：差异.应用(读文件(【build/vm-sandbox/tiku_diff/丙乙.txt】), 差异.行差(读文件(【build/vm-sandbox/tiku_diff/丙乙.txt】), 读文件(【build/vm-sandbox/tiku_diff/丙乙丙.txt】))) == 读文件(【build/vm-sandbox/tiku_diff/丙乙丙.txt】)
",
        "尝试 { 差异.应用(【甲】, [[【同】, 【甲】], [【同】, 【乙】]]) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【甲】, [[【同】, 【乙】]]) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【甲】, [[【改】, 【乙】]]) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.行差(1, 2) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【a\\nb】, []) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【a\\nb】, [[【同】, 【a】]]) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【a】, 5) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【a】, [[【同】]]) } 接住 (e) { 文本：e }
",
        "尝试 { 差异.应用(【】, [[【增】, 5]]) } 接住 (e) { 文本：e }
",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d165");
    let want = concat!(
        "7
",
        "同甲
",
        "删乙
",
        "同丙
",
        "删丁
",
        "增丁己
",
        "同戊
",
        "增庚
",
        "true
",
        "[[\"同\", \"同文\"]]
",
        "新
行
",
        "true
",
        "差异 无效：脚本越界（第 1 行）
",
        "差异 无效：脚本与原文不符
",
        "差异 无效：未知操作：改
",
        "差异 无效：行差 需要文字，得到 数 与 数
",
        "差异 无效：脚本未覆盖原文（剩余 2 行）
",
        "差异 无效：脚本未覆盖原文（剩余 1 行）
",
        "差异 无效：应用 需要数组脚本，得到 数
",
        "差异 无效：脚本步需要 [操作, 行]
",
        "差异 无效：脚本行需要文字，得到 数",
    );
    assert_eq!(combined(&t), want, "差异库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D159 错误文单源对账（方案 B·错误文一——零换种：错误文.tsnow 不进
/// 自举链，种子不变）。六态：自举/错误文.tsnow 求值（键＋核心文逐行）==
/// runtime.rs MSG_* 常量剥「原生运行时：」前缀逐字（源文扫描——D153 对
/// cgen.tsnow:12882 同法）。七态：共享面 213 条核心文在宿主源
/// （interp/vm/builtins/ops/bytecode/parser/lexer/main）covers——任一侧
/// 改词即红。独有面 25 条（原生自有站点＋宿主 format! 模板族）免七态。
#[test]
fn d159_errmsg_source() {
    // ── 六态之 Oracle：runtime.rs MSG_* 常量源文扫描（零依赖手滚）──
    let rt = std::fs::read_to_string("src/native/runtime.rs").unwrap();
    let mut native: Vec<(String, String)> = vec![];
    let mut rest = rt.as_str();
    while let Some(k) = rest.find("pub const MSG_") {
        let after = &rest[k + "pub const ".len()..];
        let name_end = after.find(':').expect("MSG 名无冒号");
        let name = after[..name_end].to_string();
        let tail = &after[name_end..];
        let eq = tail.find('=').expect("MSG 无赋值");
        let sq = tail[eq + 1..].trim_start();
        assert!(sq.starts_with('"'), "MSG {} 非字面量", name);
        let cs: Vec<(usize, char)> = sq.char_indices().collect();
        let mut val = String::new();
        let mut i = 1usize; // cs[0]＝开引号
        let mut end = None;
        while i < cs.len() {
            let (bi, c) = cs[i];
            if c == '"' {
                end = Some(bi);
                break;
            }
            if c == '\\' {
                let (_, e) = cs[i + 1];
                match e {
                    '"' => val.push('"'),
                    '\\' => val.push('\\'),
                    other => panic!("MSG {} 含未备转义：{:?}", name, other),
                }
                i += 2;
                continue;
            }
            val.push(c);
            i += 1;
        }
        let core = val
            .strip_prefix("原生运行时：")
            .unwrap_or(&val)
            .to_string();
        native.push((name.trim_start_matches("MSG_").to_string(), core));
        rest = &sq[end.expect("MSG 串未闭合") + 1..];
    }
    assert_eq!(native.len(), 259, "MSG_* 常量数漂移——错误文.tsnow 与审计须同批");

    // ── 七态之前置：宿主源读入＋分区（共享面＝宿主同文；独有面＝其余）──
    let host_files = [
        "src/interp.rs",
        "src/vm.rs",
        "src/builtins.rs",
        "src/ops.rs",
        "src/bytecode.rs",
        "src/parser.rs",
        "src/lexer.rs",
        "src/main.rs",
    ];
    let host: Vec<String> = host_files
        .iter()
        .map(|f| std::fs::read_to_string(f).unwrap())
        .collect();
    let mut shared: Vec<&(String, String)> = vec![];
    let mut alone: Vec<&(String, String)> = vec![];
    for row in &native {
        if host.iter().any(|h| h.contains(row.1.as_str())) {
            shared.push(row);
        } else {
            alone.push(row);
        }
    }
        // D213：spawn_args/spawn_command 共享助抽取后，RUN 族宿主面改 name 参数化
    // 动态 format（"{} 的第一参数…"）——runtime MSG_RUN_* 静态核心不再逐字出现
    // 于宿主源 → 7 面移入独有（EXX 族面入共享补偿部分）——以实测为准
    assert_eq!(shared.len(), 214, "共享面漂移——错误文.tsnow 与审计须同批");
    assert_eq!(alone.len(), 45, "独有面漂移——错误文.tsnow 与审计须同批");

    // ── 六态：错误文.tsnow 求值逐字（表驱动打印；表序＝共享后独有）──
    let src = std::fs::read_to_string("自举/错误文.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_errmsg");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("错误文.tsnow"), &src).unwrap();
    let main = concat!(
        "库 错误文 = 【错误文.tsnow】
",
        "文本：长度(错误文.错误文)
",
        "文本：长度(错误文.独有文)
",
        "循环 行 于 错误文.错误文 {
",
        "  文本：行【0】
",
        "  文本：行【1】
",
        "}
",
        "循环 行 于 错误文.独有文 {
",
        "  文本：行【0】
",
        "  文本：行【1】
",
        "}
",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d159");
    let mut rows: Vec<String> = vec!["214".into(), "45".into()];
    for (k, c) in shared.iter().chain(alone.iter()) {
        rows.push(k.clone());
        rows.push(c.clone());
    }
    let want = rows.join("\n");
    let got = combined(&t);
    if got != want {
        let gl: Vec<&str> = got.lines().collect();
        let wl: Vec<&str> = want.lines().collect();
        for i in 0..gl.len().max(wl.len()) {
            let a = gl.get(i).copied().unwrap_or("<无>");
            let b = wl.get(i).copied().unwrap_or("<无>");
            if a != b {
                panic!(
                    "错误文漂移于第 {} 行：表={:?} 原生={:?}",
                    i + 1,
                    a,
                    b
                );
            }
        }
        panic!("错误文尾差：表 {} 行 / 原生 {} 行", gl.len(), wl.len());
    }
    assert_eq!(combined(&t), combined(&v), "树/VM");

    // ── 七态：共享面 213 条核心文在宿主源 covers（独有面免——已判）──
    for (k, c) in &shared {
        assert!(
            host.iter().any(|h| h.contains(c.as_str())),
            "共享错误文宿主失锚：{} = {}",
            k,
            c
        );
    }

    // ── 八态（D161 阶段 2）：码规则串 == errcode.rs RULES 规范连结——
    // cgen.tsnow 消费此串（库 错误文 → 码规则表），分类契约三端单源。
    let er = std::fs::read_to_string("src/errcode.rs").unwrap();
    let blk_start = er.find("const RULES").expect("RULES 块");
    let blk_end = er[blk_start..].find("];").expect("RULES 块尾") + blk_start;
    let block = &er[blk_start..blk_end];
    let mut canon = String::new();
    let mut rest2 = block;
    while let Some(k) = rest2.find("(\"") {
        let after = &rest2[k + 2..];
        let e1 = after.find('"').expect("模式未闭合");
        let pat = &after[..e1];
        let after2 = &after[e1 + 1..]; // "， \"码\"), …"
        let q1 = after2.find('"').expect("码未开");
        let slug_part = &after2[q1 + 1..];
        let e2 = slug_part.find('"').expect("码未闭合");
        if !canon.is_empty() {
            canon.push(',');
        }
        canon.push_str(pat);
        canon.push('@');
        canon.push_str(&slug_part[..e2]);
        rest2 = &slug_part[e2 + 1..];
    }
    assert_eq!(canon.chars().count(), 1171, "RULES 规范串长度漂移——错误文.tsnow 与审计须同批（D177：列目录失败 +1 slug；D179：环境变量不存在/当前目录失败 +2 规则；D180：读链接失败/取大小失败 +2 规则；D181：取修改时间失败 +1 规则；D185：改目录失败 +1 规则；D196：运行失败 +1 规则；D200：环境变量无效 +3 规则；D201：4 个参数/运行目录无效 +2 规则；D213：出口失败/出口目录无效 +2 规则；之二十一：5 个参数 +1 规则）");
    // cgen 消费面：库 引在、旧内联串已除
    let cg = std::fs::read_to_string("自举/cgen.tsnow").unwrap();
    assert!(cg.contains("库 错误文 = 【错误文.tsnow】"), "cgen 未消费错误文");
    assert!(!cg.contains("除以零@除零"), "cgen 残留内联码规则串");
    // ── 九态（D164·错误文三）：cgen 内联文案集 covers——第三副本机器
    // 锁定（宿主⑦／原生常量⑥／自举 cgen⑨——单源纪律四副本闭环）。
    // DEEPPRINT 豁免：原生运行时防御位（宿主 dump 面无此站点——D159 独有
    // 面 25 同族），cgen 编译时面无对应发射点。
    let mut miss9: Vec<&str> = vec![];
    for (k, c) in &native {
        let with_prefix = format!("原生运行时：{}", c);
        if !cg.contains(&with_prefix) && !cg.contains(c.as_str()) {
            miss9.push(k);
        }
    }
    assert_eq!(
        miss9,
        vec!["DEEPPRINT"],
        "cgen 文案覆盖漂移（豁免外缺：{:?}）",
        miss9
    );

    // 表求值：码规则串逐字
    let main8 = concat!(
        "库 错误文 = 【错误文.tsnow】
",
        "文本：错误文.码规则串
",
    );
    std::fs::write(d.join("主8.tsnow"), main8).unwrap();
    let (t8, v8) = run_both_path(&d.join("主8.tsnow"), "d159-8");
    assert_eq!(combined(&t8), canon, "码规则串漂移（表 vs errcode.rs）");
    assert_eq!(combined(&t8), combined(&v8), "树/VM");
}

/// D213 审查修复：出口 环境表项名/值类型错——消息名随内置（宿主 spawn_args
/// name 参数化；原生/镜像曾复用 RUN_PNTYP/PVTYP 印「运行」与宿主分裂，补
/// EXX_PNTYP/PVTYP 三端同文）。树/VM 行为锚；原生面由 d159 常量＋cgen 覆盖
/// ＋换种 fixpoint 锁定（原生预检 faccessat 在环境校验前，行为探针需真实可执行
/// 文件，故以结构锁代行为锁）。
#[test]
fn d213_exit_env_msg() {
    let (t, v) = run_both(
        "尝试 { 出口(【x】, [], [[1, 2]]) } 接住 (e) { 文本：e }\n尝试 { 出口(【x】, [], [[【k】, 2]]) } 接住 (e) { 文本：e }",
        "d213_exit_env",
    );
    let want = "出口 的环境表项名需要是文字，得到 数\n出口 的环境表项值需要是文字，得到 数";
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
}

/// D215：拒绝采样消模偏置——保序列黄金对拍（Python 原型独立计算，D051）。
/// 裸模曾使 2^64 % range 个尾值偏多；拒绝采样 x≥2^64−(2^64%range) 重抽。
/// 保序列立法：2 的幂不拒绝、小范围拒绝概率天文级低——Q084 冻结序列不变。
#[test]
fn d215_random_rejection_golden() {
    let _rng = common::rng_guard();
    let cases = [
        ("设种子(42)\n循环 i 从 1 到 8 { 文本：随机(0, 2) }", "2\n2\n2\n1\n2\n2\n2\n0"),
        ("设种子(100)\n循环 i 从 1 到 8 { 文本：随机(1, 6) }", "4\n5\n2\n5\n4\n5\n2\n1"),
        ("设种子(7)\n循环 i 从 1 到 8 { 文本：随机(0, 9) }", "0\n5\n2\n3\n4\n1\n4\n1"),
        ("设种子(42)\n循环 i 从 1 到 5 { 文本：随机(1, 6) }", "6\n3\n6\n5\n6"),
    ];
    for (src, want) in cases {
        let (t, v) = run_both(src, "d215");
        assert_eq!(combined(&t), want, "树：{}", src);
        assert_eq!(combined(&v), want, "VM：{}", src);
    }
}

/// D218 标准库 JSON 美化：缩进域 1..8（整数空格／纯空格/制表符文字），空白不承载
/// 语义。黄金参照＝Python json.dumps(ensure_ascii=False, indent=2/4/"\t") 逐字
/// （空容器单行、键序插入序、无尾随换行、": " 分隔——Python/Go/JS 三家同判；
/// Python 2.0→"2.0" 与本库「整数形浮点编作 2」的既有 D132 分歧不在此列）。
/// 恒等式：编(解(美化(v))) == 编(v)（空白零语义）；美化(解(编(v))) == 美化(v)。
/// die 面：0/9/2.5/空文字/非法字符/真假值/函数——逐字。
/// 树/VM 双后端逐字；原生链已由 构建.sh 程序 手probe 同输出（库不进链）。
#[test]
fn d218_json_pretty() {
    let lib = std::fs::read_to_string("库/JSON.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_json_pretty");
    std::fs::create_dir_all(d.join("库")).unwrap();
    std::fs::write(d.join("库/JSON.tsnow"), &lib).unwrap();
    let main = r#"库 JSON = 【库/JSON.tsnow】
名 v = {【a】: [1, 真, 【好】], 【b】: {}, 【c】: [], 【d】: {【x】: 空}}
文本：JSON.美化(v)
文本：【===】
文本：JSON.美化(v, 4)
文本：【===】
文本：JSON.美化(v, 字符(9))
文本：【===】
文本：JSON.美化({}, 2)
文本：JSON.美化([], 2)
文本：JSON.美化(1, 2)
文本：JSON.美化(2.0, 2)
文本：JSON.美化(【x】, 2)
名 s = 连接([【a"b】, 字符(92), 【c】, 字符(10), 【d】, 字符(9), 【e】, 字符(1), 【中】], 【】)
文本：JSON.美化(s, 2)
文本：JSON.编(JSON.解(JSON.美化(v, 2))) == JSON.编(v)
文本：JSON.美化(JSON.解(JSON.编(v)), 2) == JSON.美化(v, 2)
尝试 { JSON.美化(v, 0) } 接住 (e) { 文本：e }
尝试 { JSON.美化(v, 9) } 接住 (e) { 文本：e }
尝试 { JSON.美化(v, 2.5) } 接住 (e) { 文本：e }
尝试 { JSON.美化(v, 【】) } 接住 (e) { 文本：e }
尝试 { JSON.美化(v, 【  x】) } 接住 (e) { 文本：e }
尝试 { JSON.美化(v, 真) } 接住 (e) { 文本：e }
尝试 { JSON.美化(函数() { 结果 1 }, 2) } 接住 (e) { 文本：e }
"#;
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d218");
    let want = concat!(
        "{\n",
        "  \"a\": [\n",
        "    1,\n",
        "    true,\n",
        "    \"好\"\n",
        "  ],\n",
        "  \"b\": {},\n",
        "  \"c\": [],\n",
        "  \"d\": {\n",
        "    \"x\": null\n",
        "  }\n",
        "}\n",
        "===\n",
        "{\n",
        "    \"a\": [\n",
        "        1,\n",
        "        true,\n",
        "        \"好\"\n",
        "    ],\n",
        "    \"b\": {},\n",
        "    \"c\": [],\n",
        "    \"d\": {\n",
        "        \"x\": null\n",
        "    }\n",
        "}\n",
        "===\n",
        "{\n",
        "\t\"a\": [\n",
        "\t\t1,\n",
        "\t\ttrue,\n",
        "\t\t\"好\"\n",
        "\t],\n",
        "\t\"b\": {},\n",
        "\t\"c\": [],\n",
        "\t\"d\": {\n",
        "\t\t\"x\": null\n",
        "\t}\n",
        "}\n",
        "===\n",
        "{}\n",
        "[]\n",
        "1\n",
        "2\n",
        "\"x\"\n",
        "\"a\\\"b\\\\c\\nd\\te\\u0001中\"\n",
        "true\n",
        "true\n",
        "JSON 无效：美化的缩进需要 1..8（要紧凑请用 编）\n",
        "JSON 无效：美化的缩进需要 1..8（要紧凑请用 编）\n",
        "JSON 无效：美化的缩进需要整数或文字，得到 数\n",
        "JSON 无效：美化的缩进需要 1..8 个空格/制表符\n",
        "JSON 无效：美化的缩进只收空格与制表符\n",
        "JSON 无效：美化的缩进需要整数或文字，得到 真假值\n",
        "JSON 只收 数/文字/真假值/空/数组/字典，得到 函数"
    );
    assert_eq!(combined(&t), want, "树意向（Python 黄金）");
    assert_eq!(combined(&t), combined(&v), "树/VM 逐字同");
}



/// D155 标准库哈希：SHA-256（FIPS 180-4——库形态第十四件，纯昙雪零
/// 工具链）。黄金参照＝Python hashlib 四向量互证（NIST 标准测试值）。
/// 位运算六件深度实战——每轮 位与×5＋位异或×5＋右移×4＋位反×1＋
/// 左移×ROTR 内＋位或×2，64 轮×块数。掩码 _掩 32 位域钳制。
/// 树/VM 双后端逐字。
#[test]
fn d155_hash_library() {
    let lib = std::fs::read_to_string("库/哈希.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_hash");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("哈希.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 哈希 = 【哈希.tsnow】\n",
        "文本：哈希.摘要([])\n",
        "文本：哈希.摘要([97, 98, 99])\n",
        "文本：哈希.摘要([72, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100])\n",
        "文本：哈希.摘要([49, 50, 51, 52, 53, 54, 55, 56, 57])\n",
        "尝试 { 哈希.摘要([256]) } 接住 (e) { 文本：e }\n",
        "文本：哈希.摘要(【x】)\n",
        "文本：哈希.摘要(【中英双语】)\n",
        "尝试 { 哈希.摘要(真) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d155");
    let want = concat!(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
        "64ec88ca00b268e5ba1a35678a1b5316d212f4f366b2477232534a8aeca37f3c\n",
        "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225\n",
        "哈希 无效：只收字节（0..255），得到 256\n",
        "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881\n",
        "c124c318b648fd465c63205d08d11b10a9de2dc12e322841dd55d010d5a5d8f6\n",
        "哈希 无效：需要文字或字节组，得到 真假值",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D194 哈希扩员：键摘要（HMAC-SHA256，RFC 2104／FIPS 198）——RFC 4231 七向量
/// （case2/5/6/7 走文字宽读路径，case1/3/4 走字节组；case6/7 走长键先哈希）＋
/// 空键（RFC 宽读）＋类型/字节域错误面逐字＋摘要 宽读（D194——文字按 UTF-8）。
/// 树/VM 双后端逐字；向量经本机 Python hmac 黄金对照（取证在案）。
#[test]
fn d194_hmac_library() {
    let lib = std::fs::read_to_string("库/哈希.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_hmac");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("哈希.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 哈希 = 【哈希.tsnow】\n",
        "函数 同组(n, b) {\n",
        "  名 r = []\n",
        "  循环 i 从 1 到 n {\n",
        "    追加(r, b)\n",
        "  }\n",
        "  结果 r\n",
        "}\n",
        "函数 升组(n) {\n",
        "  名 r = []\n",
        "  循环 i 从 1 到 n {\n",
        "    追加(r, i)\n",
        "  }\n",
        "  结果 r\n",
        "}\n",
        "文本：哈希.键摘要(同组(20, 11), [72, 105, 32, 84, 104, 101, 114, 101])\n",
        "文本：哈希.键摘要(【Jefe】, 【what do ya want for nothing?】)\n",
        "文本：哈希.键摘要(同组(20, 170), 同组(50, 221))\n",
        "文本：哈希.键摘要(升组(25), 同组(50, 205))\n",
        "文本：哈希.键摘要(同组(20, 12), 【Test With Truncation】)\n",
        "文本：哈希.键摘要(同组(131, 170), 【Test Using Larger Than Block-Size Key - Hash Key First】)\n",
        "文本：哈希.键摘要(同组(131, 170), 【This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.】)\n",
        "文本：哈希.键摘要([], 【msg】)\n",
        "尝试 { 哈希.键摘要(1, 【x】) } 接住 (e) { 文本：e }\n",
        "尝试 { 哈希.键摘要(【k】, [300]) } 接住 (e) { 文本：e }\n",
        "尝试 { 哈希.键摘要(【k】, 2.5) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d194");
    let want = concat!(
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7\n",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843\n",
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe\n",
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b\n",
        "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5\n",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54\n",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2\n",
        "5f576a8d68fe4fb7eb823227246353c0870c3b0e878997341db1226b4bd88d61\n",
        "哈希 无效：需要文字或字节组，得到 数\n",
        "哈希 无效：只收字节（0..255），得到 300\n",
        "哈希 无效：需要文字或字节组，得到 数",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D156 集合扩员：集合代数四则＋三谓词＋反转＋压平（库/集合.tsnow
/// 扩员——纯函数式，所有操作先全去重输入）。树/VM 双后端逐字。
#[test]
fn d156_set_algebra() {
    let lib = std::fs::read_to_string("库/集合.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_setalg");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("集合.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 集合 = 【集合.tsnow】\n",
        "文本：集合.并([1, 2], [2, 3])\n",
        "文本：集合.交([1, 2, 3], [2, 3, 4])\n",
        "文本：集合.差([1, 2, 3], [2, 3])\n",
        "文本：集合.对称差([1, 2], [2, 3])\n",
        "文本：集合.子集判([1, 2], [1, 2, 3])\n",
        "文本：集合.子集判([1, 4], [1, 2, 3])\n",
        "文本：集合.超集判([1, 2, 3], [1, 2])\n",
        "文本：集合.不相交判([1], [2])\n",
        "文本：集合.不相交判([1], [1])\n",
        "文本：集合.反转([1, 2, 3])\n",
        "文本：集合.压平([[1, 2], [3], 4, [5]])\n",
        "文本：集合.并([], [])\n",
        "文本：集合.交([], [1])\n",
        "文本：集合.差([1], [])\n",
        "文本：集合.对称差([], [])\n",
        "文本：集合.子集判([], [1])\n",
        "文本：集合.不相交判([], [])\n",
        "文本：集合.并([【a】, 【b】], [【b】, 【c】])\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d156");
    let want = concat!(
        "[1, 2, 3]\n",
        "[2, 3]\n",
        "[1]\n",
        "[1, 3]\n",
        "true\n",
        "false\n",
        "true\n",
        "true\n",
        "false\n",
        "[3, 2, 1]\n",
        "[1, 2, 3, 4, 5]\n",
        "[]\n",
        "[]\n",
        "[1]\n",
        "[]\n",
        "true\n",
        "true\n",
        "[\"a\", \"b\", \"c\"]",
    );
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D167：`个参数` 规则收窄——「第一个参数」型类型错不得再被分类为 参数个数。
#[test]
fn d167_arg_type_code() {
    let cases = [
        ("尝试 { 追加(0, 0) } 接住 (e, 码) { 文本：码 }", "参数类型"),
        ("尝试 { 弹出(0) } 接住 (e, 码) { 文本：码 }", "参数类型"),
        ("尝试 { 长度(1, 2) } 接住 (e, 码) { 文本：码 }", "参数个数"),
    ];
    for (src, want) in cases {
        let (t, v) = run_both(src, "d167");
        assert_eq!(combined(&t), want, "{}", src);
        assert_eq!(combined(&t), combined(&v), "{}", src);
    }
}

/// D166：内置签名表 arity 行为围栏——46 条逐条对运行时实参检查。
/// stdin 两件只做错误 arity 面（有效调用会读进程 stdin，测试环境可能阻塞）；
/// 其余 44 条：min/max 有效面不得为 参数个数，边界外必须为 参数个数
/// （D167 规则收窄后按**码**判——类型错不再被 arity 规则吞掉）。
#[test]
fn d166_builtin_sig_arity() {
    use tansnow::builtins::BUILTIN_SIGS;
    let src = |name: &str, n: usize, catch: &str| -> String {
        let args = vec!["0"; n].join(", ");
        format!(
            "尝试 {{ 文本：{}({}) }} 接住 (e, 码) {{ 文本：{} }}",
            name, args, catch
        )
    };
    let run = |src: &str| combined(&run_both(src, "d166arity").0);
    for s in BUILTIN_SIGS {
        if s.name == "标准输入" || s.name == "读行" {
            let out = run(&src(s.name, 1, "码"));
            assert_eq!(out, "参数个数", "{} 错误 arity 面", s.name);
            continue;
        }
        let out = run(&src(s.name, s.min, "码"));
        assert_ne!(
            out, "参数个数",
            "{} 有效 arity {} 被拒：{}",
            s.name, s.min, out
        );
        if s.min > 0 {
            let out = run(&src(s.name, s.min - 1, "码"));
            assert_eq!(out, "参数个数", "{} 少参未被拒：{}", s.name, out);
        }
        if s.max != usize::MAX {
            let out = run(&src(s.name, s.max, "码"));
            assert_ne!(
                out, "参数个数",
                "{} 有效 arity {} 被拒：{}",
                s.name, s.max, out
            );
            let out = run(&src(s.name, s.max + 1, "码"));
            assert_eq!(out, "参数个数", "{} 多参未被拒：{}", s.name, out);
        } else {
            let out = run(&src(s.name, s.min + 2, "码"));
            assert_ne!(
                out, "参数个数",
                "{} 变参 {} 被拒：{}",
                s.name,
                s.min + 2,
                out
            );
        }
    }
}

/// D168 排版库（库/排版.tsnow）：显示宽（UAX #11——W/F＝2、A＝1、Mn/Me/Cf＝0）、
/// 重复/计数/全下标（Go strings 同判）、左/右/居中（宽不足原样）、截断（宽字符
/// 不劈开）、表格（列宽＝最大显示宽；末列默认原样，显式 右/中 仍对齐）。
/// 末 12 行是错误面：类型/非负/单码点/尾宽/行列数/对齐项的逐条文案。
#[test]
fn d168_layout_library() {
    let lib = std::fs::read_to_string("库/排版.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_layout");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("排版.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 排版 = 【排版.tsnow】\n",
        "文本：排版.显示宽(【中文ab】)\n",
        "文本：排版.显示宽(【】)\n",
        "文本：排版.显示宽(【Ａ，。】)\n",
        "文本：排版.显示宽(【😀】)\n",
        "文本：排版.显示宽(【e】 + 字符(769))\n",
        "文本：排版.显示宽(【·】)\n",
        "文本：排版.显示宽(字符(11904) + 字符(65533))\n",
        "文本：排版.重复(【ab】, 3)\n",
        "文本：排版.重复(【x】, 0)\n",
        "文本：排版.计数(【aaa】, 【aa】)\n",
        "文本：排版.计数(【abc】, 【】)\n",
        "文本：排版.计数(【abc】, 【abcd】)\n",
        "文本：排版.全下标(【abc】, 【】)\n",
        "文本：排版.全下标(【aaaa】, 【aa】)\n",
        "文本：排版.全下标(【abc】, 【z】)\n",
        "文本：长度(排版.全下标(【banana】, 【an】)) == 排版.计数(【banana】, 【an】)\n",
        "文本：长度(排版.全下标(【abcd】, 【】)) == 排版.计数(【abcd】, 【】)\n",
        "文本：【[】 + 排版.左对齐(【中文】, 6, 【.】) + 【]】\n",
        "文本：【[】 + 排版.右对齐(【中文】, 6, 【.】) + 【]】\n",
        "文本：【[】 + 排版.居中(【中文】, 7, 【.】) + 【]】\n",
        "文本：【[】 + 排版.居中(【abc】, 8, 【.】) + 【]】\n",
        "文本：【[】 + 排版.左对齐(【abcdef】, 3) + 【]】\n",
        "文本：排版.截断(【中华人民共和国】, 7)\n",
        "文本：排版.截断(【abcdef】, 4)\n",
        "文本：排版.截断(【ab】, 4)\n",
        "文本：排版.截断(【abc】, 1)\n",
        "名 表 = 排版.表格([[【名】, 【数】], [【甲】, 【12】], [【乙】, 【3】]], 【  】, [【左】, 【右】])\n",
        "循环 行 于 拆行(表) { 文本：【[】 + 行 + 【]】 }\n",
        "名 表2 = 排版.表格([[【a】, 【bbbb】], [【aa】, 【c】]])\n",
        "循环 行 于 拆行(表2) { 文本：【[】 + 行 + 【]】 }\n",
        "名 表3 = 排版.表格([[【名】, 【值】], [【甲】, 【1】]], 【 | 】, [【中】, 【中】])\n",
        "循环 行 于 拆行(表3) { 文本：【[】 + 行 + 【]】 }\n",
        "文本：【[】 + 排版.表格([]) + 【]】\n",
        "循环 行 于 拆行(排版.表格([[【独】], [【列】]])) { 文本：【[】 + 行 + 【]】 }\n",
        "尝试 { 排版.重复(【a】, -1) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.左对齐(【a】, -1) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.居中(【a】, 2.5) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.左对齐(【a】, 3, 【　】) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.左对齐(【a】, 3, 【..】) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.截断(【abc】, 0) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.表格([[【a】, 【b】], [【c】]]) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.表格([[【a】]], 【  】, [【左】, 【右】]) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.表格([[【a】]], 【  】, [【斜】]) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.表格([[1]]) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.显示宽(1) } 接住 (e) { 文本：e }\n",
        "尝试 { 排版.全下标(【a】, 1) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d168");
    let want = concat!(
        "6\n",
        "0\n",
        "6\n",
        "2\n",
        "1\n",
        "1\n",
        "3\n",
        "ababab\n",
        "\n",
        "1\n",
        "4\n",
        "0\n",
        "[0, 1, 2, 3]\n",
        "[0, 2]\n",
        "[]\n",
        "true\n",
        "true\n",
        "[中文..]\n",
        "[..中文]\n",
        "[.中文..]\n",
        "[..abc...]\n",
        "[abcdef]\n",
        "中华人…\n",
        "abc…\n",
        "ab\n",
        "…\n",
        "[名  数]\n",
        "[甲  12]\n",
        "[乙   3]\n",
        "[a   bbbb]\n",
        "[aa  c]\n",
        "[名 | 值]\n",
        "[甲 | 1 ]\n",
        "[]\n",
        "[独]\n",
        "[列]\n",
        "排版 无效：重复 需要非负整数，得到 -1\n",
        "排版 无效：左对齐 需要非负整数，得到 -1\n",
        "排版 无效：居中 需要非负整数，得到 2.5\n",
        "排版 无效：填 需要显示宽 1，得到 2\n",
        "排版 无效：填 需要单个码点，得到 2 个\n",
        "排版 无效：截断尾宽 1 超过目标宽 0\n",
        "排版 无效：表格第 2 行列数 1 不等于 2\n",
        "排版 无效：对齐 需要 1 项，得到 2\n",
        "排版 无效：对齐 需要 左/右/中，得到 斜\n",
        "排版 无效：表格 需要文字，得到 数\n",
        "排版 无效：显示宽 需要文字，得到 数\n",
        "排版 无效：全下标 需要文字，得到 数",
    );
    assert_eq!(combined(&t), want, "排版库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D170：写错流（第 47 对）——stderr 裸写。tiku 面钉：arity/类型码（D107
/// 双形态）、**stdout 零污染**（写错流 的产出只走 stderr——tiku 只见 stdout，
/// 因此 stdout 逐字不受它影响即 purity 锚）；stderr 字节内容在
/// phase4_native（模拟器 out2）与 regressions（子进程）两面钉。
#[test]
fn d170_write_stderr() {
    let cases = [
        ("尝试 { 写错流() } 接住 (e, 码) { 文本：码 }", "参数个数"),
        ("尝试 { 写错流(【a】, 【b】) } 接住 (e, 码) { 文本：码 }", "参数个数"),
        ("尝试 { 写错流(1) } 接住 (e, 码) { 文本：码 }", "参数类型"),
        ("尝试 { 写错流(【x】) } 接住 (e, 码) { 文本：码 }", ""),
    ];
    for (src, want) in cases {
        let (t, v) = run_both(src, "d170");
        if want.is_empty() {
            assert_eq!(combined(&t), "", "{}", src);
        } else {
            assert_eq!(combined(&t), want, "{}", src);
        }
        assert_eq!(combined(&t), combined(&v), "{}", src);
    }
    // stdout purity：写错流 不产 stdout（tiku 只裁 stdout——两面锚）
    for src in ["写错流(【e1\\ne2\\n】)\n文本：1", "写错流(【】)\n文本：2"] {
        let (t, v) = run_both(src, "d170");
        let want: Vec<&str> = if src.contains("文本：1") { vec!["1"] } else { vec!["2"] };
        assert_eq!(t.0, want, "{}", src);
        assert!(t.1.is_none(), "{}", src);
        assert_eq!(combined(&t), combined(&v), "{}", src);
    }
}

/// D171：日志库（库形态第十九件）——级别门限＋时间戳行，stderr 通道。
/// tiku 面钉：行() 纯函数逐字（固定秒向量——Python UTC 三算钉死）、级名/
/// 可记/设级/现级（U08 闭包状态访问器）、域验 die 逐字（码＝自定——D107
/// 用户抛出族）、便利件门限静默；stderr 字节面在 native（行() 拼写错流）
/// 与 regressions（真时钟结构锚）。
#[test]
fn d171_log_library() {
    let lib = std::fs::read_to_string("库/日志.tsnow").unwrap();
    let date = std::fs::read_to_string("库/日期.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_log");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("日志.tsnow"), &lib).unwrap();
    std::fs::write(d.join("日期.tsnow"), &date).unwrap();
    let main = concat!(
        "库 日志 = 【日志.tsnow】\n",
        "文本：日志.行(0, 日志.信息级, 【启】)\n",
        "文本：日志.行(86400, 日志.调试级, 【跨日】)\n",
        "文本：日志.行(951782400, 日志.注意级, 【闰日】)\n",
        "文本：日志.行(1765432100, 日志.信息级, 【启动】)\n",
        "文本：日志.行(1765432100.0, 日志.错误级, 【浮点收】)\n",
        "文本：日志.行(-1, 日志.错误级, 【纪前】)\n",
        "文本：日志.行(4102444799, 日志.信息级, 【】)\n",
        "文本：日志.级名(0) + 日志.级名(1) + 日志.级名(2) + 日志.级名(3)\n",
        "文本：日志.可记(日志.调试级)\n",
        "文本：日志.可记(日志.信息级)\n",
        "日志.设级(日志.调试级)\n",
        "文本：日志.现级()\n",
        "文本：日志.可记(日志.调试级)\n",
        "日志.设级(日志.错误级)\n",
        "文本：转字(日志.可记(日志.信息级)) + 【/】 + 转字(日志.可记(日志.错误级))\n",
        "文本：日志.信息(【静默】)\n",
        "文本：日志.错误(【发声】)\n",
        "尝试 { 日志.设级(9) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 日志.级名(2.5) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 日志.行(0, 日志.信息级, 5) } 接住 (e) { 文本：e }\n",
        "尝试 { 日志.设级(【x】) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d171");
    let want = concat!(
        "1970-01-01 00:00:00 [信息] 启\n",
        "1970-01-02 00:00:00 [调试] 跨日\n",
        "2000-02-29 00:00:00 [注意] 闰日\n",
        "2025-12-11 05:48:20 [信息] 启动\n",
        "2025-12-11 05:48:20 [错误] 浮点收\n",
        "1969-12-31 23:59:59 [错误] 纪前\n",
        "2099-12-31 23:59:59 [信息] \n",
        "调试信息注意错误\n",
        "false\n",
        "true\n",
        "0\n",
        "true\n",
        "false/true\n",
        "空\n",
        "空\n",
        "日志 无效：级别需要 0..3（调试级..错误级），得到 9\n",
        "自定\n",
        "日志 无效：级别需要整数，得到 2.5\n",
        "自定\n",
        "日志 无效：消息需要是文字，得到 数\n",
        "日志 无效：级别需要整数，得到 文字",
    );
    assert_eq!(combined(&t), want, "日志库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D172：数据结构库（库形态第二十件）——堆（优先队列）＋队列。
/// tiku 面钉：堆化/压/弹/顶/长 全序逐字（min-heap）；**键恰一次**（计数器
/// 键——弹不重算，D108b 同门）；**强异常安全**（键失败堆/输入组不变）；
/// 混型键经 < 自然传播；原地别名（D043）；空堆/空队 die 逐字（码 自定）；
/// 队 FIFO＋全排空归零复用＋head 不变式（队长）。
#[test]
fn d172_data_structure_library() {
    let lib = std::fs::read_to_string("库/数据结构.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_ds");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("数据结构.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 数 = 【数据结构.tsnow】\n",
        "名 h = 数.堆化([5, 1, 3, 2], 函数(x) { 结果 x })\n",
        "名 出 = []\n",
        "循环 i 从 0 到 数.堆长(h) - 1 { 追加(出, 数.堆弹(h)) }\n",
        "文本：出\n",
        "名 h2 = 数.堆新(函数(x) { 结果 x })\n",
        "数.堆压(h2, 5)\n",
        "数.堆压(h2, 3)\n",
        "数.堆压(h2, 8)\n",
        "数.堆压(h2, 1)\n",
        "文本：数.堆弹(h2)\n",
        "文本：数.堆弹(h2)\n",
        "文本：数.堆顶(h2)\n",
        "数.堆压(h2, 2)\n",
        "数.堆压(h2, 9)\n",
        "名 清 = []\n",
        "循环 i 从 0 到 数.堆长(h2) - 1 { 追加(清, 数.堆弹(h2)) }\n",
        "文本：清\n",
        "名 词 = 数.堆化([[【甲】, 3], [【乙】, 1], [【丙】, 2]], 函数(p) { 结果 p[1] })\n",
        "文本：数.堆弹(词)[0] + 数.堆弹(词)[0] + 数.堆弹(词)[0]\n",
        "名 果 = 数.堆化([【梨】, 【苹】, 【蕉】], 函数(x) { 结果 x })\n",
        "文本：数.堆弹(果) + 数.堆弹(果) + 数.堆弹(果)\n",
        "名 次 = 0\n",
        "函数 计(x) { 次 += 1 结果 x }\n",
        "名 hc = 数.堆化([7, 8, 9], 计)\n",
        "文本：次\n",
        "数.堆压(hc, 10)\n",
        "文本：次\n",
        "数.堆弹(hc)\n",
        "文本：次\n",
        "名 组 = [1, 2]\n",
        "函数 坏(x) { 如果 x < 0 { 错：【坏键】 } 结果 x }\n",
        "尝试 { 数.堆化([1, -1, 2], 坏) } 接住 (e) { 文本：e }\n",
        "文本：组\n",
        "名 hb = 数.堆新(坏)\n",
        "数.堆压(hb, 1)\n",
        "尝试 { 数.堆压(hb, -1) } 接住 (e) { 文本：e }\n",
        "文本：数.堆长(hb)\n",
        "文本：数.堆长(hc)\n",
        "名 hm = 数.堆新(函数(x) { 结果 x })\n",
        "尝试 { 数.堆压(hm, 【文】) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.堆压(hm, 1) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.堆弹(数.堆新(函数(x) { 结果 x })) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 数.堆顶(数.堆新(函数(x) { 结果 x })) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.堆压(1, 2) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.堆化(1, 函数(x) { 结果 x }) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.堆新(3) } 接住 (e) { 文本：e }\n",
        "名 别 = 数.堆化([4, 2], 函数(x) { 结果 x })\n",
        "名 别2 = 别\n",
        "数.堆弹(别)\n",
        "文本：数.堆长(别2)\n",
        "名 q = 数.队新()\n",
        "文本：数.队长(q)\n",
        "数.队进(q, 【甲】)\n",
        "数.队进(q, 【乙】)\n",
        "数.队进(q, 【丙】)\n",
        "文本：数.队长(q)\n",
        "文本：数.队出(q)\n",
        "文本：数.队看(q)\n",
        "文本：数.队长(q)\n",
        "文本：数.队出(q)\n",
        "文本：数.队出(q)\n",
        "尝试 { 数.队出(q) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 数.队看(q) } 接住 (e) { 文本：e }\n",
        "数.队进(q, 【复】)\n",
        "文本：数.队出(q)\n",
        "文本：数.队长(q)\n",
        "名 q2 = 数.队新()\n",
        "名 q3 = q2\n",
        "数.队进(q2, 【共】)\n",
        "文本：数.队出(q3)\n",
        "尝试 { 数.队进(2, 1) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.队出({}) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d172");
    let want = concat!(
        "[1, 2, 3, 5]\n",
        "1\n",
        "3\n",
        "5\n",
        "[2, 5, 8, 9]\n",
        "乙丙甲\n",
        "梨苹蕉\n",
        "3\n",
        "4\n",
        "4\n",
        "坏键\n",
        "[1, 2]\n",
        "坏键\n",
        "1\n",
        "3\n",
        "数 与 文字 不能比大小\n",
        "数据结构 无效：堆已空，无可弹出\n",
        "自定\n",
        "数据结构 无效：堆已空，无可看\n",
        "数据结构 无效：需要堆典（堆新/堆化 的产物）\n",
        "数据结构 无效：堆化的输入需要是数组，得到 数\n",
        "数据结构 无效：键需要是函数，得到 数\n",
        "1\n",
        "0\n",
        "3\n",
        "甲\n",
        "乙\n",
        "2\n",
        "乙\n",
        "丙\n",
        "数据结构 无效：队列已空，无可出\n",
        "自定\n",
        "数据结构 无效：队列已空，无可看\n",
        "复\n",
        "0\n",
        "共\n",
        "数据结构 无效：需要队典（队新 的产物）\n",
        "数据结构 无效：需要队典（队新 的产物）",
    );
    assert_eq!(combined(&t), want, "数据结构库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D173：大小写库（库形态第二十一件）——Unicode 简映射全表。
/// tiku 面钉：**全表对拍驱动**（自举/测设/大小写全表.tsnow——build/gen_case.py
/// 生成，数据源 Python str.upper/lower 1 码点形：点表全量＋区间表三锚
/// lo/中/hi＋未映射自检——程序内自检，败 行含失败码点；计/败 两行裁决）
/// ＋手写面：die 逐字（码 自定）/空串/长度不变式/与 ASCII 内置一致性。
#[test]
fn d173_case_library() {
    let lib = std::fs::read_to_string("库/大小写.tsnow").unwrap();
    let drv = std::fs::read_to_string("自举/测设/大小写全表.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_case");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("大小写.tsnow"), &lib).unwrap();
    std::fs::write(d.join("全表.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("全表.tsnow"), "d173全表");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 2, "驱动应恰两行：{:?}", lines);
    assert!(lines[0].starts_with("计 "), "{:?}", lines);
    let 计: usize = lines[0]
        .trim_start_matches("计 ")
        .parse()
        .unwrap_or(0);
    assert_eq!(计, 1573, "全表查数须精等于真值（运行期计数，防驱动截断）");
    assert_eq!(lines[1], "败 0", "全表对拍有败：{:?}", lines);
    assert_eq!(combined(&t), combined(&v), "树/VM");

    // 手写面：die 逐字＋空串＋长度不变式＋ASCII 内置一致性
    let main = concat!(
        "库 大小写 = 【大小写.tsnow】\n",
        "文本：大小写.大写(【你好 ß é world】)\n",
        "文本：大小写.小写(【Σ İ 中】)\n",
        "文本：长度(大小写.大写(【ẞ ß ﬁ İ 中 123 !】))\n",
        "文本：大小写.大写(【】)\n",
        "文本：大小写.大写(【abc 123】) == 大写(【abc 123】)\n",
        "文本：大小写.小写(【XYZ 456】) == 小写(【XYZ 456】)\n",
        "尝试 { 大小写.大写(5) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 大小写.小写(列(1, 2)) } 接住 (e, 码) { 文本：e 文本：码 }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t2, v2) = run_both_path(&d.join("主.tsnow"), "d173手写");
    let want = concat!(
        "你好 ß É WORLD\n",
        "σ İ 中\n",
        "15\n",
        "\n",
        "true\n",
        "true\n",
        "大小写 无效：需要是文字，得到 数\n",
        "自定\n",
        "大小写 无效：需要是文字，得到 数组\n",
        "自定",
    );
    assert_eq!(combined(&t2), want, "大小写库输出不符");
    assert_eq!(combined(&t2), combined(&v2), "树/VM");
}

/// D183：规范化库——全表对拍驱动（自举/测设/规范化全表.tsnow——生成规范表.py
/// 生成，表源＝词法器标记区提取〔15.1.0〕、真值＝Python unicodedata 16.0.0）：
/// 向量全表覆盖（分解表键∪组合对值∪组合类键∪曲线字母表单字符＋曲线串＋LCG
/// 随机串 3147 组）＋Hangul 全扫（音节 11172 恒等与长度律＋LV 399＋LVT 11172）
/// ——计 28638 为表与真值定影的**精确锚**（D176「d173 计>1500 兜底过宽」之
/// 训：表或向量变即红，强制有意识更新）＋手写面：die 逐字（码 自定）／空串／
/// NFC∘NFD 稳定性／NFD 幂等／U11 形态互认。
#[test]
fn d183_normalization_library() {
    let lib = std::fs::read_to_string("库/规范化.tsnow").unwrap();
    let drv = std::fs::read_to_string("自举/测设/规范化全表.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_norm");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("规范化.tsnow"), &lib).unwrap();
    std::fs::write(d.join("全表.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("全表.tsnow"), "d183全表");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 2, "驱动应恰两行：{:?}", lines);
    assert_eq!(lines[0], "计 28638", "全表查数漂移：{}", lines[0]);
    assert_eq!(lines[1], "败 0", "全表对拍有败：{:?}", lines);
    assert_eq!(combined(&t), combined(&v), "树/VM");

    // 手写面：die 逐字＋空串布尔化（D115 空行盲区）＋稳定性＋U11 形态互认
    let main = concat!(
        "库 规范化 = 【规范化.tsnow】\n",
        "文本：规范化.组合形(【e\u{0301}】)\n",
        "文本：长度(规范化.分解形(【é】))\n",
        "文本：规范化.组合形(【】) == 【】\n",
        "文本：规范化.组合形(【你好 hello Å 中】) == 【你好 hello Å 中】\n",
        "文本：规范化.组合形(规范化.分解形(【Σ Ω İ 1.5 中】)) == 规范化.组合形(【Σ Ω İ 1.5 中】)\n",
        "文本：规范化.组合形(【e\u{0301}】) == 【é】\n",
        "文本：规范化.分解形(规范化.分解形(【é】)) == 规范化.分解形(【é】)\n",
        "尝试 { 规范化.组合形(5) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 规范化.分解形(列(1)) } 接住 (e, 码) { 文本：e 文本：码 }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t2, v2) = run_both_path(&d.join("主.tsnow"), "d183手写");
    let want = concat!(
        "é\n",
        "2\n",
        "true\n",
        "true\n",
        "true\n",
        "true\n",
        "true\n",
        "规范化 无效：需要是文字，得到 数\n",
        "自定\n",
        "规范化 无效：需要是文字，得到 数组\n",
        "自定",
    );
    assert_eq!(combined(&t2), want, "规范化库输出不符");
    assert_eq!(combined(&t2), combined(&v2), "树/VM");
}

/// D174：数据结构库扩员——环（双端队列，真环缓冲）。tiku 面钉：进头环绕
/// （头 7→0→扩容 15→14——扩容后 表 长＝新容 可观测）、进尾扩容序列、
/// 双端混合序逐字、FIFO/LIFO 双序、看头/看尾、全空 头 归零复用、原地别名
/// （D043）、空环 die 族逐字（码 自定）、验典；**扩容垫满不变式**（表 长
/// 恒＝容——D174 探针实锤的漏垫越界即此钉）。
#[test]
fn d174_data_structure_ring() {
    let lib = std::fs::read_to_string("库/数据结构.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_ds174");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("数据结构.tsnow"), &lib).unwrap();
    let main = concat!(
        "库 数 = 【数据结构.tsnow】\n",
        "名 h = 数.环新()\n",
        "循环 i 从 1 到 10 { 数.环进头(h, i) }\n",
        "文本：长度(h[【表】])\n",
        "名 出 = []\n",
        "循环 i 从 0 到 数.环长(h) - 1 { 追加(出, 数.环出头(h)) }\n",
        "文本：出\n",
        "文本：数.环长(h)\n",
        "文本：长度(h[【表】])\n",
        "名 g = 数.环新()\n",
        "循环 i 从 1 到 9 { 数.环进尾(g, i * 11) }\n",
        "文本：长度(g[【表】])\n",
        "名 序 = []\n",
        "循环 i 从 0 到 数.环长(g) - 1 { 追加(序, 数.环出尾(g)) }\n",
        "文本：序\n",
        "名 m = 数.环新()\n",
        "数.环进尾(m, 【甲】)\n",
        "数.环进头(m, 【乙】)\n",
        "数.环进尾(m, 【丙】)\n",
        "数.环进头(m, 【丁】)\n",
        "文本：数.环看头(m)\n",
        "文本：数.环看尾(m)\n",
        "文本：数.环出头(m)\n",
        "文本：数.环出尾(m)\n",
        "文本：数.环出头(m)\n",
        "文本：数.环长(m)\n",
        "数.环进尾(m, 【戊】)\n",
        "文本：数.环出尾(m)\n",
        "文本：数.环出头(m)\n",
        "尝试 { 数.环出尾(m) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 数.环看头(m) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.环看尾(m) } 接住 (e) { 文本：e }\n",
        "尝试 { 数.环进尾(1, 2) } 接住 (e) { 文本：e }\n",
        "名 别 = 数.环新()\n",
        "名 别2 = 别\n",
        "数.环进头(别, 【共】)\n",
        "文本：数.环出头(别2)\n",
        "文本：数.环长(别2)\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d174");
    let want = concat!(
        "16\n",
        "[10, 9, 8, 7, 6, 5, 4, 3, 2, 1]\n",
        "0\n",
        "16\n",
        "16\n",
        "[99, 88, 77, 66, 55, 44, 33, 22, 11]\n",
        "丁\n",
        "丙\n",
        "丁\n",
        "丙\n",
        "乙\n",
        "1\n",
        "戊\n",
        "甲\n",
        "数据结构 无效：环已空，无可出尾\n",
        "自定\n",
        "数据结构 无效：环已空，无可看\n",
        "数据结构 无效：环已空，无可看\n",
        "数据结构 无效：需要环典（环新 的产物）\n",
        "共\n",
        "0",
    );
    assert_eq!(combined(&t), want, "环库输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D175：文件系统面一（删文件/建目录/删目录/改名，48–51 对）——虚拟/沙箱
/// 内闭环（宿主零污染）。tiku 面钉：功能往返（建→改名→删；建目录→删目录）、
/// argc/type/NUL die 族逐字（码表：删文件失败/建目录失败/删目录失败/改名
/// 失败/路径含NUL/参数类型/参数个数）、验证典。
#[test]
fn d175_file_system() {
    let base = "build/vm-sandbox/tiku_fs175";
    let _ = std::fs::create_dir_all(base);
    // 清场（上次残留防误）
    let _ = std::fs::remove_file(format!("{}/r.txt", base));
    let _ = std::fs::remove_file(format!("{}/n.txt", base));
    let _ = std::fs::remove_dir(format!("{}/dir", base));
    let prog = format!(
        concat!(
            "建目录(【{b}/dir】)\n",
            "写文件(【{b}/r.txt】, 【内容\\n】)\n",
            "改名(【{b}/r.txt】, 【{b}/n.txt】)\n",
            "文本：读文件(【{b}/n.txt】)\n",
            "尝试 {{ 读文件(【{b}/r.txt】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "删文件(【{b}/n.txt】)\n",
            "尝试 {{ 读文件(【{b}/n.txt】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "删目录(【{b}/dir】)\n",
            "尝试 {{ 删目录(【{b}/dir】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 删文件(【{b}/不存在】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 建目录(【{b}/dir/子/孙】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 删文件() }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 删文件(1) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 建目录() }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 删目录(【a\0b】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 改名(【a】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 改名(1, 2) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
        ),
        b = base
    );
    let src = format!("{}\n文本：【完】\n", prog);
    let path = std::path::Path::new(base).join("主.tsnow");
    std::fs::write(&path, &src).unwrap();
    let (t, v) = run_both_path(&path, "d175");
    let want = concat!(
        "内容\n\n",
        "读文件失败\n",
        "读文件失败\n",
        "读文件失败\n",
        "读文件失败\n",
        "删目录失败\n",
        "删目录失败\n",
        "删文件失败\n",
        "删文件失败\n",
        "建目录失败\n",
        "建目录失败\n",
        "删文件 需要 1 个参数：删文件(名)\n",
        "参数个数\n",
        "删文件 的参数需要是文字，得到 数\n",
        "参数类型\n",
        "建目录 需要 1 个参数：建目录(名)\n",
        "参数个数\n",
        "文件名不能包含 NUL\n",
        "路径含NUL\n",
        "改名 需要 2 个参数：改名(旧, 新)\n",
        "参数个数\n",
        "改名的第一参数需要是文字，得到 数\n",
        "参数类型\n",
        "完",
    );
    assert_eq!(combined(&t), want, "文件系统面输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D177 文件系统面二：列目录/判在——Go os.ReadDir 收编（返回前按名排序）
/// ＋os.path.exists 语义（faccessat F_OK 跟随链，谓词不 die 失败面）。
/// 列目录＝名字数组按码点序（UTF-8 字节序≡码点序；裸名不含 ./..——
/// Rust std/readdir 同判）；非 UTF-8 名/打开失败 die「列目录失败」（D090
/// 同判）；NUL 照 die（D091）。沙箱闭环零残留；树/VM 逐字。
#[test]
fn d177_list_exists() {
    let base = "build/vm-sandbox/tiku_fs177";
    let _ = std::fs::create_dir_all(base);
    let _ = std::fs::remove_dir_all(format!("{}/dir", base));
    let _ = std::fs::remove_dir_all(format!("{}/empty", base));
    let prog = format!(
        concat!(
            "建目录(【{b}/dir】)\n",
            "写文件(【{b}/dir/b.txt】, 【1\\n】)\n",
            "写文件(【{b}/dir/阿.txt】, 【2\\n】)\n",
            "写文件(【{b}/dir/a.txt】, 【3\\n】)\n",
            "写文件(【{b}/dir/中名.txt】, 【4\\n】)\n",
            "建目录(【{b}/empty】)\n",
            "文本：列目录(【{b}/dir】)\n",
            "文本：列目录(【{b}/empty】)\n",
            "文本：长度(列目录(【{b}/empty】))\n",
            "文本：判在(【{b}/dir/a.txt】)\n",
            "文本：判在(【{b}/dir】)\n",
            "文本：判在(【{b}/无】)\n",
            "尝试 {{ 列目录(【{b}/dir/a.txt】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 列目录(【{b}/无】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 判在(【a\0b】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 列目录() }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 判在() }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 列目录(1) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 判在(真) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "删文件(【{b}/dir/b.txt】)\n",
            "删文件(【{b}/dir/阿.txt】)\n",
            "删文件(【{b}/dir/a.txt】)\n",
            "删文件(【{b}/dir/中名.txt】)\n",
            "删目录(【{b}/dir】)\n",
            "删目录(【{b}/empty】)\n",
        ),
        b = base
    );
    let src = format!("{}\n文本：【完】\n", prog);
    let path = std::path::Path::new(base).join("主.tsnow");
    std::fs::write(&path, &src).unwrap();
    let (t, v) = run_both_path(&path, "d177");
    let want = concat!(
        "[\"a.txt\", \"b.txt\", \"中名.txt\", \"阿.txt\"]\n",
        "[]\n",
        "0\n",
        "true\n",
        "true\n",
        "false\n",
        "列目录失败\n",
        "列目录失败\n",
        "列目录失败\n",
        "列目录失败\n",
        "文件名不能包含 NUL\n",
        "路径含NUL\n",
        "列目录 需要 1 个参数：列目录(路径)\n",
        "参数个数\n",
        "判在 需要 1 个参数：判在(路径)\n",
        "参数个数\n",
        "列目录 的参数需要是文字，得到 数\n",
        "参数类型\n",
        "判在 的参数需要是文字，得到 真假值\n",
        "参数类型\n",
        "完",
    );
    assert_eq!(combined(&t), want, "文件系统面二输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
    // 沙箱终态干净（程序自身只建未删——围栏收尾清场）
    let _ = std::fs::remove_dir_all(format!("{}/dir", base));
    let _ = std::fs::remove_dir_all(format!("{}/empty", base));
}

/// D178 文件系统面三：是目录/是文件——Python os.path.isdir/isfile ＋ Rust
/// Path::is_dir/is_file 收编（newfstatat st_mode 判 S_IFDIR/S_IFREG；跟随链、
/// 谓词不 die 失败面——stat 任何错误→假；FIFO/套接字两问皆假；断链两问皆
/// 假——「existing directory/regular file」语义）。是空/is_empty 同族命名。
/// 沙箱闭环零残留（程序自清理）；树/VM 逐字。
#[test]
fn d178_dir_file() {
    let base = "build/vm-sandbox/tiku_fs178";
    let _ = std::fs::create_dir_all(base);
    let _ = std::fs::remove_dir_all(format!("{}/dir", base));
    let prog = format!(
        concat!(
            "建目录(【{b}/dir】)\n",
            "写文件(【{b}/dir/f.txt】, 【1】)\n",
            "文本：是目录(【{b}/dir】)\n",
            "文本：是文件(【{b}/dir/f.txt】)\n",
            "文本：是目录(【{b}/dir/f.txt】)\n",
            "文本：是文件(【{b}/dir】)\n",
            "文本：是目录(【{b}/无】)\n",
            "文本：是文件(【{b}/无】)\n",
            "尝试 {{ 是目录(1) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 是文件() }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 是目录(【a\0b】) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "尝试 {{ 是文件(真) }} 接住 (e, 码) {{ 文本：e 文本：码 }}\n",
            "删文件(【{b}/dir/f.txt】)\n",
            "删目录(【{b}/dir】)\n",
        ),
        b = base
    );
    let src = format!("{}\n文本：【完】\n", prog);
    let path = std::path::Path::new(base).join("主.tsnow");
    std::fs::write(&path, &src).unwrap();
    let (t, v) = run_both_path(&path, "d178");
    let want = concat!(
        "true\n",
        "true\n",
        "false\n",
        "false\n",
        "false\n",
        "false\n",
        "是目录 的参数需要是文字，得到 数\n",
        "参数类型\n",
        "是文件 需要 1 个参数：是文件(路径)\n",
        "参数个数\n",
        "文件名不能包含 NUL\n",
        "路径含NUL\n",
        "是文件 的参数需要是文字，得到 真假值\n",
        "参数类型\n",
        "完",
    );
    assert_eq!(combined(&t), want, "文件系统面三输出不符");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D179 程序环境面语义矩阵（章 E 四题白名单围栏之外的宿主侧深查）：
/// 三内置 arity/type 闸、缺名码（键缺失——W01 同构）、缺省原值（不限类型）、
/// 快照隔离（写环境列() 返回典不漏回下一次 环境列()）、在场空值与缺名可分。
/// cwd 失效 die 面不可宿主内造（删 cwd 需进程级操作）——发射面由 twin 镜像臂
/// 与 WSL 配方覆盖；调研（2026-11-11）：Go Getenv 空串歧义/Rust vars() panic/
/// PHP false 哨兵均不效仿，取 校 A（可接住 die）＋D101 缺省形。
#[test]
fn d179_env_semantics() {
    common::env_fixtures();
    let run = |src: &str| combined(&run_both(src, "d179env").0);
    // arity/type 闸（与 builtins.rs 文案逐字——d159 审计同批）
    assert_eq!(
        run("尝试 { 当前目录(1) } 接住 (e, 码) { 文本：码 }"),
        "参数个数"
    );
    assert_eq!(run("尝试 { 环境变量(1) } 接住 (e, 码) { 文本：码 }"), "参数类型");
    assert_eq!(run("尝试 { 环境变量() } 接住 (e, 码) { 文本：码 }"), "参数个数");
    assert_eq!(
        run("尝试 { 环境变量(【a】, 1, 2) } 接住 (e, 码) { 文本：码 }"),
        "参数个数"
    );
    assert_eq!(run("尝试 { 环境列(1) } 接住 (e, 码) { 文本：码 }"), "参数个数");
    // 在场值面（夹具——env_fixtures 一次装配）
    assert_eq!(run("文本：环境变量(【昙雪题集】)"), "1");
    // 缺省原值不限类型（Python os.getenv 返原值同法）
    assert_eq!(run("文本：环境变量(【昙雪题集_绝不存在】, 42)"), "42");
    assert_eq!(run("文本：环境变量(【昙雪题集_绝不存在】, [1, 2])"), "[1, 2]");
    // 空值在场 vs 缺名（Go LookupEnv 区分原则）
    assert_eq!(run("文本：环境变量(【昙雪空值】) == 【】"), "true");
    assert_eq!(
        run("尝试 { 文本：环境变量(【昙雪题集_绝不存在】) } 接住 (e, 码) { 文本：码 }"),
        "键缺失"
    );
    // 快照隔离：写返回典不漏回下一次 环境列()（Go Environ「a copy」同义）
    assert_eq!(
        run("名 e = 环境列()\ne【【昙雪题集】】 = 9\n文本：环境列()【【昙雪题集】】"),
        "1"
    );
    assert_eq!(run("名 e = 环境列()\n文本：含(e, 【昙雪空值】)"), "true");
}

/// D180 文件系统面四：是链接/读链接/文件大小——**负面对拍**（宿主树/VM 逐字）。
/// 正面（真链接/断链/跟随）在 phase4_native emu（VFS links 预置）与真机探针——
/// Windows 宿主编译树/VM 时建链需特权（开发者模式/管理员），故此处只钉
/// 「普通文件视角」与 die 族，不在宿主侧造假链。
#[test]
fn d180_symlink_size() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_d180");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("目标.txt"), b"hello").unwrap();
    let run = |src: &str| combined(&run_both(src, "d180").0);
    assert_eq!(
        run("文本：是链接(【build/vm-sandbox/tiku_d180/目标.txt】)"),
        "false"
    );
    assert_eq!(
        run("文本：文件大小(【build/vm-sandbox/tiku_d180/目标.txt】)"),
        "5"
    );
    assert_eq!(
        run("尝试 { 读链接(【build/vm-sandbox/tiku_d180/目标.txt】) } 接住 (e, 码) { 文本：码 }"),
        "读链接失败"
    );
    assert_eq!(
        run("尝试 { 文件大小(【build/vm-sandbox/tiku_d180/无】) } 接住 (e, 码) { 文本：码 }"),
        "取大小失败"
    );
    assert_eq!(run("尝试 { 是链接() } 接住 (e, 码) { 文本：码 }"), "参数个数");
    assert_eq!(
        run("尝试 { 是链接(1) } 接住 (e, 码) { 文本：码 }"),
        "参数类型"
    );
    assert_eq!(
        run("尝试 { 读链接(真) } 接住 (e, 码) { 文本：码 }"),
        "参数类型"
    );
    assert_eq!(
        run("尝试 { 文件大小([1]) } 接住 (e, 码) { 文本：码 }"),
        "参数类型"
    );
}

/// D181 文件系统面五：修改时间（亚秒浮点秒、stat 跟随链、失败 die）＋
/// 库/路径 的绝对/文件类型（纯组合：当前目录＋规整；是链接→目录→文件→其他）。
#[test]
fn d181_mtime_path_library() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_d181");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("t.txt"), b"x").unwrap();
    let run = |src: &str| combined(&run_both(src, "d181").0);
    assert_eq!(
        run("文本：类型(修改时间(【build/vm-sandbox/tiku_d181/t.txt】))"),
        "数"
    );
    assert_eq!(
        run("文本：修改时间(【build/vm-sandbox/tiku_d181/t.txt】) > 0"),
        "true"
    );
    assert_eq!(
        run("文本：时钟() - 修改时间(【build/vm-sandbox/tiku_d181/t.txt】) < 3600"),
        "true"
    );
    assert_eq!(
        run("尝试 { 修改时间(【build/vm-sandbox/tiku_d181/无】) } 接住 (e, 码) { 文本：码 }"),
        "取修改时间失败"
    );
    assert_eq!(
        run("尝试 { 修改时间() } 接住 (e, 码) { 文本：码 }"),
        "参数个数"
    );
    assert_eq!(
        run("尝试 { 修改时间(1) } 接住 (e, 码) { 文本：码 }"),
        "参数类型"
    );

    // 路径库：多文件——lex_in 按主文件目录解析相对库路径
    std::fs::copy("库/路径.tsnow", d.join("路径.tsnow")).unwrap();
    let main = concat!(
        "库 路径 = 【路径.tsnow】\n",
        "文本：路径.尾名(路径.绝对(【a/b】))\n",
        "文本：路径.文件类型(【build/vm-sandbox/tiku_d181】)\n",
        "文本：路径.文件类型(【build/vm-sandbox/tiku_d181/t.txt】)\n",
        "文本：路径.文件类型(【build/vm-sandbox/tiku_d181/无】)\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d181");
    assert_eq!(combined(&t), "b\n目录\n文件\n其他");
    assert_eq!(combined(&t), combined(&v), "d181 路径库 树/VM");
}

/// D186（甲案·词法闭合）：缺省式内创建的闭包，捕获后参同样受可见界约束——
/// 立即调用形与晚绑定形皆回落定义域（曾：树 99／VM＝原生＝空；晚绑定三方＝2）。
/// 同程序钉住 D182 原两案、前参可见、当前参数自身不可见（回归面）。
#[test]
fn d186_default_capture_scope() {
    let src = "名 b = 99\n\
               函数 f(a = 函数() { 结果 b }(), b = 2) { 结果 a }\n\
               文本：f()\n\
               函数 g(a = 函数() { 结果 b }, b = 2) { 结果 a }\n\
               文本：g()()\n\
               函数 f2(a = b, b = 2) { 结果 a }\n\
               文本：f2()\n\
               函数 g2(a = c, c = 2) { 结果 a }\n\
               尝试 { 文本：g2() } 接住 (e) { 文本：e }\n\
               函数 h(a, b = a + 1) { 结果 b }\n\
               文本：h(1)\n\
               函数 前(a = 1, b = 函数() { 结果 a }) { 结果 b() }\n\
               文本：前()\n\
               函数 自(a = 函数() { 结果 a }()) { 结果 a }\n\
               尝试 { 文本：自() } 接住 (e) { 文本：e }\n\
               注释：D188 回审——缺省期被调函数体内的 lambda 不受隐藏集影响\n\
               函数 造() {\n\
                 名 b = 7\n\
                 名 内 = 函数() { 结果 b }\n\
                 结果 内\n\
               }\n\
               函数 f3(a = 造()(), b = 2) { 结果 a }\n\
               文本：f3()\n\
               注释：D188 回审——缺省式内 lambda 体内块局部与外层参数同名\n\
               名 a = 99\n\
               函数 g3(a = 函数() {\n\
                 名 r = 0\n\
                 如果 真 {\n\
                   名 a = 5\n\
                   名 取 = 函数() { 结果 a }\n\
                   r = 取()\n\
                 }\n\
                 结果 r\n\
               }(), b = 2) { 结果 a }\n\
               文本：g3()";
    let want = "99\n99\n99\n未定义的变量：c\n2\n1\n未定义的变量：a\n7\n5";
    let (t, v) = run_both(src, "d186");
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
}

/// D189：实路径（realpath）——库形态（库/路径）在树/VM 的非链接面：`..` 消、
/// 空路径＝当前目录、盘符绝对判、失败族（不存在/需要文字）。符号链接面由
/// emu 围栏（d189_realpath_native）承担——Windows 建链接需特权，不入户。
#[test]
fn d189_realpath_library() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_d189");
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::write(d.join("sub/f.txt"), b"x").unwrap();
    std::fs::copy("库/路径.tsnow", d.join("路径.tsnow")).unwrap();
    let main = concat!(
        "库 路径 = 【路径.tsnow】\n",
        "文本：路径.实路径(【build/vm-sandbox/tiku_d189/./sub/../sub/f.txt】) == ",
        "路径.绝对(【build/vm-sandbox/tiku_d189/sub/f.txt】)\n",
        "文本：路径.实路径(【build/vm-sandbox/tiku_d189/sub】) == ",
        "路径.绝对(【build/vm-sandbox/tiku_d189/sub】)\n",
        "文本：路径.实路径(【】) == 路径.绝对(【】)\n",
        "文本：路径.绝对(当前目录()) == 路径.规整(当前目录())\n",
        "文本：路径.绝对判(【E:/x】)\n",
        "尝试 { 路径.实路径(【build/vm-sandbox/tiku_d189/无】) } 接住 (e) { ",
        "文本：查找(e, 【不存在】) != -1 }\n",
        "尝试 { 路径.实路径(1) } 接住 (e) { 文本：查找(e, 【需要文字】) != -1 }\n",
        // D192：ENOTDIR 面——文件/.. 必须显式停（旧按词法弹栈，静默返回上层）
        "尝试 { 路径.实路径(【build/vm-sandbox/tiku_d189/sub/f.txt/..】) } ",
        "接住 (e) { 文本：查找(e, 【不是目录】) != -1 }\n",
    );
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d189");
    let want = "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue";
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
}

/// D193 权限谓词（第 64/65/66 对）：宿主面围栏——三谓词基本形＋只读面
/// （FILE_ATTRIBUTE_READONLY/0444 跨端同判）＋宿主镜像扩展名面（exe→真——
/// Ruby/Tcl 官方同判，宿主对照边界）＋die 族逐字＋英文别名 canonical。
/// emu 面另见 phase4_native d193_permissions_native；真机面 phase4_real。
#[test]
#[allow(clippy::permissions_set_readonly_false)] // Windows 专用清只读位（非 Unix 语义）
fn d193_permissions() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_d193");
    std::fs::create_dir_all(d).unwrap();
    let fresh = d.join("新.txt");
    std::fs::write(&fresh, b"x").unwrap();
    let ro = d.join("只读.txt");
    // D282 复核：Windows 只读属性会拒绝 remove_file（PermissionDenied），
    // `let _` 静默吞掉后 write 也失败——先清只读位再删（与 perm_fixtures 同律）。
    #[cfg(not(unix))]
    {
        if let Ok(md) = std::fs::metadata(&ro) {
            let mut pm = md.permissions();
            if pm.readonly() {
                pm.set_readonly(false);
                let _ = std::fs::set_permissions(&ro, pm);
            }
        }
    }
    let _ = std::fs::remove_file(&ro);
    std::fs::write(&ro, b"r").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut pm = std::fs::metadata(&ro).unwrap().permissions();
        pm.set_readonly(true);
        std::fs::set_permissions(&ro, pm).unwrap();
    }
    let exe = d.join("可执行.exe");
    std::fs::write(&exe, b"").unwrap();
    let upper = d.join("大写.TXT");
    std::fs::write(&upper, b"").unwrap();
    let p = fresh.to_str().unwrap().replace('\\', "/");
    let rp = ro.to_str().unwrap().replace('\\', "/");
    let ep = exe.to_str().unwrap().replace('\\', "/");
    let up = upper.to_str().unwrap().replace('\\', "/");
    let dirp = d.to_str().unwrap().replace('\\', "/");
    let main = "名 ro = 【{rp}】
名 ex = 【{ep}】
文本：可读(【{p}】)
文本：可写(【{p}】)
文本：可执行(【{p}】)
文本：可读(ro)
文本：可写(ro)
文本：可执行(ro)
文本：可读(ex)
文本：可写(ex)
文本：可执行(ex)
文本：可执行(【{up}】)
文本：可执行(【{dirp}】)
文本：可读(【{dirp}】)
文本：可读(【{p}绝不存在】)
文本：可写(【{p}绝不存在】)
文本：可执行(【{p}绝不存在】)
尝试 { 可读(连接([【a】, 字符(0)], 【】)) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 可写(1) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 可执行() } 接住 (e, 码) { 文本：码 }
尝试 { 可读(【a】, 【b】) } 接住 (e, 码) { 文本：码 }
文本：readable(【{p}】) == 可读(【{p}】)
文本：writable(【{p}】) == 可写(【{p}】)
文本：executable(ex) == 可执行(ex)
";
    let main = main
        .replace("{rp}", &rp)
        .replace("{ep}", &ep)
        .replace("{p}", &p)
        .replace("{up}", &up)
        .replace("{dirp}", &dirp);
    std::fs::write(d.join("主.tsnow"), &main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d193");
    let want = concat!(
        "true\n",   // 可读 新文件
        "true\n",   // 可写 新文件
        "false\n",  // 可执行 新 .txt
        "true\n",   // 可读 只读
        "false\n",  // 可写 只读
        "false\n",  // 可执行 只读 .txt
        "true\n",   // 可读 .exe
        "true\n",   // 可写 .exe
        "true\n",   // 可执行 .exe（宿主扩展名面）
        "false\n",  // 可执行 大写 .TXT（大小写不敏感）
        "true\n",   // 可执行 目录
        "true\n",   // 可读 目录
        "false\n",  // 可读 不存在
        "false\n",  // 可写 不存在
        "false\n",  // 可执行 不存在
        "文件名不能包含 NUL\n路径含NUL\n",
        "可写 的参数需要是文字，得到 数\n参数类型\n",
        "参数个数\n",
        "参数个数\n",
        "true\n",
        "true\n",
        "true",
    );
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
    // 清理——remove_file 对只读属性文件在本环境直接生效（perm_fixtures 多轮
    // 重写实证；若他日 Windows 版本拒绝，remove 失败为 let _ 静默、下轮
    // write 显式 panic——不静默）
    let _ = std::fs::remove_file(&fresh);
    let _ = std::fs::remove_file(&ro);
    let _ = std::fs::remove_file(&exe);
    let _ = std::fs::remove_file(&upper);
}

/// D195 十进制库（库形态第二十三件——D046 预留条款兑现）：全表对拍驱动
/// （自举/测设/十进制全表.tsnow——89 案：六件 API＋理想指数三律＋28 位上下文
/// 限＋乘法进位降标＋除法精确/不精确形＋错误面族＋负零归一；黄金参照＝本机
/// Python decimal）。树/VM 双后端；计/败 两行裁决。
#[test]
fn d195_decimal_library() {
    let lib = std::fs::read_to_string("库/十进制.tsnow").unwrap();
    let drv = std::fs::read_to_string("自举/测设/十进制全表.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_dec");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("十进制.tsnow"), &lib).unwrap();
    std::fs::write(d.join("全表.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("全表.tsnow"), "d195全表");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 2, "驱动应恰两行：{:?}", lines);
    assert!(lines[0].starts_with("计 "), "{:?}", lines);
    let 计: usize = lines[0].trim_start_matches("计 ").parse().unwrap_or(0);
    assert_eq!(计, 89, "全表查数异常：{}", 计);
    assert_eq!(lines[1], "败 0", "全表对拍有败：{:?}", lines);
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D198 回审：十进制库两处静默错值/内部错——
/// ① 指数符号：`1e-40` 曾被读成 `1e40`（`指数 = -指数` 在 0 上取负，白做），
///    乘/除/加三案全错；② `保留(…, 2.0)` 的整值浮点位直落 `段()`，报内部错
///    「段的起止需要整数」。本围栏钉 4 案（负指数解析＋整值浮点位）。
#[test]
fn d198_decimal_exp_sign_and_float_places() {
    let lib = std::fs::read_to_string("库/十进制.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_dec198");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("十进制.tsnow"), &lib).unwrap();
    let src = concat!(
        "库 十进制 = 【十进制.tsnow】\n",
        "文本：十进制.乘(【9】, 【1e-6】)\n",
        "文本：十进制.除(【1e-40】, 【1】)\n",
        "文本：十进制.加(【1e10】, 【1e-10】)\n",
        "文本：十进制.保留(【2.675】, 2.0)\n",
        "尝试 { 十进制.加(【1e100001】, 【0】) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d198dec");
    let want = concat!(
        "0.000009\n",
        "0.0000000000000000000000000000000000000001\n",
        "10000000000.0000000001\n",
        "2.68\n",
        "十进制 无效：指数过大",
    );
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
}

/// D198 回审：哈希字节组的整值浮点（D058 家族）——曾验域放行后直落
/// `位或` 报内部错「位或 的参数需要整数」；现 `_到节` 转整数，超域仍 die。
#[test]
fn d198_hmac_float_bytes() {
    let lib = std::fs::read_to_string("库/哈希.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_hmac198");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("哈希.tsnow"), &lib).unwrap();
    let src = concat!(
        "库 哈希 = 【哈希.tsnow】\n",
        "文本：哈希.摘要([1.0, 2.0]) == 哈希.摘要([1, 2])\n",
        "文本：哈希.键摘要([1.0], [2.0]) == 哈希.键摘要([1], [2])\n",
        "尝试 { 哈希.摘要([256.0]) } 接住 (e) { 文本：e }\n",
    );
    std::fs::write(d.join("主.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d198hmac");
    let want = concat!(
        "true\n",
        "true\n",
        "哈希 无效：只收字节（0..255），得到 256",
    );
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
}

/// D196 运行（第 67 对——进程面）：宿主面围栏——spawn 宿主自编译体
/// （CARGO_BIN_EXE_tansnow 跑 .tsnow 夹具）＋出口码/输出捕获/长度面＋
/// spawn 失败 die「运行失败」（faccessat 预检——三端同判）＋argc/type/NUL 面。
/// 树/VM 双后端逐字；emu 面另见 native d196_run_native；真机面 real d196。
#[test]
fn d196_run_host() {
    let exe = env!("CARGO_BIN_EXE_tansnow").replace('\\', "/");
    let d = std::path::Path::new("build/vm-sandbox/d196");
    std::fs::create_dir_all(d).unwrap();
    let fix = d.join("子.tsnow");
    std::fs::write(&fix, "文本：【你好，进程】\n文本：【第二行】\n").unwrap();
    let fp = fix.to_str().unwrap().replace('\\', "/");
    let main = "名 r = 运行(【{exe}】, [【{fix}】])
文本：r【0】
文本：r【1】
文本：长度(r) == 2
尝试 { 运行(【绝不存在_昙雪】, []) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 运行(1, []) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 运行(【a】, 5) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 运行(【a】, [1]) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 运行(【sh】, [【-c】, 【echo 不应出现】]) } 接住 (e, 码) { 文本：e 文本：码 }
尝试 { 运行(【a\0b】, []) } 接住 (e, 码) { 文本：e 文本：码 }
";
    let main = main.replace("{exe}", &exe).replace("{fix}", &fp);
    std::fs::write(d.join("主.tsnow"), &main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d196");
    let want = concat!(
        "0\n",
        "你好，进程\n第二行\n",
        "\n",
        "true\n",
        "运行失败\n运行失败\n",
        "运行 的第一参数需要是文字，得到 数\n参数类型\n",
        "运行 的参数表需要是数组，得到 数\n参数类型\n",
        "运行 的参数表需要是文字数组，得到 数\n参数类型\n",
        "运行失败\n运行失败\n",
        "文件名不能包含 NUL\n路径含NUL",
    );
    assert_eq!(combined(&t), want, "树");
    assert_eq!(combined(&v), want, "VM");
}

/// 题集排版硬约束（D196 收官——「排版即语法」的机器化；D176 房规补网）：
/// 每题梦码块的**每一行**必须是「左中文右英文」双栏（首个非行首处的 ≥2 空格为
/// 栏界）。反例史：E07 初稿整块单栏——抽取器只取左栏故程序能跑，却违 D002
/// 双语对仗；X02/X05 的散文说明曾混入梦码块（被当程序行）。参照 test262／
/// JSONTestSuite 的「规范自带校验」：可执行规范必须能自证排版，不靠人眼。
#[test]
fn tiku_layout_double_column() {
    // 闸自证（prove-red 内置）：带缩进的单栏行必须被判缺右栏。旧判据
    // `left_col(line) != line.trim_end()` 在此类行上恒真（left_col 回落 trim() 去缩进，
    // 与 trim_end() 不等）——即整块缩进单栏可静默过关。split_cols 把「有无栏界」
    // 变成显式谓词，判据不再依赖两侧字符串的偶然不等。
    assert!(
        split_cols("  文本：【吵】").is_none(),
        "缩进单栏行须判缺右栏"
    );
    assert!(
        split_cols("  文本：【吵】      text: `吵`").is_some(),
        "缩进双栏行须过"
    );
    let cases = extract_cases();
    let mut checked = 0usize;
    for c in &cases {
        for line in c.program_raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            assert!(
                split_cols(line).is_some(),
                "题 {} 梦码行缺右栏（左中文右英文双栏为题集硬约束）：{}",
                c.id,
                line
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 983,
        "梦码行数漂移（实测 {}）——题集增删题/改排版须同步本锚",
        checked
    );
}

/// 栏界唯一性（修订批次 2026-12-10）：每行梦码去行首缩进后**恰有一处** ≥2 空格串——栏界唯一。
/// 反例：左栏（**含壳内**）出现 ≥2 空格时，`split_cols` 把栏界误切在壳内，
/// 而 `tiku_layout_double_column`（只验「有右栏」）对此**恒真**：左栏被截断、
/// 右栏起点错位，两闸都不红——只有执行面（词法/骨架）才会偶然暴露。
/// 取经：Fortran 固定格式的列区契约（第 6 列续行、7–72 语句区——列位即语义）
/// 与 Python doctest 的 `<BLANKLINE>` 占位（本项不需要占位：围栏式意向已无此病）。
/// 围栏：TL21
#[test]
fn tiku_layout_single_delimiter() {
    // 闸自证（prove-red）：壳内 ≥2 空格必须被抓住——旧双栏闸对此恒真。
    assert_eq!(
        delim_runs("文本：【a  b】      text: `ab`"),
        2,
        "左栏壳内 ≥2 空格须计入（栏界不唯一）"
    );
    assert_eq!(delim_runs("  文本：【吵】      text: `吵`"), 1, "行首缩进不算栏界");
    assert_eq!(delim_runs("  文本：【吵】"), 0, "缩进单栏行无栏界");
    let cases = extract_cases();
    let mut checked = 0usize;
    for c in &cases {
        for line in c.program_raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            assert_eq!(
                delim_runs(line),
                1,
                "题 {} 梦码行栏界须唯一（去行首缩进后恰一处 ≥2 空格串）：{}",
                c.id,
                line
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 983,
        "栏界唯一性行数锚（与 tiku_layout_double_column 同源）：{}",
        checked
    );
}

/// D009 壳内照字面：连续双空格的直接字面量。题集第 5 条栏界契约禁中文栏
/// （含壳内）≥2 空格，故此类程序无法入题集双栏；本专项围栏承担该覆盖缺口，
/// 中英双形态同判（树/VM）。取经 Python doctest 的 `<BLANKLINE>` 反面：
/// 本项不靠占位，直接钉字节。
#[test]
fn d009_double_space_literal() {
    let (t, v) = run_both("文本：【a  b】", "d009_double_space");
    assert_eq!(t.0, vec!["a  b".to_string()], "壳内双空格须逐字保留");
    assert!(same_run(&t, &v), "树/VM 中文双空格字面量须同判");
    let (t2, v2) = run_both("text: `a  b`", "d009_double_space_en");
    assert_eq!(t2.0, vec!["a  b".to_string()], "英文壳内双空格须逐字保留");
    assert!(same_run(&t2, &v2), "树/VM 英文双空格字面量须同判");
}

/// 栏界串计数（`tiku_layout_single_delimiter` 的取源）：去行首缩进后数 ≥2 空格串。
fn delim_runs(line: &str) -> usize {
    let body = line.trim_end().trim_start_matches(' ');
    let b = body.as_bytes();
    let mut runs = 0usize;
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b' ' && b[i + 1] == b' ' {
            runs += 1;
            while i < b.len() && b[i] == b' ' {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    runs
}

/// D199：库搜索路径——宿主声明环（TANSNOW_LIB）与两环顺序/边界。
/// 子进程隔离环境变量（进程内 set_var 与并行测试竞态——D176 卫生同旨）；
/// 自举链面见 phase5_retire::retire_d199_lib_recipe（种子链真跑）。
#[test]
fn d199_lib_search_path() {
    use std::process::Command;
    let base = std::env::current_dir()
        .unwrap()
        .join("build/vm-sandbox/d199");
    let lib = base.join("lib");
    let lib2 = base.join("lib2");
    let proj = base.join("proj");
    for d in [&lib, &lib2, &proj] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        lib.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n",
    )
    .unwrap();
    std::fs::write(
        lib2.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 3\n}\n",
    )
    .unwrap();
    let main = proj.join("主.tsnow");
    std::fs::write(&main, "库 【工具.tsnow】\n文本：加倍(版本)\n").unwrap();
    let _ = std::fs::remove_file(proj.join("工具.tsnow"));
    let sep = if cfg!(windows) { ';' } else { ':' };
    let run = |env: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tansnow"));
        c.arg(&main);
        match env {
            Some(v) => {
                c.env("TANSNOW_LIB", v);
            }
            None => {
                c.env_remove("TANSNOW_LIB");
            }
        }
        c.output().unwrap()
    };
    let s = |p: &std::path::Path| p.to_string_lossy().to_string();
    let out = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).trim().to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    // ① 声明环命中
    let o = run(Some(&s(&lib)));
    assert!(o.status.success(), "D199 命中应成功：{}", err(&o));
    assert_eq!(out(&o), "14", "D199 声明环输出");
    // ② 多环顺序：lib2 在前 → 21
    let two = format!("{}{}{}", s(&lib2), sep, s(&lib));
    let o = run(Some(&two));
    assert_eq!(out(&o), "21", "D199 多环顺序");
    // ③ 同目录环优先：项目内同名文件 → 100
    std::fs::write(
        proj.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 100\n}\n",
    )
    .unwrap();
    let o = run(Some(&s(&lib)));
    assert_eq!(out(&o), "100", "D199 同目录环优先");
    let _ = std::fs::remove_file(proj.join("工具.tsnow"));
    // ④ 未设 → 找不到库（不隐式搜 cwd/工具链）
    let o = run(None);
    assert!(!o.status.success(), "D199 未设应失败");
    assert!(
        err(&o).contains("找不到库：工具.tsnow"),
        "D199 未设 stderr：{:?}",
        err(&o)
    );
    // ⑤ 相对项 die（不继承 PATH 的相对项语义）
    let o = run(Some("rel"));
    assert!(
        err(&o).contains("库搜索路径必须是绝对路径（TANSNOW_LIB）：rel"),
        "D199 相对项 stderr：{:?}",
        err(&o)
    );
    // ⑥ 空项 die（不继承 PATH「空项＝cwd」）
    let empty_first = format!("{}{}", sep, s(&lib));
    let o = run(Some(&empty_first));
    assert!(
        err(&o).contains("库搜索路径含空项（TANSNOW_LIB 首尾或连续分隔符）"),
        "D199 空项 stderr：{:?}",
        err(&o)
    );
    // ⑦ 整值空＝无声明项（等价未设）
    let o = run(Some(""));
    assert!(
        err(&o).contains("找不到库：工具.tsnow"),
        "D199 空值 stderr：{:?}",
        err(&o)
    );
}

/// D200 环境写面（宿主）：设/删三态＋子进程继承＋名先验。
/// 子进程＝宿主自身（CARGO_BIN_EXE）跑子源——进程环境由 setenv 改，子进程继承。
/// Windows 宿主无法表达「在场空值」——边界面断言显式 die（平台边界，R 文档同判）。
#[test]
fn d200_env_write_host() {
    use std::process::Command;
    let base = std::env::current_dir()
        .unwrap()
        .join("build/vm-sandbox/d200host");
    std::fs::create_dir_all(&base).unwrap();
    let exe = env!("CARGO_BIN_EXE_tansnow");
    let child = base.join("子.tsnow");
    std::fs::write(&child, "文本：环境变量(【D200CHILD】, 【缺】)\n").unwrap();
    let main = base.join("主.tsnow");
    let src = format!(
        concat!(
            "设环境变量(【D200CHILD】, 【子值】)\n",
            "文本：环境变量(【D200CHILD】)\n",
            "名 r = 运行(【{}】, [【{}】])\n",
            "文本：r【1】\n",
            "删环境变量(【D200CHILD】)\n",
            "文本：含(环境列(), 【D200CHILD】)\n",
            "尝试 {{ 设环境变量(【】, 【x】) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 设环境变量(【a=b】, 【x】) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 设环境变量(【a】, 连接([【x】, 字符(0)], 【】)) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "删环境变量(【D200绝不存在】)\n",
            "文本：【幂等】\n",
        ),
        exe.replace('\\', "/"),
        child.to_string_lossy().replace('\\', "/")
    );
    std::fs::write(&main, src).unwrap();
    let out = Command::new(exe).arg(&main).output().unwrap();
    assert!(
        out.status.success(),
        "宿主 D200 退出码：{:?} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let want = concat!(
        "子值\n",
        "子值\n",
        "\n",
        "false\n",
        "环境变量无效\n",
        "环境变量无效\n",
        "环境变量无效\n",
        "幂等\n",
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
}

/// D201 运行选项（环境表＋目录——签名 2→4）：继承＋覆盖（父进程环境零变动）、
/// 空环境表＝纯继承、坏目录/坏对/坏名 die 面、子 cwd（目录面——contains 断言，
/// cwd 随机器）。取证：Elixir/D 合并派缺省＋Rust Command::env 原生同算法。
#[test]
fn d201_run_options_host() {
    use std::process::Command;
    let base = std::env::current_dir()
        .unwrap()
        .join("build/vm-sandbox/d201host");
    let subdir = base.join("子目录");
    std::fs::create_dir_all(&subdir).unwrap();
    let exe = env!("CARGO_BIN_EXE_tansnow");
    let child_env = base.join("子环.tsnow");
    std::fs::write(
        &child_env,
        concat!(
            "文本：环境变量(【D201A】, 【缺】)\n",
            "文本：环境变量(【D201B】, 【缺】)\n",
        ),
    )
    .unwrap();
    let child_dir = base.join("子目.tsnow");
    std::fs::write(&child_dir, "文本：结尾是(当前目录(), 【子目录】)\n").unwrap();
    let child_stdin = base.join("子 stdin.tsnow");
    std::fs::write(&child_stdin, "文本：标准输入()\n").unwrap();
    let main = base.join("主.tsnow");
    let src = format!(
        concat!(
            "设环境变量(【D201A】, 【旧】)\n",
            "名 r1 = 运行(【{exe}】, [【{env}】], [[【D201A】, 【新】], [【D201B】, 【加】]])\n",
            "文本：r1【1】\n",
            "文本：环境变量(【D201A】)\n",
            "文本：含(环境列(), 【D201B】)\n",
            "名 r2 = 运行(【{exe}】, [【{env}】], 空)\n",
            "文本：r2【1】\n",
            "尝试 {{ 运行(【{exe}】, [【{env}】], 空, 【绝不存在_昙雪目】) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 运行(【{exe}】, [【{env}】], [【x】]) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 运行(【{exe}】, [【{env}】], [[【a=b】, 【v】]]) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 运行(【{exe}】, [【{env}】], [[【】, 【v】]]) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 运行(【{exe}】, [【{env}】], [[【x】, 【a】, 【b】]]) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "尝试 {{ 运行(【{exe}】, [【{env}】], 空, 7) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "名 r3 = 运行(【{exe}】, [【{dir}】], 空, 【{sub}】)\n",
            "文本：r3【1】\n",
            // 之二十一：第 5 参 输入——喂子 stdin 后 EOF（空 透传旧语义）
            "名 r4 = 运行(【{exe}】, [【{std}】], 空, 【{base}】, 【甲\\n乙\\n】)\n",
            "文本：r4【1】\n",
            "尝试 {{ 运行(【{exe}】, [【{std}】], 空, 【{base}】, 7) }} 接住 (e, 码) {{ 文本：码 }}\n",
            "名 r5 = 运行(【{exe}】, [【{std}】], 空, 【{base}】, 空)\n",
            "文本：r5【1】\n",
            "删环境变量(【D201A】)\n",
        ),
        exe = exe.replace('\\', "/"),
        env = child_env.to_string_lossy().replace('\\', "/"),
        dir = child_dir.to_string_lossy().replace('\\', "/"),
        sub = subdir.to_string_lossy().replace('\\', "/"),
        std = child_stdin.to_string_lossy().replace('\\', "/"),
        base = base.to_string_lossy().replace('\\', "/"),
    );
    std::fs::write(&main, src).unwrap();
    let out = Command::new(exe).arg(&main).output().unwrap();
    assert!(
        out.status.success(),
        "宿主 D201 退出码：{:?} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let want = concat!(
        "新\n",
        "加\n",
        // 子输出自带尾换行，父再打印 → 尾随空行（D196 同形）
        "\n",
        // 覆盖保位置＋新增追加末尾（子环境），父进程零变动
        "旧\n",
        "false\n",
        // 空环境表＝纯继承（D201A=旧 可见、D201B 缺）
        "旧\n",
        "缺\n",
        "\n",
        "参数无效\n",
        "参数类型\n",
        "环境变量无效\n",
        "环境变量无效\n",
        "参数类型\n",
        "参数类型\n",
        // 目录面：子进程 cwd＝目录——子脚本自证 结尾是；子尾换行＋父打印 → 空行
        "true\n",
        "\n",
        // 输入面（之二十一）：子读 stdin 至 EOF 打印【甲\n乙\n】＋换行，父再打印 → 尾三换行
        "甲\n乙\n\n\n",
        "参数类型\n",
        // 空＝旧透传：子 stdin 为空（output 置 null）→ 仅子空行＋父换行
        "\n\n",
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
}

/// D209 格式化库全表对拍——Python format() 黄金向量全量（65 案：整通道
/// d/x/X/o/b＋#,0 旗＋,/ _ 分组＋0 旗×分组迭代补零（数位＋分隔位≥预算——
/// CPython 实测同判）／浮通道 f/%＋D109 保留半偶委托／文字通道＋**显示宽
/// 对齐**（中文优先差异——宽=显示宽，Python 按码点数——本库法律钉）／
/// BIG 十六进制／die 面族八形）。树/VM 双后端；计/败 两行裁决。
#[test]
fn d209_format_library() {
    let lib = std::fs::read_to_string("库/格式化.tsnow").unwrap();
    let dep = std::fs::read_to_string("库/排版.tsnow").unwrap();
    let drv = std::fs::read_to_string("自举/测设/格式化全表.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_fmt");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("格式化.tsnow"), &lib).unwrap();
    std::fs::write(d.join("排版.tsnow"), &dep).unwrap();
    std::fs::write(d.join("格式化全表.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("格式化全表.tsnow"), "d209全表");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 2, "驱动应恰两行：{:?}", lines);
    assert!(lines[0].starts_with("计 "), "{:?}", lines);
    let 计: usize = lines[0].trim_start_matches("计 ").parse().unwrap_or(0);
    assert_eq!(计, 133, "全表查数异常：{}", 计);
    assert_eq!(lines[1], "败 0", "全表对拍有败：{:?}", lines);
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D211：库扩员三面——网址编/解（RFC 3986 unreserved 留＋UTF-8 百分号化大写
/// hex＋非法 % 严 die＋严 UTF-8——Python quote(safe='')/Go PathUnescape 黄金）
/// ＋HTML 义（五实体——html.escape quote=True verbatim）全表 45 案驱动＋
/// 洗牌/采样性质面（纯函数式不改原／排列性质／600 种子 3!·3 取 2 全覆盖／
/// 可复现／die 面）。
#[test]
fn d211_lib_expansion() {
    let _rng = common::rng_guard();
    let lib_a = std::fs::read_to_string("库/编码.tsnow").unwrap();
    let lib_h = std::fs::read_to_string("库/HTML.tsnow").unwrap();
    let drv = std::fs::read_to_string("自举/测设/库扩全表.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_fmt211");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("编码.tsnow"), &lib_a).unwrap();
    std::fs::write(d.join("HTML.tsnow"), &lib_h).unwrap();
    std::fs::write(d.join("库扩全表.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("库扩全表.tsnow"), "d211全表");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 2, "驱动应恰两行：{:?}", lines);
    assert!(lines[0].starts_with("计 "), "{:?}", lines);
    let 计: usize = lines[0].trim_start_matches("计 ").parse().unwrap_or(0);
    assert_eq!(计, 45, "全表查数异常：{}", 计);
    assert_eq!(lines[1], "败 0", "全表对拍有败：{:?}", lines);
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D211：洗牌/采样性质围栏（纯函数式不改原／排列性质／等可能覆盖／可复现）。
#[test]
fn d211_shuffle_sample_properties() {
    let _rng = common::rng_guard();
    let lib = std::fs::read_to_string("库/集合.tsnow").unwrap();
    let src = r#"库 集合 = 【集合.tsnow】
名 原 = [5, 3, 1, 4, 2]
名 洗 = 集合.洗牌(原)
文本：原 == [5, 3, 1, 4, 2]
名 拷 = 集合.克隆(洗)
排序(拷)
文本：拷 == [1, 2, 3, 4, 5]
名 单 = 集合.洗牌([7])
文本：单 == [7]
文本：长度(集合.洗牌([]))
名 见 = 0
名 计 = 0
当 计 < 600 {
  设种子(计 + 1)
  名 三 = 集合.洗牌([1, 2, 3])
  名 键 = 转字(三)
  如果 键 == 【[1, 2, 3]】 或 键 == 【[1, 3, 2]】 或 键 == 【[2, 1, 3]】 或 键 == 【[2, 3, 1]】 或 键 == 【[3, 1, 2]】 或 键 == 【[3, 2, 1]】 {
    见 += 1
  }
  计 += 1
}
文本：见
名 形 = 0
计 = 0
当 计 < 600 {
  设种子(1000 + 计)
  名 二 = 集合.采样([1, 2, 3], 2)
  名 序 = 集合.克隆(二)
  排序(序)
  名 键2 = 转字(序)
  如果 键2 == 【[1, 2]】 或 键2 == 【[1, 3]】 或 键2 == 【[2, 3]】 {
    形 += 1
  }
  计 += 1
}
文本：形
名 样 = 集合.采样(原, 3)
文本：长度(样)
名 皆 = 真
循环 元 于 样 {
  如果 非 含(原, 元) {
    皆 = 假
  }
}
文本：皆
文本：集合.采样(原, 0) == []
文本：长度(集合.采样(原, 5))
名 坏 = 函数() { 结果 集合.采样(原, 6) }
尝试 { 坏() } 接住 (e, 码) { 文本：码 }
名 复1 = 函数() { 设种子(99) 结果 转字(集合.洗牌(原)) }
名 复2 = 函数() { 设种子(99) 结果 转字(集合.洗牌(原)) }
文本：复1() == 复2()
"#;
    let want = [
        "true", "true", "true", "0", "600", "600", "3", "true", "true", "5",
        "自定", "true",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_fmt211s");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("集合.tsnow"), &lib).unwrap();
    std::fs::write(d.join("洗采.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("洗采.tsnow"), "d211洗采");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), want.len(), "{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "案 {}：得 {:?} 期 {:?}", i + 1, lines[i], w);
    }
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 2026-12-19 之四：集合库字典补件——取值／删键／取键／键组／值组／条目组／成典／路径取／
/// 路径设。纯函数式（原容器不动）；缺省必给（D037——未绑定 ≠ 已绑定的空）；键组按调用方
/// 顺序、删键保原序；路径步走不通即缺省；路径设只复制路径各层、缺层按键新建、下标步处缺层
/// 或越界即错。错误面逐字；中英两形态输出逐行相同；树／VM 双后端。
#[test]
fn collection_dict_extension() {
    let lib = std::fs::read_to_string("库/集合.tsnow").unwrap();
    let zh = r#"库 集合 = 【集合.tsnow】
名 配置 = {【名】: 【昙雪】, 【版本】: 1, 【库】: [【JSON】, 【拼音】]}
名 深配 = {【仓】: {【名】: 【昙雪】, 【标】: [【一】, 【二】, 【三】]}, 【计数】: 819}
名 尝试面 = 函数(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
文本：尝试面(函数() { 结果 集合.取值(配置, 【名】, 【佚名】) })
文本：尝试面(函数() { 结果 集合.取值(配置, 【作者】, 【佚名】) })
文本：尝试面(函数() { 结果 集合.取值(配置, 【作者】, 空) })
文本：尝试面(函数() { 结果 集合.取值(配置, 【作者】, [1, 2]) })
文本：尝试面(函数() { 结果 集合.取值([1], 【a】, 0) })
文本：尝试面(函数() { 结果 集合.取值({}, 1, 0) })
文本：尝试面(函数() { 结果 集合.删键(配置, [【库】, 【无】]) })
文本：尝试面(函数() { 结果 集合.删键(配置, []) })
文本：尝试面(函数() { 结果 集合.删键(配置, [【名】, 【版本】, 【库】]) })
文本：配置
文本：尝试面(函数() { 结果 集合.删键({}, [【a】, 1]) })
文本：尝试面(函数() { 结果 集合.删键([], [【a】]) })
文本：尝试面(函数() { 结果 集合.取键(配置, [【版本】, 【名】, 【版本】, 【无】]) })
文本：尝试面(函数() { 结果 集合.取键(配置, []) })
文本：尝试面(函数() { 结果 集合.取键({}, 【a】) })
文本：尝试面(函数() { 结果 集合.键组(配置) })
文本：尝试面(函数() { 结果 集合.值组(配置) })
文本：尝试面(函数() { 结果 集合.条目组(配置) })
文本：转字(集合.键组({})) + 转字(集合.值组({})) + 转字(集合.条目组({}))
文本：尝试面(函数() { 结果 集合.键组([]) })
文本：尝试面(函数() { 结果 集合.成典([[【甲】, 1], [【乙】, [2, 3]]]) })
文本：尝试面(函数() { 结果 集合.成典([]) })
文本：尝试面(函数() { 结果 集合.成典([[【甲】, 1], [【甲】, 2]]) })
文本：尝试面(函数() { 结果 集合.成典([[【甲】]]) })
文本：尝试面(函数() { 结果 集合.成典([[1, 2]]) })
文本：尝试面(函数() { 结果 集合.成典([【甲】]) })
文本：尝试面(函数() { 结果 集合.成典(【甲】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【名】], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, 1], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, -1], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, -3], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, -4], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, 3], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【无键】, 0], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【名】, 0], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [0, 【名】], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, 1.0], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 【标】, 0.5], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【仓】, 真], 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, 【仓】, 【无】) })
文本：尝试面(函数() { 结果 集合.路径取(深配, [【计数】], 【无】) })
文本：转字(集合.路径取({}, [【甲】, 0], 空)) + 转字(类型(集合.路径取({}, [【甲】, 0], 空)))
名 设一 = 集合.路径设(深配, [【仓】, 【标】, 1], 【贰】)
文本：设一
文本：转字(设一[【仓】][【标】]) + 转字(集合.路径取(设一, [【仓】, 【名】], 【无】)) + 转字(设一[【计数】])
文本：深配[【仓】][【标】]
文本：转字(设一[【仓】][【名】]) == 深配[【仓】][【名】]
名 设二 = 集合.路径设(深配, [【仓】, 【新】, 【深】, 【再】], 5)
文本：设二
名 设三 = 集合.路径设(深配, [], 7)
文本：设三
名 设四 = 集合.路径设(深配, [【仓】, 【标】, -1], 0)
文本：转字(设四[【仓】][【标】]) + 转字(集合.路径取(设四, [【仓】, 【名】], 【无】))
名 设五 = 集合.路径设(深配, [【仓】, 【标】, 3], 4)
文本：转字(设五[【仓】][【标】]) + 转字(长度(设五[【仓】][【标】]))
名 设六 = 集合.路径设({}, [【甲】, 【乙】, 【丙】], 真)
文本：设六
名 设七 = 集合.路径设([1, 2], [1], 【二】)
文本：设七
名 设八 = 集合.路径设([1, 2], [-1], 【二】)
文本：设八
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 【标】, 1, 【键】], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 【名】, 0], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 0], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [0, 【名】], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 【标】, 4], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 【标】, -4], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 【无】, 0], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 【名】, 0, 【再】], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【计数】, 0], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, [【仓】, 真], 1) })
文本：尝试面(函数() { 结果 集合.路径设(深配, 【仓】, 1) })
文本：深配
名 有序 = 集合.键组(配置)
排序(有序)
文本：有序
名 对调 = 集合.成典(集合.条目组(配置))
文本：对调 == 配置
文本：集合.取值(配置, 【版本】, 0) + 集合.取值({}, 【版本】, 1)
名 大典 = {}
名 i = 0
当 i < 300 {
  大典[转字(i % 7)] = i
  i += 1
}
文本：转字(长度(集合.键组(大典))) + 集合.键组(大典)[0] + 转字(集合.值组(大典)[6])
名 删大 = 集合.删键(大典, [【0】, 【1】, 【2】])
文本：转字(长度(删大)) + 转字(含(删大, 【0】)) + 转字(长度(大典))
文本：集合.路径取(大典, [【3】], 【缺】)
"#;
    let en = r#"mod Collection = `集合.tsnow`
name config = {`名`: `昙雪`, `版本`: 1, `库`: [`JSON`, `拼音`]}
name deep = {`仓`: {`名`: `昙雪`, `标`: [`一`, `二`, `三`]}, `计数`: 819}
name attempt = fn(f) {
  name out = ``
  try { out = to_str(f()) } catch (e, code) { out = e + `｜` + code }
  result out
}
text: attempt(fn() { result Collection.get_or(config, `名`, `佚名`) })
text: attempt(fn() { result Collection.get_or(config, `作者`, `佚名`) })
text: attempt(fn() { result Collection.get_or(config, `作者`, null) })
text: attempt(fn() { result Collection.get_or(config, `作者`, [1, 2]) })
text: attempt(fn() { result Collection.get_or([1], `a`, 0) })
text: attempt(fn() { result Collection.get_or({}, 1, 0) })
text: attempt(fn() { result Collection.drop_keys(config, [`库`, `无`]) })
text: attempt(fn() { result Collection.drop_keys(config, []) })
text: attempt(fn() { result Collection.drop_keys(config, [`名`, `版本`, `库`]) })
text: config
text: attempt(fn() { result Collection.drop_keys({}, [`a`, 1]) })
text: attempt(fn() { result Collection.drop_keys([], [`a`]) })
text: attempt(fn() { result Collection.take_keys(config, [`版本`, `名`, `版本`, `无`]) })
text: attempt(fn() { result Collection.take_keys(config, []) })
text: attempt(fn() { result Collection.take_keys({}, `a`) })
text: attempt(fn() { result Collection.keys(config) })
text: attempt(fn() { result Collection.values(config) })
text: attempt(fn() { result Collection.entries(config) })
text: to_str(Collection.keys({})) + to_str(Collection.values({})) + to_str(Collection.entries({}))
text: attempt(fn() { result Collection.keys([]) })
text: attempt(fn() { result Collection.from_entries([[`甲`, 1], [`乙`, [2, 3]]]) })
text: attempt(fn() { result Collection.from_entries([]) })
text: attempt(fn() { result Collection.from_entries([[`甲`, 1], [`甲`, 2]]) })
text: attempt(fn() { result Collection.from_entries([[`甲`]]) })
text: attempt(fn() { result Collection.from_entries([[1, 2]]) })
text: attempt(fn() { result Collection.from_entries([`甲`]) })
text: attempt(fn() { result Collection.from_entries(`甲`) })
text: attempt(fn() { result Collection.get_path(deep, [], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `名`], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, 1], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, -1], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, -3], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, -4], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, 3], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `无键`, 0], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `名`, 0], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [0, `名`], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, 1.0], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, `标`, 0.5], `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`仓`, true], `无`) })
text: attempt(fn() { result Collection.get_path(deep, `仓`, `无`) })
text: attempt(fn() { result Collection.get_path(deep, [`计数`], `无`) })
text: to_str(Collection.get_path({}, [`甲`, 0], null)) + to_str(typeof(Collection.get_path({}, [`甲`, 0], null)))
name s1 = Collection.set_path(deep, [`仓`, `标`, 1], `贰`)
text: s1
text: to_str(s1[`仓`][`标`]) + to_str(Collection.get_path(s1, [`仓`, `名`], `无`)) + to_str(s1[`计数`])
text: deep[`仓`][`标`]
text: to_str(s1[`仓`][`名`]) == deep[`仓`][`名`]
name s2 = Collection.set_path(deep, [`仓`, `新`, `深`, `再`], 5)
text: s2
name s3 = Collection.set_path(deep, [], 7)
text: s3
name s4 = Collection.set_path(deep, [`仓`, `标`, -1], 0)
text: to_str(s4[`仓`][`标`]) + to_str(Collection.get_path(s4, [`仓`, `名`], `无`))
name s5 = Collection.set_path(deep, [`仓`, `标`, 3], 4)
text: to_str(s5[`仓`][`标`]) + to_str(length(s5[`仓`][`标`]))
name s6 = Collection.set_path({}, [`甲`, `乙`, `丙`], true)
text: s6
name s7 = Collection.set_path([1, 2], [1], `二`)
text: s7
name s8 = Collection.set_path([1, 2], [-1], `二`)
text: s8
text: attempt(fn() { result Collection.set_path(deep, [`仓`, `标`, 1, `键`], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, `名`, 0], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, 0], 1) })
text: attempt(fn() { result Collection.set_path(deep, [0, `名`], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, `标`, 4], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, `标`, -4], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, `无`, 0], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, `名`, 0, `再`], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`计数`, 0], 1) })
text: attempt(fn() { result Collection.set_path(deep, [`仓`, true], 1) })
text: attempt(fn() { result Collection.set_path(deep, `仓`, 1) })
text: deep
name sorted = Collection.keys(config)
sort(sorted)
text: sorted
name swapped = Collection.from_entries(Collection.entries(config))
text: swapped == config
text: Collection.get_or(config, `版本`, 0) + Collection.get_or({}, `版本`, 1)
name big = {}
name i = 0
while i < 300 {
  big[to_str(i % 7)] = i
  i += 1
}
text: to_str(length(Collection.keys(big))) + Collection.keys(big)[0] + to_str(Collection.values(big)[6])
name trimmed = Collection.drop_keys(big, [`0`, `1`, `2`])
text: to_str(length(trimmed)) + to_str(has(trimmed, `0`)) + to_str(length(big))
text: Collection.get_path(big, [`3`], `缺`)
"#;
    let want = [
        "昙雪",
        "佚名",
        "空",
        "[1, 2]",
        "集合 无效：取值 需要字典，得到 数组｜自定",
        "集合 无效：取值 需要文字键，得到 数｜自定",
        "{\"名\": \"昙雪\", \"版本\": 1}",
        "{\"名\": \"昙雪\", \"版本\": 1, \"库\": [\"JSON\", \"拼音\"]}",
        "{}",
        "{\"名\": \"昙雪\", \"版本\": 1, \"库\": [\"JSON\", \"拼音\"]}",
        "集合 无效：删键 的键组须全是文字键，得到 数｜自定",
        "集合 无效：删键 需要字典，得到 数组｜自定",
        "{\"版本\": 1, \"名\": \"昙雪\"}",
        "{}",
        "集合 无效：取键 需要数组，得到 文字｜自定",
        "[\"名\", \"版本\", \"库\"]",
        "[\"昙雪\", 1, [\"JSON\", \"拼音\"]]",
        "[[\"名\", \"昙雪\"], [\"版本\", 1], [\"库\", [\"JSON\", \"拼音\"]]]",
        "[][][]",
        "集合 无效：键组 需要字典，得到 数组｜自定",
        "{\"甲\": 1, \"乙\": [2, 3]}",
        "{}",
        "集合 无效：成典 键重复：「甲」｜自定",
        "集合 无效：成典 条目须是 [文字键, 值]，得到 [\"甲\"]｜自定",
        "集合 无效：成典 条目须是 [文字键, 值]，得到 [1, 2]｜自定",
        "集合 无效：成典 条目须是 [文字键, 值]，得到 甲｜自定",
        "集合 无效：成典 需要数组，得到 文字｜自定",
        "{\"仓\": {\"名\": \"昙雪\", \"标\": [\"一\", \"二\", \"三\"]}, \"计数\": 819}",
        "昙雪",
        "二",
        "三",
        "一",
        "无",
        "无",
        "无",
        "无",
        "无",
        "二",
        "集合 无效：路径取 的路径下标须是整数，得到 0.5｜自定",
        "集合 无效：路径取 的路径元素须是文字或整数，得到 真假值｜自定",
        "集合 无效：路径取 需要数组，得到 文字｜自定",
        "819",
        "空空",
        "{\"仓\": {\"名\": \"昙雪\", \"标\": [\"一\", \"贰\", \"三\"]}, \"计数\": 819}",
        "[\"一\", \"贰\", \"三\"]昙雪819",
        "[\"一\", \"二\", \"三\"]",
        "true",
        "{\"仓\": {\"名\": \"昙雪\", \"标\": [\"一\", \"二\", \"三\"], \"新\": {\"深\": {\"再\": 5}}}, \"计数\": 819}",
        "7",
        "[\"一\", \"二\", 0]昙雪",
        "[\"一\", \"二\", \"三\", 4]4",
        "{\"甲\": {\"乙\": {\"丙\": true}}}",
        "[1, \"二\"]",
        "[1, \"二\"]",
        "集合 无效：路径设 第 4 步是键，但该处是 文字｜自定",
        "集合 无效：路径设 第 3 步是下标，但该处是 文字｜自定",
        "集合 无效：路径设 第 2 步是下标，但该处是 字典｜自定",
        "集合 无效：路径设 第 1 步是下标，但该处是 字典｜自定",
        "集合 无效：路径设 第 3 步下标越界（4，长 3）｜自定",
        "集合 无效：路径设 第 3 步下标越界（-4，长 3）｜自定",
        "集合 无效：路径设 第 3 步是下标，但该层不存在｜自定",
        "集合 无效：路径设 第 3 步是下标，但该处是 文字｜自定",
        "集合 无效：路径设 第 2 步是下标，但该处是 数｜自定",
        "集合 无效：路径设 的路径元素须是文字或整数，得到 真假值｜自定",
        "集合 无效：路径设 需要数组，得到 文字｜自定",
        "{\"仓\": {\"名\": \"昙雪\", \"标\": [\"一\", \"二\", \"三\"]}, \"计数\": 819}",
        "[\"名\", \"库\", \"版本\"]",
        "true",
        "2",
        "70293",
        "4false7",
        "297",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_sets4");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("集合.tsnow"), &lib).unwrap();
    for (fname, src) in [("主.tsnow", zh), ("主en.tsnow", en)] {
        std::fs::write(d.join(fname), src).unwrap();
        let (t, v) = run_both_path(&d.join(fname), "之四集合");
        let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
        assert_eq!(lines.len(), want.len(), "{fname}：{:?}", lines);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&lines[i], w, "{fname} 第 {} 行：得 {:?} 期 {:?}", i + 1, lines[i], w);
        }
        assert_eq!(combined(&t), combined(&v), "{fname}：树/VM");
    }
}

/// D210：科学记数通道（e/E/g/G 甲案）——全表驱动（130 案）之外的
/// 直调语义面：Path A 保留真值舍入（0.30000000000000004 Python verbatim）／
/// Path B 安全域 die／g 进位重检／BIG 串＝真值。树/VM 双后端逐字。
#[test]
fn d210_format_scientific() {
    let lib = std::fs::read_to_string("库/格式化.tsnow").unwrap();
    let dep = std::fs::read_to_string("库/排版.tsnow").unwrap();
    let src = r#"库 格式化 = 【格式化.tsnow】
名 尝试面 = 函数(函) {
  名 果 = 【】
  尝试 { 果 = 函() } 接住 (e) { 果 = e }
  结果 果
}
文本：格式化.格式化(0.30000000000000004, 【e】)
文本：格式化.格式化(0.1, 【.15e】)
文本：格式化.格式化(999999.5, 【.6g】)
文本：格式化.格式化(12345678901234567890, 【.2e】)
文本：格式化.格式化(1234567.0, 【G】)
文本：格式化.格式化(9.9999, 【.3e】)
文本：尝试面(函数() { 结果 格式化.格式化(1e20, 【.17e】) })
文本：尝试面(函数() { 结果 格式化.格式化(1, 【.1001e】) })
"#;
    let want = [
        "3.000000e-01",
        "1.000000000000000e-01",
        "1e+06",
        "1.23e+19",
        "1.23457E+06",
        "1.000e+01",
        "格式化 无效：精度过深（科学记数 甲案安全域 p+1 ≤ 15——全精度挂 1.x）",
        "格式化 无效：位数需要 0..1000",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_fmt210");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("格式化.tsnow"), &lib).unwrap();
    std::fs::write(d.join("排版.tsnow"), &dep).unwrap();
    std::fs::write(d.join("科记.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("科记.tsnow"), "d210科记");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), want.len(), "{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "案 {}：得 {:?} 期 {:?}", i + 1, lines[i], w);
    }
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D219：库/网址——RFC 3986 §5.2.2/§5.2.4 参照解析（§5.4 全 42 向量，strict 形
/// `http:g`＝`http:g`）＋解/合 逐字往返（零规范化）＋未定义≠空＋死面（字符集/结构）。
/// 向量表与期望值以 Rust 为单一事实源，生成驱动源——期望不落第二处。
#[test]
fn d219_uri_rfc3986() {
    // 源字面量转义：`\` 与 `】`/`{`/`}` 在壳内是控制符（源转义七种）
    fn lit(s: &str) -> String {
        let mut o = String::from("【");
        for c in s.chars() {
            match c {
                '\\' => o.push_str("\\\\"),
                '】' => o.push_str("\\】"),
                '{' => o.push_str("\\{"),
                '}' => o.push_str("\\}"),
                _ => o.push(c),
            }
        }
        o.push('】');
        o
    }
    let base = "http://a/b/c/d;p?q";
    // RFC 3986 §5.4.1（23）＋§5.4.2（19）逐字
    let pairs: &[(&str, &str)] = &[
        ("g:h", "g:h"),
        ("g", "http://a/b/c/g"),
        ("./g", "http://a/b/c/g"),
        ("g/", "http://a/b/c/g/"),
        ("/g", "http://a/g"),
        ("//g", "http://g"),
        ("?y", "http://a/b/c/d;p?y"),
        ("g?y", "http://a/b/c/g?y"),
        ("#s", "http://a/b/c/d;p?q#s"),
        ("g#s", "http://a/b/c/g#s"),
        ("g?y#s", "http://a/b/c/g?y#s"),
        (";x", "http://a/b/c/;x"),
        ("g;x", "http://a/b/c/g;x"),
        ("g;x?y#s", "http://a/b/c/g;x?y#s"),
        ("", "http://a/b/c/d;p?q"),
        (".", "http://a/b/c/"),
        ("./", "http://a/b/c/"),
        ("..", "http://a/b/"),
        ("../", "http://a/b/"),
        ("../g", "http://a/b/g"),
        ("../..", "http://a/"),
        ("../../", "http://a/"),
        ("../../g", "http://a/g"),
        ("../../../g", "http://a/g"),
        ("../../../../g", "http://a/g"),
        ("/./g", "http://a/g"),
        ("/../g", "http://a/g"),
        ("g.", "http://a/b/c/g."),
        (".g", "http://a/b/c/.g"),
        ("g..", "http://a/b/c/g.."),
        ("..g", "http://a/b/c/..g"),
        ("./../g", "http://a/b/g"),
        ("./g/.", "http://a/b/c/g/"),
        ("g/./h", "http://a/b/c/g/h"),
        ("g/../h", "http://a/b/c/h"),
        ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
        ("g;x=1/../y", "http://a/b/c/y"),
        ("g?y/./x", "http://a/b/c/g?y/./x"),
        ("g?y/../x", "http://a/b/c/g?y/../x"),
        ("g#s/./x", "http://a/b/c/g#s/./x"),
        ("g#s/../x", "http://a/b/c/g#s/../x"),
        ("http:g", "http:g"),
    ];
    // 往返面：未定义/空 四种分隔符形＋零规范化三证（大写不动、%XX 不decoded、
    // 点段不规整）＋IRI 直通
    let round: &[&str] = &[
        "http://a/b/c/d;p?q",
        "g:h",
        "g",
        "http://a/b/c/g",
        "//g",
        "?y",
        "#s",
        "",
        "http://a",
        "http://a?",
        "http://a#",
        "//",
        "?",
        "#",
        "http:",
        "file:///x",
        "//user@/x",
        "http://[::1]:80/",
        "HTTP://A/B",
        "http://a/%2f%41",
        "http://a/b/../c",
        "http://例え.jp/路?q=值#片",
        "mailto:a@b",
        ";x",
        "g;x=1/./y",
    ];
    let dead: &[&str] = &[
        "http://a b/",
        "http://a\\b/",
        "http://a|b/",
        "%zz",
        "a%2",
        "1abc:x",
        "http://a:b/",
        "http://a@b@c/",
        "http://[::1/",
        "http://a/?x=[1]",
        "#a#b",
    ];
    let mut src = String::new();
    src.push_str("库 网址 = 【网址.tsnow】\n");
    src.push_str(&format!("名 基 = {}\n", lit(base)));
    src.push_str("名 表 = [\n");
    for (r, w) in pairs {
        src.push_str(&format!("  [{}, {}],\n", lit(r), lit(w)));
    }
    src.push_str("]\n");
    src.push_str("名 败 = 0\n");
    src.push_str("循环 对 于 表 {\n");
    src.push_str("  名 得 = 网址.相对(基, 对[0])\n");
    src.push_str("  如果 得 != 对[1] {\n");
    src.push_str("    败 += 1\n");
    src.push_str("    文本：【败 】 + 对[0] + 【 → 】 + 得\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【计 】 + 转字(长度(表))\n");
    src.push_str("文本：【败 】 + 转字(败)\n");
    src.push_str("名 回 = [\n");
    for s in round {
        src.push_str(&format!("  {},\n", lit(s)));
    }
    src.push_str("]\n");
    src.push_str("名 误 = 0\n");
    src.push_str("循环 s 于 回 {\n");
    src.push_str("  名 一 = 网址.合(网址.解(s))\n");
    src.push_str("  如果 一 != s {\n");
    src.push_str("    误 += 1\n");
    src.push_str("    文本：【回错 】 + s + 【 → 】 + 一\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【回 】 + 转字(长度(回))\n");
    src.push_str("文本：【回错 】 + 转字(误)\n");
    src.push_str("名 死 = [\n");
    for s in dead {
        src.push_str(&format!("  {},\n", lit(s)));
    }
    src.push_str("]\n");
    src.push_str("名 拦 = 0\n");
    src.push_str("循环 s 于 死 {\n");
    src.push_str("  名 过 = 假\n");
    src.push_str("  尝试 {\n");
    src.push_str("    网址.解(s)\n");
    src.push_str("  } 接住 (e) {\n");
    src.push_str("    过 = 真\n");
    src.push_str("  }\n");
    src.push_str("  如果 过 {\n");
    src.push_str("    拦 += 1\n");
    src.push_str("  } 否则 {\n");
    src.push_str("    文本：【漏 】 + s\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【死 】 + 转字(长度(死))\n");
    src.push_str("文本：【拦 】 + 转字(拦)\n");
    // 合 死面：未知名／用户无主机／端口无主机／非文字值／坏方案／坏端口／坏字符
    src.push_str(
        "名 组死 = [{【用户】: 【u】}, {【主机】: 【a】, 【未知】: 1}, {【路径】: 1}, \
         {【方案】: 【1x】, 【主机】: 【a】}, {【主机】: 【a】, 【端口】: 【8o】}, \
         {【主机】: 【a】, 【路径】: 【a b】}, {【主机】: 【a】, 【路径】: 【b】}, \
         {【路径】: 【//a】}, {【路径】: 【a:b】}, {【主机】: 【a?b】}, \
         {【主机】: 【[a]b]】}, {【主机】: 【a:b】}, {【用户】: 【u@x】, 【主机】: 【h】}]\n",
    );
    src.push_str("名 拦2 = 0\n");
    src.push_str("循环 h 于 组死 {\n");
    src.push_str("  名 过 = 假\n");
    src.push_str("  尝试 {\n");
    src.push_str("    网址.合(h)\n");
    src.push_str("  } 接住 (e) {\n");
    src.push_str("    过 = 真\n");
    src.push_str("  }\n");
    src.push_str("  如果 过 {\n");
    src.push_str("    拦2 += 1\n");
    src.push_str("  } 否则 {\n");
    src.push_str("    文本：【合漏 】 + 转字(h)\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【合死 】 + 转字(长度(组死))\n");
    src.push_str("文本：【合拦 】 + 转字(拦2)\n");
    src.push_str("名 基拦 = 假\n");
    src.push_str("尝试 {\n");
    src.push_str("  网址.相对(【/a】, 【b】)\n");
    src.push_str("} 接住 (e) {\n");
    src.push_str("  基拦 = 真\n");
    src.push_str("}\n");
    src.push_str("文本：【基拦 】 + 转字(基拦)\n");
    // 未定义≠空 四形（§5.3）
    src.push_str("名 未定 = 0\n");
    src.push_str("如果 非 含(网址.解(【http://a】), 【查询】) {\n");
    src.push_str("  未定 += 1\n");
    src.push_str("}\n");
    src.push_str("如果 网址.解(【http://a?】)[【查询】] == 【】 {\n");
    src.push_str("  未定 += 1\n");
    src.push_str("}\n");
    src.push_str("如果 网址.解(【http://a#】)[【片段】] == 【】 {\n");
    src.push_str("  未定 += 1\n");
    src.push_str("}\n");
    src.push_str("如果 网址.解(【//】)[【主机】] == 【】 {\n");
    src.push_str("  未定 += 1\n");
    src.push_str("}\n");
    src.push_str("文本：【未定 】 + 转字(未定)\n");
    // 合 的互逆正形：有主机路径须 / 开头；有方案时首段冒号合法
    src.push_str("文本：网址.合({【主机】: 【a】, 【路径】: 【/b】})\n");
    src.push_str("文本：网址.合({【方案】: 【http】, 【路径】: 【a:b】})\n");
    src.push_str("文本：【点段 】 + 网址.解(【http://a/b/../c】)[【路径】]\n");

    let d = std::path::Path::new("build/vm-sandbox/d219");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("网址.tsnow"), std::fs::read_to_string("库/网址.tsnow").unwrap())
        .unwrap();
    std::fs::write(d.join("驱动.tsnow"), &src).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "d219网址");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    let want = [
        "计 42",
        "败 0",
        "回 25",
        "回错 0",
        "死 11",
        "拦 11",
        "合死 13",
        "合拦 13",
        "基拦 true",
        "未定 4",
        "//a/b",
        "http:a:b",
        "点段 /b/../c",
    ];
    assert_eq!(lines.len(), want.len(), "{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "行 {}：{:?}", i + 1, lines[i]);
    }
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

    const TEXT_CASES: &[(&str, &str)] = &[
        ("&amp;", "&"),
        ("&amp", "&"),
        ("&AMP;", "&"),
        ("&ampx", "&x"),
        ("&amp=", "&="),
        ("&amp;;", "&;"),
        ("&notit;", "¬it;"),
        ("&notin;", "∉"),
        ("&not", "¬"),
        ("&#65;", "A"),
        ("&#65", "A"),
        ("&#x41;", "A"),
        ("&#X41;", "A"),
        ("&#x41", "A"),
        ("&#0;", "�"),
        ("&#x110000;", "�"),
        ("&#xD800;", "�"),
        ("&#x80;", "€"),
        ("&#x81;", "\u{81}"),
        ("&#x9F;", "Ÿ"),
        ("&#xA0;", " "),
        ("&#;", "&#;"),
        ("&#x;", "&#x;"),
        ("&#99999999999999999999;", "�"),
        ("&nbsp;", " "),
        ("&copy;", "©"),
        ("&NotEqualTilde;", "≂̸"),
        ("&lt;script&gt;", "<script>"),
        ("&", "&"),
        ("&&amp;", "&&"),
        ("&;", "&;"),
        ("&#", "&#"),
        ("a&b", "a&b"),
        ("&frac34;", "¾"),
        ("&frac34", "¾"),
        ("&sup1;", "¹"),
        ("&hellip;", "…"),
        ("&mdash;", "—"),
        ("&#x1F600;", "😀"),
        ("&#128512;", "😀"),
    ];
    const ATTR_CASES: &[(&str, &str)] = &[
        ("&amp;", "&"),
        ("&amp", "&"),
        ("&AMP;", "&"),
        ("&ampx", "&ampx"),
        ("&amp=", "&amp="),
        ("&amp;;", "&;"),
        ("&notit;", "&notit;"),
        ("&notin;", "∉"),
        ("&not", "¬"),
        ("&nota", "&nota"),
        ("&#65;", "A"),
        ("&#65", "A"),
        ("&frac34", "¾"),
        ("&frac34x", "&frac34x"),
    ];

/// 昙雪源字面量转义（壳内控制符：\ 】 { }）
fn q(s: &str) -> String {
    let mut o = String::from("【");
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '】' => o.push_str("\\】"),
            '{' => o.push_str("\\{"),
            '}' => o.push_str("\\}"),
            _ => o.push(c),
        }
    }
    o.push('】');
    o
}

/// D220：库/HTML 解面（实体反转）——CPython `html.unescape` 为黄金（文本上下文
/// 40 案）＋属性上下文 14 案（HTML 规范 historical reasons 分支）＋码点边界
/// （C1 映射/代理/越界）＋义∘解∘义＝义 律＋规模面（2000 实体、1000 裸 &）。
/// 艺术符号不入源（词表）——`&check;` 以码点断言。
#[test]
fn d220_html_unescape() {
    let mut src = String::new();
    src.push_str("库 H = 【HTML.tsnow】\n");
    src.push_str("名 文表 = [\n");
    for (c, w) in TEXT_CASES {
        src.push_str(&format!("  [{}, {}],\n", q(c), q(w)));
    }
    src.push_str("]\n");
    src.push_str("名 败 = 0\n");
    src.push_str("循环 对 于 文表 {\n");
    src.push_str("  名 得 = H.解(对[0])\n");
    src.push_str("  如果 得 != 对[1] {\n");
    src.push_str("    败 += 1\n");
    src.push_str("    文本：【文败 】 + 对[0] + 【 → 】 + 得\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【文计 】 + 转字(长度(文表))\n");
    src.push_str("文本：【文败 】 + 转字(败)\n");
    src.push_str("名 属表 = [\n");
    for (c, w) in ATTR_CASES {
        src.push_str(&format!("  [{}, {}],\n", q(c), q(w)));
    }
    src.push_str("]\n");
    src.push_str("名 败2 = 0\n");
    src.push_str("循环 对 于 属表 {\n");
    src.push_str("  名 得 = H.解(对[0], 真)\n");
    src.push_str("  如果 得 != 对[1] {\n");
    src.push_str("    败2 += 1\n");
    src.push_str("    文本：【属败 】 + 对[0] + 【 → 】 + 得\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【属计 】 + 转字(长度(属表))\n");
    src.push_str("文本：【属败 】 + 转字(败2)\n");
    src.push_str("文本：【码 】 + 转字(转码(段(H.解(【&check;】), 0, 0)))\n");
    src.push_str("文本：【码 】 + 转字(转码(段(H.解(【&#x80;】), 0, 0)))\n");
    src.push_str("文本：【码 】 + 转字(转码(段(H.解(【&#xD800;】), 0, 0)))\n");
    src.push_str("文本：【码 】 + 转字(长度(H.解(【&NotEqualTilde;】)))\n");
    src.push_str("名 法 = 0\n");
    src.push_str("名 样 = [【a & b】, 【<x>】, 【\"q\" & 'r'】, 【中 & 文】, 【&amp;】, 【&#65;】]\n");
    src.push_str("循环 s 于 样 {\n");
    src.push_str("  如果 H.义(H.解(H.义(s))) == H.义(s) {\n");
    src.push_str("    法 += 1\n");
    src.push_str("  }\n");
    src.push_str("}\n");
    src.push_str("文本：【法 】 + 转字(法)\n");
    src.push_str("名 大 = []\n");
    src.push_str("名 k = 0\n");
    src.push_str("当 k < 2000 {\n");
    src.push_str("  追加(大, 【&amp;】)\n");
    src.push_str("  k += 1\n");
    src.push_str("}\n");
    src.push_str("文本：【大 】 + 转字(长度(H.解(连接(大, 【】))))\n");
    src.push_str("名 裸 = []\n");
    src.push_str("k = 0\n");
    src.push_str("当 k < 1000 {\n");
    src.push_str("  追加(裸, 【&】)\n");
    src.push_str("  k += 1\n");
    src.push_str("}\n");
    src.push_str("名 裸文 = 连接(裸, 【】)\n");
    src.push_str("文本：【裸 】 + 转字(H.解(裸文) == 裸文)\n");

    let d = std::path::Path::new("build/vm-sandbox/d220");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("HTML.tsnow"), std::fs::read_to_string("库/HTML.tsnow").unwrap())
        .unwrap();
    std::fs::write(d.join("驱动.tsnow"), &src).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "d220解面");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    let want = [
        "文计 40",
        "文败 0",
        "属计 14",
        "属败 0",
        "码 10003",
        "码 8364",
        "码 65533",
        "码 2",
        "法 6",
        "大 2000",
        "裸 true",
    ];
    assert_eq!(lines.len(), want.len(), "{:?}", lines);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(&lines[i], w, "行 {}：{:?}", i + 1, lines[i]);
    }
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// D222：**模块面 名 提升**——v2 命名空间展开时把顶层 `名 x = …` 提升为
/// `名 x = 空` ＋原位赋值（词法器变换，四路共享）。围栏三面：
/// ①函数定义在 名 之前、导入后调用 → 读到值（曾：tree 可、VM/原生 die）；
/// ②模块体未初始化读 → 空（与 D125 块级函数名同律）；③提升不破「导入一次」。
#[test]
fn d222_module_hoist() {
    let lib = "函数 取() {\n  结果 表\n}\n文本：取()\n名 表 = 7\n文本：取()\n文本：早\n名 早 = 1\n文本：早\n";
    let main = "库 M = 【hoist.tsnow】\n文本：M.取()\n";
    let d = std::path::Path::new("build/vm-sandbox/d222");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("hoist.tsnow"), lib).unwrap();
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "d222提升");
    let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
    let want = ["空", "7", "空", "1", "7"];
    assert_eq!(lines, want, "模块面提升后输出");
    assert_eq!(combined(&t), combined(&v), "树/VM");

    // 未提升面（函数体内 名）保持「未定义即 die」——语义边界不被扩大
    let bad = "build/vm-sandbox/d222/体内.tsnow";
    std::fs::write(bad, "函数 f() {\n  文本：x\n  名 x = 1\n}\nf()\n").unwrap();
    let (t2, v2) = run_both_path(std::path::Path::new(bad), "d222体内");
    assert!(t2.1.as_deref().unwrap_or("").contains("未定义的变量：x"), "{:?}", t2.1);
    assert_eq!(combined(&t2), combined(&v2), "树/VM（体内）");
}

// ==================== D227 清洁体闸扩面——只读内置白名单 ====================

/// D227：捕获分类表完备对账——宿主 BUILTIN_READ_ARGS ↔ BUILTIN_SIGS 双向同集；
/// 读位越签名域即红；镜像 自举/编译器.tsnow 读位表逐行同（平行表扩形律——新表
/// 入 d153 族对账；identity 面——环境变量 缺省位原样返回故其位必空——行钉）。
#[test]
fn d227_capture_table_exhaustive() {
    let sig_names: std::collections::BTreeSet<&str> =
        builtins::BUILTIN_SIGS.iter().map(|x| x.name).collect();
    let tbl_names: std::collections::BTreeSet<&str> =
        builtins::BUILTIN_READ_ARGS.iter().map(|(n, _)| *n).collect();
    assert_eq!(sig_names, tbl_names, "读位表须全内置覆盖（双向）");
    for (n, ps) in builtins::BUILTIN_READ_ARGS {
        let sig = builtins::BUILTIN_SIGS.iter().find(|x| x.name == *n).unwrap();
        for p in *ps {
            assert!(*p < sig.params.len(), "{} 读位 {} 越签名域", n, p);
        }
        if sig.params.is_empty() {
            assert!(ps.is_empty(), "{} 零参内置不得有读位", n);
        }
    }
    let get = |n: &str| -> Vec<usize> {
        builtins::BUILTIN_READ_ARGS
            .iter()
            .find(|(m, _)| *m == n)
            .unwrap()
            .1
            .to_vec()
    };
    assert_eq!(get("长度"), vec![0], "头牌位钉");
    assert!(get("追加").is_empty(), "存位钉——arg1 留存容器");
    assert!(get("列").is_empty(), "变参构造——成员留存");
    assert_eq!(get("环境变量"), vec![0], "缺省位(1)＝恒等返回面——必空");
    // 镜像表逐行同（文本解析——行形 [【名】, [位...]],）
    let mirror = std::fs::read_to_string("自举/编译器.tsnow").unwrap();
    let start = mirror.find("名 读位表 = [").expect("镜像读位表在册");
    let end = start + mirror[start..].find("
]
").expect("镜像读位表闭合");
    let mut mrows: Vec<(String, Vec<usize>)> = vec![];
    for line in mirror[start..end].lines() {
        let t = line.trim_start();
        if !t.starts_with("[【") {
            continue;
        }
        let close = t.find("】, [").unwrap();
        let open = t.find('【').unwrap();
        let name = t[open + 3..close].to_string();
        let rest = &t[close + 6..];
        let nums = rest.trim_end_matches([']', ',']);
        let ps: Vec<usize> = nums
            .split(", ")
            .filter(|x| !x.is_empty())
            .map(|x| x.parse().unwrap())
            .collect();
        mrows.push((name, ps));
    }
    assert_eq!(mrows.len(), builtins::BUILTIN_READ_ARGS.len(), "镜像表行数同");
    for (i, (n, host_ps)) in builtins::BUILTIN_READ_ARGS.iter().enumerate() {
        assert_eq!(mrows[i].0, *n, "镜像表第 {} 行名同", i);
        assert_eq!(mrows[i].1, host_ps.to_vec(), "镜像表 {} 读位同", n);
    }
}

/// D227：闸形状钉＋树/VM 行为面——真内置读位不拒闸（条件读内置双臂 grow／
/// 当 条件危险面／体读位直落 Reg 形）；存位与恒等返回位仍拒（零 grow 结构钉）。
#[test]
fn d227_readonly_gate_shapes() {
    let grow_count = |src: &str| -> usize {
        let lexed = lexer::lex(src).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        fp.protos[0]
            .ins
            .iter()
            .filter(|i| matches!(i, bytecode::Ins::FuseBin { grow: true, .. }))
            .count()
    };
    let cond_read = "名 s = 【头】
名 前 = 【头】
名 块 = 【十】
循环 i 从 0 到 99 {
  如果 开头是(s, 前) 且 长度(s) > 0 {
    s = s + 块
  } 否则 {
    s = s + 块
  }
}
";
    assert_eq!(grow_count(cond_read), 2, "条件读内置——闸开启（双臂各一 grow）");
    let store_face = "名 皿 = []
名 s = 【】
循环 i 从 1 到 3 {
  s = s + 【字】
  追加(皿, s)
}
";
    assert_eq!(grow_count(store_face), 0, "存位调用仍拒（D202 围栏②同面结构钉）");
    let ident_face = "名 s = 【初】
循环 i 从 1 到 3 {
  s = s + 【字】
  名 快 = 环境变量(【D227X】, s)
}
";
    assert_eq!(grow_count(ident_face), 0, "恒等返回面（缺省位）仍拒");
    let body_read = "名 s = 【头】
循环 i 从 1 到 3 {
  s = s + 段(s, 0, 1)
}
";
    assert_eq!(grow_count(body_read), 1, "体读位——闸开启（熔合扩层 Reg 形）");
    for src in [cond_read, store_face, ident_face, body_read] {
        let (t, v) = run_both(src, "d227");
        assert_eq!(combined(&t), combined(&v), "树/VM 逐字：{}", src);
    }
}
// ==================== D228 转义与编码补全——上下文分治收官 ====================

/// D228：HTML 脚本义/样式义（D211 挂账清偿）＋编64 网址安全/无垫变体（D141 挂账
/// 清偿）。黄金＝RFC 4648 §10 verbatim 向量＋§5 base64url（本机 Python stdlib
/// 交叉验证后固化的静态表 2026-11-17；原生成脚本不入库——表即事实源）；JS/CSS＝Go html/
/// template jsStr/css 表转录。树/VM 逐字＋黄金双 oracle；die 面钉码与消息。
#[test]
fn d228_escape_encode_library() {
    let lib_e = std::fs::read_to_string("库/编码.tsnow").unwrap();
    let lib_h = std::fs::read_to_string("库/HTML.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_d228");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("编码.tsnow"), &lib_e).unwrap();
    std::fs::write(d.join("HTML.tsnow"), &lib_h).unwrap();
    // 壳转义（\\ \` \{ \} \n \t——【 照字面；裸控制符不入源壳——连接＋字符 构造）
    let sh = |s: &str| -> String {
        let mut o = String::new();
        for c in s.chars() {
            match c {
                '\\' => o.push_str("\\\\"),
                '{' => o.push_str("\\{"),
                '}' => o.push_str("\\}"),
                '`' => o.push_str("\\`"),
                '\n' => o.push_str("\\n"),
                '\t' => o.push_str("\\t"),
                _ => o.push(c),
            }
        }
        o
    };
    let mut drv = String::from("库 编码 = 【编码.tsnow】\n库 HTML = 【HTML.tsnow】\n");
    let mut want: Vec<String> = vec![];
    // ── 面 1：编64 变体矩阵（RFC 4648 §10 向量＋§5 base64url＋§3.2 垫律）──
    let b64: Vec<(Vec<u32>, bool, bool, &str)> = vec![
        (vec![], false, true, ""),
        (vec![102], false, true, "Zg=="),
        (vec![102, 111], false, true, "Zm8="),
        (vec![102, 111, 111], false, true, "Zm9v"),
        (vec![102, 111, 111, 98], false, true, "Zm9vYg=="),
        (vec![102, 111, 111, 98, 97], false, true, "Zm9vYmE="),
        (vec![102, 111, 111, 98, 97, 114], false, true, "Zm9vYmFy"),
        (vec![251, 255], false, true, "+/8="),
        (vec![251, 255], true, true, "-_8="),
        (vec![251, 255], true, false, "-_8"),
        (vec![251], false, true, "+w=="),
        (vec![251], true, true, "-w=="),
        (vec![251], true, false, "-w"),
        (vec![251, 251, 251, 251], false, true, "+/v7+w=="),
        (vec![251, 251, 251, 251], true, true, "-_v7-w=="),
        (vec![251, 251, 251, 251], true, false, "-_v7-w"),
        (vec![0, 255, 254], false, true, "AP/+"),
        (vec![0, 255, 254], true, true, "AP_-"),
    ];
    for (bs, url, pad, exp) in &b64 {
        let bs: Vec<String> = bs.iter().map(|b| b.to_string()).collect();
        let flags = match (*url, *pad) {
            (false, true) => String::new(),
            (true, true) => ", 真".into(),
            (false, false) => ", 假, 假".into(),
            (true, false) => ", 真, 假".into(),
        };
        drv.push_str(&format!("文本：编码.编64([{}]{})\n", bs.join(", "), flags));
        want.push((*exp).into());
    }
    // ── 解64：变体严判＋无垫宽读 ──
    let dec: Vec<(&str, bool, &str)> = vec![
        ("+/8=", false, "[251, 255]"),
        ("-_8=", true, "[251, 255]"),
        ("-_8", true, "[251, 255]"),
        ("AP/+", false, "[0, 255, 254]"),
        ("AP_-", true, "[0, 255, 254]"),
    ];
    for (inp, url, exp) in &dec {
        let f = if *url { ", 真" } else { "" };
        drv.push_str(&format!("文本：编码.解64(【{}】{})\n", inp, f));
        want.push((*exp).into());
    }
    // ── die 面（变体严判/错垫/越域/参数型）──
    let die: Vec<(&str, &str)> = vec![
        ("编码.解64(【Z】)", "编码 无效：长度余 1"),
        ("编码.解64(【Zg=】)", "编码 无效：填充不对"),
        ("编码.解64(【Z=g=】)", "编码 无效：字符不在字母表"),
        ("编码.解64(【-_8=】, 假)", "编码 无效：字符不在字母表"),
        ("编码.解64(【+/8=】, 真)", "编码 无效：字符不在字母表"),
        ("编码.编64([300])", "编码 只收字节（0..255），得到 300"),
        ("编码.编64([1], 1)", "编码 无效：编64 的网址需要真假，得到 数"),
    ];
    for (call, msg) in &die {
        drv.push_str(&format!(
            "尝试 {{ {} }} 接住 (e, 码) {{ 文本：码 文本：e }}\n",
            call
        ));
        want.push("自定".into());
        want.push((*msg).into());
    }
    // ── 面 2：脚本义（Go jsStr 表转录）──
    let js: Vec<(String, bool, String)> = vec![
        ("plain ascii text".into(), false, "plain ascii text".into()),
        ("a</script>b".into(), false, "a\\u003c\\/script\\u003eb".into()),
        (
            "say \"hi\" & 'bye'".into(),
            false,
            "say \\u0022hi\\u0022 \\u0026 \\u0027bye\\u0027".into(),
        ),
        ("back\\slash".into(), false, "back\\\\slash".into()),
        ("a+b = c".into(), false, "a\\u002bb = c".into()),
        ("tab\there".into(), false, "tab\\there".into()),
        ("nl\nhere".into(), false, "nl\\nhere".into()),
        ("中文保持原样 —emoji→ 🙂".into(), false, "中文保持原样 —emoji→ 🙂".into()),
        ("template ${x} here".into(), false, "template ${x} here".into()),
        (
            "template ${x} here".into(),
            true,
            "template \\u0024\\u007bx\\u007d here".into(),
        ),
    ];
    for (inp, tpl, exp) in &js {
        let arg = if *tpl { ", 真" } else { "" };
        drv.push_str(&format!("文本：HTML.脚本义(【{}】{})\n", sh(inp), arg));
        want.push(exp.clone());
    }
    // 控制符/LS/PS 面——裸控制符不入源壳：连接＋字符 构造（\v 一律 \u000b——
    // IE6 短形裁弃；\u00XX 小写两位；U+2028/2029 = TC39 json-superset 历史坑）
    let ctl: Vec<(&str, u32, &str, String)> = vec![
        ("v", 0x0b, "x", "v\\u000bx".into()),
        ("nul", 0x00, "end", "nul\\u0000end".into()),
        ("x", 0x1f, "y", "x\\u001fy".into()),
        ("ls", 0x2028, "x", "ls\\u2028x".into()),
        ("p", 0x2029, "", "p\\u2029".into()),
        (
            "del",
            0x7f,
            " stays",
            "del".to_string() + &char::from_u32(0x7f).unwrap().to_string() + " stays",
        ),
    ];
    for (a, cp, b, exp) in &ctl {
        drv.push_str(&format!(
            "文本：HTML.脚本义(连接([【{}】, 字符({}), 【{}】], 【】))\n",
            a, cp, b
        ));
        want.push(exp.clone());
    }
    drv.push_str("文本：HTML.脚本义(连接([【ff】, 字符(12), 【rr】, 字符(13)], 【】))\n");
    want.push("ff\\frr\\r".into());
    // ── 面 3：样式义（Go css 表转录＋条件空格契约）──
    let css: Vec<(String, String)> = vec![
        ("plain".into(), "plain".into()),
        ("a;b}c".into(), "a\\3b b\\7d c".into()),
        (
            "q \"x\" & 'y'".into(),
            "q \\22x\\22  \\26  \\27y\\27 ".into(),
        ),
        ("p(a)+b/c".into(), "p\\28 a\\29\\2b b\\2f c".into()),
        ("k:v".into(), "k\\3av".into()),
        ("<tag>{x}".into(), "\\3ctag\\3e\\7bx\\7d ".into()),
        ("bs\\\\keep".into(), "bs\\\\\\\\keep".into()),
        ("tab\there".into(), "tab\\9here".into()),
        ("nl\nend".into(), "nl\\a end".into()),
        ("semi;a".into(), "semi\\3b a".into()),
        ("semi;0".into(), "semi\\3b 0".into()),
        ("semi; ".into(), "semi\\3b  ".into()),
        ("brace}".into(), "brace\\7d ".into()),
        ("中文保持原样".into(), "中文保持原样".into()),
        ("end;".into(), "end\\3b ".into()),
    ];
    for (inp, exp) in &css {
        drv.push_str(&format!("文本：HTML.样式义(【{}】)\n", sh(inp)));
        want.push(exp.clone());
    }
    drv.push_str("文本：HTML.样式义(连接([【nul】, 字符(0), 【x】], 【】))\n");
    want.push("nul\\0x".into());
    std::fs::write(d.join("驱动.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "d228");
    assert_eq!(combined(&t), combined(&v), "树/VM 逐字");
    let got: Vec<String> = t.0.clone();
    assert_eq!(got.len(), want.len(), "行数（got={:?} want={:?}）", got, want);
    for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        assert_eq!(g, w, "黄金第 {} 行", i + 3);
    }
}

#[test]
fn encoding_base32_58_qp() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_enc32");
    std::fs::create_dir_all(d).unwrap();
    std::fs::copy("库/编码.tsnow", d.join("编码.tsnow")).unwrap();
    let arr = |b: &[u8]| -> String { format!("[{}]", b.iter().map(u8::to_string).collect::<Vec<_>>().join(",")) };
    let mut src = String::from("库 编码 = 【编码.tsnow】\n名 败 = 0\n");
    let b32: Vec<(Vec<u8>, &str)> = vec![
        (vec![], ""), (vec![102], "MY======"), (vec![102, 111], "MZXQ===="),
        (vec![102, 111, 111], "MZXW6==="), (vec![102, 111, 111, 98], "MZXW6YQ="),
        (vec![102, 111, 111, 98, 97], "MZXW6YTB"), (vec![102, 111, 111, 98, 97, 114], "MZXW6YTBOI======"),
    ];
    for (b, exp) in &b32 {
        let a = arr(b);
        src.push_str(&format!("尝试 {{ 断言等(编码.编32({a}), 【{exp}】) 断言等(编码.解32(编码.编32({a})), {a}) 断言等(编码.解32十六(编码.编32十六({a})), {a}) }} 接住 (e, 码) {{ 败 += 1 }}\n"));
    }
    src.push_str("尝试 { 断言等(编码.编32十六([102, 111, 111, 98, 97, 114]), 【CPNMUOJ1E8======】) } 接住 (e, 码) { 败 += 1 }\n");
    let b58: Vec<(Vec<u8>, &str)> = vec![
        (b"Hello World!".to_vec(), "2NEpo7TZRRrLZSi2U"), (vec![0, 0, 40, 127, 180, 205], "11233QC4"),
        (vec![0], "1"), (vec![0, 0], "11"), (b"foobar".to_vec(), "t1Zv2yaZ"),
    ];
    for (b, exp) in &b58 {
        let a = arr(b);
        src.push_str(&format!("尝试 {{ 断言等(编码.编58({a}), 【{exp}】) 断言等(编码.解58(编码.编58({a})), {a}) }} 接住 (e, 码) {{ 败 += 1 }}\n"));
    }
    let qp: Vec<(Vec<u8>, &str)> = vec![
        (b"abc".to_vec(), "abc"), (vec![97, 32], "a=20"), (vec![97, 9], "a=09"),
        (vec![61], "=3D"), (vec![99, 97, 102, 233], "caf=E9"), (vec![0, 1], "=00=01"),
    ];
    for (b, exp) in &qp {
        let a = arr(b);
        src.push_str(&format!("尝试 {{ 断言等(编码.编QP({a}), 【{exp}】) }} 接住 (e, 码) {{ 败 += 1 }}\n"));
    }
    for b in [b"abc".to_vec(), vec![99, 97, 102, 233], vec![97; 80], b"line1\nline2".to_vec(), vec![0, 1, 2], vec![97; 200]] {
        let a = arr(&b);
        src.push_str(&format!("尝试 {{ 断言等(编码.解QP(编码.编QP({a})), {a}) }} 接住 (e, 码) {{ 败 += 1 }}\n"));
    }
    src.push_str("尝试 { 断言等(长度(编码.编QP([97, 97, 97])), 3) } 接住 (e, 码) { 败 += 1 }\n");
    let rejects = ["编码.解32(【mzxw6ytboi======】)", "编码.解32(【MZXW6YTBOI=====】)",
        "编码.解32(【MZXW6YTBOJ======】)", "编码.解32(【MY】)", "编码.解32十六(【MZXW6YTBOI======】)",
        "编码.解58(【0OIl】)", "编码.解QP(【=e9】)", "编码.解QP(【abc=】)", "编码.编32([300])", "编码.编58([256])"];
    for (i, call) in rejects.iter().enumerate() {
        src.push_str(&format!("名 拒{i} = 假 尝试 {{ {call} }} 接住 (e, 码) {{ 拒{i} = 真 }} 断言等(拒{i}, 真)\n"));
    }
    src.push_str("断言等(败, 0)\n文本：【ENC-OK】\n");
    std::fs::write(d.join("驱动.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "enc32");
    assert_eq!(t.1, None);
    assert_eq!(v.1, None);
    assert_eq!(t.0, ["ENC-OK"]);
    assert_eq!(t.0, v.0);
}

#[test]
fn grapheme_boundaries() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_grapheme");
    common::grapheme::prepare(d, "字素");
    let mut src = String::from("库 字素 = 【字素.tsnow】\n");
    src.push_str("断言等(字素.字素长(【】), 0)\n");
    src.push_str("断言等(字素.字素长(【a】), 1)\n");
    src.push_str("断言等(字素.字素长(连接([字符(768)], 【】)), 1)\n");
    src.push_str("断言等(字素.字素长(连接([字符(127462), 字符(127468), 字符(127482), 字符(127480)], 【】)), 2)\n");
    src.push_str("断言等(字素.字素长(连接([字符(128104), 字符(8205), 字符(128105), 字符(8205), 字符(128103)], 【】)), 1)\n");
    src.push_str("断言等(字素.截字素(【abc】, 0), 【】)\n");
    src.push_str("断言等(字素.截字素(【abc】, 99), 【abc】)\n");
    src.push_str("断言等(字素.字素(连接([【a】, 字符(127462), 字符(127468), 【b】], 【】))[1], 连接([字符(127462), 字符(127468)], 【】))\n");
    src.push_str("名 拒 = 0\n尝试 { 字素.字素(1) } 接住 (e, 码) { 断言等(码, 【自定】) 拒 += 1 }\n尝试 { 字素.截字素(【a】, -1) } 接住 (e, 码) { 拒 += 1 }\n断言等(拒, 2)\n");
    src.push_str("文本：【GB-OK】\n");
    std::fs::write(d.join("驱动.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "grapheme");
    assert_eq!(t.1, None);
    assert_eq!(v.1, None);
    assert_eq!(t.0, ["GB-OK"]);
    assert_eq!(t.0, v.0);
}

#[test]
fn grapheme_unicode_15_1_vectors() {
    let (vectors, unrepresentable) = common::grapheme::vectors();
    eprintln!("字素向量：{}；输入无法表示：{}", vectors.len(), unrepresentable);
    let d = std::path::Path::new("build/vm-sandbox/tiku_grapheme_vectors");
    common::grapheme::prepare(d, "字素");
    let mut failures = Vec::new();
    for part in vectors.chunks(256) {
        std::fs::write(d.join("驱动.tsnow"), common::grapheme::program(part, "字素", "字素")).unwrap();
        let (t, v) = run_both_path(&d.join("驱动.tsnow"), "grapheme_vectors");
        assert_eq!(t.1, None);
        assert_eq!(v.1, None);
        assert_eq!(t.0, v.0);
        assert_eq!(t.0.last(), Some(&format!("GRAPHEME {}", part.len())));
        failures.extend(t.0.into_iter().filter(|line| !line.starts_with("GRAPHEME ")));
    }
    assert!(failures.is_empty(), "{} 项不符：{:#?}", failures.len(), failures);
}

#[test]
fn idna_unicode_15_1_vectors() {
    let (vectors, unrepresentable) = common::idna::vectors();
    eprintln!("IDNA 向量：{}；输入无法表示的代理码点：{}", vectors.len(), unrepresentable);
    let d = std::path::Path::new("build/vm-sandbox/tiku_idna_vectors");
    common::idna::prepare(d);
    let mut failures = Vec::new();
    for part in vectors.chunks(256) {
        std::fs::write(d.join("驱动.tsnow"), common::idna::program(part)).unwrap();
        let (t, v) = run_both_path(&d.join("驱动.tsnow"), "idna_vectors");
        assert_eq!(t.1, None);
        assert_eq!(v.1, None);
        assert_eq!(t.0, v.0);
        let expected = format!("IDNA {}", part.len() * 2);
        assert_eq!(t.0.last(), Some(&expected));
        failures.extend(t.0.into_iter().filter(|line| !line.starts_with("IDNA ")));
    }
    assert!(failures.is_empty(), "{} 项不符：{:#?}", failures.len(), failures);
}

#[test]
fn idna_nontransitional_boundaries() {
    let d = std::path::Path::new("build/vm-sandbox/tiku_idna");
    std::fs::create_dir_all(d).unwrap();
    for name in ["域名", "编码", "规范化"] {
        std::fs::copy(format!("库/{name}.tsnow"), d.join(format!("{name}.tsnow"))).unwrap();
    }
    let mut src = String::from("库 域名 = 【域名.tsnow】\n");
    let cases = [
        ("Bücher.de", "xn--bcher-kva.de", "bücher.de"),
        ("日本語。ＪＰ", "xn--wgv71a119e.jp", "日本語.jp"),
        ("FAẞ.de", "xn--fa-hia.de", "faß.de"),
        ("xn--bcher-kva.de", "xn--bcher-kva.de", "bücher.de"),
        ("EXAMPLE.COM", "example.com", "example.com"),
        ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
    ];
    for (input, ascii, unicode) in cases {
        src.push_str(&format!(
            "断言等(域名.到ASCII(【{input}】), 【{ascii}】)\n断言等(域名.到Unicode(【{input}】), 【{unicode}】)\n"
        ));
        src.push_str(&format!(
            "断言等(域名.到ASCII(域名.到Unicode(【{ascii}】)), 【{ascii}】)\n"
        ));
    }
    src.push_str("名 拒数 = 0\n函数 拒(f, 文) { 尝试 { f(文) } 接住 (e, 码) { 断言等(码, 【自定】) 拒数 += 1 } }\n");
    let invalid = ["xn--", "xn--google-", "xn--u-ccb", "xn--8i7caa", "-a", "ab--cd", "_srv", "a b", "a/b"];
    for input in invalid {
        src.push_str(&format!("拒(域名.到ASCII, 【{input}】)\n拒(域名.到Unicode, 【{input}】)\n"));
    }
    src.push_str("拒(域名.到ASCII, 【a】 + 字符(8204) + 【b】)\n拒(域名.到ASCII, 【a】 + 字符(8205) + 【b】)\n");
    src.push_str("拒(域名.到ASCII, 【0a.】 + 字符(1488))\n拒(域名.到ASCII, 1)\n拒(域名.到Unicode, [])\n");
    src.push_str("拒(域名.到ASCII, 【a..b】)\n拒(域名.到Unicode, 【】)\n拒(域名.到ASCII, 【】)\n断言等(域名.到Unicode(【a.】), 【a.】)\n断言等(域名.到ASCII(【a.】), 【a.】)\n");
    src.push_str("断言等(拒数, 26)\n文本：【IDNA-OK】\n");
    std::fs::write(d.join("驱动.tsnow"), src).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "idna");
    assert_eq!(t.1, None);
    assert_eq!(v.1, None);
    assert_eq!(t.0, ["IDNA-OK"]);
    assert_eq!(t.0, v.0);
}

// ==================== Punycode RFC 3492 编码层（IDNA 阶段1）====================

/// Punycode RFC 3492 编/解（编码层，非 IDNA——国际化域名 到ASCII/到Unicode 阶段2/3）。
/// 自主点：任意精度整数免溢出（RFC §6.4 overflow fail 化为码点域/代理范围检查）；
/// 恒小写输出＋解码大小写宽收（§5 MUST；附录 A 混合大小写注解 IDNA 不用——糟粕裁弃）；
/// 无 xn-- 前缀（IDNA 层职责，Node punycode.toASCII 裸编码冒充教训）。黄金＝RFC §7.1
/// 向量＋IdnaTestV2 xn-- 对＋边界，Python punycode codec 独立 oracle 交叉验证（D051）。
/// 取证 build/取证/IDNA-UTS46取证.md。
#[test]
fn punycode_rfc3492() {
    let lib = std::fs::read_to_string("库/编码.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_punycode");
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("编码.tsnow"), &lib).unwrap();
    let mut drv = String::from("库 编码 = 【编码.tsnow】\n");
    let mut want: Vec<String> = vec![];
    // 编码黄金（RFC §7.1 B/G/L/S＋IdnaTestV2 xn-- 对＋边界）
    let enc: Vec<(&str, &str)> = vec![
        ("bücher", "bcher-kva"),
        ("日本語", "wgv71a119e"),
        ("☕", "53h"),
        ("faß", "fa-hia"),
        ("öbb", "bb-eka"),
        ("βόλος", "nxasmm1c"),
        ("他们为什么不说中文", "ihqwcrb4cv8a8dqg056pqjye"),
        ("3年B組金八先生", "3B-ww4c5e180e575a65lsy2b"),
        ("-> $1.00 <-", "-> $1.00 <--"),
        ("中", "fiq"),
        ("abc", "abc-"),
    ];
    for (inp, exp) in &enc {
        drv.push_str(&format!("文本：编码.编Punycode(【{}】)\n", inp));
        want.push((*exp).into());
    }
    // 空串边界（长度断言避空行计数歧义）
    drv.push_str("文本：长度(编码.编Punycode(【】))\n");
    want.push("0".into());
    drv.push_str("文本：长度(编码.解Punycode(【】))\n");
    want.push("0".into());
    // 解码黄金（含大小写宽收 RFC §5 MUST——BCHER-KVA 基本段照抄、delta 宽收）
    let dec: Vec<(&str, &str)> = vec![
        ("bcher-kva", "bücher"),
        ("wgv71a119e", "日本語"),
        ("53h", "☕"),
        ("fa-hia", "faß"),
        ("ihqwcrb4cv8a8dqg056pqjye", "他们为什么不说中文"),
        ("3B-ww4c5e180e575a65lsy2b", "3年B組金八先生"),
        ("BCHER-KVA", "BüCHER"),
    ];
    for (inp, exp) in &dec {
        drv.push_str(&format!("文本：编码.解Punycode(【{}】)\n", inp));
        want.push((*exp).into());
    }
    // die 面（类型/非法 digit/字面段非基本/意外结束）
    let die: Vec<(&str, &str)> = vec![
        ("编码.编Punycode(1)", "编码 无效：Punycode 需要文字，得到 数"),
        ("编码.解Punycode(1)", "编码 无效：Punycode 需要文字，得到 数"),
        ("编码.解Punycode(【ib9b】)", "编码 无效：Punycode 码点越域或代理"),
        ("编码.解Punycode(【en32g】)", "编码 无效：Punycode 码点越域或代理"),
        ("编码.解Punycode(【999999999999999999】)", "编码 无效：Punycode 码点越域或代理"),
        ("编码.解Punycode(【abc!】)", "编码 无效：Punycode 字符不在基内"),
        ("编码.解Punycode(【中-】)", "编码 无效：Punycode 字面段含非基本码点"),
        ("编码.解Punycode(【bcher-kv】)", "编码 无效：Punycode 输入意外结束"),
    ];
    for (call, msg) in &die {
        drv.push_str(&format!(
            "尝试 {{ {} }} 接住 (e, 码) {{ 文本：码 文本：e }}\n",
            call
        ));
        want.push("自定".into());
        want.push((*msg).into());
    }
    std::fs::write(d.join("驱动.tsnow"), &drv).unwrap();
    let (t, v) = run_both_path(&d.join("驱动.tsnow"), "punycode");
    assert_eq!(combined(&t), combined(&v), "树/VM 逐字");
    let got: Vec<String> = t.0.clone();
    assert_eq!(got.len(), want.len(), "行数（got={:?} want={:?}）", got, want);
    for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        assert_eq!(g, w, "黄金第 {} 行", i + 1);
    }
}

// ==================== D229 位运算符号族——镜像主导首演 ====================

/// D229：& | << >> ~ 五记号（^ 恒乘方 ⇒ 位异或无符号——D078 verbatim）。
/// 层级＝Python/Rust/JS 共识序（比较 < | < & < 移位 < 加减——C「== 紧于 &」
/// 陷阱面与 Go「& 在乘级」糟粕裁弃，取证 build/取证/D229位运算符号族取证.md）。
/// 语义恒等＝对应内置逐字同（符号直落内置臂——LoadBuiltin 直发不可遮蔽；
/// 树端 builtins::call 同达同一实现——三端单一来源）。
/// 镜像主导首演：语法先在 自举/词法器.tsnow＋解析器.tsnow 落地、种子链真跑
/// 11 项探针全绿后，Rust 反向转录（token/词法器/解析器/ast/bytecode 五面 twin）。
#[test]
fn d229_bit_symbols() {
    // ── 主驱动：基本面＋层级钉＋语义恒等＋遮蔽免疫＋运行期 die 面 ──
    let mut drv = String::new();
    let mut want: Vec<String> = vec![];
    macro_rules! line {
        ($s: expr, $o: expr) => {{
            drv.push_str($s);
            drv.push('\n');
            want.push($o.to_string());
        }};
    }
    // 基本面（值＝Python 机器可核——2^k 位型手算逐字）
    line!("文本：6 & 3", "2");
    line!("文本：6 | 3", "7");
    line!("文本：1 << 4", "16");
    line!("文本：16 >> 2", "4");
    line!("文本：~5", "-6");
    line!("文本：~0", "-1");
    line!("文本：~~5", "5");
    line!("文本：-12 >> 2", "-3");
    line!("文本：4611686018427387904 & 3", "0");
    line!("文本：4611686018427387904 | 1", "4611686018427387905");
    // 层级钉（weak→strong＝比较 < | < & < 移位 < 加减）
    line!("文本：6 | 9 & 3", "7");
    line!("文本：1 & 2 | 4", "4");
    line!("文本：1 << 2 + 3", "32");
    line!("文本：2 << 1 | 1", "5");
    line!("文本：5 & 1 == 1", "true");
    line!("文本：2 < 3 | 0", "true");
    // 语义恒等（符号 == 未遮蔽内置调用——输出逐字同）
    line!("文本：258 & 13 == 位与(258, 13)", "true");
    line!("文本：258 | 13 == 位或(258, 13)", "true");
    line!("文本：258 << 2 == 左移(258, 2)", "true");
    line!("文本：258 >> 2 == 右移(258, 2)", "true");
    line!("文本：~258 == 位反(258)", "true");
    // 运行期 die 面（语义恒等——符号 die 文案＝内置逐字同）
    drv.push_str("尝试 { 文本：1 & 2.5 } 接住 (e) { 文本：e }\n");
    want.push("位与 的参数需要整数".into());
    drv.push_str("尝试 { 文本：1 | 【x】 } 接住 (e) { 文本：e }\n");
    want.push("位或 的参数需要整数".into());
    drv.push_str("尝试 { 文本：~【x】 } 接住 (e) { 文本：e }\n");
    want.push("位反 的参数需要整数".into());
    // 位域恒等（64 位内整数——D058 家族语义；超域 die 与内置逐字同）
    drv.push_str("尝试 { 文本：2^100 & 7 } 接住 (e) { 文本：e }\n");
    want.push("位与 的参数需要 64 位内的整数".into());
    // 树/VM 逐字
    let lexed = lexer::lex(&drv).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let (t, v) = tansnow::interp::with_big_stack(move || {
        let mut it = Interp::new();
        let terr = it.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((it.out, terr), (vout, verr))
    });
    assert_eq!(combined(&t), combined(&v), "树/VM 逐字");
    let got: Vec<String> = t.0.clone();
    assert_eq!(got.len(), want.len(), "行数（got={:?}）", got);
    for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        assert_eq!(g, w, "黄金第 {} 行", i + 1);
    }
    // ── 遮蔽免疫（独立程序——D062 顶定义预扫全文件位：位与 定义即劫持全文件
    // 「名字调用面」（既有法）；符号 & 恒直落内置臂不经预扫——两轨语义差即本钉）──
    let drv2 = "函数 位与(x, y) {\n  结果 999\n}\n文本：6 & 3\n文本：位与(6, 3)\n";
    let lexed2 = lexer::lex(drv2).unwrap();
    let stmts2 = parser::parse(&lexed2.toks, &lexed2.lines, &lexed2.cols).unwrap();
    let (t2, v2) = tansnow::interp::with_big_stack(move || {
        let mut it = Interp::new();
        let terr = it.run(&stmts2).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts2);
        let mut vout = vec![];
        let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((it.out, terr), (vout, verr))
    });
    assert_eq!(combined(&t2), combined(&v2), "遮蔽 树/VM 逐字");
    assert_eq!(t2.0, vec!["2".to_string(), "999".to_string()], "遮蔽免疫两轨");
    // ── 词法教学面（&& || 不存在——D025 教学式诊断；词法错不可接住故独立断言）──
    let d1 = lexer::lex("名 q = 1 && 2\n").err().unwrap();
    assert!(
        d1.to_string().contains("&& 不存在——逻辑且请写 且"),
        "{}",
        d1
    );
    let d2 = lexer::lex("名 q = 1 || 2\n").err().unwrap();
    assert!(
        d2.to_string().contains("|| 不存在——逻辑或请写 或"),
        "{}",
        d2
    );
}
// ==================== D230 复合赋值位族——镜像主导第二次应用 ====================

/// D230：&= |= <<= >>= 四记号（位异或无 ^=——^ 恒乘方；~ 一元无复合形——
/// Python augop 表同判）。语义＝C11 §6.5.16.2 verbatim「E1 = E1 op (E2),
/// except that the lvalue E1 is evaluated only once」——进既有复合家族机器
/// 即得（Java JLS §15.26.2 隐式窄化 cast E1 = (T)((E1) op (E2)) 糟粕裁弃）。
/// 语义恒等律（D229 延续）：`x &= y` ≡ `x = x & y`——desugar 产物＝D229 位
/// 节点 → 同一 LoadBuiltin+Call。镜像主导第二次应用：施工中种子链探针擒获
/// 镜像 下赋臂 算名(位词)=空发空名指令（宿主 v3a FuseBin 守卫同批对齐 算名
/// 排除式——两例互证「镜像先行」的排障价值）。片9码 五 twin。
#[test]
fn d230_compound_bits() {
    // ── 主驱动（want 逐语句对齐——名/复合赋值行产不出输出故 want 逐条排）──
    let mut drv = String::new();
    let mut want: Vec<String> = vec![];
    macro_rules! stmt {
        ($s: expr) => {{
            drv.push_str($s);
            drv.push('\n');
        }};
    }
    macro_rules! line {
        ($s: expr, $o: expr) => {{
            drv.push_str($s);
            drv.push('\n');
            want.push($o.to_string());
        }};
    }
    // 四记号链式累积（13→4→13→52→26——位型手算逐字）
    stmt!("名 x = 13");
    stmt!("x &= 6");
    line!("文本：x", "4");
    stmt!("x |= 9");
    line!("文本：x", "13");
    stmt!("x <<= 2");
    line!("文本：x", "52");
    stmt!("x >>= 1");
    line!("文本：x", "26");
    // 展开恒等（复合 ≡ 手写 x = x & y——别名观察者先存旧值）
    stmt!("名 p = 21");
    stmt!("名 q = p");
    stmt!("p &= 5");
    line!("文本：q", "21");
    line!("文本：p", "5");
    // 下标复合（place 单次求值——D169 place 机器；20 & 5 = 4）
    stmt!("名 a = [10, 20]");
    stmt!("a[1] &= 5");
    line!("文本：a", "[10, 4]");
    // 循环体复合（位旗标累积）
    stmt!("名 旗 = 0");
    stmt!("循环 i 于 [1, 2, 4] {");
    stmt!("  旗 |= i");
    stmt!("}");
    line!("文本：旗", "7");
    // die 面（语义恒等——超域/类型 die 文案＝内置逐字同）
    stmt!("尝试 { 名 b = 2^100");
    stmt!("b &= 7 } 接住 (e) { 文本：e }");
    want.push("位与 的参数需要 64 位内的整数".into());
    stmt!("尝试 { 名 c = 1\nc |= 【x】 } 接住 (e) { 文本：e }");
    want.push("位或 的参数需要整数".into());
    // 树/VM 逐字
    let lexed = lexer::lex(&drv).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let (t, v) = tansnow::interp::with_big_stack(move || {
        let mut it = Interp::new();
        let terr = it.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((it.out, terr), (vout, verr))
    });
    assert_eq!(combined(&t), combined(&v), "树/VM 逐字");
    let got: Vec<String> = t.0.clone();
    assert_eq!(got.len(), want.len(), "行数（got={:?} want={:?}）", got, want);
    for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        assert_eq!(g, w, "黄金第 {} 行", i + 1);
    }
}

// ==================== D236 位清除符号族——镜像主导第三次应用 ====================

/// D236：&^ 与 &^=（Go 规范 AND NOT 等价形 verbatim：x &^ y == x & ^y——
/// desugar＝位与∘位反，零新内置零新指令零新 slug；&^ 与 & 同层同结合——
/// D229 层序延续）。种子链探针 14 项＋片10码五 twin＋本围栏树/VM 逐字。
#[test]
fn d236_bitclear() {
    let mut drv = String::new();
    let mut want: Vec<String> = vec![];
    macro_rules! stmt {
        ($s: expr) => {{
            drv.push_str($s);
            drv.push('\n');
        }};
    }
    macro_rules! line {
        ($s: expr, $o: expr) => {{
            drv.push_str($s);
            drv.push('\n');
            want.push($o.to_string());
        }};
    }
    // 基本形（12=1100₂ 10=1010₂ → 4=0100₂）
    line!("文本：12 &^ 10", "4");
    // 层序钉：&^ 与 & 同层（4.6）——移位（4.8）紧于 & 层
    line!("文本：1 | 2 &^ 3", "1");
    line!("文本：1 << 2 &^ 3", "4");
    line!("文本：12 & 10 &^ 10", "0");
    // 展开恒等（Go 规范等价形 verbatim——合成三端同权）
    line!("文本：位与(12, 位反(10)) == 12 &^ 10", "true");
    // 链式同层左结合
    line!("文本：15 &^ 7 &^ 3", "8");
    // 复合赋值（变量形——12 &^= 10 → 4；0 → 0）
    stmt!("名 x = 12");
    stmt!("x &^= 10");
    line!("文本：x", "4");
    stmt!("x &^= 0");
    line!("文本：x", "4");
    // 复合赋值（下标形——place 单次求值）
    stmt!("名 a = [14, 30]");
    stmt!("a[0] &^= 10");
    stmt!("a[1] &^= 8");
    line!("文本：a", "[4, 22]");
    // 展开恒等（复合 ≡ 手写 x = x & 位反(y)——别名观察者先存旧值）
    stmt!("名 p = 21");
    stmt!("名 q = p");
    stmt!("p &^= 5");
    line!("文本：q", "21");
    line!("文本：p", "16");
    // E1 单次求值（lhs/rhs 各恰一次——D182 复合机器承接）
    stmt!("名 序列 = []");
    stmt!("函数 观(x) {");
    stmt!("  追加(序列, x)");
    stmt!("  结果 x");
    stmt!("}");
    stmt!("名 b = [7]");
    stmt!("b[观(0)] &^= 观(3)");
    line!("文本：长度(序列)", "2");
    line!("文本：序列[0]", "0");
    line!("文本：序列[1]", "3");
    line!("文本：b[0]", "4");
    // 两补码三案（-1 全一、0 全零）
    line!("文本：-1 &^ 0", "-1");
    line!("文本：-1 &^ -1", "0");
    line!("文本：0 &^ -1", "0");
    // die 面（语义恒等——合成继承 D058 家族逐字：位反/位与 各按求值序先死）
    stmt!("尝试 { x &^= 0.5 } 接住 (e) { 文本：e }");
    want.push("位反 的参数需要整数".into());
    stmt!("尝试 { 文本：x &^ 2.5 } 接住 (e) { 文本：e }");
    want.push("位反 的参数需要整数".into());
    stmt!("尝试 { 文本：2^100 &^ 1 } 接住 (e) { 文本：e }");
    want.push("位与 的参数需要 64 位内的整数".into());
    stmt!("尝试 { 文本：1 &^ 2^100 } 接住 (e) { 文本：e }");
    want.push("位反 的参数需要 64 位内的整数".into());
    // 树/VM 逐字
    let lexed = lexer::lex(&drv).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let (t, v) = tansnow::interp::with_big_stack(move || {
        let mut it = Interp::new();
        let terr = it.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        let verr = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((it.out, terr), (vout, verr))
    });
    assert_eq!(combined(&t), combined(&v), "树/VM 逐字");
    let got: Vec<String> = t.0.clone();
    assert_eq!(got.len(), want.len(), "行数（got={:?} want={:?}）", got, want);
    for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        assert_eq!(g, w, "黄金第 {} 行", i + 1);
    }
}

// ==================== 双语全管线差分（D002/D216 的编译产物不变式） ====================

/// 双语全管线差分：`english_twin` 只钉字面量序列与运行输出；本围栏把「同一程序两形态」
/// 推进到**编译产物**——token 种类序列、字节码指令流、常量池、寄存器/参数/局部数、
/// 缺省入口必须逐项相同。两形态仅允许两类差异：
///   ① 源位置锚 `Line` 的**列号**（行号仍须相同——两栏同行；列号随形态长度而异，
///      D212 per-op 锚的本意，不是语义分裂）；
///   ② 内置别名拼写（英文别名经 `builtins::canonical` 归一到中文规范名——D075
///      「英文别名归一」在编译期的证据；归一后仍不同即真分裂）。
/// 名字表（globals/param_names）只比长度：名字本就该译（D002 对仗律）。
/// 词法/解析双形态同败亦算对仗（编译期诊断面由 X06/d190 另钉）；单形态失败即红。
#[test]
fn bilingual_pipeline_parity() {
    let cases = extract_cases();
    let mut ran = 0usize;
    let mut distinct = 0usize; // 左右栏确有差异的题数（防「空比空」假绿）
    let mut compiled = 0usize; // 真正走到编译对拍的题数
    // 覆盖由阈值改账（本次修订）：旧式 `>= 100` 在 117 题白名单下留 17 题静默缺口，
    // 「大部分跑过」即报绿。改为等值锚 + 逐题记账——未贡献差异/未编译的题须显式列出。
    let mut same_src: Vec<String> = vec![]; // 左右栏源文本相同（右栏提取失效即假绿）
    let mut both_fail: Vec<String> = vec![]; // 双形态同败而跳过编译对拍
    for c in &cases {
        if !WHITELIST.contains(&c.id.as_str()) {
            continue;
        }
        let left = c
            .program_raw
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let right = c
            .program_raw
            .lines()
            .map(right_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if left != right {
            distinct += 1;
        } else {
            same_src.push(c.id.clone());
        }

        // ① 词法：token 种类序列（关键字中英同票 D020/D052；Ident/Member 载荷不比）
        let (lt, rt) = match (lexer::lex(&left), lexer::lex(&right)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(_), Err(_)) => {
                ran += 1; // 双形态同败＝对仗（编译期诊断面另有围栏）
                both_fail.push(format!("{}（词法）", c.id));
                continue;
            }
            (Err(d), _) => panic!("{} 左栏词法单败：{}", c.id, d.render(&left)),
            (_, Err(d)) => panic!("{} 右栏词法单败：{}", c.id, d.render(&right)),
        };
        let lk: Vec<_> = lt.toks.iter().map(std::mem::discriminant).collect();
        let rk: Vec<_> = rt.toks.iter().map(std::mem::discriminant).collect();
        assert_eq!(
            lk, rk,
            "{} token 种类序列不对仗（左 {} / 右 {}）",
            c.id,
            lk.len(),
            rk.len()
        );

        // ② 编译：指令流（归一 Line 列号与内置别名）＋常量池＋帧形
        let (ls, rs) = match (
            parser::parse_with(&lt.toks, &lt.lines, &lt.cols, true),
            parser::parse_with(&rt.toks, &rt.lines, &rt.cols, true),
        ) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(_), Err(_)) => {
                ran += 1;
                both_fail.push(format!("{}（解析）", c.id));
                continue;
            }
            (Err(d), _) => panic!("{} 左栏解析单败：{}", c.id, d.render(&left)),
            (_, Err(d)) => panic!("{} 右栏解析单败：{}", c.id, d.render(&right)),
        };
        let lf = bytecode::compile(&ls);
        let rf = bytecode::compile(&rs);
        compiled += 1;
        assert_eq!(lf.protos.len(), rf.protos.len(), "{} proto 数不对仗", c.id);
        for (i, (lp, rp)) in lf.protos.iter().zip(rf.protos.iter()).enumerate() {
            let norm = |x: &bytecode::Ins| -> String {
                match x {
                    // 行号保留（两栏同行）；列号随形态而异——归一
                    bytecode::Ins::Line(l, _) => format!("Line {}", l),
                    // 英文别名归一到中文规范名——归一后仍异即真分裂
                    bytecode::Ins::LoadBuiltin(r, n) => {
                        format!("LoadBuiltin r{}, {}", r, builtins::canonical(n).unwrap_or(n))
                    }
                    other => other.to_string(),
                }
            };
            let li: Vec<String> = lp.ins.iter().map(norm).collect();
            let ri: Vec<String> = rp.ins.iter().map(norm).collect();
            assert_eq!(
                li, ri,
                "{} proto{} 指令流不对仗（归一 Line 列号/内置别名后）",
                c.id, i
            );
            assert_eq!(
                format!("{:?}", lp.consts),
                format!("{:?}", rp.consts),
                "{} proto{} 常量池不对仗",
                c.id, i
            );
            assert_eq!(
                (lp.nregs, lp.nparams, lp.nlocals),
                (rp.nregs, rp.nparams, rp.nlocals),
                "{} proto{} 帧形（寄存器/参数/局部）不对仗",
                c.id, i
            );
            assert_eq!(
                lp.default_ips, rp.default_ips,
                "{} proto{} 缺省入口不对仗",
                c.id, i
            );
            assert_eq!(
                lp.param_names.len(),
                rp.param_names.len(),
                "{} proto{} 参数名数不对仗（名字本就该译，数量不得变）",
                c.id, i
            );
        }
        assert_eq!(lf.globals.len(), rf.globals.len(), "{} 全局槽数不对仗", c.id);
        ran += 1;
    }
    assert_eq!(
        ran,
        WHITELIST.len(),
        "双语全管线差分覆盖不足：{} 题（白名单 {}）——覆盖锚须等值，不留阈值缺口",
        ran,
        WHITELIST.len()
    );
    assert!(
        same_src.is_empty(),
        "双语全管线差分：以下题左右栏源文本相同（右栏提取失效即假绿）：{:?}",
        same_src
    );
    assert!(
        both_fail.is_empty(),
        "双语全管线差分：以下题双形态同败而被跳过（未真正编译对拍）：{:?}",
        both_fail
    );
    // 账与计数互证（防「列表漏记但计数仍动」）：实跑 = 差异题 + 同源题 + 同败题
    assert_eq!(
        distinct + same_src.len() + both_fail.len(),
        ran,
        "差分记账不自洽：差异 {} + 同源 {} + 同败 {} ≠ 实跑 {}",
        distinct,
        same_src.len(),
        both_fail.len(),
        ran
    );
    assert_eq!(
        compiled + both_fail.len(),
        ran,
        "编译对拍记账不自洽：编译 {} + 同败 {} ≠ 实跑 {}",
        compiled,
        both_fail.len(),
        ran
    );
}

// ==================== 双语产码层差分（bilingual_pipeline_parity 的原生面延伸） ====================

/// 双语产码层差分：字节码同构（`bilingual_pipeline_parity`）之后，原生发射还必须同构——
/// 用户代码段（`m.e.b[rt_len..]`，运行时模板之后）、字面量表、语句锚/proto 元数据
/// 逐字节/逐项相同。名字在 rodata（`cg.raws`），本就比较外——名字本就该译（D002）。
/// 原生面 `Ins::Line` 忽略列号（D207 诚实边界），故无需归一；两形态产码若仍有差异，
/// 即为真分裂（寄存器分配/发射序/锚表任一处）。
///
/// D307/D308 产码账本视图：清零 data_fix/abs 与**可译** ref 站点，
/// 返回归一字节＋符号引用序列。
///
/// **D308 收窄**：只清 `RefKind::translatable()`（即 `RawLen`——标识符名）；
/// `LitLen`/`StaticLen` 保持逐字节比。依据＝题集第 11 条「字符串字面量序列必须
/// 逐项相同」＋静态文案两形态共用同一 runtime 常量，故二者长度在两形态下必然
/// 相同——一并清零是无谓放宽口径（掩掉本该擒的分裂）。
/// 实测锚：收窄后 117 题白名单仍全绿。
/// **D311**：归一走 `native::ledger::x86_view`（单一事实源——不造第三份归一，
/// 房规 56）。本函数只保留签名，供既有围栏调用。
fn sym_view(st: &tansnow::native::Stage) -> (Vec<u8>, Vec<String>) {
    tansnow::native::ledger::x86_view(st)
}

/// **D307 产码账本（2026-12-04）**：Q002 @156 首差＝`mov rsi, imm32` 左 62／右 56，
/// 定性为 `die_raw_len` 的 raw 串长度（"名字"6 字节 vs "who"3 字节）——不是代码生成分裂。
/// 本围栏用「符号化产码账本」归一：data_fix/abs 清零、RawLen/LitLen/StaticLen 站点清零，
/// 再比归一字节＋refs 序列＋lits＋metas＋anchors；raw 串内容不比（名字本就该译）。
/// 未归一前任何绿都是假绿，故保留 `masked_diff` 计数证明掩码确实在工作。
#[test]
fn bilingual_codegen_parity() {
    let cases = extract_cases();
    let mut ran = 0usize;
    let mut distinct = 0usize;
    let mut compiled = 0usize;
    let mut masked_diff = 0usize;
    // 覆盖由阈值改账（本次修订）：`>= 100` 在 117 题下留 17 题静默缺口。改为等值锚
    // ＋逐题记账——未贡献差异/未编译的题须显式列出，缺一即红。
    let mut same_src: Vec<String> = vec![];
    let mut both_fail: Vec<String> = vec![];
    for c in &cases {
        if !WHITELIST.contains(&c.id.as_str()) {
            continue;
        }
        let left = c
            .program_raw
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let right = c
            .program_raw
            .lines()
            .map(right_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if left != right {
            distinct += 1;
        } else {
            same_src.push(c.id.clone());
        }
        let (lt, rt) = match (lexer::lex(&left), lexer::lex(&right)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(_), Err(_)) => {
                ran += 1;
                both_fail.push(format!("{}（词法）", c.id));
                continue;
            }
            (Err(d), _) => panic!("{} 左栏词法单败：{}", c.id, d.render(&left)),
            (_, Err(d)) => panic!("{} 右栏词法单败：{}", c.id, d.render(&right)),
        };
        let (ls, rs) = match (
            parser::parse_with(&lt.toks, &lt.lines, &lt.cols, true),
            parser::parse_with(&rt.toks, &rt.lines, &rt.cols, true),
        ) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(_), Err(_)) => {
                ran += 1;
                both_fail.push(format!("{}（解析）", c.id));
                continue;
            }
            (Err(d), _) => panic!("{} 左栏解析单败：{}", c.id, d.render(&left)),
            (_, Err(d)) => panic!("{} 右栏解析单败：{}", c.id, d.render(&right)),
        };
        let lf = bytecode::compile(&ls);
        let rf = bytecode::compile(&rs);
        compiled += 1;
        let (ln, rn) = match (
            tansnow::native::native_stage(&lf),
            tansnow::native::native_stage(&rf),
        ) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(_), Err(_)) => {
                ran += 1;
                both_fail.push(format!("{}（原生发射）", c.id));
                continue;
            }
            (Err(e), _) => panic!("{} 左栏原生发射单败：{}", c.id, e),
            (_, Err(e)) => panic!("{} 右栏原生发射单败：{}", c.id, e),
        };
        assert_eq!(ln.rt_len, rn.rt_len, "{} 运行时长度不一致", c.id);
        let (lc, lrefs) = sym_view(&ln);
        let (rc, rrefs) = sym_view(&rn);
        if ln.m.e.b[ln.rt_len as usize..] != rn.m.e.b[rn.rt_len as usize..] {
            masked_diff += 1;
        }
        if lc != rc {
            let n = lc.len().min(rc.len());
            let mut off = 0usize;
            while off < n && lc[off] == rc[off] {
                off += 1;
            }
            let lo = off.saturating_sub(8);
            let hi = (off + 8).min(n);
            panic!(
                "{} 用户代码段（归一后）不对仗：首差 @{}（左 {} / 右 {} 字节；左 {:02X?} / 右 {:02X?}）",
                c.id,
                off,
                lc.len(),
                rc.len(),
                &lc[lo..hi],
                &rc[lo..hi]
            );
        }
        assert_eq!(lrefs, rrefs, "{} 符号引用序列不对仗", c.id);
        assert_eq!(
            format!("{:?}", ln.cg.lits),
            format!("{:?}", rn.cg.lits),
            "{} 字面量表不对仗",
            c.id
        );
        assert_eq!(ln.cg.metas.len(), rn.cg.metas.len(), "{} proto 元数据条数不对仗", c.id);
        for (i, (lm, rm)) in ln.cg.metas.iter().zip(rn.cg.metas.iter()).enumerate() {
            assert_eq!(
                (lm.nparams, lm.nregs, lm.upoff, lm.nups, lm.cells),
                (rm.nparams, rm.nregs, rm.upoff, rm.nups, rm.cells),
                "{} proto{} 帧形/上值不对仗",
                c.id,
                i
            );
            // D308：raw 索引按**内容**去重（`raw_idx`），两形态译名不同则索引
            // 可异——直接比索引是假红。故只比「角色」：有无＋是否同位。
            assert_eq!(
                lm.name_raw.is_some(),
                rm.name_raw.is_some(),
                "{} proto{} 名字槽有无不对仗",
                c.id,
                i
            );
            assert_eq!(
                lm.toomany_raw.is_some(),
                rm.toomany_raw.is_some(),
                "{} proto{} 参数过多槽有无不对仗",
                c.id,
                i
            );
            assert_eq!(
                lm.name_raw.is_some() == lm.toomany_raw.is_some(),
                rm.name_raw.is_some() == rm.toomany_raw.is_some(),
                "{} proto{} 槽位相对关系不对仗",
                c.id,
                i
            );
            assert_eq!(
                lm.anchors, rm.anchors,
                "{} proto{} 语句锚表不对仗（ip,行）",
                c.id, i
            );
        }
        ran += 1;
    }
    assert_eq!(
        ran,
        WHITELIST.len(),
        "双语产码层差分覆盖不足：{} 题（白名单 {}）——覆盖锚须等值，不留阈值缺口",
        ran,
        WHITELIST.len()
    );
    assert!(
        same_src.is_empty(),
        "双语产码层差分：以下题左右栏源文本相同（右栏提取失效即假绿）：{:?}",
        same_src
    );
    assert!(
        both_fail.is_empty(),
        "双语产码层差分：以下题双形态同败而被跳过（未真正产码对拍）：{:?}",
        both_fail
    );
    // 账与计数互证：源级记账须覆盖白名单全集；编译数须等于实跑数
    // （同败分支若漏记 both_fail，此处即现形——列表与计数不会同时错）
    assert_eq!(
        distinct + same_src.len(),
        WHITELIST.len(),
        "源级记账不自洽：差异 {} + 同源 {} ≠ 白名单 {}",
        distinct,
        same_src.len(),
        WHITELIST.len()
    );
    assert_eq!(
        compiled, ran,
        "编译对拍记账不自洽：编译 {} ≠ 实跑 {}（同败分支漏记即现形）",
        compiled, ran
    );
    assert!(
        masked_diff >= 1,
        "产码账本未掩到任何名字差异——归一可能空转（masked_diff=0）"
    );
}

fn d307_stage(src: &str) -> tansnow::native::Stage {
    let lt = lexer::lex(src).expect("D307 探针词法");
    let ls = parser::parse(&lt.toks, &lt.lines, &lt.cols).expect("D307 探针解析");
    let lf = bytecode::compile(&ls);
    tansnow::native::native_stage(&lf).expect("D307 探针原生发射")
}

/// D307/D308 产码账本 prove-red（三向）：
/// ① 只改标识符名 → 归一账本必须相同、原始字节必须不同（证明掩码在工作）；
/// ② 改字面量 → 账本必须不同（证明归一没掩掉真分歧）；
/// ③ **D308 新增**：不可译站点（LitLen）不得被清零——只改字面量长度、
///    名字不动时，归一字节必须不同（证明收窄口径后仍擒得住该擒的分裂）。
#[test]
fn d307_ledger_prove_red() {
    let a = d307_stage("名 x = 1\n文本：x");
    let b = d307_stage("名 xyz = 1\n文本：xyz");
    let (ab, ar) = sym_view(&a);
    let (bb, br) = sym_view(&b);
    assert_eq!(ab, bb, "改名后归一字节应相同");
    assert_eq!(ar, br, "改名后符号引用序列应相同");
    assert_ne!(a.m.e.b, b.m.e.b, "改名后原始字节应不同（否则掩码空转）");

    let c = d307_stage("文本：【小语】");
    let d = d307_stage("文本：【小语X】");
    let (cb, cr) = sym_view(&c);
    let (db, dr) = sym_view(&d);
    assert!(
        cb != db || cr != dr || c.cg.lits != d.cg.lits,
        "改字面量后账本必须不同（归一不得掩掉真分歧）"
    );
    // ③ 收窄口径：字面量长度站点保持逐字节比——长度变则归一字节必不同。
    //    场景须真正经过 `StrSlot::Lit`（模板拼接路）——顶层 `文本：【…】` 走
    //    rodata 池不经 `LitLen` 立即数站点，长度变而字节不变（首版探针之误）。
    let g = d307_stage("名 a = 1\n文本：【前{a}后】");
    let h = d307_stage("名 a = 1\n文本：【前前{a}后】");
    let (gb, gr) = sym_view(&g);
    let (hb, _hr) = sym_view(&h);
    assert!(
        gr.iter().any(|r| r.contains("LitLen")),
        "探针须命中 LitLen 站点：{gr:?}"
    );
    assert_ne!(
        gb, hb,
        "LitLen 属不可译站点：字面量长度变则归一字节必须不同（D308 收窄后仍须擒得住）"
    );
    // 反向：名字变而字面量不动 → 归一后必须相同（证明只掩可译）
    let e = d307_stage("名 名字 = 1\n文本：【小语】");
    let f = d307_stage("名 who = 1\n文本：【小语】");
    let (eb, er) = sym_view(&e);
    let (fb, fr) = sym_view(&f);
    assert_eq!(eb, fb, "只改名时归一字节应相同");
    assert_eq!(er, fr, "只改名时符号引用序列应相同");

    // ④ D308：raw 索引按内容去重 → 译名不同索引可异（证明比索引是假红、角色比对必要）
    let i1 = d307_stage("函数 甲名() { 结果 1 }\n文本：甲名()");
    let i2 = d307_stage("fn bee() { result 1 }\ntext: bee()");
    let m1 = &i1.cg.metas[0];
    let m2 = &i2.cg.metas[0];
    assert_eq!(
        m1.name_raw.is_some(),
        m2.name_raw.is_some(),
        "两形态名字槽有无应同"
    );
    // 角色面必须仍擒得住：帧形/上值/锚表任何一项变即红
    assert_eq!((m1.nparams, m1.nregs), (m2.nparams, m2.nregs), "帧形应同");
    assert_eq!(m1.anchors, m2.anchors, "锚表应同");
}

/// **D309 A64 产码账本**：`sym_view_a64` 清零布局相关位域（rodata 项址/标签址）
/// 与**可译**长度站点（`RawLen`/`MixedLen`），返回归一字流＋符号引用序列。
///
/// A64 与 x86 的归一形态不同：长度/地址立即数不是独立字节，而是嵌在
/// `MOVZ`/`MOVK` 的 imm16 位域（bit5..20）——故按**字下标＋位域**清零。
/// 可译性判据与 x86 `RefKind::translatable()` 同源（D308）。
/// D309 A64 账本四元组：归一指令字流／符号引用序列／rodata 角色序列／不可译内容面
type A64Ledger = (Vec<u32>, Vec<String>, Vec<String>, Vec<Option<Vec<u8>>>);

/// **D311**：归一走 `native::ledger::a64_view`（单一事实源——不造第三份归一，
/// 房规 56）。本函数只保留签名，供既有围栏调用。
fn sym_view_a64(img: &tansnow::native::cgen_a64::A64SelImg) -> A64Ledger {
    tansnow::native::ledger::a64_view(img)
}


/// **D309 A64 双语产码差分**：白名单 117 题逐题取双语两形态，过 A64 选择器，
/// 以「符号化账本」比——归一字流＋refs 序列。
///
/// 与 x86 `bilingual_codegen_parity` 同律，但归一形不同（A64 立即数在
/// `MOVZ`/`MOVK` 的 imm16 位域，非独立字节）。
#[test]
fn bilingual_codegen_parity_a64() {
    let cases = extract_cases();
    let (mut ran, mut distinct, mut compiled, mut masked_diff) = (0usize, 0usize, 0usize, 0usize);
    // 覆盖由阈值改账（本次修订）：`>= 100` 在 117 题下留 17 题静默缺口。改为等值锚
    // ＋逐题记账——未贡献差异/未发射的题须显式列出，缺一即红。
    let mut same_src: Vec<String> = vec![];
    let mut both_fail: Vec<String> = vec![];
    for c in &cases {
        if !WHITELIST.contains(&c.id.as_str()) {
            continue;
        }
        let left = c
            .program_raw
            .lines()
            .map(left_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let right = c
            .program_raw
            .lines()
            .map(right_col)
            .filter(|l| !l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if left != right {
            distinct += 1;
        } else {
            same_src.push(c.id.clone());
        }
        let mk = |s: &str| -> Option<tansnow::native::cgen_a64::A64SelImg> {
            let lt = lexer::lex(s).ok()?;
            let ls = parser::parse_with(&lt.toks, &lt.lines, &lt.cols, true).ok()?;
            let fp = bytecode::compile(&ls);
            tansnow::native::cgen_a64::compile_sel(&fp).ok()
        };
        // 探针用（prove-red 复用）
        let (li, ri) = match (mk(&left), mk(&right)) {
            (Some(a), Some(b)) => (a, b),
            (None, None) => {
                ran += 1;
                both_fail.push(c.id.clone());
                continue;
            }
            (None, _) => panic!("{} 左栏 A64 发射单败", c.id),
            (_, None) => panic!("{} 右栏 A64 发射单败", c.id),
        };
        compiled += 1;
        let raw_l: Vec<u32> = li.bytes[li.main_imgw * 4..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        let raw_r: Vec<u32> = ri.bytes[ri.main_imgw * 4..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        if raw_l != raw_r {
            masked_diff += 1;
        }
        let (lw, lr, lrole, linv) = sym_view_a64(&li);
        let (rw, rr, rrole, rinv) = sym_view_a64(&ri);
        if lw != rw {
            let n = lw.len().min(rw.len());
            let mut off = 0usize;
            while off < n && lw[off] == rw[off] {
                off += 1;
            }
            let lo = off.saturating_sub(4);
            let hi = (off + 4).min(n);
            panic!(
                "{} A64 用户字流（归一后）不对仗：首差 @{}（左 {} / 右 {} 字；左 {:08X?} / 右 {:08X?}）",
                c.id,
                off,
                lw.len(),
                rw.len(),
                &lw[lo..hi],
                &rw[lo..hi]
            );
        }
        assert_eq!(lr, rr, "{} A64 符号引用序列不对仗", c.id);
        assert_eq!(lrole, rrole, "{} A64 rodata 项角色序列不对仗", c.id);
        // 不可译项内容必须逐字节同（字面量/静态文案/slug/二进制块）
        assert_eq!(
            linv, rinv,
            "{} A64 rodata 不可译项内容不对仗（字面量/静态文案/slug/二进制块须逐字节同）",
            c.id
        );
        // **D318 补记**：用户面账本视图（`--ledger --a64` 同一 `a64_ledger`）的指纹
        // 也必须逐题对仗。四元组比对面已覆盖 code/refs/roles/invariant；此处用
        // 指纹把「漏进指纹的字段」再扫一遍（D311 曾漏 lits 表——指纹是最后一道）。
        let dl = tansnow::native::ledger::a64_ledger(&li).digest();
        let dr = tansnow::native::ledger::a64_ledger(&ri).digest();
        assert_eq!(
            dl, dr,
            "{} A64 账本指纹不对仗（D318 用户面视图；左 {} / 右 {}）",
            c.id, dl, dr
        );
        ran += 1;
    }
    assert_eq!(
        ran,
        WHITELIST.len(),
        "A64 双语差分覆盖不足：{} 题（白名单 {}）——覆盖锚须等值，不留阈值缺口",
        ran,
        WHITELIST.len()
    );
    assert!(
        same_src.is_empty(),
        "A64 双语差分：以下题左右栏源文本相同（右栏提取失效即假绿）：{:?}",
        same_src
    );
    assert!(
        both_fail.is_empty(),
        "A64 双语差分：以下题双形态同败而被跳过（未真正 A64 产码对拍）：{:?}",
        both_fail
    );
    // 账与计数互证：源级记账须覆盖白名单全集；发射数须等于实跑数
    assert_eq!(
        distinct + same_src.len(),
        WHITELIST.len(),
        "源级记账不自洽：差异 {} + 同源 {} ≠ 白名单 {}",
        distinct,
        same_src.len(),
        WHITELIST.len()
    );
    assert_eq!(
        compiled, ran,
        "A64 发射记账不自洽：发射 {} ≠ 实跑 {}（同败分支漏记即现形）",
        compiled, ran
    );
    assert!(
        masked_diff >= 1,
        "A64 产码账本未掩到任何名字差异——归一可能空转（masked_diff=0）"
    );
}




/// **D309 A64 账本 prove-red（四向）**——与 x86 `d307_ledger_prove_red` 同律：
/// ① 只改标识符名 → 归一账本同、原始字节不同（掩码在工作）；
/// ② 改字面量 → 账本不同（未掩真分歧）；
/// ③ 不可译站点（LitLen）长度变 → 归一字流必须不同（收窄后仍擒得住）；
/// ④ rodata 角色序列擒得住结构分裂（角色变即红）。
#[test]
fn d309_ledger_prove_red_a64() {
    let img = |src: &str| {
        let lt = lexer::lex(src).expect("D309 探针词法");
        let ls = parser::parse(&lt.toks, &lt.lines, &lt.cols).expect("D309 探针解析");
        let fp = bytecode::compile(&ls);
        tansnow::native::cgen_a64::compile_sel(&fp).expect("D309 探针 A64 发射")
    };
    let raw = |i: &tansnow::native::cgen_a64::A64SelImg| -> Vec<u32> {
        i.bytes[i.main_imgw * 4..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect()
    };

    // ① 改名：归一同、原始异
    let a = img("名 x = 1\n文本：x");
    let b = img("名 xyz = 1\n文本：xyz");
    let (ab, ar, arole, ainv) = sym_view_a64(&a);
    let (bb, br, brole, binv) = sym_view_a64(&b);
    assert_eq!(ab, bb, "改名后归一字流应相同");
    assert_eq!(ar, br, "改名后符号引用序列应相同");
    assert_eq!(arole, brole, "改名后 rodata 角色序列应相同");
    assert_eq!(ainv, binv, "改名后 rodata 不可译内容应相同（名字项不入此面）");
    assert_ne!(raw(&a), raw(&b), "改名后原始字节应不同（否则掩码空转）");

    // ② 改字面量：账本必不同
    let c = img("文本：【小语】");
    let d = img("文本：【小语X】");
    let (cb, cr, crole, cinv) = sym_view_a64(&c);
    let (db, dr, drole, dinv) = sym_view_a64(&d);
    assert!(
        cb != db || cr != dr || crole != drole || cinv != dinv,
        "改字面量后账本必须不同（归一不得掩掉真分歧）"
    );
    assert_ne!(
        cinv, dinv,
        "字面量内容属不可译项：改字面量后 rodata 不可译内容必须不同"
    );

    // ③ 不可译站点长度变 → 归一字流必不同（须命中 LitLen 站点：模板拼接路）
    let g = img("名 a = 1\n文本：【前{a}后】");
    let h = img("名 a = 1\n文本：【前前{a}后】");
    let (gb, gr, _, _) = sym_view_a64(&g);
    let (hb, _hr, _, _) = sym_view_a64(&h);
    assert!(
        gr.iter().any(|r| r.contains("LitLen")),
        "探针须命中 LitLen 站点：{gr:?}"
    );
    assert_ne!(
        gb, hb,
        "LitLen 属不可译站点：字面量长度变则归一字流必须不同"
    );

    // ⑤ 项内可译字段（INFO 表 name_len@40）：函数名长度变 → 不可译内容面仍同
    let f1 = img("函数 甲名() { 结果 1 }\n文本：甲名()");
    let f2 = img("fn bee() { result 1 }\ntext: bee()");
    let (_, _, _, finv1) = sym_view_a64(&f1);
    let (_, _, _, finv2) = sym_view_a64(&f2);
    assert_eq!(
        finv1, finv2,
        "INFO 表 name_len 属项内可译字段：译名不同则不可译内容面应相同"
    );

    // ④ 角色序列：名字项与字面量项角色不同（证明角色面有效）
    let e = img("名 名字 = 1\n文本：【小语】");
    let (_, _, erole, einv) = sym_view_a64(&e);
    assert!(
        erole.iter().any(|r| r.starts_with("Name:")),
        "含名字的 rodata 项角色应为 Name：{erole:?}"
    );
    assert!(
        erole.iter().any(|r| r.starts_with("Lit:")),
        "字面量项角色应为 Lit：{erole:?}"
    );
    // 名字项不入不可译面（None），字面量项须有内容
    let name_none = erole
        .iter()
        .zip(einv.iter())
        .any(|(r, v)| r.starts_with("Name:") && v.is_none());
    let lit_some = erole
        .iter()
        .zip(einv.iter())
        .any(|(r, v)| r.starts_with("Lit:") && v.is_some());
    assert!(name_none, "Name 项不应入不可译内容面：{erole:?}");
    assert!(lit_some, "Lit 项须入不可译内容面：{erole:?}");
}

/// 2026-12-20 鸿蒙取经批：状态库（库/状态.tsnow）——可观察状态仓（ArkUI 状态管理 V2
/// @ObservedV2/@Trace/@Computed/@Monitor 取经）。覆盖：造/取/设/改/批/订/撤订/算/算取/
/// 订算/快照/还原/版本；路径读写与集合.路径设同律（缺中间文字层新建、越界即错、负下标）；
/// 事件初末值语义（同事件多次写只比首尾、初末同值不触发、多路径合一次回调、缺少路径用
/// 有前/有后表达 D037）；批返回回调值；回调级联队列不递归栈；算按需缓存只重算一次、
/// 订算旧新值；快照/还原深拷隔离；含 空 容器比较不踩宿主 == 陷阱；13 个英文别名调用；
/// 23 个错误面逐字；中英两脚本各自逐行对账；树／VM 双后端逐字。
#[test]
fn state_library_reactive() {
    let lib = std::fs::read_to_string("库/状态.tsnow").unwrap();
    let zh = r#"库 状态 = 【状态.tsnow】
函数 尝试面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
名 初 = {【计数】: 0, 【用户】: {【名】: 【甲】, 【岁】: 1}, 【列】: [10, 20]}
名 仓 = 状态.造(初)
初[【计数】] = 99
文本：转字(状态.版本) + 【/】 + 转字(状态.取(仓, [【计数】]))
文本：状态.取(仓, [【用户】, 【名】])
文本：状态.取(仓, [【列】, -1])
文本：状态.设(仓, [【计数】], 1)
文本：状态.设(仓, [【计数】], 1)
文本：状态.改(仓, [【计数】], 函数(n) { 结果 n + 4 })
文本：状态.设(仓, [【用户】, 【龄】], 3)
文本：状态.取(仓, [【用户】, 【龄】])
文本：状态.设(仓, [【列】, 2], 30)
文本：状态.设(仓, [【列】, -1], 31)
文本：状态.取(仓, [【列】])
文本：状态.设(仓, [【新】, 【深】], 【值】)
文本：状态.取(仓, [【新】, 【深】])
名 事件 = []
名 票 = 状态.订(仓, [[【计数】], [【用户】, 【名】]], 函数(变) {
  名 记 = []
  循环 项 于 变 {
    追加(记, 转字(项[【路径】]) + 【:】 + 转字(项[【前】]) + 【>】 + 转字(项[【后】]))
  }
  追加(事件, 连接(记, 【;】))
})
文本：状态.设(仓, [【用户】, 【名】], 【甲】)
文本：状态.批(仓, 函数() {
  状态.设(仓, [【计数】], 9)
  状态.设(仓, [【计数】], 7)
  状态.设(仓, [【用户】, 【名】], 【乙】)
  结果 【回】
})
文本：转字(长度(事件)) + 【/】 + 事件[0]
文本：状态.撤订(仓, 票)
名 缺事 = []
名 缺票 = 状态.订(仓, [【暂】], 函数(变) {
  追加(缺事, 转字(变[0][【有前】]) + 【/】 + 转字(变[0][【有后】]) + 【/】 + 转字(变[0][【后】]))
})
文本：状态.设(仓, [【暂】], 6)
状态.设(仓, [], {【甲】: 1})
文本：连接(缺事, 【|】)
名 仓空 = 状态.造({【列】: [1, 空]})
文本：状态.设(仓空, [【列】], [1, 空])
名 空事 = []
状态.订(仓空, [【列】], 函数(变) { 追加(空事, 转字(变[0][【前】]) + 【>】 + 转字(变[0][【后】])) })
文本：状态.设(仓空, [【列】], [2, 空])
文本：空事[0]
名 仓2 = 状态.造({【甲】: 0, 【乙】: 0})
名 志 = []
状态.订(仓2, [【乙】], 函数(变) { 追加(志, 【乙】 + 转字(变[0][【后】])) })
状态.订(仓2, [【甲】], 函数(变) {
  追加(志, 【甲】 + 转字(变[0][【后】]))
  如果 变[0][【后】] == 1 {
    状态.设(仓2, [【乙】], 9)
  }
})
文本：状态.设(仓2, [【甲】], 1)
文本：连接(志, 【,】)
名 仓3 = 状态.造({【甲】: 1, 【乙】: 2})
名 次 = 0
文本：状态.算(仓3, 【和】, [[【甲】], [【乙】]], 函数() {
  次 += 1
  结果 状态.取(仓3, [【甲】]) + 状态.取(仓3, [【乙】])
})
文本：状态.算取(仓3, 【和】)
文本：状态.算取(仓3, 【和】)
文本：次
状态.设(仓3, [【甲】], 5)
文本：状态.算取(仓3, 【和】)
文本：次
名 算记 = []
名 算票 = 状态.订算(仓3, 【和】, 函数(旧, 新) { 追加(算记, 转字(旧) + 【>】 + 转字(新)) })
状态.批(仓3, 函数() {
  状态.设(仓3, [【甲】], 1)
  状态.设(仓3, [【甲】], 2)
})
文本：连接(算记, 【,】)
文本：次
状态.设(仓3, [【甲】], 2)
文本：转字(长度(算记))
状态.设(仓3, [【乙】], 3)
文本：连接(算记, 【,】)
文本：次
文本：状态.撤订(仓3, 算票)
文本：状态.撤订(仓3, 算票)
状态.设(仓3, [【乙】], 9)
文本：转字(长度(算记))
名 快 = 状态.快照(仓3)
快[【甲】] = 99
文本：状态.取(仓3, [【甲】])
名 源 = {【甲】: 100, 【乙】: 200}
文本：状态.还原(仓3, 源)
源[【甲】] = 0
文本：状态.取(仓3, [【甲】])
文本：状态.还原(仓3, {【甲】: 100, 【乙】: 200})
名 仓4 = 状态.create({【值】: 1})
文本：转字(状态.set(仓4, [【值】], 2)) + 【/】 + 转字(状态.get(仓4, [【值】]))
文本：状态.update(仓4, [【值】], 函数(n) { 结果 n * 3 })
文本：状态.batch(仓4, 函数() { 状态.set(仓4, [【值】], 7) 状态.set(仓4, [【值】], 8) 结果 状态.get(仓4, [【值】]) })
文本：状态.snapshot(仓4)
名 错仓 = 状态.造({【计数】: 5, 【列】: [1]})
文本：尝试面(函数() { 结果 状态.取({}, []) })
文本：尝试面(函数() { 结果 状态.取(错仓, 【计数】) })
文本：尝试面(函数() { 结果 状态.取(错仓, [真]) })
文本：尝试面(函数() { 结果 状态.取(错仓, [1.5]) })
文本：尝试面(函数() { 结果 状态.取(错仓, [【无】]) })
文本：尝试面(函数() { 结果 状态.设(错仓, [【计数】, 【x】], 1) })
文本：尝试面(函数() { 结果 状态.设(状态.造([]), [【x】], 1) })
文本：尝试面(函数() { 结果 状态.设(状态.造([]), [2], 1) })
文本：尝试面(函数() { 结果 状态.设(状态.造([]), [0, 0], 1) })
文本：尝试面(函数() { 结果 状态.改(错仓, [【计数】], 1) })
文本：尝试面(函数() { 结果 状态.改(错仓, [【无】], 函数(n){ 结果 n }) })
文本：尝试面(函数() { 结果 状态.批(错仓, 1) })
文本：尝试面(函数() { 结果 状态.订(错仓, [【计数】], 1) })
文本：尝试面(函数() { 结果 状态.订(错仓, 123, 函数(变){}) })
文本：尝试面(函数() { 结果 状态.订(错仓, [[【计数】], 【坏】], 函数(变){}) })
文本：尝试面(函数() { 结果 状态.撤订(错仓, 【票】) })
文本：状态.撤订(错仓, 999999)
文本：尝试面(函数() { 结果 状态.算(错仓, 【】, [【计数】], 函数(){ 结果 1 }) })
文本：尝试面(函数() { 结果 状态.算(仓3, 【和】, [【甲】], 函数(){ 结果 1 }) })
文本：尝试面(函数() { 结果 状态.算(错仓, 【好】, [【计数】], 1) })
文本：尝试面(函数() { 结果 状态.算取(错仓, 【无】) })
文本：尝试面(函数() { 结果 状态.取(错仓, [【列】, 9]) })
"#;
    let en = r#"mod State = `状态.tsnow`
text: State.version
name store = State.create({`计数`: 0, `名`: `甲`})
name log = []
name ticket = State.watch(store, [[`计数`], [`名`]], fn(changes) {
  name rec = []
  loop c in changes {
    push(rec, to_str(c[`路径`]) + `:` + to_str(c[`前`]) + `>` + to_str(c[`后`]))
  }
  push(log, join(rec, `;`))
})
text: to_str(State.set(store, [`计数`], 1)) + `/` + to_str(State.get(store, [`计数`]))
text: State.update(store, [`计数`], fn(n) { result n * 2 })
text: State.batch(store, fn() {
  State.set(store, [`计数`], 5)
  State.set(store, [`计数`], 6)
  State.set(store, [`名`], `乙`)
  result `批`
})
text: to_str(length(log)) + `/` + log[0]
text: State.unwatch(store, ticket)
name calls = 0
text: State.computed(store, `双`, [`计数`], fn() {
  calls += 1
  result State.get(store, [`计数`]) * 2
})
text: to_str(State.computed_value(store, `双`)) + `/` + to_str(State.computed_value(store, `双`)) + `/` + to_str(calls)
name clog = []
name ct = State.watch_computed(store, `双`, fn(old, now) { push(clog, to_str(old) + `>` + to_str(now)) })
State.set(store, [`计数`], 4)
text: join(clog, `,`)
text: State.unwatch(store, ct)
text: State.restore(store, {`计数`: 7, `名`: `丙`})
text: to_str(State.get(store, [`计数`])) + `/` + State.get(store, [`名`])
text: State.snapshot(store)
"#;
    let want_zh: &[&str] = &[
        "1/0",
        "甲",
        "20",
        "true",
        "false",
        "5",
        "true",
        "3",
        "true",
        "true",
        "[10, 20, 31]",
        "true",
        "值",
        "false",
        "回",
        "1/[\"计数\"]:5>7;[\"用户\", \"名\"]:甲>乙",
        "true",
        "true",
        "false/true/6|true/false/空",
        "false",
        "true",
        "[1, 空]>[2, 空]",
        "true",
        "甲1,乙9",
        "true",
        "3",
        "3",
        "1",
        "7",
        "2",
        "7>4",
        "3",
        "1",
        "7>4,4>5",
        "4",
        "true",
        "false",
        "2",
        "2",
        "true",
        "100",
        "false",
        "true/2",
        "6",
        "8",
        "{\"值\": 8}",
        "状态 无效：仓须由 状态.造 创建｜自定",
        "状态 无效：路径须是数组，得到 文字｜自定",
        "状态 无效：路径第 1 步须是文字或整数，得到 真假值｜自定",
        "状态 无效：路径第 1 步下标须是整数，得到 1.5｜自定",
        "状态 无效：路径不存在：$.无｜自定",
        "状态 无效：设路径第 2 步是键，但该处是 数，不是字典｜自定",
        "状态 无效：设路径第 1 步是键，但该处是 数组，不是字典｜自定",
        "状态 无效：设路径第 1 步下标越界（2，长 0）｜自定",
        "状态 无效：设路径第 2 步是下标，但该层不存在｜自定",
        "状态 无效：改 需要函数，得到 数｜自定",
        "状态 无效：路径不存在：$.无｜自定",
        "状态 无效：批 需要函数，得到 数｜自定",
        "状态 无效：订 需要函数，得到 数｜自定",
        "状态 无效：订 须是路径或路径组（数组），得到 数｜自定",
        "状态 无效：路径须是数组，得到 文字｜自定",
        "状态 无效：撤订 票须是整数，得到 票｜自定",
        "false",
        "状态 无效：算 名须是非空文字，得到 文字｜自定",
        "状态 无效：算 名已存在：和｜自定",
        "状态 无效：算 需要函数，得到 数｜自定",
        "状态 无效：未定义的算：无｜自定",
        "状态 无效：路径不存在：$.列[9]｜自定",
    ];
    let want_en: &[&str] = &[
        "1",
        "true/1",
        "2",
        "批",
        "3/[\"计数\"]:0>1",
        "true",
        "true",
        "12/12/1",
        "12>8",
        "true",
        "true",
        "7/丙",
        "{\"计数\": 7, \"名\": \"丙\"}",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_state");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("状态.tsnow"), &lib).unwrap();
    for (fname, src, want) in [("主.tsnow", zh, want_zh), ("主en.tsnow", en, want_en)] {
        std::fs::write(d.join(fname), src).unwrap();
        let (t, v) = run_both_path(&d.join(fname), "状态库");
        let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
        assert_eq!(lines.len(), want.len(), "{fname}：{:?}", lines);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&lines[i], w, "{fname} 第 {} 行：得 {:?} 期 {:?}", i + 1, lines[i], w);
        }
        assert_eq!(combined(&t), combined(&v), "{fname}：树/VM");
    }
}

#[test]
fn schema_library_validation() {
    let lib = std::fs::read_to_string("库/模式.tsnow").unwrap();
    let zh = r#"库 模式 = 【模式.tsnow】
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
名 文式 = {【类】: 【文字】, 【最短】: 2, 【最长】: 4, 【正则】: 【^[甲乙]】}
文本：模式.是(文式, 【甲好】)
文本：模式.是(文式, 【甲】)
文本：模式.是(文式, 【乙好好好好】)
文本：模式.是(文式, 【丙好】)
文本：模式.是(文式, 12)
文本：模式.错文(模式.验(文式, 【甲】)[1])
文本：模式.错文(模式.验(文式, 12)[1])
名 数式 = {【类】: 【数】, 【整】: 真, 【最小】: 0, 【最大】: 10}
文本：模式.是(数式, 4.0)
文本：模式.是(数式, 4.5)
文本：模式.是(数式, -1)
文本：模式.是(数式, 11)
名 组式 = {【类】: 【数组】, 【前缀】: [{【类】: 【文字】}, {【类】: 【数】}], 【项】: {【类】: 【真假】}, 【最短】: 1, 【最长】: 4, 【唯一】: 真, 【含】: {【类】: 【真假】}}
文本：模式.是(组式, [【甲】, 2, 真, 假])
文本：模式.错文(模式.验(组式, [【甲】, 【坏】, 真, 真, 真])[1])
名 单组式 = {【类】: 【数组】, 【项】: {【类】: 【数】}, 【含】: {【类】: 【数】, 【最小】: 5}}
文本：模式.是(单组式, [1, 6])
文本：模式.是(单组式, [1, 2])
文本：模式.错文(模式.验(单组式, [1, 2])[1])
名 人式 = {【类】: 【字典】, 【字段】: {【名】: {【类】: 【文字】, 【最短】: 1}, 【岁】: {【类】: 【数】, 【整】: 真, 【最小】: 0}}, 【选】: [【岁】], 【最短】: 1, 【最长】: 3}
文本：模式.是(人式, {【名】: 【阿雪】, 【岁】: 18})
文本：模式.是(人式, {【名】: 【阿雪】, 【多】: 真})
文本：模式.是(人式, {【岁】: 18})
文本：模式.是(人式, {【名】: 【阿雪】, 【多】: 真, 【再】: 1, 【又】: 2})
文本：模式.错文(模式.验(人式, {【名】: 【】, 【岁】: -1, 【多】: 真})[1])
名 开式 = {【类】: 【字典】, 【字段】: {【名】: {【类】: 【文字】}}, 【余】: 真}
文本：模式.是(开式, {【名】: 【阿】, 【多】: 1})
名 捕式 = {【类】: 【字典】, 【字段】: {【名】: {【类】: 【文字】}}, 【余】: {【类】: 【数】}}
文本：模式.是(捕式, {【名】: 【阿】, 【一】: 1, 【二】: 2})
文本：模式.错文(模式.验(捕式, {【名】: 【阿】, 【一】: 【坏】})[1])
名 嵌式 = {【类】: 【字典】, 【字段】: {【a】: {【类】: 【数组】, 【项】: {【类】: 【数】}}}}
文本：模式.错文(模式.验(嵌式, {【a】: [1, 【x】]})[1])
名 常式 = {【类】: 【常】, 【值】: {【k】: [1, 空]}}
文本：模式.是(常式, {【k】: [1, 空]})
文本：模式.是(常式, {【k】: [1, 1]})
文本：模式.错文(模式.验(常式, {【k】: [1, 1]})[1])
名 枚式 = {【类】: 【枚举】, 【值】: [【红】, 【绿】, 2, 空]}
文本：模式.是(枚式, 空)
文本：模式.是(枚式, 2.0)
文本：模式.是(枚式, 【蓝】)
文本：模式.错文(模式.验(枚式, 【蓝】)[1])
名 空式 = {【类】: 【空】}
文本：模式.是(空式, 空)
文本：模式.是(空式, 假)
名 真式 = {【类】: 【真假】}
文本：模式.是(真式, 真)
文本：模式.是(真式, 1)
文本：模式.是({【类】: 【任】}, 函数() { 结果 1 })
名 且式 = {【类】: 【且】, 【式】: [{【类】: 【文字】, 【最短】: 2}, {【类】: 【文字】, 【正则】: 【^甲】}]}
文本：模式.是(且式, 【甲乙】)
名 且错 = 模式.验(且式, 【乙】)[1]
文本：转字(长度(且错)) + 【:】 + 且错[0][【码】] + 【,】 + 且错[1][【码】]
名 或式 = {【类】: 【或】, 【式】: [{【类】: 【文字】}, {【类】: 【数】}]}
文本：模式.是(或式, 3)
文本：模式.是(或式, 真)
文本：模式.错文(模式.验(或式, 真)[1])
名 否式 = {【类】: 【非】, 【式】: {【类】: 【数】}}
文本：模式.是(否式, 【x】)
文本：模式.是(否式, 1)
文本：模式.错文(模式.验(否式, 1)[1])
名 偶式 = {【类】: 【自定】, 【文】: 【须为偶数】, 【验】: 函数(v, 路) {
  如果 类型(v) == 【数】 且 v == (v // 2) * 2 { 结果 真 }
  结果 【不是偶数】
}}
名 小偶 = {【类】: 【且】, 【式】: [{【类】: 【数】, 【整】: 真}, 偶式]}
文本：模式.是(小偶, 4)
文本：模式.错文(模式.验(小偶, 3)[1])
名 怪式 = {【类】: 【自定】, 【验】: 函数(v, 路) { 结果 1 }}
文本：模式.错文(模式.验(怪式, 0)[1])
名 假式 = {【类】: 【自定】, 【文】: 【太小】, 【验】: 函数(v, 路) { 结果 v > 10 }}
文本：模式.错文(模式.验(假式, 5)[1])
名 泛式 = {【类】: 【自定】, 【验】: 函数(v, 路) { 结果 假 }}
文本：模式.错文(模式.验(泛式, 5)[1])
文本：模式.必(文式, 【甲好】)
文本：面(函数() { 模式.必(人式, {【名】: 【】}) })
文本：面(函数() { 模式.验式(1) })
文本：面(函数() { 模式.验式({}) })
文本：面(函数() { 模式.验式({【类】: 【无】}) })
文本：面(函数() { 模式.验式({【类】: 【任】, 【多】: 真}) })
文本：面(函数() { 模式.验式({【类】: 【文字】, 【最短】: -1}) })
文本：面(函数() { 模式.验式({【类】: 【数】, 【最小】: 2, 【最大】: 1}) })
文本：面(函数() { 模式.验式({【类】: 【文字】, 【正则】: 【(】}) })
文本：面(函数() { 模式.验式({【类】: 【字典】, 【字段】: {【a】: {【类】: 【任】}}, 【选】: [【b】]}) })
文本：面(函数() { 模式.验式({【类】: 【字典】, 【字段】: {【a】: {【类】: 【任】}}, 【选】: [【a】, 【a】]}) })
文本：面(函数() { 模式.验式({【类】: 【枚举】, 【值】: []}) })
文本：面(函数() { 模式.验式({【类】: 【枚举】, 【值】: [1, 1]}) })
文本：面(函数() { 模式.验式({【类】: 【常】}) })
文本：面(函数() { 模式.验式({【类】: 【字典】, 【字段】: {【名】: {【类】: 【文字】, 【最短】: -2}}}) })
文本：面(函数() { 模式.验式({【类】: 【自定】}) })
文本：面(函数() { 模式.验式({【类】: 【且】, 【式】: []}) })
文本：面(函数() { 模式.验式({【类】: 【字典】, 【余】: {【类】: 【任】, 【多】: 1}}) })
文本：面(函数() { 模式.验式({【类】: 【真假】, 【整】: 真}) })
文本：面(函数() { 模式.错文(1) })
文本：面(函数() { 模式.是({【类】: 【无】}, 1) })
名 深式 = {【类】: 【任】}
名 层 = 0
当 层 < 600 {
  深式 = {【类】: 【非】, 【式】: 深式}
  层 += 1
}
文本：面(函数() { 模式.验式(深式) })
文本：转字(模式.版本)"#;
    let en = r#"mod Schema = `模式.tsnow`
name schema = {`类`: `字典`, `字段`: {`名`: {`类`: `文字`, `最短`: 1}, `岁`: {`类`: `数`, `整`: true, `最小`: 0}}, `选`: [`岁`]}
text: to_str(Schema.is_valid(schema, {`名`: `阿雪`, `岁`: 18}))
name res = Schema.validate(schema, {`名`: ``, `岁`: -1, `多`: true})
text: to_str(res[0])
text: Schema.format_errors(res[1])
text: Schema.assert_valid(schema, {`名`: `阿雪`})[`名`]
text: to_str(Schema.version)
text: to_str(Schema.check_schema(schema))"#;
    let want_zh: &[&str] = &[
        "true",
        "false",
        "false",
        "false",
        "false",
        r#"$ 最短：长度须 ≥ 2（实 1）"#,
        r#"$ 类型：期望 文字，得 数"#,
        "true",
        "false",
        "false",
        "false",
        "true",
        r#"$ 最长：长度须 ≤ 4（实 5）"#,
        r#"$[1] 类型：期望 数，得 文字"#,
        r#"$ 唯一：第 3 项与第 2 项重复"#,
        "true",
        "false",
        r#"$ 含：须至少一项满足 含 模式"#,
        "true",
        "false",
        "false",
        "false",
        r#"$["名"] 最短：长度须 ≥ 1（实 0）"#,
        r#"$["岁"] 最小：须 ≥ 0（实 -1）"#,
        r#"$["多"] 多余键：不允许键 "多""#,
        "true",
        "true",
        r#"$["一"] 类型：期望 数，得 文字"#,
        r#"$["a"][1] 类型：期望 数，得 文字"#,
        "true",
        "false",
        r#"$ 常：须等于 {"k":[1,null]}"#,
        "true",
        "true",
        "false",
        r#"$ 枚举：须为枚举值之一：["红","绿",2,null]"#,
        "true",
        "false",
        "true",
        "false",
        "true",
        "true",
        "2:最短,正则",
        "true",
        "false",
        r#"$ 或：无一分支匹配"#,
        "true",
        "false",
        r#"$ 非：须不满足 非 模式"#,
        "true",
        r#"$ 自定：不是偶数"#,
        r#"$ 自定：自定规则须返回真假或文字"#,
        r#"$ 自定：太小"#,
        r#"$ 自定：自定规则未通过"#,
        "甲好",
        r#"模式 失败：$["名"] 最短：长度须 ≥ 1（实 0）｜自定"#,
        r#"模式 无效：$：模式须为字典，得 数｜自定"#,
        r#"模式 无效：$：模式缺 类 键｜自定"#,
        r#"模式 无效：$：未知模式类 无｜自定"#,
        r#"模式 无效：$：任 模式不允许键 "多"｜自定"#,
        r#"模式 无效：$：文字 的 最短 须为非负整数｜自定"#,
        r#"模式 无效：$：数 的 最小 不得大于 最大｜自定"#,
        r#"模式 无效：$：文字 的 正则 模式不合法｜自定"#,
        r#"模式 无效：$：字典 的 选 键 "b" 不在 字段 中｜自定"#,
        r#"模式 无效：$：字典 的 选 键 "a" 重复｜自定"#,
        r#"模式 无效：$：枚举 的 值 须为非空数组｜自定"#,
        r#"模式 无效：$：枚举 值重复于下标 0 与 1｜自定"#,
        r#"模式 无效：$：常 模式缺 值 键｜自定"#,
        r#"模式 无效：$["字段"]["名"]：文字 的 最短 须为非负整数｜自定"#,
        r#"模式 无效：$：自定 模式须提供 验 函数｜自定"#,
        r#"模式 无效：$：且 的 式 须为非空模式数组｜自定"#,
        r#"模式 无效：$["余"]：任 模式不允许键 "多"｜自定"#,
        r#"模式 无效：$：真假 模式不允许键 "整"｜自定"#,
        r#"模式 无效：错文 须为错误表（数组）｜自定"#,
        r#"模式 无效：$：未知模式类 无｜自定"#,
        r#"模式 无效：模式嵌套超过上限 512｜自定"#,
        "1",
    ];
    let want_en: &[&str] = &[
        "true",
        "false",
        r#"$["名"] 最短：长度须 ≥ 1（实 0）"#,
        r#"$["岁"] 最小：须 ≥ 0（实 -1）"#,
        r#"$["多"] 多余键：不允许键 "多""#,
        "阿雪",
        "1",
        "true",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_schema");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("模式.tsnow"), &lib).unwrap();
    for (fname, src, want) in [("主.tsnow", zh, want_zh), ("主en.tsnow", en, want_en)] {
        std::fs::write(d.join(fname), src).unwrap();
        let (t, v) = run_both_path(&d.join(fname), "模式库");
        let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
        assert_eq!(lines.len(), want.len(), "{fname}：{:?}", lines);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&lines[i], w, "{fname} 第 {} 行：得 {:?} 期 {:?}", i + 1, lines[i], w);
        }
        assert_eq!(combined(&t), combined(&v), "{fname}：树/VM");
    }
}

/// 简繁库（2026-12-20 简繁批）：`库/简繁.tsnow`——CLDR 46 字符表＋短语表、调用方词表最长匹配覆写。
/// 人工面：内建例、双向转换、默认歧义保守、用户词表最长匹配与单字覆写、转／有简／有繁／版本、
/// 补充平面字、空串与非汉字直通、错误族；中英两形态程序；树／VM 双后端。
#[test]
fn chinese_variant_library_closed() {
    let lib = std::fs::read_to_string("库/简繁.tsnow").unwrap();
    let zh = r#"库 简繁 = 【简繁.tsnow】
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
文本：简繁.繁(【汉语转换，头发和船只】)
文本：简繁.简(【漢語轉換，頭髮和船隻】)
文本：简繁.繁(【后台】)
文本：简繁.繁(【后台】, {【后台】: 【後臺】})
文本：简繁.简(【後臺】, {【後臺】: 【后台】})
文本：简繁.繁(【头发船只】, {【头】: 【頭】, 【头发】: 【頭髪】})
文本：转字(长度(简繁.繁(【头发】, {【头发】: 【】})))
文本：简繁.转(【漢語】)
文本：简繁.转(【汉语】, 【繁】)
文本：简繁.转(【漢語】, 【简】, {【漢語】: 【华语】})
文本：转字(简繁.有繁(【发】)) + 转字(简繁.有繁(【只】)) + 转字(简繁.有简(【發】)) + 转字(简繁.有简(【後】)) + 转字(简繁.有繁(【a】))
文本：简繁.繁(【𬜯】) + 【｜】 + 简繁.简(【䓣】) + 【｜】 + 转字(简繁.有繁(【𬜯】))
文本：转字(长度(简繁.繁(【】))) + 【｜】 + 简繁.简(【abc 123，。!】)
文本：简繁.繁(【只有台风里】)
文本：简繁.版本
文本：面(函数() { 简繁.简(5) })
文本：面(函数() { 简繁.繁(【x】, [1]) })
文本：面(函数() { 简繁.繁(【x】, {【】: 【y】}) })
文本：面(函数() { 简繁.繁(【x】, {【x】: 1}) })
文本：面(函数() { 简繁.转(【x】, 【中】) })
文本：面(函数() { 简繁.转(【x】, 1) })
文本：面(函数() { 简繁.有繁(【】) })
文本：面(函数() { 简繁.有简(【发发】) })
文本：面(函数() { 简繁.有简(1) })
文本：简繁.繁(【头发】, {【头】: 【首】})
文本：简繁.繁(【台风】, {【台】: 【臺】})"#;
    let en = r#"mod JianFan = `简繁.tsnow`
text: JianFan.to_traditional(`汉语转换，头发和船只`)
text: JianFan.to_simplified(`漢語轉換，頭髮和船隻`)
text: JianFan.to_traditional(`后台`, {`后台`: `後臺`})
text: JianFan.to_traditional(`头发船只`, {`头`: `頭`, `头发`: `頭髪`})
text: JianFan.convert(`萬事如意`)
text: JianFan.convert(`万事如意`, `繁`)
text: to_str(JianFan.can_simplify(`發`)) + `|` + to_str(JianFan.can_traditionalize(`只`)) + `|` + JianFan.version
text: JianFan.to_traditional(`头发`, {`头`: `首`})
try { JianFan.convert(`x`, `中`) } catch (e, code) { text: e }"#;
    let want_zh: &[&str] = &[
        "漢語轉換，頭髮和船隻",
        "汉语转换，头发和船只",
        "後台",
        "後臺",
        "后台",
        "頭髪船隻",
        "0",
        "汉语",
        "漢語",
        "华语",
        "truefalsetruetruefalse",
        "䓣｜𬜯｜true",
        "0｜abc 123，。!",
        "只有颱風里",
        "1",
        r#"简繁 无效：文须是文字，得到 数｜自定"#,
        r#"简繁 无效：词表须是字典，得到 数组｜自定"#,
        r#"简繁 无效：词表的词不能为空｜自定"#,
        r#"简繁 无效：词表「x」的值须是文字，得到 数｜自定"#,
        r#"简繁 无效：向须为 简 或 繁，得到「中」｜自定"#,
        r#"简繁 无效：向须是文字（简／繁），得到 数｜自定"#,
        r#"简繁 无效：须为单个文字，得到 0 个｜自定"#,
        r#"简繁 无效：须为单个文字，得到 2 个｜自定"#,
        r#"简繁 无效：文须是文字，得到 数｜自定"#,
        "首發",
        "臺風",
    ];
    let want_en: &[&str] = &[
        "漢語轉換，頭髮和船隻",
        "汉语转换，头发和船只",
        "後臺",
        "頭髪船隻",
        "万事如意",
        "萬事如意",
        "true|false|1",
        "首發",
        r#"简繁 无效：向须为 简 或 繁，得到「中」"#,
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_jianfan");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("简繁.tsnow"), &lib).unwrap();
    for (fname, src, want) in [("主.tsnow", zh, want_zh), ("主en.tsnow", en, want_en)] {
        std::fs::write(d.join(fname), src).unwrap();
        let (t, v) = run_both_path(&d.join(fname), "简繁库");
        let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
        assert_eq!(lines.len(), want.len(), "{fname}：{:?}", lines);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&lines[i], w, "{fname} 第 {} 行：得 {:?} 期 {:?}", i + 1, lines[i], w);
        }
        assert_eq!(combined(&t), combined(&v), "{fname}：树/VM");
    }
}

#[test]
fn gb18030_library_closed() {
    let lib = std::fs::read_to_string("库/GB18030.tsnow").unwrap();
    let zh = r#"库 GB18030 = 【GB18030.tsnow】
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
文本：GB18030.解(GB18030.编(【中文ABC】))
文本：GB18030.编(【中文ABC】)
文本：GB18030.编(【中文€】)
文本：GB18030.解([128])
文本：转字(转码(GB18030.解([163, 160]))) + 【｜】 + 转字(转码(GB18030.解([161, 161])))
文本：GB18030.编(【　】)
文本：GB18030.编(【𠀀😀】)
文本：GB18030.解([149, 50, 130, 54, 148, 57, 252, 54])
文本：GB18030.编(字符(59335))
文本：转码(GB18030.解([129, 53, 244, 55]))
文本：转字(GB18030.编(字符(65040))) + 【｜】 + 转字(转码(GB18030.解([166, 217])))
文本：GB18030.编(字符(59277))
文本：转字(GB18030.编(字符(7743))) + 【｜】 + 转字(转码(GB18030.解([168, 188])))
文本：GB18030.编(字符(1114111))
文本：转码(GB18030.解([227, 50, 154, 53]))
文本：转码(GB18030.解([144, 48, 129, 48]))
文本：GB18030.编(字符(128))
文本：转码(GB18030.解([129, 48, 129, 48]))
文本：GB18030.解([128, 65])
文本：GB18030.解(GB18030.编(【全部】))
文本：转字(GB18030.可编(【中文€𠀀】)) + 【｜】 + 转字(GB18030.可编(【】)) + 【｜】 + 转字(GB18030.可编(字符(58853)))
文本：转字(GB18030.可解([214, 208])) + 【｜】 + 转字(GB18030.可解([214])) + 【｜】 + 转字(GB18030.可解([132, 49, 165, 48])) + 【｜】 + 转字(GB18030.可解([227, 50, 154, 54]))
文本：GB18030.版本
文本：面(函数() { GB18030.编(字符(58853)) })
文本：面(函数() { GB18030.编(5) })
文本：面(函数() { GB18030.可编(5) })
文本：面(函数() { GB18030.可解(【x】) })
文本：面(函数() { GB18030.解([256]) })
文本：面(函数() { GB18030.解([214, 32]) })
文本：面(函数() { GB18030.解([129]) })
文本：面(函数() { GB18030.解([214, 208, 129]) })
文本：面(函数() { GB18030.解([129, 48, 129]) })
文本：面(函数() { GB18030.解([129, 48, 32, 48]) })
文本：面(函数() { GB18030.解([129, 48, 129, 32]) })
文本：面(函数() { GB18030.解([132, 49, 165, 48]) })
文本：面(函数() { GB18030.解([255]) })
文本：GB18030.解([65.0])
文本：GB18030.解([214.0, 208.0])
文本：转字(GB18030.可解([65.0])) + 【｜】 + 转字(GB18030.可解([65]))"#;
    let en = r#"mod GB18030 = `GB18030.tsnow`
text: GB18030.decode(GB18030.encode(`中文ABC`))
text: GB18030.encode(`中文€`)
text: to_str(GB18030.can_decode([128])) + `|` + to_str(GB18030.can_encode(`中文`)) + `|` + GB18030.version
text: GB18030.decode([65.0]) + GB18030.decode([214.0, 208.0])
try { GB18030.encode(char(58853)) } catch (e, code) { text: e }"#;
    let want_zh: &[&str] = &[
        "中文ABC",
        "[214, 208, 206, 196, 65, 66, 67]",
        "[214, 208, 206, 196, 162, 227]",
        "€",
        "12288｜12288",
        "[161, 161]",
        "[149, 50, 130, 54, 148, 57, 252, 54]",
        "𠀀😀",
        "[129, 53, 244, 55]",
        "59335",
        "[166, 217]｜65040",
        "[166, 217]",
        "[168, 188]｜7743",
        "[227, 50, 154, 53]",
        "1114111",
        "65536",
        "[129, 48, 129, 48]",
        "128",
        "€A",
        "全部",
        "true｜true｜false",
        "true｜false｜false｜false",
        "1",
        "GB18030 无效：U+E5E5 不可编码（A3A0 按 WHATWG 解码为 U+3000）｜自定",
        "GB18030 无效：编 需要文字，得到 数｜自定",
        "GB18030 无效：可编 需要文字，得到 数｜自定",
        "GB18030 无效：可解 需要字节数组，得到 文字｜自定",
        "GB18030 无效：解 只收字节（0..255），第 1 项得到 256｜自定",
        "GB18030 无效：第 1 字节起第二字节非法（32）｜自定",
        "GB18030 无效：第 1 字节起截断（缺第二字节）｜自定",
        "GB18030 无效：第 3 字节起截断（缺第二字节）｜自定",
        "GB18030 无效：第 1 字节起截断（四字节序列不足）｜自定",
        "GB18030 无效：第 1 字节起四字节第三字节非法（32）｜自定",
        "GB18030 无效：第 1 字节起四字节第四字节非法（32）｜自定",
        "GB18030 无效：第 1 字节起四字节码位未分配｜自定",
        "GB18030 无效：第 1 字节 255 不是合法首字节｜自定",
        "A",
        "中",
        "true｜true",
    ];
    let want_en: &[&str] = &[
        "中文ABC",
        "[214, 208, 206, 196, 162, 227]",
        "true|true|1",
        "A中",
        "GB18030 无效：U+E5E5 不可编码（A3A0 按 WHATWG 解码为 U+3000）",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_gb18030");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("GB18030.tsnow"), &lib).unwrap();
    for (fname, src, want) in [("主.tsnow", zh, want_zh), ("主en.tsnow", en, want_en)] {
        std::fs::write(d.join(fname), src).unwrap();
        let (t, v) = run_both_path(&d.join(fname), "GB18030库");
        let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
        assert_eq!(lines.len(), want.len(), "{fname}：{:?}", lines);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&lines[i], w, "{fname} 第 {} 行：得 {:?} 期 {:?}", i + 1, lines[i], w);
        }
        assert_eq!(combined(&t), combined(&v), "{fname}：树/VM");
    }
}

/// 性质库（2026-12-20 性质批）：`库/性质.tsnow`——确定性 LCG 源＋策略构造器＋失败收缩＋报典。
/// 人工面：Park–Miller 源与种子归一、整／布尔／文／组／择／常／映／滤／对／自定、
/// 收缩最小反例、断言空通过、异常捕为反例、印报、错误族；中英两形态程序；树／VM 双后端。
#[test]
fn property_library_closed() {
    let lib = std::fs::read_to_string("库/性质.tsnow").unwrap();
    let zh = r#"库 性质 = 【性质.tsnow】
函数 面(函) {
  名 果 = 【】
  尝试 { 果 = 转字(函()) } 接住 (e, 码) { 果 = e + 【｜】 + 码 }
  结果 果
}
名 流 = 性质.源(1)
文本：转字(性质.抽(流, 1, 10)) + 【/】 + 转字(性质.抽(流, 1, 10)) + 【/】 + 转字(性质.抽(流, 1, 10))
文本：转字(性质.抽(性质.源(0), 1, 10) == 性质.抽(性质.源(2147483646), 1, 10))
文本：转字(性质.抽(性质.源(-1), 1, 10) == 性质.抽(性质.源(2147483645), 1, 10))
文本：性质.版本
名 报整 = 性质.检(函数(x) { 结果 x < 5 }, 性质.整(0, 20), 1, 1)
文本：转字(报整【【过】】) + 【/】 + 转字(报整【【反例】】) + 【/】 + 转字(报整【【最小】】) + 【/】 + 转字(报整【【收缩】】) + 【/】 + 报整【【错】】
名 报负 = 性质.检(函数(x) { 结果 x >= -3 }, 性质.整(-20, 20), 100, 1)
文本：转字(报负【【最小】】) + 【/】 + 转字(报负【【收缩】】)
名 报过 = 性质.检(函数(x) { 结果 x * x >= 0 }, 性质.整(-5, 5), 20, 9)
文本：转字(报过【【过】】) + 【/】 + 转字(报过【【次数】】) + 【/】 + 转字(报过【【试】】) + 【/】 + 转字(报过【【收缩】】) + 【/】 + 转字(类型(报过【【反例】】) == 【空】) + 【/】 + 转字(类型(报过【【最小】】) == 【空】) + 【/】 + 转字(类型(报过【【错】】) == 【文字】) + 【/】 + 转字(长度(报过【【错】】))
名 报布 = 性质.检(函数(b) { 结果 假 }, 性质.布尔(), 1, 3)
文本：转字(报布【【反例】】) + 【/】 + 转字(报布【【最小】】) + 【/】 + 转字(报布【【收缩】】)
名 报文 = 性质.检(函数(t) { 结果 查找(t, 【乙】) < 0 }, 性质.文(4, 【甲乙】), 1, 7)
文本：转字(报文【【反例】】) + 【/】 + 转字(报文【【最小】】) + 【/】 + 转字(报文【【收缩】】)
名 报组 = 性质.检(函数(xs) { 结果 长度(xs) < 3 }, 性质.组(性质.整(0, 5), 6), 100, 1)
文本：转字(报组【【最小】】) + 【/】 + 转字(报组【【收缩】】)
名 报对 = 性质.检(函数(p) { 结果 p[0] + p[1] < 5 }, 性质.对(性质.整(0, 10), 性质.整(0, 10)), 100, 1)
文本：转字(报对【【最小】】)
名 报择 = 性质.检(函数(x) { 结果 x < 50 }, 性质.择([性质.整(0, 10), 性质.常(99)]), 100, 1)
文本：转字(报择【【最小】】) + 【/】 + 转字(报择【【收缩】】)
名 报滤 = 性质.检(函数(x) { 结果 x < 8 }, 性质.滤(性质.整(0, 20), 函数(x) { 结果 x >= 5 }), 100, 1)
文本：转字(报滤【【最小】】)
名 报映 = 性质.检(函数(x) { 结果 x < 100 }, 性质.映(性质.整(0, 10), 函数(x) { 结果 x + 100 }), 10, 1)
文本：转字(报映【【最小】】 == 报映【【反例】】) + 【/】 + 转字(报映【【收缩】】)
函数 缩自(x) {
  如果 x == 7 { 结果 [3] }
  结果 []
}
名 报自 = 性质.检(函数(x) { 结果 x < 3 }, 性质.自定(函数(_s) { 结果 7 }, 缩自), 3, 1)
文本：转字(报自【【最小】】) + 【/】 + 转字(报自【【收缩】】)
名 报常 = 性质.检(函数(x) { 结果 x < 5 }, 性质.常(7), 2, 1)
文本：转字(报常【【反例】】) + 【/】 + 转字(报常【【最小】】)
性质.印报(报整)
性质.印报(报过)
文本：面(函数() { 性质.抽(性质.源(1), 5, 4) })
文本：面(函数() { 性质.整(5, 4) })
文本：面(函数() { 性质.源(1.5) })
文本：面(函数() { 性质.文(4, 【】) })
文本：面(函数() { 性质.检(函数(x) { 结果 1 }, 性质.整(0, 2), 1, 1) })
文本：面(函数() { 结果 性质.检(函数(x) { 结果 真 }, 性质.滤(性质.整(0, 2), 函数(x) { 结果 假 }), 1, 1) })
名 报炸 = 性质.检(函数(x) { 错：【炸了】 }, 性质.整(0, 2), 1, 1)
文本：转字(报炸【【过】】) + 【/】 + 报炸【【错】】
文本：面(函数() { 性质.印报(5) })
文本：面(函数() { 性质.印报({【过】: 假, 【最小】: 1}) })
文本：面(函数() { 性质.印报({【过】: 1, 【次数】: 1, 【试】: 1, 【种子】: 1, 【反例】: 空, 【最小】: 空, 【收缩】: 0, 【错】: 【】}) })
文本：面(函数() { 性质.印报({【过】: 真, 【次数】: 1, 【试】: 1, 【种子】: 1, 【反例】: 空, 【最小】: 空, 【收缩】: 0, 【错】: 1}) })"#;
    let en = r#"mod Property = `性质.tsnow`
text: to_str(Property.check(fn(x) { result x < 5 }, Property.integers(0, 20), 1, 1)[`最小`])
text: to_str(Property.check(fn(x) { result x * x >= 0 }, Property.integers(-3, 3), 10, 2)[`过`]) + `|` + Property.version
text: to_str(Property.draw(Property.source(1), 1, 10))
text: Property.lists(Property.booleans(), 3)[`类`] + `|` + Property.texts(2)[`类`] + `|` + Property.one_of([Property.constant(1)])[`类`] + `|` + Property.pair(Property.integers(0, 1), Property.constant(`a`))[`类`] + `|` + Property.map(Property.integers(0, 1), fn(x) { result x + 1 })[`类`] + `|` + Property.filter(Property.integers(0, 2), fn(x) { result x > 0 })[`类`] + `|` + Property.custom(fn(s) { result 1 })[`类`]
text: to_str(Property.check(fn(x) { result x < 50 }, Property.one_of([Property.integers(0, 10), Property.constant(99)]), 50, 1)[`最小`])
Property.print_report(Property.check(fn(x) { result x >= 0 }, Property.integers(-2, 2), 2, 1))
try { Property.integers(5, 4) } catch (e, code) { text: e }
try { Property.check(fn(x) { result 1 }, Property.integers(0, 1), 1, 1) } catch (e, code) { text: e }
try { Property.print_report(5) } catch (e, code) { text: e }"#;
    let want_zh: &[&str] = &[
        "2/8/5",
        "true",
        "true",
        "1",
        "false/19/5/5/性质返回 假",
        "-4/3",
        "true/20/20/0/true/true/true/0",
        "true/false/1",
        "乙甲甲乙/乙/2",
        "[0, 0, 0]/4",
        "[2, 3]",
        "99/0",
        "8",
        "true/0",
        "3/1",
        "7/7",
        "性质：失败于第 1/1 次（种子 1，收缩 5 步）",
        "反例：19",
        "最小：5",
        "错：性质返回 假",
        "性质：通过（20/20，种子 9）",
        "性质 无效：抽 下界 5 大于上界 4｜自定",
        "性质 无效：整 区间下界 5 大于上界 4｜自定",
        "性质 无效：源 种子 需要整数，得到 数｜自定",
        "性质 无效：文 字表须为非空文字，得到空文字｜自定",
        "性质 无效：性质须返回真假或空，得到 数｜自定",
        "性质 无效：滤 连续 100 次未生成满足条件的值｜自定",
        "false/炸了",
        "性质 无效：印报需要 性质.检 的报典，得到 数｜自定",
        "性质 无效：印报的报典缺键「次数」｜自定",
        "性质 无效：印报的报典 过 须为真假，得到 数｜自定",
        "性质 无效：印报的报典 错 须为文字，得到 数｜自定",
    ];
    let want_en: &[&str] = &[
        "5",
        "true|1",
        "2",
        "组|文|择|对|映|滤|自定",
        "99",
        "性质：失败于第 1/2 次（种子 1，收缩 0 步）",
        "反例：-1",
        "最小：-1",
        "错：性质返回 假",
        "性质 无效：整 区间下界 5 大于上界 4",
        "性质 无效：性质须返回真假或空，得到 数",
        "性质 无效：印报需要 性质.检 的报典，得到 数",
    ];
    let d = std::path::Path::new("build/vm-sandbox/tiku_property");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("性质.tsnow"), &lib).unwrap();
    for (fname, src, want) in [("主.tsnow", zh, want_zh), ("主en.tsnow", en, want_en)] {
        std::fs::write(d.join(fname), src).unwrap();
        let (t, v) = run_both_path(&d.join(fname), "性质库");
        let lines: Vec<String> = combined(&t).lines().map(|s| s.to_string()).collect();
        assert_eq!(lines.len(), want.len(), "{fname}：{:?}", lines);
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&lines[i], w, "{fname} 第 {} 行：得 {:?} 期 {:?}", i + 1, lines[i], w);
        }
        assert_eq!(combined(&t), combined(&v), "{fname}：树/VM");
    }
}

/// 审阅修复批（2026-12-26）：路径库盘符形作根锚——`规整` 对 `X:／X:/…` 与 POSIX 的 `/`
/// 同律（`..` 到盘根即止、无尾段得 `X:/`）；`相对` 对异根显式 die，同盘剥盘符后按
/// POSIX 根同法。曾：`绝对(【E:/a/../..】)` 得 `.`（`..` 把盘符也弹掉）、
/// `相对(【E:/a】,【F:/b】)` 不 die。树/VM 双后端逐字。
#[test]
fn path_drive_letter_is_root_anchor() {
    let lib = std::fs::read_to_string("库/路径.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_path_drive");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("路径.tsnow"), &lib).unwrap();
    let main = "库 路径 = 【路径.tsnow】
文本：路径.规整(【E:/a/../..】)
文本：路径.规整(【E:】)
文本：路径.规整(【E:/x/../y】)
文本：路径.规整(【e:/./x//y/..】)
文本：路径.绝对(【E:/a/../..】)
文本：路径.目录(【E:/a/b】)
文本：路径.拼接([【E:/a/b】, 【../..】])
文本：路径.相对(【E:/a/b】, 【E:/】)
文本：路径.相对(【E:/a/b】, 【E:/a/c】)
文本：路径.相对(【E:/a/b】, 【e:/x】)
文本：路径.相对(【/a/b】, 【/a/c】)
文本：路径.相对(【a/b】, 【a/c】)
文本：路径.规整(【/a/../..】)
文本：路径.规整(【../a/../../b】)
尝试 { 路径.相对(【E:/a】, 【F:/b】) } 接住 (e) { 文本：e }
尝试 { 路径.相对(【/a】, 【E:/b】) } 接住 (e) { 文本：e }
尝试 { 路径.相对(【E:/a】, 【/b】) } 接住 (e) { 文本：e }
尝试 { 路径.相对(【E:/a】, 【b】) } 接住 (e) { 文本：e }
";
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "路径盘符根");
    let want = "E:/
E:/
E:/y
e:/x
E:/
E:/a
E:/
../..
../c
../../x
../c
../c
/
../../b
路径 无效：基与目标的根不同
路径 无效：基与目标的根不同
路径 无效：基与目标的根不同
路径 无效：混合绝对与相对";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 审阅修复批（2026-12-26）：日期库 `解析` 的 `%F` 速记展开须让开 `%%` 转义——`%%` 是
/// 字面 `%`，其后一位不得再当指令。曾：`%Y-%%F` 被展成 `%Y-%%Y-%m-%d`，`%%` 后的 `F`
/// 既被当成指令、又让本缺月日的模式「看起来合格」，误报成列不符；修后按「必须含年与
/// 月日」如实报缺。树/VM 双后端逐字。
#[test]
fn date_parse_percent_escape_before_shorthand() {
    let lib = std::fs::read_to_string("库/日期.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_date_escape");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("日期.tsnow"), &lib).unwrap();
    let main = "库 日期 = 【日期.tsnow】
文本：日期.解析(【%F 2024-01-02】, 【%%F %Y-%m-%d】)
文本：日期.解析(【2024-01-02】, 【%F】)
文本：日期.解析(【%2024-01-02】, 【%%%F】)
文本：日期.解析(【2024-01-02】, 【%Y-%m-%d】)
尝试 { 日期.解析(【2024-%F】, 【%Y-%%F】) } 接住 (e) { 文本：e }
尝试 { 日期.解析(【2024-01-02】, 【%Y-%%F】) } 接住 (e) { 文本：e }
尝试 { 日期.解析(【%F】, 【%%F】) } 接住 (e) { 文本：e }
";
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "日期转义");
    let want = "[2024, 1, 2]
[2024, 1, 2]
[2024, 1, 2]
[2024, 1, 2]
日期 无效：解析模式缺少月/日（%m/%d 或 %j）
日期 无效：第 6 列期望「%」，得到「0」
日期 无效：解析模式缺少年份（%Y 或 %y）";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 审阅修复批（2026-12-26）：INI.编 的「解 读不回的面显式 die」补全——空节名／空键／
/// 节名·键·值首尾空白／`#` `;` `[` 起头的键／DEFAULT 节皆 die（曾只验换行、分隔符与
/// 括号：`{【#a】: 1, 【k 】: v}` 能编出来，解回来静默丢数据）。树/VM 双后端逐字。
#[test]
fn ini_encode_rejects_non_roundtrippable_input() {
    let lib = std::fs::read_to_string("库/INI.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_ini_encode");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("INI.tsnow"), &lib).unwrap();
    let main = "库 INI = 【INI.tsnow】
名 配 = {【网】: {【址】: 【例.网】, 【k】: 【v】}}
文本：INI.编(配) == 【[网]\\n址=例.网\\nk=v\\n\\n】
文本：INI.解(INI.编(配)) == 配
名 坏表 = [
  {【】: {【k】: 【v】}},
  {【 网】: {【k】: 【v】}},
  {【网 】: {【k】: 【v】}},
  {【DEFAULT】: {【k】: 【v】}},
  {【网】: {【】: 【v】}},
  {【网】: {【 k】: 【v】}},
  {【网】: {【k 】: 【v】}},
  {【网】: {【#注】: 【v】}},
  {【网】: {【;注】: 【v】}},
  {【网】: {【[头】: 【v】}},
  {【网】: {【k】: 【 两端】}},
  {【网】: {【k】: 【两端 】}}
]
循环 坏 于 坏表 {
  尝试 { INI.编(坏) } 接住 (e) { 文本：e }
}
";
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "INI 编校验");
    let want = "true
true
INI 无效：编 不收空节名（解 读作空节名而裁弃）
INI 无效：编 不收节名首尾空白（解 去空白后改名）
INI 无效：编 不收节名首尾空白（解 去空白后改名）
INI 无效：编 不收 DEFAULT 节（解 裁弃）
INI 无效：编 不收空键（解 读作空键而裁弃）
INI 无效：编 不收键首尾空白（解 去空白后改名）
INI 无效：编 不收键首尾空白（解 去空白后改名）
INI 无效：编 不收以 # 或 ; 起头的键（解 读作整行注释）
INI 无效：编 不收以 # 或 ; 起头的键（解 读作整行注释）
INI 无效：编 不收以 [ 起头的键（解 读作节头）
INI 无效：编 不收值首尾空白（解 去空白后失真）
INI 无效：编 不收值首尾空白（解 去空白后失真）";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 审阅修复批（2026-12-26）：参数库「带 = 即显式给值」（Go flag 同判）——`-名=` 得空
/// 文字、不再取下一实参；`-开关=` 须是真或假（曾：以「带值为空」判有无给值，`-名=`
/// 吞掉下一实参、`-开关=` 得真）。树/VM 双后端逐字。
#[test]
fn args_explicit_equals_is_a_value() {
    let lib = std::fs::read_to_string("库/参数.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_args_eq");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("参数.tsnow"), &lib).unwrap();
    let main = "库 参数 = 【参数.tsnow】
名 集 = 参数.新(【示】, 【说】)
参数.文字(集, 【名】, 【缺】, 【名字】)
参数.整数(集, 【深】, 3, 【深度】)
参数.开关(集, 【详】, 【过程】)
名 果 = 参数.解析(集, [【-名=】, 【x】])
文本：果[【名】] == 【】
文本：果[【余】]
名 果2 = 参数.解析(集, [【--深=7】, 【7】])
文本：果2[【深】]
文本：果2[【余】]
名 果3 = 参数.解析(集, [【-名=】, 【-详】])
文本：果3[【名】] == 【】
文本：果3[【详】]
名 果4 = 参数.解析(集, [【-详=真】])
文本：果4[【详】]
名 果5 = 参数.解析(集, [【-详=假】])
文本：果5[【详】]
名 果6 = 参数.解析(集, [【-名=】])
文本：果6[【名】] == 【】
尝试 { 参数.解析(集, [【-详=】]) } 接住 (e) { 文本：e }
尝试 { 参数.解析(集, [【-深=】]) } 接住 (e) { 文本：e }
尝试 { 参数.解析(集, [【-名】]) } 接住 (e) { 文本：e }
";
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "参数显式等号");
    // 两条错误消息以「得到 」收尾（值为空）——写成单行转义串，免得源码行尾空白被
    // `git diff --check` 标红、或被编辑器的自动去尾空白吃掉而让期望失真。
    let want = "true\n[\"x\"]\n7\n[\"7\"]\ntrue\ntrue\ntrue\nfalse\ntrue\n参数 无效：开关 -详 需要真或假，得到 \n参数 无效：旗标 -深 需要整数，得到 \n参数 无效：旗标 -名 需要值";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}

/// 审阅修复批（2026-12-26）：测试库表项校验收「期败文须是文字」——非文字的期败文在
/// `跑`／`跑选` 入口即报 测试 无效（曾：不验类型，测内 die 后 `查找(炸, 期)` 以数作
/// 第二参数，内置的参数类型错逃出 跑，整批中止）；空期败文＝任何失败皆可。树/VM 逐字。
#[test]
fn test_library_validates_expected_message_type() {
    let lib = std::fs::read_to_string("库/测试.tsnow").unwrap();
    let d = std::path::Path::new("build/vm-sandbox/tiku_test_expect");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("测试.tsnow"), &lib).unwrap();
    std::fs::write(d.join("路径.tsnow"), std::fs::read_to_string("库/路径.tsnow").unwrap()).unwrap();
    let main = "库 测试 = 【测试.tsnow】
尝试 { 测试.跑([[【t】, 函数() { 错：【炸】 }, 7]]) } 接住 (e) { 文本：e }
尝试 { 测试.跑选([[【t】, 函数() { 结果 1 }, 7]], 【*】) } 接住 (e) { 文本：e }
名 报 = 测试.跑([
  [【应败】, 函数() { 错：【炸】 }, 【炸】],
  [【任败】, 函数() { 错：【任意】 }, 【】]
])
文本：报【【过】】
文本：【跑完】
";
    std::fs::write(d.join("主.tsnow"), main).unwrap();
    let (t, v) = run_both_path(&d.join("主.tsnow"), "测试期败文");
    let want = "测试 无效：跑 表项期败需要文字，得到 数
测试 无效：跑 表项期败需要文字，得到 数
2
跑完";
    assert_eq!(combined(&t), want, "树意向");
    assert_eq!(combined(&t), combined(&v), "树/VM");
}
