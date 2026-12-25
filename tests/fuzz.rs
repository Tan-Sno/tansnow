//! D124 差分 fuzz 审计（树/VM 双端随机对拍——D111 消费侧锚法的系统化推广）。
//!
//! 生成必然终止的随机程序（无 当、无递归、循环界为小常量），树与 VM 独立求值，
//! stdout＋stderr（含 die 文案与行号——die 也是语义，D064 对齐契约）逐字对拍。
//! 侧重两端**独立实现**的区域：求值顺序（D098）、名解析（顶层预扫 vs 编译期
//! 槽位）、复合赋值求值序（D114 H3）、字符串提取式装载（v3b 两处独立实现）、
//! 闭包捕获与每轮新绑定（D032/D043）、迭代入口快照（D077）、默认参数 callee
//! 帧（D101）、链式比较短路（D098）。
//!
//! 生成器种子确定性（与内置 LCG 同族常数）——任何分歧可用 seed 最小化复现。

mod common;

use common::fuzz_gen::*;

use tansnow::{bytecode, interp::Interp, lexer, parser, vm};

type Out = (Vec<String>, Option<String>);

fn combined(r: &Out) -> String {
    let mut lines = r.0.clone();
    if let Some(e) = &r.1 {
        lines.push(e.clone());
    }
    lines.join("\n")
}

fn run_tree(src: &str) -> Out {
    // 词法/解析/求值全进大栈线程（D073 房规——测试装置不得依赖默认线程栈）
    tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex(src).unwrap_or_else(|d| panic!("词法（生成器病）: {}", d));
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
            .unwrap_or_else(|d| panic!("语法（生成器病）: {}\n程序：{}", d, src));
        let mut t = Interp::new();
        let e = t.run(&stmts).err().map(|d| d.to_string());
        (t.out, e)
    })
}

fn run_vm(src: &str) -> Out {
    tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex(src).unwrap_or_else(|d| panic!("词法（生成器病）: {}", d));
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
            .unwrap_or_else(|d| panic!("语法（生成器病）: {}\n程序：{}", d, src));
        let fp = bytecode::compile(&stmts);
        let mut out = vec![];
        let e = vm::run(&fp, &mut out).err().map(|d| d.to_string());
        (out, e)
    })
}

/// D129：分歧报告——先经行级 ddmin 最小化（common/reduce；C-Reduce 同工），
/// 再 panic 最小程序＋原程序＋种子。最小化性质＝「候选仍可词法解析且树/VM
/// 仍逐字分歧」；解析失败（删行破坏配平）＝不感兴趣。
fn divergence_report(label: &str, src: &str, t: &Out, v: &Out) -> ! {
    let interesting = |cand: &str| -> bool {
        tansnow::interp::with_big_stack(move || {
            let Ok(lexed) = lexer::lex(cand) else {
                return false;
            };
            let Ok(stmts) = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols) else {
                return false;
            };
            let mut ti = Interp::new();
            let te = ti.run(&stmts).err().map(|d| d.to_string());
            let fp = bytecode::compile(&stmts);
            let mut vout = vec![];
            let ve = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
            let mut tl = ti.out;
            if let Some(e) = te {
                tl.push(e);
            }
            let mut vl = vout;
            if let Some(e) = ve {
                vl.push(e);
            }
            tl.join("\n") != vl.join("\n")
        })
    };
    let min = common::reduce::minimize(src, &interesting);
    panic!(
        "{} 树/VM 分歧（最小化 {}→{} 行）\n── 最小程序 ──\n{}── 树 ──\n{:?}\n── VM ──\n{:?}\n── 原程序 ──\n{}",
        label,
        src.lines().count(),
        min.lines().count(),
        min,
        combined(t),
        combined(v),
        src
    )
}

/// D124 默认批：2000 程序树/VM 逐字对拍（含 die 文案与行号）。
#[test]
fn d124_fuzz_tree_vm() {
    let mut diverged: Vec<u64> = vec![];
    for seed in 1..=2000u64 {
        if std::env::var_os("TANSNOW_FUZZ_TRACE").is_some() {
            eprintln!("seed {}", seed);
        }
        let src = gen_program(&mut Rng(seed));
        if std::env::var_os("TANSNOW_FUZZ_TRACE").is_some() {
            eprintln!("── 程序 {} ──\n{}", seed, src);
        }
        let t = run_tree(&src);
        let v = run_vm(&src);
        if combined(&t) != combined(&v) {
            diverged.push(seed);
            if diverged.len() <= 3 {
                divergence_report(&format!("seed {}", seed), &src, &t, &v);
            }
        }
    }
    assert!(diverged.is_empty(), "分歧 seed：{:?}", diverged);
}

/// D124 长跑批：两万程序（#[ignore]——手动跑）。
#[test]
#[ignore = "D124 长跑：两万程序树/VM 分叉抽样（手动跑）"]
fn d124_fuzz_tree_vm_long() {
    let mut diverged: Vec<u64> = vec![];
    for seed in 1..=20000u64 {
        let src = gen_program(&mut Rng(seed.wrapping_add(1_000_000)));
        let t = run_tree(&src);
        let v = run_vm(&src);
        if combined(&t) != combined(&v) {
            diverged.push(seed);
            if diverged.len() <= 3 {
                divergence_report(&format!("seed {}", seed), &src, &t, &v);
            }
        }
    }
    assert!(diverged.is_empty(), "分歧 seed：{:?}", diverged);
}

/// D125 收官撤净复查后的轮换窗（D126 预备）：种子基址可经环境变量轮换——
/// 默认 50,000,000（标准 2000 案与长跑窗口之外的新域）；每次换基址即扫新地界，
/// 残余分歧密度可据此估计。3000 案常驻。
#[test]
fn d124_fuzz_tree_vm_rotation() {
    let base: u64 = std::env::var("TANSNOW_FUZZ_SEED_BASE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(50_000_000);
    let mut diverged: Vec<u64> = vec![];
    for i in 0..3000u64 {
        let seed = base + i;
        let src = gen_program(&mut Rng(seed));
        let t = run_tree(&src);
        let v = run_vm(&src);
        if combined(&t) != combined(&v) {
            diverged.push(seed);
            if diverged.len() <= 3 {
                divergence_report(&format!("seed {}", seed), &src, &t, &v);
            }
        }
    }
    assert!(diverged.is_empty(), "分歧 seed：{:?}", diverged);
}

/// D129-MR1 池重命名律（变形测试——oracle-free；METTOC/编译器 MR 研究同工）：
/// 同种子双名字池生成＝纯变量重命名对。输出须在**重命名映射下等价**（die
/// 消息可内嵌函数名——「未定义的变量：音一」首演实锤——故比较前把池甲的
/// 名字按映射替换为池乙）；长名先替（甲322 ⊃ 甲32 前缀重叠防误替）。
/// 声音性：池字符与字面量原子/词池零交集；臂内硬编码标识（i/j/k/e/码/n/起/p）
/// 双池同形；递归过深不可达（生成器禁递归）。
#[test]
fn d129_metamorphic_rename() {
    const A: [&str; 8] = ["甲", "乙", "丙", "丁", "戊", "音一", "音二", "音三"];
    const B: [&str; 8] = ["壹", "贰", "叁", "肆", "伍", "音四", "音五", "音六"];
    let rename_out = |s: &str| -> String {
        let mut pairs: Vec<(&str, &str)> = A.iter().zip(B.iter()).map(|(a, b)| (*a, *b)).collect();
        pairs.sort_by_key(|(f, _)| std::cmp::Reverse(f.len()));
        let mut out = s.to_string();
        for (f, t) in pairs {
            out = out.replace(f, t);
        }
        out
    };
    for seed in 1..=1500u64 {
        let p1 = gen_program_pool(&mut Rng(seed), &POOLS_A);
        let p2 = gen_program_pool(&mut Rng(seed), &POOLS_B);
        let t1 = run_tree(&p1);
        let v1 = run_vm(&p1);
        let t2 = run_tree(&p2);
        let v2 = run_vm(&p2);
        assert_eq!(combined(&t1), combined(&v1), "seed {} 池甲 树/VM", seed);
        assert_eq!(combined(&t2), combined(&v2), "seed {} 池乙 树/VM", seed);
        assert_eq!(
            rename_out(&combined(&t1)),
            combined(&t2),
            "seed {} 跨池 树（映射下等价）",
            seed
        );
        assert_eq!(
            rename_out(&combined(&v1)),
            combined(&v2),
            "seed {} 跨池 VM（映射下等价）",
            seed
        );
    }
}

/// D129-MR2 死语句律：向生成程序插入/追加「必然安全、零输出」的语句
/// （名 壹N = 1+1 等——池外命名不冲撞），输出必须逐字同（干净案插＋追加；
/// die 案只追加——die 行号不得位移）。原生全局槽几何随死语句数变化——
/// D128 堆踩场类的常驻网。
#[test]
fn d129_metamorphic_dead() {
    const DEAD: [&str; 4] = [
        "名 壹九 = 1 + 1\n",
        "名 壹八 = 长度(【ab】)\n",
        "名 壹七 = 转字(12)\n",
        "名 壹六 = 【死】\n",
    ];
    for seed in 1..=1500u64 {
        let p = gen_program(&mut Rng(seed.wrapping_add(20_000_000)));
        let t0 = run_tree(&p);
        let v0 = run_vm(&p);
        // 变换：尾追加 k 条＋（干净案）随机顶层位插 m 条
        let mut body = p.clone();
        let k = 1 + (seed % 3) as usize;
        for i in 0..k {
            body.push_str(DEAD[((seed + i as u64) % DEAD.len() as u64) as usize]);
        }
        let clean = t0.1.is_none();
        let transformed = if clean {
            let mut lines: Vec<String> = body.lines().map(|s| s.to_string()).collect();
            // 顶层边界＝未缩进行（生成器约定：块体两空格缩进）
            let tops: Vec<usize> = (0..lines.len())
                .filter(|i| !lines[*i].starts_with(' ') && !lines[*i].starts_with('\t'))
                .collect();
            if !tops.is_empty() {
                let at = tops[(seed as usize) % tops.len()];
                lines.insert(at, "名 壹五 = 1 + 2".to_string());
            }
            lines.join("\n") + "\n"
        } else {
            body
        };
        let t1 = run_tree(&transformed);
        let v1 = run_vm(&transformed);
        let want_tree = {
            let mut l = t0.0.clone();
            if let Some(e) = &t0.1 {
                l.push(e.clone());
            }
            l.join("\n")
        };
        let want_vm = {
            let mut l = v0.0.clone();
            if let Some(e) = &v0.1 {
                l.push(e.clone());
            }
            l.join("\n")
        };
        assert_eq!(combined(&t1), want_tree, "seed {} 死语句 树", seed);
        assert_eq!(combined(&v1), want_vm, "seed {} 死语句 VM", seed);
    }
}

/// D223：带路径的树/VM 对拍（模块形——主程序文件所在目录即 D199 同目录环，
/// 词法器按路径物化 `库` 导入）。返回 (树, VM) 双 Out（输出不含 die，combined 合并）。
fn run_pair_at(main_path: &std::path::Path) -> (Out, Out) {
    let src = std::fs::read_to_string(main_path).unwrap();
    let ps = main_path.to_string_lossy().into_owned();
    tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex_in(&src, &ps)
            .unwrap_or_else(|d| panic!("词法（生成器病）: {}", d));
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
            .unwrap_or_else(|d| panic!("语法（生成器病）: {}\n程序：{}", d, src));
        let mut t = Interp::new();
        let te = t.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        let ve = vm::run(&fp, &mut vout).err().map(|d| d.to_string());
        ((t.out, te), (vout, ve))
    })
}

/// D223：模块形 fuzz——(库, 主) 对生成（gen_module_pair），树/VM 逐字对拍
/// （含 die 文案与行号）。定向面：**前向引用臂**（函数体恒引用后置 名——
/// D220 病灶序、D222 提升的回归网）＋私有/缺字段 die 面＋模块面文本。
/// 种子域 70,000,000 起（50M/60M 系列之外）；每案落沙盒后即删（不堆积）。
#[test]
fn d223_fuzz_modules() {
    let dir = std::path::Path::new("build/vm-sandbox/d223");
    std::fs::create_dir_all(dir).unwrap();
    let mut diverged: Vec<u64> = vec![];
    for i in 0..1200u64 {
        let seed = 70_000_000 + i;
        let (lib, main) = gen_module_pair(
            &mut Rng(seed),
            &POOLS_A,
            &format!("模{}.tsnow", seed),
        );
        let libp = dir.join(format!("模{}.tsnow", seed));
        let mainp = dir.join(format!("主{}.tsnow", seed));
        std::fs::write(&libp, &lib).unwrap();
        std::fs::write(&mainp, &main).unwrap();
        let (t, v) = run_pair_at(&mainp);
        let _ = std::fs::remove_file(&libp);
        let _ = std::fs::remove_file(&mainp);
        if combined(&t) != combined(&v) {
            diverged.push(seed);
            if diverged.len() <= 2 {
                panic!(
                    "seed {} 模块形树/VM 分歧\n── 模块 ──\n{}── 主 ──\n{}── 树 ──\n{}── VM ──\n{}",
                    seed,
                    lib,
                    main,
                    combined(&t),
                    combined(&v)
                );
            }
        }
    }
    assert!(diverged.is_empty(), "分歧 seed：{:?}", diverged);
}
