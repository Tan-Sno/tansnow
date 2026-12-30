//! S5-8 宿主退役围栏：构建配方（自举/构建.sh）在 WSL「tansnow」沙箱真跑——
//! 「全仓仅 ELF 可复现构建」的机器裁决（D051：一切意向以执行为准）。
//! - retire_build_recipe_smoke（默认）：种子哈希对账＋程序模式全链编译→真跑，
//!   stdout/退出码与 VM 后端对拍；WSL「tansnow」缺席整套跳过（phase4_real 同法；发行版名可用 `TANSNOW_WSL_DISTRO` 覆盖）。
//! - retire_recipe_whitelist（ignore）：白名单 120 题全量经配方程序模式编译→真跑（E06 按 WSL root 域显式跳过→119 实跑），
//!   三件（stdout/stderr/退出码）与 VM 基线对拍——S5-7 第三案验收的配方版复刻
//!   （唯一直接以 120 题打击「唯一构建路径」的连通围栏）。
//! - retire_build_recipe_fixpoint（ignore）：自检模式——四段自举源各经种子链
//!   全原生重建、与种子逐字节对拍（fixpoint 经配方；cgen 幕吃自身 142,476 行
//!   dump——2GB 沙箱实测全程 54s）。
//!
//! 调用形态纪律：中文（模式名/源名/脚本名）一律走**文件内容**（驱动脚本 UTF-8
//! 落盘再跑），不进 wsl.exe 命令行——各围栏的驱动/脚本/工作目录按 tag 分名，
//! `--include-ignored` 并跑不串台。

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

mod common; // 模块级豁免见 common/mod.rs（外层 allow 与之内层重复）

/// 工作目录（build/ 已 gitignore）
fn wsldir() -> PathBuf {
    let mut d = std::env::current_dir().unwrap();
    d.push("build/retire");
    let _ = std::fs::create_dir_all(&d);
    d
}

/// WSL「tansnow」发行版可用性（一次性探测；缺席 → false，本套跳过——
/// phase4_real 同法：模拟器/VM 层仍是基础裁决层）
/// D267：宿主侧 copy 偶发失败（实时扫描/句柄未落定）——退避重试，Linux 首试即过。
fn copy_retry(src: &std::path::Path, dst: &std::path::Path) {
    for i in 0..5u64 {
        if std::fs::copy(src, dst).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(40 * (i + 1)));
    }
    std::fs::copy(src, dst).unwrap();
}

fn wsl_ok() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let p = Command::new("wsl")
            .args([
                "-d",
                &common::wsl_distro(),
                "-e",
                "/bin/busybox",
                "echo",
                "PROBE_OK",
            ])
            .output();
        match p {
            Ok(o)
                if o.status.success()
                    && String::from_utf8_lossy(&o.stdout).trim() == "PROBE_OK" =>
            {
                true
            }
            _ => {
                if common::require_real() {
                    panic!("TANSNOW_REQUIRE_REAL=1：本机无 WSL「tansnow」发行版——构建配方围栏不得缺席即绿");
                }
                eprintln!("〔跳过〕本机无 WSL「tansnow」发行版——构建配方围栏不生效");
                false
            }
        }
    })
}

/// Windows 绝对路径（<盘>:/…）→ WSL 挂载路径（/mnt/<盘>/…）——取自运行时实际 cwd，不含本机常量
fn win_to_wsl(p: &str) -> String {
    let p = p.trim_start_matches("//?/");
    let (drive, rest) = p.split_once(':').expect("应传 Windows 绝对路径");
    format!("/mnt/{}{}", drive.to_lowercase(), rest)
}

/// 真跑构建.sh（tag 分名防两围栏并跑串台）：驱动脚本 UTF-8 落盘 → 拷入 /tmp 再跑
/// （9p 纪律：工作物入本地 fs）；构建.sh 自身亦先拷入 /tmp。
/// 双通道不混流（配方 stdout＝种子对账/构建进度/程序 stdout；stderr＝诊断与程序 stderr）
/// ——错误题 stdout/stderr 分捕对拍赖此。
/// 返回 (stdout 全文, stderr 全文, 退出码)——退出码取驱动 `echo EXIT:$?` 行。
fn run_recipe(
    tag: &str,
    mode_args: &str,
    rundir: Option<&str>,
    reset: bool,
) -> (String, String, i32) {
    run_recipe_env(tag, mode_args, rundir, reset, "")
}

/// D199：带额外环境变量的配方真跑（`TANSNOW_LIB` 声明环面）。
fn run_recipe_env(
    tag: &str,
    mode_args: &str,
    rundir: Option<&str>,
    reset: bool,
    extra_env: &str,
) -> (String, String, i32) {
    common::ensure_wsl_swap(); // D257-3a：VM 重启丢 swapon 自保（幂等一次）
    let dir = wsldir();
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let driver = dir.join(format!("driver_{}.sh", tag));
    // D187：reset＝在驱动脚本内先清目录再跑（同一 wsl 调用内原子完成）——
    // 外部 prep＋run 两次调用之间曾有删除窗口，程序首句 建目录 偶发 ENOENT。
    let runenv = match (rundir, reset) {
        (Some(d), true) => format!("rm -rf '{d}' && mkdir -p '{d}' && TANSNOW_RUNDIR='{d}' "),
        (Some(d), false) => format!("TANSNOW_RUNDIR={} ", d),
        (None, _) => String::new(),
    };
    std::fs::write(
        &driver,
        format!(
            "cp '{r}/自举/构建.sh' '/tmp/构建-{t}.sh' || echo CPFAIL\n\
             {e}{x}TANSNOW_REPO={r} sh '/tmp/构建-{t}.sh' {a}\n\
             echo EXIT:$?\n",
            r = repo,
            t = tag,
            e = runenv,
            x = extra_env,
            a = mode_args
        ),
    )
    .unwrap();
    let mnt_driver = win_to_wsl(&driver.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &format!("sh {}", mnt_driver),
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout).to_string();
    let code = txt
        .lines()
        .filter_map(|l| l.strip_prefix("EXIT:"))
        .next_back()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    assert!(code != -1, "驱动输出缺 EXIT 行：{:?}", txt);
    assert!(!txt.contains("CPFAIL"), "构建.sh 拷入 /tmp 失败：{}", txt);
    (txt, String::from_utf8_lossy(&o.stderr).to_string(), code)
}

/// 题面意向判定（复刻 `tests/tiku.rs::expect_run`＋`same_run` 的比对面）：
/// 退休配方闸的 VM 基线须先与题面意向一致，再与配方输出对拍——防止「VM 与配方
/// 两端同错」假绿（曾因缺 `env_fixtures`/`perm_fixtures` 致 E02–E04/E06 两端一致地错）。
fn vm_matches_expected(out: &[u8], res: &Result<(), String>, expected: &str) -> bool {
    fn expected_parts(exp: &str) -> (Vec<String>, Option<String>) {
        if exp.is_empty() {
            return (vec![], None);
        }
        let mut lines: Vec<String> = exp.split('\n').map(str::to_string).collect();
        if lines.last().is_some_and(|l| l.starts_with("运行时错误：")) {
            let e = lines.pop().expect("末行在");
            (lines, Some(e))
        } else {
            (lines, None)
        }
    }
    fn flat(v: &[String]) -> Vec<String> {
        v.iter().flat_map(|s| s.split('\n')).map(str::to_string).collect()
    }
    let (want_out, want_err) = expected_parts(expected);
    let got_out: Vec<String> = if out.is_empty() {
        vec![]
    } else {
        String::from_utf8_lossy(out).split('\n').map(str::to_string).collect()
    };
    let got_err = res.as_ref().err().cloned();
    flat(&got_out) == flat(&want_out) && got_err == want_err
}

/// VM 后端参照（phase4_real vm_run 同构：行拼接、无终行换行）
fn vm_run(src: &str) -> (Vec<u8>, Result<(), String>) {
    let lexed = tansnow::lexer::lex(src).unwrap();
    // 与命令行同轨（main 置 set_direct(true)）：白名单 Q058 起含记录声明等直降语法
    let stmts = tansnow::parser::parse_with(&lexed.toks, &lexed.lines, &lexed.cols, true).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let mut out = vec![];
    let r = tansnow::vm::run(&fp, &mut out).map_err(|e| e.to_string());
    (out.join("\n").into_bytes(), r)
}

/// 构建配方冒烟（默认套件）：小程序经配方全链编译→真跑，与 VM 后端逐字节对拍；
/// 种子哈希对账必须在环（链上信任起点）。
#[test]
fn retire_encoding_ext() {
    if !wsl_ok() { return; }
    let dir = wsldir().join("enc32");
    std::fs::create_dir_all(&dir).unwrap();
    copy_retry(
        std::path::Path::new("库/编码.tsnow"),
        &dir.join("编码.tsnow"),
    );
    let src = "库 编码 = 【编码.tsnow】\n断言等(编码.编32([102, 111, 111, 98, 97, 114]), 【MZXW6YTBOI======】)\n断言等(编码.编58([0, 0, 40, 127, 180, 205]), 【11233QC4】)\n断言等(编码.编QP([99, 97, 102, 233]), 【caf=E9】)\n断言等(编码.解58(编码.编58([1, 2, 3])), [1, 2, 3])\n文本：【ENC-OK】\n";
    let path = dir.join("驱动.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("enc32", &format!("程序 '{mnt}'"), None, false);
    assert_eq!(code, 0, "{txt}\n{err}");
    assert!(txt.contains("种子对账 4/4 OK"));
    let body = txt.split("真跑：\n").nth(1).expect("执行阶段在场");
    let output = body.split("EXIT:").next().unwrap().trim();
    assert_eq!(output, "ENC-OK", "{err}");
    assert!(err.is_empty(), "{err}");
    eprintln!("种子链实际编译并执行编码扩面断言");
}

#[test]
fn retire_grapheme_uax29() {
    if !wsl_ok() { return; }
    let (vectors, _) = common::grapheme::vectors();
    let sample: Vec<_> = vectors.into_iter().enumerate().filter_map(|(i, v)| (i < 64 || i % 37 == 0).then_some(v)).collect();
    let dir = wsldir().join("grapheme");
    common::grapheme::prepare(&dir, "字素");
    let path = dir.join("驱动.tsnow");
    std::fs::write(&path, common::grapheme::program(&sample, "字素", "字素")).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("grapheme", &format!("程序 '{mnt}'"), None, false);
    assert_eq!(code, 0, "{txt}\n{err}");
    assert!(txt.contains("种子对账 4/4 OK"));
    let body = txt.split("真跑：\n").nth(1).expect("执行阶段在场");
    let output = body.split("EXIT:").next().unwrap().trim();
    assert_eq!(output, format!("GRAPHEME {}", sample.len()), "{err}");
    assert!(err.is_empty(), "{err}");
    eprintln!("种子链实际编译并执行 {} 个字素断言", sample.len());
}

#[test]
fn retire_idna_nontransitional() {
    if !wsl_ok() { return; }
    let (vectors, _) = common::idna::vectors();
    let mut sample = vectors;
    sample = sample.into_iter().enumerate().filter_map(|(i, v)| (i < 128 || i % 47 == 0).then_some(v)).collect();
    let dir = wsldir().join("idna");
    common::idna::prepare(&dir);
    let path = dir.join("驱动.tsnow");
    std::fs::write(&path, common::idna::program(&sample)).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("idna", &format!("程序 '{mnt}'"), None, false);
    assert_eq!(code, 0, "{txt}\n{err}");
    assert!(txt.contains("种子对账 4/4 OK"));
    let body = txt.split("真跑：\n").nth(1).expect("执行阶段在场");
    let output = body.split("EXIT:").next().unwrap().trim();
    assert_eq!(output, format!("IDNA {}", sample.len() * 2), "{err}");
    assert!(err.is_empty(), "{err}");
    eprintln!("种子链实际编译并执行 {} 个域名转换断言", sample.len() * 2);
}

#[test]
fn retire_build_recipe_smoke() {
    if !wsl_ok() {
        return;
    }
    let src = "名 s = 0\n循环 i 从 1 到 10 { s += i }\n文本：【一至十之和：{s}】\n";
    let path = wsldir().join("退役冒烟.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("smoke", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "构建.sh 程序模式退出码：{}", txt);
    assert!(txt.contains("种子对账 4/4 OK"), "种子哈希对账未跑：{}", txt);
    assert!(txt.contains("编译完成"), "缺编译完成行：{}", txt);
    // 程序 stdout＝「真跑：」行之后、EXIT 行之前——与 VM 后端逐字节（加终行换行）
    let body = txt.split("真跑：\n").nth(1).unwrap_or("");
    let body = body.split("EXIT:").next().unwrap_or("");
    let (vmout, ok) = vm_run(src);
    assert!(ok.is_ok(), "VM 应成功：{:?}", ok.err().unwrap());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(
        body.as_bytes(),
        want.as_slice(),
        "配方真跑 != VM 逐字节：{:?}",
        body
    );
    assert!(err.trim().is_empty(), "配方不应有 stderr：{:?}", err);
}

#[test]
fn retire_build_recipe_relative_modules() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir().join("模块");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) { 结果 n * 2 }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("中.tsnow"),
        "库 【工具.tsnow】\n函数 三倍(n) { 结果 加倍(n) + n }\n",
    )
    .unwrap();
    let cases = [
        ("mod_inline", "库 【工具.tsnow】\n文本：加倍(版本)\n", "14"),
        ("mod_nested", "库 【中.tsnow】\n文本：三倍(5)\n", "15"),
        (
            "mod_namespace",
            "库 工具 = 【工具.tsnow】\n文本：工具.加倍(工具.版本)\n",
            "14",
        ),
    ];
    for (tag, src, want) in cases {
        let path = dir.join(format!("{}.tsnow", tag));
        std::fs::write(&path, src).unwrap();
        let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
        let (txt, err, code) = run_recipe(tag, &format!("程序 '{}'", mnt), None, false);
        assert_eq!(code, 0, "{} 模块构建退出码：{}{}", tag, txt, err);
        assert_eq!(body_of(&txt), format!("{}\n", want), "{} 输出", tag);
        assert!(err.is_empty(), "{} stderr：{:?}", tag, err);
    }
}

/// D202 自拼热延伸——种子链配方真跑（真内核）：清洁循环 grow＋循环前别名（D043——
/// 别 必持旧值）＋自拼 b==x＋体内别名（闸拒绝面）。stdout 与 VM 逐字节对拍。
#[test]
fn retire_d202_str_grow_recipe() {
    if !wsl_ok() {
        return;
    }
    let src = concat!(
        "名 s = 【】\n",
        "名 块 = 【十十】\n",
        "循环 i 从 1 到 1000 {\n",
        "  s = s + 块\n",
        "}\n",
        "文本：长度(s)\n",
        "名 别 = s\n",
        "循环 j 从 1 到 3 {\n",
        "  s = s + 块\n",
        "}\n",
        "文本：长度(别)\n",
        "文本：长度(s)\n",
        "名 自 = 【ab】\n",
        "循环 k 从 1 到 4 {\n",
        "  自 = 自 + 自\n",
        "}\n",
        "文本：长度(自)\n",
        "名 收 = []\n",
        "循环 m 于 【甲乙丙】 {\n",
        "  名 p = 【】\n",
        "  循环 n 从 1 到 2 {\n",
        "    p = p + 块\n",
        "  }\n",
        "  追加(收, p)\n",
        "}\n",
        "文本：收\n",
    );
    let path = wsldir().join("d202热延伸.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe(
        "d202",
        &format!("程序 '{}'", mnt),
        Some("/tmp/d202-share"),
        true,
    );
    assert_eq!(code, 0, "D202 配方构建退出码：{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"), "种子哈希对账未跑：{}", txt);
    assert!(txt.contains("编译完成"), "缺编译完成行：{}", txt);
    let body = txt.split("真跑：\n").nth(1).unwrap_or("");
    let body = body.split("EXIT:").next().unwrap_or("");
    let (vmout, vmres) = vm_run(src);
    assert!(vmres.is_ok(), "VM 应成功：{:?}", vmres.err());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(
        body.as_bytes(),
        want.as_slice(),
        "D202 配方真跑 != VM 逐字节：{:?}",
        body
    );
    // 语义面自证（与 VM 无关的独立断言）：别名面——别 必持旧值 2000
    assert!(body.contains("2000\n2000\n2006\n"), "别名/grow 语义面：{:?}", body);
}

/// D199：库搜索路径——自举链声明环（TANSNOW_LIB）与工具链默认环。
/// 面：①默认环（配方追加 $REPO）让项目目录的 `库/路径.tsnow` 可用（D197 缺口）；
/// ②声明环命中自定义库；③相对项 die；④空项 die（三端同文）。
#[test]
fn retire_d199_lib_recipe() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir().join("d199");
    let proj = dir.join("proj");
    let lib = dir.join("lib");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(
        lib.join("工具.tsnow"),
        "名 版本 = 7\n函数 加倍(n) {\n  结果 n * 2\n}\n",
    )
    .unwrap();

    // ① 默认环：项目目录不含 库/，配方把 $REPO 追加为最后一环——标准库可用
    let std_main = proj.join("标准库.tsnow");
    std::fs::write(
        &std_main,
        "库 路径 = 【库/路径.tsnow】\n文本：路径.规整(【a/b/../c】)\n",
    )
    .unwrap();
    let mnt = win_to_wsl(&std_main.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("d199_std", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "D199 默认环退出码：{}{}", txt, err);
    assert_eq!(body_of(&txt), "a/c\n", "D199 默认环输出");
    assert!(err.is_empty(), "D199 默认环 stderr：{:?}", err);

    // ② 声明环：自定义库只在 TANSNOW_LIB 目录
    let main = proj.join("声明环.tsnow");
    std::fs::write(&main, "库 【工具.tsnow】\n文本：加倍(版本)\n").unwrap();
    let mnt = win_to_wsl(&main.to_str().unwrap().replace('\\', "/"));
    let lib_mnt = win_to_wsl(&lib.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe_env(
        "d199_hit",
        &format!("程序 '{}'", mnt),
        None,
        false,
        &format!("TANSNOW_LIB='{}' ", lib_mnt),
    );
    assert_eq!(code, 0, "D199 声明环退出码：{}{}", txt, err);
    assert_eq!(body_of(&txt), "14\n", "D199 声明环输出");
    assert!(err.is_empty(), "D199 声明环 stderr：{:?}", err);

    // ③ 相对项 die（配方会追加 $REPO，故首项 rel 仍先被看见）
    let (txt, err, code) = run_recipe_env(
        "d199_rel",
        &format!("程序 '{}'", mnt),
        None,
        false,
        "TANSNOW_LIB='rel' ",
    );
    assert_ne!(code, 0, "D199 相对项应失败：{}", txt);
    assert!(
        err.contains("库搜索路径必须是绝对路径（TANSNOW_LIB）：rel"),
        "D199 相对项 stderr：{:?}",
        err
    );

    // ④ 空项 die（首项为空）
    let (txt, err, code) = run_recipe_env(
        "d199_empty",
        &format!("程序 '{}'", mnt),
        None,
        false,
        &format!("TANSNOW_LIB=':{}' ", lib_mnt),
    );
    assert_ne!(code, 0, "D199 空项应失败：{}", txt);
    assert!(
        err.contains("库搜索路径含空项（TANSNOW_LIB 首尾或连续分隔符）"),
        "D199 空项 stderr：{:?}",
        err
    );
}

#[test]
fn retire_build_recipe_dash_source_name() {
    if !wsl_ok() {
        return;
    }
    let path = wsldir().join("-退役.tsnow");
    std::fs::write(&path, "文本：【42】\n").unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("dash", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "短横线源名构建退出码：{}{}", txt, err);
    assert_eq!(body_of(&txt), "42\n");
    assert!(err.is_empty(), "短横线源名 stderr：{:?}", err);
}

/// D185：改目录配方端到端哨（D176 房规的双哨之 retire 面——chdir 专项形态）。
/// 不入 retire_new_builtin_recipe 共享语料的因＝其 VM 基线是 in-process vm_run
/// （cwd 是进程属性——chdir 污染并行测试）；本哨以**意向钉死**代基线
/// （输出环境无关：内容＋布尔——E05 同律）。换种前种子链无 63 号＝红（预期形态）。
#[test]
fn retire_chdir_recipe() {
    if !wsl_ok() {
        return;
    }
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
        "删文件(【梦ed/内.txt】)\n",
        "删文件(【梦ed/外.txt】)\n",
        "删目录(【梦ed】)\n",
        "文本：【完】\n",
    );
    let path = wsldir().join("d185改目录.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    // D187/D188：运行目录按进程唯一；清建并入驱动脚本同一 wsl 调用（reset）——
    // 外部 prep＋run 两次调用之间的删除窗口曾使程序首句 建目录 报 ENOENT。
    let rundir = format!("/tmp/cd-share-{}", std::process::id());
    let (txt, err, code) = run_recipe(
        "cdb",
        &format!("程序 '{}'", mnt),
        Some(rundir.as_str()),
        true,
    );
    assert_eq!(code, 0, "改目录配方构建退出码：{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"), "种子哈希对账未跑：{}", txt);
    let body = txt.split("真跑：\n").nth(1).unwrap_or("");
    let body = body.split("EXIT:").next().unwrap_or("");
    assert_eq!(
        body,
        "外\n内\ntrue\n内\n完\n",
        "改目录配方真跑输出：{}",
        body
    );
}

/// D176 新内置自举链围栏（配方真跑端到端）：写错流＋文件系统四件（删文件/
/// 建目录/删目录/改名＋D177 列目录/判在）——`cgen.tsnow` 镜像臂此前只有当批
/// 一次性手工探针（D170/D175），无常驻哨；本测试按「新内置入表＝必须同步立
/// 自举链围栏」房规（D108「新章入白名单必立原生围栏」的镜像条款）常驻。
/// 取经（取证三列见《设计决策.md》D176）：GHC validate＝构建后跑测试套、
/// Go `go tool dist test`＝用新链跑 runtime/compiler/stdlib 语料——语料须
/// 跟随能力面走；本项目取「能力入表当批，配方语料同步扩员」一条，弃其
/// 全量 from-scratch 构建（自检 59s 已覆盖 fixpoint）与专建测试引擎。
/// 断言四面：stdout==VM 逐字节（含 接住 的码行）；stderr 分流（写错流
/// 不污染 stdout）；退出码 0；运行目录终态干净（d/d2 已删、g.txt 已删）。
#[test]
fn retire_new_builtin_recipe() {
    if !wsl_ok() {
        return;
    }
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
        "删文件(【d2/b.txt】)\n",
        "删文件(【d2/a.txt】)\n",
        "删目录(【d2】)\n",
        "文本：【完】\n",
    );
    let path = wsldir().join("d176新内置.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    // 运行目录清建并入驱动脚本（reset）——终态断言要求起点为空
    let (txt, err, code) = run_recipe(
        "nb",
        &format!("程序 '{}'", mnt),
        Some("/tmp/nb-share"),
        true,
    );
    assert_eq!(code, 0, "新内置配方构建退出码：{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"), "种子哈希对账未跑：{}", txt);
    assert!(txt.contains("编译完成"), "缺编译完成行：{}", txt);
    // stdout==VM 逐字节（vm_run 的 写错流 落本进程 stderr——预期面只裁 stdout）
    let body = txt.split("真跑：\n").nth(1).unwrap_or("");
    let body = body.split("EXIT:").next().unwrap_or("");
    let (vmout, vmres) = vm_run(src);
    assert!(vmres.is_ok(), "VM 应成功：{:?}", vmres.err());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(
        body.as_bytes(),
        want.as_slice(),
        "配方真跑 != VM 逐字节：{:?}",
        body
    );
    // stderr 分流：写错流 的产出只在 stderr，stdout 零污染
    assert!(err.contains("镜像臂探针"), "stderr 缺写错流行：{:?}", err);
    assert!(!body.contains("镜像臂探针"), "stdout 被写错流污染");
    // 运行目录终态：建→写→改名→删＋列目录面 全过，d/d2 与 g.txt 不存在
    let post = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            "ls -A /tmp/nb-share | wc -l",
        ])
        .output()
        .expect("wsl 调用失败");
    assert_eq!(
        String::from_utf8_lossy(&post.stdout).trim(),
        "0",
        "运行目录应无残留：{:?}",
        String::from_utf8_lossy(&post.stdout)
    );
}

/// D123：章 U 全 corpus 经唯一构建路径真跑（原生端到端裁决面）。模块是词法期
/// 特征——原生后端不见模块，链产 ELF 与手产 ELF 完全同一，配方即 U 题的原生
/// 围栏（新章入白名单必立原生围栏房规的 U 章兑现）。D296（C-7）起语料与
/// 意向直接取自《梦码题集》的 `tsnow 文件=`／`对账` 围栏（题面单一事实源）。
/// Ok 题逐字；die 题钉退出码 127 与核心文（词法错误题带链「（文件 第 N 行）：」
/// 包装与尾缀实现行号——D092 既定形态，故只锚核心文）。夹具物化在 wsldir()
/// （现有 retire 围栏同路——写后经 /mnt 读，实践稳定）。
#[test]
fn retire_u_chapter_recipe() {
    if !wsl_ok() {
        return;
    }
    // D296（C-7）：语料与意向直接取自《梦码题集》的对账围栏（题面单一事实源）。
    let base = wsldir().join("章U");
    let cases = common::extract_u_cases();
    assert_eq!(cases.len(), 11, "U 章对账题数（U12 EXTERNAL 除外）");
    for c in &cases {
        let d = base.join(&c.id);
        std::fs::create_dir_all(&d).unwrap();
        for (n, s) in &c.files {
            std::fs::write(d.join(n), s).unwrap();
        }
        let mp = d.join(&c.main);
        let mnt = win_to_wsl(&mp.to_str().unwrap().replace('\\', "/"));
        let (txt, err, code) = run_recipe(&c.id, &format!("程序 '{}'", mnt), None, false);
        match &c.expect {
            common::UExpect::Out(lines) => {
                assert_eq!(code, 0, "{} 构建退出码：{}{}", c.id, txt, err);
                assert_eq!(
                    body_of(&txt),
                    format!("{}\n", lines.join("\n")),
                    "{} 输出",
                    c.id
                );
                assert!(err.is_empty(), "{} stderr：{:?}", c.id, err);
            }
            common::UExpect::Lex(needle) | common::UExpect::RunErr(needle) => {
                assert_eq!(code, 127, "{} 退出码（die 形）：{}{}", c.id, txt, err);
                // 链诊断把模块内行号改写为「（文件 第 N 行）」包装＋实现行号尾缀
                // （D092 既定形态）——只锚核心文，行号面由 tiku 宿主路径裁决。
                let core = needle.split('（').next().unwrap_or(needle);
                let both = format!("{}{}", txt, err);
                assert!(
                    both.contains(core),
                    "{} 意向「{}」，实得 {}",
                    c.id,
                    core,
                    both
                );
            }
        }
    }
}

/// 配方 stdout 中程序输出体：「真跑：」行之后、末个「EXIT:」行之前。
/// 程序 stdout 与驱动 EXIT 行间无他物（stderr 走独立通道）；题集无含「真跑：」题面。
fn body_of(txt: &str) -> String {
    let after = match txt.split_once("真跑：\n") {
        Some((_, a)) => a,
        None => return String::new(),
    };
    let cut = match after.rfind("\nEXIT:") {
        Some(i) => i + 1,
        None if after.starts_with("EXIT:") => 0,
        None => after.len(),
    };
    after[..cut].to_string()
}

/// D064 起：原生诊断＝「原生运行时：」＋文案＋「（第 N 行）」，与 VM 逐字同形
/// （核心文/行号剥除的旧比对面已废——那正是原生无行号的假绿缝）。
///
/// S5-8 审计围栏：白名单 120 题全量经配方程序模式编译→真跑（E06 按 WSL root 域显式跳过→119 实跑），三件与 VM 基线对拍
/// （101/105 三件逐字节全同；4/105 错误题 stdout 同＋stderr 核心文同＋exit 127——
/// S5-7 第三案既定比对面）。题集序串行＋共享运行目录（TANSNOW_RUNDIR——IO 题题际
/// 依赖：Q081 读 Q080 写的 梦.txt，第三案同语义）；VM 基线按全仓惯例在进程 cwd
/// 跑（IO 产物落 repo 根，gitignore 兜底——phase4_real 同惯例）。
/// 跑法：`cargo test --release --test phase5_retire retire_recipe_whitelist
/// -- --ignored`（2GB 沙箱实测约 25s）。
#[test]
#[ignore = "白名单 120 题经配方全量围栏（每题全链编译＋真跑，约 25s）：手动跑"]
fn retire_recipe_whitelist() {
    if !wsl_ok() {
        return;
    }
    // D179：E02–E04 的在场值面——VM 侧进进程环境，WSL 侧经 busybox env 注入驱动（见下）
    common::env_fixtures();
    let dir = wsldir();
    let cases = common::extract_cases();
    let mut n = 0;
    let mut skipped = 0;
    for c in &cases {
        if !common::WHITELIST.contains(&c.id.as_str())
            || common::BOOTSTRAP_DEFER.contains(&c.id.as_str())
        {
            continue;
        }
        // E06 权限谓词：WSL 配方以 root（uid 0）运行，POSIX root 语义下 0444 的 W_OK 恒真，
        // 与 Windows 宿主只读属性语义不可比（D193 root 域记账；E06 由 tiku 白名单逐字＋
        // phase4_native emu＋phase4_real real_d193_permissions 三面覆盖）。显式跳过并计数，
        // 不冒充跑过——避免缺夹具时两端一致地输出 false 而假绿。
        if c.id == "E06" {
            skipped += 1;
            continue;
        }
        let path = dir.join(format!("rcase_{}.tsnow", c.id));
        std::fs::write(&path, &c.program).unwrap();
        let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
        // D298：共享运行目录只在题序首题重置——Q081 读 Q080 写的 梦.txt（题际
        // IO 依赖，本函数头注既定）；逐题重置曾把上一题产物删掉（长围栏首跑实锤）。
        let reset = n == 0;
        // E02–E04 需要在场夹具（昙雪题集=1／昙雪空值=）；WSL 侧 shell 变量名不支持中文赋值，
        // 用 busybox env 以 name=value 实参注入（子进程 envp 原样携带，编译产物可直接读）。
        let (txt, err, code) = run_recipe_env(
            "wl",
            &format!("程序 '{}'", mnt),
            Some("/tmp/wl-share"),
            reset,
            "/bin/busybox env '昙雪题集=1' '昙雪空值=' ",
        );
        let body = body_of(&txt);
        let (vmout, vmres) = vm_run(&common::sandbox_io(
            &c.program,
            "retire",
            // D176 补 梦4.bin：T09 写它——名单曾缺致 VM 期望在仓库根落产物
            // （被 .git/info/exclude 掩盖；exclude 不随仓分发，新克隆即现形）。
            // 与 tests/tiku.rs:63 名单对齐。D258 补 E10/E11/E13 九名（同律）。
            &[
                "梦.txt", "梦.bin", "梦2.bin", "梦3.bin", "梦4.bin", "梦10甲.txt", "梦10乙.txt",
                "梦10目", "梦10目/丙.txt", "梦11目", "梦11目/乙.txt", "梦11目/甲.txt", "梦11目/子",
                "梦13.txt", "梦e.txt",
            ],
        ));
        // 三件对拍之一 stdout：逐字节统一（错误题可先印后死——X10 实证，S5-7
        // 第三案「4/94 stdout 逐字节同」即此形）；退出码与 stderr 按分支
        assert!(
            vm_matches_expected(&vmout, &vmres, &c.expected),
            "{} VM 基线 != 题面意向（expected={:?}；vmout={:?}；vmres={:?}）",
            c.id,
            c.expected,
            String::from_utf8_lossy(&vmout),
            vmres
        );
        let mut want = vmout;
        if !want.is_empty() {
            want.push(b'\n');
        }
        assert_eq!(
            body.as_bytes(),
            want.as_slice(),
            "{} 程序 stdout != VM 逐字节",
            c.id
        );
        match vmres {
            Ok(()) => {
                assert_eq!(code, 0, "{} 配方退出码：{}", c.id, txt);
                assert!(err.is_empty(), "{} 配方 stderr 应空：{:?}", c.id, err);
            }
            Err(vmsg) => {
                assert_eq!(code, 127, "{} 错误题应 127：{}", c.id, txt);
                // D064：剥既定前缀后**逐字**比对（含「（第 N 行）」）；行号剥除面已废。
                // D298：D208 起原生未捕 die 在核心文后附调用栈块（内→外）——VM 数据面
                // 无此呈现，故逐字面取首行；调用栈块另行验「主」帧在场。
                let ncore = err
                    .strip_prefix("原生运行时：")
                    .unwrap_or(err.as_str())
                    .trim_end();
                let vmcore = vmsg
                    .strip_prefix("运行时错误：")
                    .unwrap_or(vmsg.as_str())
                    .trim();
                let nfirst = ncore.lines().next().unwrap_or("");
                assert_eq!(
                    nfirst, vmcore,
                    "{} stderr 核心文（首行）!= VM：原生 {:?} vs VM {:?}",
                    c.id, nfirst, vmsg
                );
                if let Some((_, trace)) = ncore.split_once("调用栈（内→外）：") {
                    assert!(
                        trace
                            .lines()
                            .any(|l| l.trim_start().starts_with("于 主 第 ")),
                        "{} 调用栈块缺主帧：{:?}",
                        c.id,
                        trace
                    );
                }
            }
        }
        n += 1;
    }
    let want = common::WHITELIST.len() - common::BOOTSTRAP_DEFER.len();
    assert_eq!(
        n + skipped,
        want,
        "白名单减暂缓题数应全数覆盖（实跑 {}＋跳过 {}，应 {}）",
        n,
        skipped,
        want
    );
    assert_eq!(skipped, 1, "本闸仅 E06 属 WSL root 域例外；实得跳过 {}", skipped);
}

/// S5-8 验收长跑：自检模式——四段自举源各经种子链全原生重建、与种子逐字节
/// 对拍（fixpoint 经配方）。2GB 沙箱实测全程 54s，手动跑：
/// `cargo test --release --test phase5_retire retire_build_recipe_fixpoint -- --ignored`
#[test]
#[ignore = "S5-8 验收围栏（四幕 fixpoint 经配方，实测 54s）：手动跑"]
fn retire_build_recipe_fixpoint() {
    if !wsl_ok() {
        return;
    }
    let (txt, _err, code) = run_recipe("fix", "自检", None, false);
    assert_eq!(code, 0, "构建.sh 自检退出码：{}", txt);
    for seg in ["词法器", "解析器", "编译器", "cgen"] {
        assert!(
            txt.contains(&format!("{} 幕 fixpoint OK", seg)),
            "缺 {} 幕 OK：{}",
            seg,
            txt
        );
    }
    assert!(txt.contains("自检 OK"), "缺自检结论：{}", txt);
}

/// D066 解析器容量围栏（ignore）：70,000 元素数组字面量必须解析成功，
/// 且与宿主正典 AST **逐字节**相同。
///
/// 旧写法（`串 = 串 + 【 】 + e` 边解析边拼）在每个元素上重建整个前缀，
/// 一步两分配 ⇒ 总分配 ≈ 5n² 字节；1.5 GiB bump 堆在 n≈17,000 处撞死
/// （16,500/17,000 过、18,000 死），而宿主 Rust 侧 65,536 元素 139ms 照过——
/// 标准双端分叉。本围栏把「链 == 宿主」钉成机器判据。
#[test]
#[ignore = "D257-3 长跑：数组字面量容量上界（n≈17,000 撞死，链/宿主双端判据；手动跑）"]
fn parser_array_literal_capacity() {
    if !wsl_ok() {
        return;
    }
    let n = 70_000usize;
    let mut src = String::from("名 a = [");
    for i in 0..n {
        if i > 0 {
            src.push(',');
        }
        src.push('1');
    }
    src.push_str("]\n");

    // 宿主正典 AST（--ast 形态：每行 println ⇒ 行间 \n ＋ 终行 \n）
    let lexed = tansnow::lexer::lex(&src).expect("宿主词法应过");
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("宿主解析应过");
    let mut want = String::new();
    for l in tansnow::parser::ast_lines(&stmts) {
        want.push_str(&l);
        want.push('\n');
    }

    let dir = wsldir();
    let srcp = dir.join("容量_数组.tsnow");
    let outp = dir.join("容量_数组.ast");
    std::fs::write(&srcp, &src).unwrap();
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let mnt_src = win_to_wsl(&srcp.to_str().unwrap().replace('\\', "/"));
    let mnt_out = win_to_wsl(&outp.to_str().unwrap().replace('\\', "/"));
    let driver = dir.join("driver_cap.sh");
    std::fs::write(
        &driver,
        format!(
            "set -e\n\
             W=/tmp/cap_parser\n\
             rm -rf $W; mkdir -p $W\n\
             cp '{r}/自举/elf/词法器.elf' '{r}/自举/elf/解析器.elf' $W/\n\
             chmod +x $W/词法器.elf $W/解析器.elf\n\
             cp '{s}' $W/in.tsnow\n\
             cd $W\n\
             ./词法器.elf in.tsnow > in.tok\n\
             ./解析器.elf in.tok > in.ast\n\
             cp in.ast '{o}'\n\
             echo EXIT:$?\n",
            r = repo,
            s = mnt_src,
            o = mnt_out
        ),
    )
    .unwrap();
    let mnt_driver = win_to_wsl(&driver.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &format!("sh {}", mnt_driver),
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(txt.contains("EXIT:0"), "链上词法/解析应成功：{:?}", txt);
    assert!(
        String::from_utf8_lossy(&o.stderr).trim().is_empty(),
        "不应有 stderr：{:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    let got = std::fs::read_to_string(&outp).expect("应产出 ast");
    assert_eq!(
        got.len(),
        want.len(),
        "{} 元素：AST 长度 链 {} vs 宿主 {}",
        n,
        got.len(),
        want.len()
    );
    assert_eq!(got, want, "{} 元素：链上 AST 与宿主逐字节不同", n);
}

/// D131 --check CLI 围栏：词法＋解析面出口 0/1（不执行——运行期错不在裁内）。
/// 警告通道照发（D068——stderr 警告不挡 0）。
#[test]
fn d131_check_flag() {
    let good = "build/vm-sandbox/d131_check_ok.tsnow";
    std::fs::create_dir_all("build/vm-sandbox").unwrap();
    std::fs::write(good, "文本：1\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--check", good])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "合法程序应过 --check");
    assert!(out.stdout.is_empty(), "--check 不执行（无 stdout）");

    let bad = "build/vm-sandbox/d131_check_bad.tsnow";
    std::fs::write(bad, "名 x = (\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--check", bad])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "语法错应挡 --check");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("语法错误"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// D135 LSP 最小面：stdio JSON-RPC 全生命周期围栏（真子进程管道对拍——
/// 规范三态机逐钉：initialize 能力面／诊断推送与清屏／未知请求 -32601／
/// 预初始化请求 -32002／shutdown→exit 0、无 shutdown exit→1）。
#[test]
fn d135_lsp_minimal() {
    // —— 帧读写（测试端）——
    fn frame(body: &str) -> Vec<u8> {
        let mut w = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        w.extend_from_slice(body.as_bytes());
        w
    }
    fn read_frame(r: &mut dyn std::io::Read) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head);
        let len: usize = head_s
            .split("
")
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    // —— 全生命周期 ——
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp = child.stdin.take().unwrap();
    let mut out = child.stdout.take().unwrap();
    // D216：编码协商——客户端声明 utf-8 才得 utf-8（缺省＝规范强制 utf-16）
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-8","utf-16"]}}}}"#,
    ))
    .unwrap();
    eprintln!("FENCE: waiting first frame");
    let init = read_frame(&mut out);
    let ib = &init;
    assert!(ib.contains(r#""positionEncoding":"utf-8""#), "{}", ib);
    assert!(ib.contains(r#""change":2"#), "{}", ib); // D225：增量同步
    assert!(ib.contains(r#""name":"tansnow""#), "{}", ib);

    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#))
        .unwrap();

    // didOpen 病源 → 诊断 severity 1＋稳定码（D107 slug）＋整行区间
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///梦.tsnow","languageId":"tansnow","version":1,"text":"文本：1 +"}}}"#,
    ))
    .unwrap();
    let d1 = read_frame(&mut out);
    assert!(d1.contains(r#""method":"textDocument/publishDiagnostics""#), "{}", d1);
    assert!(d1.contains(r#""version":1"#), "{}", d1);
    assert!(d1.contains(r#""severity":1"#), "{}", d1);
    assert!(d1.contains(r#""code":"syntax-error""#), "{}", d1);
    assert!(d1.contains("表达式不完整"), "{}", d1);
    assert!(d1.contains(r#""character":0"#), "{}", d1);

    // didChange 全量好源 → 诊断清空（version 回显）
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///梦.tsnow","version":7},"contentChanges":[{"text":"文本：【好】"}]}}"#,
    ))
    .unwrap();
    let d2 = read_frame(&mut out);
    assert!(d2.contains(r#""version":7"#), "{}", d2);
    assert!(d2.contains(r#""diagnostics":[]"#), "{}", d2);

    // 未知请求 → -32601
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":9,"method":"foo/bar","params":{}}"#,
    ))
    .unwrap();
    let e1 = read_frame(&mut out);
    assert!(e1.contains(r#""code":-32601"#), "{}", e1);

    // shutdown → null；exit → 0
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","id":2,"method":"shutdown"}"#))
        .unwrap();
    let sh = read_frame(&mut out);
    assert!(sh.contains(r#""result":null"#), "{}", sh);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(0), "先 shutdown 后 exit 应 0");

    // —— 预初始化请求 -32002；无 shutdown exit → 1 ——
    let mut child2 = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp2 = child2.stdin.take().unwrap();
    let mut out2 = child2.stdout.take().unwrap();
    inp2.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":5,"method":"shutdown"}"#,
    ))
    .unwrap();
    let e2 = read_frame(&mut out2);
    assert!(e2.contains(r#""code":-32002"#), "{}", e2);
    inp2.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    let st2 = child2.wait().unwrap();
    assert_eq!(st2.code(), Some(1), "未 shutdown 的 exit 应 1");
}

/// D137 --doc：文档抽取＋例检（doctest）——godoc「注释即文档」单源＋
/// Go testable examples「Output 期望→真跑比 stdout」双精华。围栏：
/// 全库好例（库/ 目录逐件——D216 起自动入册）／坏例失配（exit 1＋输出不符）／
/// 示例语法败（exit 1＋语法失败）／无文档文件（exit 0＋无文档注释）。
/// 库示例导入形围栏（本次修订立）：`库/*.tsnow` 的**注释示例**不得用裸名或相对形
/// （`【X.tsnow】`／`【./X.tsnow】`）——示例面向「用户的文件」，而用户文件的同目录环
/// 不含 `库/` ⇒ 复制即报「找不到库」。正确形＝`【库/X.tsnow】`（手册 §库搜索路径；
/// 经 TANSNOW_LIB/默认环命中——`d137_doc_doctests` 已改为带声明环运行，故修正形仍
/// 可机器验）。
/// **只判注释行**：库内部的真实导入（如 `域名.tsnow` 导入 `编码.tsnow`）用裸名是
/// **正确**的——被导入文件自身就在 `库/` 内，同目录环命中；测试夹具平铺复制库时
/// 亦依赖此形（tests/common/{grapheme,idna}.rs）。二者语境不同，不可一刀切。
#[test]
fn lib_example_import_form() {
    let mut bad: Vec<String> = vec![];
    for e in std::fs::read_dir("库").expect("库/ 在册") {
        let p = e.unwrap().path();
        if !p.extension().is_some_and(|x| x == "tsnow") {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&p).unwrap();
        for (i, l) in text.lines().enumerate() {
            if !l.trim_start().starts_with("注释：") {
                continue; // 真实代码行——内部导入裸名合法（见上注）
            }
            let Some(at) = l.find("= 【") else { continue };
            let rest = &l[at + "= 【".len()..];
            let Some(end) = rest.find('】') else { continue };
            let path = &rest[..end];
            if path.ends_with(".tsnow") && !path.starts_with("库/") {
                bad.push(format!("{}:{}「{}」", name, i + 1, path));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "库示例用了非「库/」导入形（用户语境不可解析——用户文件同目录环不含 库/）：{:?}",
        bad
    );
}

/// D137 文档例检（godoc 式：库/ 全量例块逐件实跑）。
#[test]
fn d137_doc_doctests() {
    // —— 全量好例：库/ 目录逐件（D216 由手列改全覆——D210 沉淀⑤的制度化：
    // 「新库入库忘登记」这一类从此不可能，件数与 doc_count_anchor 同源）——
    let mut libs: Vec<String> = std::fs::read_dir("库")
        .expect("库/ 在册")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "tsnow"))
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .collect();
    libs.sort();
    assert_eq!(libs.len(), 43, "库件数锚——新库须同批进本围栏（自动入册）");
    // 例检须在**用户真实语境**下跑：TANSNOW_LIB＝仓库根（绝对项，D199）——
    // 否则例块里的裸名靠「同目录环」自引用通过（例文件自身就在 库/ 内），而用户
    // 在项目目录导入时同目录环不含 库/ ⇒ 闸绿而示例不可用（本围栏曾因此放过
    // 十个裸名示例）。库/ 前缀形在两语境皆可解析，故本改动不误伤正确示例。
    let root = env!("CARGO_MANIFEST_DIR");
    for f in &libs {
        let path = format!("库/{}", f);
        let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(["--doc", &path])
            .env("TANSNOW_LIB", root)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{} 例检应全过", path);
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(so.contains("例 "), "{} 缺例记", path);
        assert!(so.contains("通过"), "{} 缺通过记", path);
    }
    // 宿名关联（godoc 法：头块 → 紧随顶层声明）——抽样七库钉名（全量面已由上行覆盖）
    for (f, host) in [("JSON", "编"), ("CSV", "编"), ("进制", "编"), ("正则", "试"), ("参数", "新"), ("格式化", "格式化"), ("HTML", "义")] {
        let path = format!("库/{}.tsnow", f);
        let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .args(["--doc", &path])
            .output()
            .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(so.contains(&format!("（{}）", host)), "{} 缺宿名 {}", path, host);
    }

    // —— 坏例：期望失配 → exit 1＋stderr 输出不符（期望/实际并陈）——
    std::fs::create_dir_all("build/vm-sandbox/d137").unwrap();
    let bad = "build/vm-sandbox/d137/失配.tsnow";
    std::fs::write(bad, "注释：例：
注释：文本：1 + 1
注释：出：
注释：3
").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--doc", bad])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "失配例应挡 --doc");
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(se.contains("输出不符"), "{}", se);
    assert!(se.contains("期望：3"), "{}", se);
    assert!(se.contains("实际：2"), "{}", se);

    // —— 坏例：示例语法败 → exit 1＋stderr 语法失败 ——
    let sick = "build/vm-sandbox/d137/病例.tsnow";
    std::fs::write(sick, "注释：例：
注释：文本：1 +
注释：出：
注释：2
").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--doc", sick])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "语法败例应挡 --doc");
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(se.contains("语法失败"), "{}", se);

    // —— 无文档文件 → exit 0＋无文档注释 ——
    let bare = "build/vm-sandbox/d137/素.tsnow";
    std::fs::write(bare, "文本：1
").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--doc", bare])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "无文档应过");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("无文档注释"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// D138 LSP 进阶：库相对解析（引用树诊断推送/清除）＋悬停（内置/模块/
/// 用户函数带 D137 文档）＋跳转定义（库绑定→引用文件；函数→声明行）
/// ＋每请求防护。真子进程管道对拍——URI file:/// 形（盘符不编码）。
#[test]
fn d138_lsp_advanced() {
    fn frame(body: &str) -> Vec<u8> {
        let mut w = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        w.extend_from_slice(body.as_bytes());
        w
    }
    fn read_frame(r: &mut dyn std::io::Read) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head);
        let len: usize = head_s
            .split("\r\n")
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }
    use std::io::Write as _;
    use std::process::Stdio;
    let d = "build/vm-sandbox/d138";
    std::fs::create_dir_all(d).unwrap();
    let bad_lib = "名 x = (
";
    let good_lib = "注释：造一个空集。
函数 造() {
  结果 {}
}
";
    let main = "库 工具 = 【liba.tsnow】
文本：长度([1])
文本：length([])
文本：工具.造()
";
    std::fs::write(format!("{}/liba.tsnow", d), bad_lib).unwrap();

    let base = std::env::current_dir().unwrap().to_string_lossy().replace("\\", "/");
    let uri = |rel: &str| format!("file:///{}/{}", base.trim_start_matches('/'), rel);
    let main_uri = uri(&format!("{}/main.tsnow", d));
    let lib_uri = uri(&format!("{}/liba.tsnow", d));

    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp = child.stdin.take().unwrap();
    let mut out = child.stdout.take().unwrap();
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}}"#,
    ))
    .unwrap();
    let _ = read_frame(&mut out);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#))
        .unwrap();

    // —— 库相对解析：开主文档 → 主诊断＋坏库诊断（severity 1＋语法）——
    let open_main = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","version":1,"text":{}}}}}}}"#,
        main_uri,
        json_str(main)
    );
    inp.write_all(&frame(&open_main)).unwrap();
    let p1 = read_frame(&mut out);
    assert!(p1.contains("main.tsnow"), "{}", p1);
    // D096 词法期内联：坏库错误继承于主文档（U06 行号＝库内行）——非空正确
    assert!(p1.contains(r#""severity":1"#), "内联继承诊断: {}", p1);
    let p2 = read_frame(&mut out);
    assert!(p2.contains("liba.tsnow"), "第二推应是库: {}", p2);
    assert!(p2.contains(r#""severity":1"#), "{}", p2);
    assert!(p2.contains(r#""code":"syntax-error""#), "{}", p2);

    // —— 编辑器打开修好的库 → 库诊断清空（缓冲优先于磁盘）——
    let open_lib = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","version":2,"text":{}}}}}}}"#,
        lib_uri,
        json_str(good_lib)
    );
    inp.write_all(&frame(&open_lib)).unwrap();
    let p3 = read_frame(&mut out);
    assert!(p3.contains("liba.tsnow"), "{}", p3);
    assert!(p3.contains(r#""diagnostics":[]"#), "{}", p3);

    // —— 悬停·用户函数（带 D137 文档块）——
    // liba.tsnow 行1（0基）"函数 造() {"：造 起于字节 9
    let hq = |pid: u32, u: &str, l: usize, c: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":{},"character":{}}}}}}}"#,
            pid, u, l, c
        )
    };
    inp.write_all(&frame(&hq(10, &lib_uri, 1, 9))).unwrap();
    let h1 = read_frame(&mut out);
    assert!(h1.contains("造一个空集。"), "{}", h1);
    assert!(h1.contains("函数 造() {"), "{}", h1);

    // —— 悬停·内置（中英双形）——
    inp.write_all(&frame(&hq(11, &main_uri, 1, 9))).unwrap(); // 长度
    let h2 = read_frame(&mut out);
    assert!(h2.contains("内置函数：**长度**"), "{}", h2);
    inp.write_all(&frame(&hq(12, &main_uri, 2, 12))).unwrap(); // length
    let h3 = read_frame(&mut out);
    assert!(h3.contains("内置函数：**长度**／length"), "{}", h3);

    // —— 悬停·库绑定＋跳转→引用文件——
    inp.write_all(&frame(&hq(13, &main_uri, 0, 4))).unwrap(); // 工具
    let h4 = read_frame(&mut out);
    assert!(h4.contains("模块 **工具**"), "{}", h4);
    let dq = |pid: u32, u: &str, l: usize, c: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":{},"character":{}}}}}}}"#,
            pid, u, l, c
        )
    };
    inp.write_all(&frame(&dq(14, &main_uri, 0, 4))).unwrap();
    let df1 = read_frame(&mut out);
    assert!(df1.contains("liba.tsnow"), "{}", df1);

    // —— 跳转·用户函数：didChange 追加调用行（0 基 4）→ 跳声明行（0 基 1）——
    let lib_v3 = format!("{}文本：造()\n", good_lib);
    let chg = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":3}},"contentChanges":[{{"text":{}}}]}}}}"#,
        lib_uri,
        json_str(&lib_v3)
    );
    inp.write_all(&frame(&chg)).unwrap();
    let _ = read_frame(&mut out); // didChange 推送（库自身诊断）
    let defq = format!(
        r#"{{"jsonrpc":"2.0","id":16,"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":4,"character":9}}}}}}"#,
        lib_uri
    );
    inp.write_all(&frame(&defq)).unwrap();
    let df2 = read_frame(&mut out);
    assert!(df2.contains(r#""line":1"#), "应跳至函数声明行: {}", df2);
    assert!(df2.contains("liba.tsnow"), "{}", df2);

    // —— 关停 ——
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","id":99,"method":"shutdown"}"#))
        .unwrap();
    let _ = read_frame(&mut out);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(0));
}

/// D139 容忍解析：--check 一次报尽（不同行上限 10——Go 同判）＋
/// --lsp publish 多条诊断。真子进程对拍。
#[test]
fn d139_check_multi() {
    fn frame(body: &str) -> Vec<u8> {
        let mut w = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        w.extend_from_slice(body.as_bytes());
        w
    }
    fn read_frame(r: &mut dyn std::io::Read) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head);
        let len: usize = head_s
            .split("\r\n")
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }
    use std::io::Write as _;
    std::fs::create_dir_all("build/vm-sandbox/d139").unwrap();
    // 三错快败句型（( 会跨行吞——不选）：名 后非名 / 条件赋值 / 名 后非名
    let bad = "build/vm-sandbox/d139/三错.tsnow";
    std::fs::write(bad, "文本：1
名 1 = 2
如果 y = 5 { }
名 2 名 3
文本：ok
").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--check", bad])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "有错应 exit 1");
    let se = String::from_utf8_lossy(&out.stderr);
    let n = se.matches("语法错误：").count();
    assert_eq!(n, 3, "应一次报尽三错（得 {}）:
{}", n, se);
    assert!(se.contains("（第 2 行）"), "{}", se);
    assert!(se.contains("（第 3 行）"), "{}", se);
    assert!(se.contains("（第 4 行）"), "{}", se);
    assert!(se.contains("名 后需要变量名"), "{}", se);
    assert!(se.contains("表达式中不能赋值"), "{}", se);
    // 好文件照旧 exit 0
    let good = "build/vm-sandbox/d139/净.tsnow";
    std::fs::write(good, "文本：1
").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--check", good])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // —— lsp：一次 publish 三条 ——
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp = child.stdin.take().unwrap();
    let mut outp = child.stdout.take().unwrap();
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}}"#,
    ))
    .unwrap();
    let _ = read_frame(&mut outp);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#))
        .unwrap();
    let text = "文本：1
名 1 = 2
如果 y = 5 { }
名 2 名 3
";
    let open = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///三错.tsnow","version":1,"text":{}}}}}}}"#,
        json_str(text)
    );
    inp.write_all(&frame(&open)).unwrap();
    let p1 = read_frame(&mut outp);
    let n = p1.matches(r#""severity":1"#).count();
    assert_eq!(n, 3, "publish 应含三条诊断:
{}", p1);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","id":9,"method":"shutdown"}"#))
        .unwrap();
    let _ = read_frame(&mut outp);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

/// D140 词法容忍：--check 一次报尽词法错＋解析错（删行重扫——词法器
/// 内部零改动）；lsp publish 多段多条。
#[test]
fn d140_lex_tolerant() {
    fn frame(body: &str) -> Vec<u8> {
        let mut w = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        w.extend_from_slice(body.as_bytes());
        w
    }
    fn read_frame(r: &mut dyn std::io::Read) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head);
        let len: usize = head_s
            .split("\r\n")
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }
    use std::io::Write as _;
    use std::process::Stdio;
    std::fs::create_dir_all("build/vm-sandbox/d140").unwrap();
    let bad = "build/vm-sandbox/d140/两错一析.tsnow";
    std::fs::write(
        bad,
        "文本：【好】\n文本：【\\d】\n名 @ = 1\n名 1 = 2\n文本：ok\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .args(["--check", bad])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(se.contains("词法错误：未知转义"), "{}", se);
    assert!(se.contains("词法错误：未知的符号 @"), "{}", se);
    assert!(se.contains("语法错误：名 后需要变量名"), "{}", se);
    assert_eq!(se.matches("错误：").count(), 3, "{}", se);

    // —— lsp：词法 2＋解析 1 一次 publish ——
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp = child.stdin.take().unwrap();
    let mut outp = child.stdout.take().unwrap();
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}}"#,
    ))
    .unwrap();
    let _ = read_frame(&mut outp);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#))
        .unwrap();
    let open = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///两错一析.tsnow","version":1,"text":{}}}}}}}"#,
        json_str("文本：【好】\n文本：【\\d】\n名 @ = 1\n名 1 = 2\n"),
    );
    inp.write_all(&frame(&open)).unwrap();
    let p1 = read_frame(&mut outp);
    let n = p1.matches(r#""severity":1"#).count();
    assert_eq!(n, 3, "publish 应含三条:
{}", p1);
    assert!(p1.contains("未知转义"), "{}", p1);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","id":9,"method":"shutdown"}"#))
        .unwrap();
    let _ = read_frame(&mut outp);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

/// D142 LSP 补全：四源（内置双语 kind14/函数 kind3 带文档/变量 kind6/
/// 模块 kind9）＋点上下文（库绑定成员）＋词前缀过滤。真子进程对拍。
#[test]
fn d142_lsp_completion() {
    fn frame(body: &str) -> Vec<u8> {
        let mut w = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        w.extend_from_slice(body.as_bytes());
        w
    }
    fn read_frame(r: &mut dyn std::io::Read) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head);
        let len: usize = head_s
            .split("\r\n")
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }
    use std::io::Write as _;
    use std::process::Stdio;
    std::fs::create_dir_all("build/vm-sandbox/d142-retire").unwrap();
    std::fs::write(
        "build/vm-sandbox/d142-retire/liba.tsnow",
        "注释：造一个空集。
函数 造() {
  结果 {}
}
",
    )
    .unwrap();
    let base = std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let uri = format!(
        "file:///{}/build/vm-sandbox/d142-retire/main.tsnow",
        base.trim_start_matches('/')
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp = child.stdin.take().unwrap();
    let mut out = child.stdout.take().unwrap();
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}}"#,
    ))
    .unwrap();
    let _ = read_frame(&mut out);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#))
        .unwrap();
    let text = "库 工具 = 【liba.tsnow】
名 计数 = 1
注释：两数相加。
函数 加法(a, b) {
  结果 a + b
}

文本：加法(计数, 计数)
文本：工具.造()
";
    let open = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","version":1,"text":{}}}}}}}"#,
        uri,
        json_str(text)
    );
    inp.write_all(&frame(&open)).unwrap();
    let _ = read_frame(&mut out); // publish 主文档
    let _ = read_frame(&mut out); // publish 引用树（D138——liba.tsnow）
    let cq = |pid: u32, l: usize, c: usize| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"textDocument/completion","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":{},"character":{}}}}}}}"#,
            pid, uri, l, c
        )
    };
    // 前缀 加 → 函数项（kind 3＋文档）
    inp.write_all(&frame(&cq(2, 7, 12))).unwrap();
    let r1 = read_frame(&mut out);
    assert!(r1.contains(r#""label":"加法""#), "{}", r1);
    assert!(r1.contains(r#""kind":3"#), "{}", r1);
    assert!(r1.contains("两数相加。"), "{}", r1);
    assert!(r1.contains(r#""isIncomplete":false"#), "{}", r1);
    // 前缀 长 → 内置双语（kind 14＋detail length）
    inp.write_all(&frame(&cq(3, 7, 0))).unwrap();
    let r2 = read_frame(&mut out);
    assert!(r2.contains(r#""label":"长度""#) && r2.contains(r#""kind":14"#), "{}", r2);
    assert!(r2.contains(r#""label":"length""#), "{}", r2);
    // 空前缀 → 全量（模块 kind 9＋变量 kind 6）
    inp.write_all(&frame(&cq(4, 6, 0))).unwrap();
    let r3 = read_frame(&mut out);
    assert!(r3.contains(r#""label":"工具""#) && r3.contains(r#""kind":9"#), "{}", r3);
    assert!(r3.contains(r#""label":"计数""#) && r3.contains(r#""kind":6"#), "{}", r3);
    // 点上下文 → 库成员（造）
    inp.write_all(&frame(&cq(5, 8, 16))).unwrap();
    let r4 = read_frame(&mut out);
    assert!(r4.contains(r#""label":"造""#) && r4.contains(r#""kind":3"#), "{}", r4);
    assert!(r4.contains("造一个空集。"), "{}", r4);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","id":9,"method":"shutdown"}"#))
        .unwrap();
    let _ = read_frame(&mut out);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

/// 围栏用 JSON 串字面（转义形——Bash 层会吞真控制字节）
fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// D144 语义高亮：semanticTokensProvider 能力声明＋semanticTokens/full
/// 差分编码（5 整数组——同线相对/异线绝对）＋图例 7 类。真子进程对拍：
/// 解码 data 数组重建绝对坐标，逐 token 断言类型与 utf-8 长度。
#[test]
fn d144_semantic_tokens() {
    fn frame(body: &str) -> Vec<u8> {
        let mut w = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        w.extend_from_slice(body.as_bytes());
        w
    }
    fn read_frame(r: &mut dyn std::io::Read) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_s = String::from_utf8_lossy(&head);
        let len: usize = head_s
            .split("\r\n")
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }
    use std::io::Write as _;
    use std::process::Stdio;
    std::fs::create_dir_all("build/vm-sandbox/d144").unwrap();
    let base = std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let uri = format!(
        "file:///{}/build/vm-sandbox/d144/main.tsnow",
        base.trim_start_matches('/')
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inp = child.stdin.take().unwrap();
    let mut out = child.stdout.take().unwrap();
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}}"#,
    ))
    .unwrap();
    let init = read_frame(&mut out);
    assert!(init.contains("semanticTokensProvider"), "{}", init);
    assert!(init.contains("\"tokenTypes\":[\"comment\""), "{}", init);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#))
        .unwrap();
    let text = concat!(
        "注释：说明\n",
        "名 计数 = 1\n",
        "文本：长度([计数, 2.5])\n",
        "名 s = 【好】\n",
    );
    let open = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","version":1,"text":{}}}}}}}"#,
        uri,
        json_str(text)
    );
    inp.write_all(&frame(&open)).unwrap();
    let _ = read_frame(&mut out); // publish 主文档（无 库 引用——单条）
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"file:///x.tsnow"}}}"#,
    ))
    .unwrap();
    let _ = read_frame(&mut out); // id=2 应答（未知 URI → 空 data—— smoke）
    inp.write_all(&frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"{}"}}}"#.replace("{}", &uri).as_str(),
    ))
    .unwrap();
    let r = read_frame(&mut out);
    assert!(r.contains(r#""id":3"#), "{}", r);
    assert!(r.contains(r#""data":"#), "{}", r);
    // 解码 data：提取数组
    let i0 = r.find("\"data\":[").unwrap() + 8;
    let i1 = r[i0..].find(']').unwrap() + i0;
    let nums: Vec<u64> = r[i0..i1]
        .split(',')
        .filter(|x| !x.trim().is_empty())
        .map(|x| x.trim().parse().unwrap())
        .collect();
    assert_eq!(nums.len() % 5, 0, "{}", r);
    // 重建绝对 (line, col, len, type)
    let mut toks: Vec<(usize, usize, usize, usize)> = vec![];
    let mut pl = 0usize;
    let mut pc = 0usize;
    for g in nums.chunks(5) {
        let (dl, dc) = (g[0] as usize, g[1] as usize);
        let line = if toks.is_empty() { dl } else { pl + dl };
        let col = if toks.is_empty() || dl != 0 {
            dc
        } else {
            pc + dc
        };
        toks.push((line, col, g[2] as usize, g[3] as usize));
        pl = line;
        pc = col;
    }
    // 逐钉：行 0 注释整行（type 0）
    assert_eq!(toks[0], (0, 0, 15, 0), "注释：说明 15 字节");
    // 行 1：名 kw(3,0,len3) 计数 var(5) =(6) 1 num(2)
    let l1: Vec<&(usize, usize, usize, usize)> =
        toks.iter().filter(|t| t.0 == 1).collect();
    assert_eq!(l1.len(), 4, "{:?}", toks);
    assert_eq!((l1[0].1, l1[0].2, l1[0].3), (0, 3, 3));
    assert_eq!(l1[0].3, 3, "名 keyword");
    assert_eq!((l1[1].1, l1[1].2, l1[1].3), (4, 6, 5), "计数 variable");
    assert_eq!((l1[2].1, l1[2].2, l1[2].3), (11, 1, 6), "= operator");
    assert_eq!((l1[3].1, l1[3].2, l1[3].3), (13, 1, 2), "1 number");
    // 行 2：长度 function（utf-8 6 字节）
    let l2: Vec<&(usize, usize, usize, usize)> =
        toks.iter().filter(|t| t.0 == 2).collect();
    assert!(l2.iter().any(|t| t.3 == 4 && t.1 == 9 && t.2 == 6), "{:?}", l2);
    assert!(l2.iter().any(|t| t.3 == 2 && t.2 == 3), "2.5");
    // 行 3：字符串整体（type 1）
    let l3: Vec<&(usize, usize, usize, usize)> =
        toks.iter().filter(|t| t.0 == 3).collect();
    assert!(l3.iter().any(|t| t.3 == 1), "{:?}", l3);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","id":9,"method":"shutdown"}"#))
        .unwrap();
    let _ = read_frame(&mut out);
    inp.write_all(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

/// D186：缺省式内闭包捕获后参——配方真跑（自举链）。甲案词法闭合后，
/// 立即调用形与晚绑定形都应得定义域 99；同程序含 D182 原两案与回归面。
#[test]
fn retire_default_capture_recipe() {
    if !wsl_ok() {
        return;
    }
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
               尝试 { 文本：自() } 接住 (e) { 文本：e }";
    let want = "99\n99\n99\n未定义的变量：c\n2\n1\n未定义的变量：a";
    let path = wsldir().join("d186_捕获.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("d186", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "构建.sh 程序模式退出码：{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"), "种子哈希对账未跑：{}", txt);
    assert_eq!(body_of(&txt), format!("{}\n", want), "配方真跑输出");
    assert!(err.is_empty(), "配方 stderr：{:?}", err);
}

/// D190：编译期诊断四路一致——镜像解析器/词法器 ELF 直跑 common::diag_corpus，
/// 与宿主（lex/parse 库面）归一化对拍：**类别＋核心文＋行号**三项逐例相等。
/// 镜像的文件名前缀与自身实现行号（D064 固有）在归一化时剥除；宿主行号 1 起，
/// EOF 落末行（「第 0 行」家族清零）。直跑 ELF 而非整链配方：省 17 次构链。
#[test]
fn retire_d190_diag_parity() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir().join("d190");
    std::fs::create_dir_all(&dir).unwrap();
    for n in ["词法器.elf", "解析器.elf"] {
        copy_retry(&PathBuf::from("自举/elf").join(n), &dir.join(n));
    }
    for n in ["表源.tsnow", "错误文.tsnow"] {
        copy_retry(&PathBuf::from("自举").join(n), &dir.join(n));
    }
    let corpus = common::diag_corpus();
    for (id, src) in &corpus {
        std::fs::write(dir.join(format!("{}.tsnow", id)), src).unwrap();
    }
    let script = "cd \"$(dirname \"$0\")\" || exit 1\n\
for f in *.tsnow; do\n\
  id=${f%.tsnow}\n\
  ./词法器.elf \"$f\" . > tok.txt 2>lex.err\n\
  if grep -q 词法错误 lex.err; then\n\
    msg=$(grep 词法错误 lex.err | head -1)\n\
  else\n\
    ./解析器.elf tok.txt > ast.txt 2>par.err\n\
    msg=$(grep 语法错误 par.err | head -1)\n\
  fi\n\
  printf '%s\\t%s\\n' \"$id\" \"$msg\"\n\
done\n";
    std::fs::write(dir.join("parity.sh"), script).unwrap();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            &format!("{}/parity.sh", mnt),
        ])
        .output()
        .expect("wsl 调用失败");
    let out = String::from_utf8_lossy(&o.stdout);
    let mut seen = std::collections::HashMap::new();
    for line in out.lines() {
        if let Some((id, msg)) = line.split_once('\t') {
            seen.insert(id.to_string(), msg.trim().to_string());
        }
    }

    // 宿主归一：`类别：核心（第 N 行）`
    fn host_diag(src: &str) -> Option<(String, String, usize)> {
        let d = match tansnow::lexer::lex(src) {
            Err(d) => d,
            Ok(l) => match tansnow::parser::parse(&l.toks, &l.lines, &l.cols) {
                Err(d) => d,
                Ok(_) => return None,
            },
        };
        let s = d.to_string();
        let (kind, rest) = s.split_once('：')?;
        let i = rest.rfind("（第 ")?;
        let line: usize = rest[i + "（第 ".len()..]
            .trim_end_matches('）')
            .trim_end_matches(" 行")
            .parse()
            .ok()?;
        Some((kind.to_string(), rest[..i].to_string(), line))
    }
    // 镜像归一：`类别（文件 第 N 行）：核心（第 M 行）`——剥前缀与自身行号
    fn mirror_diag(s: &str) -> Option<(String, String, usize)> {
        let l = s.find(" 第 ")?;
        let le = s[l + " 第 ".len()..].find('行')? + l + " 第 ".len();
        let line: usize = s[l + " 第 ".len()..le].trim().parse().ok()?;
        let kind = s[..s.find('（').unwrap_or(l)].to_string();
        let rest = &s[s.find("）：")? + "）：".len()..];
        // D203：caret 块入列后 die 尾缀（第 N 行）独占一行——头行尾缀从必填改可选
        let core = match rest.rfind("（第 ") {
            Some(i) => rest[..i].trim_end().to_string(),
            None => rest.trim_end().to_string(),
        };
        Some((kind, core, line))
    }

    for (id, src) in &corpus {
        let h = host_diag(src).unwrap_or_else(|| panic!("{} 宿主应有诊断", id));
        let raw = seen
            .get(*id)
            .unwrap_or_else(|| panic!("{} 镜像无输出；stderr={}", id, String::from_utf8_lossy(&o.stderr)));
        let m = mirror_diag(raw).unwrap_or_else(|| panic!("{} 镜像诊断不可解析：{}", id, raw));
        assert_eq!(h, m, "{}：宿主 vs 镜像（类别/核心/行号）", id);
    }
}

/// D196 运行（第 67 对）配方哨（D176 房规「新内置入表当批＝配方端到端」）：
/// 自举链（种子编译器＋镜像 cgen）编译并真跑 `运行`。语料**不与宿主 VM 对拍**
/// ——`/bin/busybox` 在 Windows 宿主不存在、`cmd.exe` 在 WSL 不存在，两侧可执行
/// 面不可共用；宿主面由 tiku d196_run_host 裁决，真机裸 ELF 面由 phase4_real
/// d196_run 裁决，本哨只证「种子链产出的 ELF 里 fork/execve/pipe 臂成立」。
#[test]
fn retire_d196_run_recipe() {
    if !wsl_ok() {
        return;
    }
    let src = concat!(
        "名 r = 运行(【/bin/busybox】, [【echo】, 【配方】])\n",
        "文本：r【0】\n",
        "文本：r【1】\n",
        "文本：长度(r) == 2\n",
        "尝试 { 运行(【/bin/绝不存在_昙雪】, []) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【sh】, [【-c】, 【echo 不应出现】]) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf '\\\\377'】]) } 接住 (e, 码) { 文本：码 }\n",
        "名 s = 运行(【/bin/busybox】, [【sh】, 【-c】, 【kill -TERM $$】])\n",
        "文本：s【0】 < 0\n",
    );
    let path = wsldir().join("d196运行.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe(
        "d196",
        &format!("程序 '{}'", mnt),
        Some("/tmp/d196-share"),
        true,
    );
    assert_eq!(code, 0, "D196 配方构建退出码：{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"), "种子哈希对账未跑：{}", txt);
    assert!(txt.contains("编译完成"), "缺编译完成行：{}", txt);
    let body = txt.split("真跑：\n").nth(1).unwrap_or("");
    let body = body.split("EXIT:").next().unwrap_or("");
    // 子输出自带尾换行，文本： 再补一行 → 「配方」后有空行
    let want = "0\n配方\n\ntrue\n运行失败\n运行失败\n非UTF8\ntrue\n";
    assert_eq!(body, want, "配方真跑 != 期望：{:?}", body);
}

/// D197：跑任意驱动脚本（tag 分名；驱动 UTF-8 落盘后经 busybox sh 执行）。
/// 驱动自身以 `echo EXIT:0` 收尾；中途失败则无 EXIT 行 → 返回 -1。
fn run_sh(tag: &str, body: &str) -> (String, String, i32) {
    let dir = wsldir();
    let p = dir.join(format!("driver_{}.sh", tag));
    std::fs::write(&p, body).unwrap();
    let mnt = win_to_wsl(&p.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &format!("sh {}", mnt),
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout).to_string();
    let code = txt
        .lines()
        .filter_map(|l| l.strip_prefix("EXIT:"))
        .next_back()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    (txt, String::from_utf8_lossy(&o.stderr).to_string(), code)
}

/// 2026-12-27 数值语义精确化换种批顺带：验证入口在 WSL 跑道（调 Windows cargo）上的**环境跨界闸**。
///
/// 病：WSL→Windows interop 子进程缺省不继承 Linux 环境变量（只认 WSLENV 清单——D329 教训），
/// 而 `自举/验证.sh` 按套件导出的 `TANSNOW_LIB`／`TANSNOW_REQUIRE_REAL=1` 此前不桥接：文档称
/// 「正规跑道」的 WSL 跑法里，Windows 侧测试进程看不到二者——依赖声明环的夹具报「找不到库」
/// （tiku 两红实测），真机闸按「缺席即跳过」静默放行（假绿面）。修：入口在 cargo 为 Windows 形
/// （`/mnt/*`｜`*.exe`）时把二者以 **`/w` 旗标（仅 WSL→Windows 方向）**并入 WSLENV。
///
/// 闸法：桩 cargo（busybox sh 脚本，落 `build/vprobe/`——`command -v` 得 `/mnt/*` 形以触发桥接）
/// 真跑 `验证.sh 换种`：桩内经 interop 起 `cmd.exe` 回显它**实际看到**的两个变量（正向），再由
/// 该 Windows 侧经 `wsl.exe` 进发行版回显发行版看到的同两变量（反向——即测试进程跑构建配方的
/// 通路），并按入口的对账口径逐名回「test <名> ... ok」。断言：入口退出 0；正向 `REQ=[1]
/// LIB=[<仓根，宿主形>]`；反向 `BACK=[] REALB=[]`。证红（2026-12-27）：对修前入口正向回显未定义形
/// `REQ=[%TANSNOW_REQUIRE_REAL%] LIB=[%TANSNOW_LIB%]`；对首版无旗标桥接反向回显 `BACK=[E:/…]
/// REALB=[1]`——Windows 形值倒灌回发行版，构建配方的种子词法器按「:」拆声明环，报
/// 「库搜索路径必须是绝对路径（TANSNOW_LIB）：E」（phase5_retire 9 红、retire 三闸与换种闸全红实测）。
#[test]
fn verify_runner_env_crosses_wsl_interop() {
    if !wsl_ok() {
        return;
    }
    let repo_w = std::env::current_dir()
        .unwrap()
        .to_str()
        .unwrap()
        .replace('\\', "/");
    let repo = win_to_wsl(&repo_w);
    let stub = std::env::current_dir()
        .unwrap()
        .join("build")
        .join("vprobe")
        .join("cargo.exe");
    std::fs::create_dir_all(stub.parent().unwrap()).unwrap();
    let back = stub.with_file_name("back.sh");
    std::fs::write(&back, "echo \"BACK=[$TANSNOW_LIB] REALB=[$TANSNOW_REQUIRE_REAL]\"\n").unwrap();
    std::fs::write(
        &stub,
        "#!/bin/sh\n\
         # 桩 cargo：记录 interop 子进程实见的环境（正向）；再由 Windows 侧进发行版回显发行版实见（反向）；\n\
         # 按验证入口的对账口径逐名回 ok 行\n\
         out=\"${VPROBE_OUT:?}\"\n\
         /mnt/c/Windows/System32/cmd.exe /c \"echo REQ=[%TANSNOW_REQUIRE_REAL%] LIB=[%TANSNOW_LIB%]\" >> \"$out\" 2>&1\n\
         /mnt/c/Windows/System32/cmd.exe /c \"C:\\Windows\\System32\\wsl.exe -d ${VPROBE_DISTRO} -e /bin/busybox sh ${VPROBE_BACK}\" >> \"$out\" 2>&1\n\
         seen=0\n\
         for a in \"$@\"; do\n\
           if [ \"$a\" = \"--test-threads=1\" ]; then seen=1; continue; fi\n\
           if [ \"$seen\" = 1 ]; then echo \"test $a ... ok\"; fi\n\
         done\n\
         exit 0\n",
    )
    .unwrap();
    let back_wsl = win_to_wsl(&back.to_str().unwrap().replace('\\', "/"));
    let body = format!(
        "S='{r}/build/vprobe'\n\
         rm -f \"$S/stub.log\"\n\
         chmod +x \"$S/cargo.exe\"\n\
         VPROBE_OUT=\"$S/stub.log\"; export VPROBE_OUT\n\
         VPROBE_DISTRO='{d}'; export VPROBE_DISTRO\n\
         VPROBE_BACK='{b}'; export VPROBE_BACK\n\
         CARGO=\"$S/cargo.exe\" sh '{r}/自举/验证.sh' 换种 > \"$S/run.out\" 2>&1\n\
         echo \"RC:$?\"\n\
         tail -4 \"$S/run.out\"\n\
         echo '--- stub ---'\n\
         cat \"$S/stub.log\"\n\
         echo EXIT:0\n",
        r = repo,
        d = common::wsl_distro(),
        b = back_wsl
    );
    let (txt, err, code) = run_sh("verify_env", &body);
    assert_eq!(code, 0, "驱动脚本未跑完：{txt}{err}");
    assert!(txt.contains("RC:0"), "验证入口应通过（桩逐名回 ok）：{txt}{err}");
    assert!(txt.contains("验证通过"), "验证入口缺通过行：{txt}{err}");
    let want = format!("REQ=[1] LIB=[{repo_w}]");
    assert!(
        txt.contains(&want),
        "interop 子进程未见到入口导出的环境（应 {want}）——WSLENV 桥接失效：{txt}{err}"
    );
    assert!(
        txt.contains("BACK=[] REALB=[]"),
        "入口导出的变量倒灌回了发行版（应 BACK=[] REALB=[]）——WSLENV 条目须带 /w 旗标：{txt}{err}"
    );
}

#[test]
fn toml_table_definitions_recipe() {
    if !wsl_ok() {
        return;
    }
    let (src, want) = common::toml_table_program();
    let path = wsldir().join("toml_tables.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("toml_tables", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"));
    assert!(err.is_empty(), "{}", err);
    assert_eq!(body_of(&txt), format!("{}\n", want.join("\n")));
}

#[test]
fn audit4_bugfix_recipe() {
    if !wsl_ok() {
        return;
    }
    let (src, want) = common::audit4_program();
    let path = wsldir().join("audit4_bugfix.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("audit4_bugfix", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "{}{}", txt, err);
    assert!(txt.contains("种子对账 4/4 OK"));
    assert!(err.is_empty(), "{}", err);
    assert_eq!(body_of(&txt), format!("{}\n", want.join("\n")));
}

/// D197：编译模式——产物落盘（不自动跑）、独立可执行、.build 凭据可核验（含堆帽 heap）。
/// 取经 Go/Crystal/DMD 的 build/run 分离：`run` 不承诺留产物，`build` 必须留。
#[test]
fn retire_d197_compile_recipe() {
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         rm -rf /tmp/d197c && mkdir -p /tmp/d197c\n\
         cp '{r}/自举/构建.sh' /tmp/构建-d197c.sh\n\
         TANSNOW_REPO={r} sh /tmp/构建-d197c.sh 编译 '{r}/示例/你好.tsnow' /tmp/d197c/你好.elf\n\
         test -x /tmp/d197c/你好.elf\n\
         test -f /tmp/d197c/你好.elf.build\n\
         grep -q '^heap=' /tmp/d197c/你好.elf.build\n\
         /tmp/d197c/你好.elf > /tmp/d197c/out.txt\n\
         grep -q '你好，世界！' /tmp/d197c/out.txt\n\
         TANSNOW_REPO={r} sh /tmp/构建-d197c.sh 凭据 /tmp/d197c/你好.elf\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d197_compile", &body);
    assert_eq!(code, 0, "D197 编译配方退出码：{}{}", txt, err);
    assert!(txt.contains("编译完成"), "缺编译完成行：{}", txt);
    assert!(txt.contains("凭据核验通过"), "缺凭据核验：{}", txt);
}

/// D256：交叉模式——`构建.sh 交叉` 产 aarch64 ELF（e_machine=183／2MiB 定尺／
/// 默认 <源旁>/<名>.a64.elf／凭据记 target=aarch64／两次产形逐字节同）；
/// 白名单外指令（尝试族）显式拒译且不落产物。
/// 运行面：qemu-aarch64 在场则真机面真跑（Zig 指南同法：QEMU 便利测外架构）；
/// 缺席如实标记 QEMU_ABSENT——emu 实跑面由 phase4_a64 d257 双案背书。
#[test]
fn retire_d256_cross_recipe() {
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         rm -rf /tmp/d256c && mkdir -p /tmp/d256c\n\
         cp '{r}/自举/构建.sh' /tmp/构建-d256c.sh\n\
         cp '{r}/示例/你好.tsnow' /tmp/d256c/你好.tsnow\n\
         TANSNOW_REPO={r} sh /tmp/构建-d256c.sh 交叉 /tmp/d256c/你好.tsnow\n\
         test -x /tmp/d256c/你好.a64.elf\n\
         test -f /tmp/d256c/你好.a64.elf.build\n\
         EM=$(od -An -tu2 -j18 -N2 /tmp/d256c/你好.a64.elf | tr -d ' \\n')\n\
         test \"$EM\" = 183\n\
         test \"$(wc -c < /tmp/d256c/你好.a64.elf)\" -eq 126488\n\
         # D385：运行时自管栈（_start＋L_STK_INIT）与 64 MiB 基座入种子后交叉定尺 118,644→119,284（+640）；2026-12-18 审查修复（排序快照写回＋栈档严格整串）后 119,284→119,328（+44）；2026-12-18 审查修复（三）加 4096 B 构建尾注后 119,328→123,424；D339：118,200→118,644（+444）；D338：A64 文转数长数字精确臂入种子后交叉定尺 116,784→118,200（+1,416）；之十八：rt_big_to_str 全零肢守卫 cbnz 入种子 +4 → 123,428；之二十一：A64 运行 stdin memfd 族（标签 1456..1463／SY_RUN_ITYP／帧 256）入种子 +376 → 123,804；之二十三：A64 递归超深动态文案（L_DIE_DEEP 1464..1466／SY302..305）入种子 +356 → 124,160；数值语义精确化换种批（D393–D395，2026-12-27）：A64 `bg_powf_neg`／`bg_fmod_raw`／`bg_floordiv`／`bg_big_bitlen`／`bg_big_shl`／`bg_div_exact` 入种子 +1,656 → 125,816；D396–D397 深相等迭代机批（2026-12-29）：A64 迭代机与 `L_VALEQ` 入种子 +672 → 126,488\n\
         grep -q '^target=aarch64$' /tmp/d256c/你好.a64.elf.build\n\
         TANSNOW_REPO={r} sh /tmp/构建-d256c.sh 凭据 /tmp/d256c/你好.a64.elf > /tmp/d256c/ver.txt\n\
         grep -q 'target=aarch64' /tmp/d256c/ver.txt\n\
         cp /tmp/d256c/你好.a64.elf /tmp/d256c/first.elf\n\
         TANSNOW_REPO={r} sh /tmp/构建-d256c.sh 交叉 /tmp/d256c/你好.tsnow /tmp/d256c/second.a64.elf\n\
         cmp /tmp/d256c/first.elf /tmp/d256c/second.a64.elf\n\
         Q=\n\
         if command -v qemu-aarch64-static >/dev/null 2>&1; then Q=qemu-aarch64-static; elif command -v qemu-aarch64 >/dev/null 2>&1; then Q=qemu-aarch64; fi\n\
         if [ -n \"$Q\" ]; then\n\
           \"$Q\" /tmp/d256c/你好.a64.elf > /tmp/d256c/run.txt\n\
           grep -q '你好，世界！' /tmp/d256c/run.txt\n\
           echo QEMU_RUN\n\
         else\n\
           echo QEMU_ABSENT\n\
         fi\n\
         printf '尝试 {{ 错：【炸】 }} 接住 (e) {{ 文本：【接住：】 + e }}\n文本：【续】\n' > /tmp/d256c/try.tsnow\n\
         TANSNOW_REPO={r} sh /tmp/构建-d256c.sh 交叉 /tmp/d256c/try.tsnow /tmp/d256c/try.a64.elf > /tmp/d256c/try.out 2> /tmp/d256c/try.err\n\
         if [ -n \"$Q\" ]; then\n\
           \"$Q\" /tmp/d256c/try.a64.elf > /tmp/d256c/tryrun.txt\n\
           grep -q '接住：炸' /tmp/d256c/tryrun.txt\n\
           grep -q '续' /tmp/d256c/tryrun.txt\n\
           echo TRY_QEMU_RUN\n\
         else\n\
           echo TRY_QEMU_ABSENT\n\
         fi\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d256_cross", &body);
    assert_eq!(code, 0, "D256 交叉配方退出码：{}{}", txt, err);
    assert!(txt.contains("交叉编译完成"), "缺交叉编译完成行：{}", txt);
    assert!(
        txt.contains("QEMU_RUN") || txt.contains("QEMU_ABSENT"),
        "运行面未标记：{}",
        txt
    );
    assert!(
        txt.contains("TRY_QEMU_RUN") || txt.contains("TRY_QEMU_ABSENT"),
        "尝试运行面未标记（D257-2b 转正后＝编译＋接住真机）：{}",
        txt
    );
    if common::require_real() {
        assert!(
            txt.contains("QEMU_RUN") && txt.contains("TRY_QEMU_RUN"),
            "TANSNOW_REQUIRE_REAL=1：d256 交叉真机面缺席（QEMU_RUN／TRY_QEMU_RUN 未现）——不得缺席即绿：{}",
            txt
        );
    }
    assert!(err.is_empty(), "{}", err);
}

/// D280：自举链 A64 FuseBin 除族端到端——qemu 真机逐字裁决，防镜像/种子再次漂移。
#[test]
fn retire_d280_a64_fuse_recipe() {
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         W=/tmp/d280fuse\n\
         rm -rf \"$W\" && mkdir -p \"$W\" && cd \"$W\"\n\
         printf '名 a = 12\\n名 b = 5\\na /= b\\n文本：a\\na = 12\\na //= b\\n文本：a\\na = 12\\na %%= b\\n文本：a\\n' > fuse.tsnow\n\
         TANSNOW_REPO={r} sh {r}/自举/构建.sh 交叉 \"$W/fuse.tsnow\" \"$W/fuse.a64.elf\" >/dev/null\n\
         Q=\n\
         if command -v qemu-aarch64-static >/dev/null 2>&1; then Q=qemu-aarch64-static; elif command -v qemu-aarch64 >/dev/null 2>&1; then Q=qemu-aarch64; fi\n\
         if [ -z \"$Q\" ]; then echo QEMU_ABSENT; echo EXIT:0; exit 0; fi\n\
         \"$Q\" \"$W/fuse.a64.elf\" > run.txt\n\
         printf '2.4\\n2\\n2\\n' > expected.txt\n\
         cmp run.txt expected.txt\n\
         echo FUSE_QEMU_RUN\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d280_a64_fuse", &body);
    assert_eq!(code, 0, "D280 A64 FuseBin 配方退出码：{}{}", txt, err);
    assert!(
        txt.contains("FUSE_QEMU_RUN") || txt.contains("QEMU_ABSENT"),
        "运行面未标记：{}",
        txt
    );
    if common::require_real() {
        assert!(
            txt.contains("FUSE_QEMU_RUN"),
            "TANSNOW_REQUIRE_REAL=1：d280 A64 FuseBin qemu 真机面缺席——不得缺席即绿：{}",
            txt
        );
    }
    assert!(err.is_empty(), "{}", err);
}

/// D280：自举 x86 热环复合赋值求值序——左值未定义必须先于右值错误。
#[test]
fn retire_d280_fuse_order_recipe() {
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         W=/tmp/d280order\n\
         rm -rf \"$W\" && mkdir -p \"$W\" && cd \"$W\"\n\
         printf '循环 i 从 1 到 1 {{\\n  丙216 += 段(转字(假), 3, 0)\\n}}\\n' > order.tsnow\n\
         TANSNOW_REPO={r} sh {r}/自举/构建.sh 编译 \"$W/order.tsnow\" \"$W/order.elf\" >/dev/null\n\
         set +e\n\
         \"$W/order.elf\" > run.txt 2>&1\n\
         code=$?\n\
         set -e\n\
         test \"$code\" -eq 127\n\
         grep -q '未定义的变量：丙216' run.txt\n\
         if grep -q '段 越界' run.txt; then exit 1; fi\n\
         echo ORDER_NATIVE_RUN\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d280_fuse_order", &body);
    assert_eq!(code, 0, "D280 求值序配方退出码：{}{}", txt, err);
    assert!(txt.contains("ORDER_NATIVE_RUN"), "缺求值序真机标记：{}", txt);
    assert!(err.is_empty(), "{}", err);
}

/// D257-3a-2d：cgen.tsnow 自交叉必须入 1.85GiB 帽（--a64 堆经济学 diet 的回归围栏）。
/// 旧形（hex串 逐站点无缓存＋建像选 体+全 双拷）于第 430/457 个 proto 触帽 exit 127
/// （VmHWM 1,852,996 kB）；diet 后 exit 0（≈1.38GB）。帽由 cgen 自身强制——越帽即 die，
/// 故「exit 0＋产出 A64 ELF」即回归判据；峰值仅随输出打印供后续批次量余量。
/// 长跑（沙箱实测约 4 分钟）：
/// `cargo test --release --test phase5_retire retire_a64_selfcross -- --ignored`
#[test]
#[ignore = "D257-3a-2d 回归围栏（cgen.tsnow 自交叉，沙箱实测约 4 分钟）：手动跑"]
fn retire_a64_selfcross() {
    common::ensure_wsl_swap();
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         rm -rf /tmp/d257a64self && mkdir -p /tmp/d257a64self && cd /tmp/d257a64self\n\
         cp '{r}'/自举/*.tsnow .\n\
         cp '{r}'/自举/elf/*.elf . && chmod +x *.elf\n\
         ./词法器.elf cgen.tsnow . > tok.txt && cp tok.txt cgen.tsnow\n\
         ./解析器.elf cgen.tsnow '{r}/自举/cgen.tsnow' > ast.txt && cp ast.txt cgen.tsnow\n\
         ./编译器.elf cgen.tsnow > dump.txt\n\
         rm -f 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9\n\
         ./cgen.elf --a64 dump.txt cgen.a64.elf > cross.out 2> cross.err &\n\
         pid=$!\n\
         hwm=0\n\
         while kill -0 $pid 2>/dev/null; do\n\
           h=$(while read -r k v u; do [ \"$k\" = VmHWM: ] && echo \"$v\"; done < /proc/$pid/status 2>/dev/null) || true\n\
           if [ -n \"$h\" ] && [ \"$h\" -gt \"$hwm\" ] 2>/dev/null; then hwm=$h; fi\n\
           sleep 0.2\n\
         done\n\
         wait $pid\n\
         test -f 映像件1 && test -f 映像件9\n\
         test ! -s cross.err\n\
         cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > cgen.a64.elf\n\
         test \"$(wc -c < cgen.a64.elf)\" -gt 10000000\n\
         EM=$(od -An -tu2 -j18 -N2 cgen.a64.elf | tr -d ' \\n')\n\
         test \"$EM\" = 183\n\
         echo \"SELFCROSS_BYTES=$(wc -c < cgen.a64.elf)\"\n\
         echo \"SELFCROSS_HWM=${{hwm}}kB\"\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d257a64self", &body);
    assert_eq!(code, 0, "cgen.tsnow 自交叉退出码（帽内应 0）：{}{}", txt, err);
    assert!(
        txt.contains("SELFCROSS_BYTES=") && txt.contains("SELFCROSS_HWM="),
        "缺自交叉度量行：{txt}"
    );
    assert!(err.is_empty(), "{}", err);
}

/// D261：A64 三段自举（c0a→c1a→c2a）＋纯 A64 同源。长跑约 70 分钟。
/// 跑法：`cargo test --release --test phase5_retire d261_a64_three_stage -- --ignored`
/// qemu 缺席即 skip（不算红）——需发行版内 `qemu-aarch64-static`（`/usr/local/bin`）。
/// 门义见 D261：x86 交叉产与 A64 自产必须落在同一字节串（两端独立路径的交会）。
#[test]
#[ignore = "D261 A64 三段自举（qemu 真机；x86 交叉与 A64 自产同字节；手动跑）"]
fn d261_a64_three_stage() {
    common::ensure_wsl_swap();
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        r#"set -e
Q=
for c in /usr/local/bin/qemu-aarch64-static qemu-aarch64-static; do
  if [ -x "$c" ]; then Q="$c"; break; fi
  if command -v "$c" >/dev/null 2>&1; then Q=$(command -v "$c"); break; fi
done
if [ -z "$Q" ]; then echo QEMU_ABSENT; echo EXIT:0; exit 0; fi
W=/tmp/d261a64
rm -rf "$W"; mkdir -p "$W"; cd "$W"
cp '{r}'/自举/elf/*.elf .
cp '{r}'/自举/*.tsnow .
chmod +x *.elf
# 自举档（与 构建.sh 自检／d266 同值）：c0a/c1a/c2a 皆带 3.0 GiB 堆帽；缺省 1.85 GiB
# 对现尺寸 cgen 自交叉不足（2026-12-20 整跑实测：c0a 在 落盘九件 处 堆耗尽 第 39 行）。
TANSNOW_HEAP=3221225472; export TANSNOW_HEAP
TANSNOW_STACK=1073741824; export TANSNOW_STACK
TANSNOW_DEPTH=65536; export TANSNOW_DEPTH
./词法器.elf cgen.tsnow . > tok.txt && cp tok.txt cgen.tsnow
./解析器.elf cgen.tsnow '{r}/自举/cgen.tsnow' > ast.txt && cp ast.txt cgen.tsnow
./编译器.elf cgen.tsnow > dump.txt
rm -f 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9
./cgen.elf --a64 dump.txt c0a.a64.elf > c0a.out 2> c0a.err
cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > c0a.a64.elf
rm -f 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9
chmod +x c0a.a64.elf
echo "C0A=$(wc -c < c0a.a64.elf)"
"$Q" ./c0a.a64.elf --a64 dump.txt c1a.a64.elf
cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > c1a.a64.elf
rm -f 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9
chmod +x c1a.a64.elf
echo "C1A=$(wc -c < c1a.a64.elf)"
"$Q" ./c1a.a64.elf --a64 dump.txt c2a.a64.elf
cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > c2a.a64.elf
echo "C2A=$(wc -c < c2a.a64.elf)"
cmp c0a.a64.elf c1a.a64.elf
cmp c1a.a64.elf c2a.a64.elf
echo THREE_STAGE_SAME
sha256sum c0a.a64.elf | cut -c1-16
echo EXIT:0
"#,
        r = repo
    );
    let (txt, err, code) = run_sh("d261a64three", &body);
    if txt.contains("QEMU_ABSENT") {
        if common::require_real() {
            panic!("TANSNOW_REQUIRE_REAL=1：qemu-aarch64-static 缺席——D261 三段自举围栏不得缺席即绿");
        }
        eprintln!("qemu-aarch64-static 缺席——跳过 D261 围栏（需发行版内 qemu）");
        return;
    }
    assert_eq!(code, 0, "D261 三段自举退出码：{}{}", txt, err);
    assert!(
        txt.contains("THREE_STAGE_SAME"),
        "三段（c0a/c1a/c2a）未落在同一字节串：{}{}",
        txt,
        err
    );
    assert!(err.is_empty(), "{}", err);
}

/// D266：x86 自编译峰测闸——余量预算律的机器化。
/// 跑法：`cargo test --release --test phase5_retire d266_peak_budget -- --ignored`
/// 断言余量 ≥20000 kB（20MB 安全边际）。D385 修订：按**自举档**量（D278 起 cgen 自编译
/// 走 `TANSNOW_HEAP`=3.0 GiB——旧闸仍按 1.85 GiB 用户档判，且 `wait $P || true` 吞掉了
/// cgen 的退出码：自编译中途死去也只印峰值）；并要求自编译**真完成**——出口 0、无诊断、
/// 产物与种子 cgen.elf 逐字节相同（fixpoint 语义）。帽＝3,145,728 kB（3.0 GiB）。
/// 换种或大改 cgen 后必跑——它是「编译器还能不能编自己」的唯一读数。
#[test]
#[ignore = "D266 峰预算读数（换种/大改 cgen 后必跑，余量 ≥20MB；手动跑）"]
fn d266_peak_budget() {
    common::ensure_wsl_swap();
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        r#"set -e
W=/tmp/d266peak
rm -rf "$W"; mkdir -p "$W"
S='{r}'/自举
cp "$S"/elf/*.elf "$W"/
cp "$S"/cgen.tsnow "$S"/表源.tsnow "$S"/错误文.tsnow "$S"/宽表.tsnow "$W"/
cd "$W"
chmod +x *.elf
# 自举档（与 构建.sh 自检 同值）
TANSNOW_HEAP=3221225472; export TANSNOW_HEAP
TANSNOW_STACK=1073741824; export TANSNOW_STACK
TANSNOW_DEPTH=65536; export TANSNOW_DEPTH
./词法器.elf cgen.tsnow . > tok.txt; cp tok.txt cgen.tsnow
./解析器.elf cgen.tsnow "$S/cgen.tsnow" > ast.txt; cp ast.txt cgen.tsnow
./编译器.elf cgen.tsnow > dump.txt
# 与 构建.sh 自检 同名：dump 以 cgen.tsnow 之名喂入（映像内嵌的程序显示名随输入名）
mv dump.txt cgen.tsnow
./cgen.elf --映像 cgen.tsnow out.elf > /dev/null 2> err.log &
P=$!
hwm=0
while [ -d /proc/$P ]; do
  h=$(grep VmHWM /proc/$P/status 2>/dev/null | tr -dc '0-9')
  if [ -n "$h" ] && [ "$h" -gt "$hwm" ]; then hwm=$h; fi
  sleep 0.5
done
# 自编译须真完成：出口 0、无诊断、产物与种子逐字节相同（任一不符即非零出口）；
# --映像 落九件分片——照 构建.sh 拼接成整枚
wait $P
cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > out.elf
test ! -s err.log || {{ head -c 300 err.log; exit 3; }}
cmp out.elf cgen.elf || exit 4
echo SELF_SAME
echo "PEAK=$hwm"
echo EXIT:0
"#,
        r = repo
    );
    let (txt, err, code) = run_sh("d266peak", &body);
    assert_eq!(code, 0, "峰测退出码：{}{}", txt, err);
    assert!(txt.contains("SELF_SAME"), "自编译未完成或产物异于种子：{}{}", txt, err);
    let peak: u64 = txt
        .lines()
        .find_map(|l| l.strip_prefix("PEAK="))
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| panic!("缺 PEAK 行：{txt}"));
    const CAP: u64 = 3_145_728; // 自举档堆帽 3.0 GiB（kB）——D278／D385
    let margin = CAP.saturating_sub(peak);
    eprintln!("x86 自编译峰 {peak} kB／帽 {CAP} kB／余 {margin} kB");
    assert!(
        margin >= 20_000,
        "余量 {margin} kB 低于 20MB 安全边际——该批须自带 diet（峰 {peak}／帽 {CAP}）"
    );
}

/// D197：校验模式——三段即停、不产码、不留产物；坏源非零且文件名归位
/// （解析器诊断曾报 tok.txt——以源名命名中间流后归位到用户源名）。
#[test]
fn retire_d197_check_recipe() {
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         rm -rf /tmp/d197k && mkdir -p /tmp/d197k\n\
         cp '{r}/自举/构建.sh' /tmp/构建-d197k.sh\n\
         printf '名 x = 1\\n文本：x\\n' > /tmp/d197k/好.tsnow\n\
         TANSNOW_REPO={r} sh /tmp/构建-d197k.sh 校验 /tmp/d197k/好.tsnow > /tmp/d197k/ok.txt\n\
         grep -q '校验通过' /tmp/d197k/ok.txt\n\
         test ! -e /tmp/d197k/好.elf\n\
         printf '名 x = \\n' > /tmp/d197k/坏.tsnow\n\
         if TANSNOW_REPO={r} sh /tmp/构建-d197k.sh 校验 /tmp/d197k/坏.tsnow > /tmp/d197k/bad.out 2> /tmp/d197k/bad.err; then\n\
           echo BAD_ACCEPTED; exit 1\n\
         fi\n\
         grep -q '坏.tsnow 第 1 行' /tmp/d197k/bad.err\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d197_check", &body);
    assert_eq!(code, 0, "D197 校验配方退出码：{}{}", txt, err);
    assert!(!txt.contains("BAD_ACCEPTED"), "坏源被当作通过：{}", txt);
}

/// D197：安装脚本——不可变版本树＋垫片；run/build/verify/doctor 全链真跑。
#[test]
fn retire_d197_install_recipe() {
    if !wsl_ok() {
        return;
    }
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let body = format!(
        "set -e\n\
         rm -rf /tmp/d197i /tmp/d197i-src\n\
         mkdir -p /tmp/d197i-src\n\
         printf '文本：【垫片 OK】\\n' > /tmp/d197i-src/甲.tsnow\n\
         sh '{r}/自举/安装.sh' /tmp/d197i\n\
         test -x /tmp/d197i/bin/tansnow\n\
         VER=$(cat '{r}/VERSION')\n\
         test -f \"/tmp/d197i/tansnow/$VER/示例/规范.tsnow\"\n\
         test -f \"/tmp/d197i/tansnow/$VER/示例/双语转写.tsnow\"\n\
         test -f \"/tmp/d197i/tansnow/$VER/示例/脱糖.tsnow\"\n\
         test -f \"/tmp/d197i/tansnow/$VER/示例/一致.tsnow\"\n\
         test \"$(/tmp/d197i/bin/tansnow version)\" = \"$(cat '{r}/VERSION')\"\n\
         /tmp/d197i/bin/tansnow run \"/tmp/d197i/tansnow/$VER/示例/规范.tsnow\" --版本 2>&1 | grep -q '^规范版本 2$'\n\
         /tmp/d197i/bin/tansnow run \"/tmp/d197i/tansnow/$VER/示例/双语转写.tsnow\" --版本 2>&1 | grep -q '^双语转写 2$'\n\
         /tmp/d197i/bin/tansnow run \"/tmp/d197i/tansnow/$VER/示例/脱糖.tsnow\" --版本 2>&1 | grep -q '^脱糖版本 19$'\n\
         /tmp/d197i/bin/tansnow run \"/tmp/d197i/tansnow/$VER/示例/一致.tsnow\" --版本 2>&1 | grep -q '^一致 1.8$'\n\
         /tmp/d197i/bin/tansnow run /tmp/d197i-src/甲.tsnow > /tmp/d197i-run.txt\n\
         grep -q '垫片 OK' /tmp/d197i-run.txt\n\
         /tmp/d197i/bin/tansnow build /tmp/d197i-src/甲.tsnow /tmp/d197i-src/甲.elf > /tmp/d197i-build.txt\n\
         test -x /tmp/d197i-src/甲.elf\n\
         /tmp/d197i-src/甲.elf > /tmp/d197i-exec.txt\n\
         grep -q '垫片 OK' /tmp/d197i-exec.txt\n\
         /tmp/d197i/bin/tansnow cross /tmp/d197i-src/甲.tsnow > /tmp/d197i-cross.txt\n\
         test -f /tmp/d197i-src/甲.a64.elf\n\
         EM=$(od -An -tu2 -j18 -N2 /tmp/d197i-src/甲.a64.elf | tr -d ' \\n')\n\
         test \"$EM\" = 183\n\
         grep -q '^target=aarch64$' /tmp/d197i-src/甲.a64.elf.build\n\
         /tmp/d197i/bin/tansnow doctor > /tmp/d197i-doctor.txt\n\
         grep -q '医生：全部通过' /tmp/d197i-doctor.txt\n\
         /tmp/d197i/bin/tansnow verify /tmp/d197i-src/甲.elf > /tmp/d197i-verify.txt\n\
         grep -q '凭据核验通过' /tmp/d197i-verify.txt\n\
         echo EXIT:0\n",
        r = repo
    );
    let (txt, err, code) = run_sh("d197_install", &body);
    assert_eq!(code, 0, "D197 安装配方退出码：{}{}", txt, err);
    assert!(txt.contains("安装完成") || err.contains("安装完成"), "缺安装完成输出");
}

/// D200 环境写面（自举链配方）：设/删/空值/子进程继承/名先验——种子链真跑。
#[test]
fn retire_d200_env_write_recipe() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir().join("d200");
    std::fs::create_dir_all(&dir).unwrap();
    let src = concat!(
        "设环境变量(【D200CHILD】, 【子值】)\n",
        "文本：环境变量(【D200CHILD】)\n",
        "设环境变量(【D200EMPTY】, 【】)\n",
        "文本：长度(环境变量(【D200EMPTY】))\n",
        "名 r = 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf %s \"$D200CHILD\"】])\n",
        "文本：r【1】\n",
        "删环境变量(【D200CHILD】)\n",
        "文本：含(环境列(), 【D200CHILD】)\n",
        "尝试 { 设环境变量(【】, 【x】) } 接住 (e, 码) { 文本：码 }\n",
        "删环境变量(【D200绝不存在】)\n",
        "文本：【幂等】\n",
    );
    let path = dir.join("主.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("d200_env", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "D200 配方退出码：{}{}", txt, err);
    assert_eq!(
        body_of(&txt),
        "子值\n0\n子值\nfalse\n环境变量无效\n幂等\n",
        "D200 配方输出"
    );
    assert!(err.is_empty(), "D200 配方 stderr：{:?}", err);
}

/// D201 运行选项配方哨（D176 房规）：种子链编译真跑——环境表合并（覆盖保位置/
/// 新增追加/重复名后者胜/空表纯继承）＋目录（裸名相对目录解析＋chdir）。
/// 真机/宿主面由 phase4_real/tiku 裁决；本哨证「种子链产出的镜像臂成立」。
#[test]
fn retire_d201_run_options_recipe() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir().join("d201");
    std::fs::create_dir_all(&dir).unwrap();
    let src = concat!(
        "设环境变量(【D201A】, 【旧】)\n",
        "名 r = 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf %s \"$D201A\"】], [[【D201A】, 【新】], [【D201B】, 【加】]])\n",
        "文本：r【1】\n",
        "文本：环境变量(【D201A】)\n",
        "名 r2 = 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf %s \"$D201A\"】], [[【D201A】, 【一】], [【D201A】, 【二】]])\n",
        "文本：r2【1】\n",
        "名 r3 = 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf %s \"$D201A\"】], 空)\n",
        "文本：r3【1】\n",
        "建目录(【d201目】)\n",
        "名 r4 = 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf %s \"$(basename \"$PWD\")\"】], 空, 【d201目】)\n",
        "文本：r4【1】\n",
        "尝试 { 运行(【/bin/绝不存在_昙雪】, [], 空, 【d201绝目】) } 接住 (e, 码) { 文本：码 }\n",
        "删目录(【d201目】)\n",
        "文本：【配方】\n",
    );
    let path = dir.join("主.tsnow");
    std::fs::write(&path, src).unwrap();
    let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
    let (txt, err, code) = run_recipe("d201_opt", &format!("程序 '{}'", mnt), None, false);
    assert_eq!(code, 0, "D201 配方退出码：{}{}", txt, err);
    assert_eq!(
        body_of(&txt),
        "新\n旧\n二\n旧\nd201目\n参数无效\n配方\n",
        "D201 配方输出"
    );
    assert!(err.is_empty(), "D201 配方 stderr：{:?}", err);
}

/// D385：栈预算与凭据经配方真跑（默认套件；WSL 缺席跳过）——
/// ① 抬栈生效：256 层块、256 链节加法链经种子链编译并真跑（缺省 8 MiB 软栈下
///    编译段死于「递归过深（栈空间不足）」）；② 抬栈不外溢：8,000 局部×60 层
///    （≈7.5 MiB）的用户程序在 程序 模式按调用者原软栈跑，仍显式 die；
/// ③ 凭据全量核验四面：正例、源改动、产物改动、源不可定位（显式跳过）。
#[test]
fn retire_d385_stack_and_credential() {
    if !wsl_ok() {
        return;
    }
    common::ensure_wsl_swap();
    let dir = wsldir().join("d385");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut blk = String::from("名 计 = 0\n");
    for _ in 0..256 {
        blk.push_str("如果 真 {\n");
    }
    blk.push_str("计 += 1\n");
    for _ in 0..256 {
        blk.push_str("}\n");
    }
    blk.push_str("文本：计\n");
    let mut add = String::from("名 x = 1");
    for _ in 0..255 {
        add.push_str("+1");
    }
    add.push_str("\n文本：x\n");
    let mut big = String::from("函数 深(n) {\n");
    for i in 0..8_000 {
        big.push_str(&format!("  名 a{i} = 0\n"));
    }
    big.push_str("  如果 n <= 0 { 结果 0 }\n  结果 深(n - 1)\n}\n文本：深(60)\n");
    for (name, text) in [("blk", &blk), ("add", &add), ("big", &big)] {
        std::fs::write(dir.join(format!("{name}.tsnow")), text).unwrap();
    }
    std::fs::write(dir.join("small.tsnow"), "文本：【凭据】\n").unwrap();
    let m = |n: &str| {
        win_to_wsl(&dir.join(n).to_str().unwrap().replace('\\', "/"))
    };
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let driver = dir.join("driver_d385.sh");
    std::fs::write(
        &driver,
        format!(
            "cp '{r}/自举/构建.sh' /tmp/构建-d385.sh || echo CPFAIL\n\
             export TANSNOW_REPO='{r}'\n\
             runp() {{ o=$(sh /tmp/构建-d385.sh \"$@\" 2>&1); echo \"RC=$?\"; echo \"$o\"; }}\n\
             echo ==BLK; runp 程序 '{blk}'\n\
             echo ==ADD; runp 程序 '{add}'\n\
             echo ==BIG; runp 程序 '{big}'\n\
             echo ==CRED\n\
             rm -rf /tmp/d385c /tmp/d385c2; mkdir -p /tmp/d385c /tmp/d385c2\n\
             cp '{small}' /tmp/d385c/t.tsnow\n\
             runp 编译 /tmp/d385c/t.tsnow /tmp/d385c/t.elf\n\
             runp 凭据 /tmp/d385c/t.elf /tmp/d385c/t.tsnow\n\
             printf 'x' >> /tmp/d385c/t.tsnow\n\
             runp 凭据 /tmp/d385c/t.elf /tmp/d385c/t.tsnow\n\
             printf 'X' >> /tmp/d385c/t.elf\n\
             runp 凭据 /tmp/d385c/t.elf /tmp/d385c/t.tsnow\n\
             runp 编译 /tmp/d385c/t.tsnow /tmp/d385c2/t.elf\n\
             cd /tmp\n\
             runp 凭据 /tmp/d385c2/t.elf\n\
             cp /tmp/d385c2/t.elf.build /tmp/d385c2/bak.build\n\
             sed 's/^target=.*$/target=aarch64/' /tmp/d385c2/bak.build > /tmp/d385c2/t.elf.build\n\
             runp 凭据 /tmp/d385c2/t.elf /tmp/d385c2/t.tsnow\n\
             sed 's/^heap=.*$/heap=999999/' /tmp/d385c2/bak.build > /tmp/d385c2/t.elf.build\n\
             runp 凭据 /tmp/d385c2/t.elf /tmp/d385c2/t.tsnow\n\
             cp /tmp/d385c2/bak.build /tmp/d385c2/t.elf.build\n\
             printf '函数 值() {{\\n  结果 1\\n}}\\n' > /tmp/d385c2/ext.tsnow\n\
             printf '库 扩展 = 【/tmp/d385c2/ext.tsnow】\\n文本：扩展.值()\\n' > /tmp/d385c2/use.tsnow\n\
             runp 编译 /tmp/d385c2/use.tsnow /tmp/d385c2/use.elf\n\
             runp 凭据 /tmp/d385c2/use.elf /tmp/d385c2/use.tsnow\n\
             printf '\\n' >> /tmp/d385c2/ext.tsnow\n\
             runp 凭据 /tmp/d385c2/use.elf /tmp/d385c2/use.tsnow\n\
             echo EXIT:$?\n",
            r = repo,
            blk = m("blk.tsnow"),
            add = m("add.tsnow"),
            big = m("big.tsnow"),
            small = m("small.tsnow"),
        ),
    )
    .unwrap();
    let mnt_driver = win_to_wsl(&driver.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &format!("sh {}", mnt_driver),
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(!txt.contains("CPFAIL"), "构建.sh 拷入 /tmp 失败：{}", txt);
    assert!(txt.lines().any(|l| l.trim() == "EXIT:0"), "驱动输出：{}", txt);
    let sect = |tag: &str| -> String {
        let mut it = txt.split(&format!("=={tag}\n")).nth(1).unwrap_or("");
        it = it.split("\n==").next().unwrap_or(it);
        it.to_string()
    };
    let blk_out = sect("BLK");
    assert!(blk_out.lines().any(|l| l.trim() == "RC=0"), "256 层块应跑通：{}", blk_out);
    assert!(blk_out.lines().any(|l| l.trim() == "1"), "256 层块输出：{}", blk_out);
    let add_out = sect("ADD");
    assert!(add_out.lines().any(|l| l.trim() == "RC=0"), "256 链节应跑通：{}", add_out);
    assert!(add_out.lines().any(|l| l.trim() == "256"), "256 链节输出：{}", add_out);
    let big_out = sect("BIG");
    assert!(
        big_out.lines().any(|l| l.trim() == "RC=127" ),
        "用户程序须按原软栈跑并显式 die：{}",
        big_out
    );
    assert!(big_out.contains("递归过深（栈空间不足）"), "BIG：{}", big_out);
    let cred = sect("CRED");
    let rcs: Vec<&str> = cred.lines().map(str::trim).filter(|l| l.starts_with("RC=")).collect();
    assert_eq!(rcs, ["RC=0", "RC=0", "RC=1", "RC=1", "RC=0", "RC=0", "RC=1", "RC=1", "RC=0", "RC=0", "RC=1"], "凭据退出码（建／正例／源改动／产物改动／另建／源不可定位／target 篡改／heap 篡改／外库建／外库正例／外库改动）：{}", cred);
    assert!(cred.contains("凭据核验通过") && cred.contains("源哈希相符"), "凭据正例：{}", cred);
    assert!(cred.contains("[FAIL] 凭据 target 与产物元数据不符") && cred.contains("e_machine=62（x86-64）与凭据 target=aarch64 不符"), "target 篡改须对账失败：{}", cred);
    assert!(cred.contains("heap_bytes=1985442560 不符"), "heap 篡改须对账失败：{}", cred);
    assert!(cred.contains("[FAIL] 库依赖哈希不符：/tmp/d385c2/ext.tsnow"), "库改动须凭据失败：{}", cred);
    assert!(cred.contains("[FAIL] 源哈希不符"), "源改动须红：{}", cred);
    assert!(cred.contains("[FAIL] 产物哈希不符"), "产物改动须红：{}", cred);
    assert!(cred.contains("源不可定位"), "源不可定位须显式说明：{}", cred);
}

/// D385：交付面围栏——`库/` 与 `示例/` 目录下全部 .tsnow 经配方 编译 模式过真种子链
/// （四自举源由 fixpoint 围栏覆盖；测设夹具含故意畸形源，不在内）。零换种期新增的库
/// 从前只在归档宿主上跑过——`库/匹配.tsnow` 因自举编译器的哨兵缺陷整库编不过，
/// 正是漏在这道缝里。手动跑：
/// `cargo test --release --test phase5_retire retire_d385_surface -- --ignored`
#[test]
#[ignore = "交付面全量（库与示例目录全部 .tsnow 经配方，WSL）：手动跑"]
fn retire_d385_surface() {
    if !wsl_ok() {
        return;
    }
    common::ensure_wsl_swap();
    let mut list = vec![];
    for d in ["库", "示例"] {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("tsnow"))
            .map(|p| p.to_str().unwrap().replace('\\', "/"))
            .collect();
        v.sort();
        list.extend(v);
    }
    assert!(list.len() >= 30, "交付面源数异常：{}", list.len());
    let dir = wsldir().join("d385s");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list_path = dir.join("list.txt");
    std::fs::write(&list_path, format!("{}\n", list.join("\n"))).unwrap();
    let repo = win_to_wsl(
        &std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/"),
    );
    let driver = dir.join("driver_d385s.sh");
    std::fs::write(
        &driver,
        format!(
            "cp '{r}/自举/构建.sh' /tmp/构建-d385s.sh || echo CPFAIL\n\
             export TANSNOW_REPO='{r}'\n\
             rm -rf /tmp/d385s; mkdir -p /tmp/d385s\n\
             i=0\n\
             while IFS= read -r f; do\n\
               [ -n \"$f\" ] || continue\n\
               o=$(sh /tmp/构建-d385s.sh 编译 \"$TANSNOW_REPO/$f\" \"/tmp/d385s/p$i.elf\" 2>&1); rc=$?\n\
               echo \"FILE:$f RC:$rc\"\n\
               [ \"$rc\" -eq 0 ] || echo \"$o\" | tail -4\n\
               i=$((i+1))\n\
             done < '{lst}'\n\
             echo EXIT:$?\n",
            r = repo,
            lst = win_to_wsl(&list_path.to_str().unwrap().replace('\\', "/")),
        ),
    )
    .unwrap();
    let mnt_driver = win_to_wsl(&driver.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &format!("sh {}", mnt_driver),
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(!txt.contains("CPFAIL"), "构建.sh 拷入 /tmp 失败：{}", txt);
    let ok = txt.lines().filter(|l| l.ends_with(" RC:0")).count();
    assert_eq!(ok, list.len(), "交付面源须全部经种子链编出：{}", txt);
}

/// D385：语言护栏边界源经真种子链全数编过——运行时自管栈与帧数档位的验收面。
/// 从前自举链约 400 层嵌套／约 950 节链节就在某一段内部撞「2000 帧」护栏，而语言级
/// 护栏允许 D074 512／D095 256／D112 8192：语言允许的，工具链编不了。`构建.sh` 为四段
/// 种子设工具链档（`TANSNOW_STACK`=1 GiB／`TANSNOW_DEPTH`=65536——运行时自管栈与
/// 帧数档位，不读 ulimit），三道护栏的栏内边界源必须全数经词法→解析→编译→产码并真跑
/// 出正确结果；用户程序按调用者的原档位（缺省档）跑。三道护栏因此无需下调。
/// WSL 缺席跳过。
#[test]
fn retire_d385_guard_limits() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir().join("d385g");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "d112",
            format!("文本：{}1", "1+ ".repeat(8192)),
            "8193",
        ),
        (
            "d074",
            format!("名 x = {}1{}\n文本：x", "(".repeat(511), ")".repeat(511)),
            "1",
        ),
        (
            "d095",
            format!(
                "名 计 = 0\n{}计 += 1\n{}文本：计\n",
                "如果 真 {\n".repeat(256),
                "}\n".repeat(256)
            ),
            "1",
        ),
    ];
    for (name, src, want) in &cases {
        let path = dir.join(format!("{name}.tsnow"));
        std::fs::write(&path, src).unwrap();
        let mnt = win_to_wsl(&path.to_str().unwrap().replace('\\', "/"));
        let (txt, err, code) = run_recipe("d385g", &format!("程序 '{mnt}'"), None, false);
        assert_eq!(code, 0, "{name} 配方退出码：{}{}", txt, err);
        assert!(err.is_empty(), "{name} 配方 stderr：{:?}", err);
        let body = body_of(&txt);
        assert!(
            body.lines().any(|l| l.trim() == *want),
            "{name} 程序 stdout 应含 {want}：{body:?}"
        );
    }
}
