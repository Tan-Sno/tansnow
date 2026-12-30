//! 真机裁决（阶段 4 开放决策① 落地，2026-10-25）：`--native` 产出的 Linux 静态 ELF
//! 在真实 Linux 内核（本机 WSL2「tansnow」发行版——Alpine minirootfs 官方包导入，
//! networkingMode=none 断网运行）执行，stdout/stderr/退出码与 VM 后端对齐。
//!
//! 本机 WSL 或「tansnow」发行版缺席时整套跳过（打印说明、不算红；发行版名可用 `TANSNOW_WSL_DISTRO` 覆盖）——
//! phase4_native.rs 的模拟器三支柱仍是基础裁决层，本套是其真机升级层。
//!
//! 执行边界（安全纪律）：只运行「昙雪」编译器自产 ELF；busybox timeout 30 护栏
//! （阶段 3 事故铁律的延续）；产物经 /mnt 挂载直读，不经控制台转码。

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use tansnow::{bytecode, lexer, native, parser, vm};

/// D320：真机层「跳过面」规模（单一事实源）。
/// 环境缺席时整套早退、仍报 ok——三个数把这条差钉成常量，由
/// `d320_real_skip_surface_declared` 逐文件对账：新增真机测试或早退点必须同批回对。
const REAL_TESTS: usize = 66; // 主文件 54 + 子模块 8 + 3 + 本锚自身
const WSL_GATED: usize = 32; // `if !wsl_ok()`
const QEMU_GATED: usize = 36; // `if !qemu_ok()` 25 + `if !super::qemu_ok()` 8+3（按出现次数，非行数）

mod common; // 模块级豁免见 common/mod.rs（外层 allow 与之内层重复）

/// 工作目录（build/ 已 gitignore）
fn wsldir() -> PathBuf {
    let mut d = std::env::current_dir().unwrap();
    d.push("build/wsl/real2");
    let _ = std::fs::create_dir_all(&d);
    d
}

/// WSL「tansnow」发行版可用性（一次性探测；缺席 → false，全套装跳过）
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
                    panic!("TANSNOW_REQUIRE_REAL=1：本机无 WSL「tansnow」发行版——真机裁决层不得缺席即绿");
                }
                eprintln!(
                    "〔跳过〕本机无 WSL「tansnow」发行版——真机裁决层不生效：本套 {} 项中 {} 项 WSL 依赖点、{} 项 qemu 依赖点全部早退（模拟器三支柱仍全绿）",
                    REAL_TESTS, WSL_GATED, QEMU_GATED
                );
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

struct RealRun {
    out: Vec<u8>,
    err: Vec<u8>,
    code: i32,
}

/// 真机执行 wsldir() 下的 name.elf；输出经挂载直读（规避控制台转码）
fn run_real(name: &str) -> RealRun {
    common::ensure_wsl_swap(); // D257-3a：A64/x86 像 bss 可达 1.85GiB，VM 重启丢 swapon 自保
    let dir = wsldir();
    // IO 沙箱目录预建（写文件不建父目录；drvfs 同目录视图——Rust 侧建即 WSL 可见）
    let _ = std::fs::create_dir_all(dir.join("build/vm-sandbox/real"));
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let script = format!(
        "cd {m} && timeout 30 ./{n}.elf > {n}.real.out 2> {n}.real.err; echo EXIT:$?",
        m = mnt,
        n = name
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    let code = txt
        .lines()
        .find_map(|l| l.strip_prefix("EXIT:"))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    assert!(code != -1, "wsl 输出缺 EXIT 行：{:?}", txt);
    assert_ne!(code, 124, "真机执行超时（timeout 30 杀灭）——疑似死循环");
    let out = std::fs::read(dir.join(format!("{name}.real.out"))).unwrap_or_default();
    let err = std::fs::read(dir.join(format!("{name}.real.err"))).unwrap_or_default();
    RealRun { out, err, code }
}

/// VM 后端参照（与 phase4_native.rs 的 vm_output 同构：行拼接、无终行换行）
fn vm_run(src: &str) -> (Vec<u8>, Result<(), String>) {
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let mut out = vec![];
    let r = vm::run(&fp, &mut out).map_err(|e| e.to_string());
    (out.join("\n").into_bytes(), r)
}

/// 编译 → 落盘 → 真机执行
fn real_of(src: &str, name: &str) -> RealRun {
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let img = native::compile_native(&fp)
        .unwrap_or_else(|d| panic!("原生编译: {}", d))
        .img;
    std::fs::write(wsldir().join(format!("{name}.elf")), &img).unwrap();
    run_real(name)
}

/// 逐字节断言：真机 stdout == VM 输出 + 终行换行；退出码 0；stderr 空
fn assert_real_matches_vm(src: &str, name: &str) {
    let (vmout, ok) = vm_run(src);
    assert!(ok.is_ok(), "VM 应成功：{:?}", ok.err().unwrap());
    let r = real_of(src, name);
    assert_eq!(r.code, 0, "{name} 真机退出码");
    assert!(
        r.err.is_empty(),
        "{name} 不应有 stderr：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    let want = if vmout.is_empty() {
        vmout
    } else {
        let mut v = vmout;
        v.push(b'\n');
        v
    };
    assert_eq!(r.out, want, "{name} 真机 != VM 逐字节");
}

/// 真机遇 rt_die：VM 与真机同为 exit 127 + 空 stdout + stderr 同含 needle
fn assert_real_diag_matches_vm(src: &str, name: &str, needle: &str) {
    let (vmout, err) = vm_run(src);
    let msg = err.expect_err("VM 应报错");
    assert!(vmout.is_empty(), "{name} VM 不应有 stdout");
    assert!(msg.contains(needle), "VM 实得 {}", msg);
    let r = real_of(src, name);
    assert_eq!(r.code, 127, "{name} 真机退出码");
    assert!(r.out.is_empty(), "{name} 真机不应有 stdout");
    assert!(
        String::from_utf8_lossy(&r.err).contains(needle),
        "{name} 真机 stderr 实得 {:?}",
        String::from_utf8_lossy(&r.err)
    );
}

#[test]
fn toml_table_definitions_real() {
    if !wsl_ok() {
        return;
    }
    let (src, want) = common::toml_table_program();
    let r = real_of(&src, "toml_tables");
    assert_eq!(r.code, 0);
    assert!(r.err.is_empty(), "{}", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, format!("{}\n", want.join("\n")).into_bytes());
}

#[test]
fn audit4_bugfix_real() {
    if !wsl_ok() {
        return;
    }
    let (src, want) = common::audit4_program();
    let r = real_of(&src, "audit4_bugfix");
    assert_eq!(r.code, 0);
    assert!(r.err.is_empty(), "{}", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, format!("{}\n", want.join("\n")).into_bytes());
}

/// 真机裁决主套：M1 打印/浮点、M2 循环/算术、M3 递归/闭包 各取样
#[test]
fn real_kernel_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm("文本：【你好，世界】", "r1");
    assert_real_matches_vm(
        "文本：7/2\n文本：7//2\n文本：7%3\n文本：0.1+0.2\n文本：3.14",
        "r2",
    );
    assert_real_matches_vm(
        "名 总和 = 0\n循环 i 从 1 到 100 {\n  总和 += i\n}\n文本：【一至一百之和：{总和}】",
        "r3",
    );
    assert_real_matches_vm(
        "函数 菲(n) {\n  如果 n < 2 { 结果 n }\n  结果 菲(n-1) + 菲(n-2)\n}\n文本：菲(10)",
        "r4",
    );
    // 闭包计数器族：两个独立计数器 + 捕获写穿
    assert_real_matches_vm(
        "函数 造() {\n  名 n = 0\n  结果 函数() { n += 1 结果 n }\n}\n名 a = 造()\n名 b = 造()\n文本：a()\n文本：a()\n文本：b()",
        "r5",
    );
}

/// 真机裁决 M4a 容器族：数组/字典/迭代（数组·字符串·字典键）/四内置/嵌套打印形/深相等
/// （M4-6~9 击毙后首次真机全绿实录，2026-10-25）
#[test]
fn real_containers_match_vm() {
    if !wsl_ok() {
        return;
    }
    // 数组：字面量/负尾索引/追加/弹出/长度/打印形
    assert_real_matches_vm(
        "名 a = [1, 2, 3]\n文本：a\n文本：a[0] + a[-1]\n追加(a, 4)\n文本：a\n文本：弹出(a)\n文本：长度(a)",
        "c1",
    );
    // 字典：中文键/下标取值/已有键原位换值保插入序（Q053 同款）
    assert_real_matches_vm(
        "名 果篮 = {【苹果】: 3, 【香蕉】: 5}\n文本：果篮[【苹果】]\n果篮[【香蕉】] = 6\n文本：果篮",
        "c2",
    );
    // 迭代三态：数组求和/字符串逐码点/字典键插入序（快照语义）
    assert_real_matches_vm(
        "名 s = 0\n循环 x 于 [10, 20, 30] {\n  s += x\n}\n文本：s\n循环 字 于 【山水风】 {\n  文本：字\n}\n循环 k 于 {【甲】: 1, 【乙】: 2} {\n  文本：k\n}",
        "c3",
    );
    // 段（码点含两端）+ 长度（码点数）+ 嵌套打印形（D034 引号规则）
    assert_real_matches_vm(
        "名 t = 【中英双语】\n文本：段(t, 0, 1)\n文本：段(t, 1, 2)\n文本：长度(t)\n文本：[1, 【2】]\n文本：{【甲】: [1, 2]}",
        "c4",
    );
    // 别名互见（D043）与深相等（含嵌套/字典序无关）
    assert_real_matches_vm(
        "名 a = [1, [2, 3]]\n名 b = a\n追加(a, 4)\n文本：b == [1, [2, 3], 4]\n文本：a == b\n文本：{【x】: 1} == {【x】: 1}",
        "c5",
    );
    // 诊断同形：字典缺键（exit 127 + 同键 stderr）
    let src6 = "名 d = {【甲】: 1}\n文本：d[【乙】]";
    let (vmout, err) = vm_run(src6);
    let msg = err.expect_err("VM 应报缺键");
    assert!(vmout.is_empty());
    assert!(msg.contains("字典没有键"), "VM 实得 {}", msg);
    let r = real_of(src6, "c6");
    assert_eq!(r.code, 127, "c6 缺键退出码");
    assert!(r.out.is_empty(), "c6 不应有 stdout");
    assert!(
        String::from_utf8_lossy(&r.err).contains("字典没有键"),
        "c6 真机 stderr 实得 {:?}",
        String::from_utf8_lossy(&r.err)
    );
}

/// 真机裁决 M4b 内置族：九内置（含/是空/转字/引/类型/数值/拆行/列/时钟）取样
/// （时钟值非确定——只裁类型；2026-10-25 M4b 收官实录）
#[test]
fn real_builtins_match_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "名 d = {【甲】: 1}\n文本：含([1, 2, 3], 2)\n文本：含(d, 【甲】)\n文本：是空([])\n文本：是空(【a】)",
        "b1",
    );
    assert_real_matches_vm(
        "文本：转字([1, 2])\n文本：引(【ab】)\n文本：类型(长度)\n文本：数值(【7】)",
        "b2",
    );
    assert_real_matches_vm(
        "文本：拆行(【a\\nb\\nc】)\n文本：长度(拆行(【a\\nb\\nc】))\n文本：列(1, 2, 3)\n文本：长度(列())",
        "b3",
    );
    assert_real_matches_vm("文本：类型(时钟())", "b4");
}

/// 真机裁决 M4d IO/随机（安全边界：文件仅落 build/wsl/real2 沙箱固定名；脚本为
/// 固定串零拼接）：Q080/Q081 真文件落盘＋D047 字节核验、LCG 逐位、带参执行、
/// stdin 管道读行；跑毕清理沙箱残留。
#[test]
fn real_io_random_matches_vm() {
    if !wsl_ok() {
        return;
    }
    // Q080 同款：写后读——stdout 对拍 VM；文件字节由 Rust 侧核验（D047：\n 原样）
    let q080 = common::sandbox_io(
        "写文件(【梦.txt】, 【第一行\\n第二行】)\n文本：读文件(【梦.txt】)",
        "real",
        &["梦.txt"],
    );
    assert_real_matches_vm(&q080, "i0");
    let got =
        std::fs::read(wsldir().join("build/vm-sandbox/real/梦.txt")).expect("沙箱文件应已落盘");
    assert_eq!(
        got, b"\xe7\xac\xac\xe4\xb8\x80\xe8\xa1\x8c\n\xe7\xac\xac\xe4\xba\x8c\xe8\xa1\x8c",
        "D047：\\n 原样落盘"
    );
    // Q084 骰子：LCG 逐位（种子 42 → 6 3 6 5 6——题集意向原文）
    assert_real_matches_vm(
        "设种子(42)\n循环 i 从 1 到 5 {\n  文本：随机(1, 6)\n}",
        "i1",
    );
    // 带参执行：参数表回显（Q082 语义原生侧天然可得——此处按意向字面核验）
    {
        let lexed = lexer::lex("循环 a 于 参数表() {\n  文本：a\n}").unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let img = native::compile_native(&fp).unwrap().img;
        std::fs::write(wsldir().join("i2.elf"), &img).unwrap();
        let mnt = win_to_wsl(&wsldir().to_str().unwrap().replace('\\', "/"));
        let script = format!(
            "cd {m} && timeout 30 ./i2.elf 梦 码 > i2.real.out 2> i2.real.err; echo EXIT:$?",
            m = mnt
        );
        let o = Command::new("wsl")
            .args([
                "-d",
                &common::wsl_distro(),
                "-e",
                "/bin/busybox",
                "sh",
                "-c",
                &script,
            ])
            .output()
            .expect("wsl 调用失败");
        let txt = String::from_utf8_lossy(&o.stdout);
        assert!(txt.contains("EXIT:0"), "i2 退出码：{}", txt);
        let out = std::fs::read(wsldir().join("i2.real.out")).unwrap_or_default();
        assert_eq!(out, "梦\n码\n".as_bytes(), "带两参执行回显");
        let _ = std::fs::remove_file(wsldir().join("i2.real.out"));
        let _ = std::fs::remove_file(wsldir().join("i2.real.err"));
    }
    // stdin 管道读行（回车剥离；EOF 显式停——D065 流终律）
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let script = format!(
        "cd {m} && printf '你好\\r\\n第二行' | timeout 30 ./i3.elf > i3.real.out 2> i3.real.err; echo EXIT:$?",
        m = mnt
    );
    let n = {
        let lexed = lexer::lex("文本：读行()\n文本：读行()\n文本：读行()").unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        native::compile_native(&fp).unwrap().img
    };
    std::fs::write(dir.join("i3.elf"), &n).unwrap();
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    assert!(txt.contains("EXIT:127"), "i3 第三次读行应显式停：{}", txt);
    let out = std::fs::read(dir.join("i3.real.out")).unwrap_or_default();
    let want: Vec<u8> = "你好\n第二行\n".to_string().into_bytes();
    assert_eq!(out, want, "stdin 管道两行（回车剥离）");
    let err = String::from_utf8_lossy(&std::fs::read(dir.join("i3.real.err")).unwrap_or_default())
        .to_string();
    assert!(
        err.contains("读行：已到输入末尾（第 3 行）"),
        "真机 EOF 诊断：{:?}",
        err
    );
    // 沙箱清理
    for f in ["梦.txt", "i3.real.out", "i3.real.err"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}

/// D087：读取面三修的真机围栏——空行合法、20 KB 单行、20 KB stdin 均不受限。
/// 输入＝空行 + 20 000×'a' + 换行 + 20 000×'b'（读行两次后余下全部给标准输入）。
#[test]
fn real_d087_read_limits() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let src = "名 a = 读行()\n文本：长度(a)\n名 b = 读行()\n文本：长度(b)\n名 c = 标准输入()\n文本：长度(c)";
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let img = native::compile_native(&fp).unwrap().img;
    std::fs::write(dir.join("d087.elf"), &img).unwrap();
    let mut input = vec![b'\n'];
    input.extend(std::iter::repeat_n(b'a', 20_000));
    input.push(b'\n');
    input.extend(std::iter::repeat_n(b'b', 20_000));
    std::fs::write(dir.join("d087.in"), &input).unwrap();
    let script = format!(
        "cd {m} && cat d087.in | timeout 30 ./d087.elf > d087.out 2> d087.err; echo EXIT:$?",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    assert!(txt.contains("EXIT:0"), "d087 真机退出码：{}", txt);
    let out = std::fs::read(dir.join("d087.out")).unwrap_or_default();
    assert_eq!(out, b"0\n20000\n20000\n", "空行/长行/大 stdin 长度");
    let err = std::fs::read(dir.join("d087.err")).unwrap_or_default();
    assert!(
        err.is_empty(),
        "d087 不应有 stderr：{:?}",
        String::from_utf8_lossy(&err)
    );
    for f in ["d087.in", "d087.out", "d087.err"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}

/// D090：原生读文件严格 UTF-8（与 VM String::from_utf8 同判；手册 §11.1 承诺）
#[test]
fn real_d090_utf8_reject() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    std::fs::write(dir.join("bad_utf8.bin"), [0xFFu8, b'a', b'b', b'c']).unwrap();
    std::fs::write(dir.join("ok_utf8.bin"), "你好".as_bytes()).unwrap();
    let bad = real_of("文本：长度(读文件(【bad_utf8.bin】))", "u8bad");
    assert_eq!(bad.code, 127, "非法 UTF-8 应显式停");
    assert!(
        String::from_utf8_lossy(&bad.err).contains("文件不是 UTF-8"),
        "stderr 实得 {:?}",
        String::from_utf8_lossy(&bad.err)
    );
    let ok = real_of("文本：长度(读文件(【ok_utf8.bin】))", "u8ok");
    assert_eq!(ok.code, 0, "合法 UTF-8 应通过");
    assert_eq!(ok.out, b"2\n", "你好 = 2 码点");
    for f in [
        "bad_utf8.bin",
        "ok_utf8.bin",
        "u8bad.real.out",
        "u8bad.real.err",
        "u8ok.real.out",
        "u8ok.real.err",
    ] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}

/// D091：IO 边界真机围栏——写失败不再当成功、虚拟文件按 EOF 读、路径内部 NUL
/// 两端同拒、标准输出失败不再静默 exit 0。
#[test]
fn real_d091_io_edges() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    std::fs::write(dir.join("d091_large.txt"), vec![b'a'; 20_000]).unwrap();
    let large = real_of(
        "名 a = 读文件(【d091_large.txt】)\n名 b = 读字节(【d091_large.txt】)\n文本：【{长度(a)}/{长度(b)}】",
        "d091large",
    );
    assert_eq!(large.code, 0, "注册文件动态读取退出码");
    assert_eq!(large.out, b"20000/20000\n", "20 KB 读文件/读字节长度");

    let proc = real_of(
        "名 a = 读文件(【/proc/version】)\n名 b = 读字节(【/proc/version】)\n文本：【{长度(a)}/{长度(b)}】",
        "d091proc",
    );
    assert_eq!(proc.code, 0, "/proc 动态读取退出码");
    let text = String::from_utf8_lossy(&proc.out);
    let mut it = text.trim().split('/');
    let la: usize = it.next().unwrap_or("0").parse().unwrap_or(0);
    let lb: usize = it.next().unwrap_or("0").parse().unwrap_or(0);
    assert!(
        la > 0 && la == lb,
        "/proc/version 应读到真实长度：{:?}",
        text
    );

    let full = real_of("写文件(【/dev/full】, 【x】)", "d091full");
    assert_eq!(full.code, 127, "写 /dev/full 应显式停");
    assert!(
        String::from_utf8_lossy(&full.err).contains("写文件失败"),
        "写失败 stderr：{:?}",
        String::from_utf8_lossy(&full.err)
    );

    let nul = real_of(
        "名 p = 【d091_nul】 + 字符(0) + 【.txt】\n写文件(p, 【x】)",
        "d091nul",
    );
    assert_eq!(nul.code, 127, "内部 NUL 路径应显式停");
    assert!(
        String::from_utf8_lossy(&nul.err).contains("文件名不能包含 NUL"),
        "NUL stderr：{:?}",
        String::from_utf8_lossy(&nul.err)
    );
    assert!(!dir.join("d091_nul").exists(), "NUL 截断文件名不得落盘");

    // 输出失败：rt_write 必须非零，不得静默成功
    let src = "文本：【x】";
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let img = native::compile_native(&fp).unwrap().img;
    std::fs::write(dir.join("d091out.elf"), &img).unwrap();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let script = format!(
        "cd {m} && timeout 30 ./d091out.elf > /dev/full 2> d091out.err; echo EXIT:$?",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    assert!(txt.contains("EXIT:127"), "输出失败应 exit 127：{}", txt);

    for f in [
        "d091_large.txt",
        "d091large.real.out",
        "d091large.real.err",
        "d091proc.real.out",
        "d091proc.real.err",
        "d091full.real.out",
        "d091full.real.err",
        "d091nul.real.out",
        "d091nul.real.err",
        "d091out.elf",
        "d091out.err",
    ] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}

/// 真机裁决 M4c 错误处理：尝试/接住 四案（Q073/Q074 同款＋跨帧接住＋未接住直死；
/// 2026-10-25 M4c 收官实录）
#[test]
fn real_try_catch_matches_vm() {
    if !wsl_ok() {
        return;
    }
    // Q073 同款：越界接住后继续
    assert_real_matches_vm(
        "尝试 {\n  名 a = [1, 2, 3]\n  文本：a[5]\n} 接住 (错误) {\n  文本：【已接住】\n}\n文本：【还活着】",
        "t1",
    );
    // Q074 同款：函数内 错： 抛出、外层接住；后续正常调用
    assert_real_matches_vm(
        "函数 查年龄(n) {\n  如果 n < 0 或 n > 150 {\n    错：【年龄不合法】\n  }\n  结果 真\n}\n尝试 {\n  查年龄(-1)\n} 接住 (错误) {\n  文本：错误\n}\n查年龄(20)\n文本：【通过】",
        "t2",
    );
    // 跨帧接住＋递归护栏预算完整恢复（接住后再 1999 层活、死线形态见模拟器围栏）
    assert_real_matches_vm(
        "函数 危(n) { 如果 n == 1 { 错：【内部失事】 } 结果 1 }\n函数 奇(n) { 如果 n == 0 { 结果 真 } 结果 偶(n - 1) }\n函数 偶(n) { 如果 n == 0 { 结果 假 } 结果 奇(n - 1) }\n尝试 { 危(1) } 接住 (e) { 文本：e }\n文本：奇(1999)",
        "t3",
    );
    // 错： 非文字 → fmt_top 形消息（D023）
    assert_real_matches_vm("尝试 { 错：[1, 2] } 接住 (e) { 文本：e }", "t4");
    // 未接住（catch 内再抛）→ exit 127 + 同键 stderr
    let src5 = "尝试 { 1/0 } 接住 (e) { 文本：1/0 }";
    let (vmout, err) = vm_run(src5);
    let msg = err.expect_err("VM 应死于除以零");
    assert!(vmout.is_empty());
    assert!(msg.contains("除以零"), "VM 实得 {}", msg);
    let r = real_of(src5, "t5");
    assert_eq!(r.code, 127, "t5 未接住退出码");
    assert!(r.out.is_empty(), "t5 不应有 stdout");
    assert!(
        String::from_utf8_lossy(&r.err).contains("除以零"),
        "t5 真机 stderr 实得 {:?}",
        String::from_utf8_lossy(&r.err)
    );
}

/// 真机诊断路径：除以零（exit 127 + stderr 同文）与递归护栏 2001 层（双端同形）
#[test]
fn real_diagnostics_and_guardrails() {
    if !wsl_ok() {
        return;
    }
    let (vmout, err) = vm_run("文本：1/0");
    let msg = err.expect_err("VM 应报除以零");
    assert!(msg.contains("除以零"), "VM 实得 {}", msg);
    assert!(vmout.is_empty());
    let r = real_of("文本：1/0", "d1");
    assert_eq!(r.code, 127, "诊断路径退出码");
    assert!(r.out.is_empty(), "诊断不应有 stdout");
    let em = String::from_utf8_lossy(&r.err);
    assert!(em.contains("除以零"), "真机 stderr 实得 {}", em);

    let deep = concat!(
        "函数 是奇(n) { 如果 n == 0 { 结果 false } 结果 是偶(n - 1) }\n",
        "函数 是偶(n) { 如果 n == 0 { 结果 true } 结果 是奇(n - 1) }\n",
        "文本：是偶(2000)\n",
    );
    let m2 = vm_run(deep).1.expect_err("VM 应报递归过深");
    assert!(
        m2.contains("递归过深（栈 2001 层") && m2.contains("顶层 是奇"),
        "VM 实得 {}",
        m2
    );
    let r2 = real_of(deep, "d2");
    assert_eq!(r2.code, 127);
    let e2 = String::from_utf8_lossy(&r2.err);
    assert!(
        e2.contains("递归过深（栈 2001 层") && e2.contains("顶层 是奇"),
        "真机实得 {}",
        e2
    );
}

/// 乘方 ^ 已于 M5a 实装（i64 域）——原编译期拒绝围栏退役为归位验证
/// （特例族/围栏差分见 phase4_native m5_bigint_green；升格归 M5b）
#[test]
fn pow_implemented_m5a() {
    let lexed = lexer::lex("文本：2 ^ 10").unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let img = native::compile_native(&fp)
        .unwrap_or_else(|d| panic!("Pow 应已实装（M5a），实得 {}", d))
        .img;
    std::fs::write(wsldir().join("p10.elf"), &img).unwrap();
    // 编译面（M5a 实装）与真机面分离：WSL 缺席只跳执行，不跳编译断言
    // （2026-10-28：本测试曾是 14 个真机测试里唯一缺守卫者——无 WSL 环境整套必红）
    if !wsl_ok() {
        return;
    }
    let r = run_real("p10");
    assert_eq!(r.code, 0);
    assert_eq!(r.out, b"1024\n", "2^10 真机");
}

/// 真机裁决 M7 浮点乘方：负指数倒数 / 浮点底 / 整值浮点指数 / 0 底负指数溢出 die /
/// 非整指数与超界 die——均与 VM 逐字（powf_int 三端同构）。
#[test]
fn real_powf_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "文本：2 ^ -1\n文本：2.5 ^ 2\n文本：2.5 ^ -2\n文本：(0 - 2) ^ -3",
        "pf1",
    );
    assert_real_matches_vm(
        "文本：2 ^ 3.0\n文本：2 ^ -3.0\n文本：0.5 ^ -1.0\n文本：1 ^ -100",
        "pf2",
    );
    assert_real_diag_matches_vm("文本：0 ^ -1", "pf3", "浮点结果溢出");
    assert_real_diag_matches_vm("文本：2 ^ 0.5", "pf4", "指数须为整数");
    assert_real_diag_matches_vm("文本：2 ^ 18446744073709551616", "pf5", "指数过大");
}

/// 真机裁决 M9a 浮点取余（M2 台账清偿）：rt_fmod 尾数分解 == VM ops::floor_op
/// 逐位——符号矩阵／混合整浮／精确整除对消零／巨指数差／次正规／y=±inf 的
/// floor 奇性／x=inf → NaN。取样自 phase4_native::m9_fmod_enrolled——真机层
/// 为其升级裁决。
#[test]
fn real_fmod_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "文本：7.5 % 2.0\n文本：(0 - 7.5) % 2.0\n文本：7.5 % (0 - 2.0)\n文本：(0 - 7.5) % (0 - 2.0)",
        "fm1",
    );
    assert_real_matches_vm(
        "文本：7 % 2.0\n文本：7.5 % 2\n文本：(0 - 7) % 2.0\n文本：2.5 % 1.25\n文本：1e300 % 3.0",
        "fm2",
    );
    // D042 勘误批（2026-10-31 ㊀）：inf 无入口——旧 fm3 的 y=inf/x=inf 矩阵随
    // // 溢出封哨而不可达，翻转为 die 同形（真机 exit 127 == VM 同文）
    let src_f3 = "文本：3.0 % (1e308 // 1e-308)";
    let (vmout, err) = vm_run(src_f3);
    let msg = err.expect_err("VM 应死于浮点溢出");
    assert!(vmout.is_empty());
    assert!(msg.contains("浮点结果溢出"), "VM 实得 {}", msg);
    let rf3 = real_of(src_f3, "fm3");
    assert_eq!(rf3.code, 127, "fm3 浮点溢出退出码");
    assert!(rf3.out.is_empty(), "fm3 不应有 stdout");
    assert!(
        String::from_utf8_lossy(&rf3.err).contains("浮点结果溢出"),
        "fm3 真机 stderr 实得 {:?}",
        String::from_utf8_lossy(&rf3.err)
    );
    assert_real_matches_vm("文本：7e-310 % 2e-310\n文本：1e-323 % 5e-324", "fm4");
}

/// 真机裁决 M9b 字符串家族：章 S 取样（查找码点序／切分空段／替换不重叠／
/// 去空白 ASCII 域／大小写 CJK 原样／开头是结尾是）——native == VM 逐字。
/// 取样自 phase4_native::m9b_strings_green（模拟器层）——真机层为其升级裁决。
#[test]
fn real_strings_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "文本：查找(【你好，世界，你好】, 【世界】)\n文本：查找(【你好世界】, 【梦】)\n文本：查找(【你好】, 【】)",
        "st1",
    );
    assert_real_matches_vm(
        "文本：切分(【a::b::c】, 【::】)\n名 p = 切分(【a,,b,】, 【,】)\n文本：长度(p)\n文本：p【2】",
        "st2",
    );
    assert_real_matches_vm(
        "文本：替换(【黑白黑白黑白】, 【黑】, 【白】)\n文本：替换(【aaa】, 【aa】, 【b】)\n文本：去空白(【 你好 】)\n文本：长度(去空白(【　全角　】))",
        "st3",
    );
    assert_real_matches_vm(
        "文本：大写(【Abc 你好 xYz】)\n文本：小写(【AbC 你好 xYz】)\n文本：开头是(【你好世界】, 【你好】)\n文本：结尾是(【】, 【你】)",
        "st4",
    );
}

/// 真机裁决 M9b-2 文转数：整数族（符号/下划线/越界 BIG）＋语法 die 同文。
#[test]
fn real_tonum_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "文本：文转数(【42】)
文本：文转数(【-7】)
文本：文转数(【1_000】)
文本：文转数(【9223372036854775808】)",
        "tn1",
    );
    assert_real_diag_matches_vm("文本：文转数(【5.】)", "tn2", "文转数 需要合法的数");
    // —— M9b-3 浮点族：正确舍入/次正规/下溢/溢出 die ——
    assert_real_matches_vm(
        "文本：文转数(【1.5】)\n文本：文转数(【-2.5】)\n文本：文转数(【1.5e2】)\n文本：文转数(【1e2】)",
        "tn3",
    );
    assert_real_matches_vm(
        "文本：文转数(【1e-400】)\n文本：文转数(【2.5e-1】)\n文本：文转数(【0.1】)",
        "tn4",
    );
    assert_real_diag_matches_vm("文本：文转数(【1e309】)", "tn5", "浮点超出范围");
}

/// 真机裁决 M5b bignum 升格族：加减乘溢出升格 / BIG 字面量与打印 / divmod（floor、
/// 多肢商、商 0、min÷−1）/ 真除与混合浮点 / 判等与比较（含 big×float 与对消零）/
/// pow（升格、负大底、特例先于指数域、est 与指数守卫）/ LoopStep 跨 MAX 与 BIG 界 /
/// FuseBin 复合赋值 / 除零诊断同文。
/// 取样自 phase4_native::m5b_bigint_green（模拟器层）——真机层为其升级裁决。
#[test]
fn real_bignum_matches_vm() {
    if !wsl_ok() {
        return;
    }
    // 升格差分：MAX± 边界与途中升格（25!）
    assert_real_matches_vm(
        "文本：9223372036854775807 + 1\n文本：9223372036854775807 * 2\n名 f = 1\n循环 i 从 1 到 25 { f *= i }\n文本：f",
        "g1",
    );
    assert_real_matches_vm(
        "名 m = 0 - 9223372036854775807 - 1\n文本：m\n文本：0 - m\n文本：-m",
        "g2",
    );
    // BIG 字面量 / 打印 / 模板槽 / 容器嵌套
    assert_real_matches_vm(
        "文本：123456789012345678901234567890\n名 a = 123456789012345678901234567890\n文本：a + 1\n文本：a * a\n文本：【{2 ^ 100}】\n文本：[2 ^ 100, 【x】]",
        "g3",
    );
    // divmod：多肢商 / 负 floor / min÷−1 / 商 0 / 零
    assert_real_matches_vm(
        "文本：(2 ^ 100) // (2 ^ 70)\n文本：(2 ^ 100) % (2 ^ 70)\n文本：(0 - 2 ^ 100) // 7\n文本：(0 - 2 ^ 100) % 7",
        "g4",
    );
    assert_real_matches_vm(
        "名 m = 0 - 9223372036854775807 - 1\n文本：m // (0 - 1)\n文本：m % (0 - 1)\n文本：7 // (2 ^ 70)\n文本：7 % (2 ^ 70)\n文本：0 // (2 ^ 70)",
        "g5",
    );
    // 真除与混合浮点（to_f64 路径；2^100+0.5 曾打 "-0"）
    assert_real_matches_vm(
        "文本：(2 ^ 100) / 3\n文本：(2 ^ 100) + 0.5\n文本：1e30 + 1\n名 m = 0 - 9223372036854775807 - 1\n文本：m / (0 - 1)",
        "g6",
    );
    // 判等与比较：big×big / big×int / big×float / 对消零 / 序 / 容器深相等
    assert_real_matches_vm(
        "文本：2 ^ 100 == 2 ^ 100\n文本：2 ^ 100 != 2 ^ 99\n文本：2 ^ 100 > 2 ^ 99\n文本：(0 - 2 ^ 100) < (0 - 2 ^ 99)\n文本：5 == 2 ^ 100",
        "g7",
    );
    assert_real_matches_vm(
        "文本：2 ^ 63 == 9223372036854775808.0\n文本：2 ^ 100 == 1.2676506002282294e30\n文本：2 ^ 100 == 1.268e30\n文本：(2 ^ 100) + (0 - 2 ^ 100) == 0\n文本：(2 ^ 100) < 1e31\n文本：(2 ^ 100) < 1e30",
        "g8",
    );
    assert_real_matches_vm(
        "文本：含([2 ^ 100, 1], 2 ^ 100)\n文本：[2 ^ 70] == [2 ^ 70]\n文本：{【k】: 2 ^ 70} == {【k】: 2 ^ 70}",
        "g9",
    );
    // pow：中间平方溢出升格 / 大底 / 负大底奇次 / 特例先于指数域 / 两围栏
    assert_real_matches_vm(
        "文本：(2 ^ 62) ^ 3\n文本：(2 ^ 70) ^ 2\n文本：(0 - 2 ^ 33) ^ 3\n文本：1 ^ 18446744073709551616\n文本：0 ^ 18446744073709551616",
        "g10",
    );
    assert_real_diag_matches_vm("文本：2 ^ 18446744073709551616", "g11", "指数过大");
    assert_real_diag_matches_vm("文本：(2 ^ 70) ^ 40000000", "g12", "结果过大");
    assert_real_diag_matches_vm("文本：2 ^ 9223372036854775807", "g13", "结果过大");
    // 除零序（VM 先查 y 后转换）与 空 比较诊断
    assert_real_diag_matches_vm("文本：(2 ^ 100) / 0", "g14", "除以零");
    assert_real_diag_matches_vm("文本：(2 ^ 100) // 0.0", "g15", "除以零");
    assert_real_diag_matches_vm("文本：空 < 1", "g16", "空 不能参与比较");
    // LoopStep：INT 起步跨 MAX 升格 / BIG 字面量界 / BIG 起步 / 计数
    assert_real_matches_vm(
        "循环 i 从 9223372036854775806 到 9223372036854775809 { 文本：i }\n名 s = 0\n循环 i 从 9223372036854775806 到 9223372036854775808 { s += 1 }\n文本：s",
        "g17",
    );
    assert_real_matches_vm(
        "循环 i 从 1180591620717411303424 到 1180591620717411303426 { 文本：i % 10 }",
        "g18",
    );
    // FuseBin：BIG 复合赋值与 Pow 双名字形
    assert_real_matches_vm(
        "名 x = 2 ^ 70\nx += 1\nx *= 3\n文本：x\n名 y = 2\ny ^= 70\n文本：y",
        "g19",
    );
}
/// 真机裁决 M6 收编：Q082 听见参数（真实传参 我/的/梦）与 Q083 标准输入
///（printf 管道）逐字 == 题集意向（题面按题集左栏原文手写内联，与
/// phase4_native 的题集抽取版互为双写互证）。
#[test]
fn real_q082_q083_enrolled() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    // —— Q082：带三参执行 ——
    {
        let lexed = lexer::lex("循环 参数 于 参数表() {\n  文本：参数\n}").unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let img = native::compile_native(&fp).unwrap().img;
        std::fs::write(dir.join("q082.elf"), &img).unwrap();
        let script = format!(
            "cd {m} && timeout 30 ./q082.elf 我 的 梦 > q082.real.out 2> q082.real.err; echo EXIT:$?",
            m = mnt
        );
        let o = Command::new("wsl")
            .args([
                "-d",
                &common::wsl_distro(),
                "-e",
                "/bin/busybox",
                "sh",
                "-c",
                &script,
            ])
            .output()
            .expect("wsl 调用失败");
        let txt = String::from_utf8_lossy(&o.stdout);
        assert!(txt.contains("EXIT:0"), "Q082 真机退出码：{}", txt);
        let out = std::fs::read(dir.join("q082.real.out")).unwrap_or_default();
        assert_eq!(out, "我\n的\n梦\n".as_bytes(), "Q082：真机 != 意向");
    }
    // —— Q083：stdin 管道 ——
    {
        let lexed = lexer::lex("名 回 = 读行()\n文本：【你说：】 + 回").unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let img = native::compile_native(&fp).unwrap().img;
        std::fs::write(dir.join("q083.elf"), &img).unwrap();
        let script = format!(
            "cd {m} && printf '你好\\n' | timeout 30 ./q083.elf > q083.real.out 2> q083.real.err; echo EXIT:$?",
            m = mnt
        );
        let o = Command::new("wsl")
            .args([
                "-d",
                &common::wsl_distro(),
                "-e",
                "/bin/busybox",
                "sh",
                "-c",
                &script,
            ])
            .output()
            .expect("wsl 调用失败");
        let txt = String::from_utf8_lossy(&o.stdout);
        assert!(txt.contains("EXIT:0"), "Q083 真机退出码：{}", txt);
        let out = std::fs::read(dir.join("q083.real.out")).unwrap_or_default();
        assert_eq!(out, "你说：你好\n".as_bytes(), "Q083：真机 != 意向");
    }
    // 沙箱清理
    for f in [
        "q082.elf",
        "q082.real.out",
        "q082.real.err",
        "q083.elf",
        "q083.real.out",
        "q083.real.err",
    ] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}

/// 真机裁决 S5-1 前置债三件（章 T）：位运算族（基本/打包拆包/算术右移/MIN 恰达界）
/// ＋字节 IO（往返/空文件/深相等复原）＋字符（1/3/4 字节 UTF-8）。
/// 取样自 phase4_native::s5_1_prereq_green——真机层为其升级裁决。
#[test]
fn real_s5_1_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "文本：位与(12, 10)\n文本：位或(12, 10)\n文本：位异或(12, 10)\n文本：位反(5)\n文本：位反(-1)",
        "s5b1",
    );
    assert_real_matches_vm(
        "文本：左移(3, 4)\n文本：右移(-7, 1)\n文本：右移(-1, 63)\n名 w = 位或(位或(左移(65, 24), 左移(66, 16)), 位或(左移(67, 8), 68))\n文本：w\n文本：右移(w, 24)\n文本：位与(w, 255)",
        "s5b2",
    );
    assert_real_matches_vm("文本：左移(-4611686018427387904, 1)", "s5b3");
    assert_real_diag_matches_vm("文本：左移(1, 63)", "s5b4", "左移 超出 64 位范围");
    assert_real_diag_matches_vm(
        "文本：位与(2 ^ 100, 1)",
        "s5b5",
        "位与 的参数需要 64 位内的整数",
    );
    assert_real_diag_matches_vm("文本：左移(1, 64)", "s5b6", "左移 的位数需要 0..63 的整数");
    assert_real_matches_vm(
        "文本：字符(65)\n文本：字符(20013)\n文本：字符(128512)\n文本：长度(字符(128512))",
        "s5ch1",
    );
    assert_real_diag_matches_vm("文本：字符(55296)", "s5ch2", "字符 的码点超出 Unicode 范围");
    assert_real_matches_vm(
        "文本：位与(文转数(【12】), 10)\n文本：位或(文转数(【4294967296】), 1)\n文本：右移(文转数(【-4294967296】), 8)\n文本：字符(文转数(【65】))",
        "s5b7",
    );
    assert_real_matches_vm(&common::sandbox_io(
        "写字节(【梦.bin】, 列(72, 105, 200))\n名 b = 读字节(【梦.bin】)\n文本：长度(b)\n文本：b【0】 + b【1】 + b【2】\n写字节(【梦2.bin】, 列())\n文本：长度(读字节(【梦2.bin】))\n名 原 = 列(1, 2, 3)\n写字节(【梦3.bin】, 原)\n文本：读字节(【梦3.bin】) == 原",
        "real",
        &["梦.bin", "梦2.bin", "梦3.bin"],
    ),
        "s5io1",
    );
    assert_real_diag_matches_vm(
        &common::sandbox_io("写字节(【梦.bin】, 列(1, 256))", "real", &["梦.bin"]),
        "s5io2",
        "写字节 的字节需要 0..255 的整数",
    );
}

/// 0.x 台账清偿（2026-11-01）真机层：随机 span die 同文＋p4 用户函数胜内置
/// ＋p3 未定义 die——ledger_repay 围栏的真机升级裁决
#[test]
fn real_ledger_repay_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_diag_matches_vm(
        "文本：随机(-1, 9223372036854775807)",
        "lr1",
        "随机的范围过大",
    );
    assert_real_diag_matches_vm(
        "文本：随机(-9223372036854775808, 9223372036854775807)",
        "lr2",
        "随机的范围过大",
    );
    assert_real_matches_vm(
        "函数 f(a) { 结果 长度(a) }
函数 长度(x) { 结果 999 }
文本：f([1,2,3])",
        "lr3",
    );
    assert_real_diag_matches_vm(
        "文本：长度([1,2])
函数 长度(x) { 结果 0 }",
        "lr4",
        "未定义的变量：长度",
    );
}

/// D108 排序真机抽样（与 native d108_sort_native 模拟器全覆盖互补，真机抽主干）：
/// 数值序（INT/FLT/BIG 混排含交换路径）＋返回 空、码点序＋原地别名、混型 die 同文
#[test]
fn real_d108_sort_matches_vm() {
    if !wsl_ok() {
        return;
    }
    assert_real_matches_vm(
        "名 a = [5, 2, 9, 1, 7]
排序(a)
文本：a
名 b = [3.5, 2, 10, -1]
排序(b)
文本：b
名 d = [9223372036854775807, 9223372036854775808, 1]
排序(d)
文本：d
文本：排序(a)",
        "srt1",
    );
    assert_real_matches_vm(
        "名 w = [【banana】, 【apple】, 【cherry】]
排序(w)
文本：w
名 x = [【b】, 【a】, 【B】]
排序(x)
文本：x
名 y = [【10】, 【9】, 【2】]
排序(y)
文本：y
名 r = [3, 1]
名 r2 = r
排序(r)
文本：r2",
        "srt2",
    );
    assert_real_diag_matches_vm("文本：排序([1, 【a】])", "srt3", "数 与 文字 不能比大小");
    // D108b 键形：稳定＋内置作键＋强保证（键混型）
    assert_real_matches_vm(
        "名 项 = [[【a】, 2], [【b】, 1], [【c】, 2]]
排序(项, 函数(p) { 结果 p[1] })
文本：项
名 词 = [【abc】, 【a】, 【bb】]
排序(词, 长度)
文本：词
名 混 = [3, 1, 【x】]
尝试 { 排序(混, 函数(x) { 结果 x }) } 接住 (e) { 文本：e }
文本：混",
        "srt4",
    );
}

/// D189：实路径（realpath）——真机内核面。库形态纯组合（是链接→读链接→判在）
/// 在真内核上的 readlink/stat/faccessat 走查：链接链／「..」展开后消／链接目录／
/// 环／缺失。断言用「== 路径.绝对(...)」与错文关键词——路径前缀随机器，不做
/// 逐字绝对路径。夹具由 WSL 侧 ln -s 建（DrvFs 可建可读；Windows 侧无特权不入户）。
#[test]
fn real_d189_realpath() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let prep = format!(
        "cd {m} && rm -rf d189 && mkdir -p d189/sub && echo x > d189/sub/f.txt \
         && ln -s sub/f.txt d189/链接 && ln -s sub d189/链接目录 \
         && ln -s 环B d189/环A && ln -s 环A d189/环B && echo PREP_OK",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &prep,
        ])
        .output()
        .expect("wsl 调用失败");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("PREP_OK"),
        "D189 夹具预置失败：{:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    let src = concat!(
        "库 路径 = 【库/路径.tsnow】\n",
        "文本：路径.实路径(【d189/链接】) == 路径.绝对(【d189/sub/f.txt】)\n",
        "文本：路径.实路径(【d189/链接目录/../sub/f.txt】) == 路径.绝对(【d189/sub/f.txt】)\n",
        "文本：路径.实路径(【d189/链接目录】) == 路径.绝对(【d189/sub】)\n",
        "文本：路径.实路径(【d189/../d189/./sub/f.txt】) == 路径.绝对(【d189/sub/f.txt】)\n",
        "文本：路径.实路径(【】) == 路径.绝对(【】)\n",
        "尝试 { 路径.实路径(【d189/环A】) } 接住 (e) { 文本：查找(e, 【链接过多】) != -1 }\n",
        "尝试 { 路径.实路径(【d189/无】) } 接住 (e) { 文本：查找(e, 【不存在】) != -1 }\n",
        "尝试 { 路径.实路径(【d189/sub/f.txt/..】) } 接住 (e) { 文本：查找(e, 【不是目录】) != -1 }\n",
    );
    let r = real_of(src, "d189_realpath");
    assert_eq!(r.code, 0, "真机退出码：{:?}", String::from_utf8_lossy(&r.err));
    assert!(
        r.err.is_empty(),
        "不应有 stderr：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    let want = "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    assert_eq!(String::from_utf8_lossy(&r.out), want);
}

/// D193：权限谓词——真机内核 faccessat mode 面。**真机以 root 跑（uid 0）**——
/// POSIX root 语义：R_OK/W_OK 对常规文件恒真（仅 X_OK 受「任一执行位」规则），
/// 故 W 负面只在 emu（ro 集）与宿主（只读属性）可测——三端各测其可测面（E05
/// 环境无关意向同律）。真机面：X_OK 三态（755 真／644·444 假）＋root W/R 恒真
/// ＋不存在三假。意向钉死代 VM 基线（夹具在 WSL 侧 chmod，宿主 VM cwd 无此物）。
#[test]
fn real_d193_permissions() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let prep = format!(
        "cd {m} && rm -f d193只读.txt d193可执行.txt d193常规.txt \
         && printf 'r' > d193只读.txt && chmod 444 d193只读.txt \
         && printf 'x' > d193可执行.txt && chmod 755 d193可执行.txt \
         && printf 'p' > d193常规.txt && chmod 644 d193常规.txt && echo PREP_OK",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &prep,
        ])
        .output()
        .expect("wsl 调用失败");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("PREP_OK"),
        "D193 夹具预置失败：{:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    let src = concat!(
        "文本：可读(【d193只读.txt】)\n",
        "文本：可写(【d193只读.txt】)\n",
        "文本：可执行(【d193只读.txt】)\n",
        "文本：可读(【d193可执行.txt】)\n",
        "文本：可写(【d193可执行.txt】)\n",
        "文本：可执行(【d193可执行.txt】)\n",
        "文本：可执行(【d193常规.txt】)\n",
        "文本：可读(【d193绝不存在】)\n",
        "文本：可写(【d193绝不存在】)\n",
        "文本：可执行(【d193绝不存在】)\n",
    );
    let r = real_of(src, "d193_permissions");
    assert_eq!(r.code, 0, "真机退出码：{:?}", String::from_utf8_lossy(&r.err));
    assert!(
        r.err.is_empty(),
        "不应有 stderr：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    let want = "true\ntrue\nfalse\ntrue\ntrue\ntrue\nfalse\nfalse\nfalse\nfalse\n";
    assert_eq!(String::from_utf8_lossy(&r.out), want);
}

/// D196 运行（第 67 对）：**真机端到端**——pipe/fork/dup2/execve/wait4 的真实内核
/// 裁决（emu 三支柱只证模拟器自洽；D177 教训：自洽错误唯真机可破）。
/// 子体＝本套自产 ELF（d196子.elf，静态链，execve 直连）；宿主/emu 同判面见
/// tiku d196_run_host 与 native d196_run_native。断言：出口码 0／子输出原样＋
/// 打印补换行／二元组长度／spawn 失败 die「运行失败」（预检 faccessat）／
/// 信号终止 → 负码（busybox sh 自杀 SIGTERM → -15）。
#[test]
fn real_d196_run() {
    if !wsl_ok() {
        return;
    }
    // 子体：一行输出（尾换行由子程序自己产生）
    let child = real_of("文本：【你好，进程】\n", "d196子");
    assert_eq!(
        child.code,
        0,
        "子体真机退出码：{:?}",
        String::from_utf8_lossy(&child.err)
    );
    let src = concat!(
        "名 r = 运行(【d196子.elf】, [])\n",
        "文本：r【0】\n",
        "文本：r【1】\n",
        "文本：长度(r) == 2\n",
        "尝试 { 运行(【d196绝不存在】, []) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【/bin/busybox】, [【sh】, 【-c】, 【printf '\\\\377'】]) } 接住 (e, 码) { 文本：码 }\n",
        "名 s = 运行(【/bin/busybox】, [【sh】, 【-c】, 【kill -TERM $$】])\n",
        "文本：s【0】 < 0\n",
    );
    let r = real_of(src, "d196_run");
    assert_eq!(
        r.code,
        0,
        "真机退出码：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    let want = "0\n你好，进程\n\ntrue\n运行失败\n非UTF8\ntrue\n";
    assert_eq!(String::from_utf8_lossy(&r.out), want);
}

/// D213 进程面二（第 70 对——出口；真机端到端）：
/// ①exit 127 与 spawn 失败自此可分（D196 记账清偿的机器判据——旧形同 127
/// 不可分，error pipe 立后 spawn 失败 die「运行失败」而真 127 如实回）；
/// ②出口 替换语义：出口(/bin/echo) 后程序体不再续行（echo 输出即本进程输出）。
#[test]
fn real_d213_exit_and_pipe() {
    if !wsl_ok() {
        return;
    }
    // ①真 exit 127：busybox sh -c "exit 127" → 码 127 如实回（errpipe EOF 面）
    let src127 = concat!(
        "名 s = 运行(【/bin/busybox】, [【sh】, 【-c】, 【exit 127】])
",
        "文本：s【0】
",
    );
    let r = real_of(src127, "d213_exit127");
    assert_eq!(r.code, 0, "真机退出码：{:?}", String::from_utf8_lossy(&r.err));
    assert_eq!(String::from_utf8_lossy(&r.out), "127
", "真 exit 127 如实回");
    // ②spawn 失败（缺文件且预检过的 TOCTOU 形——faccessat 预检过但 execve 失败
    // 的窄面不易真机构造——以预检面 fail-fast 补）：缺文件 → die 运行失败（码）
    let srcmiss = "尝试 { 运行(【d213绝不存在】, []) } 接住 (e, 码) { 文本：码 }
";
    let r2 = real_of(srcmiss, "d213_miss");
    assert_eq!(r2.code, 0, "真机退出码：{:?}", String::from_utf8_lossy(&r2.err));
    assert_eq!(String::from_utf8_lossy(&r2.out), "运行失败
", "spawn 失败码");
    // ③出口 替换：echo 输出即本进程 stdout；出口 后的行不执行（映像覆盖）
    let child = real_of("文本：【你好，出口】
", "d213子");
    assert_eq!(child.code, 0, "子体构建：{:?}", String::from_utf8_lossy(&child.err));
    let srcex = concat!(
        "出口(【d213子.elf】, [])
",
        "文本：【不应到这】
",
    );
    let r3 = real_of(srcex, "d213_exit");
    assert_eq!(r3.code, 0, "出口退出码：{:?}", String::from_utf8_lossy(&r3.err));
    assert_eq!(
        String::from_utf8_lossy(&r3.out),
        "你好，出口
",
        "出口 替换语义（子输出即本进程输出；续行不执行）"
    );
    assert!(
        !String::from_utf8_lossy(&r3.out).contains("不应到这"),
        "出口 后续行不得执行"
    );
}

/// D258 补遗题真机面（题集程序逐字——EXTERNAL 四题里的 Q085/E12/E14；Q086 的 stderr 面
/// 由 m6_d258_external_enrolled 宿主子进程＋emu 双钉，真机同形不另设）：
/// ①Q085 标准输入·批式读入：stdin 重定向「甲\n乙\n」→ 意向（行界律：尾终止符不产空行）；
/// ②E12 是链接·读链接：WSL 侧 ln -s 夹具（相对链／断链）——lstat 不跟随与 readlink 原文在真内核；
/// ③E14 出口：execve 替换解释器自身——busybox echo 输出即本进程输出、续行不执行；失败可接住续行。
#[test]
fn real_d258_stdin_spec() {
    if !wsl_ok() {
        return;
    }
    let cases = common::extract_cases();
    let c = cases
        .iter()
        .find(|c| c.id == "Q085")
        .expect("题集应含 Q085");
    let lexed = lexer::lex(&c.program).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let img = native::compile_native(&bytecode::compile(&stmts))
        .unwrap_or_else(|d| panic!("D258 原生编译: {}", d))
        .img;
    let dir = wsldir();
    std::fs::write(dir.join("d258_stdin.elf"), &img).unwrap();
    std::fs::write(dir.join("d258_stdin.in"), "甲\n乙\n".as_bytes()).unwrap();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let script = format!(
        "cd {m} && timeout 30 ./d258_stdin.elf < d258_stdin.in > d258_stdin.real.out 2> d258_stdin.real.err; echo EXIT:$?",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    let code = txt
        .lines()
        .find_map(|l| l.strip_prefix("EXIT:"))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    assert_eq!(
        code,
        0,
        "Q085 真机退出码：{:?} / {:?}",
        txt,
        String::from_utf8_lossy(&o.stderr)
    );
    let out = std::fs::read(dir.join("d258_stdin.real.out")).unwrap_or_default();
    let err = std::fs::read(dir.join("d258_stdin.real.err")).unwrap_or_default();
    assert!(
        err.is_empty(),
        "Q085 不应有 stderr：{:?}",
        String::from_utf8_lossy(&err)
    );
    assert_eq!(
        out,
        format!("{}\n", c.expected).as_bytes(),
        "Q085 真机 != 意向"
    );
}

/// D258 补遗题真机面②：E12 是链接·读链接——WSL 侧 ln -s 建「链接→目标.txt（相对）」与
/// 「断链→不存在」（DrvFs 可建可读；Windows 侧无特权不建链——D189 先例）；题集程序逐字：
/// 是链接 两者皆真（lstat 不跟随）、判在 断链假（跟随）、读链接 返回存储原文、非链接 die 可接住。
#[test]
fn real_d258_symlink_spec() {
    if !wsl_ok() {
        return;
    }
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let prep = format!(
        "cd {m} && rm -rf d258 && mkdir -p d258 && echo hello > d258/目标.txt \
         && ln -s 目标.txt d258/链接 && ln -s 不存在 d258/断链 && echo PREP_OK",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &prep,
        ])
        .output()
        .expect("wsl 调用失败");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("PREP_OK"),
        "D258 夹具预置失败：{:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    let cases = common::extract_cases();
    let c = cases
        .iter()
        .find(|c| c.id == "E12")
        .expect("题集应含 E12");
    let r = real_of(&c.program, "d258_link");
    assert_eq!(r.code, 0, "E12 真机退出码：{:?}", String::from_utf8_lossy(&r.err));
    assert!(
        r.err.is_empty(),
        "E12 不应有 stderr：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    assert_eq!(
        String::from_utf8_lossy(&r.out),
        format!("{}\n", c.expected),
        "E12 真机 != 意向"
    );
}

/// D258 补遗题真机面③：E14 出口——execve 替换解释器自身（真内核 busybox）：失败 die
/// 「出口失败」可接住续行；成功后无返回——续行「不可达」不出现，echo 输出即本进程 stdout。
#[test]
fn real_d258_exit_spec() {
    if !wsl_ok() {
        return;
    }
    let cases = common::extract_cases();
    let c = cases
        .iter()
        .find(|c| c.id == "E14")
        .expect("题集应含 E14");
    let r = real_of(&c.program, "d258_exit");
    assert_eq!(r.code, 0, "E14 真机退出码（busybox echo 0）：{:?}", String::from_utf8_lossy(&r.err));
    assert!(
        r.err.is_empty(),
        "E14 不应有 stderr：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    assert_eq!(
        String::from_utf8_lossy(&r.out),
        format!("{}\n", c.expected),
        "E14 真机 != 意向（续行不得执行）"
    );
}

/// D200 环境写面（真内核）：设/删/空值/子进程继承/名先验。
#[test]
fn real_d200_env_write() {
    if !wsl_ok() {
        return;
    }
    let child = real_of("文本：环境变量(【D200CHILD】, 【缺】)\n", "d200子");
    assert_eq!(
        child.code,
        0,
        "子体真机退出码：{:?}",
        String::from_utf8_lossy(&child.err)
    );
    let src = concat!(
        "设环境变量(【D200CHILD】, 【子值】)\n",
        "文本：环境变量(【D200CHILD】)\n",
        "设环境变量(【D200EMPTY】, 【】)\n",
        "文本：长度(环境变量(【D200EMPTY】))\n",
        "名 r = 运行(【d200子.elf】, [])\n",
        "文本：r【1】\n",
        "删环境变量(【D200CHILD】)\n",
        "文本：含(环境列(), 【D200CHILD】)\n",
        "尝试 { 设环境变量(【】, 【x】) } 接住 (e, 码) { 文本：码 }\n",
        "删环境变量(【D200绝不存在】)\n",
        "文本：【幂等】\n",
    );
    let r = real_of(src, "d200_real");
    assert_eq!(
        r.code,
        0,
        "真机退出码：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    let want = "子值\n0\n子值\n\nfalse\n环境变量无效\n幂等\n";
    assert_eq!(String::from_utf8_lossy(&r.out), want);
}

/// D201 运行选项（真内核）：环境合并（execve envp 实参——子可见）＋重复名
/// 后者胜＋父进程环境零变动＋目录（chdir＋裸名相对目录解析——dirfd 预检与
/// 子 chdir+execve 同一条内核路径）＋坏目录/坏名 die 面。
#[test]
fn real_d201_run_options() {
    if !wsl_ok() {
        return;
    }
    let child = real_of(
        "文本：环境变量(【D201A】, 【缺】)\n文本：环境变量(【D201B】, 【缺】)\n",
        "d201子",
    );
    assert_eq!(
        child.code,
        0,
        "子体真机退出码：{:?}",
        String::from_utf8_lossy(&child.err)
    );
    let child_dir = real_of("文本：结尾是(当前目录(), 【d201目】)\n", "d201目子");
    assert_eq!(
        child_dir.code,
        0,
        "目录子体真机退出码：{:?}",
        String::from_utf8_lossy(&child_dir.err)
    );
    let src = concat!(
        "设环境变量(【D201A】, 【旧】)\n",
        "名 r1 = 运行(【d201子.elf】, [], [[【D201A】, 【新】], [【D201B】, 【加】]])\n",
        "文本：r1【1】\n",
        "文本：环境变量(【D201A】)\n",
        "名 r2 = 运行(【d201子.elf】, [], [[【D201A】, 【一】], [【D201A】, 【二】]])\n",
        "文本：r2【1】\n",
        "名 r3 = 运行(【d201子.elf】, [], 空)\n",
        "文本：r3【1】\n",
        // 沙箱可重入：上轮残留目录先清（删目录非空即死——先删文件）
        "如果 是目录(【d201目】) { 删文件(【d201目/目子.elf】) 删目录(【d201目】) }\n",
        "建目录(【d201目】)\n",
        "改名(【d201目子.elf】, 【d201目/目子.elf】)\n",
        "名 r4 = 运行(【目子.elf】, [], 空, 【d201目】)\n",
        "文本：r4【1】\n",
        "尝试 { 运行(【d201子.elf】, [], 空, 【d201绝不存在目】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【d201子.elf】, [], [[【a=b】, 【v】]]) } 接住 (e, 码) { 文本：码 }\n",
    );
    let r = real_of(src, "d201_real");
    assert_eq!(
        r.code,
        0,
        "真机退出码：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    // 子输出自带尾换行＋父 文本： 打印 → 每段尾随一空行（D196 同形）
    let want = "新\n加\n\n旧\n二\n缺\n\n旧\n缺\n\ntrue\n\n参数无效\n环境变量无效\n";
    assert_eq!(String::from_utf8_lossy(&r.out), want);
}

/// D257-2：qemu-aarch64 真机面（D256 受阻点清偿）。沙箱 `/usr/local/bin/qemu-aarch64-static`
/// （Debian bookworm 7.2 静态单件，Windows 侧导入——取证 §一）。缺席则跳过不算红。
static QEMU: OnceLock<bool> = OnceLock::new();

fn qemu_ok() -> bool {
    *QEMU.get_or_init(|| {
        if !wsl_ok() {
            return false;
        }
        let p = Command::new("wsl")
            .args([
                "-d",
                &common::wsl_distro(),
                "-e",
                "/bin/busybox",
                "sh",
                "-c",
                "/usr/local/bin/qemu-aarch64-static --version >/dev/null 2>&1",
            ])
            .output();
        match p {
            Ok(o) if o.status.success() => true,
            _ => {
                if common::require_real() {
                    panic!("TANSNOW_REQUIRE_REAL=1：沙箱无 qemu-aarch64-static——D257-2 真机面不得缺席即绿");
                }
                eprintln!("〔跳过〕沙箱无 qemu-aarch64-static——D257-2 真机面不生效（em u 面仍全绿）");
                false
            }
        }
    })
}

/// qemu 执行 wsldir() 下 name.a64.elf（timeout 60——A64 翻译比原生慢一档）
fn run_qemu(name: &str) -> RealRun {
    common::ensure_wsl_swap(); // D257-3a：A64 像 memsz 同样需 swap（幂等一次）
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let script = format!(
        "cd {m} && timeout 60 /usr/local/bin/qemu-aarch64-static ./{n}.a64.elf > {n}.real.out 2> {n}.real.err; echo EXIT:$?",
        m = mnt,
        n = name
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    let code = txt
        .lines()
        .find_map(|l| l.strip_prefix("EXIT:"))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    assert!(code != -1, "wsl 输出缺 EXIT 行：{:?}", txt);
    assert_ne!(code, 124, "qemu 执行超时——疑似死循环");
    let out = std::fs::read(dir.join(format!("{name}.real.out"))).unwrap_or_default();
    let err = std::fs::read(dir.join(format!("{name}.real.err"))).unwrap_or_default();
    RealRun { out, err, code }
}

/// A64 编译 → 落盘 → qemu 执行
fn qemu_of(src: &str, name: &str) -> (RealRun, Vec<u8>) {
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let img = native::cgen_a64::compile_a64(&fp)
        .unwrap_or_else(|d| panic!("A64 编译: {}", d));
    std::fs::write(wsldir().join(format!("{name}.a64.elf")), &img).unwrap();
    (run_qemu(name), img)
}

/// D257-2 F1：你好——乙案零 filesz 段真机装载＋双架构逐字
/// （D256 受阻点清偿：49,700 B 产物、RW p_filesz=0、qemu 7.2 实跑 EXIT:0）
#[test]
fn real_d257_2_qemu_hello() {
    if !qemu_ok() {
        return;
    }
    let src = "名 名字 = 【世界】\n文本：【你好，{名字}！】\n";
    let (r, img) = qemu_of(src, "d2572_hello");
    assert_eq!(r.code, 0, "你好 qemu 出口码：{:?}", String::from_utf8_lossy(&r.err));
    assert!(r.err.is_empty(), "你好 无 stderr：{:?}", String::from_utf8_lossy(&r.err));
    let (vmout, ok) = vm_run(src);
    assert!(ok.is_ok());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(r.out, want, "你好 双架构逐字");
    // 乙案：产物＝体尺寸，远小于旧 2 MiB 定尺
    let len = img.len() as u64;
    assert!(len < 0x10_0000, "你好.a64.elf 应为体尺寸（实 {len}）");
    assert_eq!(u16::from_le_bytes(img[18..20].try_into().unwrap()), 183);
}

/// **D316**：A64 调用栈块 qemu 真机背书（方法论㉗——emu 曾掩盖 AAPCS64 违规）。
#[test]
fn real_d316_a64_call_stack() {
    if !qemu_ok() {
        return;
    }
    let src = "函数 内(n) {
  结果 1 / n
}
函数 外() {
  结果 内(0)
}
文本：外()";
    let (r, _) = qemu_of(src, "d316_trace");
    assert_eq!(r.code, 127, "qemu die 出口码");
    let want = "原生运行时：除以零（第 2 行）
调用栈（内→外）：
  于 内 第 2 行
  于 外 第 5 行
  于 主 第 7 行
";
    assert_eq!(String::from_utf8_lossy(&r.err), want, "D316 qemu 调用栈逐字");
}

/// D257-2 F2：3,000 槽大帧 qemu 逐字（D257-1 慢路径真翻译引擎面）
#[test]
fn real_d257_2_qemu_bigframe() {
    if !qemu_ok() {
        return;
    }
    let n = 3_000usize;
    let mut s = String::from("函数 加一(x) { 结果 x + 1 }\n名 表 = [");
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{}", i % 97));
    }
    s.push_str("]\n名 s = 0\n循环 i 从 0 到 2999 { s += 表【i】 }\n文本：s\n文本：加一(表【0】)\n");
    let (r, _) = qemu_of(&s, "d2572_big");
    assert_eq!(r.code, 0, "大帧 qemu 出口码：{:?}", String::from_utf8_lossy(&r.err));
    assert!(r.err.is_empty(), "大帧 无 stderr：{:?}", String::from_utf8_lossy(&r.err));
    let (vmout, ok) = vm_run(&s);
    assert!(ok.is_ok());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(r.out, want, "3000 槽大帧 VM↔qemu 逐字");
}

/// D257-2 F3：写/读/环境/stdin 真内核面（文件落盘＋auxv envp＋fd0）
#[test]
fn real_d257_2_qemu_fs_env() {
    if !qemu_ok() {
        return;
    }
    let dir = wsldir();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let src = format!(
        "写文件(【{m}/d2572probe.txt】, 【甲乙丙】)\n文本：读文件(【{m}/d2572probe.txt】)\n文本：环境变量(【TANSNOW_PROBE】)\n文本：标准输入()\n",
        m = mnt
    );
    let lexed = lexer::lex(&src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let img = native::cgen_a64::compile_a64(&fp).unwrap_or_else(|d| panic!("A64 编译: {}", d));
    std::fs::write(dir.join("d2572_fs.a64.elf"), &img).unwrap();
    // 注入面：stdin 丁＋env TANSNOW_PROBE=值42
    let sh = dir.join("d2572_fs.sh");
    std::fs::write(
        &sh,
        format!(
            "cd {m} && printf '丁\\n' | TANSNOW_PROBE=值42 timeout 60 /usr/local/bin/qemu-aarch64-static ./{n}.a64.elf > {n}.real.out 2> {n}.real.err; echo EXIT:$?",
            m = mnt,
            n = "d2572_fs"
        ),
    )
    .unwrap();
    let sh_m = win_to_wsl(&sh.to_str().unwrap().replace('\\', "/"));
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            &sh_m,
        ])
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&o.stdout);
    assert!(txt.contains("EXIT:0"), "包装脚本：{txt}");
    let out = std::fs::read_to_string(dir.join("d2572_fs.real.out")).unwrap_or_default();
    assert!(out.contains("甲乙丙") && out.contains("值42") && out.contains("丁"), "注入面：{out:?}");
    let on_disk = std::fs::read_to_string(dir.join("d2572probe.txt")).unwrap_or_default();
    assert_eq!(on_disk, "甲乙丙", "真内核落盘");
}

// ==================== D257-4 A64 编码形真机矩阵 ====================
//
// 立题：FMOV / LSLV / LSRV / SMULH 四形曾与模拟器**同错互证**——编码器写错、
// emu 按同一假设解码、值级围栏全绿，直到 qemu 真机首跑才显形（SIGILL 或错值）。
// 本围栏只用 encode_a64 产字 → 手拼最小 ELF → qemu 真机执行，结果经**退出码**
// 报告（0＝符合期望、1＝值错、132＝编码非法），与模拟器解码面零共享。
//
// 取长补短：业界（LLVM TableGen / sljit 常量表）以生成或表驱动避免手写编码漂移；
// 本项目零依赖、编码函数须可自举重建，故取「黄金值静态表（a64_golden_scalar）＋
// 真机执行矩阵」双层——静态表钉字节，本围栏钉「真机能解码且语义对」。

/// 最小 R|X ELF（entry＝0x400078；单 PT_LOAD，p_align 0x10000）
fn enc_elf(words: &[u32]) -> Vec<u8> {
    const B: u64 = 0x40_0000;
    const HDR: u64 = 64 + 56;
    let mut body = Vec::with_capacity(words.len() * 4);
    for w in words {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let filesz = HDR + body.len() as u64;
    let mut b: Vec<u8> = Vec::new();
    b.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0x00]);
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&(B + HDR).to_le_bytes());
    b.extend_from_slice(&64u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&56u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b.extend_from_slice(&5u32.to_le_bytes()); // R|X
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&B.to_le_bytes());
    b.extend_from_slice(&B.to_le_bytes());
    b.extend_from_slice(&filesz.to_le_bytes());
    b.extend_from_slice(&filesz.to_le_bytes());
    b.extend_from_slice(&0x1_0000u64.to_le_bytes());
    assert_eq!(b.len() as u64, HDR);
    b.extend_from_slice(&body);
    b
}

fn enc_load_imm(r: tansnow::native::encode_a64::R64, v: u64) -> Vec<u32> {
    use tansnow::native::encode_a64 as ea;
    let mut out = vec![ea::movz64(r, (v & 0xFFFF) as u16, 0)];
    for hw in 1..4 {
        let part = ((v >> (16 * hw)) & 0xFFFF) as u16;
        if part != 0 {
            out.push(ea::movk64(r, part, hw));
        }
    }
    out
}

/// 构造：setup → 被测形 → cmp x1,期望 → b.eq 成功 / 否则 x0=1 → exit
fn enc_prog(setup: &[u32], test: &[u32], expect: u64) -> Vec<u8> {
    use tansnow::native::encode_a64 as ea;
    let mut w: Vec<u32> = Vec::new();
    w.extend_from_slice(setup);
    w.extend_from_slice(test);
    w.extend(enc_load_imm(ea::R64::X9, expect));
    w.push(ea::cmp_reg64(ea::R64::X1, ea::R64::X9));
    w.push(ea::bcond(ea::C64::Eq, 8)); // → 成功臂（跳过 x0=1）
    w.push(ea::movz64(ea::R64::X0, 1, 0)); // 值错 → exit 1
    w.push(ea::b(8));
    w.push(ea::movz64(ea::R64::X0, 0, 0)); // 成功
    w.push(ea::movz64(ea::R64::X8, 93, 0)); // exit
    w.push(ea::svc(0));
    enc_elf(&w)
}

/// 形表：setup 与 test 均按 encode_a64 产字；expect 为独立手算值
fn enc_cases() -> Vec<(&'static str, Vec<u32>, Vec<u32>, u64)> {
    use tansnow::native::encode_a64 as ea;
    use tansnow::native::encode_a64::R64 as X;
    let s2 = |a: (X, u64), b: (X, u64)| {
        let mut v = enc_load_imm(a.0, a.1);
        v.extend(enc_load_imm(b.0, b.1));
        v
    };
    let s3 = |a: (X, u64), b: (X, u64), c: (X, u64)| {
        let mut v = s2(a, b);
        v.extend(enc_load_imm(c.0, c.1));
        v
    };
    let fsetup = |a: f64, b: f64| {
        let mut v = enc_load_imm(X::X2, a.to_bits());
        v.extend(enc_load_imm(X::X3, b.to_bits()));
        v.push(ea::fmov_d_gpr(0, X::X2));
        v.push(ea::fmov_d_gpr(1, X::X3));
        v
    };
    let ftest = |op: u32| vec![op, ea::fmov_gpr_d(X::X1, 2)];
    vec![
        ("lslv", s2((X::X2, 1), (X::X3, 4)), vec![ea::lslv64(X::X1, X::X2, X::X3)], 16),
        ("lsrv", s2((X::X2, 16), (X::X3, 2)), vec![ea::lsrv64(X::X1, X::X2, X::X3)], 4),
        // D257-3a 子批 1b：ASRV（op2=10）——负值/符号位边界，逻辑右移会得不同值
        (
            "asrv_neg",
            s2((X::X2, (-8i64) as u64), (X::X3, 2)),
            vec![ea::asrv64(X::X1, X::X2, X::X3)],
            (-2i64) as u64,
        ),
        (
            "asrv_min",
            s2((X::X2, i64::MIN as u64), (X::X3, 63)),
            vec![ea::asrv64(X::X1, X::X2, X::X3)],
            u64::MAX,
        ),
        ("lsl_i", enc_load_imm(X::X2, 3), vec![ea::lsl64(X::X1, X::X2, 4)], 48),
        ("lsr_i", enc_load_imm(X::X2, 1 << 32), vec![ea::lsr64(X::X1, X::X2, 32)], 1),
        ("asr_i", enc_load_imm(X::X2, (-8i64) as u64), vec![ea::asr64(X::X1, X::X2, 2)], (-2i64) as u64),
        ("ubfx", enc_load_imm(X::X2, 0xF0), vec![ea::ubfx64(X::X1, X::X2, 4, 4)], 0xF),
        ("clz", enc_load_imm(X::X2, 1), vec![ea::clz64(X::X1, X::X2)], 63),
        ("umulh", s2((X::X2, u64::MAX), (X::X3, u64::MAX)), vec![ea::umulh64(X::X1, X::X2, X::X3)], u64::MAX - 1),
        ("smulh", s2((X::X2, u64::MAX), (X::X3, u64::MAX)), vec![ea::smulh64(X::X1, X::X2, X::X3)], 0),
        ("adds", s2((X::X2, 1), (X::X3, 2)), vec![ea::adds64(X::X1, X::X2, X::X3)], 3),
        ("subs", s2((X::X2, 5), (X::X3, 2)), vec![ea::subs64(X::X1, X::X2, X::X3)], 3),
        ("adcs", s2((X::X2, 1), (X::X3, 0)), vec![ea::adcs64(X::X1, X::X2, X::X3)], 1),
        ("madd", s3((X::X2, 3), (X::X3, 4), (X::X4, 5)), vec![ea::madd64(X::X1, X::X2, X::X3, X::X4)], 17),
        ("msub", s3((X::X2, 3), (X::X3, 4), (X::X4, 20)), vec![ea::msub64(X::X1, X::X2, X::X3, X::X4)], 8),
        ("udiv", s2((X::X2, 100), (X::X3, 7)), vec![ea::udiv64(X::X1, X::X2, X::X3)], 14),
        ("sdiv", s2((X::X2, (-100i64) as u64), (X::X3, 7)), vec![ea::sdiv64(X::X1, X::X2, X::X3)], (-14i64) as u64),
        ("eor", s2((X::X2, 0xFF), (X::X3, 0x0F)), vec![ea::eor_reg64(X::X1, X::X2, X::X3)], 0xF0),
        ("orr", s2((X::X2, 0xF0), (X::X3, 0x0F)), vec![ea::orr_reg64(X::X1, X::X2, X::X3)], 0xFF),
        ("and", s2((X::X2, 0xFF), (X::X3, 0x0F)), vec![ea::and_reg64(X::X1, X::X2, X::X3)], 0x0F),
        ("ands", enc_load_imm(X::X2, 0xFFFF), vec![ea::ands_lsl0(X::X1, X::X2)], 0),
        ("cset_eq", {
            let mut v = s2((X::X2, 5), (X::X3, 5));
            v.push(ea::cmp_reg64(X::X2, X::X3));
            v
        }, vec![ea::cset64(X::X1, ea::C64::Eq)], 1),
        ("cset_lt", {
            let mut v = s2((X::X2, 1), (X::X3, 2));
            v.push(ea::cmp_reg64(X::X2, X::X3));
            v
        }, vec![ea::cset64(X::X1, ea::C64::Lt)], 1),
        ("fmov_rt", enc_load_imm(X::X2, 1.0f64.to_bits()), vec![ea::fmov_d_gpr(0, X::X2), ea::fmov_gpr_d(X::X1, 0)], 1.0f64.to_bits()),
        ("fadd", fsetup(1.5, 2.5), ftest(ea::fadd_d(2, 0, 1)), 4.0f64.to_bits()),
        ("fsub", fsetup(5.0, 2.0), ftest(ea::fsub_d(2, 0, 1)), 3.0f64.to_bits()),
        ("fmul", fsetup(2.0, 3.0), ftest(ea::fmul_d(2, 0, 1)), 6.0f64.to_bits()),
        ("fdiv", fsetup(6.0, 2.0), ftest(ea::fdiv_d(2, 0, 1)), 3.0f64.to_bits()),
        ("fneg", fsetup(1.0, 0.0), ftest(ea::fneg_d(2, 0)), (-1.0f64).to_bits()),
        ("fcmp_lt", fsetup(1.5, 2.5), vec![ea::fcmp_d(0, 1), ea::cset64(X::X1, ea::C64::Lt)], 1),
        ("scvtf", enc_load_imm(X::X2, 5), vec![ea::scvtf_d(0, X::X2), ea::fmov_gpr_d(X::X1, 0)], 5.0f64.to_bits()),
        // D257-5：STR W 无符号偏移——栈上写后读（0xB8 形会写 +1 字节而失败）
        ("fcvtzs", {
            let mut v = enc_load_imm(X::X2, 2.75f64.to_bits());
            v.push(ea::fmov_d_gpr(0, X::X2));
            v
        }, vec![ea::fcvtzs64(X::X1, 0)], 2),
        ("strw_ldrw", {
            let mut v = enc_load_imm(X::X2, 0xDEAD_BEEF);
            v.push(ea::sub_imm64(X::Sp, X::Sp, 16, false));
            v.push(ea::strw32(X::X2, X::Sp, 4));
            v
        }, {
            let mut t = vec![ea::ldrw32(X::X1, X::Sp, 4)];
            t.push(ea::add_imm64(X::Sp, X::Sp, 16, false));
            t
        }, 0xDEAD_BEEF),
    ]
}

/// 逐形真机：0＝对、1＝值错、132＝编码非法（SIGILL）
#[test]
fn real_d257_4_enc_matrix() {
    if !qemu_ok() {
        return;
    }
    let mut fails: Vec<String> = Vec::new();
    for (name, setup, test, expect) in enc_cases() {
        std::fs::write(
            wsldir().join(format!("enc_{name}.a64.elf")),
            enc_prog(&setup, &test, expect),
        )
        .unwrap();
        let r = run_qemu(&format!("enc_{name}"));
        if r.code != 0 {
            fails.push(format!(
                "{name}: rc={}{}",
                r.code,
                if r.err.is_empty() {
                    String::new()
                } else {
                    format!(" err={}", String::from_utf8_lossy(&r.err).trim())
                }
            ));
        }
    }
    assert!(fails.is_empty(), "编码形真机不符（0=对/1=值错/132=SIGILL）：\n{}", fails.join("\n"));
}

/// D257-5：BIG 带符号比较与负界循环真机（曾直调 mag_cmp：−2^63<0 判假、
/// −2^63==2^63 判真、MIN..MIN+2 循环零次）
#[test]
fn real_d257_5_big_sign() {
    if !qemu_ok() {
        return;
    }
    let src = "\
文本：-9223372036854775808 < 0
文本：-9223372036854775808 == 9223372036854775808
文本：-9223372036854775808 > 0
名 n = 0
循环 i 从 -9223372036854775808 到 -9223372036854775806 { n += 1 }
文本：n";
    let (r, _) = qemu_of(src, "d2575_bigsign");
    assert_eq!(r.code, 0, "真机非零退出：{}", String::from_utf8_lossy(&r.err).trim());
    let out = String::from_utf8_lossy(&r.out);
    assert_eq!(out.trim(), "true\nfalse\nfalse\n3", "真机输出：{out:?}");
}

/// 端到端语义真机：修好的形在真实程序里落地（乘法/BIG 除/浮点打印/浮点比较）
#[test]
fn real_d257_4_a64_semantics() {
    if !qemu_ok() {
        return;
    }
    let cases: &[(&str, &str)] = &[
        ("文本：6 * 7", "42"),
        ("文本：100000 * 100000", "10000000000"),
        ("文本：9223372036854775808 // 2", "4611686018427387904"),
        ("文本：9223372036854775808 % 3", "2"),
        ("文本：2.5", "2.5"),
        ("文本：1.0 + 2.0", "3"),
        ("文本：5 / 2", "2.5"),
        ("文本：1.5 < 2.5", "true"),
        // 循环面（Rust 产码 vs 真机——emu 绿而真机曾缺尾行）
        ("名 n = 0\n循环 i 从 0 到 2 { n += 1 }\n文本：n", "3"),
        ("名 n = 0\n循环 i 从 -9223372036854775808 到 -9223372036854775806 { n += 1 }\n文本：n", "3"),
    ];
    for (i, (src, want)) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2574_sem{i}"));
        assert_eq!(
            r.code, 0,
            "{}：真机非零退出（{}）",
            src,
            String::from_utf8_lossy(&r.err).trim()
        );
        let got = String::from_utf8_lossy(&r.out);
        assert_eq!(got.trim(), *want, "{}：真机输出", src);
    }
}

/// D257-6：运行时错误进 尝试/接住（x86 emit_die 尝试栈语义的 A64 面）——
/// 越界/除零/类型 等经 rt_die 的路径不再直落 exit 127；错： 裸消息原样入错对象，
/// 内置诊断剥「原生运行时：」前缀（与 VM d.msg 逐字）；记录弹净、depth 随恢复。
#[test]
fn real_d257_6_die_try() {
    if !qemu_ok() {
        return;
    }
    let cases: &[(&str, &str)] = &[
        // Q073 同形：越界 → 接住 → 还活着
        (
            "尝试 {\n  名 a = [1, 2, 3]\n  文本：a[5]\n} 接住 (错误) {\n  文本：【已接住】\n}\n文本：【还活着】\n",
            "d2576_q073",
        ),
        // 错： 用户串（裸消息——不剥前缀）
        (
            "尝试 { 错：【自定】 } 接住 (e) { 文本：e }\n文本：【后】\n",
            "d2576_user",
        ),
        // 除零：内置诊断 → 前缀剥离后与 VM d.msg 逐字
        (
            "尝试 { 文本：1 / 0 } 接住 (e) { 文本：e }\n文本：【后】\n",
            "d2576_div0",
        ),
        // 嵌套＋连续两次：记录弹净、外层继续
        (
            "尝试 { 尝试 { 错：【内】 } 接住 (e) { 文本：e } 错：【外】 } 接住 (e) { 文本：e }\n尝试 { 错：【再】 } 接住 (e) { 文本：e }\n文本：【末】\n",
            "d2576_nest",
        ),
        // 跨函数帧接住：函数内抛、调用方 catch（sp/x29 恢复）
        (
            "函数 f() { 错：【深层】 }\n尝试 { f() } 接住 (e) { 文本：e }\n文本：【后】\n",
            "d2576_frame",
        ),
        // 循环内反复接住（游标不泄漏——1024 深度护栏不误触）
        (
            "名 n = 0\n循环 i 从 0 到 3 { 尝试 { 错：【x】 } 接住 (e) { n += 1 } }\n文本：n\n",
            "d2576_loop",
        ),
    ];
    for (src, name) in cases {
        let (r, _) = qemu_of(src, name);
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{name} VM 失败：{ok:?}");
        assert_eq!(
            r.code,
            0,
            "{name} 出口码（stderr={:?}）",
            String::from_utf8_lossy(&r.err)
        );
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            String::from_utf8_lossy(&r.out),
            String::from_utf8_lossy(&want),
            "{name} 双架构逐字"
        );
    }
    // 未接住：仍 die_hard（exit 127＋stderr 含裸诊断）
    let (r, _) = qemu_of("文本：1 / 0\n", "d2576_uncaught");
    assert_eq!(r.code, 127, "未接住应 exit 127");
    let err = String::from_utf8_lossy(&r.err);
    assert!(err.contains("除以零"), "stderr 诊断：{err:?}");
}

/// D257-6：比较类型矩阵真机面（x86 emit_cmp 同域）——相等/序逐类取样，
/// 与 VM 逐字对拍；显式 die 面（容器判等/真假值序/内置序/跨类比大小）验诊断。
#[test]
fn real_d257_6_cmp_matrix() {
    if !qemu_ok() {
        return;
    }
    // 值面：VM 与真机逐字（含精确混合比较：2^53±1、i64 域界、±2^63.0）
    let cases: &[&str] = &[
        "文本：1 == 1",
        "文本：1 == 2",
        "文本：1 != 2",
        "文本：1 == 1.0",
        "文本：0 == 0.0",
        "文本：2.5 == 2.5",
        "文本：【a】 == 【a】",
        "文本：【a】 == 【b】",
        "文本：【a】 == 1",
        "文本：真 == 真",
        "文本：真 == 假",
        "文本：真 == 1",
        "文本：长度 == 1",
        "文本：1 == 长度",
        "文本：长度 == 长度",
        "文本：1 < 2",
        "文本：1 > 2",
        "文本：【a】 < 【b】",
        "文本：【b】 < 【a】",
        "文本：【ab】 > 【a】",
        "文本：1 < 1.5",
        "文本：1.5 < 2",
        "文本：2 <= 2.0",
        "文本：2.0 <= 2",
        "文本：9007199254740993 == 9007199254740992.0",
        "文本：9007199254740993 > 9007199254740992.0",
        "文本：9223372036854775807 == 9223372036854775808.0",
        "文本：9223372036854775807 < 9223372036854775808.0",
        "文本：9223372036854775808 == 9223372036854775808",
        "文本：9223372036854775808 < 9223372036854775809",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2576cmp{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        assert_eq!(
            r.code,
            0,
            "{i} 真机非零（{src}）stderr={:?}",
            String::from_utf8_lossy(&r.err)
        );
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            String::from_utf8_lossy(&r.out),
            String::from_utf8_lossy(&want),
            "{i} 矩阵逐字（{src}）"
        );
    }
    // die 面：真机退出 127 且诊断含 VM 同类文案（VM 同案亦报错）
    let dies: &[(&str, &str)] = &[
        ("文本：真 < 假", "真假值只能判相等"),
        ("文本：长度 < 2", "不能比大小"),
        ("文本：1 < 【a】", "不能比大小"),
        ("函数 f() { 结果 1 }\n文本：f < 1", "不能比大小"),
        ("文本：1 / 0.0", "除以零"),
        ("文本：1 / -0.0", "除以零"),
    ];
    for (i, (src, want)) in dies.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2576die{i}"));
        assert_eq!(r.code, 127, "die 案 {i} 应 exit 127（{src}）");
        let err = String::from_utf8_lossy(&r.err);
        assert!(err.contains(want), "die 案 {i} 诊断应含「{want}」：{err:?}（{src}）");
        let (_, ok) = vm_run(src);
        assert!(ok.is_err(), "die 案 {i} VM 也应报错（{src}）");
    }
    // D301：BIG×FLT 判等/比大小已接精确混合面；原缺口 die 面退役，
    // 真机面由 real_d301_qemu_big_float_cmp 背书。
}

/// D257-3a 子批 1a：位与/位或 真机面——值面与 BIG 收窄边界逐条 vs VM。
/// qemu 缺席跳过（与 real_d258 同律）；BIG 越界案只钉「明 die 127＋消息在 stderr」。
#[test]
fn real_d257_3a_bit() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：位与(12, 10)",
        "文本：位或(12, 10)",
        "文本：位与(-1, 255)",
        "文本：位或(0, 0)",
        "文本：位与(-9223372036854775808, -1)",
        "文本：位或(-9223372036854775808, 0)",
        "名 a = 位与(255, 15)\n文本：a\n文本：位或(a, 240)",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573abit{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    // BIG 越界：VM die、真机 exit 127（明 die 不静默——D257-6 单点律）
    let src = "文本：位与(9223372036854775808, 1)";
    let (r, _) = qemu_of(src, "d2573abit_big");
    let (_, ok) = vm_run(src);
    assert!(ok.is_err(), "VM 应 die（BIG 越界）");
    assert_eq!(r.code, 127, "A64 BIG 越界＝die 127");
    let err = String::from_utf8_lossy(&r.err);
    assert!(
        err.contains("位与 的参数需要 64 位内的整数"),
        "die 消息在 stderr：{err:?}"
    );
}

/// D257-3a 子批 1b：左移 真机面——值面/两补码边界 vs VM；溢出与位数域明 die 127。
#[test]
fn real_d257_3a_shl() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：左移(3, 4)",
        "文本：左移(-7, 1)",
        "文本：左移(-1, 63)",
        "文本：左移(1, 62)",
        "文本：左移(0, 63)",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573ashl{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    // 溢出/位数域：明 die（VM Err、真机 127）
    for (i, src) in ["文本：左移(1, 63)", "文本：左移(2, 62)", "文本：左移(1, 64)"]
        .iter()
        .enumerate()
    {
        let (r, _) = qemu_of(src, &format!("d2573ashlx{i}"));
        let (_, ok) = vm_run(src);
        assert!(ok.is_err(), "{i} VM 应 die：{src}");
        assert_eq!(r.code, 127, "{i} A64 应 die 127：{src}");
    }
}

/// D257-3a-2e：位族补全真机面——位异或/位反/右移 vs VM；BIG 收窄与位数域明 die 127。
#[test]
fn real_d257_3a_bit3() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：位异或(12, 10)",
        "文本：位异或(-1, 255)",
        "文本：位异或(9223372036854775808 - 1, 1)",
        "文本：位反(5)",
        "文本：位反(0)",
        "文本：位反(-1)",
        "文本：位反(9223372036854775808 - 1)",
        "文本：右移(48, 4)",
        "文本：右移(-7, 1)",
        "文本：右移(-1, 63)",
        "文本：右移(-9223372036854775808, 63)",
        "文本：右移(9223372036854775808 - 1, 1)",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573abit3_{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    // BIG 越界/位数域：VM die、真机 exit 127（明 die 不静默）
    for (i, src) in [
        "文本：位异或(9223372036854775808, 1)",
        "文本：位反(9223372036854775808)",
        "文本：右移(1, 64)",
        "文本：右移(1, -1)",
    ]
    .iter()
    .enumerate()
    {
        let (r, _) = qemu_of(src, &format!("d2573abit3x{i}"));
        let (_, ok) = vm_run(src);
        assert!(ok.is_err(), "{i} VM 应 die：{src}");
        assert_eq!(r.code, 127, "{i} A64 应 die 127：{src}");
    }
}

/// D257-3a-2f：转字 自举必需面真机——INT/STR/BOOL/NULL vs VM；FLT 明 die 127。
#[test]
fn real_d257_3a_to_str() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：转字(42)",
        "文本：转字(-7)",
        "文本：转字(0)",
        "文本：转字(-9223372036854775807)",
        "文本：转字(真)",
        "文本：转字(假)",
        "文本：转字(空)",
        "文本：转字(【你好】)",
        "文本：长度(转字(42))",
        "文本：类型(转字(真))",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573ats{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    // FLT 面＝D259-6 全量臂已入——1.5 与 VM 同字（旧「明 die」记债清偿；
    // 窗外极值面由 real_d2593_tostr_flt_integral 的 5e-324 案承接）
    let (r, _) = qemu_of("文本：转字(1.5)", "d2573ats_flt");
    assert_eq!(r.code, 0, "A64 转字 FLT 全量臂应成功：{:?}", String::from_utf8_lossy(&r.err));
    let (vmout, ok) = vm_run("文本：转字(1.5)");
    assert!(ok.is_ok());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(r.out, want, "FLT 双架构逐字");
}

/// D257-3a-2g：文转数 快路面真机——整数/BIG/短浮点 vs VM；域外明 die 127。
#[test]
fn real_d257_3a_to_num() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：文转数(【42】)",
        "文本：文转数(【-7】)",
        "文本：文转数(【1_000_000】)",
        "文本：文转数(【9223372036854775807】)",
        "文本：类型(文转数(【9223372036854775808】))",
        "文本：文转数(【9223372036854775808】) > 0",
        "文本：类型(文转数(【18446744073709551616】))",
        "文本：文转数(【18446744073709551616】) > 文转数(【9223372036854775808】)",
        "文本：文转数(【1.1】) == 1.1",
        "文本：文转数(【4.3】) < 4.4",
        "文本：文转数(【-2.5】) == -2.5",
        "文本：文转数(【1.5e2】) == 150.0",
        "文本：文转数(【1.05】) == 1.05",
        "文本：文转数(【1_000.5】) == 1000.5",
        "文本：文转数(【0.0】) == 0.0",
        "文本：文转数(【-0.0】) == 0.0",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573atn{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    // D336：1e23 已入 Cox 全域（旧 Clinger 快路域外明 die 的断言翻转为正值）
    let (r, _) = qemu_of("文本：文转数(【1e23】)", "d2573atn_full");
    let (vmout, ok) = vm_run("文本：文转数(【1e23】)");
    assert!(ok.is_ok(), "1e23 VM 失败：{ok:?}");
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(
        r.code,
        0,
        "1e23 qemu 出口码：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    assert_eq!(r.out, want, "1e23 双架构逐字");
    // 域外一判：p>P_MAX 走「浮点超出范围」（>19 位有效数字已于 D338 入域，见下）
    let (r, _) = qemu_of("文本：文转数(【1e400】)", "d2573atn_ovf");
    assert_eq!(r.code, 127, "A64 文转数溢出应明 die 127");
    assert!(
        String::from_utf8_lossy(&r.err).contains("浮点超出范围"),
        "溢出文案：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    // D338：长有效数字精确路真机面——旧「有效数字过长」die 断言翻正为双架构逐字
    for (i, s) in [
        "1.2345678901234567890123",
        "3.14159265358979323846264338327950288419716939937510",
        "1.000000000000000055511151231257827021181583404541015625",
        "2.22507385850720113605740977640570324217522017812136e-308",
        "1.2345678901234567890123456789012345678901234567890e-300",
    ]
    .iter()
    .enumerate()
    {
        let src = format!("文本：文转数(【{s}】)");
        let (r, _) = qemu_of(&src, &format!("d338tn{i}"));
        let (vmout, ok) = vm_run(&src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字（D338）：{src}");
    }
}

/// D257-3a 子批 2a：字符/转码 真机面——1/3/4 字节三域＋往返＋边界明 die。
#[test]
fn real_d257_3a_char() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：字符(65)",
        "文本：字符(20013)",
        "文本：字符(128512)",
        "文本：长度(字符(128512))",
        "文本：转码(【A】)",
        "文本：转码(【中】)",
        "文本：转码(字符(128512))",
        "文本：字符(转码(【梦】)) == 【梦】",
        "文本：字符(0) == 字符(0)",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573achar{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    // 边界：代理区/超范围/多字符 —— 明 die 127
    for (i, src) in [
        "文本：字符(55296)",
        "文本：字符(1114112)",
        "文本：转码(【ab】)",
    ]
    .iter()
    .enumerate()
    {
        let (r, _) = qemu_of(src, &format!("d2573acharx{i}"));
        let (_, ok) = vm_run(src);
        assert!(ok.is_err(), "{i} VM 应 die：{src}");
        assert_eq!(r.code, 127, "{i} A64 应 die 127：{src}");
    }
}

/// D257-3a 子批 2b：串算法族六臂真机面——值面/BIG 收窄/错误面明 die；另钉
/// 运行 返回数组的消费（r【0】/r【1】）——交付面即围栏（§九.40）。
#[test]
fn real_d257_3a_str() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：查找(【你好，世界，你好】, 【世界】)",
        "文本：查找(【你好】, 【】)",
        "文本：段(【中英双语】, 1, 2)",
        "文本：段(【你好】, 2, 1)",
        "文本：连接(切分(【a::b::c】, 【::】), 【-】)",
        "文本：替换(【黑白黑白黑白】, 【黑】, 【白】)",
        "文本：含({【甲】: 1}, 【甲】)",
        "文本：含([1, 2, 3], 2)",
        "名 大 = 18446744073709551615 // 4\n文本：段(【你好世界】, 大 // 大, 大 // 大)",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573astr{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    for (i, src) in [
        "文本：段(【你好】, -1, 1)",
        "文本：段(【你好】, 0, 2)",
        "文本：切分(【a】, 【】)",
        "文本：替换(【a】, 【】, 【b】)",
        "文本：连接([1], 【-】)",
    ]
    .iter()
    .enumerate()
    {
        let (r, _) = qemu_of(src, &format!("d2573astrx{i}"));
        let (_, ok) = vm_run(src);
        assert!(ok.is_err(), "{i} VM 应 die：{src}");
        assert_eq!(r.code, 127, "{i} A64 应 die 127：{src}");
    }
    // 含 的数组深比较：D397 起逐元素走 L_VALEQ（旧挂账边界撤），qemu 真机与 VM 同判
    let src_has = "尝试 { 含([[1]], [1]) } 接住 (e) { 文本：e }\n文本：【后】";
    let (r, _) = qemu_of(src_has, "d2573astrhas");
    let (want_has, ok_has) = vm_run(src_has);
    assert!(ok_has.is_ok(), "VM 含 应通过：{:?}", ok_has);
    assert_eq!(r.code, 0, "含 数组臂应可接住：{:?}", String::from_utf8_lossy(&r.err));
    assert_eq!(
        r.out,
        format!("{}\n", String::from_utf8(want_has).unwrap()).into_bytes(),
        "含 数组臂真机与 VM 同判（D397）"
    );
    // 运行 返回标签消费（曾 6＝TAG_FN；选择器侧 r【0】 直接 die）
    let (r, _) = qemu_of(
        "名 r = 运行(【/bin/busybox】, [【echo】, 【替换后】])\n文本：r【0】\n文本：r【1】",
        "d2573astrrun",
    );
    assert_eq!(r.code, 0, "运行 消费真机出口码：{:?}", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, "0\n替换后\n\n".as_bytes(), "运行 结果＝[出口码, 输出] 真机消费");
}

/// D257-3a 子批 2c-1：类型/列/参数表真机面——值面 vs VM，argv[1..] 保留空参数。
#[test]
fn real_d257_3a_basic() {
    if !qemu_ok() {
        return;
    }
    let cases: &[&str] = &[
        "文本：类型(1)",
        "文本：类型(1.5)",
        "文本：类型(9223372036854775808)",
        "文本：类型(【x】)",
        "文本：类型(真)",
        "文本：类型(空)",
        "文本：类型([1])",
        "文本：类型({【k】: 1})",
        "函数 f() { 结果 0 }\n文本：类型(f)",
        "文本：类型(长度)",
        "名 a = 列()\n文本：长度(a)",
        "名 b = 列(1, 【x】, 真, 空)\n文本：长度(b)\n文本：b[1]",
        "名 a = [1]\n名 b = 列(a)\nb[0][0] = 9\n文本：a[0]",
    ];
    for (i, src) in cases.iter().enumerate() {
        let (r, _) = qemu_of(src, &format!("d2573cbasic{i}"));
        let (vmout, ok) = vm_run(src);
        assert!(ok.is_ok(), "{i} VM 失败：{ok:?}（{src}）");
        let mut want = vmout;
        want.push(b'\n');
        assert_eq!(
            r.code,
            0,
            "{i} qemu 出口码（{src}）：{:?}",
            String::from_utf8_lossy(&r.err)
        );
        assert_eq!(r.out, want, "{i} 双架构逐字：{src}");
    }
    let src = "文本：长度(参数表())\n循环 x 于 参数表() { 文本：x }\n";
    let (_, img) = qemu_of(src, "d2573cargs");
    let dir = wsldir();
    std::fs::write(dir.join("d2573cargs.a64.elf"), &img).unwrap();
    let mnt = win_to_wsl(&dir.to_str().unwrap().replace('\\', "/"));
    let script = format!(
        "cd {m} && timeout 60 /usr/local/bin/qemu-aarch64-static ./d2573cargs.a64.elf 甲 '' 乙 > d2573cargs.real.out 2> d2573cargs.real.err; echo EXIT:$?",
        m = mnt
    );
    let o = Command::new("wsl")
        .args([
            "-d",
            &common::wsl_distro(),
            "-e",
            "/bin/busybox",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("wsl 调用失败");
    let txt = String::from_utf8_lossy(&o.stdout);
    let code = txt
        .lines()
        .find_map(|l| l.strip_prefix("EXIT:"))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    assert_eq!(code, 0, "参数表 qemu 退出码：{txt:?}");
    let out = std::fs::read(dir.join("d2573cargs.real.out")).unwrap_or_default();
    let err = std::fs::read(dir.join("d2573cargs.real.err")).unwrap_or_default();
    assert!(err.is_empty(), "参数表不应有 stderr：{:?}", String::from_utf8_lossy(&err));
    assert_eq!(out, "3\n甲\n\n乙\n".as_bytes(), "argv[1..] 真机快照（含空参数）");
}

/// D257-3a 子批 2c-2：警告真机面——stderr 定形分流、返回空、INT_MIN 行号。
#[test]
fn real_d257_3a_warn() {
    if !qemu_ok() {
        return;
    }
    let src = "名 r = 警告(【甲\\n乙】, -12)\n\
文本：类型(r)\n\
警告(【极值】, -9223372036854775807 - 1)\n\
文本：【后】";
    let (r, _) = qemu_of(src, "d2573cwarn");
    assert_eq!(r.code, 0, "警告 qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, "空\n后\n".as_bytes(), "警告返回空且 stdout 零污染");
    assert_eq!(
        r.err,
        "警告：甲\n乙（第 -12 行）\n警告：极值（第 -9223372036854775808 行）\n".as_bytes(),
        "警告 stderr 定形逐字（含内嵌换行与 INT_MIN）"
    );
}

/// D257-3a 子批 2c-3：写字节真机面——原样落盘、空文件与 O_TRUNC。
#[test]
fn real_d257_3a_write_bytes() {
    if !qemu_ok() {
        return;
    }
    std::fs::write(wsldir().join("d257c_real_truncate.bin"), vec![0u8; 10]).unwrap();
    let src = "写字节(【d257c_real.bin】, 列(72, 105, 200))\n\
文本：长度(读字节(【d257c_real.bin】))\n\
文本：读字节(【d257c_real.bin】)[2]\n\
写字节(【d257c_real_empty.bin】, 列())\n\
文本：是空(读字节(【d257c_real_empty.bin】))\n\
写字节(【d257c_real_truncate.bin】, 列(7, 8))\n\
文本：长度(读字节(【d257c_real_truncate.bin】))";
    let (r, _) = qemu_of(src, "d257cwritebytes");
    assert_eq!(r.code, 0, "写字节 qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, "3\n200\ntrue\n2\n".as_bytes(), "写字节真机 stdout");
    assert!(r.err.is_empty(), "写字节不应有 stderr：{:?}", String::from_utf8_lossy(&r.err));
    let dir = wsldir();
    assert_eq!(std::fs::read(dir.join("d257c_real.bin")).unwrap(), vec![72, 105, 200], "字节原样落盘");
    assert!(std::fs::read(dir.join("d257c_real_empty.bin")).unwrap().is_empty(), "空数组写空文件");
    assert_eq!(std::fs::read(dir.join("d257c_real_truncate.bin")).unwrap(), vec![7, 8], "O_TRUNC 截断旧文件");
}

/// D257-3a 子批 2c-4：断言真机面——成功返回空、失败可接住、未接住 exit 127。
#[test]
fn real_d257_3a_assert() {
    if !qemu_ok() {
        return;
    }
    let src = "文本：断言(真)\n尝试 { 断言(假, 【炸】) } 接住 (e) { 文本：e }\n文本：断言(真, 1)";
    let (r, _) = qemu_of(src, "d257cassertcatch");
    assert_eq!(r.code, 0, "断言接住 qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, "空\n断言失败：炸\n空\n".as_bytes(), "断言成功与接住消息");
    assert!(r.err.is_empty(), "接住后不应有 stderr：{:?}", String::from_utf8_lossy(&r.err));

    let (r, _) = qemu_of("断言(假, 【炸】)", "d257cassertdie");
    assert_eq!(r.code, 127, "断言未接住 qemu 出口码");
    assert!(r.out.is_empty(), "断言未接住 stdout 应空：{:?}", String::from_utf8_lossy(&r.out));
    // D315 幕一：A64 硬死路径带「（第 N 行）」尾（源码 1 行 ⇒ 第 1 行；与 phase4_a64
    // 同判据——选择器真编译面的真实行。接住路径仍裸文案，见上一条断言）。
    assert_eq!(
        r.err,
        "原生运行时：断言失败：炸（第 1 行）\n调用栈（内→外）：\n  于 主 第 1 行\n".as_bytes(),
        "断言未接住 stderr"
    );
}

/// D259-1：INT 左 × BIG 右的整除/取余真机面——2^24（假除数更大、快路碰巧对）
/// 与 2^25（真除错值）两界，加负数 floor 调整（q−1／r+b）。qemu 独立裁决。
#[test]
fn real_d259_int_big_divmod() {
    if !qemu_ok() {
        return;
    }
    let src = "名 a = 33554432
文本：a % 18446744073709551616
文本：a // 18446744073709551616
名 b = 0 - 33554432
文本：b % 18446744073709551616 == 18446744073675997184
文本：b // 18446744073709551616";
    let (r, _) = qemu_of(src, "d259intbig");
    assert_eq!(r.code, 0, "INT×BIG qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    assert_eq!(r.out, "33554432\n0\ntrue\n-1\n".as_bytes(), "INT×BIG 真机 stdout");
    assert!(r.err.is_empty(), "INT×BIG 不应有 stderr：{:?}", String::from_utf8_lossy(&r.err));
}

/// D260-1：转字 BIG 真机——rt_big_to_str（短除 10^9 收组）与 VM 逐字
#[test]
fn real_d2601_tostr_big() {
    if !qemu_ok() {
        return;
    }
    let src = "文本：转字(9223372036854775808)
文本：转字(-9223372036854775809)
文本：转字(18446744073709551615)
文本：转字(123456789012345678901234567890)
文本：转字(-987654321098765432109876543210)
文本：转字(340282366920938463463374607431768211455)";
    let (r, _) = qemu_of(src, "d2601tsbig");
    assert_eq!(r.code, 0, "BIG 转字 qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    let want = "9223372036854775808
-9223372036854775809
18446744073709551615
123456789012345678901234567890
-987654321098765432109876543210
340282366920938463463374607431768211455
";
    assert_eq!(r.out, want.as_bytes(), "VM↔qemu 逐字（转字 BIG）
qemu={:?}", String::from_utf8_lossy(&r.out));
}

/// D259-3/D259-6：A64 `转字` FLT 真机面——整值＋小数与 VM 同字
/// （D259-6 u384 全量机：1.5/4.3/1e15/2^60 补零形；窗外极值明 die 127）。
#[test]
fn real_d2593_tostr_flt_integral() {
    if !qemu_ok() {
        return;
    }
    let src = "文本：转字(2.0)
文本：转字(-2.0)
文本：转字(0.0)
文本：转字(1.5)
文本：转字(4.3)
文本：转字(1e15)
文本：转字(1152921504606846976.0)
文本：转字(1e-27)";
    let (r, _) = qemu_of(src, "d2593tsflt");
    assert_eq!(r.code, 0, "FLT 转字 qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    assert_eq!(
        r.out,
        "2\n-2\n0\n1.5\n4.3\n1000000000000000\n1152921504606847000\n0.000000000000000000000000001\n"
            .as_bytes(),
        "FLT 转字真机 stdout"
    );
    assert!(r.err.is_empty(), "FLT 转字不应有 stderr：{:?}", String::from_utf8_lossy(&r.err));
}

/// D277：A64 诊断 slug 真机面——静态头/动态例程/站点装码，六类各一。
/// 与 VM 同字：除零（静态头）、下标越界（DIEIX）、键缺失（DKEY）、
/// 不可比（bg_die_pair 站点）、自定（bg_throw）、断言失败（AS_MAKE）。
#[test]
fn real_d277_a64_slug() {
    if !qemu_ok() {
        return;
    }
    let src = "尝试 { 文本：1 / 0 } 接住 (e, c) { 文本：c }
尝试 { 名 a = [1, 2, 3]\n文本：a[9] } 接住 (e, c) { 文本：c }
尝试 { 名 d = {【k】: 1}\n文本：d[【z】] } 接住 (e, c) { 文本：c }
尝试 { 文本：1 < 【x】 } 接住 (e, c) { 文本：c }
尝试 { 错：【boom】 } 接住 (e, c) { 文本：c }
尝试 { 断言(假) } 接住 (e, c) { 文本：c }";
    let (r, _) = qemu_of(src, "d277slug");
    assert_eq!(r.code, 0, "D277 slug qemu 出口码（stderr={:?}）", String::from_utf8_lossy(&r.err));
    assert_eq!(
        String::from_utf8_lossy(&r.out),
        "除零\n下标越界\n键缺失\n不可比\n自定\n断言失败\n",
        "D277 slug 真机 stdout"
    );
    assert!(r.err.is_empty(), "D277 slug 不应有 stderr：{:?}", String::from_utf8_lossy(&r.err));
}

/// D320：真机层「跳过面」可审计——环境缺席时整套早退、cargo 仍报 ok。
///
/// 这是「默认全绿 ≠ 所有承诺面全绿」的机器面：把测试数、WSL 依赖点、qemu 依赖点
/// 钉成常量，逐个文件对账。新增真机测试或新早退点必须同批更新常量，否则跳过面
/// 会无声扩大而没人察觉（取 lit 的 UNSUPPORTED 可审计之意，落成本项目的计数锚）。
#[test]
fn d320_real_skip_surface_declared() {
    let main = include_str!("phase4_real.rs");
    let sub282 = include_str!("common/real_d282_d304.rs");
    let sub306 = include_str!("common/real_d306.rs");

    let test_mark = concat!("#[", "test]");
    let wsl_gate = concat!("if !wsl_", "ok()");
    let qemu_gate = concat!("if !qemu_", "ok()");
    let sub_qemu_gate = concat!("if !super::", "qemu_ok()");

    let n_tests = main.matches(test_mark).count()
        + sub282.matches(test_mark).count()
        + sub306.matches(test_mark).count();
    assert_eq!(
        n_tests, REAL_TESTS,
        "真机测试数漂移——新增/删除测试须同批回对 REAL_TESTS"
    );

    let n_wsl = main.matches(wsl_gate).count();
    assert_eq!(
        n_wsl, WSL_GATED,
        "WSL 依赖点漂移——新增/删除早退须同批回对 WSL_GATED"
    );

    let n_qemu = main.matches(qemu_gate).count()
        + sub282.matches(sub_qemu_gate).count()
        + sub306.matches(sub_qemu_gate).count();
    assert_eq!(
        n_qemu, QEMU_GATED,
        "qemu 依赖点漂移——新增/删除早退须同批回对 QEMU_GATED"
    );

    // 互证：依赖点不应多于测试数（同一测试内两处早退例外，此处留余量 2）
    assert!(
        n_wsl <= n_tests + 2 && n_qemu <= n_tests + 2,
        "依赖点({n_wsl}/{n_qemu}) 远多于测试数({n_tests})——早退扫描面可能重复计数"
    );
}

#[path = "common/real_d282_d304.rs"]
mod d282_d304_real;

#[path = "common/real_d306.rs"]
mod d306_real;
