//! D282–D304 真机（qemu-aarch64）围栏重建——VM↔qemu 逐字。
//! qemu 缺席时各测试自行跳过（与 D257-2 同律）。

/// VM↔qemu 逐字正案（出口 0、stderr 空、stdout 补终行换行）
pub(super) fn qemu_matches_vm(src: &str, name: &str) {
    let (r, _) = super::qemu_of(src, name);
    assert_eq!(
        r.code,
        0,
        "{name} qemu 出口码（stderr={:?}）",
        String::from_utf8_lossy(&r.err)
    );
    assert!(
        r.err.is_empty(),
        "{name} 不应有 stderr：{:?}",
        String::from_utf8_lossy(&r.err)
    );
    let (vmout, ok) = super::vm_run(src);
    assert!(ok.is_ok(), "VM: {:?}", ok.err());
    let want = if vmout.is_empty() {
        vmout
    } else {
        let mut v = vmout;
        v.push(b'\n');
        v
    };
    assert_eq!(r.out, want, "{name} VM↔qemu 逐字");
}

/// 未捕获运行时错误：exit 127 ＋ stderr 含核心文案
pub(super) fn qemu_die(src: &str, name: &str, needle: &str) {
    let (r, _) = super::qemu_of(src, name);
    assert_eq!(
        r.code,
        127,
        "{name} 应 die 127（stderr={:?}）",
        String::from_utf8_lossy(&r.err)
    );
    let err = String::from_utf8_lossy(&r.err);
    assert!(err.contains(needle), "{name} 诊断应含「{needle}」：{err:?}");
}

#[test]
fn real_d293_qemu_template_container() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "函数 f(x) { 结果 x }\n名 d = {【k】: 1}\n\
文本：【{[1, 2]}】\n文本：【{d}】\n文本：【{f}】\n文本：【{长度}】",
        "d293tpl",
    );
}

#[test]
fn real_d297_qemu_far_block() {
    if !super::qemu_ok() {
        return;
    }
    let mut src = String::from("函数 f_if(n) {\n  如果 n > 0 {\n");
    for i in 0..60_000 {
        src.push_str(&format!("    名 a{i} = {i}\n"));
    }
    src.push_str("    文本：【IF】\n  }\n  结果 0\n}\n函数 f_loop(n) {\n  循环 i 从 1 到 2 {\n");
    for i in 0..60_000 {
        src.push_str(&format!("    名 b{i} = {i}\n"));
    }
    src.push_str("    文本：i\n  }\n  结果 0\n}\n文本：f_if(1)\n文本：f_loop(1)\n");
    let (r, img) = super::qemu_of(&src, "d297far");
    assert!(img.len() > 1 << 20, "映像应 >1 MiB：{}", img.len());
    assert_eq!(
        r.code,
        0,
        "d297far qemu 出口码（stderr={:?}）",
        String::from_utf8_lossy(&r.err)
    );
    assert!(r.err.is_empty(), "d297far 不应有 stderr");
    let (vmout, ok) = super::vm_run(&src);
    assert!(ok.is_ok());
    let mut want = vmout;
    want.push(b'\n');
    assert_eq!(r.out, want, "d297far VM↔qemu 逐字");
}

#[test]
fn real_d300_qemu_sort() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "名 次 = 0\n函数 计(x) { 次 += 1\n  结果 x }\n\
名 大 = []\n循环 i 从 1 到 1200 { 追加(大, (i * 37) % 1000) }\n排序(大)\n文本：大\n\
函数 首(p) { 结果 p[0] }\n\
名 对 = []\n循环 i 从 1 到 200 { 追加(对, [i % 5, i]) }\n排序(对, 首)\n文本：对\n\
名 数 = []\n循环 i 从 1 到 100 { 追加(数, 101 - i) }\n排序(数, 计)\n文本：次",
        "d300sort",
    );
}

#[test]
fn real_d300_qemu_sort_guard() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "函数 坏(x) { 如果 x == 50 { 错：【坏】 } 结果 x }\n\
名 a = []\n循环 i 从 1 到 100 { 追加(a, i) }\n\
尝试 { 排序(a, 坏) } 接住 (e) { 文本：e }\n文本：a\n\
函数 混(x) { 如果 x % 2 == 0 { 结果 【x】 } 结果 x }\n\
名 b = []\n循环 i 从 1 到 60 { 追加(b, i) }\n\
尝试 { 排序(b, 混) } 接住 (e) { 文本：e }\n文本：b",
        "d300guard",
    );
}

#[test]
fn real_d301_qemu_big_float_cmp() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "文本：2 ^ 63 == 9223372036854775808.0\n\
文本：9223372036854775808.0 == 2 ^ 63\n\
文本：-(2 ^ 63) < 0.0\n\
文本：2 ^ 100 < 1e30\n\
文本：1e30 > 2 ^ 100\n\
文本：2 ^ 63 > 0.5",
        "d301cmp",
    );
}

#[test]
fn real_d302_qemu_pow() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "文本：2 ^ 10\n文本：2 ^ -1\n文本：2 ^ 100\n文本：2 ^ 200\n\
名 p = 3\np ^= 4\n文本：p\n文本：2.5 ^ 2\n文本：2.0 ^ 10\n\
文本：2 ^ 63 == 9223372036854775808",
        "d302pow",
    );
    qemu_die("文本：2 ^ 10000000000\n", "d302est", "结果过大");
    qemu_die("文本：2 ^ 1.5\n", "d302frac", "非整指数");
}

#[test]
fn real_d303_qemu_flt_shortest() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "文本：2.0 ^ 64\n文本：转字(2.0 ^ 64)\n\
文本：2.0 ^ -140\n文本：转字(2.0 ^ -140)\n\
文本：5e-324\n文本：转字(5e-324)\n\
文本：1.7976931348623157e308\n文本：转字(1.7976931348623157e308)\n\
文本：1e300\n文本：转字(1e300)\n\
文本：1e-300\n文本：转字(1e-300)\n\
文本：2.0 ^ 70\n文本：转字(2.0 ^ 70)\n\
文本：2.0 ^ -70\n文本：转字(2.0 ^ -70)",
        "d303flt",
    );
}

#[test]
fn real_d304_qemu_flt_extremes() {
    if !super::qemu_ok() {
        return;
    }
    qemu_matches_vm(
        "文本：转字(5e-324)\n文本：转字(1e300)\n文本：转字(1.7976931348623157e308)\n\
文本：转字(1e-28)\n文本：转字(2.0 ^ -1022)\n文本：转字(2.0 ^ 1023)\n\
文本：5e-324\n文本：1e300\n文本：1.7976931348623157e308",
        "d304ext",
    );
}
