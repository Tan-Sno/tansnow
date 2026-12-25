//! D282–D304 A64 围栏重建（D281 基底 + 设计决策 + 旧测试二进制 oracle）。
//! 正案一律 VM↔A64 逐字；die 面只钉 exit 127 与文案关键片段。

/// 正案：VM↔A64 逐字（出口 0）——D306 围栏同用
pub(super) fn check(src: &str) {
    let fp = super::fp_of(src);
    let mut want = vec![];
    tansnow::vm::run(&fp, &mut want).unwrap_or_else(|d| panic!("VM: {d}\n{src}"));
    let want: Vec<u8> = if want.is_empty() {
        vec![]
    } else {
        format!("{}\n", want.join("\n")).into_bytes()
    };
    let (out, code) = super::sel_run(src);
    assert_eq!(code, 0, "出口码（流：{:?}）\n{src}", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "A64 != VM\n{src}");
}

pub(super) fn check_die(src: &str, needle: &str) {
    let (out, code) = super::sel_run(src);
    assert_eq!(code, 127, "应 die 127（流：{:?}）\n{src}", String::from_utf8_lossy(&out));
    let got = String::from_utf8_lossy(&out);
    assert!(got.contains(needle), "诊断应含「{needle}」：{got:?}\n{src}");
}

fn check_env(src: &str, envs: &[&[u8]], needle: &str) {
    let fp = super::fp_of(src);
    let img = super::compile_a64(&fp).expect("选择器编译");
    let (out, code) = super::run_kernel_env(img, envs, 4_000_000);
    assert_eq!(code, 0, "出口码（流：{:?}）\n{src}", String::from_utf8_lossy(&out));
    let got = String::from_utf8_lossy(&out);
    assert!(got.contains(needle), "输出应含「{needle}」：{got:?}\n{src}");
}

/// 大燃料正案（60,000 局部／浮点全域批跑）：VM↔A64 逐字
pub(super) fn check_fuel(src: &str, fuel: u64) {
    let fp = super::fp_of(src);
    let mut want = vec![];
    tansnow::vm::run(&fp, &mut want).unwrap_or_else(|d| panic!("VM: {d}\n{src}"));
    let want: Vec<u8> = if want.is_empty() {
        vec![]
    } else {
        format!("{}\n", want.join("\n")).into_bytes()
    };
    let img = super::compile_a64(&fp).expect("选择器编译");
    let (out, code) = super::run_kernel(img, &[], fuel);
    assert_eq!(code, 0, "出口码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "A64 != VM\n{src}");
}

// ── D282 环境变量全删 ──────────────────────────────────────────────

#[test]
fn d282_env_unset_all_a64() {
    check_env(
        "删环境变量(【DUP】)\n文本：环境列()",
        &[b"DUP=1", b"DUP=2", b"KEEP=3"],
        "KEEP",
    );
    let fp = super::fp_of("删环境变量(【DUP】)\n文本：环境列()");
    let img = super::compile_a64(&fp).expect("选择器编译");
    let (out, _) = super::run_kernel_env(img, &[b"DUP=1", b"DUP=2", b"KEEP=3"], 4_000_000);
    let got = String::from_utf8_lossy(&out);
    assert!(!got.contains("DUP"), "同名项应全删：{got:?}");
}

// ── D283 数值/时钟/写错流 ─────────────────────────────────────────

#[test]
fn d283_a64_val_basic() {
    check("文本：数值(【7】)\n文本：数值(【0】)\n文本：数值(【9】)");
}

#[test]
fn d283_a64_val_guards() {
    for s in ["文本：数值(【】)", "文本：数值(【12】)", "文本：数值(【a】)", "文本：数值(1)"] {
        check_die(s, "数值");
    }
}

#[test]
fn d283_a64_clock_basic() {
    check("文本：类型(时钟())\n文本：时钟() > 0");
}

#[test]
fn d283_a64_clock_guard() {
    check_die("文本：时钟(1)", "时钟");
}

#[test]
fn d283_a64_wse_basic() {
    let (out, code) = super::sel_run("写错流(【E\\n】)\n文本：【O】");
    assert_eq!(code, 0);
    let got = String::from_utf8_lossy(&out);
    assert!(got.contains('E') && got.contains('O'), "fd2/fd1 应同归 out：{got:?}");
}

#[test]
fn d283_a64_wse_guards() {
    check_die("写错流(1)", "写错流");
    check_die("写错流(【a】, 【b】)", "写错流");
}

// ── D284 拆行/修改时间 ────────────────────────────────────────────

#[test]
fn d284_a64_lines_basic() {
    check("文本：拆行(【a\\nb\\n】)\n文本：拆行(【】)\n文本：拆行(【\\na】)");
}

#[test]
fn d284_a64_lines_guards() {
    check_die("文本：拆行(1)", "拆行");
}

#[test]
fn d284_a64_mtime() {
    let src = "写文件(【t_mtime.txt】, 【x】)\n文本：类型(修改时间(【t_mtime.txt】))\n\
文本：修改时间(【t_mtime.txt】) == 1700000000.5";
    let (out, code) = super::sel_run(src);
    assert_eq!(code, 0, "修改时间出口码：{:?}", String::from_utf8_lossy(&out));
    let got = String::from_utf8_lossy(&out);
    assert!(got.contains("数") && got.contains("true"), "修改时间夹具：{got:?}");
    check_die("文本：修改时间(【】)", "取修改时间失败");
}

// ── D285 引/设种子/随机 ──────────────────────────────────────────

#[test]
fn d285_a64_quote_basic() {
    check("文本：引(【a\\nb\\t\"\\\\】)");
}

#[test]
fn d285_a64_quote_guards() {
    check_die("文本：引(1)", "引");
}

#[test]
fn d285_a64_seed_random_basic() {
    check("设种子(42)\n文本：随机(0, 100)\n文本：随机(0, 100)");
    check("设种子(18446744073709551615)\n文本：随机(0, 100)");
}

#[test]
fn d285_a64_seed_random_guards() {
    check_die("设种子(【x】)", "设种子");
    check_die("设种子(1.5)", "设种子");
    check_die("随机(1)", "随机");
}

// ── D286 取整/大肢数打印 ─────────────────────────────────────────

#[test]
fn d286_a64_bigts_large_n() {
    check("文本：转字(1e300)");
}

#[test]
fn d286_a64_bigts_all_ones() {
    check("文本：转字(取整(1.7976931348623157e308))");
}

#[test]
fn d286_a64_round_basic() {
    check(
        "文本：取整(2.5)\n文本：取整(3.5)\n文本：取整(-2.5)\n文本：取整(-3.5)\n文本：取整(1e20)",
    );
}

#[test]
fn d286_a64_round_big() {
    check(
        "文本：取整(1e100)\n文本：取整(1e300)\n文本：取整(1.7976931348623157e308)\n\
文本：取整(9223372036854775808.0)\n文本：取整(-9223372036854775808.0)\n\
文本：取整(-9223372036854775809.0)",
    );
}

#[test]
fn d286_a64_round_guards() {
    check_die("文本：取整(1, 2)", "取整");
    check_die("文本：取整(【x】)", "取整");
}

// ── D287 保留 ────────────────────────────────────────────────────

#[test]
fn d287_a64_keep_basic() {
    check(
        "文本：保留(2.5, 0)\n文本：保留(3.5, 0)\n文本：保留(-0.5, 0)\n\
文本：保留(-0.0, 2)\n文本：保留(1.2345, 2)",
    );
}

#[test]
fn d287_a64_keep_big() {
    check(
        "文本：保留(1e19, 0)\n文本：保留(1e50, 0)\n文本：保留(1e100, 0)\n\
文本：保留(1e300, 0)\n文本：保留(1.7976931348623157e308, 0)\n\
文本：保留(9223372036854775808.0, 0)\n文本：保留(123, 1000)",
    );
}

#[test]
fn d287_a64_keep_guards() {
    check_die("文本：保留(1, -1)", "保留");
    check_die("文本：保留(1, 1001)", "保留");
    check_die("文本：保留(【x】, 1)", "保留");
    check_die("文本：保留(1.5, 1.5)", "保留");
}

// ── D288 断言等 ──────────────────────────────────────────────────

#[test]
fn d288_a64_ae_basic() {
    check(
        "断言等(2, 2.0)\n\
断言等(0.0, -0.0)\n\
断言等(【abc】, 【abc】)\n\
断言等([1, [2, 3]], [1, [2, 3]])\n\
断言等({【a】: 1, 【b】: 2}, {【b】: 2, 【a】: 1})\n\
函数 f(x) { 结果 x }\n\
断言等(f, f)\n\
文本：类型(断言等(1, 1))\n\
文本：断言等(1, 1)",
    );
}

#[test]
fn d288_a64_ae_guards() {
    // 失败双值并印（文字带引号）＋可选消息；码「断言失败」
    check("尝试 { 断言等(1, 2) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(【x】, 1, 【错位】) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    // 空 参与 → D037 长文（码「空参与」非「断言失败」）
    check("尝试 { 断言等(空, 1) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    // argc 0/1/4 与消息类型
    check("尝试 { 断言等() } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(1) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(1, 1, 【m】, 2) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(1, 1, 2) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    // 异型容器恒不等 → 断言失败；函数不同一 → 断言失败
    check("尝试 { 断言等([1], {【a】: 1}) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check(
        "函数 f() { 结果 1 }\n函数 g() { 结果 1 }\n\
尝试 { 断言等(f, g) } 接住 (e, 码) { 文本：【{码}|{e}】 }",
    );
}

#[test]
fn d288_a64_ae_big_cycle() {
    check(
        "断言等(2 ^ 63, 2 ^ 63)\n\
断言等(-(2 ^ 63), -(2 ^ 63))\n\
断言等(2 ^ 62, 4611686018427387904)\n\
名 a = [1]\n\
a[0] = a\n\
断言等(a, a)\n\
名 b = [1]\n\
b[0] = b\n\
断言等(a, b)",
    );
    // BIG×INT 双向不等（连码对拍）
    check(
        "尝试 { 断言等(2 ^ 63, 9223372036854775807) } 接住 (e, 码) { 文本：【{码}|{e}】 }\n\
尝试 { 断言等(9223372036854775807, 2 ^ 63) } 接住 (e, 码) { 文本：【{码}|{e}】 }",
    );
    // 嵌套不等（专钉保存槽重叠——曾假判等）
    check("尝试 { 断言等([[1], [2]], [[1], [3]]) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    // 深嵌套 1001 层 → 比较过深（环对已由已访集拦下；此处为有限深链）
    check(
        "名 c = []\n名 d = []\n循环 i 从 1 到 1001 {\n  c = [c]\n  d = [d]\n}\n\
尝试 { 断言等(c, d) } 接住 (e, 码) { 文本：【{码}|{e}】 }",
    );
}

#[test]
fn d288_a64_ae_bigflt_boundary() {
    // 域内 BIG×FLT 精确等（2^62 可收 i64）
    check("断言等(2 ^ 62, 4611686018427387904.0)");
    // 超 i64：判等与序同源（L_STC_BFF）——全域 VM 同形
    check("断言等(2 ^ 63, 9223372036854775808.0)");
    check("断言等(9223372036854775808.0, 2 ^ 63)");
    check("断言等(-(2 ^ 63), -9223372036854775808.0)");
    check("尝试 { 断言等(2 ^ 63, 1e300) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(2 ^ 100, 1e30) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(1e30, 2 ^ 100) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
    check("尝试 { 断言等(2 ^ 63, 0.5) } 接住 (e, 码) { 文本：【{码}|{e}】 }");
}

// ── D289 排序 ────────────────────────────────────────────────────

#[test]
fn d289_a64_sort_basic() {
    check(
        "名 空表 = []\n\
文本：排序(空表)\n\
文本：空表\n\
名 单 = [7]\n\
排序(单)\n\
文本：单\n\
名 已 = [1, 2, 3]\n\
排序(已)\n\
文本：已\n\
名 逆 = [3, 2, 1]\n\
排序(逆)\n\
文本：逆\n\
名 重 = [2, 1, 2, 1]\n\
排序(重)\n\
文本：重\n\
名 浮 = [2.5, -1, 3.0, 0]\n\
排序(浮)\n\
文本：浮\n\
名 文 = [【b】, 【a】, 【c】, 【aa】]\n\
排序(文)\n\
文本：文\n\
名 别 = [3, 1]\n\
名 别名 = 别\n\
排序(别)\n\
文本：别名\n\
文本：类型(排序(空表))",
    );
}

#[test]
fn d289_a64_sort_exact() {
    check(
        "名 z = 2 ^ 63 - 2 ^ 63\n\
文本：z\n\
名 a = [2 ^ 63, 9223372036854775807, -9223372036854775808, 0]\n\
排序(a)\n\
文本：a\n\
名 b = [2 ^ 63, -2 ^ 62, 2 ^ 62]\n\
排序(b)\n\
文本：b\n\
名 c = [2 ^ 63, 1.5, -0.5]\n\
排序(c)\n\
文本：c\n\
名 d = [2 ^ 63, 9223372036854775808.0, 0.5]\n\
排序(d)\n\
文本：d",
    );
}

#[test]
fn d289_a64_sort_key() {
    check(
        "名 次 = 0\n\
函数 键(x) {\n  次 += 1\n  结果 x\n}\n\
名 a = [3, 1, 2]\n\
文本：排序(a, 键)\n\
文本：a\n\
文本：次\n\
名 b = [【bbb】, 【a】, 【cc】]\n\
排序(b, 长度)\n\
文本：b\n\
函数 负(x, 基 = -1) { 结果 x * 基 }\n\
名 c = [1, 3, 2]\n\
排序(c, 负)\n\
文本：c\n\
函数 首(p) { 结果 p[0] }\n\
名 d = [[2, 【甲】], [1, 【乙】], [2, 【丙】], [1, 【丁】]]\n\
排序(d, 首)\n\
文本：d",
    );
}

#[test]
fn d321_a64_rtcall_key_buildstr() {
    // D321（D319 ①）：键回调体走 BuildStr——旧 L_RTCALL 跨 blr 持活 x26
    // （旧 CurInfo），被 BuildStr 写穿；本锚先比排序输出，再逼一次 die 看帧名。
    check(
        "函数 键(x) { 结果 【k】 + 转字(x) }\n\
名 a = [10, 2, 1]\n\
文本：排序(a, 键)\n\
文本：a",
    );
    check_die(
        "函数 键(x) { 结果 【k】 + 转字(x) }\n\
名 a = [3, 1, 2]\n\
排序(a, 键)\n\
文本：1 / 0",
        "于 主",
    );
}

#[test]
fn d289_a64_sort_guards() {
    for s in [
        "排序()",
        "排序([1], [2], [3])",
        "排序(1)",
        "排序(【a】)",
        "排序([1], 2)",
        "排序([空, 1])",
        "排序([1, 【a】])",
        "排序([[1], [2]])",
        "排序([真, 假])",
        "排序([1], 长度)",
    ] {
        check(&format!("尝试 {{ {s} }} 接住 (e, 码) {{ 文本：【{{码}}|{{e}}】 }}"));
    }
}

#[test]
fn d289_a64_sort_strong_guarantee() {
    check(
        "函数 坏(x) { 如果 x == 2 { 错：【坏键】 } 结果 x }\n\
名 a = [3, 1, 2]\n\
尝试 { 排序(a, 坏) } 接住 (e) { 文本：e }\n\
文本：a\n\
函数 混(x) { 如果 x == 1 { 结果 【a】 } 结果 1 }\n\
名 b = [2, 3, 1]\n\
尝试 { 排序(b, 混) } 接住 (e) { 文本：e }\n\
文本：b",
    );
}

// ── D290 全链只读审计修复（一）──────────────────────────────────

#[test]
fn d290_a64_big_add_zero() {
    check(
        "名 a = 2 ^ 63 - 2 ^ 63\n\
文本：a\n\
文本：【abc】\n\
文本：a\n\
文本：a == 0\n\
文本：-(2 ^ 63) + 2 ^ 63\n\
文本：a + 5",
    );
}

#[test]
fn d290_a64_container_eq() {
    check(
        "文本：[1, [2, 3]] == [1, [2, 3]]\n\
文本：[1, [2, 3]] == [1, [2, 4]]\n\
文本：[1, [2, 3]] != [1, [2, 4]]\n\
文本：[1] != [1]\n\
文本：{【a】: 1, 【b】: 2} == {【b】: 2, 【a】: 1}\n\
文本：{【a】: 1} != {【a】: 2}\n\
文本：[1] == {【a】: 1}\n\
名 x = [1]\n\
追加(x, x)\n\
文本：x == x\n\
文本：x != x",
    );
}

#[test]
fn d290_a64_flt_ne_nonnum() {
    check(
        "文本：1.5 != 【x】\n\
文本：【x】 != 1.5\n\
文本：1.5 == 【x】\n\
文本：【x】 == 1.5\n\
文本：1.5 != 真\n\
文本：真 != 1.5\n\
文本：1.5 != 2\n\
文本：2 != 1.5\n\
文本：1.5 != 1.5\n\
文本：0.0 != -0.0\n\
文本：【a】 != 【b】",
    );
}

// ── D291 栈字节护栏 ─────────────────────────────────────────────

#[test]
fn d291_a64_stack_bytes_guard() {
    let mut src = String::from("函数 f(n) {\n");
    for i in 0..4000 {
        src.push_str(&format!("  名 v{i} = {i}\n"));
    }
    src.push_str("  如果 n > 0 { 结果 f(n - 1) }\n  结果 0\n}\n文本：f(400)\n");
    let fp = super::fp_of(&src);
    let img = super::compile_a64(&fp).expect("选择器编译");
    let (out, code) = super::run_kernel(img, &[], 40_000_000);
    assert_eq!(
        code,
        127,
        "栈字节护栏应 die 127（流：{:?}）",
        String::from_utf8_lossy(&out)
    );
    let got = String::from_utf8_lossy(&out);
    assert!(got.contains("递归过深（栈空间不足）"), "栈字节诊断：{got:?}");
}

// ── D293 模板插值容器/函数 ──────────────────────────────────────

#[test]
fn d293_a64_template_container() {
    check(
        "函数 f(x) { 结果 x }\n\
名 d = {【k】: 1}\n\
文本：【{[1, 2]}】\n\
文本：【{d}】\n\
文本：【{f}】\n\
文本：【{长度}】",
    );
}

// ── D294 远条件跳（60,000 局部）─────────────────────────────────

#[test]
fn d294_a64_far_cond_branch() {
    let mut src = String::from("函数 f() {\n  文本：12345678901234567890 + 1\n");
    for i in 0..60_000 {
        src.push_str(&format!("  名 v{i} = {i}\n"));
    }
    src.push_str("  结果 0\n}\n文本：f()\n");
    check_fuel(&src, 20_000_000);
}

// ── D297 块级条件跳远形（if 前向＋循环回边）──────────────────────

#[test]
fn d297_a64_far_block_branch() {
    let mut src = String::from("函数 f_if(n) {\n  如果 n > 0 {\n");
    for i in 0..60_000 {
        src.push_str(&format!("    名 a{i} = {i}\n"));
    }
    src.push_str("    文本：【IF】\n  }\n  结果 0\n}\n函数 f_loop(n) {\n  循环 i 从 1 到 2 {\n");
    for i in 0..60_000 {
        src.push_str(&format!("    名 b{i} = {i}\n"));
    }
    src.push_str("    文本：i\n  }\n  结果 0\n}\n文本：f_if(1)\n文本：f_loop(1)\n");
    let fp = super::fp_of(&src);
    let img = super::compile_a64(&fp).expect("选择器编译");
    assert!(img.len() > 1 << 20, "映像应 >1 MiB（远跳面真实）：{}", img.len());
    let mut want = vec![];
    tansnow::vm::run(&fp, &mut want).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", want.join("\n")).into_bytes();
    let (out, code) = super::run_kernel(img, &[], 40_000_000);
    assert_eq!(code, 0, "出口码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "A64 != VM");
}

// ── D299 排序归并（n>16）────────────────────────────────────────

#[test]
fn d299_a64_sort_merge() {
    check(
        "名 a = [17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]\n\
排序(a)\n文本：a\n\
名 b = []\n循环 i 从 1 到 17 { 追加(b, 18 - i) }\n排序(b)\n文本：b\n\
名 c = []\n循环 i 从 1 到 40 { 追加(c, i % 5) }\n排序(c)\n文本：c\n\
名 d = []\n循环 i 从 1 到 25 { 追加(d, 25 - i + 0.5) }\n排序(d)\n文本：d\n\
名 e = [【t】, 【s】, 【r】, 【q】, 【p】, 【o】, 【n】, 【m】, 【l】, 【k】, 【j】, 【i】, 【h】, 【g】, 【f】, 【e】, 【d】, 【c】, 【b】, 【a】]\n\
排序(e)\n文本：e\n\
名 f = []\n循环 i 从 0 到 17 { 追加(f, 2 ^ 63 + (17 - i)) }\n排序(f)\n文本：f",
    );
}

#[test]
fn d299_a64_sort_merge_stable_key() {
    check(
        "函数 首(p) { 结果 p[0] }\n\
名 对 = []\n循环 i 从 1 到 30 { 追加(对, [i % 3, i]) }\n排序(对, 首)\n文本：对\n\
名 次 = 0\n函数 计(x) { 次 += 1\n  结果 x }\n\
名 数 = []\n循环 i 从 1 到 25 { 追加(数, 26 - i) }\n排序(数, 计)\n文本：数\n文本：次\n\
名 词 = []\n循环 i 从 1 到 20 { 追加(词, 段(【abcdefghijklmnopqrst】, 0, 20 - i)) }\n排序(词, 长度)\n文本：词",
    );
}

#[test]
fn d299_a64_sort_merge_guards() {
    check(
        "函数 坏(x) { 如果 x == 7 { 错：【坏】 } 结果 x }\n\
名 a = []\n循环 i 从 1 到 20 { 追加(a, i) }\n\
尝试 { 排序(a, 坏) } 接住 (e) { 文本：e }\n文本：a\n\
函数 混(x) { 如果 x % 2 == 0 { 结果 【x】 } 结果 x }\n\
名 b = []\n循环 i 从 1 到 20 { 追加(b, i) }\n\
尝试 { 排序(b, 混) } 接住 (e) { 文本：e }\n文本：b",
    );
}

// ── D301 BIG×FLT 判等/比大小精确混合面 ─────────────────────────

#[test]
fn d301_a64_big_float_cmp() {
    check(
        "文本：2 ^ 63 == 9223372036854775808.0\n\
文本：2 ^ 63 + 1 == 9223372036854775808.0\n\
文本：9223372036854775808.0 == 2 ^ 63\n\
文本：9223372036854775808.0 != 2 ^ 63\n\
文本：-(2 ^ 63) == -9223372036854775808.0\n\
文本：-(2 ^ 63) < 0.0\n\
文本：2 ^ 100 < 1e30\n\
文本：1e30 > 2 ^ 100\n\
文本：2 ^ 63 > 0.5\n\
文本：0.5 < 2 ^ 63\n\
文本：2 ^ 63 >= 9223372036854775808.0\n\
文本：2 ^ 63 <= 9223372036854775808.0",
    );
}

// ── D302 乘方 ^ 全语义 ──────────────────────────────────────────

#[test]
fn d302_a64_pow_vm() {
    check(
        "文本：2 ^ 10\n\
文本：(-2) ^ 3\n\
文本：2 ^ -1\n\
文本：0 ^ 0\n\
文本：1 ^ 1000000000000000000000000\n\
文本：(-1) ^ 3\n\
文本：(-1) ^ 4\n\
文本：2.0 ^ 10\n\
文本：2.5 ^ 2\n\
文本：(-2.0) ^ 3\n\
文本：2 ^ 100\n\
文本：2 ^ 200\n\
文本：2 ^ 63 == 9223372036854775808\n\
文本：2 ^ 64 == 18446744073709551616\n\
文本：2 ^ 100 == 1267650600228229401496703205376\n\
名 p = 3\np ^= 4\n文本：p\n\
名 q = 2.0\nq ^= 10\n文本：q\n\
名 r = 2\nr ^= -1\n文本：r\n\
名 s = 2\ns ^= 2\n文本：s",
    );
    // 诊断面（含码与全文对拍）
    for s in [
        "2 ^ 【x】",
        "【x】 ^ 2",
        "2 ^ 真",
        "2.5 ^ 0.5",
        "2 ^ 1.5",
        "2.0 ^ 9223372036854775808.0",
        "2 ^ 10000000000",
        "2 ^ (2 ^ 100)",
        "2 ^ (-(2 ^ 100))",
        "1e308 ^ 2",
        "0 ^ -1",
    ] {
        check(&format!("尝试 {{ {s} }} 接住 (e, 码) {{ 文本：【{{码}}|{{e}}】 }}"));
    }
}

// ── D303 浮点最短打印全域 ───────────────────────────────────────

#[test]
fn d303_a64_flt_shortest_boundaries() {
    let mut src = String::new();
    for e in -160..=80 {
        src.push_str(&format!("文本：2.0 ^ {e}\n"));
    }
    for lit in [
        "5e-324",
        "1.7976931348623157e308",
        "1e300",
        "1e-300",
        "2.2250738585072014e-308",
        "2.0 ^ 64",
        "2.0 ^ -140",
        "1.5",
        "0.1",
        "-0.0",
        "123456789.123456789",
    ] {
        src.push_str(&format!("文本：{lit}\n"));
    }
    src.push_str("设种子(987654321)\n循环 i 从 1 到 200 {\n  文本：随机(-1000000, 1000000) / 7.0\n}\n");
    check_fuel(&src, 20_000_000);
}

#[test]
fn d303_a64_tostr_boundaries() {
    check(
        "文本：转字(2.0 ^ 64)\n\
文本：转字(2.0 ^ -140)\n\
文本：转字(2.0 ^ 70)\n\
文本：转字(2.0 ^ -70)\n\
文本：转字(1e30)\n\
文本：转字(1e-30)\n\
文本：转字(0.1)\n\
文本：转字(1.5)\n\
文本：转字(2 ^ 63)",
    );
}
