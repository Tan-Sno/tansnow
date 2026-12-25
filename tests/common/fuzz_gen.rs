//! D124/D126 差分 fuzz 生成器（tests 与原生套件共享——fuzz.rs 与 phase4_native.rs
//! 共用同一生成器，保证随机对拍面同源）。
//! 约束：必然终止（无 当/无递归/循环界小常量/函数体纯表达式禁互调）；
//! die 也是语义（调用方含 stderr 文案与行号逐字对拍）。

pub struct Rng(pub u64);

impl Rng {
    fn nu(&mut self) -> u64 {
        let mut s = self.0;
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 = s;
        s
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.nu() % n.max(1)
    }
    pub fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.nu() % ((hi - lo + 1) as u64)) as i64
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

pub const WORDS: [&str; 6] = ["梦", "码", "ab", " hi ", "山", "z9"];
pub const NAMES: [&str; 5] = ["甲", "乙", "丙", "丁", "戊"];
pub const FNAMES: [&str; 3] = ["音一", "音二", "音三"];
/// D129-MR1 池重命名律的第二池（件级 allow——fuzz 靶专用，余靶 dead_code 豁免）：与首池/RNG 流消耗同构（同长同序），字符与
/// 字面量原子/词池零交集——同种子双池生成＝纯变量重命名，输出必须逐字同。
#[allow(dead_code)]
pub const NAMES_B: [&str; 5] = ["壹", "贰", "叁", "肆", "伍"];
#[allow(dead_code)]
pub const FNAMES_B: [&str; 3] = ["音四", "音五", "音六"];

/// 名字/函数名池（D129：参数化——MR1 变形测试以双池同种子生成重命名对）
#[allow(dead_code)]
pub struct Pools<'a> {
    pub names: &'a [&'a str],
    pub fnames: &'a [&'a str],
}

#[allow(dead_code)]
pub const POOLS_A: Pools<'static> = Pools {
    names: &NAMES,
    fnames: &FNAMES,
};
#[allow(dead_code)]
pub const POOLS_B: Pools<'static> = Pools {
    names: &NAMES_B,
    fnames: &FNAMES_B,
};

/// D126-A2：字符串字母表（shell 内合法的源级原子——码点深水：emoji 4 字节/
/// 组合符/全角空白/引号字符/转义对/【字面）；空串由长度 0 承担
pub const STR_ATOMS: &[&str] = &[
    "梦",
    "码",
    "山",
    "水",
    "a",
    "Z",
    "9",
    " ",
    "\t",
    "😀",
    "é",
    "e\u{0301}",
    "\u{3000}",
    "\"",
    "'",
    "`",
    "\\\\",
    "\\{",
    "\\}",
    "\\】",
    "\\n",
    "【",
    "，",
    "。",
];

/// 随机串体（长度 0..=5；原子皆为合法源级转义或字面）
pub fn gen_string_body(g: &mut Rng) -> String {
    let n = g.below(6);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(g.pick(STR_ATOMS));
    }
    s
}

/// 数值字面量池（D126-A3：i64 两界与越界一步／BIG／浮点深水——边界值是
/// 升格/判等/精确序的高频病灶）
pub const NUM_ATOMS: &[&str] = &[
    "9223372036854775807",
    "-9223372036854775808",
    "9223372036854775808",
    "-9223372036854775809",
    "100000000000000000000",
    "123456789012345678901234567890",
    "0",
    "-1",
    "1.5",
    "0.1",
    "2.675",
    "1e308",
    "5e-324",
    "-0.0",
    "3.0",
];

/// 表达式生成（深度受限；类型错误自然发生——die 也是被测语义）
pub fn gen_expr(g: &mut Rng, vars: &[String], d: u32, pl: &Pools) -> String {
    if d > 10 {
        panic!("gen_expr 深度 {}——非递减环实锤", d);
    }
    if d == 0 {
        return match g.below(14) {
            0..=3 => g.range(-9, 9).to_string(),
            4 => format!("{}.{}", g.range(-9, 9), g.below(10)),
            5 => g.pick(&WORDS).to_string(),
            6 => "真".to_string(),
            7 => "假".to_string(),
            8 | 9 => {
                if vars.is_empty() {
                    g.range(-5, 5).to_string()
                } else {
                    g.pick(vars).clone()
                }
            }
            10 => format!("【{}】", gen_string_body(g)),
            // D126-A3：数值深水（i64 两界/越界一步/BIG/浮点深水）
            11 | 12 => g.pick(NUM_ATOMS).to_string(),
            _ => "空".to_string(),
        };
    }
    match g.below(22) {
        0 => format!("-({})", gen_expr(g, vars, d - 1, pl)),
        1 => format!("非 ({})", gen_expr(g, vars, d - 1, pl)),
        2 | 3 => {
            let op = g.pick(&["+", "-", "*", "/", "//", "%", "^"]);
            format!(
                "({} {} {})",
                gen_expr(g, vars, d - 1, pl),
                op,
                gen_expr(g, vars, d - 1, pl)
            )
        }
        4 => {
            // 链式比较（D033/D098 短路）
            let n = 1 + g.below(3);
            let s = gen_expr(g, vars, d - 1, pl);
            let mut chain = String::new();
            chain.push_str(&s);
            for _ in 0..n {
                let op = g.pick(&["==", "!=", "<", "<=", ">", ">="]);
                chain.push_str(&format!(" {} {}", op, gen_expr(g, vars, d - 1, pl)));
            }
            chain
        }
        5 => {
            // 且/或（短路——右侧副作用面）
            let op = g.pick(&["且", "或"]);
            format!(
                "({} {} {})",
                gen_bool(g, vars, d - 1, pl),
                op,
                gen_bool(g, vars, d - 1, pl)
            )
        }
        6 => format!("长度({})", gen_expr(g, vars, d - 1, pl)),
        7 => format!("类型({})", gen_expr(g, vars, d - 1, pl)),
        8 => format!("转字({})", gen_expr(g, vars, d - 1, pl)),
        9 => {
            // 字符串内置（第一参数恒受事串——参数序 D045；类型 die 也是语义）
            let f = g.pick(&["大写", "小写", "去空白", "拆行", "引"]);
            format!("{}({})", f, gen_str(g, vars, d - 1, pl))
        }
        10 => {
            let f = g.pick(&["查找", "开头是", "结尾是"]);
            format!(
                "{}({}, {})",
                f,
                gen_str(g, vars, d - 1, pl),
                gen_str(g, vars, d - 1, pl)
            )
        }
        11 => format!(
            "段({}, {}, {})",
            gen_str(g, vars, d - 1, pl),
            // D126-A3：下标深水（负界/界外/空区间 止=起−1 形——die 与空串都是语义）
            g.range(-2, 6),
            g.range(-2, 6)
        ),
        12 => {
            // 文转数：合法与畸形半半（畸形 die 也是语义——D057 同规则域）
            match g.below(4) {
                0 => format!("文转数(【{}】)", g.range(-99, 99)),
                1 => format!(
                    "文转数(【{}】)",
                    g.pick(&["1_0", "1.", "1e", "abc", "", "１２", " 7", "7 ", "1_"])
                ),
                2 => format!(
                    "文转数(【{}】)",
                    g.pick(&[
                        "9223372036854775807",
                        "9223372036854775808",
                        "1e309",
                        "1e-400"
                    ])
                ),
                _ => format!("文转数(【{}.{}】)", g.range(0, 99), g.below(10)),
            }
        }
        13 => {
            // 数组字面量＋下标（越界 die 也是语义）
            format!(
                "[{}, {}][{}]",
                gen_expr(g, vars, d - 1, pl),
                gen_expr(g, vars, d - 1, pl),
                g.range(-3, 3)
            )
        }
        14 => {
            // 函数调用（函数体纯表达式——无递归，保终止）
            if vars.is_empty() {
                gen_expr(g, vars, 0, pl)
            } else {
                format!("{}({})", g.pick(pl.fnames), g.pick(vars))
            }
        }
        15 => {
            // 模板槽（槽内表达式；嵌壳合法——D026 槽递归）
            format!("【a{{{}}}b】", gen_expr(g, vars, d - 1, pl))
        }
        16 => {
            // 字符串拼接（提取式装载面——t = t + x 两处独立实现）
            let v = if vars.is_empty() {
                "x".to_string()
            } else {
                g.pick(vars).clone()
            };
            format!("({} + {})", gen_str(g, vars, d - 1, pl), v)
        }
        17 => format!(
            "含({}, {})",
            gen_expr(g, vars, d - 1, pl),
            gen_expr(g, vars, d - 1, pl)
        ),
        18 => format!("是空({})", gen_expr(g, vars, d - 1, pl)),
        19 => format!(
            "保留({}, {})",
            gen_expr(g, vars, d - 1, pl),
            // D126-A3：位数域两端（0 与 1000）入池
            g.pick(&["0", "1", "2", "5", "1000"])
        ),
        20 => format!("取整({})", gen_expr(g, vars, d - 1, pl)),
        _ => {
            // 位运算族（i64 域——BIG die 也是语义）
            let f = g.pick(&["位与", "位或", "位异或", "左移", "右移"]);
            format!("{}({}, {})", f, g.range(-8, 8), g.range(0, 5))
        }
    }
}

pub fn gen_str(g: &mut Rng, vars: &[String], d: u32, pl: &Pools) -> String {
    if d > 10 {
        panic!("gen_str 深度 {}——非递减环实锤", d);
    }
    // D124 排障：转字 臂曾无 d==0 早退——gen_str(0) 走 gen_expr(0-1)＝u32::MAX
    // 无限下潜（深度哨兵当场实锤）。基形早退。
    if d == 0 {
        return match g.below(2) {
            0 => format!("【{}】", gen_string_body(g)),
            _ => {
                if vars.is_empty() {
                    "【x】".to_string()
                } else {
                    g.pick(vars).clone()
                }
            }
        };
    }
    match g.below(4) {
        0 => format!("【{}】", gen_string_body(g)),
        1 => gen_expr(g, vars, d - 1, pl),
        2 => format!("转字({})", gen_expr(g, vars, d - 1, pl)),
        _ => {
            if vars.is_empty() {
                "【x】".to_string()
            } else {
                g.pick(vars).clone()
            }
        }
    }
}

pub fn gen_bool(g: &mut Rng, vars: &[String], d: u32, pl: &Pools) -> String {
    if d > 10 {
        panic!("gen_bool 深度 {}——非递减环实锤", d);
    }
    if d == 0 || g.chance(40) {
        return g.pick(&["真", "假"]).to_string();
    }
    match g.below(3) {
        0 => format!(
            "({} == {})",
            gen_expr(g, vars, d - 1, pl),
            gen_expr(g, vars, d - 1, pl)
        ),
        1 => format!(
            "({} {} {})",
            gen_expr(g, vars, d - 1, pl),
            g.pick(&["<", "<=", ">", ">="]),
            gen_expr(g, vars, d - 1, pl)
        ),
        _ => format!("非 ({})", gen_bool(g, vars, d - 1, pl)),
    }
}

/// 语句生成（必然终止：循环界小常量、无 当、无递归）
pub fn gen_stmts(
    g: &mut Rng,
    vars: &mut Vec<String>,
    arrs: &mut Vec<String>,
    n: usize,
    d: u32,
    out: &mut String,
    pl: &Pools,
) {
    for _ in 0..n {
        gen_stmt(g, vars, arrs, d, out, pl);
    }
}

pub fn gen_stmt(
    g: &mut Rng,
    vars: &mut Vec<String>,
    arrs: &mut Vec<String>,
    d: u32,
    out: &mut String,
    pl: &Pools,
) {
    if d > 10 {
        panic!("gen_stmt 深度 {}——非递减环实锤", d);
    }
    match g.below(if d >= 2 { 5 } else { 22 }) {
        0 => {
            let v = fresh(g, vars, pl);
            out.push_str(&format!("名 {} = {}\n", v, gen_expr(g, vars, 2, pl)));
        }
        1 => {
            if vars.is_empty() {
                out.push_str(&format!(
                    "名 {} = {}\n",
                    fresh(g, vars, pl),
                    gen_expr(g, vars, 2, pl)
                ));
            } else {
                let v = g.pick(vars).clone();
                out.push_str(&format!("{} = {}\n", v, gen_expr(g, vars, 2, pl)));
            }
        }
        2 => {
            // 复合赋值（D114 H3 求值序面——右值随机）
            if vars.is_empty() {
                let v = fresh(g, vars, pl);
                out.push_str(&format!("名 {} = {}\n", v, gen_expr(g, vars, 2, pl)));
            } else {
                let v = g.pick(vars).clone();
                let op = g.pick(&["+=", "-=", "*=", "//="]);
                out.push_str(&format!("{} {} {}\n", v, op, gen_expr(g, vars, 2, pl)));
            }
        }
        3 => {
            // 字符串自拼接（提取式装载面：t = t + x 形——两端独立实现）
            let v = fresh(g, vars, pl);
            out.push_str(&format!("名 {} = 【{}】\n", v, g.pick(&WORDS)));
            let w = if vars.len() > 1 {
                let cands: Vec<&String> = vars.iter().filter(|x| ***x != v).collect();
                if cands.is_empty() {
                    v.clone()
                } else {
                    (*g.pick(&cands)).clone()
                }
            } else {
                v.clone()
            };
            out.push_str(&format!("{} = {} + {}\n", v, v, w));
        }
        4 => out.push_str(&format!("文本：{}\n", gen_expr(g, vars, 2, pl))),
        5 => {
            // 如果/否则（嵌套深度受 d 限）
            out.push_str(&format!("如果 {} {{\n", gen_bool(g, vars, 2, pl)));
            let k = 1 + g.below(3) as usize;
            gen_stmts(g, vars, arrs, k, d + 1, out, pl);
            out.push_str("} 否则 {\n");
            let k = 1 + g.below(2) as usize;
            gen_stmts(g, vars, arrs, k, d + 1, out, pl);
            out.push_str("}\n");
        }
        6 => {
            // 范围循环（界小常量——必然终止；每轮新绑定 D032）
            let v = fresh(g, vars, pl);
            out.push_str(&format!(
                "循环 {} 从 {} 到 {} {{\n",
                v,
                g.range(-2, 2),
                g.range(0, 4)
            ));
            let k = 1 + g.below(3) as usize;
            gen_stmts(g, vars, arrs, k, d + 1, out, pl);
            out.push_str("}\n");
        }
        7 => {
            // 遍历循环（数组变量池——入口快照 D077；循环内追加面）
            if arrs.is_empty() {
                let v = fresh(g, vars, pl);
                out.push_str(&format!("名 {} = [1, 2, 3]\n", v));
                arrs.push(v);
            }
            let a = g.pick(arrs).clone();
            let v = fresh(g, vars, pl);
            out.push_str(&format!("循环 {} 于 {} {{\n", v, a));
            let k = 1 + g.below(2) as usize;
            gen_stmts(g, vars, arrs, k, d + 1, out, pl);
            if g.chance(30) {
                out.push_str(&format!("  追加({}, {})\n", a, g.range(0, 9)));
            }
            out.push_str("}\n");
        }
        8 => {
            // 尝试/接住（die 也是语义：接住面文案＝裸消息）
            out.push_str("尝试 {\n");
            let k = 1 + g.below(2) as usize;
            gen_stmts(g, vars, arrs, k, d + 1, out, pl);
            out.push_str("} 接住 (e) {\n");
            if g.chance(50) {
                out.push_str("  文本：【接：{e}】\n");
            }
            out.push_str("}\n");
        }
        9 => {
            // 排序（D121 新实现；原地副作用——数组变量池）
            if arrs.is_empty() {
                let v = fresh(g, vars, pl);
                out.push_str(&format!(
                    "名 {} = [{}, {}, {}]\n",
                    v,
                    g.range(-9, 9),
                    g.range(-9, 9),
                    g.range(-9, 9)
                ));
                arrs.push(v);
            }
            let a = g.pick(arrs).clone();
            match g.below(5) {
                // D126-A5：键形深化——键抛错（强保证：数组保持原状）/
                // 内置作键（die 也是语义）/既有 p[0] 键形/无键形
                0 => {
                    // 键恒抛——强保证面：接住后数组必须保持原状
                    out.push_str(&format!(
                        "尝试 {{\n  排序({}, 函数(p) {{ 错：【拒】 }})\n}} 接住 (e) {{\n  文本：【接：{{e}}】\n}}\n文本：{}\n",
                        a, a
                    ));
                }
                1 => {
                    out.push_str(&format!(
                        "尝试 {{\n  排序({}, 长度)\n}} 接住 (e) {{\n  文本：【接：{{e}}】\n}}\n",
                        a
                    ));
                }
                2 | 3 => {
                    out.push_str(&format!("排序({}, 函数(p) {{ 结果 p[0] }})\n", a));
                    out.push_str(&format!("文本：{}\n", a));
                }
                _ => {
                    out.push_str(&format!("排序({})\n", a));
                    out.push_str(&format!("文本：{}\n", a));
                }
            }
        }
        10 => {
            // 下标写/复合下标赋值（越界 die 也是语义）
            if arrs.is_empty() {
                let v = fresh(g, vars, pl);
                out.push_str(&format!("名 {} = [1, 2, 3]\n", v));
                arrs.push(v);
            }
            let a = g.pick(arrs).clone();
            let op = if g.chance(50) { "+=" } else { "=" };
            out.push_str(&format!(
                "{}[{}] {} {}\n",
                a,
                g.range(0, 4),
                op,
                gen_expr(g, vars, 1, pl)
            ));
        }
        11 => {
            // 函数定义（体为纯表达式——无递归无互调，保终止）
            let f = *g.pick(pl.fnames);
            let p = g.pick(&["壬", "癸"]);
            out.push_str(&format!(
                "函数 {}({}) {{\n  结果 {} * {} + {}\n}}\n",
                f,
                p,
                gen_expr(g, &[p.to_string()], 1, pl),
                g.range(1, 4),
                g.range(0, 5)
            ));
            out.push_str(&format!("文本：{}({})\n", f, g.range(-3, 5)));
        }
        12 => {
            // 默认参数（D101 callee 帧面）
            let f = *g.pick(pl.fnames);
            out.push_str(&format!(
                "函数 {}(壬, 癸 = {}) {{\n  结果 壬 + 癸\n}}\n文本：{}({})\n文本：{}({}, {})\n",
                f,
                g.range(-3, 3),
                f,
                g.range(-3, 5),
                f,
                g.range(-3, 5),
                g.range(-3, 5)
            ));
        }
        13 => {
            // 闭包（计数器——捕获写穿面）
            let f = *g.pick(pl.fnames);
            let v = fresh(g, vars, pl);
            out.push_str(&format!(
                "函数 {}() {{\n  名 n = 0\n  结果 函数() {{\n    n += 1\n    结果 n\n  }}\n}}\n名 {} = {}()\n文本：{}()\n文本：{}()\n",
                f, v, f, v, v
            ));
        }
        14 => {
            // D127-B1：排序键形计次——键经闭包计数，键恰一次（D108b）＝计次等于
            // 数组长；计数闭包跨内置回调（invoke_sync/rt_call）捕获写穿
            let cnt = fresh(g, vars, pl);
            let adder = fresh(g, vars, pl);
            out.push_str(&format!("名 {} = 0\n", cnt));
            out.push_str(&format!(
                "函数 {}() {{\n  {} += 1\n  结果 {}\n}}\n",
                adder, cnt, cnt
            ));
            if arrs.is_empty() {
                let v = fresh(g, vars, pl);
                out.push_str(&format!(
                    "名 {} = [{}, {}, {}]\n",
                    v,
                    g.range(-9, 9),
                    g.range(-9, 9),
                    g.range(-9, 9)
                ));
                arrs.push(v);
            }
            let a = g.pick(arrs).clone();
            out.push_str(&format!(
                "排序({}, 函数(p) {{\n  {}()\n  结果 p\n}})\n文本：{}\n文本：长度({})\n",
                a, adder, cnt, a
            ));
        }
        15 => {
            // D127-B2：切分/连接 往返恒等（任意非空分隔符——性质面）
            // D290：先落一个变量再往返——曾两次独立 gen_string_body，实际在比
            // 解(A)==B（方向未测；B 独立随机时性质几乎恒假）
            let sep = g.pick(&[",", "·", "山"]);
            let s = fresh(g, vars, pl);
            out.push_str(&format!(
                "名 {} = 【{}】\n文本：连接(切分({}, 【{}】), 【{}】) == {}\n",
                s,
                gen_string_body(g),
                s,
                sep,
                sep,
                s
            ));
        }
        16 => {
            // D127-B3：双层循环嵌套（界小常量；内层写外层数组——快照组合面）
            if arrs.is_empty() {
                let v = fresh(g, vars, pl);
                out.push_str(&format!("名 {} = [0, 0, 0]\n", v));
                arrs.push(v);
            }
            let a = g.pick(arrs).clone();
            out.push_str("循环 i 从 0 到 1 {\n  循环 j 从 0 到 1 {\n");
            out.push_str(&format!(
                "    {}[i * 2 + j] = i + j + {}\n",
                a,
                g.range(0, 3)
            ));
            out.push_str("  }\n}\n");
            out.push_str(&format!("文本：{}\n", a));
        }
        17 => {
            // D127-B4：错误码链——(e, 码) 双形态＋重抛链（D107 面）
            match g.below(3) {
                0 => out.push_str(
                    "尝试 {\n  尝试 {\n    错：【内】\n  } 接住 (e) {\n    错：【外{e}】\n  }\n} 接住 (e2) {\n  文本：【捕：{e2}】\n}\n",
                ),
                1 => out.push_str(
                    "尝试 {\n  文本：1 / 0\n} 接住 (e, 码) {\n  文本：【{码}：{e}】\n}\n",
                ),
                _ => out.push_str(
                    "尝试 {\n  名 a = [1]\n  文本：a[5]\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}\n",
                ),
            }
        }
        19 => {
            // D128-C2：字典面（生成器字典覆盖自此非零）——字面量构造＋下标读
            // （缺键 die 也是语义）＋下标写（覆盖/缺键插入，键表保持插入序）＋
            // 含＋遍历（键表快照序 D077）＋长度；非文字键 die 也是语义
            let d = fresh(g, vars, pl);
            let k1 = g.pick(&["子", "丑", "寅"]);
            let k2 = g.pick(&["卯", "辰", "巳"]);
            out.push_str(&format!(
                "名 {} = {{【{}】: {}, 【{}】: {}}}\n",
                d,
                k1,
                g.range(-9, 9),
                k2,
                gen_expr(g, vars, 1, pl)
            ));
            let probe = g.pick(&["子", "丑", "寅", "卯", "辰", "巳", "午"]);
            match g.below(4) {
                0 => out.push_str(&format!("文本：{}[【{}】]\n", d, probe)),
                1 => {
                    let key = if g.chance(70) {
                        format!("【{}】", probe)
                    } else {
                        g.range(-3, 3).to_string()
                    };
                    out.push_str(&format!("{}[{}] = {}\n", d, key, gen_expr(g, vars, 1, pl)));
                    out.push_str(&format!("文本：{}\n文本：长度({})\n", d, d));
                }
                2 => out.push_str(&format!(
                    "文本：含({}, 【{}】)\n文本：长度({})\n",
                    d, probe, d
                )),
                _ => {
                    let kv = fresh(g, vars, pl);
                    out.push_str(&format!(
                        "循环 {} 于 {} {{\n  文本：{}\n  文本：{}[{}]\n}}\n",
                        kv, d, kv, d, kv
                    ));
                }
            }
        }
        20 => {
            // D128-C1：字符串两参族补全——替换 三参直面（空旧串 die「旧串不能为
            // 空」/多命中全换/无命中原样）＋切分 直印（空分隔符 die「分隔符不能
            // 为空」/无命中单段——B2 只盖往返，直面在此）
            match g.below(2) {
                0 => out.push_str(&format!(
                    "文本：替换(【{}】, 【{}】, 【{}】)\n",
                    gen_string_body(g),
                    g.pick(&[",", "山", "梦", "a", ""]),
                    gen_string_body(g)
                )),
                _ => {
                    let sep = g.pick(&[",", "山", "梦", "a", ""]);
                    out.push_str(&format!(
                        "文本：切分(【{}】, 【{}】)\n文本：长度(切分(【{}】, 【{}】))\n",
                        gen_string_body(g),
                        sep,
                        gen_string_body(g),
                        sep
                    ));
                }
            }
        }
        21 => {
            // D128-C3：循环嵌套深度维——三层（界小常量；索引式 i*4+j*2+k 覆盖
            // 0..7——数组 8 元全活或 4 元越界半半，die 也是语义）
            let n = if g.chance(50) { 8 } else { 4 };
            let a = fresh(g, vars, pl);
            let elems = vec!["0"; n].join(", ");
            out.push_str(&format!("名 {} = [{}]\n", a, elems));
            arrs.push(a.clone());
            out.push_str("循环 i 从 0 到 1 {\n  循环 j 从 0 到 1 {\n    循环 k 从 0 到 1 {\n");
            out.push_str(&format!(
                "      {}[i * 4 + j * 2 + k] = i + j + k + {}\n",
                a,
                g.range(0, 3)
            ));
            out.push_str("    }\n  }\n}\n");
            out.push_str(&format!("文本：{}\n", a));
        }
        _ => {
            // D127-B5（＝18）：闭包捕获深化——带参计数器工厂（捕获参数＋跨调用存续）
            let f = *g.pick(pl.fnames);
            let v = fresh(g, vars, pl);
            let st = g.range(0, 9);
            out.push_str(&format!(
                "函数 {}(起) {{\n  结果 函数() {{\n    起 += 1\n    结果 起\n  }}\n}}\n名 {} = {}({})\n文本：{}()\n文本：{}()\n文本：{}()\n",
                f, v, f, st, v, v, v
            ));
        }
    }
}

pub fn fresh(g: &mut Rng, vars: &mut Vec<String>, pl: &Pools) -> String {
    loop {
        let v = format!("{}{}", g.pick(pl.names), g.below(1000));
        if !vars.contains(&v) {
            vars.push(v.clone());
            return v;
        }
    }
}

pub fn gen_program(g: &mut Rng) -> String {
    gen_program_pool(g, &POOLS_A)
}

#[allow(dead_code)]
/// D129-MR1：池参数化生成——同种子不同池＝纯变量重命名对（变形测试地基）
pub fn gen_program_pool(g: &mut Rng, pl: &Pools) -> String {
    let mut vars: Vec<String> = vec![];
    let mut arrs: Vec<String> = vec![];
    let mut out = String::new();
    // 开局种几个变量（文字/数组池）
    out.push_str(&format!(
        "名 {} = 【{}】\n",
        fresh(g, &mut vars, pl),
        g.pick(&WORDS)
    ));
    let a = fresh(g, &mut vars, pl);
    out.push_str(&format!(
        "名 {} = [{}, {}, {}]\n",
        a,
        g.range(-9, 9),
        g.range(-9, 9),
        g.range(-9, 9)
    ));
    arrs.push(a);
    let n0 = 4 + g.below(9) as usize;
    gen_stmts(g, &mut vars, &mut arrs, n0, 0, &mut out, pl);
    out
}

/// D223：模块形对生成——(模块源, 主程序源)。模块面只放无副作用终止形：
/// 公开 名（前置 0..2 个＋**后置 1..2 个**）/公开 函数（1..2 个，体恒引用
/// 一个后置 名——D220 病灶序「函数定义先于数据声明」、D222 提升的定向回归
/// 网）＋可选私有 名（`_` 前缀，不入模块典）＋可选模块面 文本。主程序：
/// 库 导入＋公开访问面＋互引面＋die 面（缺字段接住/私有字段裸 die——die
/// 也是语义，两端含行号逐字对拍）。文件名由调用方传入（沙盒物化用）。
pub fn gen_module_pair(g: &mut Rng, pl: &Pools, mod_name: &str) -> (String, String) {
    let mut mv: Vec<String> = vec![]; // 全部模块数据名（前置＋后置——提升后互见）
    let mut lib = String::new();
    // 前置公开数据 0..2
    let npre = g.below(3) as usize;
    for _ in 0..npre {
        let v = fresh(g, &mut mv, pl);
        lib.push_str(&format!("名 {} = {}\n", v, gen_expr(g, &mv, 2, pl)));
    }
    // 公开函数 1..2（fnames 按索引取防重名；体恒引用一个后置 名）
    let nfn = 1 + g.below(2) as usize;
    let mut fns: Vec<String> = vec![];
    let mut fnsrc = String::new();
    // 后置公开数据 1..2（先选名——函数体要引用）
    let npost = 1 + g.below(2) as usize;
    let mut post: Vec<String> = vec![];
    for _ in 0..npost {
        let v = fresh(g, &mut mv, pl);
        post.push(v);
    }
    for i in 0..nfn {
        let f = pl.fnames[i].to_string();
        fns.push(f.clone());
        let p = g.pick(&["壬", "癸"]).to_string();
        let pv = post[(g.below(post.len() as u64)) as usize].clone();
        let tail = if g.chance(50) {
            format!(" + {}", gen_expr(g, &mv, 1, pl))
        } else {
            String::new()
        };
        fnsrc.push_str(&format!(
            "函数 {}({}) {{\n  结果 {} * 3 + {}{}\n}}\n",
            f, p, pv, p, tail
        ));
    }
    // 组装模块：前置名 → 函数 → 后置名（病灶序）
    lib.push_str(&fnsrc);
    for v in &post {
        lib.push_str(&format!("名 {} = {}\n", v, gen_expr(g, &mv, 2, pl)));
    }
    // 私有名 30%（_ 前缀不入模块典——主程序访问 die 也是语义）
    let mut has_priv = false;
    if g.chance(30) {
        has_priv = true;
        lib.push_str(&format!("名 _私一 = {}\n", gen_expr(g, &mv, 1, pl)));
    }
    // 模块面文本 30%（模块体顶层输出面）
    if g.chance(30) {
        lib.push_str(&format!("文本：【M面】 + {}\n", gen_str(g, &mv, 1, pl)));
    }
    // 主程序：导入＋访问面
    let mut main = format!("库 M = 【{}】\n", mod_name);
    for v in &mv {
        main.push_str(&format!("文本：M.{}\n", v));
    }
    for f in &fns {
        main.push_str(&format!("文本：M.{}({})\n", f, gen_expr(g, &[], 1, pl)));
    }
    if g.chance(50) {
        let f = &fns[(g.below(fns.len() as u64)) as usize];
        let v = &mv[(g.below(mv.len() as u64)) as usize];
        main.push_str(&format!("文本：M.{}(M.{})\n", f, v));
    }
    main.push_str("尝试 {\n  文本：M.无有\n} 接住 (e) {\n  文本：【接：{e}】\n}\n");
    if has_priv && g.chance(50) {
        main.push_str("文本：M._私一\n");
    }
    (lib, main)
}
