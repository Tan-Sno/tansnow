//! 测试公共库：题集提取（单一事实源——tiku.rs 与 phase4_native.rs 共用）

// D182：本模块被九个测试二进制共用，各二进制只用其中一部分——逐个函数挂
// `#[allow(dead_code)]` 必漏（新增二进制/新增函数时即刻踩），故模块级豁免。
// 零警告纪律靠「本模块的每个 pub 项至少被一个二进制消费」人工核。
#![allow(dead_code)]
// clippy 1.99 的 `missing_const_for_thread_local` 对本模块 `RNG_HELD`（初始化器**已是**
// `const { … }` 块）仍误报，且挂宏调用上的 `#[allow]` 会被判 unused_attributes——故模块级豁免。
#![allow(clippy::missing_const_for_thread_local)]

pub mod fuzz_gen; // 生成器只在 fuzz/native 两二进制消费（模块级豁免已覆盖）
pub mod reduce; // 最小化器只在 fuzz 二进制消费
pub mod idna;
pub mod grapheme;

pub struct Case {
    pub id: String,
    pub program: String,
    pub expected: String,
    /// 双栏原文（右栏英文形态提取源——english_twin/X02 原生双胞胎用）
    pub program_raw: String,
    /// D337：右栏英文程序（与 `program` 逐行对齐；单栏行为空——由双栏闸兜底）。
    /// 双语记号骨架同构锚 `d337_bilingual_token_skeleton` 之单一取源。
    pub right: String,
}

pub fn tiku_text() -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("梦码题集.md");
    std::fs::read_to_string(p).expect("读取题集失败")
}

/// 双栏切分：跳过行首缩进后，以**首个非行首**的 ≥2 空格串为栏界。
/// 返回 `(左栏, 右栏)`；无栏界（单栏行）返回 `None`——「有无右栏」由此显式可判，
/// 不再靠 `left_col` 的隐式回落（旧式 `left_col(line) != line.trim_end()` 判据
/// 对**带缩进的单栏行**恒真：left_col 回落 `trim()` 去缩进，与 `trim_end()` 不等）。
pub fn split_cols(line: &str) -> Option<(String, String)> {
    let t = line.trim_end();
    let bytes = t.as_bytes();
    let mut start = 0;
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    let mut i = start;
    while i + 1 < bytes.len() {
        if bytes[i] == b' ' && bytes[i + 1] == b' ' && i > start {
            return Some((t[..i].trim_end().to_string(), t[i..].trim().to_string()));
        }
        i += 1;
    }
    None
}

/// 取左栏（中文形态）；单栏行回落整行（与 split_cols 同一事实源）
pub fn left_col(line: &str) -> String {
    split_cols(line).map_or_else(|| line.trim_end().trim().to_string(), |(l, _)| l)
}

pub fn extract_cases() -> Vec<Case> {
    let text = tiku_text();
    let lines: Vec<&str> = text.lines().collect();
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].starts_with("### ") {
            i += 1;
            continue;
        }
        let id = lines[i][4..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let mut j = i + 1;
        let mut program: Vec<String> = vec![];
        let mut program_raw: Vec<String> = vec![];
        let mut program_right: Vec<String> = vec![];
        let mut expected: Option<String> = None;
        let mut in_code = false;
        let mut want_fence = false;
        while j < lines.len() && !lines[j].starts_with("### ") {
            let l = lines[j];
            if l.starts_with("- 梦码") {
                in_code = true;
                j += 1;
                continue;
            }
            if in_code {
                let t = l.trim_end();
                let stop = t.trim().is_empty()
                    || t.starts_with("（")
                    || t.starts_with("【")
                    || t.starts_with("- ");
                if stop {
                    in_code = false;
                } else {
                    program_raw.push(t.to_string());
                    match split_cols(t) {
                        Some((l, r)) => {
                            program.push(l);
                            program_right.push(r);
                        }
                        None => {
                            program.push(t.trim().to_string());
                            program_right.push(String::new());
                        }
                    }
                }
            }
            if expected.is_none() && (l.contains("结果意向") || l.starts_with("- 意向")) {
                want_fence = true;
            }
            if want_fence && l.trim() == "```" {
                let indent = l.len() - l.trim_start().len();
                let pad = " ".repeat(indent);
                let mut k = j + 1;
                let mut ev = vec![];
                while k < lines.len() && lines[k].trim() != "```" {
                    // D292：只剥意向块的结构缩进（围栏缩进宽），保留行内首尾空白——
                    // 排版/格式化题的输出空白是语义，曾 trim() 令其不可表达。
                    let raw = lines[k];
                    let line = raw.strip_prefix(pad.as_str()).unwrap_or(raw);
                    ev.push(line.to_string());
                    k += 1;
                }
                let joined = ev.join("\n");
                if !joined.contains("〔") {
                    expected = Some(joined);
                }
                want_fence = false;
            }
            j += 1;
        }
        if !program.is_empty() {
            if let Some(exp) = expected {
                out.push(Case {
                    id,
                    program: program.join("\n"),
                    expected: exp,
                    program_raw: program_raw.join("\n"),
                    right: program_right.join("\n"),
                });
            }
        }
        i = j;
    }
    out
}
/// D296（C-7）：U 章多文件题语料——题面以 `tsnow 文件=<名>` 围栏声明伴随
/// 文件（主程序仍取既有裸围栏），`对账` 围栏给出机器可读意向：
/// `编译：<名>`＋`输出：<行>`（可多条）或 `词法错误：<串>`／`运行期错误：<串>`。
/// U12 为 EXTERNAL（TANSNOW_LIB），不设对账围栏，由专项围栏承担。
pub struct UCase {
    pub id: String,
    /// 文件名 → 内容（含主文件）
    pub files: Vec<(String, String)>,
    pub main: String,
    pub expect: UExpect,
    /// D332：英文形态（`对账（英）`）——同 files、独立主文件与期望；缺省＝无英文。
    pub en: Option<UEn>,
}

#[derive(Clone)]
pub struct UEn {
    pub main: String,
    pub expect: UExpect,
}

#[derive(Clone)]
pub enum UExpect {
    /// 逐行 stdout（多条 `输出：` 按序拼物理行）
    Out(Vec<String>),
    /// 词法错误须含该串
    Lex(String),
    /// 树/VM 运行期错误须含该串
    RunErr(String),
}

/// 围栏题抽取的**单一事实源**（房规 56）：U 章与 L 章共用同一套围栏解析
/// （`tsnow 文件=`／裸围栏／`对账`／`对账（英）`），外加 `- 库：`／`- 例：`
/// 两条引证声明——L 章用之，U 章恒 None。
struct RawCase {
    id: String,
    files: Vec<(String, String)>,
    main: String,
    expect: UExpect,
    en: Option<UEn>,
    lib: Option<String>,
    ex: Option<usize>,
}

fn extract_fenced(prefix: &str) -> Vec<RawCase> {
    let text = tiku_text();
    let lines: Vec<&str> = text.lines().collect();
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].starts_with(prefix) {
            i += 1;
            continue;
        }
        let id = lines[i][4..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let mut j = i + 1;
        let mut files: Vec<(String, String)> = vec![];
        let mut plain: Option<String> = None;
        let mut compile: Option<String> = None;
        let mut outs: Vec<String> = vec![];
        let mut err: Option<(bool, String)> = None;
        let mut en_compile: Option<String> = None;
        let mut en_outs: Vec<String> = vec![];
        let mut en_err: Option<(bool, String)> = None;
        let mut lib: Option<String> = None;
        let mut ex: Option<usize> = None;
        while j < lines.len() && !lines[j].starts_with("### ") {
            let l = lines[j];
            if let Some(v) = l.strip_prefix("- 库：") {
                lib = Some(v.trim().to_string());
                j += 1;
                continue;
            }
            if let Some(v) = l.strip_prefix("- 例：") {
                ex = v.trim().parse::<usize>().ok();
                j += 1;
                continue;
            }
            if let Some(name) = l.strip_prefix("```tsnow 文件=") {
                let mut k = j + 1;
                let mut buf = vec![];
                while k < lines.len() && lines[k].trim() != "```" {
                    buf.push(lines[k]);
                    k += 1;
                }
                files.push((name.trim().to_string(), buf.join("\n")));
                j = k + 1;
                continue;
            }
            if l.trim() == "```对账" || l.trim() == "```对账（英）" {
                let en = l.trim() == "```对账（英）";
                let mut k = j + 1;
                while k < lines.len() && lines[k].trim() != "```" {
                    let d = lines[k].trim_end();
                    if let Some(v) = d.strip_prefix("编译：") {
                        if en {
                            en_compile = Some(v.trim().to_string());
                        } else {
                            compile = Some(v.trim().to_string());
                        }
                    } else if let Some(v) = d.strip_prefix("输出：") {
                        if en {
                            en_outs.push(v.to_string());
                        } else {
                            outs.push(v.to_string());
                        }
                    } else if let Some(v) = d.strip_prefix("词法错误：") {
                        if en {
                            en_err = Some((true, v.trim().to_string()));
                        } else {
                            err = Some((true, v.trim().to_string()));
                        }
                    } else if let Some(v) = d.strip_prefix("运行期错误：") {
                        if en {
                            en_err = Some((false, v.trim().to_string()));
                        } else {
                            err = Some((false, v.trim().to_string()));
                        }
                    }
                    k += 1;
                }
                j = k + 1;
                continue;
            }
            if l.trim() == "```" {
                let mut k = j + 1;
                let mut buf = vec![];
                while k < lines.len() && lines[k].trim() != "```" {
                    buf.push(lines[k]);
                    k += 1;
                }
                if plain.is_none() {
                    plain = Some(buf.join("\n"));
                }
                j = k + 1;
                continue;
            }
            j += 1;
        }
        let main = compile.unwrap_or_else(|| "主.tsnow".to_string());
        if let Some(p) = plain {
            files.push((main.clone(), p));
        }
        let en = en_compile.map(|m| UEn {
            main: m,
            expect: if let Some((lex, needle)) = en_err {
                if lex {
                    UExpect::Lex(needle)
                } else {
                    UExpect::RunErr(needle)
                }
            } else {
                UExpect::Out(en_outs)
            },
        });
        if let Some((lex, needle)) = err {
            out.push(RawCase {
                id,
                files,
                main,
                expect: if lex {
                    UExpect::Lex(needle)
                } else {
                    UExpect::RunErr(needle)
                },
                en,
                lib,
                ex,
            });
        } else if !outs.is_empty() {
            out.push(RawCase {
                id,
                files,
                main,
                expect: UExpect::Out(outs),
                en,
                lib,
                ex,
            });
        }
        i = j;
    }
    out
}

pub fn extract_u_cases() -> Vec<UCase> {
    extract_fenced("### U")
        .into_iter()
        .map(|r| UCase {
            id: r.id,
            files: r.files,
            main: r.main,
            expect: r.expect,
            en: r.en,
        })
        .collect()
}

/// D334：第 L 章「库例全入法」题——引证 `库/` 的第 N 条例块（`- 库：`＋`- 例：N`）。
/// 题面程序与期望输出须逐字等于所点名库例（`tiku_lib_example_source` 裁决）。
pub struct LCase {
    pub id: String,
    pub lib: String,
    pub ex: usize,
    pub files: Vec<(String, String)>,
    pub main: String,
    pub expect: UExpect,
    pub en: Option<UEn>,
}

pub fn extract_lib_cases() -> Vec<LCase> {
    extract_fenced("### L")
        .into_iter()
        .map(|r| {
            let RawCase {
                id,
                files,
                main,
                expect,
                en,
                lib,
                ex,
            } = r;
            let lib = lib.unwrap_or_else(|| panic!("L 题 {id} 须声明 `- 库：`"));
            let ex = ex.unwrap_or_else(|| panic!("L 题 {id} 须声明 `- 例：N`"));
            LCase {
                id,
                lib,
                ex,
                files,
                main,
                expect,
                en,
            }
        })
        .collect()
}

/// 题集白名单（120 题，单一事实源——tiku_stage1 双后端对拍与
/// phase4_native 的 M6 归属矩阵共用；Q082/Q083/Q085/Q086/E05/E07/E08/E09/E12/E14
/// 外部环境题与 X02 双胞胎由 m6 收编测试以专项形态裁决，不入此列）
pub const WHITELIST: [&str; 120] = [
    "Q001", "Q002", "Q003", "Q004", "Q005", "Q010", "Q011", "Q012", "Q013", "Q014", "Q015", "Q017",
    "Q018", "X07", "X12",
    // X04 一字两写（NFC）——2026-10-31 词法器续位收组合附加符后物化入围
    // （题面残迹曾使该题从未被真正执行，词法拒收分解形亦因此漏网五阶段）
    "X04", // M1+M2：控制流与函数
    "Q016", "Q020", "Q021", "Q022", "Q023", "Q024", "Q025", "Q026", "X01", "Q030", "Q031", "Q032",
    "Q033", "Q034", "Q035", "Q036", "Q040", "Q041", "Q042", "Q043", "Q044",
    // D182：缺省参数·后参不可见（后参未绑定⇒名字回落定义域；定义域无则 die）——
    // 树/VM/原生/自举链四路同判（补 VM/原生 静默取空的分裂面）
    "Q037",
    // M3：字典与数据结构完全体
    "Q050", "Q051", "Q052", "Q053", "Q054", "Q055", "Q056", "Q057", "X10",
    // 章 6 高阶函数（2026-10-25 补收：插章晚于阶段 2 白名单汇编，能力早已齐备）
    "Q060", "Q061", "Q062", "Q063", "Q064", // M4：错误处理
    "Q070", "Q071", "Q072", "Q073", "Q074",
    // X06 收编（2026-11-02）：中文诊断＋行号——D023/D064 兑现后三端逐字可跑
    "X06",
    // M5：IO 与综合里程碑（Q082/Q083 外部环境题走 m6 收编形态；Y 章性能题以基准回填）
    "Q080", "Q081", "Q084", "Q092", "Q090", "Q091", "Q093", "Q094", "Q095", "Q096", "Q097", "Q098",
    // D055 落地：后缀下标/列()/复合赋值补全/镜像别名
    "X13", "X14", "X15",
    // M6 收编：负数整除取余（D028）/乘方与链式比较（D029/D033）——语义题题面逐字
    "X08", "X09",
    // D107：错误码（章 W）——接住双形态/单形态零改/码矩阵
    "W01", "W02", "W03",
    // D109：格式化（章 F）——定点半偶/取整半偶/位数域
    "F01", "F02", "F03",
    // M9b：字符串处理家族（章 S）——查找/切分/替换/去空白/大小写/开头是/结尾是
    "S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09",
    // M9b-2：文转数整数族；M9b-3：文转数浮点族转正（rt_dec_f64 正确舍入）
    "S10", "S11", "S12", "S13",
    // S5-1：位运算·字节 IO·码点字符（章 T）——阶段 5 A 形态硬前置
    "T01", "T02", "T03", "T04", "T05", "T06", "T07", "T08", "T09",
    // D108 排序（章 V）——稳定＋数按数值序＋码点序；D108b 键形与稳定性锚题
    "V01", "V02", "V03",
    // D179 程序环境面（章 E）——当前目录/环境变量/环境列；E02–E04 依赖执行器
    // 预置 昙雪题集=1／昙雪空值=（tiku_stage1 起 env_fixtures 一次装配）
    "E01", "E02", "E03", "E04",
    // D193 权限谓词（章 E）——可读/可写/可执行；E06 只读夹具由 tiku_stage1
    // 的 perm_fixtures 一次装配（只读属性/chmod 0444 跨端同判——谓词面环境无关）
    "E06",
    // D258 题集内置全覆盖——补遗六题入白名单（其余四题 Q085/Q086/E12/E14 为 EXTERNAL）：
    // E10 改名·判在／E11 列目录·是目录·是文件／E13 文件大小·修改时间（文件系统面——
    // 沙箱名单同步 tiku_stage1/english_twin 的 io_names）／T10 转码／A01–A02 断言·断言等
    "E10", "E11", "E13", "T10", "A01", "A02",
    // D388/D389/D391 收口题：X16 英文软词／Q058 记录字段／Q065 管道
    "Q058", "Q065", "X16",
];

/// D211：全局 LCG 竞分锁——随机 的种子是进程级静态（src/builtins.rs SEED），
/// cargo 默认并行下 d211 洗采性质围栏（1200+ 次 设种子/随机）与
/// tiku_stage1 的 Q084（设种子(42)）互踩——树/VM 两次运行插进不同的
/// LCG 推进 → Q084 双后端输出分裂。凡显式 设种子/随机 的测试同持此锁
/// （phase5_bootstrap IMAGE_LOCK 同法）；锁内测试串行、锁外零随机测试照常并行。
pub static RNG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

thread_local! {
    static RNG_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// D313 前置：`RNG_LOCK` 的**可重入**守卫。
/// 病灶（2026-12-04 全量实捕获）：`run_both`／`run_src` 原先**不持锁**，而 `设种子/随机`
/// 是进程级静态——并行下与持锁用例互踩，`tiku::big_narrow_guards` 曾闪红（期望「6」得「3」）。
/// 但持锁用例（如 `d211_shuffle_sample_properties`）自身会再调 `run_both`，直接在
/// `run_both` 内加锁会**死锁**（`std::sync::Mutex` 不可重入）——故按线程本地标记做可重入：
/// 已持锁线程再取返回空守卫，不再二次加锁；外层守卫析构时清标记。
pub struct RngGuard {
    _guard: Option<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for RngGuard {
    fn drop(&mut self) {
        if self._guard.is_some() {
            RNG_HELD.with(|c| c.set(false));
        }
    }
}

/// 取 RNG 串行守卫（可重入）。凡显式 `设种子`／`随机` 的运行入口都该过这里。
pub fn rng_guard() -> RngGuard {
    if RNG_HELD.with(|c| c.get()) {
        return RngGuard { _guard: None };
    }
    let g = RNG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    RNG_HELD.with(|c| c.set(true));
    RngGuard { _guard: Some(g) }
}

/// D179 环境夹具（一次性——E02/E03/E04 的在场值面）：昙雪题集=1／昙雪空值=。
/// 模拟器以 env 预置同值；WSL 配方走环境无关面（不依赖夹具）。
pub fn env_fixtures() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::env::set_var("昙雪题集", "1");
        std::env::set_var("昙雪空值", "");
    });
}

/// D193 权限夹具（一次性——E06 的只读面）：预建 build/vm-sandbox/tiku/梦6ro.txt
/// 并置只读（Windows=FILE_ATTRIBUTE_READONLY；Unix=mode 0444——三端 chmod 同形，
/// 谓词输出环境无关：可读 真／可写 假／可执行 假）。幂等：先删后写。
#[allow(clippy::permissions_set_readonly_false)] // Windows 专用清只读位（非 Unix 语义）
pub fn perm_fixtures(suite: &str) {
    let d = std::path::Path::new("build/vm-sandbox").join(suite);
    let _ = std::fs::create_dir_all(&d);
    let p = d.join("梦6ro.txt");
    // 先删后写（幂等——上次运行的只读属性会拒写）。Windows 的只读属性会
    // 直接拒绝 remove_file（PermissionDenied，且 `let _` 静默吞掉后写也失败）；
    // 故先清只读位再删。D282 复核 tiku 首跑实锤。
    #[cfg(not(unix))]
    {
        if let Ok(md) = std::fs::metadata(&p) {
            let mut pm = md.permissions();
            if pm.readonly() {
                pm.set_readonly(false);
                let _ = std::fs::set_permissions(&p, pm);
            }
        }
    }
    let _ = std::fs::remove_file(&p);
    std::fs::write(&p, b"r").expect("写权限夹具失败");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444))
            .expect("置只读失败");
    }
    #[cfg(not(unix))]
    {
        let mut pm = std::fs::metadata(&p).expect("读权限夹具失败").permissions();
        pm.set_readonly(true);
        std::fs::set_permissions(&p, pm).expect("置只读失败");
    }
}

/// 自举收窄暂缓（S5-2 词法器字符集收窄——S5-2 施工图 §9.3 既定偏差，S5-2b 表
/// 生成后放开、届时清空）：这些题含收窄集外字符（X04 的 é 预组合形与 e+组合符
/// 分解形皆不在 a-z/A-Z/_/数字/表意之内），自举词法器暂不能吃；三后端围栏
/// （tiku/phase4_native 专项）照常全收。放行面＝WHITELIST 减本表。
/// （仅 phase5_bootstrap 消费；其余测试二进制编译本模块时静默未用——零警告纪律）
#[allow(dead_code)]
// X04（一字两写）2026-11-02 物化：S5-2b 表生成后两端 NFC 同形——暂缓清空
pub const BOOTSTRAP_DEFER: [&str; 0] = [];

/// IO 程序路径沙箱化（S5-8 审计二轮卫生债清偿，2026-11-01）：写文件类程序的
/// 文件名冠以 build/vm-sandbox/<套件>/ 前缀——产物落 build/（gitignored），
/// repo 根零污染；同源两侧（VM/ELF）各自以 cwd 相对解析，写读同径自洽，
/// 无需 chdir（并行测试零风险）。
pub fn sandbox_io(prog: &str, suite: &str, names: &[&str]) -> String {
    // 沙箱目录预建（写文件不建父目录；cwd 恒为仓库根——全仓无 chdir）
    let _ = std::fs::create_dir_all(format!("build/vm-sandbox/{}", suite));
    let mut s = prog.to_string();
    for n in names {
        s = s.replace(
            &format!("【{}】", n),
            &format!("【build/vm-sandbox/{}/{}】", suite, n),
        );
        // 右栏英文形态用 backtick 壳——双语对仗围栏同沙箱（左栏无 backtick，零影响）
        s = s.replace(
            &format!("`{}`", n),
            &format!("`build/vm-sandbox/{}/{}`", suite, n),
        );
    }
    s
}

/// WSL 发行版名（缺省「tansnow」＝项目同名沙箱；可用环境变量 TANSNOW_WSL_DISTRO 覆盖——
/// 本机环境名不进代码契约，脱敏与可移植同解）。仅真机/配方两套件消费；
/// 其余套件含 common 但不消费——显式 allow 保全仓零警告。
#[allow(dead_code)]
pub fn wsl_distro() -> String {
    std::env::var("TANSNOW_WSL_DISTRO").unwrap_or_else(|_| "tansnow".to_string())
}

/// D257-3a：沙箱 swap 幂等保障（一次性）——A64/x86 像 bss memsz 可达 1.85 GiB，
/// 零交换 1.9GB 宿主上 overcommit 拒映射（首触页 SIGSEGV——D252 机制运行期形态；
/// dmesg 定位法见方法论㉕）。
/// VM 空闲重启会丢 swapon，故每个真机入口前恒保（OnceLock 只探一次）。
#[allow(dead_code)]
pub fn ensure_wsl_swap() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let snippet = "grep -q /swapfile /proc/swaps 2>/dev/null && exit 0; \
            test -f /swapfile || { dd if=/dev/zero of=/swapfile bs=1M count=2048 >/dev/null 2>&1 && \
            chmod 600 /swapfile && mkswap /swapfile >/dev/null 2>&1; }; \
            swapon /swapfile 2>/dev/null; grep -q /swapfile /proc/swaps";
        std::process::Command::new("wsl")
            .args(["-d", &wsl_distro(), "--", "/bin/busybox", "sh", "-c", snippet])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// D190：编译期诊断对拍语料——（id, 源）。宿主（regressions）、镜像（phase5_retire）
/// 与 LSP 单测共用同一事实源；覆盖 EOF 行号族、记号显示名、缺参/缺括号/缺 } 高频形。
/// 只收「有词法/语法诊断」的形；`结果` 顶层/`跳出` 顶层属编译期，不入本表。
pub fn diag_corpus() -> Vec<(&'static str, &'static str)> {
    vec![
        ("01_if_empty", "如果 {\n"),
        ("02_if_eof", "如果 真 {\n"),
        ("03_name_missing", "名 = 1\n"),
        ("04_expr_eof", "名 x = \n"),
        ("05_param_bad", "函数 f( {\n}\n"),
        ("06_result_eof", "函数 f() {\n  结果\n"),
        ("07_shell_open", "文本：【abc\n"),
        ("08_paren", "名 x = (1\n"),
        ("09_else_eof", "如果 真 {\n  文本：【x】\n} 否则 {\n"),
        ("10_param_trail", "函数 f(a, ) {\n}\n"),
        ("11_bin_eof", "名 x = 1 +\n"),
        ("12_while", "当 {\n}\n"),
        ("13_arr_open", "名 x = [1,\n"),
        ("14_dict_val", "名 x = {甲: }\n"),
        ("17_try_open", "尝试 {\n"),
        ("18_fnlit", "名 x = 函数( {\n}\n"),
        ("19_shell_multi", "文本：【abc\n文本：【def】\n"),
        // D192 回审弧补员：EOF 落末记号行（尾随空行不得把诊断推后）＋
        // 未闭合字典/缺 到/接住 缺名——三端同判（宿主/镜像/LSP）
        ("20_bin_eof_blanks", "名 x = 1 +\n\n\n"),
        ("21_block_eof_blanks", "如果 真 {\n\n\n"),
        ("22_dict_open", "名 x = {甲: 1\n"),
        ("23_loop_no_to", "循环 i 从 1 {\n}\n"),
        ("24_catch_no_name", "尝试 { 1/0 } 接住 (\n"),
    ]
}

pub fn audit4_program() -> (String, Vec<String>) {
    let src = r#"库 编码 = 【库/编码.tsnow】
库 路径 = 【库/路径.tsnow】
库 日期 = 【库/日期.tsnow】
文本：编码.编64([1, 2, 3, 4, 5, 6, 7, 8, 9])
文本：编码.解64(【YWJjYWJjYWJj】)
名 大 = []
循环 i 从 0 到 255 { 追加(大, i) }
文本：编码.解64(编码.编64(大)) == 大
文本：编码.解64(连接([【YQ】, 字符(11), 【==】], 【】))
文本：编码.解64(连接([【YQ】, 字符(12), 【==】], 【】))
文本：路径.匹配(【[a]】, 【b】)
文本：路径.匹配(【[abc]】, 【d】)
文本：路径.匹配(【[^a]】, 【a】)
文本：路径.匹配(【[^abc]】, 【a】)
文本：路径.匹配(【[a-z]】, 【A】)
文本：路径.匹配(【[abc]】, 【b】)
文本：路径.相对(【.】, 【a】)
文本：路径.相对(【a】, 【.】)
文本：路径.相对(【.】, 【.】)
文本：日期.合法判(2024, 2, 1.5)
文本：日期.合法判(2024, 2, 29)
文本：日期.合法判(2023, 2, 29)
"#;
    let want = vec![
        "AQIDBAUGBwgJ",
        "[97, 98, 99, 97, 98, 99, 97, 98, 99]",
        "true",
        "[97]",
        "[97]",
        "false",
        "false",
        "false",
        "false",
        "false",
        "true",
        "a",
        "..",
        ".",
        "false",
        "true",
        "false",
    ];
    (src.to_string(), want.into_iter().map(String::from).collect())
}

pub fn toml_table_program() -> (String, Vec<String>) {
    let cases = [
        ("a.b=1\n[a]", "自定:TOML 无效：表重复：[a]（第 2 行）"),
        ("[t]\na.b=1\n[t.a]\nc=2", "自定:TOML 无效：表重复：[a]（第 3 行）"),
        ("[a.b]\nx=1\n[a]\ny=2", r#"{"a":{"b":{"x":1},"y":2}}"#),
        ("[a.b]\nx=1\n[a]\nb.y=2", "自定:TOML 无效：表重复：[b]（第 4 行）"),
        ("[a.b.c]\nx=1\n[a]\nb.y=2", r#"{"a":{"b":{"c":{"x":1},"y":2}}}"#),
        ("a.b=1\na.c=2", r#"{"a":{"b":1,"c":2}}"#),
        ("a.b=1\n[a.c]\nx=2", r#"{"a":{"b":1,"c":{"x":2}}}"#),
        ("[p]\na.b=1\n[q]\na.b=2", r#"{"p":{"a":{"b":1}},"q":{"a":{"b":2}}}"#),
        ("a.b.c=1\n[a.b]", "自定:TOML 无效：表重复：[b]（第 2 行）"),
        ("a.b.c=1\na.b.d=2", r#"{"a":{"b":{"c":1,"d":2}}}"#),
        ("[a.b]\nx=1\n[a]\n[a]", "自定:TOML 无效：表重复：[a]（第 4 行）"),
        ("a=1\n[a.b]", "自定:TOML 无效：键表冲突：a（第 2 行）"),
        ("a.b=1\na.b=2", "自定:TOML 无效：重复键：b（第 2 行）"),
        ("[a.b.c]\nx=1\n[a.b]\ny=2\n[a]\nz=3", r#"{"a":{"b":{"c":{"x":1},"y":2},"z":3}}"#),
    ];
    let mut src = String::from("库 TOML = 【库/TOML.tsnow】\n库 JSON = 【库/JSON.tsnow】\n");
    let mut want = Vec::new();
    for (input, expected) in cases {
        let chars: Vec<String> = input.chars().map(|c| format!("字符({})", c as u32)).collect();
        src.push_str(&format!(
            "尝试 {{ 文本：JSON.编(TOML.解(连接([{}], 【】))) }} 接住 (e, 码) {{ 文本：码 + 【:】 + e }}\n",
            chars.join(", ")
        ));
        want.push(expected.to_string());
    }
    (src, want)
}

// ==================== D250 幕三·a：A64 编码器镜像黄金（单一事实源） ====================
// 链侧（自举/cgen.tsnow --a64码表／--a64探针）与宿主单源（encode_a64.rs＋Asm＋
// build_a64）的逐字/逐字节对拍双面共用本组黄金；探针程序 spec 见 D250 取证档 §四。

/// 码表黄金——31 行（28 形＋mov_sp64＋b/bcond/cbz/cbnz 黄金偏移＋load_addr 2 字形）
pub fn a64_codetable_golden() -> Vec<String> {
    use tansnow::native::encode_a64::{mov_reg64, mov_sp64, movk64, movz64};
    use tansnow::native::encode_a64::{
        add_imm64, add_reg64, and_align16, asr64, bl, b, bcond, cbnz64, cbz64, cmp_imm64,
        cmp_reg64, ldp64, ldr64, ldrb32, msub64, mul64, ret, svc, stp64, str64, strb32,
        sub_imm64, sub_reg64, ubfx64, udiv64, C64, PairMode, R64,
    };
    let mut v: Vec<String> = vec![];
    let mut w = |name: &str, x: u32| v.push(format!("{}={:08X}", name, x));
    w("movz64", movz64(R64::X0, 1, 0));
    w("movk64", movk64(R64::X9, 43981, 2));
    w("mov_reg64", mov_reg64(R64::X3, R64::X19));
    w("mov_sp64", mov_sp64(R64::X1));
    w("add_imm64", add_imm64(R64::X0, R64::X1, 24, false));
    w("sub_imm64", sub_imm64(R64::Sp, R64::Sp, 144, false));
    w("cmp_imm64", cmp_imm64(R64::X9, 61));
    w("add_reg64", add_reg64(R64::X13, R64::X12, R64::X13));
    w("cmp_reg64", cmp_reg64(R64::X9, R64::X11));
    w("b_fwd", b(12));
    w("bl_fwd", bl(12));
    w("b_eq", bcond(C64::Eq, 12));
    w("b_le_bwd", bcond(C64::Le, -4));
    w("cbz_fwd", cbz64(R64::X0, 12));
    w("cbnz_fwd", cbnz64(R64::X9, 12));
    w("udiv64", udiv64(R64::X1, R64::X2, R64::X3));
    w("msub64", msub64(R64::X15, R64::X14, R64::X13, R64::X0));
    w("mul64", mul64(R64::X1, R64::X2, R64::X3));
    w("strb32", strb32(R64::X13, R64::X11, 0));
    w("ldrb32", ldrb32(R64::X10, R64::X1, 3));
    w("ubfx64", ubfx64(R64::X9, R64::X9, 6, 2));
    w("asr64", asr64(R64::X4, R64::X0, 63));
    w("and_align16", and_align16(R64::X0, R64::X0));
    w("sub_reg64", sub_reg64(R64::X7, R64::X8, R64::X9));
    w("ret", ret());
    w("svc", svc(0));
    w("str64", str64(R64::X10, R64::X9, 8));
    w("ldr64", ldr64(R64::X10, R64::X1, 16));
    w("stp_pre", stp64(R64::X29, R64::X30, R64::Sp, -16, PairMode::Pre));
    w("ldp_post", ldp64(R64::X29, R64::X30, R64::Sp, 16, PairMode::Post));
    w("stp_off", stp64(R64::X19, R64::X20, R64::Sp, 16, PairMode::Off));
    w("ldp_off", ldp64(R64::X27, R64::X28, R64::Sp, 80, PairMode::Off));
    let la = 0x40_0000u64 + 176;
    w(
        "load_addr",
        movz64(R64::X0, (la & 0xFFFF) as u16, 0),
    );
    let at = v.len() - 1;
    v[at] = format!(
        "load_addr={:08X},{:08X}",
        movz64(R64::X0, (la & 0xFFFF) as u16, 0),
        movk64(R64::X0, ((la >> 16) & 0xFFFF) as u16, 1)
    );
    v
}

/// 探针程序指令字（标签制——与链侧 a64建探针 同 spec：write(1,「你好，A64」壳内换行转义,13)
/// ＋cbz 跳过死字＋bl 调用＋b 跨字＋exit(0)——14 指令字）
/// ＋cbz 跳过死字＋bl 调用＋b 跨字＋exit(0)——14 指令字）
pub fn a64_probe_words() -> Vec<u32> {
    use tansnow::native::encode_a64 as e;
    use tansnow::native::encode_a64::R64;
    use tansnow::native::runtime_a64::Asm;
    let mut a = Asm::with_labels(4);
    let msg_addr = 0x40_0000u64 + 176 + 14 * 4;
    a.push(e::movz64(R64::X0, 1, 0));
    a.push(e::movz64(R64::X1, (msg_addr & 0xFFFF) as u16, 0));
    a.push(e::movk64(R64::X1, ((msg_addr >> 16) & 0xFFFF) as u16, 1));
    a.push(e::movz64(R64::X2, 13, 0));
    a.push(e::movz64(R64::X8, 64, 0));
    a.push(e::svc(0));
    a.cbz(R64::X0, 1);
    a.push(e::movz64(R64::X9, 0x1234, 0));
    a.place(1);
    a.bl(2);
    a.b(3);
    a.place(2);
    a.push(e::movz64(R64::X9, 255, 0));
    a.place(3);
    a.push(e::movz64(R64::X0, 0, 0));
    a.push(e::movz64(R64::X8, 93, 0));
    a.push(e::svc(0));
    let (words, _) = a.finish(0);
    words
}

/// 探针黄金 ELF（build_a64 双段产形——heap 8192；消息字节＝「你好，A64」壳内换行转义的 UTF-8）
pub fn a64_probe_golden() -> Vec<u8> {
    let words = a64_probe_words();
    let mut body: Vec<u8> = Vec::new();
    for w in &words {
        body.extend_from_slice(&w.to_le_bytes());
    }
    body.extend_from_slice("你好，A64
".as_bytes());
    tansnow::native::elf::build_a64(0x40_0000 + 176, &body, 8192).bytes
}

/// D252：rt 例程镜像黄金——emit_tabs 全量（55 例程＋146 静态串）＋探针程序
/// （MAIN 后：movz x0,42／bl rt_print_u64／movz x0,0／movz x8,93／svc）＋bl 回填
/// （phase4 rt_link 同构）→ build_a64 双段映像。phase5 字节对拍（VM 路线跨平台）
/// 与 phase4 模拟器真跑共用——期望独立于链侧（机器裁决单向）。
pub fn a64_rt_golden() -> Vec<u8> {
    use tansnow::native::encode_a64::{self as e, R64};
    use tansnow::native::runtime_a64::{self as rt, A64Layout};
    // D285：固定基座（运行时体越 64K 后首 64K 边界随体漂移——build_a64
    // 自动对齐会与发射期槽址脱节；与生产选择器/链侧镜像同基——D385 起直接取
    // elf::RW_OFF_FIXED 单一事实源，基座再挪这里不再漏改）
    let rw = 0x40_0000 + tansnow::native::elf::RW_OFF_FIXED;
    let lay = A64Layout {
        rw_vaddr: rw,
        argc: rw,
        argv: rw + 8,
        envp: rw + 16,
        bump: rw + 24,
        heap_start: rw + 32,
        heap_end: rw + 40,
        depth: rw + 56,
        try_sp: rw + 48,
        err_ptr: rw + 64,
        err_len: rw + 72,
        err_code_a: rw + 80,
        err_code_l: rw + 88,
        try_base: rw + 96,
        stack_limit: rw + tansnow::native::elf::A64_STACK_LIMIT_OFF,
        cur_line: rw + tansnow::native::elf::A64_CURLINE_OFF,
        cur_info: rw + tansnow::native::elf::A64_CURINFO_OFF,
        depth_max: rw + tansnow::native::elf::A64_DEPTH_MAX_OFF,
        heap_base: rw + 144,
        heap_cap: rw + 144 + 8192,
        heap_limit: rw + 144 + tansnow::native::runtime_a64::HEAP_LIMIT_A64,
    };
    let (mut words, tabs) = rt::emit_tabs(&lay);
    let rt_len = words.len();
    words.extend_from_slice(&[
        e::movz64(R64::X0, 42, 0),
        0, // bl 占位（fixes 回填——链侧 a64bl 占位同构）
        e::movz64(R64::X0, 0, 0),
        e::movz64(R64::X8, 93, 0),
        e::svc(0),
    ]);
    let at = rt_len + 1;
    words[at] = e::bl((tabs.print as i64 - at as i64) * 4);
    let mut body: Vec<u8> = Vec::new();
    for w in &words {
        body.extend_from_slice(&w.to_le_bytes());
    }
    // cgen 侧建像按 RW 偏移补零到文件尾（ELF p_offset 须可寻址）——黄金同尺
    let mut bytes = tansnow::native::elf::build_a64_rw_fixed(0x40_0000 + 176, &body, 0, 8192).bytes;
    bytes.resize(tansnow::native::elf::RW_OFF_FIXED as usize, 0);
    bytes
}

/// 2026-12-14 审查清欠：发布前真机闸——`TANSNOW_REQUIRE_REAL=1` 时 WSL/qemu 缺席即红
/// （默认未设＝保留「缺席打印跳过、不算红」的开发态语义；发布/换机验收须置 1）。
pub fn require_real() -> bool {
    std::env::var("TANSNOW_REQUIRE_REAL").is_ok_and(|v| v == "1")
}
