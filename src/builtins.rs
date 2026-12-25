use crate::diag::{Diag, Res};
use crate::value::{fmt_top, type_name, DictInner, Value};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

static SEED: AtomicU64 = AtomicU64::new(0);
static ARGS_BASE: AtomicU64 = AtomicU64::new(1);
/// D103：文件模式的用户参数表（由 CLI 过滤旗标后显式给出；曾按 argv 基址推算，
/// 旗标出现在脚本之后时吞掉首个用户参数并把 `--tree` 当数据）
static ARGS_OVERRIDE: OnceLock<Vec<String>> = OnceLock::new();

// 2026-12-18 之八（性能）：不可变字符串的字符边界缓存（每线程 4 条，按 Rc 指针判同）。
// `段`/`长度` 在逐字循环（如 `规范.转`、`库/匹配` 回退脱糖）里被每字符调用；
// 旧实现每次 `段` 都 `chars().collect()` 全串 → O(n²) 拷贝（`规范 --检查 库/规范化.tsnow`
// 单行 28,869 字符 >3 分钟）。缓存后首次建表 O(n)、之后每调用 O(1) 查边界＋按需切片。
thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static STR_BOUNDS: RefCell<Vec<(Rc<String>, Vec<usize>)>> = const { RefCell::new(Vec::new()) };
}
fn with_str_bounds<T>(s: &Rc<String>, f: impl FnOnce(&[usize]) -> T) -> T {
    // 短串（≤64 字节：运算符表／短标识符）直接现算，不进缓存——避免 22 个运算符的
    // `长度(符)` 把正在逐字扫描的长串挤出 4 条缓存，造成反复重建 O(n²)。
    if s.len() <= 64 {
        let mut b = Vec::with_capacity(s.len() + 1);
        for (off, _) in s.char_indices() {
            b.push(off);
        }
        b.push(s.len());
        return f(&b);
    }
    STR_BOUNDS.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(i) = cache.iter().position(|(k, _)| Rc::ptr_eq(k, s)) {
            return f(&cache[i].1);
        }
        let mut b = Vec::with_capacity(s.len() + 1);
        for (off, _) in s.char_indices() {
            b.push(off);
        }
        b.push(s.len());
        if cache.len() >= 4 {
            cache.pop();
        }
        cache.insert(0, (s.clone(), b));
        f(&cache[0].1)
    })
}

/// 简单可复现 LCG（Q084 基准回填的前提：同一种子必得同一序列）
fn lcg_next() -> u64 {
    let mut s = SEED.load(Ordering::Relaxed);
    if s == 0 {
        s = 0x9E3779B97F4A7C15;
    }
    s = s
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    SEED.store(s, Ordering::Relaxed);
    s
}

/// D213：spawn 参数校验共享助（运行/出口 同法同消息面——name 参数化零漂移；
/// 消息文本对 运行 逐字不变）。返回 (程序原文, 参数表, 环境表, 目录)。
/// D213：spawn 校验结果（程序/参数表/环境表/目录——类型复杂度 type 别名）
pub struct SpawnArgs {
    pub prog: String,
    pub argv: Vec<String>,
    pub env_pairs: Vec<(String, String)>,
    pub dir: Option<String>,
}

fn spawn_args(
    args: &[Value],
    line: usize,
    name: &str,
    dir_msg: &str,
) -> Res<SpawnArgs> {
    let prog = match &args[0] {
        Value::Str(s) => s.as_str().to_owned(),
        v => {
            return Err(Diag::run(
                line,
                format!("{} 的第一参数需要是文字，得到 {}", name, type_name(v)),
            ))
        }
    };
    let argv = match &args[1] {
        Value::Array(arr) => {
            let mut v: Vec<String> = Vec::new();
            for it in arr.borrow().iter() {
                match it {
                    Value::Str(s) => v.push(s.as_str().to_owned()),
                    other => {
                        return Err(Diag::run(
                            line,
                            format!(
                                "{} 的参数表需要是文字数组，得到 {}",
                                name,
                                type_name(other)
                            ),
                        ))
                    }
                }
            }
            v
        }
        v => {
            return Err(Diag::run(
                line,
                format!("{} 的参数表需要是数组，得到 {}", name, type_name(v)),
            ))
        }
    };
    check_path(&prog, line)?;
    for a in &argv {
        check_path(a, line)?;
    }
    // D201 环境表（第 3 参）：空/【】＝无覆盖；名值对数组；名先验、值只
    // 验 NUL（D200 同律同消息——零新 slug）；Windows 空值显式 die。
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    if args.len() >= 3 {
        match &args[2] {
            Value::Null => {}
            Value::Array(arr) => {
                for it in arr.borrow().iter() {
                    let pair = match it {
                        Value::Array(p) if p.borrow().len() == 2 => p.clone(),
                        Value::Array(_) => {
                            return Err(Diag::run(
                                line,
                                format!("{} 的环境表项需要是数组（两元素 [名, 值]）", name),
                            ))
                        }
                        v => {
                            return Err(Diag::run(
                                line,
                                format!(
                                    "{} 的环境表项需要是数组，得到 {}",
                                    name,
                                    type_name(v)
                                ),
                            ))
                        }
                    };
                    let nm = match &pair.borrow()[0] {
                        Value::Str(s) => s.as_str().to_owned(),
                        v => {
                            return Err(Diag::run(
                                line,
                                format!(
                                    "{} 的环境表项名需要是文字，得到 {}",
                                    name,
                                    type_name(v)
                                ),
                            ))
                        }
                    };
                    let val = match &pair.borrow()[1] {
                        Value::Str(s) => s.as_str().to_owned(),
                        v => {
                            return Err(Diag::run(
                                line,
                                format!(
                                    "{} 的环境表项值需要是文字，得到 {}",
                                    name,
                                    type_name(v)
                                ),
                            ))
                        }
                    };
                    if nm.is_empty() {
                        return Err(Diag::run(line, "环境变量名不能为空"));
                    }
                    if nm.contains('=') {
                        return Err(Diag::run(line, "环境变量名不能包含 ="));
                    }
                    if nm.contains('\0') || val.contains('\0') {
                        return Err(Diag::run(line, "环境变量名或值不能包含 NUL"));
                    }
                    if cfg!(windows) && val.is_empty() {
                        return Err(Diag::run(
                            line,
                            format!("{} 的环境表值不能为空（Windows 宿主平台边界）", name),
                        ));
                    }
                    env_pairs.push((nm, val));
                }
            }
            v => {
                return Err(Diag::run(
                    line,
                    format!("{} 的环境表需要是数组，得到 {}", name, type_name(v)),
                ))
            }
        }
    }
    // D201 目录（第 4 参）：文字；父进程预检 is_dir（显式不静默——失败面
    // 「{name}目录无效」，原生 open(O_DIRECTORY) 预检同判）。
    let mut dir: Option<String> = None;
    if args.len() >= 4 {
        match &args[3] {
            Value::Str(s) => {
                let d = s.as_str().to_owned();
                if !std::path::Path::new(&d).is_dir() {
                    return Err(Diag::run(line, dir_msg));
                }
                dir = Some(d);
            }
            v => {
                return Err(Diag::run(
                    line,
                    format!("{} 的目录需要是文字，得到 {}", name, type_name(v)),
                ))
            }
        }
    }
    Ok(SpawnArgs { prog, argv, env_pairs, dir })
}

/// 之二十一：运行 第 5 参 输入（可选）——文字＝喂子进程 stdin 后 EOF；空/缺省＝
/// 透传（D196 旧语义）；其它类型显式类型错（name 参数化留 独有文·单源同文）。
fn parse_run_input(args: &[Value], line: usize, name: &str) -> Res<Option<String>> {
    if args.len() < 5 {
        return Ok(None);
    }
    match &args[4] {
        Value::Null => Ok(None),
        Value::Str(s) => Ok(Some(s.as_str().to_owned())),
        v => Err(Diag::run(
            line,
            format!("{} 的输入需要是文字，得到 {}", name, type_name(v)),
        )),
    }
}

/// D213：spawn 命令构建共享助（裸名不搜 PATH——D198 execve 语义；目录给出时
/// 程序相对路径相对目录解析——Python/Go 同判；argv[0] 保持程序原文——Go
/// Args[0]）。失败 die「{name}失败」（出口 → 出口失败——规则串同步）。
fn spawn_command(
    prog: &str,
    argv: &[String],
    env_pairs: &[(String, String)],
    dir: &Option<String>,
    line: usize,
    fail_msg: &str,
) -> Res<std::process::Command> {
    let has_sep =
        prog.contains('/') || (cfg!(windows) && (prog.contains('\\') || prog.contains(':')));
    // D290：目录给出时**不再**把目录拼进程序路径——原实现 join(d,prog) 后又
    // current_dir(d)，子进程 execve 相对路径再按 d 解析一次（sub/sub/p）。
    // 与原生同律：只 chdir，程序路径保持原文；裸名补 ./ 以维持 v1「不搜 PATH」。
    let prog_path = match dir {
        Some(_) => {
            if std::path::Path::new(prog).is_absolute() || has_sep {
                prog.to_owned()
            } else {
                format!("./{}", prog)
            }
        }
        None => {
            if has_sep {
                prog.to_owned()
            } else if std::path::Path::new(prog).exists() {
                format!("./{}", prog)
            } else {
                return Err(Diag::run(line, fail_msg));
            }
        }
    };
    let mut cmd = std::process::Command::new(&prog_path);
    // D290：argv[0] 保持程序原文（D201 注释承诺、原生 execve 同律）——Command
    // 缺省把 argv[0] 设为解析后的 prog_path（裸名会变 ./名、带目录会变 dir/名）。
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.arg0(prog);
    }
    cmd.args(argv);
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    Ok(cmd)
}


/// D091：路径字符串内部 NUL 与原生 open 的 C 串截断语义对齐——显式拒绝，
/// 不让 `a\0junk` 在两端变成“读/写 a”或 OS 相关错误。
fn check_path(name: &str, line: usize) -> Res<()> {
    if name.as_bytes().contains(&0) {
        return Err(Diag::run(line, "文件名不能包含 NUL"));
    }
    Ok(())
}

// —— 2026-12-14 审查清欠：宿主整读帽（单次整块读入的资源预算档）——
// 读文件／读字节／标准输入／读行／运行 捕获共用同一帽：缺省＝原生用户堆帽同值
// （`native::HEAP` = 1,985,442,560 B）；`TANSNOW_READ_MAX` 给十进制字节数可调
// （空串＝缺省；非十进制/超 1TiB 显式 die——与 TANSNOW_HEAP 解析同律）。超帽经
// `with_code` 显式定资源耗尽码 `errcode::OOM`（56 slug 封闭集不扩员；不静默截断）；
// 原生侧同类越界由 bump 堆帽给同一 slug。取经 Zig `readFileAlloc(…, max_bytes)`
// （调用方明示上限）、Node `exec` `maxBuffer`（整缓冲有帽＋超帽报错）、Go
// `bufio.Scanner`（默认帽＋显式报 ErrTooLong、不静默丢尾）——弃「静默截断」「无界整读」。
const READ_MAX_ENV: &str = "TANSNOW_READ_MAX";
const READ_MAX_CEIL: u64 = 1_099_511_627_776; // 1TiB，与 TANSNOW_HEAP 同界

fn read_max(line: usize) -> Res<u64> {
    match std::env::var(READ_MAX_ENV) {
        Err(_) => Ok(crate::native::HEAP),
        Ok(v) if v.is_empty() => Ok(crate::native::HEAP),
        Ok(v) => {
            let n = v.parse::<u64>().map_err(|_| {
                Diag::run(
                    line,
                    format!("{READ_MAX_ENV} 须为十进制字节数（不能为空或含非数字），得到：{v}"),
                )
            })?;
            if n > READ_MAX_CEIL {
                return Err(Diag::run(
                    line,
                    format!("{READ_MAX_ENV} 范围过大（须 ≤ 1TiB）：{v}"),
                ));
            }
            Ok(n)
        }
    }
}

fn read_too_big(line: usize, cap: u64) -> Diag {
    // 显式定码 errcode::OOM（不经 classify；消息不含码名以守宿主/原生错误文共享面分账）
    Diag::with_code(
        line,
        format!("单次读入超过上限 {cap} 字节；{READ_MAX_ENV} 可调"),
        crate::errcode::OOM,
    )
}

/// 有界整读：至多读 cap+1 字节；超 cap 返 Ok(None)（不静默截断）；IO 错原样回传。
fn read_all_bounded<R: std::io::Read>(r: R, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    let mut lim = r.take(cap.saturating_add(1));
    lim.read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

/// 文件整读（读文件／读字节 共用）：常规文件先看长度快速拒——超帽不先分配。
fn read_file_bounded(name: &str, line: usize, cap: u64, fail: &'static str) -> Res<Vec<u8>> {
    let f = std::fs::File::open(name).map_err(|_| Diag::run(line, fail))?;
    if let Ok(md) = f.metadata() {
        if md.is_file() && md.len() > cap {
            return Err(read_too_big(line, cap));
        }
    }
    match read_all_bounded(f, cap).map_err(|_| Diag::run(line, fail))? {
        Some(b) => Ok(b),
        None => Err(read_too_big(line, cap)),
    }
}

/// D131 内置规范名序表（与 自举/编译器.tsnow 内置表 同序同集——
/// bootstrap_compiler_table 双射围栏背书）。did-you-mean 候选全集：
/// 三端（树/VM 运行期、原生/镜像编译期）共用同一候选序与同一算法，
/// 建议结果逐字一致（D131 一致性契约）。
pub const BUILTIN_NAMES: &[&str] = &[
    "长度",
    "追加",
    "弹出",
    "段",
    "含",
    "是空",
    "转字",
    "引",
    "类型",
    "数值",
    "写文件",
    "读文件",
    "标准输入",
    "参数表",
    "读行",
    "设种子",
    "随机",
    "时钟",
    "拆行",
    "列",
    "查找",
    "切分",
    "连接",
    "替换",
    "去空白",
    "大写",
    "小写",
    "开头是",
    "结尾是",
    "文转数",
    "位与",
    "位或",
    "位异或",
    "位反",
    "左移",
    "右移",
    "写字节",
    "读字节",
    "字符",
    "警告",
    "转码",
    "排序",
    "保留",
    "取整",
    "断言",
    "断言等",
    "写错流",
    "删文件",
    "建目录",
    "删目录",
    "改名",
    "列目录",
    "判在",
    "是目录",
    "是文件",
    // D179 程序环境面（第 56/57/58 对——读面三件；行序＝规范序，D131）
    "当前目录",
    "环境变量",
    "环境列",
    // D180 文件系统面四（第 59/60/61 对——符号链接与度量；行序＝规范序，D131）
    "是链接",
    "读链接",
    "文件大小",
    // D181 文件系统面五（第 62 对——时间度量；行序＝规范序，D131）
    "修改时间",
    "改目录",
    // D193 权限谓词（第 64/65/66 对——可X 族；行序＝规范序，D131）
    "可读",
    "可写",
    "可执行",
    // D196 进程面（第 67 对——运行；行序＝规范序，D131）
    "运行",
    // D213 进程面二（第 70 对——出口；POSIX「成功无返回」——execve 直连替换）
    "出口",
    // D200 环境写面（第 68/69 对——设/删；行序＝规范序，D131）
    "设环境变量",
    "删环境变量",
];

/// Levenshtein 编辑距离（码点级——CJK 名按字比较，非字节）
fn lev_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let v = (prev[j] + cost).min(cur[j] + 1).min(prev[j + 1] + 1);
            cur.push(v);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// D131 did-you-mean：未定义名 → 最接近内置（无则空）。
/// 阈值：任一方码点数 ≤4 收 d≤1，否则 d≤2（rustc 按长度比例阈值形的
/// CJK 短名适配——2 字内置名按 1/3 比例永不触发）；d=0 不建议（名字本身
/// 是内置名时 die 语义另有其因）；并列取表序第一（BUILTIN_NAMES 序）。
/// 一致性契约：候选集/算法/阈值三端同源——树/VM 运行期、原生/镜像编译期
/// 结果逐字同（无「程序内他处有定义则不建议」门——三端静态视野不同，
/// 无条件建议才是唯一一致形）。
pub fn suggest(name: &str) -> Option<&'static str> {
    if name.chars().count() <= 1 {
        return None; // 单字符名建议噪声大（`_`→段 类）——D131
    }
    let mut best: Option<(usize, &'static str)> = None;
    for cand in BUILTIN_NAMES {
        let d = lev_distance(name, cand);
        if d == 0 {
            continue;
        }
        let lim = if name.chars().count().min(cand.chars().count()) <= 4 {
            1
        } else {
            2
        };
        if d <= lim && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, zh)| zh)
}

/// 建议尾巴（die 消息拼接用）：有建议 → 「——最接近的内置：X」，无 → 空串
pub fn suggest_suffix(name: &str) -> String {
    match suggest(name) {
        Some(zh) => format!("——最接近的内置：{}", zh),
        None => String::new(),
    }
}

/// 内置名规范化（英文别名 → 中文规范名；编译期识别用——修复 VM 后端英文内置名不可见）
/// D142 补全名单源：70 对双语表（与 canonical 臂序同源——纯数据表，
/// canonical 本体一字不动）。仅诊断驱动消费（--lsp 补全）。
pub const BUILTIN_PAIRS: &[(&str, &str)] = &[
    ("长度", "length"),
    ("追加", "push"),
    ("弹出", "pop"),
    ("段", "seg"),
    ("含", "has"),
    ("是空", "is_empty"),
    ("转字", "to_str"),
    ("引", "quote"),
    ("类型", "typeof"),
    ("数值", "val"),
    ("写文件", "write_file"),
    ("读文件", "read_file"),
    ("标准输入", "stdin"),
    ("参数表", "args"),
    ("读行", "read_line"),
    ("设种子", "seed"),
    ("随机", "random"),
    ("时钟", "clock"),
    ("拆行", "lines"),
    ("列", "list"),
    ("查找", "find"),
    ("切分", "split"),
    ("连接", "join"),
    ("替换", "replace"),
    ("去空白", "trim"),
    ("大写", "upper"),
    ("小写", "lower"),
    ("开头是", "starts_with"),
    ("结尾是", "ends_with"),
    ("文转数", "to_num"),
    ("位与", "bit_and"),
    ("位或", "bit_or"),
    ("位异或", "bit_xor"),
    ("位反", "bit_not"),
    ("左移", "shift_left"),
    ("右移", "shift_right"),
    ("写字节", "write_bytes"),
    ("读字节", "read_bytes"),
    ("字符", "char"),
    ("警告", "warn"),
    ("转码", "ord"),
    ("排序", "sort"),
    ("保留", "keep"),
    ("取整", "round"),
    ("断言", "assert"),
    ("断言等", "assert_eq"),
    ("写错流", "write_stderr"),
    ("删文件", "remove"),
    ("建目录", "mkdir"),
    ("删目录", "rmdir"),
    ("改名", "rename"),
    ("列目录", "read_dir"),
    ("判在", "exists"),
    ("是目录", "is_dir"),
    ("是文件", "is_file"),
    // D179 程序环境面：getcwd＝POSIX 本名（Go Getwd 不采——调研 2026-11-11）；
    // getenv＝POSIX 本名（Python os.getenv 缺省形收编）；environ＝POSIX environ
    // （Go Environ「a copy」快照语义同族）
    ("当前目录", "getcwd"),
    ("环境变量", "getenv"),
    ("环境列", "environ"),
    // D180 文件系统面四：is_link＝Python os.path.islink／Rust FileType::is_symlink
    // 同判（lstat 视角，断链仍真）；read_link＝Rust read_link（返回**存储原文**，
    // 相对目标保持相对）；file_size＝Python os.path.getsize／Go Size（**跟随链**，
    // 与 是文件 同视角）
    ("是链接", "is_link"),
    ("读链接", "read_link"),
    ("文件大小", "file_size"),
    // D181 文件系统面五：mtime＝POSIX/Go/Python 公共名（Metadata::modified 同指）；
    // 返回亚秒浮点 Unix 秒（与 时钟() 同域）
    ("修改时间", "mtime"),
    // D185 程序环境写面：chdir＝POSIX 本名（Python os.chdir/Go os.Chdir/Rust
    // set_current_dir/Node process.chdir 同指——进程级 cwd 命令）
    ("改目录", "chdir"),
    // D193 权限谓词：readable/writable/executable＝Ruby File.readable?/writable?/
    // executable? 对译平实字面（Crystal/Tcl/Java/Swift 同族谓词形）
    ("可读", "readable"),
    ("可写", "writable"),
    ("可执行", "executable"),
    // D196 进程面：run＝Go exec/Elixir System.cmd 同义（spawn＋捕获）
    ("运行", "run"),
    // D213：exec＝os.execv 族（替换出口——出口不归）
    ("出口", "exec"),
    // D200 环境写面：setenv/unsetenv＝POSIX 本名（Go Setenv/Unsetenv、Ruby
    // ENV.delete、D remove 同族；空值＝在场空值，删除走独立函数——不设 nil 哨兵）
    ("设环境变量", "setenv"),
    ("删环境变量", "unsetenv"),
];

/// LSP 签名帮助元数据（D166；**宿主只读面**——不在构建路径、不参与换种）。
/// 与 `BUILTIN_PAIRS` 同序同集（集合/次序由 lsp 单测与 tiku arity 围栏双重锁死）；
/// 只描述参数名与实参域，不复刻分派逻辑。
pub struct BuiltinSig {
    /// 规范名（中文；与 BUILTIN_PAIRS 左列同序）
    pub name: &'static str,
    /// 参数名（长度＝最大位置参数数；变参表末项即重复位）
    pub params: &'static [&'static str],
    /// 最少实参
    pub min: usize,
    /// 最多实参（`usize::MAX`＝变参）
    pub max: usize,
    /// 变参（末参可重复；标签显示 `…`）
    pub variadic: bool,
}

pub const BUILTIN_SIGS: &[BuiltinSig] = &[
    BuiltinSig { name: "长度", params: &["值"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "追加", params: &["数组", "值"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "弹出", params: &["数组"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "段", params: &["串", "起", "止"], min: 3, max: 3, variadic: false },
    BuiltinSig { name: "含", params: &["容器", "值"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "是空", params: &["值"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "转字", params: &["值"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "引", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "类型", params: &["值"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "数值", params: &["字符"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "写文件", params: &["路径", "内容"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "读文件", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "标准输入", params: &[], min: 0, max: 0, variadic: false },
    BuiltinSig { name: "参数表", params: &[], min: 0, max: 0, variadic: false },
    BuiltinSig { name: "读行", params: &[], min: 0, max: 0, variadic: false },
    BuiltinSig { name: "设种子", params: &["种子"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "随机", params: &["下", "上"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "时钟", params: &[], min: 0, max: 0, variadic: false },
    BuiltinSig { name: "拆行", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "列", params: &["值"], min: 0, max: usize::MAX, variadic: true },
    BuiltinSig { name: "查找", params: &["串", "子串"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "切分", params: &["串", "分隔符"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "连接", params: &["数组", "分隔符"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "替换", params: &["串", "旧", "新"], min: 3, max: 3, variadic: false },
    BuiltinSig { name: "去空白", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "大写", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "小写", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "开头是", params: &["串", "前缀"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "结尾是", params: &["串", "后缀"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "文转数", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "位与", params: &["甲", "乙"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "位或", params: &["甲", "乙"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "位异或", params: &["甲", "乙"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "位反", params: &["整数"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "左移", params: &["整数", "位数"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "右移", params: &["整数", "位数"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "写字节", params: &["路径", "字节组"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "读字节", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "字符", params: &["码点"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "警告", params: &["消息", "行号"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "转码", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "排序", params: &["数组", "键函数"], min: 1, max: 2, variadic: false },
    BuiltinSig { name: "保留", params: &["数", "位"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "取整", params: &["数"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "断言", params: &["条件", "消息"], min: 1, max: 2, variadic: false },
    BuiltinSig { name: "断言等", params: &["左", "右", "消息"], min: 2, max: 3, variadic: false },
    BuiltinSig { name: "写错流", params: &["文字"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "删文件", params: &["名"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "建目录", params: &["名"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "删目录", params: &["名"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "改名", params: &["旧", "新"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "列目录", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "判在", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "是目录", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "是文件", params: &["路径"], min: 1, max: 1, variadic: false },
    // D179：缺省参数不限类型——Python os.getenv(key, default) 返回原值同法；
    // 缺名有缺省 → 缺省（D101 函数作用域求值），缺名无缺省 → die（可接住）
    BuiltinSig { name: "当前目录", params: &[], min: 0, max: 0, variadic: false },
    BuiltinSig { name: "环境变量", params: &["名", "缺省"], min: 1, max: 2, variadic: false },
    BuiltinSig { name: "环境列", params: &[], min: 0, max: 0, variadic: false },
    // D180：三者皆单参；谓词不 die 失败面（D178 同判）
    BuiltinSig { name: "是链接", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "读链接", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "文件大小", params: &["路径"], min: 1, max: 1, variadic: false },
    // D181：修改时间（stat 跟随链；失败 die「取修改时间失败」）
    BuiltinSig { name: "修改时间", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "改目录", params: &["路径"], min: 1, max: 1, variadic: false },
    // D193：权限谓词（可X 族——路径谓词第三族）
    BuiltinSig { name: "可读", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "可写", params: &["路径"], min: 1, max: 1, variadic: false },
    BuiltinSig { name: "可执行", params: &["路径"], min: 1, max: 1, variadic: false },
    // D196：运行（spawn＋捕获——Elixir System.cmd 形）；D201 扩展（环境表＋
    // 目录——尾参可省：环境表 空/【】＝无覆盖、目录＝子进程工作目录）
    BuiltinSig { name: "运行", params: &["程序", "参数表", "环境表", "目录", "输入"], min: 2, max: 5, variadic: false },
    // D213：出口（替换出口——镜像 运行 4 参；成功无返回）
    BuiltinSig { name: "出口", params: &["程序", "参数表", "环境表", "目录"], min: 2, max: 4, variadic: false },
    // D200：环境写面（进程级；空值＝在场空值，删除走独立函数）
    BuiltinSig { name: "设环境变量", params: &["名", "值"], min: 2, max: 2, variadic: false },
    BuiltinSig { name: "删环境变量", params: &["名"], min: 1, max: 1, variadic: false },
];

/// D227 捕获分类表（封闭内置集完备对账——取证 build/取证/D227清洁体闸扩面取证.md）。
/// 每行＝(规范名, 读位集)；未列实参位一律＝**存**（retention/mutation 面——闸仍拒）。
/// **读位的语义**＝LLVM LangRef `captures(none)` 正典（「This attribute restricts
/// the ways in which the callee may capture the pointer」）：调用返回后不留任何指向
/// 该实参的指针，且**结果恒非该实参的恒等返回**（identity 面——`名 x = 内置(acc)`
/// 若原样返回即环内别名，grow 回拨悬垂；环境变量 缺省位 原值返回故其位＝存）。
/// 站点引证：字符串结果族原生臂全走 rt_str_new 恒新分配（bu_up/bu_seg/bu_ts/bu_qt
/// 等逐臂核证——无恒等短路）；syscall 族路径/内容经 z 缓冲/内核拷贝不留指针；
/// 追加 arg1 入容器留存、列 成员留存、排序 arg0 原地变异、环境写面链上留存。
/// 消费者＝编译器全局累加器闸（bytecode.rs expr_acc_danger——D204「调实参即逃逸」
/// 五形之一的收窄）；完备性由 d227_capture_table_exhaustive 对账（表名集 ==
/// BUILTIN_SIGS 名集双向）。
pub const BUILTIN_READ_ARGS: &[(&str, &[usize])] = &[
    ("长度", &[0]),
    ("追加", &[]), // arg0 原地变异；arg1 留存容器
    ("弹出", &[]), // arg0 原地变异
    ("段", &[0, 1, 2]),
    ("含", &[0, 1]),
    ("是空", &[0]),
    ("转字", &[0]), // fmt_top 恒新
    ("引", &[0]),   // 恒新（壳包装）
    ("类型", &[0]),
    ("数值", &[0]),
    ("写文件", &[0, 1]), // 内核 write 拷贝
    ("读文件", &[0]),
    ("标准输入", &[]),
    ("参数表", &[]),
    ("读行", &[]),
    ("设种子", &[0]),
    ("随机", &[0, 1]),
    ("时钟", &[]),
    ("拆行", &[0]),
    ("列", &[]), // 变参成员留存（容器构造）
    ("查找", &[0, 1]),
    ("切分", &[0, 1]),
    ("连接", &[0, 1]),
    ("替换", &[0, 1, 2]),
    ("去空白", &[0]),
    ("大写", &[0]), // bu_up：rt_str_new 恒新
    ("小写", &[0]),
    ("开头是", &[0, 1]),
    ("结尾是", &[0, 1]),
    ("文转数", &[0]),
    ("位与", &[0, 1]),
    ("位或", &[0, 1]),
    ("位异或", &[0, 1]),
    ("位反", &[0]),
    ("左移", &[0, 1]),
    ("右移", &[0, 1]),
    ("写字节", &[0, 1]), // 内核 write 拷贝
    ("读字节", &[0]),
    ("字符", &[0]), // 码点→新串
    ("警告", &[0, 1]), // stderr 拷出
    ("转码", &[0]),
    ("排序", &[]), // arg0 原地变异；arg1 键函数调用
    ("保留", &[0, 1]),
    ("取整", &[0]),
    ("断言", &[0, 1]),
    ("断言等", &[0, 1, 2]),
    ("写错流", &[0]), // stderr 拷出
    ("删文件", &[0]),
    ("建目录", &[0]),
    ("删目录", &[0]),
    ("改名", &[0, 1]),
    ("列目录", &[0]),
    ("判在", &[0]),
    ("是目录", &[0]),
    ("是文件", &[0]),
    ("当前目录", &[]),
    ("环境变量", &[0]), // 缺省位(1)＝原值恒等返回 → 存
    ("环境列", &[]),
    ("是链接", &[0]),
    ("读链接", &[0]), // 返回目标串（缓冲恒新）
    ("文件大小", &[0]),
    ("修改时间", &[0]),
    ("改目录", &[0]),
    ("可读", &[0]),
    ("可写", &[0]),
    ("可执行", &[0]),
    ("运行", &[]), // spawn 族 v1 保守不开
    ("出口", &[]),
    ("设环境变量", &[]), // 名/值链上留存
    ("删环境变量", &[]),
];

/// 规范名查读位集（英文别名经 canonical 归一；未收录名＝空读集——保守）
pub fn builtin_read_args(name: &str) -> &'static [usize] {
    let canon = match canonical(name) {
        Some(c) => c,
        None => return &[],
    };
    BUILTIN_READ_ARGS
        .iter()
        .find(|(n, _)| *n == canon)
        .map(|(_, ps)| *ps)
        .unwrap_or(&[])
}

/// 规范名查签名元数据（英文别名经 canonical 归一）
pub fn builtin_sig(name: &str) -> Option<&'static BuiltinSig> {
    let canon = canonical(name)?;
    BUILTIN_SIGS.iter().find(|s| s.name == canon)
}


pub fn canonical(name: &str) -> Option<&'static str> {
    Some(match name {
        "长度" | "length" => "长度",
        "追加" | "push" => "追加",
        "弹出" | "pop" => "弹出",
        "段" | "seg" => "段",
        "含" | "has" => "含",
        "是空" | "is_empty" => "是空",
        "转字" | "to_str" => "转字",
        "引" | "quote" => "引",
        "类型" | "typeof" => "类型",
        "数值" | "val" => "数值",
        "写文件" | "write_file" => "写文件",
        "读文件" | "read_file" => "读文件",
        "标准输入" | "stdin" => "标准输入",
        "参数表" | "args" => "参数表",
        "读行" | "read_line" => "读行",
        "设种子" | "seed" => "设种子",
        "随机" | "random" => "随机",
        "时钟" | "clock" => "时钟",
        "拆行" | "lines" => "拆行",
        "列" | "list" => "列",
        "查找" | "find" => "查找",
        "切分" | "split" => "切分",
        "连接" | "join" => "连接",
        "替换" | "replace" => "替换",
        "去空白" | "trim" => "去空白",
        "大写" | "upper" => "大写",
        "小写" | "lower" => "小写",
        "开头是" | "starts_with" => "开头是",
        "结尾是" | "ends_with" => "结尾是",
        "文转数" | "to_num" => "文转数",
        "位与" | "bit_and" => "位与",
        "位或" | "bit_or" => "位或",
        "位异或" | "bit_xor" => "位异或",
        "位反" | "bit_not" => "位反",
        "左移" | "shift_left" => "左移",
        "右移" | "shift_right" => "右移",
        "写字节" | "write_bytes" => "写字节",
        "读字节" | "read_bytes" => "读字节",
        "字符" | "char" => "字符",
        "转码" | "ord" => "转码",
        "排序" | "sort" => "排序",
        "保留" | "keep" => "保留",
        "取整" | "round" => "取整",
        "断言" | "assert" => "断言",
        "断言等" | "assert_eq" => "断言等",
        "写错流" | "write_stderr" => "写错流",
        "删文件" | "remove" => "删文件",
        "建目录" | "mkdir" => "建目录",
        "删目录" | "rmdir" => "删目录",
        "改名" | "rename" => "改名",
        "列目录" | "read_dir" => "列目录",
        "判在" | "exists" => "判在",
        "是目录" | "is_dir" => "是目录",
        "是文件" | "is_file" => "是文件",
        "当前目录" | "getcwd" => "当前目录",
        "环境变量" | "getenv" => "环境变量",
        "环境列" | "environ" => "环境列",
        "是链接" | "is_link" => "是链接",
        "读链接" | "read_link" => "读链接",
        "文件大小" | "file_size" => "文件大小",
        "修改时间" | "mtime" => "修改时间",
        "改目录" | "chdir" => "改目录",
        "可读" | "readable" => "可读",
        "可写" | "writable" => "可写",
        "可执行" | "executable" => "可执行",
        "运行" | "run" => "运行",
        "出口" | "exec" => "出口",
        "设环境变量" | "setenv" => "设环境变量",
        "删环境变量" | "unsetenv" => "删环境变量",
        "警告" | "warn" => "警告",
        _ => return None,
    })
}

/// S5-1 位运算族取整（i64 域契约）：Small 直取；BigInt 能转 i64 即受（段/随机
/// 同款家规——树后端循环变量/乘方域内结果为 BigInt 表征，值等价必须放行；
/// 原生侧 rt_big_to_i64 同判）；越界 die「64 位内的整数」；余者 die「需要整数」
fn bit_i64(args: &[Value], line: usize, name: &str, i: usize) -> Res<i64> {
    match &args[i] {
        Value::Small(v) => Ok(*v),
        Value::Int(n) => n
            .to_i64()
            .ok_or_else(|| Diag::run(line, format!("{} 的参数需要 64 位内的整数", name))),
        _ => Err(Diag::run(line, format!("{} 的参数需要整数", name))),
    }
}

/// 位移双参数取整＋位数域 0..=63（越域 die——x86 硬件掩码 cl&63 的坑在契约层挡死）
fn bit_shift(args: &[Value], line: usize, name: &str) -> Res<(i64, i64)> {
    let a = bit_i64(args, line, name, 0)?;
    let b = bit_i64(args, line, name, 1)?;
    if !(0..=63).contains(&b) {
        return Err(Diag::run(line, format!("{} 的位数需要 0..63 的整数", name)));
    }
    Ok((a, b))
}

/// 内置函数（参数序遵守 D045：容器在前）
/// 名字解析单一事实源：英文别名一律先经 canonical 规范化——新增内置只改 canonical 与中文臂
pub fn call(name: &str, args: Vec<Value>, line: usize) -> Res<Value> {
    call_with(name, args, line, None)
}

/// D108b：内置体内回调用户函数的求值上下文（树/VM 各自注入）。
/// 首个消费者＝排序键形——键函数对每元素**恰求值一次**（D051：求值次数是可观测语义）。
pub type Apply<'a> = &'a mut dyn FnMut(&Value, Vec<Value>, usize) -> Res<Value>;

pub fn call_with(
    name: &str,
    args: Vec<Value>,
    line: usize,
    mut apply: Option<Apply<'_>>,
) -> Res<Value> {
    let name: &str = canonical(name).unwrap_or(name);
    match name {
        // D055 配套：数组构造器（中文标点模式零切换的字面量来源；变参构造不适用 D045 容器在前）
        "列" | "list" => Ok(Value::Array(Rc::new(RefCell::new(args)))),
        "长度" | "length" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "长度 需要 1 个参数"));
            }
            match &args[0] {
                Value::Str(s) => {
                    let n = with_str_bounds(s, |b| b.len() - 1);
                    Ok(Value::Small(n as i64))
                }
                Value::Array(a) => Ok(Value::Small(a.borrow().len() as i64)),
                Value::Dict(d) => Ok(Value::Small(d.borrow().len() as i64)),
                v => Err(Diag::run(
                    line,
                    format!("长度的参数需要是文字/数组/字典，得到 {}", type_name(v)),
                )),
            }
        }
        "追加" | "push" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "追加 需要 2 个参数：追加(数组, 值)"));
            }
            match &args[0] {
                Value::Array(a) => {
                    a.borrow_mut().push(args[1].clone());
                    Ok(Value::Null)
                }
                v => Err(Diag::run(
                    line,
                    format!("追加的第一个参数需要是数组，得到 {}", type_name(v)),
                )),
            }
        }
        "弹出" | "pop" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "弹出 需要 1 个参数"));
            }
            match &args[0] {
                Value::Array(a) => match a.borrow_mut().pop() {
                    Some(v) => Ok(v),
                    None => Err(Diag::run(line, "数组已空，无可弹出")),
                },
                v => Err(Diag::run(
                    line,
                    format!("弹出的参数需要是数组，得到 {}", type_name(v)),
                )),
            }
        }
        "段" | "seg" => {
            if args.len() != 3 {
                return Err(Diag::run(line, "段 需要 3 个参数：段(串, 起, 止)"));
            }
            let s = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("段的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let g = |x: &Value| -> Res<i64> {
                match x {
                    Value::Small(i) => Ok(*i),
                    Value::Int(i) => i.to_i64().ok_or_else(|| Diag::run(line, "段的起止过大")),
                    _ => Err(Diag::run(line, "段的起止需要整数")),
                }
            };
            let (a, b) = (g(&args[1])?, g(&args[2])?);
            // D119 空区间律（语义不变）：起 = 止 + 1（且 1 ≤ 起 ≤ 长）→ 空文字；
            // 越界严格 die（Rust/Go/Java 同向）。字符边界走线程缓存 O(1) 查表。
            with_str_bounds(&s, |bounds| {
                let n = (bounds.len() - 1) as i64;
                if a < 0 || b < 0 || a > n || b >= n || a > b + 1 {
                    return Err(Diag::run(
                        line,
                        format!("段 越界：{}..{}（长度 {}）", a, b, n),
                    ));
                }
                if a > b {
                    return Ok(Value::Str(Rc::new(String::new())));
                }
                Ok(Value::Str(Rc::new(
                    s[bounds[a as usize]..bounds[b as usize + 1]].to_string(),
                )))
            })
        }
        "含" | "has" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "含 需要 2 个参数：含(容器, 值或键)"));
            }
            match &args[0] {
                Value::Array(a) => {
                    // 判同与 == 同源（D025 深比较，ops 单一事实源——2026-10-25 勘误）
                    let mut hit = false;
                    for x in a.borrow().iter() {
                        if crate::ops::eq(x, &args[1], line)? {
                            hit = true;
                            break;
                        }
                    }
                    Ok(Value::Bool(hit))
                }
                Value::Dict(d) => match &args[1] {
                    Value::Str(k) => Ok(Value::Bool(d.borrow().get(k).is_some())),
                    _ => Err(Diag::run(line, "字典查键需要文字")),
                },
                v => Err(Diag::run(
                    line,
                    format!("含的第一参数需要是数组/字典，得到 {}", type_name(v)),
                )),
            }
        }
        "是空" | "is_empty" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "是空 需要 1 个参数"));
            }
            let b = match &args[0] {
                Value::Str(s) => s.is_empty(),
                Value::Array(a) => a.borrow().is_empty(),
                Value::Dict(d) => d.borrow().is_empty(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("是空 的参数需要容器，得到 {}", type_name(v)),
                    ))
                }
            };
            Ok(Value::Bool(b))
        }
        "转字" | "to_str" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "转字 需要 1 个参数"));
            }
            Ok(Value::Str(Rc::new(fmt_top(&args[0]))))
        }
        "引" | "quote" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "引 需要 1 个参数"));
            }
            match &args[0] {
                // D065 壳律：包装产规范形——转义 `\" \\ \n \t \r`（与壳字面量七转义集不同，
                // 引 输出不保证可回读为壳字面量），其余照原样（含中文/emoji）。不引入 \uXXXX。
                // D339：与容器 repr 共用 `value::quote_str` 同一转义核。
                Value::Str(s) => Ok(Value::Str(Rc::new(crate::value::quote_str(s.as_str())))),
                v => Err(Diag::run(
                    line,
                    format!("引 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "类型" | "typeof" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "类型 需要 1 个参数"));
            }
            Ok(Value::Str(Rc::new(type_name(&args[0]).to_string())))
        }
        "数值" | "val" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "数值 需要 1 个参数"));
            }
            match &args[0] {
                Value::Str(s) => {
                    // 审计修复：多字符曾静默取首字符（「12」→1）——契约「单字符→数」三端对齐
                    let mut it = s.chars();
                    match (it.next(), it.next()) {
                        (Some(ch), None) if ch.is_ascii_digit() => {
                            Ok(Value::Small((ch as u8 - b'0') as i64))
                        }
                        _ => Err(Diag::run(line, "数值 需要单个数字字符")),
                    }
                }
                v => Err(Diag::run(
                    line,
                    format!("数值 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "写文件" | "write_file" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "写文件 需要 2 个参数：写文件(名, 内容)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("文件名需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let content = match &args[1] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("内容需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // D047：\n 原样落盘，绝不按平台翻译
            // D081：IO 失败不带 OS 原文（OS 文案随 locale/平台变——Windows 中文＋
            // "(os error N)"、Linux 全英文；原生侧本就是固定文案）。固定「写文件失败」。
            std::fs::write(&name, content.as_bytes()).map_err(|_| Diag::run(line, "写文件失败"))?;
            Ok(Value::Null)
        }
        "读文件" | "read_file" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "读文件 需要 1 个参数"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("文件名需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // D081：固定文案——不带 OS 原文（理由见 写文件）
            // 2026-12-14：宿主整读帽（read_max/read_file_bounded）——超帽定资源耗尽码
            let cap = read_max(line)?;
            let bytes = read_file_bounded(&name, line, cap, "读文件失败")?;
            let mut text = String::from_utf8(bytes)
                .map_err(|_| Diag::run(line, "文件不是 UTF-8，请转存 UTF-8 后重试"))?;
            if text.contains('\r') {
                text = text.replace("\r\n", "\n").replace('\r', "\n");
            }
            Ok(Value::Str(Rc::new(text)))
        }
        "标准输入" | "stdin" => {
            // D065 流终律：没有名字的读文件——与 读文件 同契约（UTF-8 强制、
            // CRLF/CR 归一如 D047、失败显式停），唯去掉文件名形参；不切行
            if !args.is_empty() {
                return Err(Diag::run(line, "标准输入 不需要参数"));
            }
            let cap = read_max(line)?;
            let stdin = std::io::stdin();
            let bytes = match read_all_bounded(stdin.lock(), cap)
                .map_err(|_| Diag::run(line, "标准输入失败"))?
            {
                Some(b) => b,
                None => return Err(read_too_big(line, cap)),
            };
            let mut text = String::from_utf8(bytes)
                .map_err(|_| Diag::run(line, "标准输入不是 UTF-8，请转成 UTF-8"))?;
            if text.contains('\r') {
                text = text.replace("\r\n", "\n").replace('\r', "\n");
            }
            Ok(Value::Str(Rc::new(text)))
        }
        "参数表" | "args" => {
            if !args.is_empty() {
                // D069：与其余内置同权——多余实参显式停，不静默忽略
                return Err(Diag::run(line, "参数表 不需要参数"));
            }
            // 语义：只含脚本收到的参数（文件模式跳过解释器与脚本路径）。
            // D103：文件模式由 CLI 给出去旗标后的实参表（override）；REPL 走 argv 基址。
            let v: Vec<Value> = match ARGS_OVERRIDE.get() {
                Some(list) => list
                    .iter()
                    .map(|a| Value::Str(Rc::new(a.clone())))
                    .collect(),
                None => {
                    let skip = match ARGS_BASE.load(Ordering::Relaxed) {
                        0 => 1,
                        n => n as usize,
                    };
                    // D385：args_os＋有损转换——args() 迭代遇非 Unicode 实参会 panic
                    // （Rust 文档明言）；Go os.Args 在 Windows 上把无效代理归 U+FFFD，
                    // 取同律：参数表永不炸，不可表示的字节以 U+FFFD 显形。
                    std::env::args_os()
                        .skip(skip)
                        .map(|a| Value::Str(Rc::new(a.to_string_lossy().into_owned())))
                        .collect()
                }
            };
            Ok(Value::Array(Rc::new(RefCell::new(v))))
        }
        "读行" | "read_line" => {
            if !args.is_empty() {
                return Err(Diag::run(line, "读行 不需要参数"));
            }
            use std::io::{BufRead as _, Read as _};
            let cap = read_max(line)?;
            let mut buf = String::new();
            let stdin = std::io::stdin();
            let n = stdin
                .lock()
                .take(cap.saturating_add(1))
                .read_line(&mut buf)
                .map_err(|_| Diag::run(line, "读行失败"))?;
            match n {
                // D065 流终律：EOF 不是行，也不是空行——显式停（可接住）
                0 => Err(Diag::run(line, "读行：已到输入末尾")),
                _ => {
                    if buf.len() as u64 > cap {
                        return Err(read_too_big(line, cap));
                    }
                    let t = buf.trim_end_matches(['\r', '\n']);
                    Ok(Value::Str(Rc::new(t.to_string())))
                }
            }
        }
        "设种子" | "seed" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "设种子 需要 1 个参数"));
            }
            // 审计修复：越界 BIG 曾静默回退 42（原生 die「需要整数」）——三后端对齐
            let s = match &args[0] {
                Value::Small(i) => *i as u64,
                Value::Int(i) => i
                    .to_u64()
                    .ok_or_else(|| Diag::run(line, "设种子 需要整数"))?,
                _ => return Err(Diag::run(line, "设种子 需要整数")),
            };
            SEED.store(if s == 0 { 1 } else { s }, Ordering::Relaxed);
            Ok(Value::Null)
        }
        "随机" | "random" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "随机 需要 2 个参数：随机(下, 上)"));
            }
            // 审计修复：越界 BIG 曾静默回退 0（原生 die）——三后端对齐
            let lo = match &args[0] {
                Value::Small(i) => *i,
                Value::Int(i) => i
                    .to_i64()
                    .ok_or_else(|| Diag::run(line, "随机 的下界需要整数"))?,
                _ => return Err(Diag::run(line, "随机 的下界需要整数")),
            };
            let hi = match &args[1] {
                Value::Small(i) => *i,
                Value::Int(i) => i
                    .to_i64()
                    .ok_or_else(|| Diag::run(line, "随机 的上界需要整数"))?,
                _ => return Err(Diag::run(line, "随机 的上界需要整数")),
            };
            if lo > hi {
                return Err(Diag::run(line, "随机的下界大于上界"));
            }
            // 0.x 台账清偿（2026-11-01）：范围回绕曾两链异途（VM 溢出 panic／
            // 原生 div 0 SIGFPE）——显式 die 同文（随机的范围过大）；
            // 域＝range ≤ i64::MAX（span==i64::MAX 时 +1 即溢出，同判）
            let span = hi
                .checked_sub(lo)
                .ok_or_else(|| Diag::run(line, "随机的范围过大"))?;
            if span == i64::MAX {
                return Err(Diag::run(line, "随机的范围过大"));
            }
            let range = (span + 1) as u64;
            // D215：拒绝采样消模偏置（Java nextInt/Go Int63n/Python _randbelow 共识——
            // 裸模 % range 使 2^64 % range 个尾值偏多）。保序列立法：bias==0（range
            // 为 2 的幂）不拒绝、2 的幂行为不变；小范围拒绝概率 range/2^64 天文数字级
            // 低，Q084 冻结序列实证不变。limit＝2^64−(2^64 % range)，x≥limit 重抽。
            // 糟粕裁弃：Lemire 乘移/高位法虽快但改 LCG 消费序——破冻结基准，不采。
            let bias = (0u64.wrapping_sub(range)) % range;
            let mut x = lcg_next();
            if bias != 0 {
                let limit = 0u64.wrapping_sub(bias);
                while x >= limit {
                    x = lcg_next();
                }
            }
            let v = lo + (x % range) as i64;
            Ok(Value::Small(v))
        }
        "拆行" | "lines" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "拆行 需要 1 个参数"));
            }
            match &args[0] {
                Value::Str(s) => {
                    // D065 行界律：\n 是行边界不是内容——尾终止符不产空行；
                    // 空串零行（与 切分 分工：那边按分隔符、保空段）
                    let v: Vec<Value> = if s.is_empty() {
                        vec![]
                    } else {
                        let mut parts: Vec<&str> = s.split('\n').collect();
                        if s.ends_with('\n') {
                            parts.pop();
                        }
                        parts
                            .into_iter()
                            .map(|l| Value::Str(Rc::new(l.to_string())))
                            .collect()
                    };
                    Ok(Value::Array(Rc::new(RefCell::new(v))))
                }
                v => Err(Diag::run(
                    line,
                    format!("拆行 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        // —— M9b：字符串处理家族（章 S；第一参数恒为受事串；下标码点序；
        // 去空白/大小写 ASCII 域先行，Unicode 集台账 D057 同款分层）——
        "查找" | "find" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "查找 需要 2 个参数：查找(串, 子串)"));
            }
            let s = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("查找的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            match &args[1] {
                Value::Str(sub) => {
                    // 码点下标（非字节）：命中的字节偏移前有几个码点
                    Ok(Value::Small(match s.find(sub.as_str()) {
                        Some(pos) => s[..pos].chars().count() as i64,
                        None => -1,
                    }))
                }
                v => Err(Diag::run(
                    line,
                    format!("查找的第二参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "切分" | "split" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "切分 需要 2 个参数：切分(串, 分隔符)"));
            }
            let s = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("切分的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            match &args[1] {
                Value::Str(sep) => {
                    if sep.is_empty() {
                        return Err(Diag::run(line, "切分 的分隔符不能为空"));
                    }
                    let v: Vec<Value> = s
                        .split(sep.as_str())
                        .map(|p| Value::Str(Rc::new(p.to_string())))
                        .collect();
                    Ok(Value::Array(Rc::new(RefCell::new(v))))
                }
                v => Err(Diag::run(
                    line,
                    format!("切分的第二参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        // D066 接合律：拆行/切分 的逆运算——按分隔符把文字数组拼回一段文本。
        // 一符一职（D009）：分割归 切分/拆行，接合归 连接；两者互为逆。
        "连接" | "join" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "连接 需要 2 个参数：连接(数组, 分隔符)"));
            }
            let items = match &args[0] {
                Value::Array(a) => a.borrow(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("连接的第一参数需要是数组，得到 {}", type_name(v)),
                    ))
                }
            };
            let sep = match &args[1] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("连接的第二参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            // 一遍算总长、一遍拷贝——原生侧同式（否则 O(n²)：见 D066）
            let mut total = 0usize;
            for (i, v) in items.iter().enumerate() {
                match v {
                    Value::Str(s) => {
                        total += s.len();
                        if i > 0 {
                            total += sep.len();
                        }
                    }
                    other => {
                        return Err(Diag::run(
                            line,
                            format!("连接 的元素需要是文字，得到 {}", type_name(other)),
                        ))
                    }
                }
            }
            let mut out = String::with_capacity(total);
            for (i, v) in items.iter().enumerate() {
                if let Value::Str(s) = v {
                    if i > 0 {
                        out.push_str(sep.as_str());
                    }
                    out.push_str(s.as_str());
                }
            }
            Ok(Value::Str(Rc::new(out)))
        }
        "替换" | "replace" => {
            if args.len() != 3 {
                return Err(Diag::run(line, "替换 需要 3 个参数：替换(串, 旧, 新)"));
            }
            let s = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("替换的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let old = match &args[1] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("替换的第二参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            match &args[2] {
                Value::Str(new) => {
                    if old.is_empty() {
                        return Err(Diag::run(line, "替换 的旧串不能为空"));
                    }
                    Ok(Value::Str(Rc::new(s.replace(old.as_str(), new.as_str()))))
                }
                v => Err(Diag::run(
                    line,
                    format!("替换的第三参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "去空白" | "trim" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "去空白 需要 1 个参数"));
            }
            match &args[0] {
                // ASCII 空白全集（char::is_ascii_whitespace：空格/横表/换行/回车/换页；
                // 竖表 \x0B 与 Unicode 空白如 U+3000 不在内——台账）
                Value::Str(s) => Ok(Value::Str(Rc::new(
                    s.trim_matches([' ', '\t', '\n', '\r', '\x0C']).to_string(),
                ))),
                v => Err(Diag::run(
                    line,
                    format!("去空白 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "大写" | "upper" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "大写 需要 1 个参数"));
            }
            match &args[0] {
                // ASCII 域先行（自举关键字识别够用）；非 ASCII 字母原样——台账
                Value::Str(s) => Ok(Value::Str(Rc::new(
                    s.chars()
                        .map(|c| {
                            if c.is_ascii_lowercase() {
                                c.to_ascii_uppercase()
                            } else {
                                c
                            }
                        })
                        .collect(),
                ))),
                v => Err(Diag::run(
                    line,
                    format!("大写 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "小写" | "lower" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "小写 需要 1 个参数"));
            }
            match &args[0] {
                Value::Str(s) => Ok(Value::Str(Rc::new(
                    s.chars()
                        .map(|c| {
                            if c.is_ascii_uppercase() {
                                c.to_ascii_lowercase()
                            } else {
                                c
                            }
                        })
                        .collect(),
                ))),
                v => Err(Diag::run(
                    line,
                    format!("小写 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "开头是" | "starts_with" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "开头是 需要 2 个参数：开头是(串, 前缀)"));
            }
            let s = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("开头是的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            match &args[1] {
                Value::Str(p) => Ok(Value::Bool(s.starts_with(p.as_str()))),
                v => Err(Diag::run(
                    line,
                    format!("开头是的第二参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "结尾是" | "ends_with" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "结尾是 需要 2 个参数：结尾是(串, 后缀)"));
            }
            let s = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("结尾是的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            match &args[1] {
                Value::Str(p) => Ok(Value::Bool(s.ends_with(p.as_str()))),
                v => Err(Diag::run(
                    line,
                    format!("结尾是的第二参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "文转数" | "to_num" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "文转数 需要 1 个参数"));
            }
            match &args[0] {
                // 语法＝词法器 read_number 同规则＋前导符号（D057 分层：运行时解析含
                // 符号——读行 输入的现实需要；词法层负号走单目运算）。ASCII 域（全角
                // 归一是词法器职责——自举词法器先归一再调 文转数；台账）。下划线仅
                // 整数部数字之间；小数点后必须有数字；'e' 后无数字即畸形（词法器回退
                // 态在全文解析下等价于尾随垃圾）。浮点溢出 die「浮点超出范围」（D042）。
                Value::Str(s0) => {
                    let b = s0.as_bytes();
                    let mut i = 0usize;
                    let mut neg = false;
                    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                        neg = b[i] == b'-';
                        i += 1;
                    }
                    let mut digits = String::new();
                    // 整数部：数字（下划线仅数字之间）
                    loop {
                        if i < b.len() && b[i].is_ascii_digit() {
                            digits.push(b[i] as char);
                            i += 1;
                        } else if i + 1 < b.len()
                            && b[i] == b'_'
                            && !digits.is_empty()
                            && b[i + 1].is_ascii_digit()
                        {
                            i += 1; // 前后皆数字——只跳过下划线
                        } else {
                            break;
                        }
                    }
                    if digits.is_empty() {
                        return Err(Diag::run(line, "文转数 需要合法的数"));
                    }
                    let mut is_float = false;
                    let mut frac_len: i64 = 0;
                    if i < b.len() && b[i] == b'.' {
                        is_float = true;
                        i += 1;
                        let start = digits.len();
                        while i < b.len() && b[i].is_ascii_digit() {
                            digits.push(b[i] as char);
                            i += 1;
                        }
                        if digits.len() == start {
                            return Err(Diag::run(line, "文转数 需要合法的数"));
                        }
                        frac_len = (digits.len() - start) as i64;
                    }
                    let mut exp: i64 = 0;
                    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                        is_float = true;
                        i += 1;
                        let mut esign = 1i64;
                        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                            if b[i] == b'-' {
                                esign = -1;
                            }
                            i += 1;
                        }
                        let mut ev: i64 = 0;
                        let mut has = false;
                        while i < b.len() && b[i].is_ascii_digit() {
                            if ev < 1_000_000_000 {
                                ev = ev * 10 + (b[i] - b'0') as i64; // 饱和——值域由结果裁定
                            }
                            i += 1;
                            has = true;
                        }
                        if !has {
                            return Err(Diag::run(line, "文转数 需要合法的数"));
                        }
                        exp = esign * ev;
                    }
                    if i != b.len() {
                        return Err(Diag::run(line, "文转数 需要合法的数"));
                    }
                    if !is_float {
                        let mut full = String::new();
                        if neg {
                            full.push('-');
                        }
                        full.push_str(&digits);
                        let v = BigInt::parse_bytes(full.as_bytes(), 10)
                            .ok_or_else(|| Diag::run(line, "文转数 需要合法的数"))?;
                        Ok(crate::value::norm_bigint(v))
                    } else {
                        // 规范形 M·10^(exp−frac) → Rust parse（正确舍入；词法器同式）
                        let mut full = String::new();
                        if neg {
                            full.push('-');
                        }
                        full.push_str(&digits);
                        full.push('e');
                        full.push_str(&(exp - frac_len).to_string());
                        let v: f64 = full.parse().map_err(|_| Diag::run(line, "浮点超出范围"))?;
                        if !v.is_finite() {
                            return Err(Diag::run(line, "浮点超出范围")); // D042：无 Infinity
                        }
                        Ok(Value::Float(v))
                    }
                }
                v => Err(Diag::run(
                    line,
                    format!("文转数 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        // —— S5-1 位运算内置族（章 T；阶段 5 A 形态硬前置：产码位打包/重定位/标志位）——
        // i64 域先行（BIG 见 bit_i64 台账）；右移＝算术右移（与 Rust i64>>、num-bigint
        // >> 的 floor 语义一致）；左移越界显式 die（Ariane 反例防线：不静默丢位）
        "位与" | "bit_and" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "位与 需要 2 个参数：位与(数, 数)"));
            }
            let (a, b) = (
                bit_i64(&args, line, "位与", 0)?,
                bit_i64(&args, line, "位与", 1)?,
            );
            Ok(Value::Small(a & b))
        }
        "位或" | "bit_or" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "位或 需要 2 个参数：位或(数, 数)"));
            }
            let (a, b) = (
                bit_i64(&args, line, "位或", 0)?,
                bit_i64(&args, line, "位或", 1)?,
            );
            Ok(Value::Small(a | b))
        }
        "位异或" | "bit_xor" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "位异或 需要 2 个参数：位异或(数, 数)"));
            }
            let (a, b) = (
                bit_i64(&args, line, "位异或", 0)?,
                bit_i64(&args, line, "位异或", 1)?,
            );
            Ok(Value::Small(a ^ b))
        }
        "位反" | "bit_not" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "位反 需要 1 个参数"));
            }
            let a = bit_i64(&args, line, "位反", 0)?;
            Ok(Value::Small(!a))
        }
        "左移" | "shift_left" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "左移 需要 2 个参数：左移(数, 位数)"));
            }
            let (a, b) = bit_shift(&args, line, "左移")?;
            // 数学值 a·2^b 必须落在 i64 内——a>0 与 MAX>>b 比、a<0 与 MIN>>b 比
            if (a > 0 && a > (i64::MAX >> b)) || (a < 0 && a < (i64::MIN >> b)) {
                return Err(Diag::run(line, "左移 超出 64 位范围"));
            }
            Ok(Value::Small(a << b))
        }
        "右移" | "shift_right" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "右移 需要 2 个参数：右移(数, 位数)"));
            }
            let (a, b) = bit_shift(&args, line, "右移")?;
            Ok(Value::Small(a >> b))
        }
        // —— S5-1 字节 IO（产 ELF 的硬需求）：数组当字节缓冲，元素 0..255 显式校验；
        // D047 同款：字节原样落盘，无 BOM/CRLF/编码翻译——读字节 不验 UTF-8 ——
        "写字节" | "write_bytes" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "写字节 需要 2 个参数：写字节(名, 字节组)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("写字节 的文件名需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let arr = match &args[1] {
                Value::Array(a) => a.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("写字节 的内容需要是数组，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            let mut bytes = Vec::with_capacity(arr.borrow().len());
            for v in arr.borrow().iter() {
                // D059 勘误（2026-10-28 严查）：BIG 能收 i64 即受——值等价放行，与
                // 段/随机/位运算 同款家规。曾「BIG 一律 die（值无关契约）」——
                // 文转数 BIG 恒形（M9b-2）与整除未归一表征使同一值在三端呈现为
                // Small/Int/BIG 三形，值无关规则实为「表征相关」：列(7 % 7) 在
                // 树/VM 为 Int(0) 而 die、原生为 TAG_INT 而受。现统一为值判。
                let i = match v {
                    Value::Small(i) => *i,
                    Value::Int(n) => match n.to_i64() {
                        Some(i) => i,
                        None => return Err(Diag::run(line, "写字节 的字节需要 0..255 的整数")),
                    },
                    _ => return Err(Diag::run(line, "写字节 的字节需要 0..255 的整数")),
                };
                if !(0..=255).contains(&i) {
                    return Err(Diag::run(line, "写字节 的字节需要 0..255 的整数"));
                }
                bytes.push(i as u8);
            }
            std::fs::write(&name, &bytes).map_err(|_| Diag::run(line, "写字节失败"))?;
            Ok(Value::Null)
        }
        "读字节" | "read_bytes" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "读字节 需要 1 个参数"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("读字节 的文件名需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            let cap = read_max(line)?;
            let bytes = read_file_bounded(&name, line, cap, "读字节失败")?;
            let v: Vec<Value> = bytes.into_iter().map(|b| Value::Small(b as i64)).collect();
            Ok(Value::Array(Rc::new(RefCell::new(v))))
        }
        // —— S5-1 数→字符（码点互转补全——词法器/生成器按码点拼字符）——
        "字符" | "char" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "字符 需要 1 个参数"));
            }
            let cp = match &args[0] {
                Value::Small(i) => *i,
                // BigInt 能转 i64 即受（循环变量/域内乘方为 BigInt 表征——家规同款）
                Value::Int(n) => match n.to_i64() {
                    Some(v) => v,
                    None => return Err(Diag::run(line, "字符 的码点需要 64 位内的整数")),
                },
                _ => return Err(Diag::run(line, "字符 的参数需要整数")),
            };
            // 0..=0x10FFFF 且不在 UTF-16 代理区（surrogate 无法编码为合法 UTF-8）
            if !(0..=0x10FFFF).contains(&cp) || (0xD800..=0xDFFF).contains(&cp) {
                return Err(Diag::run(line, "字符 的码点超出 Unicode 范围"));
            }
            Ok(Value::Str(Rc::new(
                char::from_u32(cp as u32).unwrap().to_string(),
            )))
        }
        // D072 转码通道：转码(c) → 码点整数，与 字符 互为逆——S5-2b NFC 的地基。
        // 单字符文字才受：多字符/空串显式停（「单字符」由 chars 恰一判定）。
        "转码" | "ord" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "转码 需要 1 个参数"));
            }
            match &args[0] {
                Value::Str(s) => {
                    let mut it = s.chars();
                    match (it.next(), it.next()) {
                        (Some(c), None) => Ok(Value::Small(c as u32 as i64)),
                        _ => Err(Diag::run(line, "转码 的参数需要是单字符文字")),
                    }
                }
                v => Err(Diag::run(
                    line,
                    format!("转码 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        "时钟" | "clock" => {
            if !args.is_empty() {
                return Err(Diag::run(line, "时钟 不需要参数"));
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            Ok(Value::Float(now.as_secs_f64()))
        }
        // —— D108 排序（第 42 对内置，1.1 第三梯队）：稳定排序（D048 预留
        // 条款兑现：稳定＋数按数值序＋混合类型比较报错）；比较=运算符比较的全序形
        // （ops::order 单一事实源——数数值序含 INT/FLT/BIG 混合精确序、文字码点序、
        // 其余 die 同文）；原地修改（追加/弹出同族，别名立见——D043），返回 空。
        // D108b 键形：`排序(数组, 键函数)`——键对每元素恰一次、从左到右（D051），
        // 键间比较同 ops::order；稳定＝同键保出现先后（D048 的首个可观测兑现）。
        // **强异常安全**：全部工作在副本上完成，成功才写回——任何阶段失败（键求值／
        // 键混型／内存不足）数组保持调用前状态（Rust 弱保证「元素不丢」之上加严，
        // 与 D037「显式不静默」同向）。
        // D121：算法升级——N≤16 线性插入（D108 既有形态），更多元素＝16 分块
        // 插入＋自底向上归并（辅助 O(N)，最坏 O(N log N)）；算法本身不可观测，
        // 上述四条契约（稳定/数值序/混型 die/强保证）与键形恰一次逐字不变。
        "排序" | "sort" => {
            if args.is_empty() {
                return Err(Diag::run(line, "排序 需要 1 个参数：排序(数组)"));
            }
            if args.len() > 2 {
                return Err(Diag::run(
                    line,
                    "排序 最多 2 个参数：排序(数组) 或 排序(数组, 键函数)",
                ));
            }
            let arr = match &args[0] {
                Value::Array(a) => a.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("排序的第一参数需要是数组，得到 {}", type_name(v)),
                    ))
                }
            };
            let key_fn = if args.len() == 2 {
                match &args[1] {
                    Value::Func(_) | Value::ByteFn(_) | Value::Builtin(_) => Some(args[1].clone()),
                    v => {
                        return Err(Diag::run(
                            line,
                            format!("排序的第二参数需要是函数，得到 {}", type_name(v)),
                        ))
                    }
                }
            } else {
                None
            };
            // 强保证：work/keys 皆为副本；中途 Err 直接返回，arr 未被触碰
            let mut work = arr.borrow().clone();
            match key_fn {
                Some(kf) => {
                    let apply = apply
                        .as_mut()
                        .ok_or_else(|| Diag::run(line, "排序 的键函数形缺少求值上下文"))?;
                    let mut keys = Vec::with_capacity(work.len());
                    for e in &work {
                        keys.push(apply(&kf, vec![e.clone()], line)?); // 恰一次，左→右
                    }
                    // D121：对「载荷+键」成对排序——比较取键、移动成对
                    // （恰一次已由上方求键保证；排序阶段不再触碰键函数）
                    let mut pairs: Vec<(Value, Value)> = work.into_iter().zip(keys).collect();
                    sort_stable(&mut pairs, &mut |a, b| {
                        Ok(crate::ops::order(&a.1, &b.1, line)? != std::cmp::Ordering::Greater)
                    })?;
                    work = pairs.into_iter().map(|(v, _)| v).collect();
                }
                None => {
                    sort_stable(&mut work, &mut |a, b| {
                        Ok(crate::ops::order(a, b, line)? != std::cmp::Ordering::Greater)
                    })?;
                }
            }
            *arr.borrow_mut() = work;
            Ok(Value::Null)
        }
        // D068 警告通道：向 stderr 写一行「警告：<消息>（第 N 行）」，不终止。
        // 语言此前没有任何**非致命**输出通道——这正是自举链只能「拒绝」不能「警告」的根因。
        "警告" | "warn" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "警告 需要 2 个参数：警告(消息, 行号)"));
            }
            let msg = match &args[0] {
                Value::Str(s) => s.clone(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("警告的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let ln = match &args[1] {
                Value::Small(i) => *i,
                Value::Int(i) => i
                    .to_i64()
                    .ok_or_else(|| Diag::run(line, "警告 的行号需要是数，得到 大数"))?,
                v => {
                    return Err(Diag::run(
                        line,
                        format!("警告 的行号需要是数，得到 {}", type_name(v)),
                    ))
                }
            };
            eprintln!("警告：{}（第 {} 行）", msg, ln);
            Ok(Value::Null)
        }
        // D170 写错流（第 47 对）：stderr 裸写——文字按 UTF-8 原样（含其中
        // \n 原样，D047 同款），不补换行（写文件/写字节 家族同款内容语义；
        // 行语义由调用方拼）。与 文本：/stdout 对称的 IO 面：此前 stderr
        // 只有 警告 的定形「警告：<消息>（第 N 行）」，无裸写通道。
        // Go fmt.Fprint(os.Stderr,…)／Python sys.stderr.write 同判（不补 \n）。
        // 写失败：宿主 eprint! panic、原生 rt_write exit(127)——皆显式不静默，
        // 无独立错误码（stderr 恒开的 fd 2）。
        "写错流" | "write_stderr" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "写错流 需要 1 个参数：写错流(文字)"));
            }
            match &args[0] {
                Value::Str(s) => {
                    eprint!("{}", s);
                    Ok(Value::Null)
                }
                v => Err(Diag::run(
                    line,
                    format!("写错流 的参数需要是文字，得到 {}", type_name(v)),
                )),
            }
        }
        // D175 文件系统面一：删文件/建目录/删目录/改名——Python os 显式分离
        // 设计（unlink/rmdir/mkdir/rename 薄包装，errno 1:1——docs.python.org/3/
        // library/os.html），裁 C remove() 的静默多态与 Go os.Remove 的
        // unlink→rmdir 回退；rename 取 POSIX 原子替换语义（Go os.Rename 同判）。
        // 建目录 perm 固定 0o755（D136 精简——无 perm 参数，umask 照常生效）。
        // 失败固定中文不带 OS 原文（D081 同族）。
        "删文件" | "remove" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "删文件 需要 1 个参数：删文件(名)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("删文件 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            std::fs::remove_file(&name).map_err(|_| Diag::run(line, "删文件失败"))?;
            Ok(Value::Null)
        }
        "建目录" | "mkdir" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "建目录 需要 1 个参数：建目录(名)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("建目录 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            std::fs::create_dir(&name).map_err(|_| Diag::run(line, "建目录失败"))?;
            Ok(Value::Null)
        }
        "删目录" | "rmdir" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "删目录 需要 1 个参数：删目录(名)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("删目录 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            std::fs::remove_dir(&name).map_err(|_| Diag::run(line, "删目录失败"))?;
            Ok(Value::Null)
        }
        "改名" | "rename" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "改名 需要 2 个参数：改名(旧, 新)"));
            }
            let old = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("改名的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let new = match &args[1] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("改名的第二参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&old, line)?;
            check_path(&new, line)?;
            // POSIX rename(2)：目标已存在（文件对文件）则原子替换
            std::fs::rename(&old, &new).map_err(|_| Diag::run(line, "改名失败"))?;
            Ok(Value::Null)
        }
        // D177 文件系统面二：列目录/判在——Go os.ReadDir 收编（排序先例）＋
        // os.path.exists 语义（faccessat F_OK 跟随链）。
        // 列目录：名字数组按码点序（UTF-8 字节序≡码点序——排序 同序）；裸名
        // 不含 ./..（Rust std 已滤——readdir 同判）；中流错误与非 UTF-8 名
        // 一律 die「列目录失败」（D090 严格 UTF-8 同判——显式不静默）。
        // 判在：存在性谓词恒不 die 失败面——任何错误（含断链）→ 假
        // （os.path.exists 同判）；NUL 照 die（D091——内核会在 NUL 处截断）。
        "列目录" | "read_dir" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "列目录 需要 1 个参数：列目录(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("列目录 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            let rd = match std::fs::read_dir(&name) {
                Ok(rd) => rd,
                Err(_) => return Err(Diag::run(line, "列目录失败")),
            };
            let mut names: Vec<Value> = Vec::new();
            for e in rd {
                let e = match e {
                    Ok(e) => e,
                    Err(_) => return Err(Diag::run(line, "列目录失败")),
                };
                match e.file_name().into_string() {
                    Ok(n) => names.push(Value::Str(Rc::new(n))),
                    Err(_) => return Err(Diag::run(line, "列目录失败")),
                }
            }
            names.sort_by(|a, b| match (a, b) {
                // str Ord＝UTF-8 字节序＝码点序（D038 同判；原生 rt_strcmp 同序）
                (Value::Str(x), Value::Str(y)) => x.as_str().cmp(y.as_str()),
                _ => unreachable!(),
            });
            Ok(Value::Array(Rc::new(RefCell::new(names))))
        }
        "判在" | "exists" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "判在 需要 1 个参数：判在(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("判在 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // Path::exists：跟随符号链接；任何错误（不存在/断链/权限）→ false
            Ok(Value::Bool(std::path::Path::new(&name).exists()))
        }
        // D178 文件系统面三：是目录/是文件——Python os.path.isdir/isfile ＋
        // Rust Path::is_dir/is_file 收编（跟随链、错误归假）；是空/is_empty
        // 同族命名（D052 对仗）。newfstatat st_mode 判 S_IFDIR/S_IFREG；
        // FIFO/套接字/设备两问皆假；断链两问皆假（跟随即 ENOENT）。
        "是目录" | "is_dir" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "是目录 需要 1 个参数：是目录(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("是目录 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            Ok(Value::Bool(std::path::Path::new(&name).is_dir()))
        }
        "是文件" | "is_file" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "是文件 需要 1 个参数：是文件(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("是文件 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            Ok(Value::Bool(std::path::Path::new(&name).is_file()))
        }
        // —— D180 文件系统面四（第 59/60/61 对——符号链接与度量）——
        // 调研（2026-11-11，全语言普查）：Rust metadata 跟随／symlink_metadata 不跟随、
        // read_link 返回**存储原文**；Python islink 断链仍真、isfile 跟随（故可同真）、
        // getsize 跟随且断链抛错；Go Lstat/Stat 双视角、Size 注明「仅常规文件是字节数」；
        // Java readSymbolicLink 返回存储形、NotLinkException 把「不是链接」与 IO 分开
        // （不采——是链接 已可预判，单码更省封闭集）；POSIX readlink 不补 NUL、
        // 缓冲区小会**静默截断**（原生固定 4096＋ret==bufsiz 即 die）。
        "是链接" | "is_link" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "是链接 需要 1 个参数：是链接(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("是链接 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // lstat 视角（不跟随）：断链仍真——与 判在（跟随、断链为假）严格互补
            Ok(Value::Bool(
                std::fs::symlink_metadata(&name)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false),
            ))
        }
        "读链接" | "read_link" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "读链接 需要 1 个参数：读链接(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("读链接 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // 返回链接里存的原文（相对目标保持相对——Rust/Java/Node 同判）；
            // 非链接/不存在/权限一律「读链接失败」（D081 固定中文，不带 OS 原文）
            let target =
                std::fs::read_link(&name).map_err(|_| Diag::run(line, "读链接失败"))?;
            // D184（D180 立法补完）：读链接 4096 上限——原生 readlink 固定 4096
            // 草稿、ret==bufsiz 即 die（POSIX 缓冲不足**静默截断**，恰满与截断
            // 不可分＝歧义防御）；Rust read_link 全量返回曾使 ≥4096 字节目标
            // VM 全量出而原生 die——D184 回审弧（emu 4095/4096 边界探针）实锤。
            // VM 同律：目标 ≥4096 字节 die「读链接失败」（恰 4096 亦 die——同歧义）。
            if target.as_os_str().as_encoded_bytes().len() >= 4096 {
                return Err(Diag::run(line, "读链接失败"));
            }
            let text = target.into_os_string().into_string().map_err(|_| {
                Diag::run(line, "读链接的目标不是 UTF-8，请转存 UTF-8 后重试")
            })?;
            Ok(Value::Str(Rc::new(text)))
        }
        "文件大小" | "file_size" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "文件大小 需要 1 个参数：文件大小(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("文件大小 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // stat 视角（跟随链——与 是文件 同判）；目录/设备为系统相关值（Go 同注）。
            // st_size 是 off_t（i64），u64 仅防御性收窄。
            let meta = std::fs::metadata(&name).map_err(|_| Diag::run(line, "取大小失败"))?;
            let n = meta.len();
            if n > i64::MAX as u64 {
                return Err(Diag::run(line, "文件大小超出 64 位范围"));
            }
            Ok(Value::Small(n as i64))
        }
        // —— D181 文件系统面五（第 62 对——修改时间）——
        // 调研（2026-11-11，官方文档只读、未上传）：Python os.path.getmtime 返
        // **浮点秒**；Rust Metadata::modified → SystemTime（Linux 纳秒／Windows
        // 100ns）；Go FileInfo.ModTime → time.Time；Node Stats.mtimeMs 浮点毫秒；
        // Java FileTime。公共面＝**跟随链＋亚秒浮点秒**（stat 视角，与 文件大小
        // 同判；Lstat 是链接自身的另一视角，不采）。1970 前 time_t 可负——
        // duration_since 失败时取反（Python getmtime 同可负）；失败 die
        // 「取修改时间失败」（取大小失败/读链接失败 同名家族）。
        "修改时间" | "mtime" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "修改时间 需要 1 个参数：修改时间(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("修改时间 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            let meta =
                std::fs::metadata(&name).map_err(|_| Diag::run(line, "取修改时间失败"))?;
            let t = meta.modified().map_err(|_| Diag::run(line, "取修改时间失败"))?;
            let secs = match t.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_secs_f64(),
                Err(e) => -e.duration().as_secs_f64(),
            };
            Ok(Value::Float(secs))
        }
        // —— D185 程序环境写面（第 63 对——改目录）——
        // 调研（2026-11-12，官方文档只读、未上传）：Python os.chdir（OSError
        // 子类——FileNotFoundError/NotADirectoryError）；Go os.Chdir（*PathError，
        // 相对路径在调用时按进程 cwd 解析）；Rust set_current_dir（io::Result，
        // chdir/SetCurrentDirectoryW）；Node process.chdir（throw；Worker 线程
        // 不可用＝进程级属性的并行面注记）；POSIX chdir(2)（0/-1+errno）。
        // 公共面＝进程级命令＋失败显式错＋cwd getter 活反映（当前目录()
        // 实查 getcwd(79) 不缓存——D179 立法自然满足）；Java 无真 chdir
        // （user.dir 缓存属性＝反模式）。fchdir 不设（无目录 fd 概念）；
        // Go os.Root 式作用域访问记 1.x。
        "改目录" | "chdir" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "改目录 需要 1 个参数：改目录(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("改目录 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            std::env::set_current_dir(&name).map_err(|_| Diag::run(line, "改目录失败"))?;
            Ok(Value::Null)
        }
        // —— D193 权限谓词（第 64/65/66 对——路径谓词第三族「可X」）——
        // 调研（2026-11-12，全语言普查，取证三列见 D193）：Ruby/Crystal/Tcl/Java/
        // Swift 谓词共识形；R 的 0/-1 反直觉编码、Go 位运算自算、Raku 异常式、
        // PHP 结果缓存皆裁弃。原生＝faccessat(269) 真实 UID（Ruby *_real? 一套
        // 即足——本语言无 setuid）；谓词不 die 失败面（判在 同族第五胎）；
        // NUL 照 die（D091）；跟随链（faccessat 缺省——判在 同判）。
        // 宿主镜像面（Windows）：可读=metadata 存在（Windows 无读拒属性——
        // Node ACL 免责同形）；可写=!readonly（FILE_ATTRIBUTE_READONLY——
        // Rust std 官方语义）；可执行=目录恒真＋扩展名 exe/com/bat/cmd 大小写
        // 不敏感（Ruby/Tcl 两家官方文档同判——四家 Windows X_OK 形态中最确定
        // 且与 Linux 常规面 0644→假 对齐的形）。差异面属宿主对照边界
        // （LX 链接边界同族记账）。TOCTOU 立场同 判在（脚本语义，手册注明）。
        "可读" | "readable" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "可读 需要 1 个参数：可读(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("可读 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            Ok(Value::Bool(std::fs::metadata(&name).is_ok()))
        }
        "可写" | "writable" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "可写 需要 1 个参数：可写(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("可写 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // readonly 位（Windows FILE_ATTRIBUTE_READONLY；Unix 任一写位）→ 不可写；
            // 其余错误（不存在/断链/权限）→ 假（谓词不 die 失败面）
            Ok(Value::Bool(
                std::fs::metadata(&name)
                    .map(|m| !m.permissions().readonly())
                    .unwrap_or(false),
            ))
        }
        "可执行" | "executable" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "可执行 需要 1 个参数：可执行(路径)"));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("可执行 的参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            check_path(&name, line)?;
            // 宿主镜像面：目录恒可执行（Tcl 官方同判）；文件按扩展名（Ruby/Tcl
            // 同判——exe/com/bat/cmd 大小写不敏感）。原生/自举链＝faccessat X_OK。
            let p = std::path::Path::new(&name);
            let exe = if p.is_dir() {
                true
            } else {
                matches!(
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_lowercase())
                        .as_deref(),
                    Some("exe") | Some("com") | Some("bat") | Some("cmd")
                )
            };
            Ok(Value::Bool(exe))
        }
        // —— D196 进程面（第 67 对——运行：spawn＋捕获）——
        // 取证（2026-11-13，官方文档只读；档案 build/取证/D196运行取证.md）：
        // Elixir System.cmd {output, exit_status}＋**stderr 默认透传**（单管道
        // 免死锁免 poll——脚本语义正解）；Go Output()/Env nil＝继承；Python
        // run 信号→负码；POSIX pipe 各自关端「Reader will see EOF」。
        // 立法：程序＝文字路径（直接 execve——v1 无 PATH 查找，内核同形，记账
        // 1.x）；参数表＝文字数组（argv[0]＝程序——Go/Python 惯例）；stdin/
        // stderr 继承；stdout 单管道捕获、读至 EOF 再 wait（真内核并发排空无
        // 死锁）；出口码＝WEXITSTATUS 0..255、信号终止→-(信号号)（Python 前例）；
        // spawn 失败 die「运行失败」（新 slug 54）；输出严格 UTF-8（D090 家族）。
        // 宿主＝std::process::Command::wait_with_output（内部并发排空——无死锁）。
        // D201：签名 2→4——环境表（空/【】＝无覆盖；名值对数组＝继承＋覆盖，
        // Rust Command::env 原生同算法：覆盖保位置、新增追加末尾、重复名后者胜）
        // ＋目录（子进程工作目录；程序相对路径相对目录解析——Python/Go 同判；
        // argv[0] 保持程序原文——Go Args[0] 同判；父进程环境零变动）。
        "运行" | "run" => {
            if args.len() < 2 || args.len() > 5 {
                return Err(Diag::run(
                    line,
                    "运行 需要 2 到 5 个参数：运行(程序, 参数表, 环境表, 目录, 输入)",
                ));
            }
            // D213：校验抽共享助（出口 同法同消息面——name 参数化零漂移）
            let sa = spawn_args(&args, line, "运行", "运行目录无效")?;
            let (prog, argv, env_pairs, dir) = (sa.prog, sa.argv, sa.env_pairs, sa.dir);
            // D 弧：第 5 参 输入（可选）——parse_run_input 参数化校验（独有文单源）。
            let input: Option<String> = parse_run_input(&args, line, "运行")?;
            // D198：execve 语义——裸名不搜 PATH；只认 cwd 同名文件，无则
            // 「运行失败」。宿主 std::process::Command 在 Unix 走 execvp（PATH
            // 搜索）、Windows 走 CreateProcess（PATH+扩展名），曾使
            // `运行(【sh】, …)` 宿主成功、原生「运行失败」（回审实锤）。
            // D201：目录给出时——程序相对路径相对目录解析（Python/Go 同判）；
            // 绝对路径原样（内核同形）；argv[0] 保持程序原文（Go Args[0]）。
            let mut cmd = spawn_command(&prog, &argv, &env_pairs, &dir, line, "运行失败")?;
            cmd.stdout(std::process::Stdio::piped());
            let input_bytes = input.map(|s| s.into_bytes());
            if input_bytes.is_some() {
                cmd.stdin(std::process::Stdio::piped());
            }
            let cap = read_max(line)?;
            let mut child = match cmd.spawn() {
                Err(_) => return Err(Diag::run(line, "运行失败")),
                Ok(c) => c,
            };
            // 输入喂料：独立写线程（写毕丢弃 ChildStdin＝EOF）——与父整读 stdout
            // 并发，子先写满 stdout 再读 stdin 不互锁；子早退则写端断管忽略（Rust
            // 缺省屏蔽 SIGPIPE，write_all 返 BrokenPipe 被 let _ 吞掉）。
            if let Some(bytes) = input_bytes {
                if let Some(mut sin) = child.stdin.take() {
                    std::thread::spawn(move || {
                        use std::io::Write;
                        let _ = sin.write_all(&bytes);
                    });
                }
            }
            let mut pipe = match child.stdout.take() {
                Some(p) => p,
                None => return Err(Diag::run(line, "运行失败")),
            };
            // 2026-12-14：stdout 整读同受整读帽约束——超帽先杀子再报资源耗尽码（不静默截断）
            let out_stdout = match read_all_bounded(&mut pipe, cap) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(read_too_big(line, cap));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Diag::run(line, "运行失败"));
                }
            };
            let status = match child.wait() {
                Ok(st) => st,
                Err(_) => return Err(Diag::run(line, "运行失败")),
            };
            let code = match status.code() {
                Some(c) => c as i64,
                #[cfg(unix)]
                None => {
                    use std::os::unix::process::ExitStatusExt;
                    match status.signal() {
                        Some(sg) => -(sg as i64),
                        None => -1,
                    }
                }
                #[cfg(not(unix))]
                None => -1,
            };
            let text = match String::from_utf8(out_stdout) {
                Err(_) => {
                    return Err(Diag::run(line, "输出不是 UTF-8，请转存 UTF-8 后重试"))
                }
                Ok(s) => s,
            };
            Ok(Value::Array(Rc::new(RefCell::new(vec![
                crate::value::norm_bigint(code.into()),
                Value::Str(Rc::new(text)),
            ]))))
        }
        // —— D179 程序环境面（第 56/57/58 对——读面三件；写面 setenv 记账——
        // D185 修正：无 exec 前其唯一消费者是进程自身 getenv，与用户级字典
        // 完全冗余；exec 立项时一并立法——不为预判需求开门）——
        // 调研（2026-11-11，主审出网全语言普查）：
        // getcwd——Python OSError/Go error/Rust Err，无语言在 cwd 失效时静默
        // （Java 缓存 user.dir 是反模式不效仿）→ 实查，失败 die「当前目录失败」；
        // 缺名三校——校 C（返空）被 D037 判空无官方通道封死，校 B（ok-bool）是给
        // Go Getenv 空串歧义打的补丁（我们无此歧义），取校 A（可接住 die，码=键缺失，
        // 与字典缺键 W01 同构）＋ D101 缺省参数（Python os.getenv(k, default) 精华）；
        // 在场空值 → ""，与缺名严格可分（Go LookupEnv 区分原则）；
        // 值非 UTF-8 → 非UTF8 码（读文件同因同码——Rust vars() panic 不效仿）。
        "当前目录" | "getcwd" => {
            if !args.is_empty() {
                return Err(Diag::run(line, "当前目录 不需要参数：当前目录()"));
            }
            match std::env::current_dir() {
                Ok(p) => match p.into_os_string().into_string() {
                    Ok(s) => Ok(Value::Str(Rc::new(s))),
                    Err(_) => Err(Diag::run(
                        line,
                        "当前目录不是 UTF-8，请转存 UTF-8 后重试",
                    )),
                },
                Err(_) => Err(Diag::run(line, "当前目录失败")),
            }
        }
        // —— D213 进程面二（第 70 对——出口：替换出口）——
        // 立法（build/取证/D213进程面取证.md——POSIX verbatim）：
        // 「There shall be no return from a successful exec, because the calling
        // process image is overlaid」——直接 execve 替换**解释器自身**（无 fork
        // 无子——成功即不归）；失败 die「出口失败」（新 slug——可接住干净失败；
        // ENOEXEC 落 execve 直连——p 族落 shell 陷阱裁弃）；fd 传递随内核
        // FD_CLOEXEC 面（error pipe 面归 运行）；argv[0] 原文律（D201 同源）。
        // Windows＝平台边界显式 die（无 exec 家族语义——D193 三端各测其可测面）。
        "出口" | "exec" => {
            if args.len() < 2 || args.len() > 4 {
                return Err(Diag::run(
                    line,
                    "出口 需要 2 到 4 个参数：出口(程序, 参数表, 环境表, 目录)",
                ));
            }
            let sa = spawn_args(&args, line, "出口", "出口目录无效")?;
            let (prog, argv, env_pairs, dir) = (sa.prog, sa.argv, sa.env_pairs, sa.dir);
            #[cfg(windows)]
            {
                // D213：平台边界显式 die（无 exec 家族语义——D193 三端各测其可测面）
                let _ = (&prog, &argv, &env_pairs, &dir);
                Err(Diag::run(
                    line,
                    "出口失败：仅支持 Unix——Windows 无 exec 家族语义",
                ))
            }
            #[cfg(unix)]
            {
                let mut cmd = spawn_command(&prog, &argv, &env_pairs, &dir, line, "出口失败")?;
                use std::os::unix::process::CommandExt;
                // 成功＝进程映像被覆盖（本函数不归——POSIX verbatim）；失败＝
                // 返回 io::Error → 干净 die（可接住——p 族落 shell 陷阱裁弃）
                let err: std::io::Error = cmd.exec();
                let _ = err; // D290：与原生定形「出口失败」同文（D081 不带 OS 原因）
                Err(Diag::run(line, "出口失败".to_string()))
            }
        }
        "环境变量" | "getenv" => {
            if args.is_empty() || args.len() > 2 {
                return Err(Diag::run(
                    line,
                    "环境变量 需要 1 或 2 个参数：环境变量(名, 缺省)",
                ));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("环境变量 的第一参数需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            match std::env::var(&name) {
                Ok(v) => Ok(Value::Str(Rc::new(v))),
                Err(std::env::VarError::NotUnicode(_)) => Err(Diag::run(
                    line,
                    "环境变量的值不是 UTF-8，请转存 UTF-8 后重试",
                )),
                Err(std::env::VarError::NotPresent) => {
                    if args.len() == 2 {
                        Ok(args[1].clone())
                    } else {
                        Err(Diag::run(line, format!("环境变量不存在：{}", name)))
                    }
                }
            }
        }
        "环境列" | "environ" => {
            if !args.is_empty() {
                return Err(Diag::run(line, "环境列 不需要参数：环境列()"));
            }
            // vars_os 逐对验 UTF-8（vars() 迭代中 panic 是 Rust 自认的糟粕——
            // 文档明言建议 vars_os；我们 die，不 panic）；插入序＝环境序
            let mut d = DictInner::new();
            for (k, v) in std::env::vars_os() {
                let (k, v) = match (k.into_string(), v.into_string()) {
                    (Ok(k), Ok(v)) => (k, v),
                    _ => {
                        return Err(Diag::run(
                            line,
                            "环境变量不是 UTF-8，请转存 UTF-8 后重试",
                        ))
                    }
                };
                d.set(k, Value::Str(Rc::new(v)));
            }
            Ok(Value::Dict(Rc::new(RefCell::new(d))))
        }
        // —— D200 环境写面（第 68/69 对）——
        // 三态可分：空文字＝在场空值（不删除）；删环境变量 独立（缺失幂等）。
        // 名先验：非空、无 =、无 NUL；值只验 NUL（POSIX/Ruby/Rust 同规）。
        // 写面即子进程面：改的是进程环境，运行 自动继承（D/Perl 同判）。
        // Windows 宿主无法可靠表达「在场空值」——显式 die（平台边界，R 文档同判）。
        "设环境变量" | "setenv" => {
            if args.len() != 2 {
                return Err(Diag::run(
                    line,
                    "设环境变量 需要 2 个参数：设环境变量(名, 值)",
                ));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("设环境变量 的名需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            let val = match &args[1] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("设环境变量 的值需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            if name.is_empty() {
                return Err(Diag::run(line, "环境变量名不能为空"));
            }
            if name.contains('=') {
                return Err(Diag::run(line, "环境变量名不能包含 ="));
            }
            if name.contains('\0') || val.contains('\0') {
                return Err(Diag::run(line, "环境变量名或值不能包含 NUL"));
            }
            if cfg!(windows) && val.is_empty() {
                return Err(Diag::run(
                    line,
                    "设环境变量 的值不能为空（Windows 宿主平台边界）",
                ));
            }
            std::env::set_var(&name, &val);
            Ok(Value::Null)
        }
        "删环境变量" | "unsetenv" => {
            if args.len() != 1 {
                return Err(Diag::run(
                    line,
                    "删环境变量 需要 1 个参数：删环境变量(名)",
                ));
            }
            let name = match &args[0] {
                Value::Str(s) => s.as_str().to_owned(),
                v => {
                    return Err(Diag::run(
                        line,
                        format!("删环境变量 的名需要是文字，得到 {}", type_name(v)),
                    ))
                }
            };
            if name.is_empty() {
                return Err(Diag::run(line, "环境变量名不能为空"));
            }
            if name.contains('=') {
                return Err(Diag::run(line, "环境变量名不能包含 ="));
            }
            if name.contains('\0') {
                return Err(Diag::run(line, "环境变量名或值不能包含 NUL"));
            }
            std::env::remove_var(&name);
            Ok(Value::Null)
        }
        // —— D109 格式化（第 43/44 对，1.1 第四批——甲案：全语言半偶）——
        // 保留(数, 位) → 文字：定点 N 位十进制（半偶）；位数域 0..=1000；
        // INT/BIG 走整数通路（值×10^N 精确无舍入）；FLT 走 fixed_spec
        // （m·2^e → m·5^N·2^(e+N)，t<0 对 2^(-t) 半偶除——tie 位级精确）。
        // 负零带 "-"（sign 位——与最短往返打印同口径）。
        "保留" | "keep" => {
            if args.len() != 2 {
                return Err(Diag::run(line, "保留 需要 2 个参数：保留(数, 位)"));
            }
            let n = match &args[1] {
                Value::Small(i) => *i,
                Value::Int(i) => i
                    .to_i64()
                    .ok_or_else(|| Diag::run(line, "保留 的位数需要 0..1000 的整数"))?,
                _ => return Err(Diag::run(line, "保留 的位数需要整数")),
            };
            if !(0..=1000).contains(&n) {
                return Err(Diag::run(line, "保留 的位数需要 0..1000 的整数"));
            }
            let out = match &args[0] {
                Value::Float(f) => crate::native::fltspec::fixed_spec(*f, n as usize),
                Value::Small(i) => fixed_int(BigInt::from(*i), n as usize, *i < 0),
                Value::Int(i) => {
                    fixed_int(i.clone(), n as usize, i.sign() == num_bigint::Sign::Minus)
                }
                v => {
                    return Err(Diag::run(
                        line,
                        format!("保留 的第一参数需要是数，得到 {}", type_name(v)),
                    ))
                }
            };
            Ok(Value::Str(Rc::new(out)))
        }
        // 取整(数) → 数：半偶到整（roundTiesToEven——round(2.5)=2、round(-2.5)=-2；
        // 与打印面同模式——Rust 自身 round()=离零半 与 fmt=半偶的分裂不效仿）。
        // 结果恒整数表征（无负零——取整(-0.5)=0）；INT/BIG 原样。
        "取整" | "round" => {
            if args.len() != 1 {
                return Err(Diag::run(line, "取整 需要 1 个参数"));
            }
            match &args[0] {
                Value::Small(_) | Value::Int(_) => Ok(args[0].clone()),
                Value::Float(f) => {
                    let v = crate::native::fltspec::round_te_spec(*f);
                    if (-9223372036854775808.0..9223372036854775808.0).contains(&v) {
                        Ok(crate::value::norm_bigint(BigInt::from(v as i64)))
                    } else {
                        Ok(crate::value::norm_bigint(f64_to_bigint_exact(v)))
                    }
                }
                v => Err(Diag::run(
                    line,
                    format!("取整 的参数需要是数，得到 {}", type_name(v)),
                )),
            }
        }
        // D130 断言（第 45 对）：恒激活（Python -O 摘除/按构建模式摘除为业界
        // 公认 footgun——Go panic 恒激活同判），失败 die 可接住、码「断言失败」
        "断言" | "assert" => {
            if args.is_empty() {
                return Err(Diag::run(
                    line,
                    "断言 需要 1 或 2 个参数：断言(条件) 或 断言(条件, 消息)",
                ));
            }
            if args.len() > 2 {
                return Err(Diag::run(
                    line,
                    "断言 最多 2 个参数：断言(条件) 或 断言(条件, 消息)",
                ));
            }
            match &args[0] {
                Value::Bool(true) => Ok(Value::Null),
                Value::Bool(false) => match args.get(1) {
                    None => Err(Diag::run(line, "断言失败")),
                    Some(Value::Str(m)) => Err(Diag::run(line, format!("断言失败：{}", m))),
                    Some(v) => Err(Diag::run(
                        line,
                        format!("断言 的消息需要是文字，得到 {}", type_name(v)),
                    )),
                },
                v => Err(Diag::run(
                    line,
                    format!("断言 的条件必须是真假值，得到 {}", type_name(v)),
                )),
            }
        }
        // D130 断言等（第 46 对）：== 语义（ops::eq 单一事实源——D101 整浮精确
        // 同源）；失败并印双值嵌套打印形（Rust assert_eq! left/right 同工——
        // 文字带引号；多行值单行嵌入为已记账边界）
        "断言等" | "assert_eq" => {
            if args.len() < 2 {
                return Err(Diag::run(
                    line,
                    "断言等 需要 2 或 3 个参数：断言等(左, 右) 或 断言等(左, 右, 消息)",
                ));
            }
            if args.len() > 3 {
                return Err(Diag::run(
                    line,
                    "断言等 最多 3 个参数：断言等(左, 右) 或 断言等(左, 右, 消息)",
                ));
            }
            if let Some(v) = args.get(2) {
                if !matches!(v, Value::Str(_)) {
                    return Err(Diag::run(
                        line,
                        format!("断言等 的消息需要是文字，得到 {}", type_name(v)),
                    ));
                }
            }
            let ok = crate::ops::eq(&args[0], &args[1], line)?;
            if ok {
                return Ok(Value::Null);
            }
            let l = crate::value::repr_embed(&args[0]);
            let r = crate::value::repr_embed(&args[1]);
            let core = match args.get(2) {
                Some(Value::Str(m)) => format!("断言失败：左={} 右={}；{}", l, r, m),
                _ => format!("断言失败：左={} 右={}", l, r),
            };
            Err(Diag::run(line, core))
        }
        _ => Err(Diag::run(line, format!("未知函数：{}", name))),
    }
}

/// D109：整值 f64 → BIG 精确（整值保证：v＝取整结果或已整值）
/// m×2^e（e ≥ 0）：BigInt(m) << e；次正规整值仅 ±0
fn f64_to_bigint_exact(v: f64) -> BigInt {
    use num_traits::Zero;
    let bits = v.to_bits();
    let neg = (bits >> 63) == 1;
    let eb = ((bits >> 52) & 0x7FF) as i32;
    let m: u64 = if eb == 0 {
        bits & 0x000F_FFFF_FFFF_FFFF
    } else {
        (bits & 0x000F_FFFF_FFFF_FFFF) | (1u64 << 52)
    };
    let e = if eb == 0 { -1074i32 } else { eb - 1075 };
    let mut b = BigInt::from(m);
    if e >= 0 {
        b <<= e as usize;
    } else if m == 0 {
        b = BigInt::zero();
    } else {
        debug_assert!(false, "整值 f64 次正规非零不可达");
        b = BigInt::zero();
    }
    if neg && !b.is_zero() {
        b = -b;
    }
    b
}

/// D109：整数通路的定点串——整值×10^n 精确（无舍入）：十进制串后接 n 个零
/// 再插点；符号独立（BIG 负零不存在——INT i<0 即负）。
fn fixed_int(abs: BigInt, n: usize, neg: bool) -> String {
    use num_traits::Signed;
    let mut d = abs.abs().to_string();
    if n > 0 {
        d.push_str(&"0".repeat(n));
    }
    let body = if n == 0 {
        d
    } else if d.len() <= n {
        let pad = "0".repeat(n - d.len());
        format!("0.{}{}", pad, d)
    } else {
        let cut = d.len() - n;
        format!("{}.{}", &d[..cut], &d[cut..])
    };
    if neg {
        format!("-{}", body)
    } else {
        body
    }
}

/// D103：文件模式用户实参表（一次性；CLI 启动时给出，含空表）
pub fn set_args_override(v: Vec<String>) {
    let _ = ARGS_OVERRIDE.set(v);
}

/// D121：稳定排序核心（树/VM 两后端共享的宿主单一实现）。
/// N≤16 线性插入（D108 既有形态）；更多元素＝16 分块插入＋自底向上归并
/// （辅助 O(N)，最坏 O(N log N)——D048「大数组需求出现时升级」的兑现；
/// run 检测/powersort 不做——体量与二进制体积预算不支持，见档案 §七.6）。
/// cmp 返回「左 ≤ 右」；Err 原样冒泡——调用方全程只动副本，成功才写回
/// （D108b 强异常保证不变）。稳定＝`≤ 取左`（与插入的「order != Greater 即停」
/// 同义）；每轮 src→dst 归并后整块拷回——结果恒在 items（与原生端同构，无轮换
/// 终态歧义；每轮多一倍 O(N) 移动，相对比较次数可忽略）。
fn sort_stable<T: Clone>(items: &mut [T], cmp: &mut dyn FnMut(&T, &T) -> Res<bool>) -> Res<()> {
    let n = items.len();
    if n <= 16 {
        return sort_insertion(items, 0, n, cmp);
    }
    let mut lo = 0;
    while lo < n {
        sort_insertion(items, lo, (lo + 16).min(n), cmp)?;
        lo += 16;
    }
    let mut buf: Vec<T> = items.to_vec();
    let mut width = 16usize;
    while width < n {
        merge_pass(items, &mut buf, width, cmp)?;
        items.clone_from_slice(&buf);
        width *= 2;
    }
    Ok(())
}

/// D121：[lo..hi) 内稳定插入——order != Greater 即停（左 ≤ 右，D108 语义逐字）。
fn sort_insertion<T>(
    items: &mut [T],
    lo: usize,
    hi: usize,
    cmp: &mut dyn FnMut(&T, &T) -> Res<bool>,
) -> Res<()> {
    for i in lo + 1..hi {
        let mut j = i;
        while j > lo {
            if cmp(&items[j - 1], &items[j])? {
                break;
            }
            items.swap(j - 1, j);
            j -= 1;
        }
    }
    Ok(())
}

/// D121：一轮自底向上归并——src 按 width 分段（[lo..lo+w) 与 [lo+w..lo+2w)）
/// 两两归并、覆盖 dst 全量。取左当左 ≤ 右（稳定）；Err 原样冒泡。
fn merge_pass<T: Clone>(
    src: &[T],
    dst: &mut [T],
    width: usize,
    cmp: &mut dyn FnMut(&T, &T) -> Res<bool>,
) -> Res<()> {
    let n = src.len();
    let mut lo = 0;
    while lo < n {
        let mid = (lo + width).min(n);
        let hi = (lo + 2 * width).min(n);
        let mut i = lo;
        let mut j = mid;
        let mut k = lo;
        while i < mid && j < hi {
            if cmp(&src[i], &src[j])? {
                dst[k] = src[i].clone();
                i += 1;
            } else {
                dst[k] = src[j].clone();
                j += 1;
            }
            k += 1;
        }
        while i < mid {
            dst[k] = src[i].clone();
            i += 1;
            k += 1;
        }
        while j < hi {
            dst[k] = src[j].clone();
            j += 1;
            k += 1;
        }
        lo = hi;
    }
    Ok(())
}
