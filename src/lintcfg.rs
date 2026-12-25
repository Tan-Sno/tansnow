//! Python/Kotlin 取经批（之十四）＋极冷门个人语言与鸿蒙语言取经批（之十五）
//! ＋项目自体调研批（2026-12-20）：项目级 `.tansnowlint` 配置
//! （v2 基础语法：严重级别与按文件覆盖；增 `继承`／`extend` 与 CLI `--配置` 显式覆盖）。
//!
//! 取经取舍：
//! - Ruff（Python，之十四）：`ignore`／`per-file-ignores` 与“从源文件向上找最近配置、
//!   路径相对配置目录、不隐式合并父配置、配置无效显式失败”；
//! - ktlint（Kotlin，之十四）：按规则逐条关／开与按目录 glob 覆盖（生成目录整体关）；
//! - ArkTS Code Linter（鸿蒙，之十五）：`off`/`warn`/`error` 三级严重度、`overrides`
//!   按文件模式覆盖基础规则、规则可重新启用；取此三者，不取 JS 对象/数字枚举语法与
//!   多级规则集（本语言仅 10 个稳定码，直接按码配置更清楚）；
//! - Odin（个人/小团队语言，之十五）：`#+vet` 文件级逐项开关（含 `!unused-variables`
//!   反向启用）→ 落成 `文件 <glob>: 警/错 <码...>` 可覆盖全局 `关`；
//! - Janet（个人语言，之十五）：`-w` 警告阈值／`-x` 错误阈值（`:relaxed`/`:normal`/
//!   `:strict`）→ 落成默认 `警`、显式 `错` 立即非零出口，`--严` 继续把全部告警也变非零；
//!   取“影子绑定/unused 检查”方向但本批不加新码（`LINT_CODES` 仍 10）；
//! - Ruff `extend`／`--config`（2026-12-20 项目自体调研批）：继承基配置的文件
//!   相对声明它的配置文件解析、成环/缺文件显式失败，子配置规则后写胜；CLI
//!   `--配置 <文件>` 跳过最近发现、显式选用指定配置（顶层文件模式相对当前工作目录，
//!   与 Ruff 显式指定配置时以 cwd 为项目根同律）。不取远程 URL、glob 继承与环境变量展开。
//! - RuboCop `inherit_from`（2026-12-20）：多条继承按出现顺序展开，后者优先；规则
//!   在继承行位置插入，但既有「全局层在前、文件规则层在后（文件规则总能覆盖全局）」
//!   优先级不变。
//!
//! 语法（行式，`#` 起注释；中英双语指令与码大小写不敏感）：
//! ```text
//! # 昙雪 lint 配置 v2
//! 关 unused-param unused-binding
//! 错 self-assignment
//! 警 unused-binding
//! 文件 旧/*.tsnow: 关 unused-binding
//! 文件 重点/*.tsnow: 错 unused-param
//! file 生成/**/*.tsnow: off all
//! ```
//! - 全局指令：`关`／`ignore`／`off`（关）、`警`／`warn`（警告，默认）、
//!   `错`／`error`（错误级，CLI 无 `--严` 也 exit 1、NDJSON `error`、LSP severity 1）。
//! - 文件指令：`文件 <glob>: 关|警|错 <码...>`／`file <glob>: ignore|warn|error <码...>`；
//!   冒号（`:`／`：`）后省略级别词时沿用旧语义＝`关`。中文标点模式下冒号键产出的
//!   就是全角 `：`——解析入口按输入法镜像（D003 同则）一次归一为半角，零切换（D008）
//!   对配置文件同样成立。
//! - 文件头 UTF-8 BOM 剥一个（D030／D030-bis 同规——Windows 记事本会无条件写入）；
//!   中段 BOM 仍按未知指令显式报错。
//! - 优先级：默认 `警` → 全局指令按出现顺序逐条覆盖（同码后写胜）→
//!   匹配当前文件模式的 `文件` 规则按出现顺序逐条覆盖（同码后写胜），可降级、可升级，
//!   也可把全局 `关` 的码在特定目录重新启用为 `警` 或 `错`。
//! - 码表只接受 `LINT_CODES` 里的 10 个稳定码（空白/逗号/中文逗号分隔）或
//!   `全部`／`all`／`*` 表示全 10 码。
//! - 无效配置显式失败（`lint 配置错误：<文件>:<行>: <因>`，CLI exit 1 且 `--修复` 不写盘）。
//! - 配置只调静态 lint 的等级/开关，不压词法警告、词法错、语法错；`--严` 仍把任意
//!   剩余告警/警告变 exit 1，但不会把 NDJSON `level` 或 LSP severity 改成 error。
//! - 基线：`基线 <路径>`／`baseline <path>`（每份配置至多一条，路径相对声明它的配置
//!   目录，或绝对路径）；指向 `--生成基线` 产出的快照文件，匹配既有诊断后静默，
//!   新诊断照报。基线加载/格式错属配置错误（显式失败）；继承时子配置自己的基线优先，
//!   否则继承最后一个带基线的基配置。`--生成基线` 与 `--核对基线` 不加载旧基线
//!   （前者全量重写快照；后者按当前集合对照旧快照报过期／新增）；二者均可用
//!   `--配置 <文件>` 显式覆盖与 `--契／--契表`（跨文件契约参与 `non-exhaustive-match`）。
//! - 继承：`继承 <路径>`／`extend <path>`（一行一条，可多条，可跨目录）。路径可为
//!   绝对路径或相对**声明该行的配置文件所在目录**；不展开 `~`、环境变量、glob、URL。
//!   规则在继承行位置按层展开；多层继承/成环/缺文件/超过 32 层均显式报错。各配置里
//!   的 `文件` 模式始终相对**声明该规则的那份配置文件所在目录**；CLI `--配置` 显式
//!   选用的顶层配置例外——其文件模式相对当前工作目录（见 `load_explicit`）。
//! - 契约（2026-12-23 项目配置单源批）：`契约 <路径…>`／`contract <path...>`——一行
//!   可写多个空白／逗号分隔路径（路径内不得含空白），也可写多行，同一配置内累积。
//!   每个路径相对**声明该行的配置文件所在目录**解析（绝对路径原用，纯词法归一，
//!   配置加载阶段不读取契约文件）；`.txt` 后缀按契约表 v2 装载（验 `# 表摘要`），
//!   其余按契约源 `.tsnow`（`类型`/`记录` 声明）装载。继承时子配置自己有 `契约`
//!   声明则覆盖基配置契约列表，否则继承最后一个带 `契约` 声明的基配置（与 `基线`
//!   覆盖律一致）。CLI（`--check`／`--修复`／基线扫描／`load_or_exit` 各执行与产码
//!   入口）与 LSP `publishDiagnostics` 按源文件发现配置后自动装载注入；CLI 显式
//!   `--契`／`--契表` 注入后「钉住」优先，自动发现不再覆盖。契约文件装载失败
//!   CLI 显式报错 exit 1，LSP 经 `window/showMessage`（type=1）报因并回退空契约。

use crate::lint::{Lint, LINT_CODES};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// 配置文件名（固定，无扩展名；发现时从源文件所在目录向上找最近一份）。
pub const CONFIG_FILE_NAME: &str = ".tansnowlint";

/// 继承链最大层数（含顶层配置；防止病态深链耗尽栈）。
const MAX_EXTEND_DEPTH: usize = 32;

/// 静态 lint 在配置下的严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LintLevel {
    /// 关闭：不输出、不参与 `--修复`、不影响出口。
    Off,
    /// 默认警告：`--check` 默认 exit 0、`--严` exit 1；NDJSON `"warning"`、LSP severity 2。
    #[default]
    Warn,
    /// 错误级：无 `--严` 也 exit 1；NDJSON `"error"`、人读「错误：」、LSP severity 1。
    Error,
}

impl LintLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LintLevel::Off => "off",
            LintLevel::Warn => "warn",
            LintLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GlobalRule {
    level: LintLevel,
    codes: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileRule {
    glob: String,
    level: LintLevel,
    codes: Vec<&'static str>,
    /// 声明该规则的配置文件所在目录（`None` 仅用于纯内存 `parse` 单测）。
    /// 文件模式相对它解析——继承来的基规则仍保留基配置目录，不被子配置目录改写。
    root: Option<PathBuf>,
}

/// 配置文件里按行序解析出的项（保留 `继承` 的位置，供加载时展开）。
enum ParsedItem {
    Global(GlobalRule),
    File { glob: String, level: LintLevel, codes: Vec<&'static str> },
    Extend { path: String, line_no: usize },
    Baseline { path: String, line_no: usize },
    Contracts { paths: Vec<String>, line_no: usize },
}

/// 基线条目键：相对路径（`/` 形）｜诊断码｜消息｜诊断所在源行的 trim 文本。
/// **不含行号**：移动行／插入空行不失效；该行被改写（trim 后文本变）即不再匹配、
/// 诊断重新报告（取经 detekt 基线签名不含行号、Android lint 基线只收既有问题；
/// 行文本参与签名兼顾本语言十码消息可能不含定位标识的实情）。
type BaselineKey = (String, &'static str, String, String);

/// `--生成基线` 产出的快照（行式 TSV，确定性排序；同键多发现按重数计）。
#[derive(Debug, Clone, Default)]
pub struct Baseline {
    path: Option<PathBuf>,
    entries: BTreeMap<BaselineKey, u32>,
}

fn baseline_line_text(src: &str, line: usize) -> String {
    src.lines()
        .nth(line.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn baseline_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => o.push_str("\\\\"),
            '\t' => o.push_str("\\t"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            _ => o.push(ch),
        }
    }
    o
}

fn baseline_unescape(s: &str, label: &str, row: usize) -> Result<String, String> {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(ch) = it.next() {
        if ch != '\\' {
            o.push(ch);
            continue;
        }
        match it.next() {
            Some('\\') => o.push('\\'),
            Some('t') => o.push('\t'),
            Some('n') => o.push('\n'),
            Some('r') => o.push('\r'),
            Some(other) => {
                return Err(format!(
                    "基线格式错误：{}:{}: 非法转义「\\{}」",
                    label, row, other
                ));
            }
            None => {
                return Err(format!("基线格式错误：{}:{}: 字段以孤立反斜杠结尾", label, row));
            }
        }
    }
    Ok(o)
}

impl Baseline {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            entries: BTreeMap::new(),
        }
    }

    /// 记录一个文件的一批诊断（相对路径相对基线文件所在目录、`/` 分隔）。
    pub fn record_file(&mut self, rel_path: &str, src: &str, lints: &[Lint]) {
        let rel = rel_path.replace('\\', "/");
        for l in lints {
            let key = (
                rel.clone(),
                l.code,
                l.msg.clone(),
                baseline_line_text(src, l.line),
            );
            *self.entries.entry(key).or_insert(0) += 1;
        }
    }

    /// 总行数（同键多发现按重数计，与 `# entries=N` 对应）。
    pub fn len_rows(&self) -> usize {
        self.entries.values().map(|&n| n as usize).sum()
    }

    /// 渲染存储格式：三行头（魔数／format=1／entries=N）＋按 4 列排序的 TSV 行。
    pub fn render(&self) -> String {
        let mut out = String::from("# 昙雪 lint baseline v1\n# format=1\n");
        out.push_str(&format!("# entries={}\n", self.len_rows()));
        for ((p, c, m, l), n) in &self.entries {
            for _ in 0..*n {
                out.push_str(&baseline_escape(p));
                out.push('\t');
                out.push_str(c);
                out.push('\t');
                out.push_str(&baseline_escape(m));
                out.push('\t');
                out.push_str(&baseline_escape(l));
                out.push('\n');
            }
        }
        out
    }

    /// 解析存储格式；严格四列、码表校验、`# entries=N` 行数对账、转义校验。
    /// 与 `.tansnowlint` 同口径：只剥文件头一个 UTF-8 BOM；注释行容忍前导空白。
    pub fn parse(src: &str, label: &str) -> Result<Self, String> {
        let src = src.strip_prefix('\u{feff}').unwrap_or(src);
        let mut entries: BTreeMap<BaselineKey, u32> = BTreeMap::new();
        let mut header = 0u8;
        let mut expected: Option<usize> = None;
        let mut rows = 0usize;
        for (idx, raw) in src.lines().enumerate() {
            let row = idx + 1;
            let line = raw.trim_end_matches('\r');
            if line.trim().is_empty() {
                continue;
            }
            if let Some(comment) = line.trim_start().strip_prefix('#') {
                let t = comment.trim();
                if header == 0 {
                    if t != "昙雪 lint baseline v1" {
                        return Err(format!(
                            "基线格式错误：{}:{}: 首行须为「# 昙雪 lint baseline v1」",
                            label, row
                        ));
                    }
                    header = 1;
                } else if header == 1 {
                    if t != "format=1" {
                        return Err(format!(
                            "基线格式错误：{}:{}: 第二行须为「# format=1」",
                            label, row
                        ));
                    }
                    header = 2;
                } else if header == 2 {
                    let n = t.strip_prefix("entries=").ok_or_else(|| {
                        format!(
                            "基线格式错误：{}:{}: 第三行须为「# entries=N」",
                            label, row
                        )
                    })?;
                    let n = n.parse::<usize>().map_err(|_| {
                        format!("基线格式错误：{}:{}: entries 须为非负整数", label, row)
                    })?;
                    expected = Some(n);
                    header = 3;
                }
                // 其余 `#` 注释行允许（便于手写说明）。
                continue;
            }
            if header < 3 {
                return Err(format!(
                    "基线格式错误：{}:{}: 缺少三行文件头（魔数／format=1／entries=N）",
                    label, row
                ));
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 4 {
                return Err(format!(
                    "基线格式错误：{}:{}: 须为 4 列（路径｜诊断码｜消息｜行文本），得到 {} 列",
                    label,
                    row,
                    cols.len()
                ));
            }
            let p = baseline_unescape(cols[0], label, row)?;
            let c_raw = baseline_unescape(cols[1], label, row)?;
            let m = baseline_unescape(cols[2], label, row)?;
            let ltext = baseline_unescape(cols[3], label, row)?;
            if p.is_empty() {
                return Err(format!("基线格式错误：{}:{}: 路径不能为空", label, row));
            }
            let code = LINT_CODES
                .iter()
                .copied()
                .find(|c| *c == c_raw.as_str())
                .ok_or_else(|| {
                    format!(
                        "基线格式错误：{}:{}: 未知诊断码「{}」",
                        label, row, c_raw
                    )
                })?;
            if m.is_empty() {
                return Err(format!("基线格式错误：{}:{}: 消息不能为空", label, row));
            }
            let key = (p.replace('\\', "/"), code, m, ltext);
            *entries.entry(key).or_insert(0) += 1;
            rows += 1;
        }
        if header < 3 {
            return Err(format!(
                "基线格式错误：{}:1: 缺少三行文件头（魔数／format=1／entries=N）",
                label
            ));
        }
        let want = expected.unwrap_or(0);
        if rows != want {
            return Err(format!(
                "基线格式错误：{}:3: entries 数不符（头 {}，实得 {}）",
                label, want, rows
            ));
        }
        Ok(Self {
            path: None,
            entries,
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 对照旧快照（self）与当前扫描结果（other）：返回（逐项差异行，过期条数，新增条数）。
    /// 过期＝旧计数多于现计数（含现为 0）；新增＝现计数多于旧计数。按基线键字典序输出。
    pub fn diff_report(&self, other: &Baseline) -> (Vec<String>, usize, usize) {
        let mut keys: Vec<&BaselineKey> = Vec::new();
        for k in self.entries.keys() {
            keys.push(k);
        }
        for k in other.entries.keys() {
            keys.push(k);
        }
        keys.sort();
        keys.dedup();
        let mut lines = Vec::new();
        let mut stale = 0usize;
        let mut added = 0usize;
        for k in keys {
            let a = self.entries.get(k).copied().unwrap_or(0);
            let b = other.entries.get(k).copied().unwrap_or(0);
            if a > b {
                stale += (a - b) as usize;
                lines.push(format!(
                    "基线过期：{}\t{}\t{}\t{}\t旧={} 现={}",
                    baseline_escape(&k.0),
                    k.1,
                    baseline_escape(&k.2),
                    baseline_escape(&k.3),
                    a,
                    b
                ));
            } else if b > a {
                added += (b - a) as usize;
                lines.push(format!(
                    "基线新增：{}\t{}\t{}\t{}\t旧={} 现={}",
                    baseline_escape(&k.0),
                    k.1,
                    baseline_escape(&k.2),
                    baseline_escape(&k.3),
                    a,
                    b
                ));
            }
        }
        (lines, stale, added)
    }

    /// 按重数抑制：每个键最多抑制 `entries[key]` 条，多出的（新发现）保留。
    fn suppress(&self, lints: Vec<Lint>, source_path: &Path, src: &str) -> Vec<Lint> {
        let Some(root) = self.path.as_deref().and_then(Path::parent).map(normalize_path) else {
            return lints;
        };
        let abs = normalize_path(source_path);
        let Some(rel) = relative_slash(&root, &abs) else {
            return lints;
        };
        let mut used: BTreeMap<BaselineKey, u32> = BTreeMap::new();
        let mut out = Vec::with_capacity(lints.len());
        for l in lints {
            let key = (
                rel.clone(),
                l.code,
                l.msg.clone(),
                baseline_line_text(src, l.line),
            );
            let allow = self.entries.get(&key).copied().unwrap_or(0);
            let already = used.get(&key).copied().unwrap_or(0);
            if already < allow {
                used.insert(key, already + 1);
                continue;
            }
            out.push(l);
        }
        out
    }
}

/// 生成基线用：`root`（基线输出目录）到 `source` 的相对 `/` 路径；不在根下返回 None。
pub fn baseline_rel_path(root: &Path, source: &Path) -> Option<String> {
    let rabs = normalize_path(root);
    let sabs = normalize_path(source);
    relative_slash(&rabs, &sabs)
}

/// 解析后的项目级 lint 配置。`root` 为顶层配置根目录（文件模式相对它匹配）。
/// 继承展开后，每条 `文件` 规则携带各自声明配置的目录；`root` 仍保留顶层根。
#[derive(Debug, Clone, Default)]
pub struct LintConfig {
    pub source: Option<PathBuf>,
    pub root: Option<PathBuf>,
    global_levels: Vec<GlobalRule>,
    file_rules: Vec<FileRule>,
    baseline: Option<Baseline>,
    /// `契约` 声明解析后的绝对路径列表（`None`＝本配置未声明，含继承后仍无）。
    contracts: Option<Vec<PathBuf>>,
}

/// 剥离 Windows canonicalize 的 `\\?\` 前缀（路径展示/相对计算用）。
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

/// 词法归一化绝对路径（不触碰文件系统；用于不存在的新文档/相对路径兜底）。
fn absolute_clean(p: &Path) -> PathBuf {
    let base = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    let mut out = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::Prefix(pr) => out.push(pr.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// 存在则 canonicalize（跨盘/符号链接/`.` 都归一），否则词法归一。
fn canonical_or_absolute(p: &Path) -> PathBuf {
    match std::fs::canonicalize(p) {
        Ok(c) => strip_verbatim(&c),
        Err(_) => absolute_clean(p),
    }
}

/// 基线匹配用路径归一：整路径存在则 canonicalize；不存在（LSP 未落盘新文档等）
/// 时对最近存在的祖先 canonicalize 后接回剩余词法后缀——使不存在路径与既有基线
/// 根共享同一规范前缀（软链／大小写差异不再导致静默失配）。
fn normalize_path(p: &Path) -> PathBuf {
    let abs = absolute_clean(p);
    let mut cur: &Path = &abs;
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            let mut out = strip_verbatim(&c);
            for name in suffix.iter().rev() {
                out.push(name);
            }
            return out;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) => {
                suffix.push(name.to_os_string());
                cur = parent;
            }
            _ => return abs,
        }
    }
}

fn relative_slash(root: &Path, source_abs: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        // Windows 路径大小写不敏感：逐组件大小写不敏感比较；余段须全为普通名。
        let rc: Vec<Component> = root.components().collect();
        let sc: Vec<Component> = source_abs.components().collect();
        if sc.len() < rc.len() {
            return None;
        }
        for i in 0..rc.len() {
            if !rc[i]
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&sc[i].as_os_str().to_string_lossy())
            {
                return None;
            }
        }
        let mut rel = String::new();
        for (n, comp) in sc[rc.len()..].iter().enumerate() {
            match comp {
                Component::Normal(s) => {
                    if n > 0 {
                        rel.push('/');
                    }
                    rel.push_str(&s.to_string_lossy());
                }
                _ => return None,
            }
        }
        Some(rel)
    }
    #[cfg(not(windows))]
    {
        let rel = source_abs.strip_prefix(root).ok()?;
        Some(rel.to_string_lossy().replace('\\', "/"))
    }
}

/// 配置路径模式匹配：`*` 不跨 `/`，`**` 跨目录（`**/` 可匹配零层目录），
/// `?` 匹配单个非 `/` 字符；`\` 与 `/` 同律。模式与路径都相对配置目录。
pub fn glob_matches(pattern: &str, rel_path: &str) -> bool {
    let g: Vec<char> = pattern.replace('\\', "/").chars().collect();
    let mut s: Vec<char> = rel_path.replace('\\', "/").chars().collect();
    if s.len() >= 2 && s[0] == '.' && s[1] == '/' {
        s.drain(0..2);
    }
    let mut memo: Vec<Vec<Option<bool>>> = vec![vec![None; s.len() + 1]; g.len() + 1];
    fn go(
        g: &[char],
        s: &[char],
        gi: usize,
        si: usize,
        memo: &mut [Vec<Option<bool>>],
    ) -> bool {
        if let Some(v) = memo[gi][si] {
            return v;
        }
        let res = if gi == g.len() {
            si == s.len()
        } else if g[gi] == '*' {
            if gi + 1 < g.len() && g[gi + 1] == '*' {
                let mut next = gi;
                while next < g.len() && g[next] == '*' {
                    next += 1;
                }
                if next < g.len() && g[next] == '/' {
                    let mut found = go(g, s, next + 1, si, memo);
                    if !found {
                        for k in si..s.len() {
                            if s[k] == '/' && go(g, s, next + 1, k + 1, memo) {
                                found = true;
                                break;
                            }
                        }
                    }
                    found
                } else {
                    let mut found = false;
                    for k in si..=s.len() {
                        if go(g, s, next, k, memo) {
                            found = true;
                            break;
                        }
                    }
                    found
                }
            } else {
                let mut found = false;
                let mut k = si;
                loop {
                    if go(g, s, gi + 1, k, memo) {
                        found = true;
                        break;
                    }
                    if k >= s.len() || s[k] == '/' {
                        break;
                    }
                    k += 1;
                }
                found
            }
        } else if g[gi] == '?' {
            si < s.len() && s[si] != '/' && go(g, s, gi + 1, si + 1, memo)
        } else {
            si < s.len() && s[si] == g[gi] && go(g, s, gi + 1, si + 1, memo)
        };
        memo[gi][si] = Some(res);
        res
    }
    go(&g, &s, 0, 0, &mut memo)
}

fn split_head(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(i) => (&line[..i], line[i..].trim()),
        None => (line, ""),
    }
}

/// 输入法镜像（D003 同则——白名单逐项，只在解析入口做一次）：全角冒号 `：`
/// （U+FF1A，UTF-8 三字节）归一为半角 `:`，此后解析器只认 ASCII 冒号——解析器里
/// 不再存在「两种宽度的分隔符」，按字节下标切片的缺陷从结构上消失
/// （曾 `find([':', '：'])` 得字节下标后 `+ 1` 切片，全角即切在字符中间）。
fn mirror_colon(line: &str) -> std::borrow::Cow<'_, str> {
    if line.contains('：') {
        std::borrow::Cow::Owned(line.replace('：', ":"))
    } else {
        std::borrow::Cow::Borrowed(line)
    }
}

/// 级别词识别（中英双语、ASCII 大小写不敏感）；`ignore` 保留为 `关` 的兼容别名。
fn parse_level_word(word: &str) -> Option<LintLevel> {
    match word {
        "关" => return Some(LintLevel::Off),
        "警" => return Some(LintLevel::Warn),
        "错" => return Some(LintLevel::Error),
        _ => {}
    }
    match word.to_ascii_lowercase().as_str() {
        "ignore" | "off" => Some(LintLevel::Off),
        "warn" => Some(LintLevel::Warn),
        "error" => Some(LintLevel::Error),
        _ => None,
    }
}

fn parse_code_list(s: &str, label: &str, line_no: usize) -> Result<Vec<&'static str>, String> {
    let mut out: Vec<&'static str> = Vec::new();
    for tok in s.split(|c: char| c.is_whitespace() || c == ',' || c == '，') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if matches!(lower.as_str(), "all" | "*" | "全部" | "全") {
            for c in LINT_CODES {
                if !out.contains(c) {
                    out.push(*c);
                }
            }
            continue;
        }
        match LINT_CODES.iter().find(|c| **c == lower.as_str()) {
            Some(c) => {
                if !out.contains(c) {
                    out.push(*c);
                }
            }
            None => {
                return Err(format!(
                    "lint 配置错误：{}:{}: 未知诊断码「{}」",
                    label, line_no, tok
                ));
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "lint 配置错误：{}:{}: 缺少诊断码",
            label, line_no
        ));
    }
    Ok(out)
}

/// 解析配置文本为有序项；`label` 只用于报错定位（通常为配置路径）。
fn parse_items(src: &str, label: &str) -> Result<Vec<ParsedItem>, String> {
    let mut items = Vec::new();
    let mut baseline_seen = false;
    // 文件头 BOM 剥一个（D030 同规：剥离只认文件头，中段 BOM 照旧是未知指令）。
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        let line = mirror_colon(line);
        if line.is_empty() {
            continue;
        }
        let (head, rest) = split_head(&line);
        let head_l = head.to_ascii_lowercase();
        if head == "基线" || head_l == "baseline" {
            if rest.is_empty() {
                return Err(format!(
                    "lint 配置错误：{}:{}: 基线缺少路径",
                    label, line_no
                ));
            }
            if baseline_seen {
                return Err(format!(
                    "lint 配置错误：{}:{}: 基线只能指定一次",
                    label, line_no
                ));
            }
            baseline_seen = true;
            items.push(ParsedItem::Baseline {
                path: rest.to_string(),
                line_no,
            });
        } else if head == "契约" || head_l == "contract" || head_l == "contracts" {
            let paths: Vec<String> = rest
                .split(|c: char| c.is_whitespace() || c == ',' || c == '，' || c == '、')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.replace('\\', "/"))
                .collect();
            if paths.is_empty() {
                return Err(format!(
                    "lint 配置错误：{}:{}: 契约缺少路径",
                    label, line_no
                ));
            }
            items.push(ParsedItem::Contracts { paths, line_no });
        } else if head == "继承" || head_l == "extend" {
            if rest.is_empty() {
                return Err(format!(
                    "lint 配置错误：{}:{}: 继承缺少路径",
                    label, line_no
                ));
            }
            items.push(ParsedItem::Extend {
                path: rest.to_string(),
                line_no,
            });
        } else if let Some(level) = parse_level_word(head) {
            let codes = parse_code_list(rest, label, line_no)?;
            items.push(ParsedItem::Global(GlobalRule { level, codes }));
        } else if head == "文件" || head_l == "file" {
            let Some(colon) = rest.find(':') else {
                return Err(format!(
                    "lint 配置错误：{}:{}: 文件规则缺少冒号",
                    label, line_no
                ));
            };
            let pat = rest[..colon].trim();
            if pat.is_empty() {
                return Err(format!(
                    "lint 配置错误：{}:{}: 缺少文件模式",
                    label, line_no
                ));
            }
            if pat.chars().any(char::is_whitespace) {
                return Err(format!(
                    "lint 配置错误：{}:{}: 文件模式不得含空白",
                    label, line_no
                ));
            }
            let mut tail = rest[colon + 1..].trim();
            let (tw, trest) = split_head(tail);
            let level = match parse_level_word(tw) {
                Some(lv) => {
                    tail = trest;
                    lv
                }
                // 兼容之十四语法：冒号后省略级别词默认「关」。
                None => LintLevel::Off,
            };
            let codes = parse_code_list(tail, label, line_no)?;
            items.push(ParsedItem::File {
                glob: pat.replace('\\', "/"),
                level,
                codes,
            });
        } else {
            return Err(format!(
                "lint 配置错误：{}:{}: 未知指令「{}」（支持 关/警/错、ignore/off/warn/error、文件/file、继承/extend、基线/baseline、契约/contract）",
                label, line_no, head
            ));
        }
    }
    Ok(items)
}

impl LintConfig {
    pub fn empty() -> Self {
        Self::default()
    }

    /// 解析纯文本配置（不访问文件系统）；含 `继承` 时显式报错——继承路径需要从
    /// 实际配置文件加载（走 `load_file`／`load_explicit`／`discover`）。
    pub fn parse(src: &str, label: &str) -> Result<Self, String> {
        let mut cfg = LintConfig::default();
        for item in parse_items(src, label)? {
            match item {
                ParsedItem::Global(r) => cfg.global_levels.push(r),
                ParsedItem::File { glob, level, codes } => cfg.file_rules.push(FileRule {
                    glob,
                    level,
                    codes,
                    root: None,
                }),
                ParsedItem::Extend { line_no, .. } => {
                    return Err(format!(
                        "lint 配置错误：{}:{}: 继承须从配置文件加载（纯文本解析无目录基准）",
                        label, line_no
                    ));
                }
                ParsedItem::Baseline { line_no, .. } => {
                    return Err(format!(
                        "lint 配置错误：{}:{}: 基线须从配置文件加载（纯文本解析无目录基准）",
                        label, line_no
                    ));
                }
                ParsedItem::Contracts { line_no, .. } => {
                    return Err(format!(
                        "lint 配置错误：{}:{}: 契约须从配置文件加载（纯文本解析无目录基准）",
                        label, line_no
                    ));
                }
            }
        }
        Ok(cfg)
    }

    /// 读取并解析一份配置文件（顶层 `文件` 模式相对配置所在目录；支持多级 `继承`）。
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let mut stack = Vec::new();
        Self::load_file_inner(path, None, &mut stack, false)
    }

    /// 生成基线用：加载配置但跳过基线文件读取（全量重写快照时旧基线不作为配置输入）。
    pub fn load_file_without_baseline(path: &Path) -> Result<Self, String> {
        let mut stack = Vec::new();
        Self::load_file_inner(path, None, &mut stack, true)
    }

    /// CLI `--配置`：显式加载配置文件，跳过最近配置发现。顶层配置的文件模式相对
    /// 当前工作目录解析（取经 Ruff：显式指定配置时以 cwd 为项目根）；继承来的基规则
    /// 仍相对声明它的基配置文件所在目录。
    pub fn load_explicit(path: &Path) -> Result<Self, String> {
        let cwd = std::env::current_dir()
            .map(|d| absolute_clean(&d))
            .unwrap_or_else(|_| PathBuf::from("."));
        let mut stack = Vec::new();
        Self::load_file_inner(path, Some(cwd.as_path()), &mut stack, false)
    }

    /// 生成／核对基线用：显式配置且跳过旧基线读取（顶层文件模式仍相对 cwd）。
    pub fn load_explicit_without_baseline(path: &Path) -> Result<Self, String> {
        let cwd = std::env::current_dir()
            .map(|d| absolute_clean(&d))
            .unwrap_or_else(|_| PathBuf::from("."));
        let mut stack = Vec::new();
        Self::load_file_inner(path, Some(cwd.as_path()), &mut stack, true)
    }

    fn load_file_inner(
        path: &Path,
        top_rule_root: Option<&Path>,
        stack: &mut Vec<PathBuf>,
        skip_baseline: bool,
    ) -> Result<Self, String> {
        let abs = canonical_or_absolute(path);
        stack.push(abs.clone());
        let result = Self::load_file_body(path, &abs, top_rule_root, stack, skip_baseline);
        stack.pop();
        result
    }

    fn load_file_body(
        path: &Path,
        abs: &Path,
        top_rule_root: Option<&Path>,
        stack: &mut Vec<PathBuf>,
        skip_baseline: bool,
    ) -> Result<Self, String> {
        let label = path.to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(path).map_err(|e| {
            let why = match e.kind() {
                std::io::ErrorKind::NotFound => "文件不存在",
                std::io::ErrorKind::PermissionDenied => "权限不足",
                _ => "无法读取",
            };
            format!("lint 配置读取失败：{}（{}）", label, why)
        })?;
        let items = parse_items(&src, &label)?;
        let config_dir = abs
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let rule_root = top_rule_root
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| config_dir.clone());
        let own_baseline = if skip_baseline {
            None
        } else if let Some((rel, line_no)) = items.iter().find_map(|it| match it {
            ParsedItem::Baseline { path, line_no } => Some((path.clone(), *line_no)),
            _ => None,
        }) {
            let target = if Path::new(&rel).is_absolute() {
                PathBuf::from(&rel)
            } else {
                config_dir.join(&rel)
            };
            let target_abs = canonical_or_absolute(&target);
            let target_label = target.to_string_lossy().replace('\\', "/");
            let bsrc = std::fs::read_to_string(&target_abs).map_err(|_| {
                format!(
                    "lint 配置错误：{}:{}: 基线无法读取：{}",
                    label, line_no, target_label
                )
            })?;
            let mut b = Baseline::parse(&bsrc, &target_label)
                .map_err(|m| format!("lint 配置错误：{}:{}: {}", label, line_no, m))?;
            b.path = Some(target_abs);
            Some(b)
        } else {
            None
        };
        let mut own_contracts: Vec<PathBuf> = Vec::new();
        for it in &items {
            if let ParsedItem::Contracts { paths, .. } = it {
                for rel in paths {
                    let p = Path::new(rel);
                    let target = if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        config_dir.join(p)
                    };
                    own_contracts.push(absolute_clean(&target));
                }
            }
        }
        let own_contracts = if own_contracts.is_empty() {
            None
        } else {
            Some(own_contracts)
        };
        let mut cfg = LintConfig {
            source: Some(abs.to_path_buf()),
            root: Some(rule_root.clone()),
            global_levels: Vec::new(),
            file_rules: Vec::new(),
            baseline: None,
            contracts: None,
        };
        let mut inherited_baseline: Option<Baseline> = None;
        let mut inherited_contracts: Option<Vec<PathBuf>> = None;
        for item in items {
            match item {
                ParsedItem::Global(r) => cfg.global_levels.push(r),
                ParsedItem::File { glob, level, codes } => cfg.file_rules.push(FileRule {
                    glob,
                    level,
                    codes,
                    root: Some(rule_root.clone()),
                }),
                ParsedItem::Baseline { .. } | ParsedItem::Contracts { .. } => {}
                ParsedItem::Extend { path: rel, line_no } => {
                    let target = if Path::new(&rel).is_absolute() {
                        PathBuf::from(&rel)
                    } else {
                        config_dir.join(&rel)
                    };
                    let target_abs = canonical_or_absolute(&target);
                    if let Some(pos) = stack.iter().position(|p| p == &target_abs) {
                        let mut chain: Vec<String> = stack[pos..]
                            .iter()
                            .map(|p| p.to_string_lossy().replace('\\', "/"))
                            .collect();
                        chain.push(target_abs.to_string_lossy().replace('\\', "/"));
                        return Err(format!(
                            "lint 配置错误：{}:{}: 继承成环：{}",
                            label,
                            line_no,
                            chain.join(" -> ")
                        ));
                    }
                    if stack.len() >= MAX_EXTEND_DEPTH {
                        return Err(format!(
                            "lint 配置错误：{}:{}: 继承层数超过上限 {}",
                            label, line_no, MAX_EXTEND_DEPTH
                        ));
                    }
                    let target_label = target.to_string_lossy().replace('\\', "/");
                    let base = match Self::load_file_inner(&target, None, stack, skip_baseline) {
                        Ok(c) => c,
                        Err(m) if m.starts_with("lint 配置读取失败") => {
                            return Err(format!(
                                "lint 配置错误：{}:{}: 继承配置无法读取：{}",
                                label, line_no, target_label
                            ));
                        }
                        Err(m) => return Err(m),
                    };
                    let LintConfig {
                        global_levels,
                        file_rules,
                        baseline,
                        contracts,
                        ..
                    } = base;
                    cfg.global_levels.extend(global_levels);
                    cfg.file_rules.extend(file_rules);
                    if baseline.is_some() {
                        inherited_baseline = baseline;
                    }
                    if contracts.is_some() {
                        inherited_contracts = contracts;
                    }
                }
            }
        }
        cfg.baseline = own_baseline.or(inherited_baseline);
        cfg.contracts = own_contracts.or(inherited_contracts);
        Ok(cfg)
    }

    /// 从 `source_path` 所在目录向上找最近一份 `.tansnowlint`（不隐式合并父配置；
    /// 显式 `继承` 仍由该配置自行声明）。
    /// 找到但语法/码表无效时返回 `Err`；没有配置返回 `Ok(None)`。
    pub fn discover(source_path: &Path) -> Result<Option<Self>, String> {
        let abs = canonical_or_absolute(source_path);
        let mut cur = abs.parent();
        while let Some(dir) = cur {
            let cand = dir.join(CONFIG_FILE_NAME);
            if cand.is_file() {
                return Self::load_file(&cand).map(Some);
            }
            cur = dir.parent();
        }
        Ok(None)
    }

    /// 为某个源文件加载生效配置；无配置返回空配置。
    pub fn load_for_source(source_path: &Path) -> Result<Self, String> {
        Ok(Self::discover(source_path)?.unwrap_or_default())
    }

    /// 生成基线用：等价 `discover` 但不读取基线文件（旧基线不阻塞全量重写）。
    pub fn discover_without_baseline(source_path: &Path) -> Result<Option<Self>, String> {
        let abs = canonical_or_absolute(source_path);
        let mut cur = abs.parent();
        while let Some(dir) = cur {
            let cand = dir.join(CONFIG_FILE_NAME);
            if cand.is_file() {
                let mut stack = Vec::new();
                return Self::load_file_inner(&cand, None, &mut stack, true).map(Some);
            }
            cur = dir.parent();
        }
        Ok(None)
    }

    /// 为某个源文件加载跳过基线的配置；无配置返回空配置。
    pub fn load_for_source_without_baseline(source_path: &Path) -> Result<Self, String> {
        Ok(Self::discover_without_baseline(source_path)?.unwrap_or_default())
    }

    fn global_level_for(&self, code: &str) -> LintLevel {
        let mut level = LintLevel::Warn;
        for r in &self.global_levels {
            if r.codes.contains(&code) {
                level = r.level;
            }
        }
        level
    }

    /// 计算 `code` 在相对路径 `rel_path` 下的最终级别（纯相对查询，不触磁盘；
    /// 所有 `文件` 规则都拿该相对路径匹配，用于单测与内存配置）。
    /// 默认 `警` → 全局规则按序覆盖 → 匹配的文件规则按序覆盖（同码后写胜）。
    pub fn level_of(&self, code: &str, rel_path: Option<&str>) -> LintLevel {
        let mut level = self.global_level_for(code);
        if let Some(rel) = rel_path {
            let norm = rel.replace('\\', "/");
            for r in &self.file_rules {
                if r.codes.contains(&code) && glob_matches(&r.glob, &norm) {
                    level = r.level;
                }
            }
        }
        level
    }

    /// 计算 `code` 对某个实际源文件路径的最终级别；每条 `文件` 规则按它自己声明时
    /// 的配置目录求相对路径（继承来的基规则不因子配置换根而错配）。
    pub fn level_for(&self, code: &str, source_path: &Path) -> LintLevel {
        let mut level = self.global_level_for(code);
        if self.file_rules.is_empty() {
            return level;
        }
        let abs = canonical_or_absolute(source_path);
        for r in &self.file_rules {
            if !r.codes.contains(&code) {
                continue;
            }
            let Some(root) = r.root.as_deref() else {
                continue;
            };
            if let Some(rel) = relative_slash(root, &abs) {
                if glob_matches(&r.glob, &rel) {
                    level = r.level;
                }
            }
        }
        level
    }

    /// 兼容之十四查询：是否最终级别为 `关`（纯相对查询，语义同 `level_of`）。
    pub fn is_ignored(&self, code: &str, rel_path: Option<&str>) -> bool {
        self.level_of(code, rel_path) == LintLevel::Off
    }

    /// 过滤一组静态 lint（保留顺序；只滤 `Off`，保留 `Warn`/`Error` 供出口与分级消费）。
    pub fn filter_lints(&self, lints: Vec<Lint>, source_path: &Path) -> Vec<Lint> {
        if self.global_levels.is_empty() && self.file_rules.is_empty() {
            return lints;
        }
        lints
            .into_iter()
            .filter(|l| self.level_for(l.code, source_path) != LintLevel::Off)
            .collect()
    }

    /// CLI `--check`／`--修复` 与 LSP 共用单源：先按级别过滤，再按基线抑制既有诊断
    /// （基线用 `src` 的行文本参与签名；同键按重数、新发现保留）。
    pub fn filter_lints_in_src(
        &self,
        lints: Vec<Lint>,
        source_path: &Path,
        src: &str,
    ) -> Vec<Lint> {
        let lints = self.filter_lints(lints, source_path);
        match &self.baseline {
            Some(b) => b.suppress(lints, source_path, src),
            None => lints,
        }
    }

    /// 当前配置加载到的基线（供测试与工具查询）。
    /// `契约` 指令解析后的路径列表（`None`＝未声明契约；空切片不会出现）。
    pub fn contract_paths(&self) -> Option<&[PathBuf]> {
        self.contracts.as_deref()
    }

    pub fn baseline(&self) -> Option<&Baseline> {
        self.baseline.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lint::{Lint, LINT_CODES};

    fn mk(code: &'static str, msg: &str) -> Lint {
        Lint {
            line: 1,
            col: None,
            end_line: None,
            end_col: None,
            code,
            msg: msg.to_string(),
            notes: vec![],
            suggestion: None,
        }
    }

    #[test]
    fn parse_bilingual_directives_and_filter() {
        let cfg = LintConfig::parse(
            "# 注释\n关 unused-param\nignore self-assignment, float-equality\n文件 旧/*.tsnow: 关 unused-binding\nfile 英/*.tsnow: ignore unused-binding\n",
            "测试",
        )
        .unwrap();
        assert!(cfg.is_ignored("unused-param", None));
        assert!(cfg.is_ignored("self-assignment", None));
        assert!(cfg.is_ignored("float-equality", None));
        assert!(!cfg.is_ignored("unused-binding", None));
        assert!(!cfg.is_ignored("unused-binding", Some("新/a.tsnow")));
        assert!(cfg.is_ignored("unused-binding", Some("旧/a.tsnow")));
        assert!(cfg.is_ignored("unused-binding", Some("英/a.tsnow")));
        assert!(!cfg.is_ignored("unused-binding", Some("旧/子/a.tsnow")));

        let gen = LintConfig::parse("文件 生成/**/*.tsnow: 关 全部\n", "测试").unwrap();
        for c in LINT_CODES {
            assert!(gen.is_ignored(c, Some("生成/子/a.tsnow")), "生成目录应全关：{c}");
            assert!(!gen.is_ignored(c, Some("生成子/a.tsnow")), "不得误匹配目录名：{c}");
        }
        let all = LintConfig::parse("file *: ignore all\n", "测试").unwrap();
        for c in LINT_CODES {
            assert!(all.is_ignored(c, Some("a.tsnow")));
            assert!(!all.is_ignored(c, Some("子/a.tsnow")));
        }

        let lints = vec![
            mk("unused-param", "参数未用"),
            mk("unused-binding", "绑定未用"),
        ];
        let kept = cfg.filter_lints(lints, Path::new("虚构/文件.tsnow"));
        assert_eq!(kept.len(), 1, "全局忽略应滤掉 unused-param");
        assert_eq!(kept[0].code, "unused-binding");
    }

    #[test]
    fn severity_levels_and_overrides_last_wins() {
        let cfg = LintConfig::parse(
            "错 unused-param unused-binding\n文件 旧/*.tsnow: 错 unused-binding\n文件 旧/子/*.tsnow: 警 unused-param\n文件 旧/子/*.tsnow: 关 unused-binding\n",
            "测试",
        )
        .unwrap();
        assert_eq!(cfg.level_of("unused-param", Some("新/a.tsnow")), LintLevel::Error);
        assert_eq!(cfg.level_of("unused-param", Some("旧/子/a.tsnow")), LintLevel::Warn);
        assert_eq!(cfg.level_of("unused-binding", Some("旧/a.tsnow")), LintLevel::Error);
        assert_eq!(cfg.level_of("unused-binding", Some("旧/子/a.tsnow")), LintLevel::Off);
        assert_eq!(cfg.level_of("self-assignment", None), LintLevel::Warn);

        // 全局关掉后，文件规则重新启用（Odin `#+vet !...`／ArkTS overrides 同向）。
        let re = LintConfig::parse(
            "关 unused-param\n文件 重要/*.tsnow: 错 unused-param\n文件 旧/*.tsnow: warn unused-param\n",
            "测试",
        )
        .unwrap();
        assert_eq!(re.level_of("unused-param", Some("普通/a.tsnow")), LintLevel::Off);
        assert_eq!(re.level_of("unused-param", Some("重要/a.tsnow")), LintLevel::Error);
        assert_eq!(re.level_of("unused-param", Some("旧/a.tsnow")), LintLevel::Warn);

        // 全局同码后写胜 + 级别词大小写/中英；`全部` 可配任意级别。
        let order = LintConfig::parse("关 unused-param\n错 unused-param\nerror Self-Assignment\n警 全部\n", "测试").unwrap();
        assert_eq!(order.level_of("unused-param", None), LintLevel::Warn);
        assert_eq!(order.level_of("self-assignment", None), LintLevel::Warn);
        assert_eq!(order.level_of("unused-binding", None), LintLevel::Warn);
        let all_err = LintConfig::parse("错 全部\n", "测试").unwrap();
        for c in LINT_CODES {
            assert_eq!(all_err.level_of(c, None), LintLevel::Error, "全错：{c}");
        }
        let all_warn = LintConfig::parse("关 全部\n文件 放开/*.tsnow: 警 全部\n", "测试").unwrap();
        for c in LINT_CODES {
            assert_eq!(all_warn.level_of(c, Some("禁/a.tsnow")), LintLevel::Off);
            assert_eq!(all_warn.level_of(c, Some("放开/a.tsnow")), LintLevel::Warn);
        }

        // 省略级别词的旧语法仍默认关。
        let legacy = LintConfig::parse("文件 旧/*.tsnow: unused-binding\n", "测试").unwrap();
        assert_eq!(legacy.level_of("unused-binding", Some("旧/a.tsnow")), LintLevel::Off);
        assert_eq!(legacy.level_of("unused-binding", Some("新/a.tsnow")), LintLevel::Warn);

        // filter_lints 只滤 Off，保留 Error/Warn；级别查询走实际路径时 root=None 仅全局。
        let lints = vec![
            mk("unused-param", "参数未用"),
            mk("unused-binding", "绑定未用"),
            mk("self-assignment", "自赋值"),
        ];
        let kept = re.filter_lints(lints.clone(), Path::new("虚构/a.tsnow"));
        assert_eq!(kept.len(), 2, "Off 项被滤，Warn/Error 保留");
        assert_eq!(re.level_for("unused-param", Path::new("a.tsnow")), LintLevel::Off);
        assert_eq!(order.level_for("unused-param", Path::new("a.tsnow")), LintLevel::Warn);
    }

    #[test]
    fn parse_errors_fail_loud_and_line_numbers() {
        let e = LintConfig::parse("关 unused-param\n关 nope\n", "测试").unwrap_err();
        assert!(e.contains("测试:2") && e.contains("未知诊断码「nope」"), "{e}");

        let e = LintConfig::parse("文件 旧/*.tsnow 关 unused-param\n", "测试").unwrap_err();
        assert!(e.contains("测试:1") && e.contains("缺少冒号"), "{e}");

        let e = LintConfig::parse("文件 旧/*.tsnow: 关\n", "测试").unwrap_err();
        assert!(e.contains("缺少诊断码"), "{e}");

        let e = LintConfig::parse("文件 旧/*.tsnow: 错\n", "测试").unwrap_err();
        assert!(e.contains("缺少诊断码"), "{e}");

        let e = LintConfig::parse("文件 : 错 unused-param\n", "测试").unwrap_err();
        assert!(e.contains("缺少文件模式"), "{e}");

        let e = LintConfig::parse("文件 旧/a b.tsnow: 关 unused-param\n", "测试").unwrap_err();
        assert!(e.contains("不得含空白"), "{e}");

        let e = LintConfig::parse("规则 foo\n", "测试").unwrap_err();
        assert!(e.contains("未知指令「规则」"), "{e}");
    }

    #[test]
    fn glob_matches_semantics() {
        assert!(glob_matches("*.tsnow", "a.tsnow"));
        assert!(!glob_matches("*.tsnow", "旧/a.tsnow"));
        assert!(glob_matches("旧/*.tsnow", "旧/a.tsnow"));
        assert!(!glob_matches("旧/*.tsnow", "旧/子/a.tsnow"));
        assert!(glob_matches("旧/**/*.tsnow", "旧/a.tsnow"));
        assert!(glob_matches("旧/**/*.tsnow", "旧/子/a.tsnow"));
        assert!(glob_matches("旧/**/*.tsnow", "旧/子/孙/a.tsnow"));
        assert!(glob_matches("**/*.tsnow", "a.tsnow"));
        assert!(glob_matches("**/*.tsnow", "旧/子/a.tsnow"));
        assert!(glob_matches("旧/?.tsnow", "旧/a.tsnow"));
        assert!(!glob_matches("旧/?.tsnow", "旧/ab.tsnow"));
        assert!(glob_matches("旧/?.tsnow", "旧\\a.tsnow"));
        assert!(glob_matches("旧/*.tsnow", "./旧/a.tsnow"));
    }

    /// 审查修复（2026-12-19 之一）：文件规则的冒号可用全角（手册 §3.4 承诺 `:`／`：` 皆可——
    /// 中文标点模式下冒号键产出的就是全角）；文件头 UTF-8 BOM 剥一个（D030 同规）。
    #[test]
    fn fullwidth_colon_and_bom_are_normalized() {
        // 全角冒号：带级别词／省略级别词／英文指令／全角空格／行尾注释——与半角同判。
        let cfg = LintConfig::parse(
            "错 unused-binding\n文件 旧/*.tsnow：关 unused-binding\nfile 英/*.tsnow：error unused-param\n文件 兼/*.tsnow：unused-binding\n文件　宽/*.tsnow　：　警　unused-binding，unused-param　# 行尾注释\n",
            "测试",
        )
        .unwrap();
        assert_eq!(cfg.level_of("unused-binding", Some("旧/a.tsnow")), LintLevel::Off);
        assert_eq!(cfg.level_of("unused-param", Some("英/a.tsnow")), LintLevel::Error);
        assert_eq!(cfg.level_of("unused-binding", Some("兼/a.tsnow")), LintLevel::Off);
        assert_eq!(cfg.level_of("unused-binding", Some("宽/a.tsnow")), LintLevel::Warn);
        assert_eq!(cfg.level_of("unused-param", Some("宽/a.tsnow")), LintLevel::Warn);
        assert_eq!(cfg.level_of("unused-binding", Some("新/a.tsnow")), LintLevel::Error);
        assert_eq!(cfg.level_of("unused-param", Some("新/a.tsnow")), LintLevel::Warn);

        // 文件头 BOM（U+FEFF 以转义书写——跟踪文本不得含真实码点）与 CRLF 行尾同收。
        let bom = LintConfig::parse("\u{feff}错 unused-binding\r\n", "测试").unwrap();
        assert_eq!(bom.level_of("unused-binding", None), LintLevel::Error);
        let bom_fw = LintConfig::parse("\u{feff}文件 旧/*.tsnow：关 unused-binding\n", "测试").unwrap();
        assert_eq!(bom_fw.level_of("unused-binding", Some("旧/a.tsnow")), LintLevel::Off);
        // 只剥文件头一个：中段 BOM 仍按未知指令显式报错（不静默吞掉）。
        let e = LintConfig::parse("关 unused-param\n\u{feff}错 unused-binding\n", "测试").unwrap_err();
        assert!(e.contains("测试:2") && e.contains("未知指令"), "{e}");

        // 经文件读取（CLI／LSP 入口同走 load_file）同样成立。
        let dir = std::env::temp_dir().join(format!("tansnow-lintcfg-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes: Vec<u8> = "\u{feff}".as_bytes().to_vec();
        bytes.extend_from_slice("文件 *.tsnow：关 unused-binding\n".as_bytes());
        std::fs::write(dir.join(".tansnowlint"), bytes).unwrap();
        let src = dir.join("a.tsnow");
        std::fs::write(&src, "文本：1\n").unwrap();
        let found = LintConfig::discover(&src).unwrap().expect("应发现配置");
        assert_eq!(found.level_for("unused-binding", &src), LintLevel::Off);
        assert_eq!(found.level_for("unused-param", &src), LintLevel::Warn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 项目自体调研批（2026-12-20）：`继承`／`extend` 多级/多继承按行序展开、后写胜；
    /// 每条 `文件` 规则保留声明它的配置目录（基规则不因子配置换根而错配）。
    #[test]
    fn extend_merges_in_order_and_keeps_declaring_roots() {
        let dir = std::env::temp_dir().join(format!("tansnow-lintcfg-extend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let project = dir.join("project");
        let shared = dir.join("shared");
        std::fs::create_dir_all(project.join("pre")).unwrap();
        std::fs::create_dir_all(project.join("post")).unwrap();
        std::fs::create_dir_all(project.join("sub")).unwrap();
        std::fs::create_dir_all(shared.join("sub")).unwrap();

        std::fs::write(
            shared.join("shared.tansnowlint"),
            "关 unused-param\n错 float-equality\n文件 sub/*.tsnow: 错 unused-binding\n",
        )
        .unwrap();
        std::fs::write(
            project.join("extra.tansnowlint"),
            "错 unused-param\n文件 pre/*.tsnow: 警 unused-binding\n文件 post/*.tsnow: 关 unused-binding\n",
        )
        .unwrap();
        let top = project.join(".tansnowlint");
        std::fs::write(
            &top,
            "关 float-equality\n文件 pre/*.tsnow: 关 unused-binding\n继承 ../shared/shared.tansnowlint\n继承 extra.tansnowlint\n文件 post/*.tsnow: 错 unused-binding\n",
        )
        .unwrap();

        let cfg = LintConfig::load_file(&top).unwrap();
        // 全局层：继承行原位展开；基配置覆盖它之前的行，后续行再覆盖基配置。
        assert_eq!(cfg.level_of("float-equality", None), LintLevel::Error);
        assert_eq!(cfg.level_of("unused-param", None), LintLevel::Error);
        assert_eq!(cfg.level_of("self-assignment", None), LintLevel::Warn);
        // 同根文件规则按行序后写胜：pre＝extra 警覆盖顶层前置的关；post＝顶层后置错覆盖 extra 关。
        let pre = project.join("pre/a.tsnow");
        let post = project.join("post/a.tsnow");
        assert_eq!(cfg.level_for("unused-binding", &pre), LintLevel::Warn);
        assert_eq!(cfg.level_for("unused-binding", &post), LintLevel::Error);
        // 跨目录基规则的 `文件 sub/*.tsnow` 相对 shared 目录：只击中 shared/sub，不击中 project/sub。
        let shared_sub = shared.join("sub/a.tsnow");
        let project_sub = project.join("sub/a.tsnow");
        assert_eq!(cfg.level_for("unused-binding", &shared_sub), LintLevel::Error);
        assert_eq!(cfg.level_for("unused-binding", &project_sub), LintLevel::Warn);

        // 经 discover 同源生效。
        let found = LintConfig::discover(&pre).unwrap().expect("应发现工程配置");
        assert_eq!(found.level_for("unused-binding", &pre), LintLevel::Warn);
        assert_eq!(found.level_for("float-equality", &pre), LintLevel::Error);

        // 纯文本 parse 无目录基准：遇继承显式失败，不静默忽略。
        let e = LintConfig::parse("继承 x.tansnowlint\n", "测试").unwrap_err();
        assert!(e.contains("测试:1") && e.contains("须从配置文件加载"), "{e}");

        // 显式顶层覆盖根：顶层文件模式按给定根解析，继承来的基规则仍用基文件目录。
        let mut stack = Vec::new();
        let explicit =
            LintConfig::load_file_inner(&top, Some(project.as_path()), &mut stack, false).unwrap();
        assert_eq!(explicit.level_for("unused-binding", &pre), LintLevel::Warn);
        assert_eq!(explicit.level_for("unused-binding", &shared_sub), LintLevel::Error);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 项目自体调研批：继承缺文件、空路径、成环、层数上限全部显式报错（带路径:行号）。
    #[test]
    fn extend_errors_are_explicit() {
        let dir = std::env::temp_dir().join(format!("tansnow-lintcfg-errors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        // 成环 A → B → A。
        let cfg_a = a.join(".tansnowlint");
        let cfg_b = b.join(".tansnowlint");
        std::fs::write(&cfg_a, "继承 ../b/.tansnowlint\n").unwrap();
        std::fs::write(&cfg_b, "extend ../a/.tansnowlint\n").unwrap();
        let e = LintConfig::load_file(&cfg_a).unwrap_err();
        assert!(e.starts_with("lint 配置错误：") && e.contains(":1:") && e.contains("继承成环"), "{e}");

        // 自指成环。
        let self_cfg = dir.join("self.tansnowlint");
        std::fs::write(&self_cfg, "继承 self.tansnowlint\n").unwrap();
        let e = LintConfig::load_file(&self_cfg).unwrap_err();
        assert!(e.contains("继承成环"), "{e}");

        // 缺文件：定位到声明配置的行；空路径显式报错。
        let missing = dir.join("missing.tansnowlint");
        std::fs::write(&missing, "# 注释\n继承 不存在.tansnowlint\n").unwrap();
        let e = LintConfig::load_file(&missing).unwrap_err();
        assert!(e.contains(":2:") && e.contains("继承配置无法读取"), "{e}");
        let empty = dir.join("empty.tansnowlint");
        std::fs::write(&empty, "继承   \n").unwrap();
        let e = LintConfig::load_file(&empty).unwrap_err();
        assert!(e.contains(":1:") && e.contains("继承缺少路径"), "{e}");

        // 33 层链：第 32 层配置再继承即触上限。
        let chain_dir = dir.join("chain");
        std::fs::create_dir_all(&chain_dir).unwrap();
        for i in 0..=32 {
            let p = chain_dir.join(format!("c{i}.tansnowlint"));
            if i < 32 {
                std::fs::write(&p, format!("extend c{}.tansnowlint\n", i + 1)).unwrap();
            } else {
                std::fs::write(&p, "关 unused-param\n").unwrap();
            }
        }
        let e = LintConfig::load_file(&chain_dir.join("c0.tansnowlint")).unwrap_err();
        assert!(e.contains("继承层数超过上限 32"), "{e}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 基线（2026-12-21 lint baseline 批）：存储格式转义与确定性排序、行移动不失效、
    /// 行改写/改名即重报、同键按重数抑制、坏格式严格拒收。
    #[test]
    fn baseline_format_roundtrip_multiset_and_line_identity() {
        let dir = std::env::temp_dir().join(format!("tansnow-baseline-fmt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let src_path = dir.join("src/a.tsnow");
        let src = "函数 甲() {\n  名 孤 = 1\n  名 孤 = 1\n}\n";
        std::fs::write(&src_path, src).unwrap();
        let l = |line: usize, msg: &str| Lint {
            line,
            col: Some(3),
            end_line: None,
            end_col: None,
            code: crate::lint::UNUSED_BINDING,
            msg: msg.to_string(),
            notes: vec![],
            suggestion: None,
        };
        // 两行完全相同 → 同键重数 2；另有一条带转义字符的消息。
        let mut b = Baseline::new(dir.join("base.tsv"));
        b.record_file(
            "src/a.tsnow",
            src,
            &[
                l(2, "未使用的局部变量「孤」"),
                l(3, "未使用的局部变量「孤」"),
                l(1, "含\t制表\n换行\\斜杠"),
            ],
        );
        assert_eq!(b.len_rows(), 3);
        let text = b.render();
        assert!(text.starts_with("# 昙雪 lint baseline v1\n# format=1\n# entries=3\n"), "{text}");
        // 转义行不出现裸制表／换行（四列以外无控制符）。
        assert!(text.contains("含\\t制表\\n换行\\\\斜杠"), "{text}");
        let parsed = Baseline::parse(&text, "测试").unwrap();
        assert_eq!(parsed.len_rows(), 3);
        let reparsed = parsed.render();
        assert_eq!(reparsed, text, "render(parse(render)) 应恒等");

        // 经配置加载：同键重数 2 抑制前两条、第三条保留；移动行（trim 后行文本不变）仍抑制；
        // 行被改写或消息改名即重新报告。
        std::fs::write(dir.join("base.tsv"), &text).unwrap();
        std::fs::write(dir.join(".tansnowlint"), "基线 base.tsv\n").unwrap();
        let cfg = LintConfig::load_file(&dir.join(".tansnowlint")).unwrap();
        assert!(cfg.baseline().is_some());
        let kept = cfg.filter_lints_in_src(
            vec![
                l(2, "未使用的局部变量「孤」"),
                l(3, "未使用的局部变量「孤」"),
                l(2, "未使用的局部变量「孤」"),
            ],
            &src_path,
            src,
        );
        assert_eq!(kept.len(), 1, "同键只按基线重数抑制");
        let moved = format!("\n\n{}", src);
        std::fs::write(&src_path, &moved).unwrap();
        let kept = cfg.filter_lints_in_src(
            vec![l(4, "未使用的局部变量「孤」"), l(5, "未使用的局部变量「孤」")],
            &src_path,
            &moved,
        );
        assert!(kept.is_empty(), "移动行（行文本不变）基线仍应命中");
        let rewritten = moved.replace("名 孤 = 1", "名 新 = 1");
        std::fs::write(&src_path, &rewritten).unwrap();
        let kept = cfg.filter_lints_in_src(
            vec![l(4, "未使用的局部变量「孤」")],
            &src_path,
            &rewritten,
        );
        assert_eq!(kept.len(), 1, "该行被改写后旧签名失配，诊断应重报");
        let outside = dir.parent().unwrap().join("outside.tsnow");
        let kept = cfg.filter_lints_in_src(vec![l(2, "未使用的局部变量「孤」")], &outside, src);
        assert_eq!(kept.len(), 1, "基线目录之外的源不匹配");

        // 坏格式严格报错；额外注释行允许。
        assert!(Baseline::parse("# 昙雪 lint baseline v1\n# format=1\n# entries=0\n# extra\n", "ok").is_ok());
        let bad = |s: &str| Baseline::parse(s, "坏基").unwrap_err();
        assert!(bad("# 魔数错\n").contains("首行须为"));
        assert!(bad("无头行\n").contains("缺少三行文件头"));
        assert!(bad("# 昙雪 lint baseline v1\n# format=2\n# entries=0\n").contains("format=1"));
        assert!(bad("# 昙雪 lint baseline v1\n# format=1\n# entries=1\n").contains("entries 数不符"));
        assert!(bad("# 昙雪 lint baseline v1\n# format=1\n# entries=1\n仅一列\n").contains("须为 4 列"));
        assert!(bad("# 昙雪 lint baseline v1\n# format=1\n# entries=1\nsrc/a.tsnow\tnope\t消息\t行\n")
            .contains("未知诊断码"));
        assert!(bad("# 昙雪 lint baseline v1\n# format=1\n# entries=1\nsrc/a.tsnow\tunused-binding\t坏\\q\t行\n")
            .contains("非法转义"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 基线配置指令：加载/继承（自己的基线优先，否则继承最后一个基基线）与显式错误。
    #[test]
    fn baseline_config_directive_inherit_override_and_errors() {
        let dir = std::env::temp_dir().join(format!("tansnow-baseline-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let base = dir.join("base");
        let sub = dir.join("sub");
        let gen = dir.join("gen");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&gen).unwrap();
        let text = "# 昙雪 lint baseline v1\n# format=1\n# entries=0\n";
        std::fs::write(base.join("base.tsv"), text).unwrap();
        std::fs::write(base.join("base.tansnowlint"), "基线 base.tsv\n关 unused-param\n").unwrap();

        // 纯文本 parse 遇基线显式拒。
        let e = LintConfig::parse("基线 x.tsv\n", "测试").unwrap_err();
        assert!(e.contains("基线须从配置文件加载"), "{e}");
        // 重复基线显式报错；缺路径报错。
        std::fs::write(sub.join("dup.tansnowlint"), "基线 a.tsv\nbaseline b.tsv\n").unwrap();
        let e = LintConfig::load_file(&sub.join("dup.tansnowlint")).unwrap_err();
        assert!(e.contains("基线只能指定一次"), "{e}");
        std::fs::write(sub.join("empty.tansnowlint"), "基线   \n").unwrap();
        let e = LintConfig::load_file(&sub.join("empty.tansnowlint")).unwrap_err();
        assert!(e.contains("基线缺少路径"), "{e}");
        // 缺文件、坏格式均带配置定位显式失败。
        std::fs::write(sub.join("miss.tansnowlint"), "# 注释\n基线 不存在.tsv\n").unwrap();
        let e = LintConfig::load_file(&sub.join("miss.tansnowlint")).unwrap_err();
        assert!(e.contains(":2:") && e.contains("基线无法读取"), "{e}");
        std::fs::write(sub.join("bad.tsv"), "坏\n").unwrap();
        std::fs::write(sub.join("bad.tansnowlint"), "基线 bad.tsv\n").unwrap();
        let e = LintConfig::load_file(&sub.join("bad.tansnowlint")).unwrap_err();
        assert!(e.contains(":1:") && e.contains("基线格式错误"), "{e}");

        // 子无自己的基线 → 继承基配置的基线；generation 无基线模式不读旧基线。
        std::fs::write(sub.join(".tansnowlint"), "继承 ../base/base.tansnowlint\n").unwrap();
        let cfg = LintConfig::load_file(&sub.join(".tansnowlint")).unwrap();
        assert_eq!(
            cfg.baseline().and_then(|b| b.path()),
            Some(base.join("base.tsv").as_path())
        );
        let cfg_gen = LintConfig::load_file_without_baseline(&sub.join(".tansnowlint")).unwrap();
        assert!(cfg_gen.baseline().is_none());
        std::fs::write(gen.join(".tansnowlint"), "基线 不存在.tsv\n").unwrap();
        std::fs::write(gen.join("a.tsnow"), "文本：1\n").unwrap();
        let e = LintConfig::discover(&gen.join("a.tsnow")).unwrap_err();
        assert!(e.contains("基线无法读取"), "{e}");
        let ok = LintConfig::discover_without_baseline(&gen.join("a.tsnow"))
            .unwrap()
            .expect("生成模式应跳过缺失基线");
        assert!(ok.baseline().is_none());

        // 子自己的基线优先于继承基线。
        std::fs::write(sub.join("own.tsv"), text).unwrap();
        std::fs::write(
            sub.join("own.tansnowlint"),
            "继承 ../base/base.tansnowlint\n基线 own.tsv\n",
        )
        .unwrap();
        let cfg = LintConfig::load_file(&sub.join("own.tansnowlint")).unwrap();
        assert_eq!(
            cfg.baseline().and_then(|b| b.path()),
            Some(sub.join("own.tsv").as_path())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 基线匹配路径归一（A3）：未落盘源路径带大小写变体（Windows 盘符）或软链父目录时，
    /// 仍按「最近存在祖先 canonical + 后缀」命中同一基线；基线目录之外仍不抑制。
    #[test]
    fn baseline_suppress_normalizes_absent_source_variants() {
        let dir = std::env::temp_dir().join(format!("tansnow-baseline-var-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mk = || Lint {
            line: 1,
            col: Some(1),
            end_line: None,
            end_col: None,
            code: crate::lint::UNUSED_BINDING,
            msg: "未使用的局部变量「残」".to_string(),
            notes: vec![],
            suggestion: None,
        };
        let src = "名 残 = 1\n";
        let mut b = Baseline::new(dir.join("base.tsv"));
        b.record_file("新.tsnow", src, &[mk()]);
        let absent = dir.join("新.tsnow");
        #[cfg(windows)]
        let variant = {
            let s = absent.to_string_lossy().to_string();
            if s.as_bytes().get(1) == Some(&b':') && s.as_bytes()[0].is_ascii_alphabetic() {
                let mut v = String::new();
                v.push((s.as_bytes()[0] as char).to_ascii_lowercase());
                v.push_str(&s[1..]);
                std::path::PathBuf::from(v)
            } else {
                absent.clone()
            }
        };
        #[cfg(not(windows))]
        let variant = {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&dir, &link).unwrap();
            link.join("新.tsnow")
        };
        assert_eq!(
            b.suppress(vec![mk()], &variant, src).len(),
            0,
            "不存在路径的大小写／软链变体应同样命中基线"
        );
        assert_eq!(b.suppress(vec![mk()], &absent, src).len(), 0);
        let outside = dir.parent().unwrap().join("tansnow-outside-x.tsnow");
        assert_eq!(b.suppress(vec![mk()], &outside, src).len(), 1, "基线目录之外不抑制");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 基线解析口径（A4）：文件头 BOM 剥一个（与 .tansnowlint 同规）；注释行容忍前导空白；
    /// 数据行仍严格四列。
    #[test]
    fn baseline_parse_accepts_bom_and_indented_comments() {
        let ok = Baseline::parse(
            "\u{feff}# 昙雪 lint baseline v1\n# format=1\n# entries=0\n  # 缩进注释\n\t# 制表注释\n",
            "bom",
        )
        .unwrap();
        assert_eq!(ok.len_rows(), 0);
        let e = Baseline::parse("  # 首行不能是缩进注释\n", "bom").unwrap_err();
        assert!(e.contains("首行须为"), "{e}");
        assert!(Baseline::parse("# 昙雪 lint baseline v1\n# format=1\n# entries=1\n坏行\n", "x").is_err());
    }
}
