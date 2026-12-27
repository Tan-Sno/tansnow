//! D386 2d：宿主 CLI 的 `--契`／`--契表` 装载（跨文件契约编译期表）。
//!
//! `--契`：读取契约源（只取 `类型`/`记录` 声明）→ `ContractType` 表；支持重复旗标
//! 路径去重与跨文件同名硬错（文案同 D376）。`--契表`：校验 `# 契约表 v2` 头与
//! `# 表摘要`（SHA-256 正文）→ 解析 `型|构造|元数|字段|录` 五列（文案同 D383）。
//! v2 补齐 `记录` 标志（第 5 列 `录`：0 普通类型／1 记录），两路共用 NFC 归一与
//! UAX #31 XID 标识符规则（与词法器同源）。
//! 统一由 `parser::set_contracts` 注入解析器（零换种：只动归档宿主工具面）。
//! 2026-12-23 收进库 crate（`lib.rs`）：CLI（`main.rs`）与 LSP（`lsp.rs`）共用同一
//! 装载器，不再各写一份；`.tansnowlint` `契约` 指令经 `load_contract_specs` 装载。

use crate::sha256::sha256_hex;
use crate::{lexer, lexer_xid, parser};
use unicode_normalization::UnicodeNormalization;

fn read_utf8(path: &str) -> Result<String, String> {
    match std::fs::read(path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => Ok(s),
            Err(_) => Err("文件不是 UTF-8，请转存 UTF-8 后重试".to_string()),
        },
        Err(_) => Err(format!("读文件失败：{}", path)),
    }
}

fn starts_with(cs: &[char], i: usize, pat: &str) -> bool {
    for (k, ch) in (i..).zip(pat.chars()) {
        if k >= cs.len() || cs[k] != ch {
            return false;
        }
    }
    true
}

/// 契约源规范化：代码态的全角 `、`/`，` 归一为 ASCII `,`；壳内/注释内逐字不动
/// （D376 的 `_扫型` 承接全角顿号字段表；宿主词法器不全局归一 `、`，只在契约面）。
fn normalize_contract(src: &str) -> String {
    let cs: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < cs.len() {
        if starts_with(&cs, i, "注释：")
            || starts_with(&cs, i, "注释:")
            || starts_with(&cs, i, "comment:")
        {
            while i < cs.len() && cs[i] != '\n' {
                out.push(cs[i]);
                i += 1;
            }
            continue;
        }
        let c = cs[i];
        if c == '【' || c == '`' {
            let close = if c == '【' { '】' } else { '`' };
            out.push(c);
            i += 1;
            while i < cs.len() {
                let d = cs[i];
                if d == '\\' && i + 1 < cs.len() {
                    out.push(d);
                    out.push(cs[i + 1]);
                    i += 2;
                    continue;
                }
                out.push(d);
                i += 1;
                if d == close {
                    break;
                }
            }
            continue;
        }
        if c == '、' || c == '，' {
            out.push(',');
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

pub fn load_contracts(paths: &[String]) -> Result<Vec<parser::ContractType>, String> {
    let mut seen_paths: Vec<String> = Vec::new();
    let mut seen_types: Vec<(String, String)> = Vec::new();
    let mut out: Vec<parser::ContractType> = Vec::new();
    for path in paths {
        let key = std::fs::canonicalize(path)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| path.clone());
        if seen_paths.contains(&key) {
            continue;
        }
        seen_paths.push(key.clone());
        let src = read_utf8(path)?;
        let norm = normalize_contract(&src);
        let lexed = lexer::lex_in(&norm, path).map_err(|d| d.render(&norm))?;
        let types = parser::parse_contract_types(&lexed.toks, &lexed.lines, &lexed.cols)
            .map_err(|d| d.render(&norm))?;
        for t in types {
            if let Some((_, prev)) = seen_types.iter().find(|(n, _)| n == &t.name) {
                if prev == &key {
                    return Err(format!("契约 无效：类型「{}」重复声明", t.name));
                }
                return Err(format!("契约 无效：类型「{}」跨文件重复声明", t.name));
            }
            seen_types.push((t.name.clone(), key.clone()));
            out.push(t);
        }
    }
    Ok(out)
}

/// 契约表标识符判定：与词法器同源（NFC 后按 UAX #31 XID_Start／XID_Continue，
/// `_` 另行放行）。旧形 `is_alphabetic`／`is_alphanumeric` 与词法器集合不等
/// （No 类如 `²` 会被误收、Other_ID_Start 会被误拒），统一改走 lexer_xid。
fn nfc(s: &str) -> String {
    s.nfc().collect()
}

fn is_ident(s: &str) -> bool {
    let mut it = s.chars();
    let Some(first) = it.next() else {
        return false;
    };
    if !(first == '_' || lexer_xid::xid_start(first)) {
        return false;
    }
    it.all(|c| c == '_' || lexer_xid::xid_continue(c))
}

type CtorDef = (String, Vec<String>);
struct TypeGroup {
    name: String,
    line: usize,
    record: bool,
    ctors: Vec<CtorDef>,
}

fn parse_table_body(body: &str) -> Result<Vec<parser::ContractType>, String> {
    if body.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut groups: Vec<TypeGroup> = Vec::new();
    for (idx, raw) in body.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let cols: Vec<&str> = line.split('|').collect();
        if cols.len() != 5 {
            return Err(format!(
                "契约表 无效：第 {} 行须五列「型|构造|元数|字段|录」，得到「{}」",
                line_no, line
            ));
        }
        let ty = nfc(cols[0].trim());
        let ctor = nfc(cols[1].trim());
        let meta_s = cols[2].trim();
        let fields_s = cols[3].trim();
        let flag_s = cols[4].trim();
        if !is_ident(&ty) {
            return Err(format!(
                "契约表 无效：第 {} 行类型名非标识符「{}」",
                line_no, ty
            ));
        }
        if !is_ident(&ctor) {
            return Err(format!(
                "契约表 无效：第 {} 行构造名非标识符「{}」",
                line_no, ctor
            ));
        }
        if meta_s.is_empty() || !meta_s.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!(
                "契约表 无效：第 {} 行元数须是非负整数，得到「{}」",
                line_no, meta_s
            ));
        }
        let meta: usize = meta_s
            .parse()
            .map_err(|_| format!("契约表 无效：第 {} 行元数过大「{}」", line_no, meta_s))?;
        if flag_s != "0" && flag_s != "1" {
            return Err(format!(
                "契约表 无效：第 {} 行录列须是 0 或 1，得到「{}」",
                line_no, flag_s
            ));
        }
        let record = flag_s == "1";
        let mut fields: Vec<String> = Vec::new();
        if fields_s != "-" {
            for f in fields_s.split(',') {
                let f = nfc(f.trim());
                if !is_ident(&f) {
                    return Err(format!(
                        "契约表 无效：第 {} 行字段名非标识符「{}」",
                        line_no, f
                    ));
                }
                if fields.contains(&f) {
                    return Err(format!(
                        "契约表 无效：第 {} 行字段「{}」重复",
                        line_no, f
                    ));
                }
                fields.push(f);
            }
        }
        if fields.len() != meta {
            return Err(format!(
                "契约表 无效：第 {} 行元数 {} 与字段数 {} 不符",
                line_no,
                meta,
                fields.len()
            ));
        }
        if let Some(g) = groups.iter_mut().find(|g| g.name == ty) {
            if g.record != record {
                return Err(format!(
                    "契约表 无效：第 {} 行类型「{}」的录列与首行不一致",
                    line_no, ty
                ));
            }
            if g.ctors.iter().any(|(c, _)| c == &ctor) {
                return Err(format!(
                    "契约表 无效：第 {} 行构造「{}·{}」重复",
                    line_no, ty, ctor
                ));
            }
            g.ctors.push((ctor, fields));
        } else {
            groups.push(TypeGroup {
                name: ty,
                line: line_no,
                record,
                ctors: vec![(ctor, fields)],
            });
        }
    }
    let mut out: Vec<parser::ContractType> = Vec::with_capacity(groups.len());
    for g in groups {
        if g.record && (g.ctors.len() != 1 || g.ctors[0].0 != g.name) {
            return Err(format!(
                "契约表 无效：第 {} 行记录类型「{}」须单构造且构造名同类型名",
                g.line, g.name
            ));
        }
        if g.record && g.ctors[0].1.is_empty() {
            return Err(format!(
                "契约表 无效：第 {} 行记录类型「{}」须至少一个字段",
                g.line, g.name
            ));
        }
        out.push(parser::ContractType {
            name: g.name,
            ctors: g.ctors,
            record: g.record,
        });
    }
    Ok(out)
}

pub fn load_contract_table(path: &str) -> Result<Vec<parser::ContractType>, String> {
    // 文件头 UTF-8 BOM 剥一个（与 `.tansnowlint`／lint 基线同口径）：记事本保存的表首行
    // 曾成 `\u{FEFF}# 契约表 v2`——`trim` 不剥 U+FEFF，头既认不出又落进正文，报「缺头」
    // 并把根因指向「旧表请重生成」
    let src = lexer::strip_bom(&read_utf8(path)?).to_string();
    let mut version = false;
    let mut summary: Option<String> = None;
    let mut body_lines: Vec<String> = Vec::new();
    for raw in src.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            if line == "# 契约表 v2" {
                version = true;
            } else if let Some(rest) = line.strip_prefix("# 表摘要：") {
                summary = Some(rest.trim().to_string());
            }
            continue;
        }
        body_lines.push(line.to_string());
    }
    if !version {
        return Err("契约表 无效：缺「# 契约表 v2」头（旧 v1 表请用 脱糖 --表 重生成）".to_string());
    }
    let Some(sum) = summary else {
        return Err("契约表 无效：缺「# 表摘要」".to_string());
    };
    let body = body_lines.join("\n");
    if sha256_hex(body.as_bytes()) != sum {
        return Err("契约表 无效：表摘要不符（正文已变，请重生成）".to_string());
    }
    parse_table_body(&body)
}

/// `.tansnowlint` `契约` 指令统一装载：`.txt` 后缀走契约表 v2（`load_contract_table`），
/// 其余按契约源 `.tsnow`（`load_contracts`）装载；按声明序排列、规范路径去重，
/// 跨来源同名类型报 `契约 无效：类型「…」跨文件重复声明`（与 `--契` 同文案族）。
pub fn load_contract_specs(paths: &[std::path::PathBuf]) -> Result<Vec<parser::ContractType>, String> {
    let mut seen_paths: Vec<String> = Vec::new();
    let mut seen_types: Vec<String> = Vec::new();
    let mut out: Vec<parser::ContractType> = Vec::new();
    for p in paths {
        let s = p.to_string_lossy().replace('\\', "/");
        let key = std::fs::canonicalize(p)
            .map(|c| c.to_string_lossy().to_string())
            .unwrap_or_else(|_| s.clone());
        if seen_paths.contains(&key) {
            continue;
        }
        seen_paths.push(key.clone());
        let is_table = p
            .extension()
            .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"));
        let part = if is_table {
            load_contract_table(&s)?
        } else {
            load_contracts(&[s])?
        };
        for t in part {
            if seen_types.contains(&t.name) {
                return Err(format!("契约 无效：类型「{}」跨文件重复声明", t.name));
            }
            seen_types.push(t.name.clone());
            out.push(t);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 契约表 v2 夹具：头＋摘要＋正文（摘要＝正文各行以 `\n` 连接后的 SHA-256——
    /// 与 `脱糖 --表` 同律）；`bom` 决定是否带文件头 UTF-8 BOM。
    fn table_text(bom: bool) -> String {
        let body = "形|圆|1|半径|0\n形|方|2|边,高|0";
        let head = if bom { "\u{FEFF}" } else { "" };
        format!(
            "{head}# 契约表 v2\n# 源：形.tsnow 0000\n# 表摘要：{}\n{body}\n",
            sha256_hex(body.as_bytes())
        )
    }

    fn check(txt: &str) -> Result<Vec<parser::ContractType>, String> {
        let dir = std::env::temp_dir().join(format!("tansnow-contract-table-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("表.txt");
        std::fs::write(&p, txt).unwrap();
        let r = load_contract_table(&p.to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    /// 文件头 UTF-8 BOM 与无 BOM 同读；BOM 不是放行闸——正文变一字节、或中段混入 BOM
    /// 皆按摘要不符拒用。
    #[test]
    fn contract_table_strips_leading_bom() {
        for bom in [false, true] {
            let ts = check(&table_text(bom)).unwrap_or_else(|e| panic!("bom={bom}：{e}"));
            assert_eq!(ts.len(), 1, "同型两构造归一个类型");
            assert_eq!(ts[0].name, "形");
            assert_eq!(ts[0].ctors.len(), 2);
        }
        let bad = table_text(false).replace("半径", "半经");
        assert!(check(&bad).unwrap_err().contains("表摘要不符"));
        let mid = table_text(false).replace("\n形|方", "\n\u{FEFF}形|方");
        assert!(check(&mid).unwrap_err().contains("表摘要不符"));
    }
}
