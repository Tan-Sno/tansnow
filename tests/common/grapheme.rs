use std::path::Path;

pub struct Vector {
    pub line: usize,
    pub clusters: Vec<Vec<u32>>,
}

pub fn vectors() -> (Vec<Vector>, usize) {
    let text = include_str!("../fixtures/grapheme-15.1.0/GraphemeBreakTest.txt");
    assert!(text.contains("GraphemeBreakTest-15.1.0"));
    let mut result = vec![];
    let mut unrepresentable = 0;
    for (index, line) in text.lines().enumerate() {
        let body = line.split('#').next().unwrap().trim();
        if body.is_empty() { continue; }
        let mut clusters: Vec<Vec<u32>> = vec![];
        let mut current: Vec<u32> = vec![];
        let mut ok = true;
        for token in body.split_whitespace() {
            match token {
                "÷" => { if !current.is_empty() { clusters.push(std::mem::take(&mut current)); } }
                "×" => {}
                hex => {
                    let cp = u32::from_str_radix(hex, 16).expect("十六进制码点");
                    if char::from_u32(cp).is_none() { ok = false; break; }
                    current.push(cp);
                }
            }
        }
        if !ok { unrepresentable += 1; continue; }
        if !current.is_empty() { clusters.push(current); }
        result.push(Vector { line: index + 1, clusters });
    }
    (result, unrepresentable)
}

fn array(cps: &[u32]) -> String {
    format!("[{}]", cps.iter().map(u32::to_string).collect::<Vec<_>>().join(","))
}

pub fn program(vectors: &[Vector], lib: &str, func: &str) -> String {
    let mut src = format!("库 字 = 【{lib}.tsnow】\n名 次 = 0\n函数 文(码) {{ 名 片 = [] 循环 c 于 码 {{ 追加(片, 字符(c)) }} 结果 连接(片, 【】) }}\n函数 核(输入, 期望, 行) {{\n名 出 = 字.{func}(文(输入))\n如果 长度(出) != 长度(期望) {{ 文本：【行{{行}} 簇数不符】 }} 否则 {{ 名 i = 0 当 i < 长度(期望) {{ 如果 出【i】 != 文(期望【i】) {{ 文本：【行{{行}} 簇{{i}}不符】 }} i += 1 }} }}\n次 += 1\n}}\n");
    for v in vectors {
        let input: Vec<u32> = v.clusters.iter().flatten().copied().collect();
        let expected: Vec<String> = v.clusters.iter().map(|c| array(c)).collect();
        src.push_str(&format!("核({}, [{}], {})\n", array(&input), expected.join(","), v.line));
    }
    src.push_str("文本：【GRAPHEME {次}】\n");
    src
}

/// D267：宿主侧 copy 偶发失败（实时扫描/句柄未落定）——退避重试，Linux 首试即过。
fn copy_retry(src: &str, dst: &std::path::Path) {
    for i in 0..5u64 {
        if std::fs::copy(src, dst).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(40 * (i + 1)));
    }
    std::fs::copy(src, dst).unwrap();
}

pub fn prepare(dir: &Path, lib: &str) {
    std::fs::create_dir_all(dir).unwrap();
    // D261/D267：目标若残留只读属性或正被扫，宿主侧 fs::copy 会失败——先摘除再退避重试。
    let dst = dir.join(format!("{lib}.tsnow"));
    let _ = std::fs::remove_file(&dst);
    copy_retry(&format!("库/{lib}.tsnow"), &dst);
}
