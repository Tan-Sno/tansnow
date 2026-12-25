use std::path::Path;

pub struct Vector {
    pub line: usize,
    pub source: Vec<u32>,
    pub unicode: Vec<u32>,
    pub ascii: Vec<u32>,
    pub unicode_error: bool,
    pub ascii_error: bool,
}

fn codepoints(text: &str) -> Vec<u32> {
    let mut chars = text.chars();
    let mut result = vec![];
    while let Some(c) = chars.next() {
        if c != '\\' {
            result.push(c as u32);
            continue;
        }
        let n = match chars.next().expect("完整转义") {
            'u' => chars.by_ref().take(4).collect::<String>(),
            'x' => {
                assert_eq!(chars.next(), Some('{'));
                let mut hex = String::new();
                loop {
                    let c = chars.next().expect("转义闭合");
                    if c == '}' { break; }
                    hex.push(c);
                }
                hex
            }
            other => panic!("未知测试转义：{other}"),
        };
        result.push(u32::from_str_radix(&n, 16).unwrap());
    }
    result
}

pub fn vectors() -> (Vec<Vector>, usize) {
    let text = include_str!("../fixtures/idna-15.1.0/IdnaTestV2.txt");
    assert!(text.contains("# Version: 15.1.0"));
    let mut result = vec![];
    let mut unrepresentable = 0;
    for (index, line) in text.lines().enumerate() {
        let body = line.split('#').next().unwrap().trim();
        if body.is_empty() { continue; }
        let cells: Vec<_> = body.split(';').map(str::trim).collect();
        assert_eq!(cells.len(), 7, "向量行 {}", index + 1);
        let source = codepoints(cells[0]);
        if source.iter().any(|&cp| char::from_u32(cp).is_none()) {
            unrepresentable += 1;
            continue;
        }
        let unicode = if cells[1].is_empty() { source.clone() } else { codepoints(cells[1]) };
        let ascii = if cells[3].is_empty() { unicode.clone() } else { codepoints(cells[3]) };
        let unicode_error = !cells[2].is_empty() && cells[2] != "[]";
        let ascii_error = if cells[4].is_empty() { unicode_error } else { cells[4] != "[]" };
        result.push(Vector { line: index + 1, source, unicode, ascii, unicode_error, ascii_error });
    }
    (result, unrepresentable)
}

fn array(cps: &[u32]) -> String {
    format!("[{}]", cps.iter().map(u32::to_string).collect::<Vec<_>>().join(","))
}

pub fn program(vectors: &[Vector]) -> String {
    let mut src = String::from("库 域名 = 【域名.tsnow】\n名 次 = 0\n函数 文(码) { 名 片 = [] 循环 c 于 码 { 追加(片, 字符(c)) } 结果 连接(片, 【】) }\n函数 核(f, 输入, 期望, 应错, 行, 形) {\n名 已错 = 假 名 值 = 【】 名 消息 = 【】\n尝试 { 值 = f(文(输入)) } 接住 (e, 码) { 断言等(码, 【自定】) 已错 = 真 消息 = e }\n如果 已错 != 应错 { 文本：【行{行} {形} 错误态 {已错} 期望{应错} {消息}】 }\n如果 非 已错 且 非 应错 { 如果 值 != 文(期望) { 文本：【行{行} {形} 输出不符】 } }\n次 += 1\n}\n");
    for v in vectors {
        let input = array(&v.source);
        for (name, value, error) in [("到ASCII", &v.ascii, v.ascii_error), ("到Unicode", &v.unicode, v.unicode_error)] {
            src.push_str(&format!("核(域名.{name}, {input}, {}, {error}, {}, 【{name}】)\n", array(value), v.line));
        }
    }
    src.push_str("文本：【IDNA {次}】\n");
    src
}

/// D267：宿主侧 copy 偶发失败——退避重试（与 grapheme 同形）。
fn copy_retry(src: &str, dst: &std::path::Path) {
    for i in 0..5u64 {
        if std::fs::copy(src, dst).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(40 * (i + 1)));
    }
    std::fs::copy(src, dst).unwrap();
}

pub fn prepare(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    for name in ["域名", "编码", "规范化"] {
        // D261/D267：同 grapheme::prepare——先摘除残留只读目标，再退避重试。
        let dst = dir.join(format!("{name}.tsnow"));
        let _ = std::fs::remove_file(&dst);
        copy_retry(&format!("库/{name}.tsnow"), &dst);
    }
}
