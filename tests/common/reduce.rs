//! D129 分歧最小化器（delta debugging——取长 C-Reduce/PLDI 2012：把触发分歧的
//! 随机程序自动缩到最小可读复现）。行级 ddmin：逐块删除行，性质保持即收下；
//! 粒度从半长收到单行。候选须仍可词法解析（删除可能破坏配平——解析失败＝
//! 不感兴趣）。纯测试基建：零语义、零换种。
//!
//! 用法：fuzz 擒获分歧时以「树/VM 输出仍分歧」为性质调用 minimize，panic 报
//! 最小程序＋原种子——人工排障从「读 60 行随机程序」降到「读最小形」。

#[allow(dead_code)]
/// 行级 delta debugging。`interesting` 对候选源返回 true 表示分歧仍在。
/// 返回最小化后的程序（保尾换行——与生成器输出形一致）。
pub fn minimize(src: &str, interesting: &dyn Fn(&str) -> bool) -> String {
    let mut cur: Vec<String> = src.lines().map(|s| s.to_string()).collect();
    if cur.is_empty() {
        return src.to_string();
    }
    let mut chunk = cur.len() / 2;
    loop {
        if chunk == 0 {
            break;
        }
        let mut reduced = false;
        let mut start = 0usize;
        while start < cur.len() {
            let end = (start + chunk).min(cur.len());
            let mut cand: Vec<String> = Vec::with_capacity(cur.len() - (end - start));
            cand.extend_from_slice(&cur[..start]);
            cand.extend_from_slice(&cur[end..]);
            let cand_src = format!("{}\n", cand.join("\n"));
            if interesting(&cand_src) {
                cur = cand;
                chunk = (cur.len() / 2).max(1); // 收下后重置粒度（ddmin 经典形）
                reduced = true;
                continue; // 原位重查
            }
            start = end;
        }
        if !reduced {
            if chunk == 1 {
                break;
            }
            chunk = (chunk / 2).max(1);
        }
    }
    format!("{}\n", cur.join("\n"))
}
