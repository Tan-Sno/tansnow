//! 阶段 4 原生后端（M1 起）：Ins IR → x86-64 Linux 静态 ELF64。
//!
//! 路线（见《docs/阶段4实施计划.md》）：编译源头 = Ins（第三个消费者，前两个是
//! interp/vm）；encode.rs 是唯一产码出口；运行时手写机器码，objdump 裁决。
//!
//! 产码流水线：runtime::emit（手写运行时）→ cgen::emit_fn（逐 proto：
//! M3 起多函数）→ Em::resolve（标签/调用回填）→ rodata 布局（静态串去重、
//! 字面量 StrObj、原始串、NullVal、P5/P10 表、ProtoInfo 表）→ 数据重定位
//! 回填（代码 imm64 + ProtoInfo 内部字段）→ elf::build（双段映像）。

pub mod cgen;
pub mod cgen_a64;
pub mod elf;
pub mod encode;
pub mod encode_a64;
pub mod runtime_a64;
pub mod fltspec;
pub mod ledger;
pub mod runtime;
pub mod tntab;

/// D308/D310：账本可译性判定（`Translatable` trait）——测试侧归一依此收窄；
/// 三个 kind 各实现一次，判据单一事实源（见 `ledger` 模块文档）。
pub use ledger::{Scrub, Translatable};
pub use runtime::{RefKind, RefSite};

use crate::errcode;
use runtime::DataSym;
use std::collections::HashMap;

/// 堆容量（.bss；M5b 起 4MB——est 围栏上限（百万位）下 big 快速幂的中间量峰值约
/// 3× 结果尺寸；1MB 会先于 VM 的 est 围栏死于 OOM（台账：VM 堆无界，此为原生上限））。
/// S5-6 闭幕实测（2026-10-31，前置债 B 冒烟）：自举 cgen 全模式基线（runtime 发射
/// 38,041 元素入 码 数组——bump 无回收下 cap 倍增链累计 ≈2×16B/元素 ≈2.1MB＋标签/
/// 修正表）顶爆 4MB——流式印已灭 O(n²) 串累积，残余纯摊销，扩至 1.5GB（真机链
/// 实测需 ≈20MB：cgen 吃 lexer 全链 码≈40 万元素；est 围栏语义不变）。
/// D252 提帽 1.5→1.85GiB：自举源 +26%（cgen.tsnow 19,561→24,680 行——A64 rt 例程
/// 镜像段）使自编译 bump 需求 1.31→≈1.8GiB 击穿 1.5GiB 旧顶；1.85GiB 映射受
/// 真机发行版（1.9GB RAM 零交换）overcommit 硬约束 ≤RAM；1.85GiB ÷ 128B ≈ 1,600 万小字典到顶。
pub const HEAP: u64 = 1_985_442_560;

/// 原生产物：映像 + 代码区长度（objdump 裁决只反汇编代码，不吞 rodata）
pub struct NativeOut {
    pub img: Vec<u8>,
    pub code_len: u32,
    /// D357 方案 A：语句锚的 (proto 名, ip_offset, 行, 列)——--span-map 侧车数据源。
    pub spans: Vec<(String, u32, u32, u32)>,
}

/// ProtoInfo 内部待回填字段（rodata 布局后回填绝对地址/立即数）
enum RoFix {
    CodeLabel(String), // 代码标签地址
    Sym(DataSym),      // 数据符号地址
    Imm(u64),          // 直接量
}

/// 编译中间态（产码之眼与 finalize 共用——resolve 已毕的发射产物）
pub struct Stage {
    pub m: runtime::Em,
    pub cg: cgen::Cgen,
    pub rt_len: u32,
    /// resolve 消费前的 code_fix/code_abs_fix 快照（产码之眼零化外部槽位用）
    pub fix_code: Vec<(u32, String)>,
    pub fix_abs: Vec<(u32, String)>,
}

/// 发射阶段：runtime → 逐 proto cgen → 共用死码 → resolve（S5-5 产码之眼切缝——
/// 此后 finalize 走 rodata 布局与镜像拼装；code_eye 走正典产码文本）
pub fn native_stage(fp: &crate::bytecode::FnProto) -> Result<Stage, String> {
    let mut m = runtime::emit();
    let rt_len = m.e.len();
    let mut cg = cgen::Cgen::new();
    cg.set_globals(&fp.globals);
    let nups_tab = cgen::nups_by_pid(&fp.protos);
    for (pid, p) in fp.protos.iter().enumerate() {
        cg.emit_fn(&mut m, pid, p, nups_tab[pid])?;
    }
    cgen::Cgen::emit_shared_dies(&mut m);
    let fix_code = m.code_fix.clone();
    let fix_abs = m.code_abs_fix.clone();
    m.resolve();
    if std::env::var_os("TANSNOW_LABELMAP").is_some() {
        let mut v: Vec<_> = m.labels_debug().into_iter().collect();
        v.sort_by_key(|(_, a)| *a);
        for (n, a) in v {
            eprintln!("LABEL {} {:#x}", n, elf::BASE + elf::HDR + a as u64);
        }
    }
    Ok(Stage {
        m,
        cg,
        rt_len,
        fix_code,
        fix_abs,
    })
}

/// 编译为原生 ELF 映像。Err = 编译期显式诊断（不静默）。
/// 帽：TANSNOW_HEAP 环境覆盖（D257-3a——映像 twin 围栏传链面帽
/// 与链产物同帽比对；缺省 HEAP 1.85GiB 用户面）。
pub fn compile_native(fp: &crate::bytecode::FnProto) -> Result<NativeOut, String> {
    // D290：与自举 cgen 的 `帽取` 同律——空串＝缺省；非十进制/负数/超 1TiB
    // 显式 die（曾 parse().ok().unwrap_or(HEAP) 静默回退，违反「不静默」）。
    let heap = match std::env::var("TANSNOW_HEAP") {
        Err(_) => HEAP,
        Ok(v) if v.is_empty() => HEAP,
        Ok(v) => {
            let n = v.parse::<u64>().map_err(|_| {
                format!("TANSNOW_HEAP 须为十进制字节数，得到：{v}")
            })?;
            if n > 1_099_511_627_776 {
                return Err(format!("TANSNOW_HEAP 超 1TiB：{v}"));
            }
            n
        }
    };
    compile_native_with_heap(fp, heap)
}

/// D257-3a：帽参数化（对拍围栏传链面帽——自 cgen.tsnow 堆量 动态读，单一事实源；
/// 用户默认＝HEAP 1.85GiB 零交换可跑。3.5 提帽已否决，见取证 D257-3a）
pub fn compile_native_with_heap(
    fp: &crate::bytecode::FnProto,
    heap: u64,
) -> Result<NativeOut, String> {
    let st = native_stage(fp)?;
    let mut m = st.m;
    let cg = st.cg;
    let data_fix = std::mem::take(&mut m.data_fix);
    let mut body = std::mem::take(&mut m.e.b);

    // ---- rodata 布局：静态串（去重）→ 字面量 StrObj → 原始串 → NullVal → P5 → P10 → NL → ProtoInfo ----
    let mut ro: Vec<u8> = vec![];
    let mut ro_fix: Vec<(u32, RoFix)> = vec![]; // 回填表（ProtoInfo＋D107 码描述符）
    let mut stat_off: HashMap<&'static str, u64> = HashMap::new();
    let mut lit_off: Vec<u64> = vec![]; // 与 cg.lits 对齐
    let mut raw_off: Vec<u64> = vec![]; // 与 cg.raws 对齐
                                        // 静态串：按 data_fix 出现序去重入 ro
    for (_, s) in &data_fix {
        if let DataSym::Static(t) = s {
            if !stat_off.contains_key(t) {
                let o = ro.len() as u64;
                ro.extend_from_slice(t.as_bytes());
                stat_off.insert(t, o);
            }
        }
    }
    // D107：码 slug 字节补入静态表（码描述符 RoFix::Sym 的目标——slug 只被
    // 描述符表引用、不经 data_fix，须在此登记；镜像 cgen.tsnow 同序）
    for s in errcode::slug_list() {
        if !stat_off.contains_key(s) {
            let o = ro.len() as u64;
            ro.extend_from_slice(s.as_bytes());
            stat_off.insert(s, o);
        }
    }
    // 字面量 StrObj：rc=STATIC、len、bytes（8 对齐）
    for lit in &cg.lits {
        while !ro.len().is_multiple_of(8) {
            ro.push(0);
        }
        let o = ro.len() as u64;
        ro.extend_from_slice(&runtime::RC_STATIC.to_le_bytes());
        ro.extend_from_slice(&(lit.len() as u64).to_le_bytes());
        ro.extend_from_slice(lit.as_bytes());
        lit_off.push(o);
    }
    // 原始串（8 对齐；函数名/动态诊断——M3）
    for raw in &cg.raws {
        while !ro.len().is_multiple_of(8) {
            ro.push(0);
        }
        let o = ro.len() as u64;
        ro.extend_from_slice(raw.as_bytes());
        raw_off.push(o);
    }
    // D212 语句锚表（8 对齐；(u32 ip_offset, u32 行) 对——ProtoInfo.ANCH_PTR 指向；
    // 与 ProtoInfo 同序）
    let mut blob_off: Vec<u64> = vec![];
    for meta in &cg.metas {
        while !ro.len().is_multiple_of(8) {
            ro.push(0);
        }
        let o = ro.len() as u64;
        for (off, ln) in &meta.anchors {
            ro.extend_from_slice(&off.to_le_bytes());
            ro.extend_from_slice(&ln.to_le_bytes());
        }
        blob_off.push(o);
    }
    // 静态 空 Val：tag=TAG_NULL、payload=0（cell 帧初始化源）
    while !ro.len().is_multiple_of(8) {
        ro.push(0);
    }
    let null_off = ro.len() as u64;
    ro.extend_from_slice(&runtime::TAG_NULL.to_le_bytes());
    ro.extend_from_slice(&0u64.to_le_bytes());
    // P5 / P10 表（8 对齐）
    while !ro.len().is_multiple_of(8) {
        ro.push(0);
    }
    let p5_off = ro.len() as u64;
    for e in fltspec::P5.iter() {
        for w in &e.0 {
            ro.extend_from_slice(&w.to_le_bytes());
        }
    }
    let p10_off = ro.len() as u64;
    for e in fltspec::P10.iter() {
        for w in &e.0 {
            ro.extend_from_slice(&w.to_le_bytes());
        }
    }
    let nl_off = {
        let o = ro.len() as u64;
        ro.push(b'\n');
        o
    };
    // D107 码描述符表：每 slug 16B {bytes*, len}——Sym 回填（发射器装码＋
    // ErrCodeLoad 绑定源；slug_list 序＝cgen.tsnow 镜像同序，twin 背书）
    while !ro.len().is_multiple_of(8) {
        ro.push(0);
    }
    let codes_off = ro.len() as u64;
    for s in errcode::slug_list() {
        ro_fix.push(((ro.len()) as u32, RoFix::Sym(DataSym::Static(s))));
        ro.extend_from_slice(&0u64.to_le_bytes());
        ro.extend_from_slice(&(s.len() as u64).to_le_bytes());
    }
    // D212 走链元数据 TraceMeta（8 对齐 16B；{rc_dispatch_ret, nprotos}——精确
    // 站点分类：die 帧返回址恰落 rt_call 派发 call 之后一址＝昙雪帧；域界启发
    // 裁汰——helper 被 rt_call 调入者返回址同落域内，p2 重复帧实证）
    while !ro.len().is_multiple_of(8) {
        ro.push(0);
    }
    let trace_off = ro.len() as u64;
    ro_fix.push((trace_off as u32, RoFix::CodeLabel("rc_dispatch_ret".into())));
    ro_fix.push(((trace_off + 8) as u32, RoFix::Imm(cg.metas.len() as u64)));
    ro.extend(std::iter::repeat_n(0u8, 16));
    // ProtoInfo 表（8 对齐；字段占位，ro_fix 布局后回填）
    while !ro.len().is_multiple_of(8) {
        ro.push(0);
    }
    let mut info_off: Vec<u64> = vec![];
    for (pid, meta) in cg.metas.iter().enumerate() {
        let o = ro.len() as u64;
        let label = if pid == 0 {
            "main".to_string()
        } else {
            format!("fn{}", pid)
        };
        ro_fix.push((
            (o + runtime::INF_ENTRY as u64) as u32,
            RoFix::CodeLabel(label),
        ));
        ro_fix.push((
            (o + runtime::INF_NPARAMS as u64) as u32,
            RoFix::Imm(meta.nparams as u64),
        ));
        ro_fix.push((
            (o + runtime::INF_NREGS as u64) as u32,
            RoFix::Imm(meta.nregs as u64),
        ));
        ro_fix.push((
            (o + runtime::INF_UPOFF as u64) as u32,
            RoFix::Imm(meta.upoff as u64),
        ));
        ro_fix.push((
            (o + runtime::INF_NUPS as u64) as u32,
            RoFix::Imm(meta.nups as u64),
        ));
        ro_fix.push((
            (o + runtime::INF_CELLS as u64) as u32,
            RoFix::Imm(if meta.cells { 1 } else { 0 }),
        ));
        match meta.toomany_raw {
            Some(idx) => {
                ro_fix.push((
                    (o + runtime::INF_TOOMANY_PTR as u64) as u32,
                    RoFix::Sym(DataSym::Raw(idx)),
                ));
                ro_fix.push((
                    (o + runtime::INF_TOOMANY_LEN as u64) as u32,
                    RoFix::Imm(cg.raws[idx].len() as u64),
                ));
            }
            None => {
                ro_fix.push(((o + runtime::INF_TOOMANY_PTR as u64) as u32, RoFix::Imm(0)));
                ro_fix.push(((o + runtime::INF_TOOMANY_LEN as u64) as u32, RoFix::Imm(0)));
            }
        }
        match meta.name_raw {
            Some(idx) => {
                ro_fix.push((
                    (o + runtime::INF_NAME_PTR as u64) as u32,
                    RoFix::Sym(DataSym::Raw(idx)),
                ));
                ro_fix.push((
                    (o + runtime::INF_NAME_LEN as u64) as u32,
                    RoFix::Imm(cg.raws[idx].len() as u64),
                ));
            }
            None => {
                ro_fix.push(((o + runtime::INF_NAME_PTR as u64) as u32, RoFix::Imm(0)));
                ro_fix.push(((o + runtime::INF_NAME_LEN as u64) as u32, RoFix::Imm(0)));
            }
        }
        // D212：锚表指针/条数＋代码域上界（走链查行与 ret 域判定——查行失败兜底
        // 首/零行；CODE_END＝fnN_end 标签）
        ro_fix.push((
            (o + runtime::INF_ANCH_PTR as u64) as u32,
            RoFix::Sym(DataSym::Blob(pid)),
        ));
        ro_fix.push((
            (o + runtime::INF_ANCH_CNT as u64) as u32,
            RoFix::Imm(meta.anchors.len() as u64),
        ));
        ro_fix.push((
            (o + runtime::INF_CODE_END as u64) as u32,
            RoFix::CodeLabel(format!("fn{}_end", pid)),
        ));
        ro.extend(std::iter::repeat_n(0u8, runtime::INF_SIZE as usize));
        info_off.push(o);
    }

    // ---- 先组装 body（code+rodata）以定 RW 布局，再回填数据地址 ----
    // 两遍：第一遍 elf::build 拿布局；第二遍重写 imm64 再 build。
    // （imm64 位形不改变代码长度 → 两遍长度一致，安全）
    let code_len = body.len() as u32;
    body.extend_from_slice(&ro);
    let entry = elf::BASE + elf::HDR;
    let nglobals = fp.globals.len() as u64;
    let (img, lay) = elf::build(
        entry,
        &body,
        nglobals,
        heap,
        runtime::TRY_CAP * runtime::TRY_REC as u64,
    );

    let ro_base = elf::BASE + elf::HDR + code_len as u64;
    let addr_of = |s: &DataSym| -> u64 {
        match s {
            DataSym::Nl => ro_base + nl_off,
            DataSym::P5 => ro_base + p5_off,
            DataSym::P10 => ro_base + p10_off,
            DataSym::Globals => lay.globals,
            DataSym::Bump => lay.bump,
            DataSym::Depth => lay.depth,
            DataSym::CurInfo => lay.cur_info,
            DataSym::TrySp => lay.try_sp,
            DataSym::ErrPtr => lay.err_ptr,
            DataSym::ErrLen => lay.err_len,
            DataSym::ErrCode => lay.err_code,
            DataSym::TryBuf => lay.try_buf,
            DataSym::Argc => lay.argc,
            DataSym::Argv => lay.argv,
            DataSym::Envp => lay.envp,
            DataSym::Seed => lay.seed,
            DataSym::CurLine => lay.cur_line,
            DataSym::HotPtr => lay.hot_ptr,
            DataSym::HotEnd => lay.hot_end,
            DataSym::StackLimit => lay.stack_limit,
            DataSym::DepthMax => lay.depth_max,
            DataSym::HeapStart => lay.heap_start,
            DataSym::HeapEnd => lay.heap_end,
            DataSym::Static(t) => ro_base + stat_off[t],
            DataSym::Lit(i) => ro_base + lit_off[*i],
            DataSym::Raw(i) => ro_base + raw_off[*i],
            DataSym::NullVal => ro_base + null_off,
            DataSym::ProtoInfo(i) => ro_base + info_off[*i],
            DataSym::CodeDesc(i) => ro_base + codes_off + (*i as u64) * 16,
            DataSym::TraceMeta => ro_base + trace_off,
            DataSym::Blob(i) => ro_base + blob_off[*i],
        }
    };
    let mut img = img;
    for (off, s) in &data_fix {
        let a = addr_of(s);
        let at = (elf::HDR + *off as u64) as usize;
        img[at..at + 8].copy_from_slice(&a.to_le_bytes());
    }
    // ProtoInfo 内部回填（代码标签地址此时已定——resolve 已毕）
    for (ro_at, f) in &ro_fix {
        let v = match f {
            RoFix::CodeLabel(l) => elf::BASE + elf::HDR + m.ldd(l) as u64,
            RoFix::Sym(s) => addr_of(s),
            RoFix::Imm(v) => *v,
        };
        let at = (elf::HDR + code_len as u64 + *ro_at as u64) as usize;
        img[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    let mut spans: Vec<(String, u32, u32, u32)> = Vec::new();
    for (pid, meta) in cg.metas.iter().enumerate() {
        let name = if pid == 0 {
            "主".to_string()
        } else {
            fp.protos
                .get(pid)
                .and_then(|p| p.name.clone())
                .unwrap_or_else(|| format!("<匿名#{}>", pid))
        };
        for &(off, l, c) in &meta.spans {
            spans.push((name.clone(), off, l, c));
        }
    }
    Ok(NativeOut { img, code_len, spans })
}

/// （产码之眼 v1 切缝态已删净——S5-6 片 9 全量翻默认，2026-10-31；0.x 台账）
fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02X}", x)).collect()
}

/// 产码之眼 v2（S5-6 片 0，2026-10-31；TANSNOW_CODE_V2=1 门控——片 9 昙雪侧全量复刻
/// 达成后翻默认、删 v1 分支，0.x 台账）：**运行时在场态**——代码区＝runtime＋
/// 用户区＋共用死码全量十六进制；rt_* rel32 为真实字节（resolve 后全部内部可解，
/// external 段消失）；代码 abs imm64 槽照旧零化＋符号化（TryPush 接住块——
/// BASE+HDR 布局常量属 S5-7，v2 保持布局无关）；数据 imm64 槽照旧零化＋符号化
/// （rodata 布局属 S5-7），偏移自此为全缓冲绝对值；标签表放开偏移过滤（runtime
/// 909 标签入场）。昙雪侧片模式（--运行时）产出同形文本逐字节对拍——分片期间以
/// 标签文件预登记未复刻函数的布局锚（S5-6 预研 §五 分片对拍机制）。
pub fn code_eye_v2(fp: &crate::bytecode::FnProto) -> String {
    let mut st = native_stage(fp).expect("产码之眼：编译期错误");
    let mut buf = std::mem::take(&mut st.m.e.b);
    let mut abs: Vec<(u32, String)> = vec![]; // 代码标签 imm64（at..at+8）
    let mut dat: Vec<(u32, String)> = vec![]; // 数据符号 imm64（at..at+8）
    for (at, to) in st.fix_abs.iter().map(|(a, t)| (*a, t.clone())) {
        buf[at as usize..at as usize + 8].fill(0);
        abs.push((at, to));
    }
    for (at, s) in std::mem::take(&mut st.m.data_fix) {
        buf[at as usize..at as usize + 8].fill(0);
        dat.push((at, sym_text(s)));
    }
    let mut out = String::from("== 产码 v2 ==\n");
    out.push_str(&format!("runtime_len {}\n", st.rt_len));
    out.push_str(&format!("code_len {}\n", buf.len()));
    out.push_str("== code ==\n");
    let mut i = 0usize;
    while i < buf.len() {
        let end = (i + 16).min(buf.len());
        out.push_str(&format!("{:06x}  ", i));
        for b in &buf[i..end] {
            out.push_str(&format!("{:02X} ", b));
        }
        out.push('\n');
        i = end;
    }
    out.push_str("== labels ==\n");
    for (n, a) in st.m.labels_debug() {
        out.push_str(&format!("{} {}\n", n, a));
    }
    out.push_str("== abs ==\n");
    for (a, t) in &abs {
        out.push_str(&format!("{} {}\n", a, t));
    }
    out.push_str("== datafix ==\n");
    for (a, t) in &dat {
        out.push_str(&format!("{} {}\n", a, t));
    }
    out.push_str("== lits ==\n");
    for (i2, s) in st.cg.lits.iter().enumerate() {
        out.push_str(&format!("{} {} {}\n", i2, s.len(), hex_str(s.as_bytes())));
    }
    out.push_str("== raws ==\n");
    for (i2, s) in st.cg.raws.iter().enumerate() {
        out.push_str(&format!("{} {} {}\n", i2, s.len(), hex_str(s.as_bytes())));
    }
    out.push_str("== metas ==\n");
    for (i2, m2) in st.cg.metas.iter().enumerate() {
        out.push_str(&format!(
            "{} {} {} {} {} {} {} {}\n",
            i2,
            m2.nparams,
            m2.nregs,
            m2.upoff,
            m2.nups,
            if m2.cells { 1 } else { 0 },
            m2.toomany_raw.map(|x| x.to_string()).unwrap_or("-".into()),
            m2.name_raw.map(|x| x.to_string()).unwrap_or("-".into())
        ));
    }
    out
}

fn sym_text(s: DataSym) -> String {
    match s {
        DataSym::Nl => "Nl".into(),
        DataSym::P5 => "P5".into(),
        DataSym::P10 => "P10".into(),
        DataSym::Globals => "Globals".into(),
        DataSym::Bump => "Bump".into(),
        DataSym::Depth => "Depth".into(),
        DataSym::CurInfo => "CurInfo".into(),
        DataSym::TrySp => "TrySp".into(),
        DataSym::ErrPtr => "ErrPtr".into(),
        DataSym::ErrLen => "ErrLen".into(),
        DataSym::ErrCode => "ErrCode".into(),
        DataSym::CodeDesc(i) => format!("CodeDesc{}", i),
        DataSym::TryBuf => "TryBuf".into(),
        DataSym::Argc => "Argc".into(),
        DataSym::Argv => "Argv".into(),
        DataSym::Envp => "Envp".into(),
        DataSym::Seed => "Seed".into(),
        DataSym::CurLine => "CurLine".into(),
        DataSym::HotPtr => "HotPtr".into(),
        DataSym::HotEnd => "HotEnd".into(),
        DataSym::StackLimit => "StackLimit".into(),
        DataSym::DepthMax => "DepthMax".into(),
        DataSym::HeapStart => "HeapStart".into(),
        DataSym::HeapEnd => "HeapEnd".into(),
        DataSym::Static(t) => format!("Static {}", hex_str(t.as_bytes())),
        DataSym::Lit(i) => format!("Lit {}", i),
        DataSym::Raw(i) => format!("Raw {}", i),
        DataSym::NullVal => "NullVal".into(),
        DataSym::ProtoInfo(i) => format!("ProtoInfo {}", i),
        DataSym::TraceMeta => "TraceMeta".into(),
        DataSym::Blob(i) => format!("Blob {}", i),
    }
}
