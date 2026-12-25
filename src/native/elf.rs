//! ELF64 写出器（M1：双段——RX 全文件 + RW 纯 bss）。
//!
//! 由 M0 尖刺的单段骨架长成：代码与常量都在文件内（单 PT_LOAD R|X 覆盖
//! 全文件）；可写数据（全局表 / bump 单元 / 堆）全为 .bss（filesz=0 的
//! PT_LOAD R|W，文件尾补页对齐垫零）。段头两枚，紧随 ehdr；
//! 入口 = _start（代码缓冲首字节，mod.rs 定为 BASE + HDR）。

pub const BASE: u64 = 0x400_000;
/// ehdr(64) + 2×phdr(56)——代码在文件中的起点
pub const HDR: u64 = 64 + 56 * 2;

/// RW 段内符号地址（mod.rs 供数据重定位用）
pub struct Layout {
    pub rw_vaddr: u64,
    pub globals: u64,
    pub bump: u64,
    pub depth: u64,
    pub cur_info: u64,
    pub try_sp: u64,
    pub err_ptr: u64,
    pub err_len: u64,
    pub try_buf: u64,
    pub argc: u64,
    pub argv: u64,
    pub envp: u64,
    pub seed: u64,
    pub cur_line: u64,
    pub err_code: u64,
    pub hot_ptr: u64,
    pub hot_end: u64,
    /// D291：栈字节护栏界（序言帧分配后验界）；D385 起 x86＝rt_stk_init 按栈软限制推导
    pub stack_limit: u64,
    /// D385 帧数档位（rt_call 验界；_start 写，缺省 2000）
    pub depth_max: u64,
    pub heap_start: u64,
    pub heap_end: u64,
}

/// 组装映像：body = 代码+rodata。返回 (文件字节, RW 布局)。
/// try_cap：尝试记录栈字节容量（M4c；调用方传 runtime::TRY_CAP×TRY_REC）。
pub fn build(entry: u64, body: &[u8], nglobals: u64, heap: u64, try_cap: u64) -> (Vec<u8>, Layout) {
    let rx_filesz = HDR + body.len() as u64;
    let pad = (0x1000 - (rx_filesz & 0xFFF)) & 0xFFF;
    let rw_off = rx_filesz + pad;
    let rw_vaddr = BASE + rw_off;
    // bss：全局表 + bump + 帧深 + 当前帧信息（M3）+ 尝试栈游标/消息/记录（M4c）
    // + 进程参数三槽 + 环境指针表（D179）+ 当前行（D064）+ 待接错误码（D107）+ 堆
    let g = nglobals * 16;
    let try_buf = rw_vaddr + g + 48;
    let envp = try_buf + try_cap + 24; // argc/argv/seed 三槽之后（D179——D064 CurLine
                                       // 同工序：新槽插队、后续槽整体 +8）
    let cur_line = envp + 8;
    let err_code = cur_line + 8;
    let hot_ptr = err_code + 8; // D202 自拼热环：HotPtr/HotEnd 双槽（.bss 零初值）
    let hot_end = hot_ptr + 8;
    let stack_limit = hot_end + 8; // D291 栈字节护栏界（第 15 槽——堆起随之后移）
    let depth_max = stack_limit + 8; // D385 帧数档位（第 16 槽——堆起随之后移）
    let heap_start = depth_max + 8;
    let memsz = g + 8 * 16 + try_cap + heap; // D179：8×11→8×12（Envp 槽）；D202：8×12→8×14（热环双槽）；D291：8×14→8×15（栈界槽）；D385：8×15→8×16（帧数档位槽）
    let lay = Layout {
        rw_vaddr,
        globals: rw_vaddr,
        bump: rw_vaddr + g,
        depth: rw_vaddr + g + 8,
        cur_info: rw_vaddr + g + 16,
        try_sp: rw_vaddr + g + 24,
        err_ptr: rw_vaddr + g + 32,
        err_len: rw_vaddr + g + 40,
        try_buf,
        argc: try_buf + try_cap,
        argv: try_buf + try_cap + 8,
        envp: try_buf + try_cap + 24,
        seed: try_buf + try_cap + 16,
        cur_line,
        err_code,
        hot_ptr,
        hot_end,
        stack_limit,
        depth_max,
        heap_start,
        heap_end: rw_vaddr + memsz,
    };
    let mut b: Vec<u8> = Vec::with_capacity(rw_off as usize);
    // ---- Elf64_Ehdr ----
    b.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0x00]);
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    b.extend_from_slice(&1u32.to_le_bytes()); // e_version
    b.extend_from_slice(&entry.to_le_bytes());
    b.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    b.extend_from_slice(&0u64.to_le_bytes()); // e_shoff（无节头，运行不需）
    b.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    b.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
    b.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize（惯例值）
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    debug_assert_eq!(b.len(), 64);
    // ---- Phdr #0：PT_LOAD R|X，全文件（含尾垫零——RW 偏移对齐的副产品）----
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b.extend_from_slice(&0u64.to_le_bytes()); // p_offset
    b.extend_from_slice(&BASE.to_le_bytes());
    b.extend_from_slice(&BASE.to_le_bytes());
    b.extend_from_slice(&rw_off.to_le_bytes());
    b.extend_from_slice(&rw_off.to_le_bytes());
    b.extend_from_slice(&0x1000u64.to_le_bytes());
    // ---- Phdr #1：PT_LOAD R|W，纯 bss ----
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
    b.extend_from_slice(&rw_off.to_le_bytes());
    b.extend_from_slice(&rw_vaddr.to_le_bytes());
    b.extend_from_slice(&rw_vaddr.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes()); // filesz = 0
    b.extend_from_slice(&memsz.to_le_bytes());
    b.extend_from_slice(&0x1000u64.to_le_bytes());
    debug_assert_eq!(b.len() as u64, HDR);
    // ---- 代码 + rodata + 垫零 ----
    b.extend_from_slice(body);
    b.resize(rw_off as usize, 0);
    (b, lay)
}

/// A64 双段映像（D235 幕二一——单段尖刺长成正式写出器；p_align=0x10000 页全兼容：
/// vaddr≡offset (mod 0x10000)——4K/16K/64K 页内核统一可载，取证档 binfmt_elf.c
/// maximum_alignment verbatim 背书）。槽位＝A64Layout 五槽＋堆（纯 bss）。
pub struct A64Image {
    pub bytes: Vec<u8>,
    pub lay: super::runtime_a64::A64Layout,
}

pub fn build_a64(entry: u64, body: &[u8], heap: u64) -> A64Image {
    let rx_filesz = HDR_A64 + body.len() as u64;
    let rw_off = (rx_filesz + 0xFFFF) & !0xFFFFu64;
    let rw_vaddr = BASE + rw_off;
    let argc = rw_vaddr;
    let argv = argc + 8;
    let envp = argv + 8;
    let bump = envp + 8;
    let heap_start = bump + 8;
    let heap_end = heap_start + 8;
    // D257-2b 十六槽表＋D316 CurInfo@128；堆基＝rw+144（无 Globals 面——rt 镜像路）
    let heap_base = rw_vaddr + A64_GLOBALS_OFF;
    let memsz = heap_base - rw_vaddr + heap;
    let mut b: Vec<u8> = Vec::with_capacity(rw_off as usize);
    b.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0x00]);
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    b.extend_from_slice(&1u32.to_le_bytes()); // e_version
    b.extend_from_slice(&entry.to_le_bytes());
    b.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    b.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    b.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    b.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
    b.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    assert_eq!(b.len(), 64);
    b.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b.extend_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b.extend_from_slice(&0u64.to_le_bytes()); // p_offset
    b.extend_from_slice(&BASE.to_le_bytes()); // p_vaddr
    b.extend_from_slice(&BASE.to_le_bytes()); // p_paddr
    b.extend_from_slice(&rx_filesz.to_le_bytes());
    b.extend_from_slice(&rx_filesz.to_le_bytes());
    b.extend_from_slice(&0x1_0000u64.to_le_bytes()); // p_align
    b.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b.extend_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
    b.extend_from_slice(&rw_off.to_le_bytes());
    b.extend_from_slice(&rw_vaddr.to_le_bytes());
    b.extend_from_slice(&rw_vaddr.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes()); // filesz＝纯 bss
    b.extend_from_slice(&memsz.to_le_bytes());
    b.extend_from_slice(&0x1_0000u64.to_le_bytes());
    assert_eq!(b.len() as u64, HDR_A64);
    b.extend_from_slice(body);
    b.resize(rw_off as usize, 0);
    A64Image {
        bytes: b,
        lay: super::runtime_a64::A64Layout {
            rw_vaddr,
            argc,
            argv,
            envp,
            bump,
            heap_start,
            heap_end,
            depth: rw_vaddr + 56,
            try_sp: rw_vaddr + 48,
            err_ptr: rw_vaddr + 64,
            err_len: rw_vaddr + 72,
            err_code_a: rw_vaddr + 80,
            err_code_l: rw_vaddr + 88,
            try_base: rw_vaddr + 96,
            stack_limit: rw_vaddr + A64_STACK_LIMIT_OFF,
            cur_line: rw_vaddr + A64_CURLINE_OFF,
            cur_info: rw_vaddr + A64_CURINFO_OFF,
            depth_max: rw_vaddr + A64_DEPTH_MAX_OFF,
            heap_base,
            heap_cap: heap_base + heap,
            heap_limit: heap_base + heap.max(super::runtime_a64::HEAP_LIMIT_A64),
        },
    }
}

/// A64 头长（ehdr＋2 phdr——双段起）
pub const HDR_A64: u64 = 64 + 56 * 2;

/// A64 双段映像·选择器固定 RW 基座（D254 幕一——选择器路径专用）：RW 地址
/// 不随 body 长度漂移（选择器发射期即可定址 Globals／rodata），16K/64K 页全对齐。
/// D257-1 起基座 0x100_0000（16 MiB——按「词法器级大帧自编译」定）；D385 起基座
/// **0x400_0000（64 MiB）**：cgen.tsnow 的选择器体在 2.112 时已是 17.7 MiB，自交叉
/// 越过 16 MiB 体帽而无人察觉（ignore 围栏未跑）。基座只要保持 64K 对齐、RW＋堆帽
/// 在 4 GiB 内，`load_addr` 的指令条数与形不随基座变（变的只是立即数）。体帽由
/// `a64_selector_headroom` 围栏常驻把守（余量 <25% 即红）。
/// D257-1 乙案：**尾垫退役**——RW 段纯 bss（p_filesz=0），装载器不读文件（Linux
/// `elf_map`「a segment with zero filesize is perfectly valid」／qemu `load_elf_image`
/// 同判——D257-1 取证 §3.4），产物＝体尺寸（x86 同形）。
/// 槽位＝A64Layout 七槽（rw+0..56）＋Globals（rw+64 起，globals 字节）＋堆
/// （纯 bss 同 build_a64，帽 1.85 GiB）。镜像侧 a64建像64 仍走 build_a64 计算形
/// ——D252 逐字节对拍面不受影响。
pub const RW_OFF_FIXED: u64 = 0x400_0000;

pub fn build_a64_rw_fixed(entry: u64, body: &[u8], globals: u64, heap: u64) -> A64Image {
    let rx_filesz = HDR_A64 + body.len() as u64;
    let rw_off: u64 = RW_OFF_FIXED;
    assert!(rx_filesz <= rw_off, "选择器体越 64MiB 护栏（rx={rx_filesz}）");
    let rw_vaddr = BASE + rw_off;
    let argc = rw_vaddr;
    let argv = argc + 8;
    let envp = argv + 8;
    let bump = envp + 8;
    let heap_start = bump + 8;
    let heap_end = heap_start + 8;
    let try_sp = heap_end + 8;
    let err_ptr = try_sp + 8;
    let err_len = err_ptr + 8;
    let err_code_a = err_len + 8;
    let err_code_l = err_code_a + 8;
    let try_base = err_code_l + 8;
    // 堆基＝Globals 后（值形——曾 heap_end+8 槽址形＝rw+48 与 TrySp 撞——D257-2b 纠）
    let globals_base = rw_vaddr + A64_GLOBALS_OFF;
    debug_assert_eq!(globals_base, rw_vaddr + A64_GLOBALS_OFF);
    let memsz = globals_base - rw_vaddr + globals + heap;
    // Globals 阵列（g×16 B/槽）——rw+128（D257-2b 十六槽表；曾 rw+64 七槽表——
    // 槽阵亦须表尾对齐——D254 幕三·甲律）
    let mut b: Vec<u8> = Vec::with_capacity(HDR_A64 as usize + body.len());
    b.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0x00]);
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&183u16.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&entry.to_le_bytes());
    b.extend_from_slice(&64u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&56u16.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(b.len(), 64);
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&BASE.to_le_bytes());
    b.extend_from_slice(&BASE.to_le_bytes());
    b.extend_from_slice(&rx_filesz.to_le_bytes());
    b.extend_from_slice(&rx_filesz.to_le_bytes());
    b.extend_from_slice(&0x1_0000u64.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&6u32.to_le_bytes());
    b.extend_from_slice(&rw_off.to_le_bytes());
    b.extend_from_slice(&rw_vaddr.to_le_bytes());
    b.extend_from_slice(&rw_vaddr.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&memsz.to_le_bytes());
    b.extend_from_slice(&0x1_0000u64.to_le_bytes());
    assert_eq!(b.len() as u64, HDR_A64);
    b.extend_from_slice(body);
    A64Image {
        bytes: b,
        lay: super::runtime_a64::A64Layout {
            rw_vaddr,
            argc,
            argv,
            envp,
            bump,
            heap_start,
            heap_end,
            depth: rw_vaddr + 56,
            try_sp,
            err_ptr,
            err_len,
            err_code_a,
            err_code_l,
            try_base,
            stack_limit: rw_vaddr + A64_STACK_LIMIT_OFF,
            cur_line: rw_vaddr + A64_CURLINE_OFF,
            cur_info: rw_vaddr + A64_CURINFO_OFF,
            depth_max: rw_vaddr + A64_DEPTH_MAX_OFF,
            heap_base: globals_base + globals,
            heap_cap: globals_base + globals + heap,
            heap_limit: globals_base + globals + heap.max(super::runtime_a64::HEAP_LIMIT_A64),
        },
    }
}

/// 选择器 Globals 基址（rw+128——D257-2b 十六槽表（128 B）之后；build_a64_rw_fixed 同位。
/// 原 64：七槽后 Globals——尝试族六槽（TrySp@48 已在原表空位，ErrPtr/ErrLen/ErrCodeA/
/// ErrCodeL/TryBase@64..96）进表，表扩 64→128）
pub const A64_GLOBALS_OFF: u64 = 144;

/// D291：栈字节护栏界槽（rw+112——种子槽 @104 之后的空位；_start 存初始 sp−预算，
/// 语言函数序言帧分配后验界）。三处布局构造（build_a64/build_a64_rw_fixed/
/// cgen_a64 compile_sel）同源此常数。
pub const A64_STACK_LIMIT_OFF: u64 = 112;

/// **D316：当前帧 ProtoInfo 指针槽**（rw+128——D285 种子槽 @104 与 D291 栈界 @112／
/// D315 CurLine @120 之后的空位；Globals 基随之 128→144，仍 16B 对齐）。
/// `bg_call` 切换、`L_RTCALL` 同律、接住记录同存同还；`L_DIE_HARD` 走链时以本槽
/// 作 die 帧名/锚表基；0＝手工装机器码无元数据，不印栈。
pub const A64_CURINFO_OFF: u64 = 128;

/// **D315（原 D312 尝试）：当前源码行槽**（rw+120——D291 栈界槽 @112 之后的空位；`Ins::Line`
/// 站点写入，`die_hard` 等价物拼「（第 N 行）」尾）。
///
/// 与 x86 `DataSym::CurLine`（D064）语义同构：A64 无 `DataSym` 体系，槽址由
/// `BASE + RW_OFF_FIXED + A64_CURLINE_OFF` 直算（与 `A64_STACK_LIMIT_OFF` 同式）。
/// **接住路径不读此槽**（x86 同律——`die_hard` 只在硬死路径追加行号尾）。
pub const A64_CURLINE_OFF: u64 = 120;

/// **D385：帧数档位槽**（rw+136——CurInfo@128 之后、Globals@144 之前的对齐填充位，
/// 布局零变化）。`_start` 的 L_STK_INIT 按 `TANSNOW_DEPTH` 写入，缺省 2000；
/// `bg_call`／`L_RTCALL` 以此为界，**0＝未设＝语言缺省 2000**（纯运行时镜像手工装
/// MAIN、无入口初始化——零初始化照常）。与 x86 `DataSym::DepthMax` 同律。
pub const A64_DEPTH_MAX_OFF: u64 = 136;
