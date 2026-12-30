//! D234 aarch64 首站（M-A0 尖刺）——A64 编码器黄金＋A64 迷你模拟器＋ELF 结构＋冒烟真跑。
//!
//! 三支柱（x86 phase4 同法——结构断言／独立实现黄金／模拟器执行裁决）：
//! ①keystone 黄金逐形（pip 独立汇编器开发期生成后固化为本文件静态表；原生成脚本
//!   不入库——表即事实源；测试零外部依赖）；②ELF64 AARCH64 逐字段断言（单段尖刺映像——
//!   M0 同构）；③A64 迷你模拟器执行（白名单解码与 encode_a64 形集锁定步）。
//!
//! 真内核验证：外审修复批／之九（H12）起 `a64_qemu_independent_smoke` 经 WSL 内
//! qemu-aarch64-static 真执行冒烟 ELF（独立二进制面，不再仅靠同源迷你模拟器）；
//! 其余 264 项执行裁决仍由模拟器承担（逐项 qemu 化记债）。


mod common;

use std::collections::{HashMap, HashSet};
use tansnow::native::encode_a64::{self as e, C64, PairMode, R64};

// ==================== ① keystone 黄金逐形 ====================

/// 标量形黄金表（keystone @ BASE=0x400000——开发期生成后固化的静态表；原生成脚本不入库）
/// 单一事实源：黄金逐形测试与 A64 解码步共用（防两表漂移）。
fn golden_scalar_cases() -> Vec<(&'static str, u32, u32)> {
    vec![
        // (名, 我方编码, keystone 黄金)
        ("movz64_0", e::movz64(R64::X0, 1, 0), 0xD2800020),
        ("movz64_hw1", e::movz64(R64::X1, 0x1234, 1), 0xD2A24681),
        ("movk64_hw2", e::movk64(R64::X1, 0x5678, 2), 0xF2CACF01),
        ("mov_reg", e::mov_reg64(R64::X3, R64::X4), 0xAA0403E3),
        ("mov_from_sp", e::mov_sp64(R64::X1), 0x910003E1),
        ("add_imm", e::add_imm64(R64::X5, R64::X6, 0x999, false), 0x912664C5),
        ("add_imm_sh12", e::add_imm64(R64::X5, R64::X6, 0x999, true), 0x916664C5),
        ("sub_imm", e::sub_imm64(R64::X10, R64::X10, 1, false), 0xD100054A),
        ("add_reg", e::add_reg64(R64::X7, R64::X8, R64::X9), 0x8B090107),
        ("cmp_imm", e::cmp_imm64(R64::X10, 10), 0xF100295F),
        ("cmp_reg", e::cmp_reg64(R64::X10, R64::X9), 0xEB09015F),
        ("svc0", e::svc(0), 0xD4000001),
        ("ret", e::ret(), 0xD65F03C0),
        ("stp_pre", e::stp64(R64::X29, R64::X30, R64::Sp, -16, PairMode::Pre), 0xA9BF7BFD),
        ("ldp_post", e::ldp64(R64::X29, R64::X30, R64::Sp, 16, PairMode::Post), 0xA8C17BFD),
        ("stp_off", e::stp64(R64::X0, R64::X1, R64::Sp, 8, PairMode::Off), 0xA90087E0),
        ("ldp_off", e::ldp64(R64::X2, R64::X3, R64::Sp, 8, PairMode::Off), 0xA9408FE2),
        ("str_x", e::str64(R64::X10, R64::Sp, 0), 0xF90003EA),
        ("ldr_x", e::ldr64(R64::X10, R64::Sp, 0), 0xF94003EA),
        ("str_x_imm", e::str64(R64::X4, R64::X5, 16), 0xF90008A4),
        ("ldr_x_imm", e::ldr64(R64::X4, R64::X5, 16), 0xF94008A4),
        ("udiv", e::udiv64(R64::X1, R64::X2, R64::X3), 0x9AC30841),
        ("msub", e::msub64(R64::X15, R64::X14, R64::X13, R64::X0), 0x9B0D81CF),
        ("mul", e::mul64(R64::X1, R64::X2, R64::X3), 0x9B037C41),
        ("strb_w", e::strb32(R64::X13, R64::X11, 0), 0x3900016D),
        ("sub_reg", e::sub_reg64(R64::X7, R64::X8, R64::X9), 0xCB090107),
        ("ldr_sp_imm", e::ldr64(R64::X2, R64::Sp, 8), 0xF94007E2),
        ("str_x0", e::str64(R64::X0, R64::X9, 0), 0xF9000120),
        // 幕二续 A 三新形（keystone 开发期固化值）
        ("ldrb_w", e::ldrb32(R64::X9, R64::X0, 0), 0x39400009),
        ("ldrb_imm", e::ldrb32(R64::X10, R64::X1, 3), 0x39400C2A),
        ("ldrb_max", e::ldrb32(R64::X11, R64::X0, 4095), 0x397FFC0B),
        ("ubfx_6_2", e::ubfx64(R64::X9, R64::X9, 6, 2), 0xD3461D29),
        ("ubfx_6_2_b", e::ubfx64(R64::X10, R64::X11, 6, 2), 0xD3461D6A),
        ("and_align16", e::and_align16(R64::X0, R64::X0), 0x927CEC00),
        // 幕二续 B（keystone 开发期固化值——幕二续 B 组）
        ("asr_63", e::asr64(R64::X4, R64::X0, 63), 0x937FFC04),
        ("neg_alias", e::sub_reg64(R64::X9, R64::Zr, R64::X9), 0xCB0903E9),
        ("cmp_xzr", e::cmp_reg64(R64::X9, R64::Zr), 0xEB1F013F),
        ("cmp_reg_b", e::cmp_reg64(R64::X26, R64::X24), 0xEB18035F),
        // D257-4 编码补钉族（此前仅在「emu 同源」面验证——真机矩阵实锤三处非法）：
        // 值由 ARM DDI 0602 位域手算＋qemu 7.2 真机执行双向核验
        ("lslv", e::lslv64(R64::X1, R64::X2, R64::X3), 0x9AC3_2041),
        ("lsrv", e::lsrv64(R64::X1, R64::X2, R64::X3), 0x9AC3_2441),
        // D257-3a 子批 1b：ASRV（op2=10）——左移溢出回读法依赖（ARM DDI 0602 C6.2.21）
        ("asrv", e::asrv64(R64::X1, R64::X2, R64::X3), 0x9AC3_2841),
        ("smulh", e::smulh64(R64::X1, R64::X2, R64::X3), 0x9B43_7C41),
        ("umulh", e::umulh64(R64::X1, R64::X2, R64::X3), 0x9BC3_7C41),
        ("fmov_d_gpr", e::fmov_d_gpr(0, R64::X1), 0x9E67_0020),
        ("fmov_gpr_d", e::fmov_gpr_d(R64::X0, 1), 0x9E66_0020),
        ("clz", e::clz64(R64::X1, R64::X2), 0xDAC0_1041),
        ("sdiv", e::sdiv64(R64::X1, R64::X2, R64::X3), 0x9AC3_0C41),
        ("adds", e::adds64(R64::X1, R64::X2, R64::X3), 0xAB03_0041),
        ("subs", e::subs64(R64::X1, R64::X2, R64::X3), 0xEB03_0041),
        ("adcs", e::adcs64(R64::X1, R64::X2, R64::X3), 0xBA03_0041),
        ("cset_eq", e::cset64(R64::X1, C64::Eq), 0x9A9F_17E1),
        ("fadd", e::fadd_d(2, 0, 1), 0x1E61_2802),
        ("fsub", e::fsub_d(2, 0, 1), 0x1E61_3802),
        ("fmul", e::fmul_d(2, 0, 1), 0x1E61_0802),
        ("fdiv", e::fdiv_d(2, 0, 1), 0x1E61_1802),
        ("fneg", e::fneg_d(2, 0), 0x1E61_4002),
        ("fcmp", e::fcmp_d(0, 1), 0x1E61_2000),
        ("scvtf", e::scvtf_d(1, R64::X0), 0x9E62_0001),
        ("eor", e::eor_reg64(R64::X1, R64::X2, R64::X3), 0xCA03_0041),
        ("orr", e::orr_reg64(R64::X1, R64::X2, R64::X3), 0xAA03_0041),
        ("and", e::and_reg64(R64::X1, R64::X2, R64::X3), 0x8A03_0041),
        ("ands_lsl0", e::ands_lsl0(R64::X13, R64::X10), 0xEA0A_03ED),
        ("madd", e::madd64(R64::X1, R64::X2, R64::X3, R64::X4), 0x9B03_1041),
        // D257-6：FCVTZS（真机裁决 2.75→2；sf=1/type=01）
        ("fcvtzs", e::fcvtzs64(R64::X1, 0), 0x9E78_0001),
        // D257-5 第四枚（真机裁决：0xB8＝STUR 非缩放，off 非 0 即错位）
        ("strw4", e::strw32(R64::X1, R64::X2, 4), 0xB900_0441),
        ("strw0", e::strw32(R64::X13, R64::X11, 0), 0xB900_016D),
        ("ldrw4", e::ldrw32(R64::X1, R64::X2, 4), 0xB940_0441),
    ]
}

/// 标量形黄金逐形相等（keystone 开发期静态表）
#[test]
fn a64_golden_scalar() {
    let cases = golden_scalar_cases();
    for (name, ours, gold) in &cases {
        assert_eq!(ours, gold, "黄金不符：{name}（我方 {ours:08X} keystone {gold:08X}）");
    }
}

/// 分支形黄金（偏移几何与 keystone 生成时一致：+12 字节正向／-4 反向）
#[test]
fn a64_golden_branch() {
    let cases: Vec<(&str, u32, u32)> = vec![
        ("b_fwd", e::b(12), 0x14000003),
        ("bl_fwd", e::bl(12), 0x94000003),
        ("b_eq", e::bcond(C64::Eq, 12), 0x54000060),
        ("b_le", e::bcond(C64::Le, 12), 0x5400006D),
        ("b_ne_bwd", e::bcond(C64::Ne, -4), 0x54FFFFE1),
        ("cbz_fwd", e::cbz64(R64::X0, 12), 0xB4000060),
        ("cbnz_fwd", e::cbnz64(R64::X9, 12), 0xB5000069),
        ("b_cs", e::bcond(C64::Cs, 12), 0x54000062),
        ("b_cc", e::bcond(C64::Cc, 12), 0x54000063),
    ];
    for (name, ours, gold) in &cases {
        assert_eq!(ours, gold, "黄金不符：{name}");
    }
}

// ==================== ② A64 迷你模拟器（白名单解码与 encode_a64 锁定步） ====================

const BASE: u64 = 0x400_000;
const STACK_TOP: u64 = 0x7FFF_FFE0_0000;
const STACK_SIZE: usize = 0x80_0000; // D291：4→8 MiB（与真机同量级——栈界在域内可触发）；越域仍 panic「访存越域」
const RW_LIMIT: usize = 0x400_0000; // 模拟堆上限 64MB（RW 按触懒增长；brk 越之＝失败返回原值）
/// D385：运行时自管栈的 mmap 专区（入口栈之下 64 MiB；自顶向下分配、按需取用）
const MMAP_TOP: u64 = STACK_TOP - STACK_SIZE as u64;
const MMAP_SIZE: u64 = 64 << 20;
const FUEL: u64 = 1_000_000;

#[derive(Clone)]
struct A64Emu {
    img: Vec<u8>,
    rw: Vec<u8>, // RW 段（bss 零页＋brk 扩展区——按触懒增长，上限 64MB）
    rw_vaddr: u64,
    stack: Vec<u8>,
    stack_lo: u64,
    /// D385：mmap 专区已取用部分 [mmap_top, MMAP_TOP) 与最近一次映射；
    /// mmap_fail 拧到 true 时 mmap 回 −ENOMEM（裁决运行时的回退路径）
    mmap: Vec<u8>,
    mmap_top: u64,
    mmap_last: Option<(u64, u64)>,
    mmap_fail: bool,
    regs: [u64; 31], // x0..x30（31 号按形解释，不入此表）
    sp: u64,
    pc: u64,
    /// pc 尾迹环形缓冲（D235 三板斧——排障 pc 快照）
    trail: [u64; 512],
    trail_pos: usize,
    n: bool,
    z: bool,
    c: bool,
    v: bool,
    out: Vec<u8>,
    brk: u64,        // 现行 break（初始＝RW memsz 尾——内核 mm->brk 同位）
    brk_limit: u64,  // 模拟堆上限（越之＝brk 失败返回原值——内核语义）
    /// D244：文件系统写入面夹具（平面 vfs＋目录集＋fd 表——x86 模拟器同型）
    /// D245：键一律绝对路径（相对路径经 cwd 归一）；links＝符号链接表
    vfs: HashMap<String, Vec<u8>>,
    dirs: HashSet<String>,
    links: HashMap<String, String>,
    cwd: String,
    fds: Vec<Option<FdEntry>>,
    /// 短写围栏开关：每次 write 至多 1 字节——验证 rt_fs_write 续写环
    short_write: bool,
    /// D246：标准输入（fd 0）与读游标——read(0) 消费；0＝EOF
    stdin: Vec<u8>,
    stdin_pos: usize,
    /// D248：嵌套执行（execve 供图）燃料——子体独立计步（x86 模拟器同构）
    child_fuel: u64,
    /// D249：进程面——pending 惰性子队列／已收出口码／fd1 重定向／pid 计数
    pending: Vec<(u64, A64Emu)>,
    child_codes: std::collections::HashMap<u64, i64>,
    stdio_pipe: std::collections::HashMap<u64, std::rc::Rc<std::cell::RefCell<Vec<u8>>>>,
    next_pid: u64,
    /// 子上下文标记（clone 后的执行体——真内核 fork 子；语义面与主上下文同）
    in_child: bool,
    /// V 栈浮点寄存器（d0-d31 位形——D255-1 浮点标量面；f64 位形即 u64）
    vregs: [u64; 32],
}

fn put_u64(s: &mut [u8], off: usize, v: u64) {
    s[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(s: &mut [u8], off: usize, v: u32) {
    s[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

struct FdEntry {
    path: String,
    pos: usize,
    /// D245：O_DIRECTORY 打开的目录 fd（read 拒／getdents 走它）
    dir: bool,
    /// getdents64 批游标（跨调用续读——内核 d_off 同构）
    dent_cursor: usize,
    /// D249：管道端＝共享缓冲 Rc（bool＝写端）——运行面单管道捕获
    pipe: Option<(std::rc::Rc<std::cell::RefCell<Vec<u8>>>, bool)>,
}

impl Clone for FdEntry {
    fn clone(&self) -> Self {
        FdEntry {
            path: self.path.clone(),
            pos: self.pos,
            dir: self.dir,
            dent_cursor: self.dent_cursor,
            pipe: self.pipe.clone(),
        }
    }
}

enum Step {
    Next,
    Exit(i64),
}

impl A64Emu {
    fn new(img: Vec<u8>) -> Self {
        let mut m = A64Emu::new_kernel(img, &[]);
        m.pc = BASE + HDR; // 单段尖刺（结构测试）——入口固定
        m
    }

    /// 内核态构造：解析双段 phdr＋create_elf_tables 同构初始栈
    /// （[sp]=argc、argv 表＋NULL、envp 表＋NULL、auxv 至 AT_NULL；字符串低位）
    fn new_kernel(img: Vec<u8>, args: &[&str]) -> Self {
        Self::new_kernel_env(img, args, &[])
    }

    /// D247：带 envp 的内核态构造（`名=值` 字节串——快照词典围栏用）
    fn new_kernel_env(img: Vec<u8>, args: &[&str], envs: &[&[u8]]) -> Self {
        // RW 段解析（phnum@56、phdr@64：每 56 字节——flags=6 的 PT_LOAD）
        let phnum = u16::from_le_bytes([img[56], img[57]]) as usize;
        let mut rw_vaddr = 0u64;
        let mut rw_memsz = 0u64;
        for i in 0..phnum {
            let o = 64 + i * 56;
            let flags = u32::from_le_bytes(img[o + 4..o + 8].try_into().unwrap());
            if flags == 6 {
                rw_vaddr = u64::from_le_bytes(img[o + 16..o + 24].try_into().unwrap());
                rw_memsz = u64::from_le_bytes(img[o + 40..o + 48].try_into().unwrap());
            }
        }
        let brk0 = if rw_vaddr == 0 { BASE } else { rw_vaddr + rw_memsz };
        let entry = u64::from_le_bytes(img[24..32].try_into().unwrap());
        let mut m = A64Emu {
            img,
            rw: vec![0; 4096], // 头/全局槽初盖 4KB；RW 其余按首触在 mem_slice 扩（上限 RW_LIMIT）
            rw_vaddr,
            stack: vec![0; STACK_SIZE],
            stack_lo: STACK_TOP - STACK_SIZE as u64,
            mmap: Vec::new(),
            mmap_top: MMAP_TOP,
            mmap_last: None,
            mmap_fail: false,
            regs: [0; 31],
            sp: 0,
            pc: entry,
            trail: [0; 512],
            trail_pos: 0,
            n: false,
            z: false,
            c: false,
            v: false,
            out: Vec::new(),
            brk: brk0,
            brk_limit: rw_vaddr + RW_LIMIT as u64,
            vfs: HashMap::new(),
            dirs: HashSet::new(),
            links: HashMap::new(),
            cwd: "/".to_string(),
            fds: Vec::new(),
            short_write: false,
            stdin: Vec::new(),
            stdin_pos: 0,
            child_fuel: 4_000_000,
            pending: Vec::new(),
            child_codes: HashMap::new(),
            stdio_pipe: HashMap::new(),
            next_pid: 0,
            in_child: false,
            vregs: [0; 32],
        };
        // 初始栈：字符串低位、指针表高位、argc 在 sp（16 对齐）
        let mut pos = STACK_TOP as i64;
        let str_bytes: i64 = args.iter().map(|a| a.len() as i64 + 1).sum::<i64>()
            + envs.iter().map(|e| e.len() as i64 + 1).sum::<i64>();
        pos -= str_bytes;
        let mut sa = pos as u64;
        let mut addrs = Vec::new();
        for a in args {
            m.stack[(sa - m.stack_lo) as usize..(sa - m.stack_lo) as usize + a.len()]
                .copy_from_slice(a.as_bytes());
            m.stack[(sa - m.stack_lo) as usize + a.len()] = 0;
            addrs.push(sa);
            sa += a.len() as u64 + 1;
        }
        let mut env_addrs = Vec::new();
        for e in envs {
            m.stack[(sa - m.stack_lo) as usize..(sa - m.stack_lo) as usize + e.len()]
                .copy_from_slice(e);
            m.stack[(sa - m.stack_lo) as usize + e.len()] = 0;
            env_addrs.push(sa);
            sa += e.len() as u64 + 1;
        }
        let slots = 1 + (args.len() + 1) + (envs.len() + 1) + 2; // argc＋argv＋NULL＋envp＋NULL＋AT_NULL 对
        pos -= slots as i64 * 8;
        let table = pos & !15;
        let mut w = |i: u64, v: u64| {
            let o = (table as u64 + i * 8 - m.stack_lo) as usize;
            m.stack[o..o + 8].copy_from_slice(&v.to_le_bytes());
        };
        w(0, args.len() as u64);
        for (i, a) in addrs.iter().enumerate() {
            w(1 + i as u64, *a);
        }
        w(1 + args.len() as u64, 0); // argv NULL
        for (i, e) in env_addrs.iter().enumerate() {
            w(2 + args.len() as u64 + i as u64, *e);
        }
        w(2 + args.len() as u64 + envs.len() as u64, 0); // envp NULL
        w(3 + args.len() as u64 + envs.len() as u64, 0); // auxv AT_NULL 键
        w(4 + args.len() as u64 + envs.len() as u64, 0); // auxv AT_NULL 值
        m.sp = table as u64;
        m
    }

    /// D249：惰性子进程跑至完成（x86 run_child 同构）——独立燃料；Step::Exit
    /// ＝子终止（含 execve 替换语义）；Err＝子 die 面（exit 127——x86 同判）
    fn run_child(&mut self, pid: u64, mut c: A64Emu) -> i64 {
        c.in_child = true;
        let mut fuel = c.child_fuel;
        let code = loop {
            match c.step(&mut fuel) {
                Ok(Step::Exit(code)) => break code,
                Ok(Step::Next) => {}
                Err(_) => break 127,
            }
        };
        let _ = pid;
        code
    }

    fn rd(&self, r: u32) -> u64 {
        if r == 31 { 0 } else { self.regs[r as usize] }
    }

    fn wr(&mut self, r: u32, v: u64) {
        if r != 31 {
            self.regs[r as usize] = v;
        }
    }

    /// 取基址（load/store 与加/减立即值域：31＝SP）
    fn base(&self, r: u32) -> u64 {
        if r == 31 { self.sp } else { self.regs[r as usize] }
    }

    fn mem_read64(&mut self, a: u64) -> u64 {
        u64::from_le_bytes(self.mem_slice(a, 8).try_into().unwrap())
    }

    fn mem_write64(&mut self, a: u64, v: u64) {
        let s = self.mem_slice(a, 8);
        s.copy_from_slice(&v.to_le_bytes());
    }

    fn mem_read32(&mut self, a: u64) -> u32 {
        u32::from_le_bytes(self.mem_slice(a, 4).try_into().unwrap())
    }

    fn mem_write32(&mut self, a: u64, v: u32) {
        let s = self.mem_slice(a, 4);
        s.copy_from_slice(&v.to_le_bytes());
    }

    fn read_bytes(&mut self, a: u64, n: usize) -> Vec<u8> {
        self.mem_slice(a, n).to_vec()
    }

    /// D244：读 NUL 终结 C 串（路径 syscall 用；上限 4096——越界即截断夹具）
    fn read_cstr(&mut self, a: u64) -> String {
        let mut v = Vec::new();
        let mut p = a;
        while v.len() < 4096 {
            let b = self.mem_slice(p, 1)[0];
            if b == 0 {
                break;
            }
            v.push(b);
            p += 1;
        }
        String::from_utf8_lossy(&v).to_string()
    }

    /// D245：路径解析——相对路径接 cwd；'.'／'..' 归一；键恒为绝对形
    fn resolve(&self, p: &str) -> String {
        let joined = if p.starts_with('/') {
            p.to_string()
        } else if self.cwd == "/" {
            format!("/{}", p)
        } else {
            format!("{}/{}", self.cwd, p)
        };
        let mut out: Vec<&str> = Vec::new();
        for seg in joined.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                out.pop();
                continue;
            }
            out.push(seg);
        }
        format!("/{}", out.join("/"))
    }

    /// 绝对路径的父目录（"/a" → "/"；"/" → None）
    fn parent_of(p: &str) -> Option<String> {
        if p == "/" {
            return None;
        }
        match p.rsplit_once('/') {
            Some(("", _)) => Some("/".to_string()),
            Some((d, _)) => Some(d.to_string()),
            None => None,
        }
    }

    /// stat 语义（nofollow=false 跟随符号链接一次）：→ (mode, size)
    fn stat_of(&self, p: &str, nofollow: bool) -> (Option<u32>, u64) {
        if let Some(t) = self.links.get(p) {
            if nofollow {
                return (Some(0xA1FF), t.len() as u64); // S_IFLNK|0777
            }
            let tgt = if t.starts_with('/') {
                self.resolve(t)
            } else {
                let parent = A64Emu::parent_of(p).unwrap_or_else(|| "/".to_string());
                self.resolve(&format!("{}/{}", parent, t))
            };
            return self.stat_of(&tgt, true);
        }
        if self.dirs.contains(p) {
            return (Some(0x41ED), 4096); // S_IFDIR|0755
        }
        if let Some(v) = self.vfs.get(p) {
            return (Some(0x81A4), v.len() as u64); // S_IFREG|0644
        }
        (None, 0)
    }

    /// 目录项（名字, d_type）："."/".." 由调用方补——内核也返回它们
    fn dir_children(&self, dir: &str) -> Vec<(String, u8)> {
        let mut v: Vec<(String, u8)> = Vec::new();
        for (p, ty) in self
            .vfs
            .keys()
            .map(|p| (p, 8u8))
            .chain(self.dirs.iter().map(|p| (p, 4u8)))
            .chain(self.links.keys().map(|p| (p, 10u8)))
        {
            if A64Emu::parent_of(p).as_deref() == Some(dir) {
                v.push((p.rsplit('/').next().unwrap_or("").to_string(), ty));
            }
        }
        v
    }

    /// 写 asm-generic struct stat（128 B）——偏移锚：st_mode@16、st_size@48
    fn write_stat(&mut self, a: u64, mode: u32, size: u64) {
        let s = self.mem_slice(a, 128);
        for b in s.iter_mut() {
            *b = 0;
        }
        put_u64(s, 0, 1); // st_dev
        put_u64(s, 8, 1); // st_ino
        put_u32(s, 16, mode); // st_mode
        put_u32(s, 20, 1); // st_nlink
        put_u32(s, 24, 0); // st_uid
        put_u32(s, 28, 0); // st_gid
        put_u64(s, 32, 0); // st_rdev
        put_u64(s, 40, 0); // __pad1
        put_u64(s, 48, size); // st_size
        put_u32(s, 56, 4096); // st_blksize
        put_u32(s, 60, 0); // __pad2
        put_u64(s, 64, size.div_ceil(512)); // st_blocks
        put_u64(s, 72, 0); // st_atime
        put_u64(s, 80, 0); // st_atime_nsec
        put_u64(s, 88, 1_700_000_000); // st_mtime（D284 确定性夹具）
        put_u64(s, 96, 500_000_000); // st_mtime_nsec
        put_u64(s, 104, 0); // st_ctime
        put_u64(s, 112, 0); // st_ctime_nsec
        put_u32(s, 120, 0); // __unused4
        put_u32(s, 124, 0); // __unused5
    }

    fn mem_slice(&mut self, a: u64, n: usize) -> &mut [u8] {
        if a >= BASE && a.wrapping_add(n as u64) <= BASE + self.img.len() as u64 {
            let i = (a - BASE) as usize;
            &mut self.img[i..i + n]
        } else if a >= self.rw_vaddr && a.wrapping_add(n as u64) <= self.rw_vaddr + RW_LIMIT as u64 {
            let i = (a - self.rw_vaddr) as usize;
            if self.rw.len() < i + n {
                self.rw.resize(i + n, 0);
            }
            &mut self.rw[i..i + n]
        } else if a >= self.mmap_top && a.wrapping_add(n as u64) <= MMAP_TOP {
            let i = (a - self.mmap_top) as usize;
            &mut self.mmap[i..i + n]
        } else if a >= self.stack_lo && a.wrapping_add(n as u64) <= self.stack_lo + STACK_SIZE as u64 {
            let i = (a - self.stack_lo) as usize;
            &mut self.stack[i..i + n]
        } else {
            let o = (self.pc - 4 - BASE) as usize;
            let w = u32::from_le_bytes(self.img[o..o + 4].try_into().unwrap());
            // D255 排障：X19–X26 全打（divmod 寄存器生命面）
            panic!(
                "访存越域：{a:#x}（{n} 字节；pc={:#x} sp={:#x} w={w:08X}；x19={:x} x20={:x} x21={:x} x22={:x} x11={:x} x24={:x} x25={:x} x26={:x} x27={:x} x28={:x}）",
                self.pc, self.sp, self.regs[19], self.regs[20], self.regs[21], self.regs[22],
                self.regs[11], self.regs[24], self.regs[25], self.regs[26], self.regs[27],
                self.regs[28]
            )
        }
    }

    /// 诊断用：sp 下方 64 字节窗口（入口栈或自管栈映射区——D385）；不在两区则空
    fn frame_dump(&self) -> Vec<String> {
        let base = self.sp.wrapping_sub(64);
        let win: &[u8] = if base >= self.stack_lo && base + 64 <= self.stack_lo + STACK_SIZE as u64 {
            let lo = (base - self.stack_lo) as usize;
            &self.stack[lo..lo + 64]
        } else if base >= self.mmap_top && base + 64 <= MMAP_TOP {
            let lo = (base - self.mmap_top) as usize;
            &self.mmap[lo..lo + 64]
        } else {
            return vec![];
        };
        win.chunks(8).map(|c| format!("{:02X?}", c)).collect()
    }

    fn fetch(&self) -> u32 {
        assert!(
            self.pc >= BASE,
            "pc 越域（低于映像基址）：{:#x}（x30={:#x} x29={:#x} sp={:#x}；sp-64 帧 {:?}；尾迹 {}）",
            self.pc,
            self.regs[30],
            self.regs[29],
            self.sp,
            self.frame_dump(),
            {
                let seq: Vec<u64> = self.trail[self.trail_pos..]
                    .iter()
                    .chain(self.trail[..self.trail_pos].iter())
                    .rev()
                    .take(400)
                    .cloned()
                    .collect();
                seq.iter()
                    .map(|p| {
                        if *p < BASE + elf::HDR_A64 {
                            return format!("{p:#x}(越域)");
                        }
                        let o = (*p - BASE) as usize;
                        format!(
                            "{p:#x}(w{:04}={:08X})",
                            (o - elf::HDR_A64 as usize) / 4,
                            u32::from_le_bytes(self.img[o..o + 4].try_into().unwrap())
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        );
        let i = (self.pc - BASE) as usize;
        u32::from_le_bytes(self.img[i..i + 4].try_into().unwrap())
    }

    fn flags_sub(&mut self, rn: u64, op: u64) {
        let res = rn.wrapping_sub(op);
        self.z = res == 0;
        self.n = res >> 63 == 1;
        self.c = rn >= op;
        self.v = (rn >> 63 != op >> 63) && (res >> 63 != rn >> 63);
    }

    fn cond(&self, c: u32) -> bool {
        match c {
            0 => self.z,
            1 => !self.z,
            2 => self.c,
            3 => !self.c,
            4 => self.n,
            5 => !self.n,
            6 => self.v,
            7 => !self.v,
            8 => self.c && !self.z,
            9 => !self.c || self.z,
            10 => self.n == self.v,
            11 => self.n != self.v,
            12 => !self.z && self.n == self.v,
            13 => self.z || self.n != self.v,
            _ => panic!("条件码越域：{c}"),
        }
    }

    fn step(&mut self, fuel: &mut u64) -> Result<Step, String> {
        *fuel -= 1;
        if *fuel == 0 {
            let mut t = Vec::new();
            for k in 0..16 {
                let i = (self.trail_pos + self.trail.len() - k - 1) % self.trail.len();
                t.push(format!("{:#x}", self.trail[i]));
            }
            return Err(format!(
                "燃料耗尽（pc={:#x} x30={:#x} x0={:#x} sp={:#x}；尾迹 {}）",
                self.pc,
                self.regs[30],
                self.regs[0],
                self.sp,
                t.join(" ")
            ));
        }
        self.trail[self.trail_pos] = self.pc;
        self.trail_pos = (self.trail_pos + 1) % self.trail.len();
        let w = self.fetch();
        let at = self.pc;
        self.pc += 4;
        match w {
            // MOVZ 64（sf=1 opc=10 100101）
            _ if w & 0xFF800000 == 0xD2800000 => {
                let hw = (w >> 21) & 3;
                let imm = (w >> 5) & 0xFFFF;
                self.wr(w & 31, (imm as u64) << (hw * 16));
            }
            // MOVK 64
            _ if w & 0xFF800000 == 0xF2800000 => {
                let hw = (w >> 21) & 3;
                let imm = (w >> 5) & 0xFFFF;
                let r = w & 31;
                let mask = !(0xFFFFu64 << (hw * 16));
                // 走 rd/wr：Xd=31（XZR）是丢弃写，旧直写 regs[r] 会越界 panic
                let v = (self.rd(r) & mask) | ((imm as u64) << (hw * 16));
                self.wr(r, v);
            }
            // ORR 移位寄存器（白名单形：shift=00 N=0 imm6=0 **Rn=31**——mov 别名。
            // mask 收紧含 Rn 域＝31 编码值——曾宽 mask 0xFFE00000 漏 rn 断言＝
            // 一切 ORR 寄存器形被当 mov（D255-1b 值级围栏当场擒获）
            _ if w & 0xFFE0FFE0 == 0xAA0007E0 => {
                assert!(w >> 10 & 0x3F == 0 && w >> 21 & 1 == 0 && w >> 22 & 3 == 0, "非白名单 ORR mov 形：{w:08X}");
                let v = self.rd(w >> 16 & 31);
                self.wr(w & 31, v);
            }
            // ADD/SUB 立即值（64 位：910/D10；22 位＝sh12；基域 31＝SP）
            _ if w & 0xFF800000 == 0x91000000 => {
                let imm = ((w >> 10 & 0xFFF) as u64) << (((w >> 22) & 1) * 12);
                let v = self.base(w >> 5 & 31).wrapping_add(imm);
                if w & 31 == 31 { self.sp = v } else { self.wr(w & 31, v) }
            }
            _ if w & 0xFF800000 == 0xD1000000 => {
                let imm = ((w >> 10 & 0xFFF) as u64) << (((w >> 22) & 1) * 12);
                let v = self.base(w >> 5 & 31).wrapping_sub(imm);
                if w & 31 == 31 { self.sp = v } else { self.wr(w & 31, v) }
            }
            // ADD 寄存器（白名单形：shift=00 imm6=0）
            _ if w & 0xFFC00000 == 0x8B000000 => {
                assert!(w >> 10 & 0x3F == 0 && w >> 22 & 0x3 == 0, "非白名单 ADD reg 形：{w:08X}");
                let v = self.rd(w >> 5 & 31).wrapping_add(self.rd(w >> 16 & 31));
                self.wr(w & 31, v);
            }
            // SUBS 立即值（cmp 别名——置旗标）
            _ if w & 0xFF800000 == 0xF1000000 => {
                let imm = ((w >> 10 & 0xFFF) as u64) << (((w >> 22) & 1) * 12);
                let rn = self.base(w >> 5 & 31);
                self.flags_sub(rn, imm);
            }
            // SUBS 寄存器（cmp 别名（Rd=Zr 不写）＋算术形（Rd≠Zr 写回）——D254 幕一升级；shift 域须 0）
            _ if w & 0xFFC00000 == 0xEB000000 => {
                assert!(w >> 10 & 0x3F == 0 && w >> 22 & 0x3 == 0, "非白名单 SUBS reg 形：{w:08X}");
                let rn = self.rd(w >> 5 & 31);
                let rm = self.rd(w >> 16 & 31);
                self.flags_sub(rn, rm);
                let r = rn.wrapping_sub(rm);
                self.wr(w & 31, r); // Rd=Zr 时 wr 丢弃——cmp 别名兼容
            }
            // ADDS 寄存器（置旗标＋写回——溢出升格面；D254 幕一新形；shift 域须 0）
            _ if w & 0xFFC00000 == 0xAB000000 => {
                assert!(w >> 10 & 0x3F == 0 && w >> 22 & 0x3 == 0, "非白名单 ADDS reg 形：{w:08X}");
                let a = self.rd(w >> 5 & 31);
                let b = self.rd(w >> 16 & 31);
                let r = a.wrapping_add(b);
                self.z = r == 0;
                self.n = r >> 63 == 1;
                self.c = a.checked_add(b).is_none();
                self.v = (a >> 63 == b >> 63) && (r >> 63 != a >> 63);
                self.wr(w & 31, r);
            }
            // ADCS（带进位加＋置旗标——u384 加链高位；D255-1b 新形）
            _ if w & 0xFFE0FC00 == 0xBA000000 => {
                assert!(w >> 10 & 0x3F == 0 && w >> 21 & 1 == 0, "非白名单 ADCS 形：{w:08X}");
                let a = self.rd(w >> 5 & 31);
                let b = self.rd(w >> 16 & 31);
                let cin = self.c as u64;
                let r = a.wrapping_add(b).wrapping_add(cin);
                self.z = r == 0;
                self.n = r >> 63 == 1;
                self.c = (a as u128) + (b as u128) + (cin as u128) > u64::MAX as u128;
                self.v = (a >> 63 == b >> 63) && (r >> 63 != a >> 63);
                self.wr(w & 31, r);
            }
            // UMULH（三源 opcode=110——高 64 积；Ra 域 Z＝11111、bit21 须 0）
            _ if w & 0xFFE0C000 == 0x9BC04000 => {
                assert!(w >> 15 & 1 == 0 && w >> 10 & 0x1F == 0x1F && w >> 21 & 1 == 0, "非白名单 UMULH 形：{w:08X}");
                let a = self.rd(w >> 5 & 31);
                let b = self.rd(w >> 16 & 31);
                self.wr(w & 31, ((a as u128 * b as u128) >> 64) as u64);
            }
            // SMULH（三源 op31=010——有符号高 64 积；Ra 域 Z＝11111、bit21 须 0；
            // D255 Mul 溢出判＝smulh≠积符号复制。D257-4：基址钉 0x9B400000——
            // 曾 0x9BE00000（op31=111 未分配）与编码器同错，真机非法指令）
            _ if w & 0xFFE0C000 == 0x9B404000 => {
                assert!(w >> 15 & 1 == 0 && w >> 10 & 0x1F == 0x1F && w >> 21 & 1 == 0, "非白名单 SMULH 形：{w:08X}");
                let a = self.rd(w >> 5 & 31) as i128;
                let b = self.rd(w >> 16 & 31) as i128;
                self.wr(w & 31, ((a * b) >> 64) as u64);
            }
            // BLR（寄存器跳转并链接——bg_call 派发面；BLR x11＝0xD63F0160）
            _ if w & 0xFFFFFC1F == 0xD63F0000 => {
                self.regs[30] = at + 4;
                self.pc = self.rd(w >> 5 & 31);
            }
            // B / BL（imm26 ×4——目标＝指令自身地址 + 偏移，A64 语义）
            _ if w & 0xFC000000 == 0x14000000 => {
                self.pc = at.wrapping_add((sext(w & 0x3FF_FFFF, 26) * 4) as u64);
            }
            _ if w & 0xFC000000 == 0x94000000 => {
                self.regs[30] = at + 4;
                self.pc = at.wrapping_add((sext(w & 0x3FF_FFFF, 26) * 4) as u64);
            }
            // B.cond（imm19 ×4，自指令自身地址）
            _ if w & 0xFF000000 == 0x54000000 => {
                assert!(w >> 4 & 1 == 0, "B.cond 位 4 须 0：{w:08X}");
                if self.cond(w & 15) {
                    self.pc = at.wrapping_add((sext(w >> 5 & 0x7FFFF, 19) * 4) as u64);
                }
            }
            // CBZ / CBNZ 64 位
            _ if w & 0xFF000000 == 0xB4000000 => {
                if self.rd(w & 31) == 0 {
                    self.pc = at.wrapping_add((sext(w >> 5 & 0x7FFFF, 19) * 4) as u64);
                }
            }
            _ if w & 0xFF000000 == 0xB5000000 => {
                if self.rd(w & 31) != 0 {
                    self.pc = at.wrapping_add((sext(w >> 5 & 0x7FFFF, 19) * 4) as u64);
                }
            }
            // RET（rn 域——正典 rn=30）
            _ if w & 0xFFFFFC1F == 0xD65F0000 => {
                self.pc = self.rd(w >> 5 & 31);
            }
            // SVC（x8 号表：D235 write/exit/brk；D244 文件系统写入面
            // 56 openat／57 close／64 write／35 unlinkat／34 mkdirat／38 renameat
            // ——arm64 generic unistd.h verbatim，取证档 §一）
            _ if w & 0xFFFFE01F == 0xD4000001 => {
                if std::env::var_os("TANSNOW_EMU_TRACE").is_some() {
                    eprintln!(
                        "[svc] nr={} x0={:#x} x1={:#x} x2={:#x} x3={:#x}",
                        self.regs[8], self.regs[0], self.regs[1], self.regs[2], self.regs[3]
                    );
                }
                match self.regs[8] {
                    64 => {
                        let fd = self.regs[0];
                        let a = self.regs[1];
                        let mut n = self.regs[2] as usize;
                        if fd <= 2 {
                            let bytes = self.read_bytes(a, n);
                            // D249：fd1 被重定向（dup3 管道写端传递）——写共享缓冲
                            if fd == 1 {
                                if let Some(pb) = self.stdio_pipe.get(&1).cloned() {
                                    pb.borrow_mut().extend_from_slice(&bytes);
                                } else {
                                    self.out.extend_from_slice(&bytes);
                                }
                            } else {
                                self.out.extend_from_slice(&bytes);
                            }
                            self.regs[0] = n as u64; // write 返回字节数（内核语义——
                            // D235 时代例程不读返回值故未暴露；D091 短写循环消费它）
                        } else {
                            let idx = (fd - 3) as usize;
                            if idx >= self.fds.len() || self.fds[idx].is_none() {
                                self.regs[0] = (-9i64) as u64; // EBADF
                            } else if let Some((pb, true)) =
                                self.fds[idx].as_ref().unwrap().pipe.clone()
                            {
                                // D249：管道写端——error pipe errno 写面（append）
                                let bytes = self.read_bytes(a, n);
                                pb.borrow_mut().extend_from_slice(&bytes);
                                self.regs[0] = n as u64;
                            } else {
                                if self.short_write && n > 1 {
                                    n = 1; // 短写围栏：每次至多 1 字节
                                }
                                let bytes = self.read_bytes(a, n);
                                let ent = self.fds[idx].as_ref().unwrap();
                                let path = ent.path.clone();
                                let pos = ent.pos;
                                let file = self.vfs.get_mut(&path).expect("fd 指向的文件在 vfs");
                                if file.len() < pos + bytes.len() {
                                    file.resize(pos + bytes.len(), 0);
                                }
                                file[pos..pos + bytes.len()].copy_from_slice(&bytes);
                                self.fds[idx].as_mut().unwrap().pos = pos + bytes.len();
                                self.regs[0] = bytes.len() as u64;
                            }
                        }
                    }
                    56 => {
                        // openat(dirfd=AT_FDCWD, path, flags, mode)
                        let raw = self.read_cstr(self.regs[1]);
                        let path = self.resolve(&raw);
                        let flags = self.regs[2];
                        let want_dir = flags & 0x4000 != 0; // O_DIRECTORY（arm64＝0x4000；x86 0x10000）
                        if raw.is_empty() {
                            self.regs[0] = (-2i64) as u64; // ENOENT（空路径——内核同判）
                        } else if want_dir && !self.dirs.contains(&path) {
                            self.regs[0] = (-2i64) as u64; // ENOENT／ENOTDIR 同 die 面
                        } else {
                            let mut exists =
                                self.vfs.contains_key(&path) || self.dirs.contains(&path);
                            if !exists && flags & 0x40 != 0 {
                                self.vfs.insert(path.clone(), Vec::new());
                                exists = true;
                            }
                            if exists {
                                if flags & 0x200 != 0 {
                                    if let Some(v) = self.vfs.get_mut(&path) {
                                        v.clear();
                                    }
                                }
                                let fd = 3 + self.fds.len();
                                // 目录即便不带 O_DIRECTORY 打开，read 也应 EISDIR
                                let is_dir = self.dirs.contains(&path);
                                self.fds.push(Some(FdEntry {
                                    path,
                                    pos: 0,
                                    dir: want_dir || is_dir,
                                    dent_cursor: 0,
                                    pipe: None,
                                }));
                                self.regs[0] = fd as u64;
                            } else {
                                self.regs[0] = (-2i64) as u64; // ENOENT
                            }
                        }
                    }
                    57 => {
                        // close：fd 3+ 摘除；stdio 无操作
                        let fd = self.regs[0];
                        if fd >= 3 {
                            let idx = (fd - 3) as usize;
                            if idx < self.fds.len() {
                                self.fds[idx] = None;
                            }
                        }
                        self.regs[0] = 0;
                    }
                    35 => {
                        // unlinkat(dirfd, path, flags)
                        let raw = self.read_cstr(self.regs[1]);
                        let path = self.resolve(&raw);
                        let flags = self.regs[2];
                        if flags & 0x200 != 0 {
                            self.regs[0] = if self.dirs.remove(&path) { 0 } else { (-2i64) as u64 };
                        } else {
                            self.regs[0] = if self.vfs.remove(&path).is_some() { 0 } else { (-2i64) as u64 };
                        }
                    }
                    34 => {
                        // mkdirat(dirfd, path, mode)
                        let raw = self.read_cstr(self.regs[1]);
                        let path = self.resolve(&raw);
                        if self.dirs.contains(&path) || self.vfs.contains_key(&path) {
                            self.regs[0] = (-17i64) as u64; // EEXIST
                        } else {
                            self.dirs.insert(path);
                            self.regs[0] = 0;
                        }
                    }
                    38 => {
                        // renameat(olddirfd, old, newdirfd, new)
                        let old_raw = self.read_cstr(self.regs[1]);
                        let new_raw = self.read_cstr(self.regs[3]);
                        let old = self.resolve(&old_raw);
                        let new = self.resolve(&new_raw);
                        if let Some(v) = self.vfs.remove(&old) {
                            self.vfs.insert(new, v);
                            self.regs[0] = 0;
                        } else if self.dirs.remove(&old) {
                            self.dirs.insert(new);
                            self.regs[0] = 0;
                        } else {
                            self.regs[0] = (-2i64) as u64; // ENOENT
                        }
                    }
                    63 => {
                        // read(fd, buf, n)——目录 fd 返 EISDIR；0＝EOF
                        let fd = self.regs[0];
                        let buf = self.regs[1];
                        let n = self.regs[2] as usize;
                        if fd == 0 {
                            // D246：stdin 预置缓冲——0＝EOF（内核 read(0) 同形）
                            let take = n.min(self.stdin.len().saturating_sub(self.stdin_pos));
                            if take > 0 {
                                let data =
                                    self.stdin[self.stdin_pos..self.stdin_pos + take].to_vec();
                                self.mem_slice(buf, take).copy_from_slice(&data);
                            }
                            self.stdin_pos += take;
                            self.regs[0] = take as u64;
                        } else if fd < 3 {
                            self.regs[0] = (-9i64) as u64; // EBADF（fd 1/2 不可读）
                        } else {
                            let idx = (fd - 3) as usize;
                            if idx >= self.fds.len() || self.fds[idx].is_none() {
                                self.regs[0] = (-9i64) as u64;
                            } else {
                                let ent = self.fds[idx].as_ref().unwrap().clone();
                                if ent.dir {
                                    self.regs[0] = (-21i64) as u64; // EISDIR
                                } else if let Some((pb, false)) = &ent.pipe {
                                    // D249：管道读端＝惰性子进程——空且有 pending
                                    // → 逐个跑至完成（x86 模拟器同构）；EOF＝空排空
                                    let pb = pb.clone();
                                    if pb.borrow().is_empty() && !self.pending.is_empty() {
                                        let pend = std::mem::take(&mut self.pending);
                                        for (pid, c) in pend {
                                            let code = self.run_child(pid, c);
                                            self.child_codes.insert(pid, code);
                                        }
                                    }
                                    let mut b = pb.borrow_mut();
                                    let take = n.min(b.len());
                                    let data: Vec<u8> = b.drain(..take).collect();
                                    drop(b);
                                    if take > 0 {
                                        self.mem_slice(buf, take).copy_from_slice(&data);
                                    }
                                    self.regs[0] = take as u64;
                                } else {
                                    let path = ent.path.clone();
                                    let pos = ent.pos;
                                    let data = self.vfs.get(&path).cloned().unwrap_or_default();
                                    let take = std::cmp::min(n, data.len().saturating_sub(pos));
                                    if take > 0 {
                                        self.mem_slice(buf, take)
                                            .copy_from_slice(&data[pos..pos + take]);
                                    }
                                    self.fds[idx].as_mut().unwrap().pos = pos + take;
                                    self.regs[0] = take as u64;
                                }
                            }
                        }
                    }
                    80 => {
                        // fstat(fd, statbuf)
                        let fd = self.regs[0];
                        let buf = self.regs[1];
                        if fd < 3 {
                            self.regs[0] = (-9i64) as u64;
                        } else {
                            let idx = (fd - 3) as usize;
                            if idx >= self.fds.len() || self.fds[idx].is_none() {
                                self.regs[0] = (-9i64) as u64;
                            } else {
                                let path = self.fds[idx].as_ref().unwrap().path.clone();
                                let (mode, size) = self.stat_of(&path, false);
                                match mode {
                                    Some(m) => {
                                        self.write_stat(buf, m, size);
                                        self.regs[0] = 0;
                                    }
                                    None => self.regs[0] = (-2i64) as u64,
                                }
                            }
                        }
                    }
                    79 => {
                        // newfstatat(dirfd, path, statbuf, flags)
                        let raw = self.read_cstr(self.regs[1]);
                        let path = self.resolve(&raw);
                        let buf = self.regs[2];
                        let flags = self.regs[3];
                        let (mode, size) = self.stat_of(&path, flags & 0x100 != 0);
                        match mode {
                            Some(m) => {
                                self.write_stat(buf, m, size);
                                self.regs[0] = 0;
                            }
                            None => self.regs[0] = (-2i64) as u64,
                        }
                    }
                    48 => {
                        // faccessat(dirfd, path, mode, flags)——夹具全放行，只判在否
                        let raw = self.read_cstr(self.regs[1]);
                        let path = self.resolve(&raw);
                        let (mode, _) = self.stat_of(&path, false);
                        self.regs[0] = if mode.is_some() { 0 } else { (-2i64) as u64 };
                    }
                    17 => {
                        // getcwd(buf, size)——含 NUL；不足 ERANGE
                        let buf = self.regs[0];
                        let size = self.regs[1] as usize;
                        let cwd = self.cwd.clone();
                        let need = cwd.len() + 1;
                        if size < need {
                            self.regs[0] = (-34i64) as u64; // ERANGE
                        } else {
                            let b = self.mem_slice(buf, need);
                            b[..cwd.len()].copy_from_slice(cwd.as_bytes());
                            b[cwd.len()] = 0;
                            self.regs[0] = need as u64;
                        }
                    }
                    49 => {
                        // chdir(path)
                        let raw = self.read_cstr(self.regs[0]);
                        let path = self.resolve(&raw);
                        if self.dirs.contains(&path) {
                            self.cwd = path;
                            self.regs[0] = 0;
                        } else {
                            self.regs[0] = (-2i64) as u64;
                        }
                    }
                    78 => {
                        // readlinkat(dirfd, path, buf, size)——不补 NUL
                        let raw = self.read_cstr(self.regs[1]);
                        let path = self.resolve(&raw);
                        let buf = self.regs[2];
                        let size = self.regs[3] as usize;
                        match self.links.get(&path).cloned() {
                            Some(t) => {
                                let n = std::cmp::min(size, t.len());
                                self.mem_slice(buf, n).copy_from_slice(&t.as_bytes()[..n]);
                                self.regs[0] = n as u64;
                            }
                            None => self.regs[0] = (-22i64) as u64, // EINVAL
                        }
                    }
                    61 => {
                        // getdents64(fd, buf, cap)——"."/".." 一并返回（内核同判）
                        let fd = self.regs[0];
                        let buf = self.regs[1];
                        let cap = self.regs[2] as usize;
                        if fd < 3 {
                            self.regs[0] = (-9i64) as u64;
                        } else {
                            let idx = (fd - 3) as usize;
                            if idx >= self.fds.len() || self.fds[idx].is_none() {
                                self.regs[0] = (-9i64) as u64;
                            } else if !self.fds[idx].as_ref().unwrap().dir {
                                self.regs[0] = (-20i64) as u64; // ENOTDIR
                            } else {
                                let dir = self.fds[idx].as_ref().unwrap().path.clone();
                                let mut ents: Vec<(String, u8)> =
                                    vec![(".".to_string(), 4u8), ("..".to_string(), 4u8)];
                                ents.extend(self.dir_children(&dir));
                                // 故意不排序：内核序本就未定义（readdir(3)）——
                                // 排序是运行时契约，夹具若先排就测不出来了
                                let mut cur = self.fds[idx].as_ref().unwrap().dent_cursor;
                                let mut off = 0usize;
                                while cur < ents.len() {
                                    let (name, ty) = ents[cur].clone();
                                    let reclen = (19 + name.len() + 1 + 7) & !7;
                                    if off > 0 && off + reclen > cap {
                                        break;
                                    }
                                    let base = buf + off as u64;
                                    self.mem_write64(base, (cur + 1) as u64); // d_ino
                                    self.mem_write64(base + 8, 0); // d_off
                                    let hdr = self.mem_slice(base + 16, 2);
                                    hdr.copy_from_slice(&(reclen as u16).to_le_bytes());
                                    self.mem_slice(base + 18, 1)[0] = ty; // d_type
                                    let nb = self.mem_slice(base + 19, name.len() + 1);
                                    nb[..name.len()].copy_from_slice(name.as_bytes());
                                    nb[name.len()] = 0;
                                    off += reclen;
                                    cur += 1;
                                }
                                self.fds[idx].as_mut().unwrap().dent_cursor = cur;
                                self.regs[0] = off as u64;
                            }
                        }
                    }
                    222 => {
                        // mmap（arm64 号 222）——D385 运行时自管栈：只认匿名映射（addr=0、
                        // fd=−1、offset=0、长度整页）；专区自顶向下分配、按需取用
                        let len = self.regs[1];
                        if self.mmap_fail {
                            self.regs[0] = (-12i64) as u64; // ENOMEM
                        } else {
                            let fd = self.regs[4] as i64;
                            if self.regs[0] != 0 || fd != -1 || self.regs[5] != 0
                                || len == 0 || !len.is_multiple_of(4096)
                            {
                                return Err(format!(
                                    "mmap 参数异常：addr={:#x} len={} fd={} off={}",
                                    self.regs[0], len, fd, self.regs[5]
                                ));
                            }
                            match self
                                .mmap_top
                                .checked_sub(len)
                                .filter(|b| *b >= MMAP_TOP - MMAP_SIZE)
                            {
                                Some(b) => {
                                    self.mmap_top = b;
                                    self.mmap.resize((MMAP_TOP - b) as usize, 0);
                                    self.mmap_last = Some((b, len));
                                    self.regs[0] = b;
                                }
                                None => {
                                    return Err(format!(
                                        "mmap 越出专区：len={} 游标={:#x}",
                                        len, self.mmap_top
                                    ))
                                }
                            }
                        }
                    }
                    214 => {
                        // brk（arm64 号 214）：成功＝返回新 break；失败＝原值（内核语义）
                        let req = self.regs[0];
                        if req == 0 {
                            self.regs[0] = self.brk;
                        } else if req > self.brk && req <= self.brk_limit {
                            self.brk = req;
                            self.regs[0] = req;
                        } else {
                            self.regs[0] = self.brk;
                        }
                    }
                    221 => {
                        // D248：execve——主上下文＝出口（第 70 对）替换语义。
                        // 真内核映像替换、进程延续；模拟器等价形＝嵌套跑毕即终止
                        //（x86 模拟器 D213 臂同构）：vfs 供图 → 子体独立燃料跑毕 →
                        // 子 out 并入父 out → 父以子 exit 码终止。fd 表克隆
                        //（execve(2)「fds remain open」）＋cwd 继承＋stdin 余量继承。
                        // ENOENT → x0=-2 续行（运行时 die 出口失败）。
                        let raw = self.read_cstr(self.regs[0]);
                        let path = self.resolve(&raw);
                        match self.vfs.get(&path).cloned() {
                            None => {
                                self.regs[0] = (-2i64) as u64;
                            }
                            Some(img) => {
                                let mut argv: Vec<String> = vec![];
                                let mut a = self.regs[1];
                                loop {
                                    let p = self.mem_read64(a);
                                    if p == 0 {
                                        break;
                                    }
                                    argv.push(self.read_cstr(p));
                                    a += 8;
                                }
                                let mut env: Vec<Vec<u8>> = vec![];
                                let mut ep = self.regs[2];
                                loop {
                                    let q = self.mem_read64(ep);
                                    if q == 0 {
                                        break;
                                    }
                                    env.push(self.read_cstr(q).into_bytes());
                                    ep += 8;
                                }
                                let argv_refs: Vec<&str> =
                                    argv.iter().map(|s| s.as_str()).collect();
                                let env_refs: Vec<&[u8]> =
                                    env.iter().map(|v| v.as_slice()).collect();
                                let mut n = A64Emu::new_kernel_env(img, &argv_refs, &env_refs);
                                n.cwd = self.cwd.clone();
                                n.vfs = self.vfs.clone();
                                n.dirs = self.dirs.clone();
                                n.links = self.links.clone();
                                n.fds = self.fds.clone();
                                // D249：fd1 重定向（dup3 管道写端）传给嵌套体——
                                // 运行面子体 stdout 落管道（真内核 dup2 传递同形）
                                n.stdio_pipe = self.stdio_pipe.clone();
                                let pos = self.stdin_pos.min(self.stdin.len());
                                n.stdin = self.stdin[pos..].to_vec();
                                let mut fuel = self.child_fuel;
                                let code = loop {
                                    match n.step(&mut fuel) {
                                        Ok(Step::Exit(c)) => break c,
                                        Ok(Step::Next) => {}
                                        Err(e) => panic!("子体模拟器异常：{e}"),
                                    }
                                };
                                self.out.extend_from_slice(&n.out);
                                // 出口即替换——子 exit 即本进程 exit
                                return Ok(Step::Exit(code));
                            }
                        }
                    }
                    59 => {
                        // D249：pipe2(fds, flags)——两端＝共享缓冲 Rc（读端/写端
                        // 两个 fd 条目）；低 32＝读端、高 32＝写端（内核 int[2]
                        // 同布局）；EOF＝空排空（CLOEXEC 记账在空=EOF 模型下
                        // 自然成立——D213 取证 §emu）；emu 忽略 flags。
                        let buf = self.regs[0];
                        let shared = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                        let rfd = 3 + self.fds.len();
                        self.fds.push(Some(FdEntry {
                            path: String::new(),
                            pos: 0,
                            dir: false,
                            dent_cursor: 0,
                            pipe: Some((shared.clone(), false)),
                        }));
                        let wfd = 3 + self.fds.len();
                        self.fds.push(Some(FdEntry {
                            path: String::new(),
                            pos: 0,
                            dir: false,
                            dent_cursor: 0,
                            pipe: Some((shared, true)),
                        }));
                        self.mem_slice(buf, 4)
                            .copy_from_slice(&(rfd as u32).to_le_bytes());
                        self.mem_slice(buf + 4, 4)
                            .copy_from_slice(&(wfd as u32).to_le_bytes());
                        self.regs[0] = 0;
                    }
                    220 => {
                        // D249：clone(flags=SIGCHLD)——fork 等价形（arm64 无 fork；
                        // man7 clone(2)：SIGCHLD 低字节＝wait 零选项可等；返回
                        // 「0 in the child…PID of the child in the parent」）。
                        // 子＝父全量克隆（pc 已过 svc；rax=0）入 pending 惰性队列。
                        if self.regs[0] == 17 {
                            let mut c = self.clone();
                            c.regs[0] = 0;
                            self.next_pid += 1;
                            let pid = 4000 + self.next_pid;
                            self.pending.push((pid, c));
                            self.regs[0] = pid;
                        } else {
                            return Err(format!(
                                "未实现 clone flags：{}（仅 SIGCHLD fork 等价形）",
                                self.regs[0]
                            ));
                        }
                    }
                    24 => {
                        // D249：dup3(oldfd, newfd, flags)——arm64 无裸 dup2；
                        // man7 dup(2)「dup3() is the same as dup2(), except that」。
                        // 管道写端→fd1（子体 stdout）；之二十一扩展：常规/memfd→fd0
                        // （子体 stdin：把该文件 pos 起余量装入 stdin）。
                        let src = self.regs[0];
                        let dst = self.regs[1];
                        if src >= 3 && dst == 1 {
                            let idx = (src - 3) as usize;
                            if idx < self.fds.len() {
                                if let Some(f) = self.fds[idx].as_ref() {
                                    if let Some((pb, true)) = &f.pipe {
                                        self.stdio_pipe.insert(1, pb.clone());
                                        self.regs[0] = 1;
                                    } else {
                                        self.regs[0] = (-9i64) as u64;
                                    }
                                } else {
                                    self.regs[0] = (-9i64) as u64;
                                }
                            } else {
                                self.regs[0] = (-9i64) as u64;
                            }
                        } else if src >= 3 && dst == 0 {
                            let idx = (src - 3) as usize;
                            let info = self.fds.get(idx).and_then(|o| o.as_ref()).and_then(|f| {
                                if f.pipe.is_none() {
                                    Some((f.path.clone(), f.pos))
                                } else {
                                    None
                                }
                            });
                            match info {
                                Some((path, pos)) => {
                                    let data = self.vfs.get(&path).cloned().unwrap_or_default();
                                    let p = pos.min(data.len());
                                    self.stdin = data[p..].to_vec();
                                    self.stdin_pos = 0;
                                    self.regs[0] = 0;
                                }
                                None => self.regs[0] = (-9i64) as u64,
                            }
                        } else {
                            self.regs[0] = (-9i64) as u64; // EBADF
                        }
                    }
                    62 => {
                        // 之二十一：lseek(fd, off, whence)（arm64＝62）——常规/memfd 改游标
                        let fd = self.regs[0];
                        let off = self.regs[1] as i64;
                        let whence = self.regs[2];
                        if fd >= 3 {
                            let idx = (fd - 3) as usize;
                            let len = self
                                .fds
                                .get(idx)
                                .and_then(|o| o.as_ref())
                                .and_then(|f| self.vfs.get(&f.path).map(|v| v.len()));
                            match len {
                                Some(len) => {
                                    let cur = self.fds[idx].as_ref().unwrap().pos as i64;
                                    let np = match whence {
                                        0 => off,
                                        1 => cur + off,
                                        2 => len as i64 + off,
                                        _ => -1,
                                    };
                                    if np < 0 {
                                        self.regs[0] = (-22i64) as u64; // EINVAL
                                    } else {
                                        let npos = np as usize;
                                        self.fds[idx].as_mut().unwrap().pos = npos;
                                        self.regs[0] = npos as u64;
                                    }
                                }
                                None => self.regs[0] = (-9i64) as u64,
                            }
                        } else {
                            self.regs[0] = (-29i64) as u64; // ESPIPE
                        }
                    }
                    279 => {
                        // 之二十一：memfd_create(name, flags)（arm64＝279）——匿名内存文件
                        let _name = self.read_cstr(self.regs[0]);
                        let path = format!("@memfd:{}", self.fds.len());
                        self.vfs.insert(path.clone(), Vec::new());
                        let fd = 3 + self.fds.len();
                        self.fds.push(Some(FdEntry {
                            path,
                            pos: 0,
                            dir: false,
                            dent_cursor: 0,
                            pipe: None,
                        }));
                        self.regs[0] = fd as u64;
                    }
                    260 => {
                        // D249：wait4(pid, &status, 0, NULL)——惰性子进程跑至
                        // 完成→status=(code&0xff)<<8（信号负码真机面在
                        // phase4_real——emu 子恒正码，x86 同边界）。
                        let pid = self.regs[0];
                        if !self.child_codes.contains_key(&pid) {
                            if let Some(pos) =
                                self.pending.iter().position(|(p, _)| *p == pid)
                            {
                                let (_, c) = self.pending.remove(pos);
                                let code = self.run_child(pid, c);
                                self.child_codes.insert(pid, code);
                            }
                        }
                        let code = self.child_codes.get(&pid).cloned().unwrap_or(0);
                        let st = ((code as u32) & 0xff) << 8;
                        self.mem_slice(self.regs[1], 4)
                            .copy_from_slice(&st.to_le_bytes());
                        self.regs[0] = 0;
                    }
                    113 => {
                        // D283：clock_gettime(CLOCK_REALTIME, &ts)——确定性夹具
                        let p = self.regs[1];
                        self.mem_slice(p, 8)
                            .copy_from_slice(&1_700_000_000u64.to_le_bytes());
                        self.mem_slice(p + 8, 8)
                            .copy_from_slice(&500_000_000u64.to_le_bytes());
                        self.regs[0] = 0;
                    }
                    93 | 94 => return Ok(Step::Exit(self.regs[0] as i64)),
                    other => return Err(format!("未实现系统调用：{other}")),
                }
            }
            // STR W 32 位无符号偏移（低 32 位存——BIG limb 面）。
            // D257-5 基址钉：0xB9000000（STR 无符号偏移）；曾 0xB8000000
            // （STUR 非缩放）——与编码器同错，真机 limb 高肢写到 +1 字节
            _ if w & 0xFFC00000 == 0xB9000000 => {
                let a = self.base(w >> 5 & 31) + ((w >> 10 & 0xFFF) << 2) as u64;
                let v = (self.rd(w & 31) & 0xFFFF_FFFF) as u32;
                self.mem_write32(a, v);
            }
            // LDR W 32 位无偏移（零扩展——BIG limb 面）
            _ if w & 0xFFC00000 == 0xB9400000 => {
                let a = self.base(w >> 5 & 31) + ((w >> 10 & 0xFFF) << 2) as u64;
                let v = self.mem_read32(a) as u64;
                self.wr(w & 31, v);
            }
            // STR/LDR 64 位无符号立即（基域 31＝SP；imm12 ×8）
            _ if w & 0xFFC00000 == 0xF9000000 => {
                let a = self.base(w >> 5 & 31) + ((w >> 10 & 0xFFF) << 3) as u64;
                let v = self.rd(w & 31);
                self.mem_write64(a, v);
            }
            _ if w & 0xFFC00000 == 0xF9400000 => {
                let a = self.base(w >> 5 & 31) + ((w >> 10 & 0xFFF) << 3) as u64;
                let v = self.mem_read64(a);
                self.wr(w & 31, v);
            }
            // SUB 移位寄存器（白名单形 LSL 0）
            _ if w & 0xFFC00000 == 0xCB000000 => {
                assert!(w >> 10 & 0x3F == 0 && w >> 22 & 0x3 == 0, "非白名单 SUB reg 形：{w:08X}");
                let v = self.rd(w >> 5 & 31).wrapping_sub(self.rd(w >> 16 & 31));
                self.wr(w & 31, v);
            }
            // UDIV（寄存器形——A64 无立即除；真机除零不陷，结果 0）
            _ if w & 0xFFE0FC00 == 0x9AC00800 => {
                let d = self.rd(w >> 16 & 31);
                let v = self.rd(w >> 5 & 31).checked_div(d).unwrap_or(0);
                self.wr(w & 31, v);
            }
            // MSUB（xd = xa − xn×xm——o0 位 15＝1 区分 MADD；D235 排障⑦：曾错记位 21）
            _ if w & 0xFFE08000 == 0x9B008000 => {
                let v = self
                    .rd(w >> 10 & 31)
                    .wrapping_sub(self.rd(w >> 5 & 31).wrapping_mul(self.rd(w >> 16 & 31)));
                self.wr(w & 31, v);
            }
            // MADD/MUL（xd = xa ＋ xn×xm；MUL＝ra=xzr 别名——o0 位 15＝0）
            _ if w & 0xFFE08000 == 0x9B000000 => {
                let v = self
                    .rd(w >> 10 & 31)
                    .wrapping_add(self.rd(w >> 5 & 31).wrapping_mul(self.rd(w >> 16 & 31)));
                self.wr(w & 31, v);
            }
            // STRB（字节存——打印缓冲逐位）
            _ if w & 0xFFC00000 == 0x39000000 => {
                let a = self.base(w >> 5 & 31) + (w >> 10 & 0xFFF) as u64;
                let v = (self.rd(w & 31) & 0xFF) as u8;
                self.mem_slice(a, 1)[0] = v;
            }
            // LDRB（字节取——幕二续 A：字符串扫描/比较；零扩展到 64 位）
            _ if w & 0xFFC00000 == 0x39400000 => {
                let a = self.base(w >> 5 & 31) + (w >> 10 & 0xFFF) as u64;
                let v = self.mem_slice(a, 1)[0] as u64;
                self.wr(w & 31, v);
            }
            // UBFM 族三分（D254 擒获重排——原 LSL 臂与提取臂同 guard 且排后＝
            // 永不可达死臂，全族词流进提取语义：lsl 旧编码 imms=63 实为
            // LSR/UBFX——幕二连环红总根因。①LSL 别名：imms+1==immr）
            _ if w & 0xFFC00000 == 0xD3400000 && (w >> 10 & 0x3F) + 1 == (w >> 16 & 0x3F) => {
                let immr = (w >> 16) & 0x3F;
                let v = self.rd(w >> 5 & 31) << (64 - immr);
                self.wr(w & 31, v);
            }
            // ②提取形 UBFX/LSR（imms≥immr——零填充高位；UTF-8 续字节判定／
            // from_i64 hi32／mag_mul 双肢拆分）
            _ if w & 0xFFC00000 == 0xD3400000 => {
                let immr = (w >> 16) & 0x3F;
                let imms = (w >> 10) & 0x3F;
                assert!(imms >= immr, "UBFM 非 ubfx/lsl 形：{w:08X}");
                let width = imms - immr + 1;
                let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                let v = (self.rd(w >> 5 & 31) >> immr) & mask;
                self.wr(w & 31, v);
            }
            // SBFM 全宽别名（asr xd, xn, #shift——imms=63：符号右移；幕二续 B
            // 符号检测。N 位 22＝1 与 UBFM 同——基址 0x93400000。白名单锁定
            // 全宽形，其余 SBFM 族未裁决）
            _ if w & 0xFFC00000 == 0x93400000 => {
                let immr = (w >> 16) & 0x3F;
                let imms = (w >> 10) & 0x3F;
                assert!(imms == 63, "SBFM 非 asr 全宽形：{w:08X}");
                let v = (self.rd(w >> 5 & 31) as i64) >> immr;
                self.wr(w & 31, v as u64);
            }
            // AND Xd, Xn, Xm（移位寄存器 LSL 0 三源——DIVMOD i&31 与 bit 提取面）
            _ if w & 0xFFE0FC00 == 0x8A000000 => {
                let v = self.rd(w >> 5 & 31) & self.rd(w >> 16 & 31);
                self.wr(w & 31, v);
            }
            // ORR Xd, Xn, Xm（移位寄存器 LSL 0——u384 双精度移位合成／m0|2^52；
            // D255-1b 新形。sf=1 opc=01 基座 0xAA000000）
            _ if w & 0xFFE0FC00 == 0xAA000000 => {
                let v = self.rd(w >> 5 & 31) | self.rd(w >> 16 & 31);
                self.wr(w & 31, v);
            }
            // TBZ/TBNZ（b5:b40 六位位号全序——0x36/0x37＝位 0-31、0xB6/0xB7＝位
            // 32-63；imm14 ×4 自指令自身地址。D255-1b 新形）
            _ if w & 0x7F000000 == 0x36000000 => {
                let bit = ((w >> 31) << 5) | (w >> 19 & 31);
                if self.rd(w & 31) >> bit & 1 == 0 {
                    self.pc = at.wrapping_add((sext(w >> 5 & 0x3FFF, 14) * 4) as u64);
                }
            }
            _ if w & 0x7F000000 == 0x37000000 => {
                let bit = ((w >> 31) << 5) | (w >> 19 & 31);
                if self.rd(w & 31) >> bit & 1 == 1 {
                    self.pc = at.wrapping_add((sext(w >> 5 & 0x3FFF, 14) * 4) as u64);
                }
            }
            // ANDS Xd, XZR, Xm（移位寄存器 LSL 0 置旗标 AND——DIVMOD 位判面；
            // 旗标：结果置 N/Z、C=V 清——移位寄存器形 C/V 未定义即清）
            _ if w & 0xFFE0FC00 == 0xEA000000 => {
                assert!(w >> 5 & 31 == 31, "ANDS 非 XZr 形：{w:08X}");
                let v = self.rd(w >> 16 & 31);
                self.wr(w & 31, v);
                self.n = v >> 63 == 1;
                self.z = v == 0;
                self.c = false;
                self.v = false;
            }
            // CLZ（前导零计数——X 形 64 位；mag_divmod bits 提取）
            _ if w & 0xFFFFFC00 == 0xDAC01000 => {
                let v = self.rd(w >> 5 & 31).leading_zeros() as u64;
                self.wr(w & 31, v);
            }
            // LSLV/LSRV（可变移位——mod 64；mag_divmod rem<<1|bit 与商位面。
            // D257-4：基址钉 0x9AC02000/0x9AC02400（bits15:10＝op2 00/01）——
            // 曾 0x9AC04000/4400 与编码器同错，真机判非法指令）
            _ if w & 0xFFE0FC00 == 0x9AC02000 => {
                let sh = self.rd(w >> 16 & 31) & 63;
                let v = self.rd(w >> 5 & 31).wrapping_shl(sh as u32);
                self.wr(w & 31, v);
            }
            _ if w & 0xFFE0FC00 == 0x9AC02400 => {
                let sh = self.rd(w >> 16 & 31) & 63;
                let v = self.rd(w >> 5 & 31).wrapping_shr(sh as u32);
                self.wr(w & 31, v);
            }
            // ASRV（D257-3a 子批 1b：算术右移——符号位复制；左移溢出回读法依赖。
            // i64 右移在 Rust 是算术形——与 A64 ASR 同判）
            _ if w & 0xFFE0FC00 == 0x9AC02800 => {
                let sh = self.rd(w >> 16 & 31) & 63;
                let v = ((self.rd(w >> 5 & 31) as i64) >> sh as u32) as u64;
                self.wr(w & 31, v);
            }
            // FMOV（通用↔双浮点位形直搬——D255-1 浮点标量面；D257-4 方向钉：
            // 0x9E66＝FP→GPR、0x9E67＝GPR→FP——曾两臂互换，与编码器同错互证）
            _ if w & 0xFFFFFC00 == 0x9E660000 => {
                let v = self.vregs[(w >> 5 & 31) as usize];
                self.wr(w & 31, v);
            }
            _ if w & 0xFFFFFC00 == 0x9E670000 => {
                let v = self.rd(w >> 5 & 31);
                self.vregs[(w & 31) as usize] = v;
            }
            // FP 三源（FMUL/FDIV/FADD/FSUB——双精度标量；f64 位形运算）
            _ if w & 0xFFE0FC00 == 0x1E600800 => {
                let a = f64::from_bits(self.vregs[(w >> 5 & 31) as usize]);
                let b = f64::from_bits(self.vregs[(w >> 16 & 31) as usize]);
                self.vregs[(w & 31) as usize] = (a * b).to_bits();
            }
            _ if w & 0xFFE0FC00 == 0x1E601800 => {
                let a = f64::from_bits(self.vregs[(w >> 5 & 31) as usize]);
                let b = f64::from_bits(self.vregs[(w >> 16 & 31) as usize]);
                self.vregs[(w & 31) as usize] = (a / b).to_bits();
            }
            _ if w & 0xFFE0FC00 == 0x1E602800 => {
                let a = f64::from_bits(self.vregs[(w >> 5 & 31) as usize]);
                let b = f64::from_bits(self.vregs[(w >> 16 & 31) as usize]);
                self.vregs[(w & 31) as usize] = (a + b).to_bits();
            }
            _ if w & 0xFFE0FC00 == 0x1E603800 => {
                let a = f64::from_bits(self.vregs[(w >> 5 & 31) as usize]);
                let b = f64::from_bits(self.vregs[(w >> 16 & 31) as usize]);
                self.vregs[(w & 31) as usize] = (a - b).to_bits();
            }
            // FNEG（符号位翻转）
            _ if w & 0xFFFFFC00 == 0x1E614000 => {
                let v = self.vregs[(w >> 5 & 31) as usize];
                self.vregs[(w & 31) as usize] = v ^ 0x8000_0000_0000_0000;
            }
            // FCMP（寄存器形＋零形——无序 Z=C=V=1；A64 旗标律）
            _ if w & 0xFFE0FC1F == 0x1E602000 || w & 0xFFE0FC1F == 0x1E602008 => {
                let a = f64::from_bits(self.vregs[(w >> 5 & 31) as usize]);
                let b = if w & 8 != 0 {
                    0.0f64
                } else {
                    f64::from_bits(self.vregs[(w >> 16 & 31) as usize])
                };
                if a.is_nan() || b.is_nan() {
                    self.n = false;
                    self.z = true;
                    self.c = true;
                    self.v = true;
                } else {
                    self.n = a < b;
                    self.z = a == b;
                    self.c = a >= b;
                    self.v = false;
                }
            }
            // SCVTF（有符号整→双浮点）
            _ if w & 0xFFFFFC00 == 0x9E620000 => {
                let v = self.rd(w >> 5 & 31) as i64 as f64;
                self.vregs[(w & 31) as usize] = v.to_bits();
            }
            // FCVTZS（双浮点→有符号整，向零截断；越界饱和，NaN→0——D257-6 精确比较）
            _ if w & 0xFFFFFC00 == 0x9E780000 => {
                let d = f64::from_bits(self.vregs[(w >> 5 & 31) as usize]);
                let v = if d.is_nan() {
                    0i64
                } else {
                    d as i64 // Rust `as` 即截断向零＋饱和（与 A64 FCVTZS 同判）
                };
                self.wr(w & 31, v as u64);
            }
            // CSET（CSINC 别名 Xd,XZR,XZR,inv(cond)——白名单锁定 rm=rn=31 形；
            // D254 幕三·甲比较→真假值构造面。CSINC：Xd = cond ? Xn : Xm+1）
            _ if w & 0xFFE00C00 == 0x9A800400 => {
                assert!(
                    w >> 5 & 31 == 31 && w >> 16 & 31 == 31,
                    "CSINC 非 cset 形：{w:08X}"
                );
                let c4 = w >> 12 & 0xF;
                let v = if self.cond(c4) { 0 } else { 1 };
                self.wr(w & 31, v);
            }
            // SDIV（有符号除——A64 不陷：MIN÷−1 回绕 MIN、÷0 得 0——调用面
            // 自护〔div0 die／MIN÷−1 升格〕；D255 整除/取余 INT 面）
            _ if w & 0x7FE0FC00 == 0x1AC00C00 => {
                let d = self.rd(w >> 16 & 31) as i64;
                let v = if d == 0 {
                    0
                } else {
                    (self.rd(w >> 5 & 31) as i64).wrapping_div(d)
                };
                self.wr(w & 31, v as u64);
            }
            // EOR 64 位（LSL 0 形——位异或臂；D257-3a-2e 新形，黄金见上）
            _ if w & 0xFFE0FC00 == 0xCA000000 => {
                let v = self.rd(w >> 5 & 31) ^ self.rd(w >> 16 & 31);
                self.wr(w & 31, v);
            }
            // EOR 移位寄存器（LSL 0 形——Guido 符号判：余^除数 <0 ⇔ 异号）
            _ if w & 0x7FF0FC00 == 0x4A000000 => {
                let v = self.rd(w >> 5 & 31) ^ self.rd(w >> 16 & 31);
                self.wr(w & 31, v);
            }
            // AND 立即（专用形：and xd, xn, #0xFFFFFFFFFFFFFFF0——16 对齐掩码）
            _ if w & 0xFFFFFC00 == 0x927CEC00 => {
                let v = self.rd(w >> 5 & 31) & 0xFFFF_FFFF_FFFF_FFF0;
                self.wr(w & 31, v);
            }
            // STP/LDP 64 位三形（白名单锁定——批内程序未发，黄金已钉编码）
            _ if w & 0x7FC00000 == 0x29000000 => self.pair(w, false),
            _ if w & 0x7FC00000 == 0x29800000 => self.pair(w, false),
            _ if w & 0x7FC00000 == 0x28800000 => self.pair(w, false),
            _ if w & 0x7FC00000 == 0x29400000 => self.pair(w, true),
            _ if w & 0x7FC00000 == 0x29C00000 => self.pair(w, true),
            _ if w & 0x7FC00000 == 0x28C00000 => self.pair(w, true),
            other => return Err(format!("未裁决指令：{other:08X}（白名单外——encode_a64 同步律破约）")),
        }
        Ok(Step::Next)
    }

    /// STP/LDP 执行（mode 位 23..24 黄金反推：10=off 不回写／01=post 存取后回写／11=pre 先加减回写）
    fn pair(&mut self, w: u32, load: bool) {
        let mode = w >> 23 & 3;
        let imm = sext(w >> 15 & 0x7F, 7) * 8;
        let rn = w >> 5 & 31;
        let base = self.base(rn);
        let (addr, wb) = match mode {
            0b10 => (base.wrapping_add(imm as u64), false), // off 带偏移不回写
            0b01 => (base, true),                           // post 存取后回写
            0b11 => (base.wrapping_add(imm as u64), true),  // pre 先加减回写
            other => panic!("STP/LDP 模式越域：{other}"),
        };
        if load {
            let v1 = self.mem_read64(addr);
            let v2 = self.mem_read64(addr + 8);
            self.wr(w & 31, v1);
            self.wr(w >> 10 & 31, v2);
        } else {
            let v1 = self.rd(w & 31);
            let v2 = self.rd(w >> 10 & 31);
            if (w >> 10 & 31) == 30 && std::env::var_os("TANSNOW_A64_PAIR").is_some() {
                eprintln!("[pair-store] x30={v2:#x} -> [{addr:#x}] mode={mode} sp={:x}", self.sp);
            }
            self.mem_write64(addr, v1);
            self.mem_write64(addr + 8, v2);
        }
        if load && (w >> 10 & 31) == 30 && std::env::var_os("TANSNOW_A64_PAIR").is_some() {
            eprintln!("[pair-load] x30<- [{addr:#x}] = {:#x} mode={mode}", self.mem_read64(addr + 8));
        }
        if wb {
            let nv = if mode == 0b01 { base.wrapping_add(imm as u64) } else { addr };
            if rn == 31 {
                self.sp = nv;
            } else {
                self.regs[rn as usize] = nv;
            }
        }
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (((v as u64) << shift) as i64) >> shift
}

// ==================== ③ ELF64 AARCH64 尖刺映像（M0 同构单段） ====================

const HDR: u64 = 64 + 56; // ehdr + 1 phdr

/// 单段 PT_LOAD R|X（M0 尖刺同构；p_align＝0x10000——arm64 最大页域全兼容）
fn build_smoke_elf(body: &[u8]) -> Vec<u8> {
    let filesz = HDR + body.len() as u64;
    let mut b: Vec<u8> = Vec::with_capacity(filesz as usize);
    b.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0x00]);
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    b.extend_from_slice(&1u32.to_le_bytes()); // e_version
    b.extend_from_slice(&(BASE + HDR).to_le_bytes()); // e_entry
    b.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    b.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    b.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    b.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    b.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    b.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    assert_eq!(b.len(), 64);
    b.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b.extend_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b.extend_from_slice(&0u64.to_le_bytes()); // p_offset
    b.extend_from_slice(&BASE.to_le_bytes()); // p_vaddr
    b.extend_from_slice(&BASE.to_le_bytes()); // p_paddr
    b.extend_from_slice(&filesz.to_le_bytes()); // p_filesz
    b.extend_from_slice(&filesz.to_le_bytes()); // p_memsz
    b.extend_from_slice(&0x1_0000u64.to_le_bytes()); // p_align（64KB——取证档 verbatim）
    assert_eq!(b.len() as u64, HDR);
    b.extend_from_slice(body);
    b
}

// ==================== ④ 冒烟程序与执行围栏 ====================

fn run(elf: Vec<u8>, fuel: u64) -> (Vec<u8>, i64) {
    let mut m = A64Emu::new(elf);
    let mut fuel = fuel;
    loop {
        match m.step(&mut fuel).expect("模拟器异常") {
            Step::Exit(code) => return (m.out, code),
            Step::Next => {}
        }
    }
}

const MSG: &[u8] = "你好，A64\n".as_bytes();

/// 程序一：write(1, msg, len) + exit(0)——MOVZ/MOVK 绝对址装载（x86 房规对仗）
#[test]
fn a64_elf_structure() {
    let mut code: Vec<u32> = Vec::new();
    let addr = BASE + HDR + 9 * 4;
    let lo = (addr & 0xFFFF) as u16;
    let hi = ((addr >> 16) & 0xFFFF) as u16;
    code.push(e::movz64(R64::X0, 1, 0));
    code.push(e::movz64(R64::X1, lo, 0));
    code.push(e::movk64(R64::X1, hi, 1));
    code.push(e::movz64(R64::X2, MSG.len() as u16, 0));
    code.push(e::movz64(R64::X8, 64, 0));
    code.push(e::svc(0));
    code.push(e::movz64(R64::X0, 0, 0));
    code.push(e::movz64(R64::X8, 93, 0));
    code.push(e::svc(0));
    let mut body: Vec<u8> = Vec::new();
    for w in &code {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let msg_pos = body.len();
    body.extend_from_slice(MSG);
    assert_eq!(msg_pos as u64, 9 * 4);
    let elf = build_smoke_elf(&body);
    // 逐字段断言（M0 尖刺同律）
    assert_eq!(&elf[0..4], &[0x7F, b'E', b'L', b'F']);
    assert_eq!(elf[4], 2); // 64 位
    assert_eq!(u16::from_le_bytes([elf[18], elf[19]]), 183); // EM_AARCH64
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), BASE + HDR); // entry
    assert_eq!(u32::from_le_bytes(elf[48..52].try_into().unwrap()), 0); // e_flags
    assert_eq!(u16::from_le_bytes(elf[52..54].try_into().unwrap()), 64); // e_ehsize
    assert_eq!(u16::from_le_bytes(elf[54..56].try_into().unwrap()), 56); // e_phentsize
    assert_eq!(u16::from_le_bytes(elf[56..58].try_into().unwrap()), 1); // e_phnum
    let filesz = HDR + body.len() as u64;
    assert_eq!(u32::from_le_bytes(elf[64..68].try_into().unwrap()), 1); // PT_LOAD
    assert_eq!(u32::from_le_bytes(elf[68..72].try_into().unwrap()), 5); // PF_R|PF_X
    assert_eq!(u64::from_le_bytes(elf[72..80].try_into().unwrap()), 0); // p_offset
    assert_eq!(u64::from_le_bytes(elf[80..88].try_into().unwrap()), BASE); // p_vaddr
    assert_eq!(u64::from_le_bytes(elf[88..96].try_into().unwrap()), BASE); // p_paddr
    assert_eq!(u64::from_le_bytes(elf[96..104].try_into().unwrap()), filesz); // p_filesz
    assert_eq!(u64::from_le_bytes(elf[104..112].try_into().unwrap()), filesz); // p_memsz
    assert_eq!(u64::from_le_bytes(elf[112..120].try_into().unwrap()), 0x1_0000); // p_align
    // 页全兼容不变量：vaddr≡offset (mod p_align)——4K/16K/64K 内核统一
    assert_eq!(BASE % 0x1_0000, 0);
    let (out, code) = run(elf, FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, MSG);
}

/// 外审修复批／之九（H12）：真 qemu 独立面——`a64_elf_structure` 只用同源迷你模拟器，
/// 本闸把同一冒烟 ELF 经 WSL 内 `qemu-aarch64-static` 真执行，校验 stdout 与 exit。
/// 开发态无 WSL/qemu 则打印跳过；`TANSNOW_REQUIRE_REAL=1`（发布闸）缺席即红。
#[test]
fn a64_qemu_independent_smoke() {
    use std::process::{Command, Stdio};

    // 与 a64_elf_structure 同构的 write(1, MSG, len)+exit(0) 冒烟 ELF。
    let mut code: Vec<u32> = Vec::new();
    let addr = BASE + HDR + 9 * 4;
    let lo = (addr & 0xFFFF) as u16;
    let hi = ((addr >> 16) & 0xFFFF) as u16;
    code.push(e::movz64(R64::X0, 1, 0));
    code.push(e::movz64(R64::X1, lo, 0));
    code.push(e::movk64(R64::X1, hi, 1));
    code.push(e::movz64(R64::X2, MSG.len() as u16, 0));
    code.push(e::movz64(R64::X8, 64, 0));
    code.push(e::svc(0));
    code.push(e::movz64(R64::X0, 0, 0));
    code.push(e::movz64(R64::X8, 93, 0));
    code.push(e::svc(0));
    let mut body: Vec<u8> = Vec::new();
    for w in &code {
        body.extend_from_slice(&w.to_le_bytes());
    }
    body.extend_from_slice(MSG);
    let elf = build_smoke_elf(&body);

    // ELF 落 `build/vm-sandbox/` 并经 `/mnt/<drive>/…` 路径直接交给 qemu：
    // 不走 `sh -c` 复合脚本（wsl.exe 对引号/分号/命令替换的重解析使脚本恒误，
    // 早先只在「跳过」路径下显得绿——发布闸 TANSNOW_REQUIRE_REAL=1 当场抓获）。
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("build/vm-sandbox");
    std::fs::create_dir_all(&dir).unwrap();
    let elf_path = dir.join("qemu_smoke_a64.elf");
    std::fs::write(&elf_path, &elf).unwrap();
    let win = elf_path.to_string_lossy().replace('\\', "/");
    let wb = win.as_bytes();
    let drive = (wb[0] as char).to_ascii_lowercase();
    let wsl_path = format!("/mnt/{}{}", drive, &win[2..]);

    let mut absent = String::new();
    for q in [
        "/usr/local/bin/qemu-aarch64-static",
        "qemu-aarch64-static",
    ] {
        let out = match Command::new("wsl")
            .args(["-d", &common::wsl_distro(), "--", q, &wsl_path])
            .stdin(Stdio::null())
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let _ = std::fs::remove_file(&elf_path);
                if common::require_real() {
                    panic!("TANSNOW_REQUIRE_REAL=1：无法启动 wsl 运行 qemu-aarch64-static：{e}");
                }
                eprintln!("WSL 不可用（{e}）——跳过 qemu 独立冒烟");
                return;
            }
        };
        if out.status.code() == Some(127) {
            absent = format!("{q}: {}", String::from_utf8_lossy(&out.stderr).trim());
            continue;
        }
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert_eq!(out.status.code(), Some(0), "qemu 退出码；stderr：{stderr}");
        assert_eq!(out.stdout, MSG, "qemu 独立面 stdout");
        let _ = std::fs::remove_file(&elf_path);
        return;
    }
    let _ = std::fs::remove_file(&elf_path);
    if common::require_real() {
        panic!(
            "TANSNOW_REQUIRE_REAL=1：qemu-aarch64-static 缺席——H12 独立面不得缺席即绿（{absent}）"
        );
    }
    eprintln!("qemu-aarch64-static 缺席——跳过 qemu 独立冒烟（{absent}）");
}

/// 程序二：倒计数求和 1..=10 → 55 → 字节 0x37（'7'）——add/sub/cbnz 回边/str/SP
#[test]
fn a64_emu_loop_sum() {
    let c = vec![
        e::movz64(R64::X9, 10, 0),                    // 0 i
        e::movz64(R64::X10, 0, 0),                    // 1 sum
        e::add_reg64(R64::X10, R64::X10, R64::X9),    // 2 loop
        e::sub_imm64(R64::X9, R64::X9, 1, false),     // 3
        e::cbnz64(R64::X9, -8),                       // 4 → 回 2
        e::str64(R64::X10, R64::Sp, 0),               // 5 [sp]=sum（低字节 0x37）
        e::mov_sp64(R64::X1),                         // 6 x1 = sp
        e::movz64(R64::X0, 1, 0),                     // 7
        e::movz64(R64::X2, 1, 0),                     // 8 len 1
        e::movz64(R64::X8, 64, 0),                    // 9
        e::svc(0),                                    // 10
        e::movz64(R64::X0, 0, 0),                     // 11
        e::movz64(R64::X8, 93, 0),                    // 12
        e::svc(0),                                    // 13
    ];
    let mut body: Vec<u8> = Vec::new();
    for w in &c {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let elf = build_smoke_elf(&body);
    let (out, code) = run(elf, FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"7"); // 55 == 0x37 == '7'（和恰为其 ASCII——意向自洽）
}

/// 程序三：旗标分支——cmp+b.ne/b 正向，两臂汇流（b.cond 正/负二态钉）
#[test]
fn a64_emu_flag_branch() {
    let c = vec![
        e::movz64(R64::X10, 55, 0),     // 0
        e::cmp_imm64(R64::X10, 55),     // 1 z=1
        e::bcond(C64::Ne, 12),          // 2 → bad(5)
        e::movz64(R64::X11, 0x59, 0),   // 3 'Y'
        e::b(8),                        // 4 → done(6)
        e::movz64(R64::X11, 0x4E, 0),   // 5 bad 'N'
        e::str64(R64::X11, R64::Sp, 0), // 6 done
        e::mov_sp64(R64::X1),           // 7
        e::movz64(R64::X0, 1, 0),       // 8
        e::movz64(R64::X2, 1, 0),       // 9
        e::movz64(R64::X8, 64, 0),      // 10
        e::svc(0),                      // 11
        e::movz64(R64::X0, 0, 0),       // 12
        e::movz64(R64::X8, 93, 0),      // 13
        e::svc(0),                      // 14
    ];
    let mut body: Vec<u8> = Vec::new();
    for w in &c {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let elf = build_smoke_elf(&body);
    let (out, code) = run(elf, FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"Y");
}

/// 负形：自旋死循环——燃料护栏显式 die（不静默）
#[test]
fn a64_emu_fuel_guard() {
    let c = vec![e::b(0)]; // 自跳（偏移 0＝自身）
    let mut body: Vec<u8> = Vec::new();
    for w in &c {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let elf = build_smoke_elf(&body);
    let mut m = A64Emu::new(elf);
    let mut fuel = 10_000u64;
    let r = m.step(&mut fuel);
    assert!(matches!(r, Ok(Step::Next)));
    // 跑到燃料尽
    loop {
        match m.step(&mut fuel) {
            Ok(Step::Next) => {}
            Ok(Step::Exit(_)) => panic!("死循环不该退出"),
            Err(msg) => {
                assert!(msg.contains("燃料"), "非燃料护栏失败：{msg}");
                break;
            }
        }
    }
    assert_eq!(fuel, 0);
}

/// 白名单锁定步：全部编码形（含批内程序未执行的 STP/LDP 形）逐字过模拟器——
/// 「未裁决指令」缺席即名册同步（分支字以 +12 落垫、垫尾 exit 兜底）
#[test]
fn a64_decode_sweep() {
    // 全黄金标量形（67 形）＋分支形正向五形——覆盖全部编码器白名单形
    let mut words: Vec<u32> = golden_scalar_cases().iter().map(|c| c.1).collect();
    assert!(golden_scalar_cases().len() >= 67, "黄金标量表被截断");
    words.extend([
        e::b(12),
        e::bl(12),
        e::bcond(C64::Eq, 12),
        e::cbz64(R64::X0, 12),
        e::cbnz64(R64::X9, 12),
    ]);
    // 布局＝[受测字, 垫, 垫, movz x8=93, svc]——分支 +12 字节恰落垫尾 exit；
    // svc 受测字借初值 x8=93 直接退出；ret 落 x30=0（未设即 0——越域！）
    // 故先 x30=垫尾地址。str/ldr 基址寄存器预置到栈区。
    let pad = e::add_imm64(R64::X0, R64::X0, 0, false);
    for w in &words {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&w.to_le_bytes());
        body.extend_from_slice(&pad.to_le_bytes());
        body.extend_from_slice(&pad.to_le_bytes());
        body.extend_from_slice(&e::movz64(R64::X8, 93, 0).to_le_bytes());
        body.extend_from_slice(&e::svc(0).to_le_bytes());
        let mut m = A64Emu::new(build_smoke_elf(&body));
        // 全部通用寄存器与 SP 指向栈区中部（load/store 基址、算术/除法/比较操作数
        // 均安全且除数非零）；X8=93 使 svc 直出，X30 指向垫尾 exit。
        let safe = m.stack_lo + 0x20_000;
        m.sp = safe;
        m.regs[..30].fill(safe);
        m.regs[8] = 93;
        m.regs[30] = BASE + HDR + 12; // ret → 落垫尾 exit
        let mut fuel = 8u64;
        let r = loop {
            match m.step(&mut fuel) {
                Ok(Step::Exit(_)) => break Ok(()),
                Ok(Step::Next) => continue,
                Err(msg) => break Err(msg),
            }
        };
        if let Err(msg) = r {
            panic!("编码形执行失败（{w:08X}）：{msg}");
        }
    }
}
// ==================== ⑤ D235 幕二一：A64 runtime 骨架围栏 ====================

use tansnow::native::elf;
use tansnow::native::runtime_a64::{self as rt, A64Layout};

/// 程序内 rt 调用占位标记（链接器按标记回填 bl）
const CALL_PRINT: u32 = 1;
const CALL_EXIT: u32 = 2;
const CALL_BUMP: u32 = 3;
const CALL_MEMCPY: u32 = 4;
const CALL_STRNEW: u32 = 5;
const CALL_STREQ: u32 = 6;
const CALL_STRCAT: u32 = 7;
const CALL_CPCOUNT: u32 = 8;
const CALL_CPSTEP: u32 = 9;
// 幕二续 B：数值与数组
const CALL_WRITE: u32 = 10;
const CALL_ITOB: u32 = 11;
const CALL_PRINTINT: u32 = 12;
const CALL_PRINTVAL: u32 = 13;
const CALL_ARRNEW: u32 = 14;
const CALL_ARRPUSH: u32 = 15;
const CALL_ARRPOP: u32 = 16;
const CALL_DIE: u32 = 17;
const CALL_DIETYP: u32 = 18;
const CALL_DIEIX: u32 = 19;
const CALL_DIEDKEY: u32 = 20;
const CALL_IXGET: u32 = 21;
const CALL_IXSET: u32 = 22;
const CALL_DICTSET: u32 = 23;
const CALL_DICTNEW: u32 = 24;
const CALL_ITERNEW: u32 = 25;
const CALL_ITERNEXT: u32 = 26;
const CALL_BUILTIN: u32 = 27;

/// rt 链接：运行时＋程序体 → 双段映像；程序内占位字按 fixes 回填 bl。
/// 槽址固定 BASE+0x10000（体 <64KB 域内 rw_off 恒为首 64K 边界——
/// 编码字数与槽值无关性由此保证，build_a64 内断言复核）。
fn rt_link(prog: &[u32], fixes: &[(usize, u32)], heap: u64) -> Vec<u8> {
    rt_link_limit(
        prog,
        fixes,
        heap,
        heap.max(tansnow::native::runtime_a64::HEAP_LIMIT_A64),
    )
}

/// D322：显式绝对堆限变体（cap 面围栏用——初始堆与限分离）
fn rt_link_limit(prog: &[u32], fixes: &[(usize, u32)], heap: u64, limit: u64) -> Vec<u8> {
    let rw_vaddr = BASE + elf::RW_OFF_FIXED;
    let lay = A64Layout {
        rw_vaddr,
        argc: rw_vaddr,
        argv: rw_vaddr + 8,
        envp: rw_vaddr + 16,
        bump: rw_vaddr + 24,
        heap_start: rw_vaddr + 32,
        heap_end: rw_vaddr + 40,
        depth: rw_vaddr + 56,
        try_sp: rw_vaddr + 48,
        err_ptr: rw_vaddr + 64,
        err_len: rw_vaddr + 72,
        err_code_a: rw_vaddr + 80,
        err_code_l: rw_vaddr + 88,
        try_base: rw_vaddr + 96,
        stack_limit: rw_vaddr + tansnow::native::elf::A64_STACK_LIMIT_OFF,
        cur_line: rw_vaddr + tansnow::native::elf::A64_CURLINE_OFF,
        cur_info: rw_vaddr + tansnow::native::elf::A64_CURINFO_OFF,
        depth_max: rw_vaddr + tansnow::native::elf::A64_DEPTH_MAX_OFF,
        heap_base: rw_vaddr + 144,
        heap_cap: rw_vaddr + 144 + heap,
        heap_limit: rw_vaddr + 144 + limit,
    };
    let (words, tabs) = rt::emit_tabs(&lay);
    let rt_len = words.len();
    let mut all = words.clone();
    all.extend_from_slice(prog);
    for (i, marker) in fixes {
        let target = match *marker {
            CALL_PRINT => tabs.print,
            CALL_EXIT => tabs.exit,
            CALL_BUMP => tabs.bump,
            CALL_MEMCPY => tabs.memcpy,
            CALL_STRNEW => tabs.strnew,
            CALL_STREQ => tabs.streq,
            CALL_STRCAT => tabs.strcat,
            CALL_CPCOUNT => tabs.cpcount,
            CALL_CPSTEP => tabs.cpstep,
            CALL_WRITE => tabs.write,
            CALL_ITOB => tabs.inttobuf,
            CALL_PRINTINT => tabs.printint,
            CALL_PRINTVAL => tabs.printval,
            CALL_ARRNEW => tabs.arrnew,
            CALL_ARRPUSH => tabs.arrpush,
            CALL_ARRPOP => tabs.arrpop,
            CALL_DIE => tabs.die,
            CALL_DIETYP => tabs.dietyp,
            CALL_DIEIX => tabs.dieix,
            CALL_DIEDKEY => tabs.diedkey,
            CALL_IXGET => tabs.indexget,
            CALL_IXSET => tabs.indexset,
            CALL_DICTSET => tabs.dictset,
            CALL_DICTNEW => tabs.dictnew,
            CALL_ITERNEW => tabs.iternew,
            CALL_ITERNEXT => tabs.iternext,
            CALL_BUILTIN => tabs.builtin,
            other => panic!("未知 rt 标记：{other}"),
        };
        let at = rt_len + i;
        all[at] = e::bl((target as i64 - at as i64) * 4);
    }
    let mut body: Vec<u8> = Vec::new();
    for w in &all {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let img = elf::build_a64_rw_fixed(BASE + elf::HDR_A64, &body, 0, heap);
    assert_eq!(img.lay.rw_vaddr, rw_vaddr, "rw_off 应固定在 elf::RW_OFF_FIXED（D385 起 64MiB）");
    img.bytes
}

/// 绝对地址装载（测试侧同形——与 rt::load_addr 房规一致：MOVZ/MOVK）
fn run_kernel(elf: Vec<u8>, args: &[&str], fuel: u64) -> (Vec<u8>, i64) {
    let mut m = A64Emu::new_kernel(elf, args);
    let mut fuel = fuel;
    loop {
        match m.step(&mut fuel).expect("模拟器异常") {
            Step::Exit(code) => return (m.out, code),
            Step::Next => {}
        }
    }
}

/// D247：预置 envp 的整跑（`名=值` 字节串；见 new_kernel_env）
fn run_kernel_env(elf: Vec<u8>, envs: &[&[u8]], fuel: u64) -> (Vec<u8>, i64) {
    let mut m = A64Emu::new_kernel_env(elf, &[], envs);
    let mut fuel = fuel;
    loop {
        match m.step(&mut fuel).expect("模拟器异常") {
            Step::Exit(code) => return (m.out, code),
            Step::Next => {}
        }
    }
}

/// D246：预置 stdin 的整跑（fd 0 消费；见 A64Emu.stdin）
fn run_kernel_stdin(elf: Vec<u8>, stdin: &[u8], fuel: u64) -> (Vec<u8>, i64) {
    let (m, code) =
        run_kernel_state_with(elf, &[], fuel, |m| m.stdin = stdin.to_vec());
    (m.out, code)
}

/// D248：预置 envp＋保留终态的整跑（出口围栏——父环境供图）
fn run_kernel_env_state(
    elf: Vec<u8>,
    envs: &[&[u8]],
    fuel: u64,
    setup: impl FnOnce(&mut A64Emu),
) -> (A64Emu, i64) {
    let mut m = A64Emu::new_kernel_env(elf, &[], envs);
    setup(&mut m);
    let mut fuel = fuel;
    loop {
        match m.step(&mut fuel).expect("模拟器异常") {
            Step::Exit(code) => return (m, code),
            Step::Next => {}
        }
    }
}

/// D244：跑完保留模拟器终态（VFS/fd 表供文件系统围栏检查）
fn run_kernel_state(elf: Vec<u8>, args: &[&str], fuel: u64) -> (A64Emu, i64) {
    run_kernel_state_with(elf, args, fuel, |_| {})
}

/// D244：带预置的终态跑（短写开关等）
fn run_kernel_state_with(
    elf: Vec<u8>,
    args: &[&str],
    fuel: u64,
    setup: impl FnOnce(&mut A64Emu),
) -> (A64Emu, i64) {
    let mut m = A64Emu::new_kernel(elf, args);
    setup(&mut m);
    let mut fuel = fuel;
    loop {
        match m.step(&mut fuel).expect("模拟器异常") {
            Step::Exit(code) => return (m, code),
            Step::Next => {}
        }
    }
}

fn load_addr_at(addr: u64) -> Vec<u32> {
    let mut v = vec![e::movz64(R64::X9, (addr & 0xFFFF) as u16, 0)];
    let hi = ((addr >> 16) & 0xFFFF) as u16;
    if hi != 0 {
        v.push(e::movk64(R64::X9, hi, 1));
    }
    v
}

/// 围栏一：rt_print_u64(55) → "55\n"（UDIV/MSUB 十进制循环＋STRB＋换行）
#[test]
fn a64_rt_print() {
    let prog = vec![
        e::movz64(R64::X0, 55, 0),
        CALL_PRINT,
        e::movz64(R64::X0, 0, 0),
        CALL_EXIT,
    ];
    let img = rt_link(&prog, &[(1, CALL_PRINT), (3, CALL_EXIT)], 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"55\n");
}

/// 围栏二：初始栈探针——argc=2 经 rt_print → "2\n"；argv[0] 字符串直写 → "a64rt"
/// （内核 create_elf_tables 布局 verbatim 的模拟器同构裁决）
#[test]
fn a64_rt_argv() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    // argc 槽（RW 起始）→ 打印
    prog.extend(load_addr_at(BASE + elf::RW_OFF_FIXED));
    prog.push(e::ldr64(R64::X0, R64::X9, 0));
    fixes.push((prog.len(), CALL_PRINT));
    prog.push(CALL_PRINT);
    // argv 槽 → argv[0] 指针 → write(1, s, 5)
    prog.extend(load_addr_at(BASE + elf::RW_OFF_FIXED + 8));
    prog.push(e::ldr64(R64::X1, R64::X9, 0)); // argv 表基址
    prog.push(e::ldr64(R64::X1, R64::X1, 0)); // argv[0] 字符串指针（双解引用）
    prog.push(e::movz64(R64::X2, 5, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 64, 0));
    prog.push(e::svc(0));
    prog.push(e::movz64(R64::X0, 0, 0));
    fixes.push((prog.len(), CALL_EXIT));
    prog.push(CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let (out, code) = run_kernel(img, &["a64rt", "你好"], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"2\na64rt");
}

/// 围栏三：rt_bump_alloc 两块＋标记写读 → 'G'（块内标签手排——分支回填）
fn a64_rt_bump_ok_body() -> Vec<u32> {
    let mut prog: Vec<u32> = vec![
        e::movz64(R64::X0, 48, 0),
        CALL_BUMP,
        e::mov_reg64(R64::X13, R64::X0),
        e::movz64(R64::X14, 0x1234, 0),
        e::str64(R64::X14, R64::X0, 0),
        e::movz64(R64::X0, 32, 0),
        CALL_BUMP,
        e::mov_reg64(R64::X15, R64::X0),
        e::movz64(R64::X14, 0x5678, 0),
        e::str64(R64::X14, R64::X0, 0),
        e::ldr64(R64::X14, R64::X13, 0),
        e::movz64(R64::X16, 0x1234, 0),
        e::cmp_reg64(R64::X14, R64::X16),
    ];
    let b1 = prog.len();
    prog.push(e::bcond(C64::Ne, 0)); // → BAD
    prog.push(e::ldr64(R64::X14, R64::X15, 0));
    prog.push(e::movz64(R64::X16, 0x5678, 0));
    prog.push(e::cmp_reg64(R64::X14, R64::X16));
    let b2 = prog.len();
    prog.push(e::bcond(C64::Ne, 0)); // → BAD
    prog.push(e::movz64(R64::X0, 0x47, 0)); // 'G'
    let b3 = prog.len();
    prog.push(e::b(0)); // → PR
    // BAD：
    prog.push(e::movz64(R64::X0, 0x42, 0)); // 'B'
    // PR：
    prog.push(e::str64(R64::X0, R64::Sp, 0));
    prog.push(e::mov_sp64(R64::X1));
    prog.push(e::movz64(R64::X2, 1, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 64, 0));
    prog.push(e::svc(0));
    prog.push(e::movz64(R64::X0, 0, 0));
    prog.push(CALL_EXIT);
    // 分支回填（目标＝指令自身地址相对——A64 语义）
    let bad = 20usize; // BAD 首字下标
    let pr = bad + 1;
    prog[b1] = e::bcond(C64::Ne, (bad as i64 - b1 as i64) * 4);
    prog[b2] = e::bcond(C64::Ne, (bad as i64 - b2 as i64) * 4);
    prog[b3] = e::b((pr as i64 - b3 as i64) * 4);
    prog
}

#[test]
fn a64_rt_bump_ok() {
    let img = rt_link(&a64_rt_bump_ok_body(), &[(1, CALL_BUMP), (6, CALL_BUMP), (28, CALL_EXIT)], 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"G");
}

/// 围栏四：brk 扩堆——堆帽 64，第二次分配触发 grow（brk 214）→ 标记仍可写读 → 'G'
#[test]
fn a64_rt_bump_grow() {
    let img = rt_link(&a64_rt_bump_ok_body(), &[(1, CALL_BUMP), (6, CALL_BUMP), (28, CALL_EXIT)], 64);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"G");
}

/// 围栏五（负形）：堆耗尽——单次分配 128 MiB 越模拟堆上限 64 MiB → brk 失败 → die 127
#[test]
fn a64_rt_bump_exhaust() {
    let prog = vec![
        e::movz64(R64::X0, 0x800, 1), // 0x800 << 16 = 128 MiB
        CALL_BUMP,
        e::movz64(R64::X0, 0, 0),
        CALL_EXIT,
    ];
    let img = rt_link(&prog, &[(1, CALL_BUMP), (3, CALL_EXIT)], 64);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 127);
    // D322：不再是裸 exit——L_DIE 走静态头（消息＋码；CurInfo 0 无栈块）
    assert_eq!(out, die_expect("原生运行时：堆耗尽\n").as_bytes());
}

/// 模拟器语义围栏（外审修复）：UDIV 除零按真机返 0（旧 assert 停）；
/// MOVK Xd=31（XZR）为丢弃写（旧直写 regs[31] 越界）——程序顺跑出口 0。
#[test]
fn a64_emu_udiv_zero_and_movk_xzr() {
    let prog = vec![
        e::movz64(R64::X1, 7, 0),
        e::movz64(R64::X2, 0, 0),
        e::udiv64(R64::X3, R64::X1, R64::X2),
        e::movk64(R64::Zr, 0x1234, 0),
        e::cmp_reg64(R64::X3, R64::Zr),
        e::cset64(R64::X4, C64::Eq),
        e::movz64(R64::X0, 1, 0),
        e::sub_reg64(R64::X0, R64::X0, R64::X4),
        CALL_EXIT,
    ];
    let img = rt_link(&prog, &[(8, CALL_EXIT)], 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "UDIV 0/MOVK XZR 面（out={:?}）", String::from_utf8_lossy(&out));
}

/// 围栏五·丙（外审修复）：2 MiB 单次分配越过旧 1 MiB 模拟上限仍成功——
/// 模拟器 RW 改为按触懒增长（上限 64 MiB），使堆扩容路径在 emu 内可裁决。
#[test]
fn a64_rt_bump_multi_megabyte() {
    let prog = vec![
        e::movz64(R64::X0, 0x20, 1), // 0x20 << 16 = 2 MiB
        CALL_BUMP,
        e::mov_reg64(R64::X13, R64::X0),
        e::movz64(R64::X14, 0x5A5A, 0),
        e::str64(R64::X14, R64::X0, 0),
        e::add_imm64(R64::X13, R64::X0, 0x1FF, true), // +0x1FF000（2 MiB 块内尾部）
        e::str64(R64::X14, R64::X13, 0),
        e::ldr64(R64::X15, R64::X13, 0),
        e::movz64(R64::X16, 0x5A5A, 0),
        e::cmp_reg64(R64::X15, R64::X16),
        e::cset64(R64::X10, C64::Eq),
        e::movz64(R64::X0, 1, 0),
        e::sub_reg64(R64::X0, R64::X0, R64::X10), // 等→0 否则→1
        CALL_EXIT,
    ];
    let img = rt_link(&prog, &[(1, CALL_BUMP), (13, CALL_EXIT)], 64);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "2 MiB alloc exit code（out={:?}）", String::from_utf8_lossy(&out));
}

/// 围栏五·乙（D322）：**绝对堆限**先于 brk——128 KiB 分配落在模拟 brk 上限内，
/// 但超 64 KiB 限，旧径会 brk 成功；现径必须在 L_BUMP 前置判越限并走 L_DIE。
#[test]
fn a64_rt_bump_cap() {
    let prog = vec![
        e::movz64(R64::X0, 0x2, 1), // 0x2_0000 = 128 KiB（16 对齐）
        CALL_BUMP,
        e::movz64(R64::X0, 0, 0),
        CALL_EXIT,
    ];
    let img = rt_link_limit(&prog, &[(1, CALL_BUMP), (3, CALL_EXIT)], 64, 0x1_0000);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 127);
    assert_eq!(out, die_expect("原生运行时：堆耗尽\n").as_bytes());
}

/// D324：rt_str_new 的 len+31/align16 先做剩余字节检查——u64::MAX 旧径
/// 会回绕成小请求（随后必然越界写）；现径必须在加 31 之前走 L_BUMP_OOM。
#[test]
fn a64_rt_strnew_cap() {
    let prog = vec![
        e::movz64(R64::X0, 0xFFFF, 0),
        e::movk64(R64::X0, 0xFFFF, 1),
        e::movk64(R64::X0, 0xFFFF, 2),
        e::movk64(R64::X0, 0xFFFF, 3), // u64::MAX
        CALL_STRNEW,
        e::movz64(R64::X0, 0, 0),
        CALL_EXIT,
    ];
    let img = rt_link(&prog, &[(4, CALL_STRNEW), (6, CALL_EXIT)], 64);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 127);
    assert_eq!(out, die_expect("原生运行时：堆耗尽\n").as_bytes());
}

// ==================== ⑥ D238 幕二续 A：字符串地基围栏 ====================

/// 堆上造一个 StrObj（str_new＋逐字节写）——bytes 存 save 寄存器。
/// 布局同 x86：StrObj{rc@0,len@8,bytes@16}；obj = bytes − 16。
fn mk_str(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, s: &[u8], save: R64) {
    prog.push(e::movz64(R64::X0, s.len() as u16, 0));
    fixes.push((prog.len(), CALL_STRNEW));
    prog.push(CALL_STRNEW);
    prog.push(e::mov_reg64(save, R64::X0)); // bytes
    for (i, b) in s.iter().enumerate() {
        prog.push(e::movz64(R64::X10, *b as u16, 0));
        prog.push(e::strb32(R64::X10, save, i as i64));
    }
}

fn call_prim(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, marker: u32) {
    fixes.push((prog.len(), marker));
    prog.push(marker);
}

fn write_out(prog: &mut Vec<u32>, ptr: R64, len: u16) {
    prog.push(e::mov_reg64(R64::X1, ptr));
    prog.push(e::movz64(R64::X2, len, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 64, 0));
    prog.push(e::svc(0));
}

/// 围栏六：rt_memcpy 逐字节拷贝 → "abcd"（LDRB/STRB/回边）
#[test]
fn a64_rt_memcpy() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"abcd", R64::X19);
    mk_str(&mut prog, &mut fixes, b"0000", R64::X20);
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    prog.push(e::mov_reg64(R64::X1, R64::X19));
    prog.push(e::movz64(R64::X2, 4, 0));
    call_prim(&mut prog, &mut fixes, CALL_MEMCPY);
    write_out(&mut prog, R64::X20, 4);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"abcd");
}

/// 围栏七：rt_streq 先比 len 再逐字节——等 1、不等 0（StrObj 头布局同构）
#[test]
fn a64_rt_streq() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"abc", R64::X19);
    mk_str(&mut prog, &mut fixes, b"abc", R64::X20);
    mk_str(&mut prog, &mut fixes, b"abd", R64::X21);
    prog.push(e::sub_imm64(R64::X0, R64::X19, 16, false));
    prog.push(e::sub_imm64(R64::X1, R64::X20, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_STREQ);
    call_prim(&mut prog, &mut fixes, CALL_PRINT);
    prog.push(e::sub_imm64(R64::X0, R64::X19, 16, false));
    prog.push(e::sub_imm64(R64::X1, R64::X21, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_STREQ);
    call_prim(&mut prog, &mut fixes, CALL_PRINT);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"1\n0\n");
}

/// 围栏八：rt_str_cat 两段拼接 → "abcdef"（两次 memcpy＋新 StrObj）
#[test]
fn a64_rt_strcat() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"abc", R64::X19);
    mk_str(&mut prog, &mut fixes, b"def", R64::X20);
    prog.push(e::sub_imm64(R64::X0, R64::X19, 16, false));
    prog.push(e::sub_imm64(R64::X1, R64::X20, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_STRCAT);
    prog.push(e::mov_reg64(R64::X19, R64::X0)); // 新 obj
    prog.push(e::add_imm64(R64::X1, R64::X19, 16, false));
    prog.push(e::movz64(R64::X2, 6, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 64, 0));
    prog.push(e::svc(0));
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"abcdef");
}

/// 围栏八·乙（D325）：rt_str_cat 的长度加总进位行为负形——伪造 A 的 len 为
/// u64::MAX，B 的 len 为 1；旧径 lenA+lenB 回绕成 0，会进 rt_str_new 拿小分配后
/// 按巨长 memcpy（写穿）；新径必须在 adds64 的 Cs 上直接走 L_BUMP_OOM。
/// 只伪造头字段，不实际分配巨串——避免测试机内存/写穿。
#[test]
fn a64_rt_strcat_cap() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"abc", R64::X19);
    mk_str(&mut prog, &mut fixes, b"d", R64::X20);
    prog.push(e::movz64(R64::X11, 0xFFFF, 0));
    prog.push(e::movk64(R64::X11, 0xFFFF, 1));
    prog.push(e::movk64(R64::X11, 0xFFFF, 2));
    prog.push(e::movk64(R64::X11, 0xFFFF, 3)); // u64::MAX
    prog.push(e::sub_imm64(R64::X10, R64::X19, 8, false)); // &A.len（obj+8）
    prog.push(e::str64(R64::X11, R64::X10, 0));
    prog.push(e::sub_imm64(R64::X0, R64::X19, 16, false));
    prog.push(e::sub_imm64(R64::X1, R64::X20, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_STRCAT);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 127);
    assert_eq!(out, die_expect("原生运行时：堆耗尽\n").as_bytes());
}

/// 围栏九：rt_cp_count 码点计数——「中英」＝2、「abc」＝3（续字节不入数）
#[test]
fn a64_rt_cp_count() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, "中英".as_bytes(), R64::X19);
    mk_str(&mut prog, &mut fixes, b"abc", R64::X20);
    prog.push(e::sub_imm64(R64::X0, R64::X19, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_CPCOUNT);
    call_prim(&mut prog, &mut fixes, CALL_PRINT);
    prog.push(e::sub_imm64(R64::X0, R64::X20, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_CPCOUNT);
    call_prim(&mut prog, &mut fixes, CALL_PRINT);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"2\n3\n");
}

/// 围栏十：rt_cp_step 三返回值——「中A」首步长 3、次步长 1（x0/x1 跨 PRINT 保存）
#[test]
fn a64_rt_cp_step() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, "中A".as_bytes(), R64::X19);
    prog.push(e::mov_reg64(R64::X0, R64::X19));
    prog.push(e::movz64(R64::X1, 4, 0));
    call_prim(&mut prog, &mut fixes, CALL_CPSTEP);
    prog.push(e::mov_reg64(R64::X20, R64::X0)); // 新指针
    prog.push(e::mov_reg64(R64::X21, R64::X1)); // 新剩余
    prog.push(e::mov_reg64(R64::X0, R64::X2)); // 首步长 3
    call_prim(&mut prog, &mut fixes, CALL_PRINT);
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    prog.push(e::mov_reg64(R64::X1, R64::X21));
    call_prim(&mut prog, &mut fixes, CALL_CPSTEP);
    prog.push(e::mov_reg64(R64::X0, R64::X2)); // 次步长 1
    call_prim(&mut prog, &mut fixes, CALL_PRINT);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"3\n1\n");
}

// ==================== ⑥ D240 幕二续 B：数值与数组围栏 ====================
// 语义锚先行移植法：每例程以 x86 runtime.rs 已裁决行为为锚（正常/边界/die 三面
// ——取证档 §四 验收锚）；文案单源＝x86 常量（同源同判）。夹具区 FIX 在 RW 堆域
// 内 2KB 处（bump 头顶留 2KB；heap≥8192 时夹具全在 memsz 映射内——真内核同址合法）。

use tansnow::native::runtime::{
    DKEY_A, IX_A, IX_B, IX_C, MSG_BUILTIN_M4B, MSG_DKEY_GET, MSG_EMPTY_TYPE, MSG_EW_ARGC,
    MSG_IXGET_INT, MSG_IXGET_ONLY, MSG_IXSET_INT, MSG_IXSET_KEY, MSG_IXSET_ONLY, MSG_ITER_BOOL,
    MSG_ITER_FN, MSG_ITER_NULL, MSG_ITER_NUM, MSG_LEN_ARGC, MSG_LEN_TYPE, MSG_LO_A, MSG_PATH_NUL,
    MSG_POP_ARGC, MSG_POP_EMPTY, MSG_POP_TYPE, MSG_PUSH_ARGC, MSG_PUSH_TYPE, MSG_SW_ARGC,
    MSG_TM_A, MSG_TYPE, MSG_UP_A, MSG_UP_ARGC, MSG_WF_ARGC, MSG_WF_FAIL, MSG_WF_NAME, S_T_ARR,
};
use tansnow::native::runtime::{
    EV_A, MSG_EL_ARGC, MSG_EV_ARGC, MSG_EV_TYPE, MSG_EV_UTF8, MSG_FS_FAIL, MSG_LD_TYPE,
    MSG_RL_ARGC, MSG_RL_EOF, MSG_RL_FAIL, MSG_RF_ARGC, MSG_RF_UTF8, MSG_SI_UTF8,
    MSG_STDIN_ARGC,
};

/// 夹具基址（RW 堆域内——bump 头顶 2KB）
const FIX: u64 = BASE + elf::RW_OFF_FIXED + 0x800;

/// 64 位立即装载（测试侧四字恒发 movz+movk×3——值须全 64 位；地址装载才可
/// 三字〔<2^48〕——与 rt::load_static 同形的只有 load_addr_at）
fn ld_imm64(prog: &mut Vec<u32>, rd: R64, v: u64) {
    prog.push(e::movz64(rd, (v & 0xFFFF) as u16, 0));
    prog.push(e::movk64(rd, ((v >> 16) & 0xFFFF) as u16, 1));
    prog.push(e::movk64(rd, ((v >> 32) & 0xFFFF) as u16, 2));
    prog.push(e::movk64(rd, ((v >> 48) & 0xFFFF) as u16, 3));
}

/// 夹具 Val{tag,pay} 直写 RW（tag@0 pay@8——x86 Val 布局同构）
fn store_val(prog: &mut Vec<u32>, addr: u64, tag: u64, pay: u64) {
    ld_imm64(prog, R64::X9, addr);
    ld_imm64(prog, R64::X10, tag);
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(prog, R64::X10, pay);
    prog.push(e::str64(R64::X10, R64::X9, 8));
}

/// D244：把运行时 StrObj*（寄存器）写成 Val{STR, obj} 到固定槽
fn store_str_val(prog: &mut Vec<u32>, addr: u64, sreg: R64) {
    ld_imm64(prog, R64::X9, addr);
    prog.push(e::movz64(R64::X10, 3, 0)); // TAG_STR
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::sub_imm64(R64::X11, sreg, 16, false));
    prog.push(e::str64(R64::X11, R64::X9, 8));
}

/// 单字节标记直写 fd1（围栏逐检查点计数——x1 显式置 sp，rt_write 会推进 x1）
fn mark_out(prog: &mut Vec<u32>, mark: u8) {
    prog.push(e::movz64(R64::X10, mark as u16, 0));
    prog.push(e::strb32(R64::X10, R64::Sp, 0));
    prog.push(e::mov_sp64(R64::X1));
    prog.push(e::movz64(R64::X2, 1, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 64, 0));
    prog.push(e::svc(0));
}

/// 寄存器 vs 立即断言：不等 → die 块（2 字）exit 127；相等 → 落标记
/// （bcond 偏移 +12＝跳过 die 块 3 字——分支目标＝指令自身地址相对）
fn expect(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, reg: R64, want: u64, mark: u8) {
    ld_imm64(prog, R64::X11, want);
    prog.push(e::cmp_reg64(reg, R64::X11));
    prog.push(e::bcond(C64::Eq, 12));
    prog.push(e::movz64(R64::X0, 127, 0));
    call_prim(prog, fixes, CALL_EXIT);
    mark_out(prog, mark);
}

/// 寄存器 vs 寄存器断言（保序检查用）
fn expect_rr(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, ra: R64, rb: R64, mark: u8) {
    prog.push(e::cmp_reg64(ra, rb));
    prog.push(e::bcond(C64::Eq, 12));
    prog.push(e::movz64(R64::X0, 127, 0));
    call_prim(prog, fixes, CALL_EXIT);
    mark_out(prog, mark);
}

/// 围栏 B1：rt_write 直打——栈上 "AB"（D091 短写循环的写通面）
#[test]
fn a64_rt_write() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    prog.push(e::movz64(R64::X3, 0x4241, 0)); // 小端：低字节 'A'
    prog.push(e::str64(R64::X3, R64::Sp, 0));
    prog.push(e::mov_sp64(R64::X1)); // mov from sp＝ADD 别名正形（逻辑形禁 Sp）
    prog.push(e::movz64(R64::X2, 2, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    call_prim(&mut prog, &mut fixes, CALL_WRITE);
    prog.push(e::add_imm64(R64::Sp, R64::Sp, 64, false));
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"AB");
}

/// 围栏 B2：rt_int_to_buf 五值——0／7／−7／123456／i64::MIN（幅值无符号环绕
/// 2^63 逐位仍正确——x86 锚同法；查表优化后补时同栅栏复核）
#[test]
fn a64_rt_int_to_buf() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    let vals = [0i64, 7, -7, 123456, i64::MIN];
    for (i, v) in vals.iter().enumerate() {
        ld_imm64(&mut prog, R64::X0, *v as u64);
        prog.push(e::add_imm64(R64::X1, R64::Sp, 63, false)); // 排他尾
        call_prim(&mut prog, &mut fixes, CALL_ITOB);
        prog.push(e::sub_reg64(R64::X1, R64::X1, R64::X0)); // 起点 = 尾 − len
        prog.push(e::mov_reg64(R64::X2, R64::X0));
        prog.push(e::movz64(R64::X0, 1, 0));
        prog.push(e::movz64(R64::X8, 64, 0));
        prog.push(e::svc(0));
        if i + 1 < vals.len() {
            mark_out(&mut prog, b'|');
        }
    }
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"0|7|-7|123456|-9223372036854775808");
}

/// 围栏 B3：rt_print_int 正负两值（无换行——x86 锚 rt_print_int 同形，
/// 换行由语言面语句层补）
#[test]
fn a64_rt_print_int() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    ld_imm64(&mut prog, R64::X0, 42);
    call_prim(&mut prog, &mut fixes, CALL_PRINTINT);
    ld_imm64(&mut prog, R64::X0, -5i64 as u64);
    call_prim(&mut prog, &mut fixes, CALL_PRINTINT);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"42-5");
}

/// 围栏 B4：rt_print_val 四臂——int／str／bool true/false／null「空」（D034/D080）
#[test]
fn a64_rt_print_val() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX, 1, 42);
    store_val(&mut prog, FIX + 0x10, 4, 1);
    store_val(&mut prog, FIX + 0x20, 4, 0);
    store_val(&mut prog, FIX + 0x30, 5, 0);
    mk_str(&mut prog, &mut fixes, "你好".as_bytes(), R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x40);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false)); // StrObj* = bytes−16
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    for off in [0u64, 0x40, 0x10, 0x20, 0x30] {
        ld_imm64(&mut prog, R64::X0, FIX + off);
        call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    }
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, "42\n你好\ntrue\nfalse\n空\n".as_bytes());
}

/// 围栏 B5：rt_print_val 未知 tag → die MSG_TYPE（exit 127——FLT/FN/ARR/DICT/
/// BIG/BUILTIN 臂挂幕三/后续批，未知面即此栅栏）
#[test]
fn a64_rt_print_val_unknown() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX, 99, 0);
    ld_imm64(&mut prog, R64::X0, FIX);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 127);
    assert_eq!(out, die_expect(&format!("{MSG_TYPE}\n")).as_bytes());
}

/// 围栏 B6：rt_arr_new／push／pop 全生命周期——len/cap 断言、cap×2 增长
/// （3→6）、LIFO 弹序四元素、别名头指针永驻、空弹 die POP_EMPTY（exit 127）
#[test]
fn a64_rt_arr() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    // 元素表（src 降址约定：elem i 在 src−16i）——elem2@FIX、elem1@FIX+16、elem0@FIX+32
    store_val(&mut prog, FIX, 4, 1); // elem2 = BOOL true
    mk_str(&mut prog, &mut fixes, b"hi", R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 16);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8)); // elem1.pay = StrObj*
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // elem1.tag = STR
    store_val(&mut prog, FIX + 32, 1, 10); // elem0 = INT 10
    store_val(&mut prog, FIX + 0x40, 1, 99); // push 源 Val
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0)); // obj（头指针——别名锚）
    prog.push(e::ldr64(R64::X9, R64::X20, 8));
    expect(&mut prog, &mut fixes, R64::X9, 3, b'1'); // len==3
    prog.push(e::ldr64(R64::X9, R64::X20, 16));
    expect(&mut prog, &mut fixes, R64::X9, 3, b'2'); // cap==3
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    ld_imm64(&mut prog, R64::X1, FIX + 0x40);
    call_prim(&mut prog, &mut fixes, CALL_ARRPUSH);
    prog.push(e::ldr64(R64::X9, R64::X20, 8));
    expect(&mut prog, &mut fixes, R64::X9, 4, b'3'); // len==4
    prog.push(e::ldr64(R64::X9, R64::X20, 16));
    expect(&mut prog, &mut fixes, R64::X9, 6, b'4'); // cap==6（3×2）
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    call_prim(&mut prog, &mut fixes, CALL_ARRPOP); // → INT 99
    prog.push(e::mov_reg64(R64::X22, R64::X1)); // pay 先暂存（mark_out 毁 X1）
    expect(&mut prog, &mut fixes, R64::X0, 1, b'5');
    expect(&mut prog, &mut fixes, R64::X22, 99, b'6');
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    call_prim(&mut prog, &mut fixes, CALL_ARRPOP); // → BOOL true（LIFO：99 后即 true）
    ld_imm64(&mut prog, R64::X9, FIX + 0x60);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    ld_imm64(&mut prog, R64::X0, FIX + 0x60);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL); // → "true\n"
    mark_out(&mut prog, b'7');
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    call_prim(&mut prog, &mut fixes, CALL_ARRPOP); // → STR "hi"
    prog.push(e::mov_reg64(R64::X22, R64::X1)); // pay 先暂存（mark_out 毁 X1）
    expect(&mut prog, &mut fixes, R64::X0, 3, b'8');
    prog.push(e::sub_imm64(R64::X11, R64::X19, 16, false)); // 夹具存的是 obj（bytes−16）
    expect_rr(&mut prog, &mut fixes, R64::X22, R64::X11, b'9'); // pay==obj 指针
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    call_prim(&mut prog, &mut fixes, CALL_ARRPOP); // → INT 10
    prog.push(e::mov_reg64(R64::X22, R64::X1)); // pay 先暂存（mark_out 毁 X1）
    expect(&mut prog, &mut fixes, R64::X0, 1, b':');
    expect(&mut prog, &mut fixes, R64::X22, 10, b';');
    prog.push(e::ldr64(R64::X9, R64::X20, 8));
    expect(&mut prog, &mut fixes, R64::X9, 0, b'<'); // len==0
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    call_prim(&mut prog, &mut fixes, CALL_ARRPOP); // 空弹 → die
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    let mut want = b"123456true\n789:;<".to_vec();
    want.extend_from_slice(die_expect(&format!("{MSG_POP_EMPTY}\n")).as_bytes());
    assert_eq!(code, 127);
    assert_eq!(out, want);
}

/// 围栏 B7：rt_index_get 数组——正索引／负尾索引（−1 尾、−3 头）四向
#[test]
fn a64_rt_index_get() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    // 元素表降址：elem0 在 src 本位（最高址 FIX+32）——arr=[10,20,30]
    store_val(&mut prog, FIX, 1, 30); // elem2
    store_val(&mut prog, FIX + 16, 1, 20); // elem1
    store_val(&mut prog, FIX + 32, 1, 10); // elem0（src）
    store_val(&mut prog, FIX + 0x40, 1, 0); // idx 0
    store_val(&mut prog, FIX + 0x50, 1, u64::wrapping_sub(0, 1)); // idx −1
    store_val(&mut prog, FIX + 0x60, 1, u64::wrapping_sub(0, 3)); // idx −3
    store_val(&mut prog, FIX + 0x90, 1, 1); // idx 1
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x80);
    prog.push(e::mov_reg64(R64::X10, R64::X20));
    prog.push(e::str64(R64::X10, R64::X9, 8)); // target.pay = obj
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // target.tag = ARR
    for (idx, want, mark) in
        [(0x40u64, 10u64, b'1'), (0x90, 20, b'2'), (0x50, 30, b'3'), (0x60, 10, b'4')]
    {
        ld_imm64(&mut prog, R64::X0, FIX + 0x70);
        ld_imm64(&mut prog, R64::X1, FIX + 0x80);
        ld_imm64(&mut prog, R64::X2, FIX + idx);
        call_prim(&mut prog, &mut fixes, CALL_IXGET);
        ld_imm64(&mut prog, R64::X9, FIX + 0x70);
        prog.push(e::ldr64(R64::X10, R64::X9, 8));
        expect(&mut prog, &mut fixes, R64::X10, want, mark);
    }
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"1234");
}

/// 围栏 B8：rt_index_set 数组——正写／负尾写（−1）、读回核、未误伤核
#[test]
fn a64_rt_index_set() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    // 元素表降址：elem0 在 src 本位（最高址 FIX+32）——arr=[10,20,30]
    store_val(&mut prog, FIX, 1, 30); // elem2
    store_val(&mut prog, FIX + 16, 1, 20); // elem1
    store_val(&mut prog, FIX + 32, 1, 10); // elem0（src）
    store_val(&mut prog, FIX + 0x40, 1, 1); // idx 1
    store_val(&mut prog, FIX + 0x50, 1, u64::wrapping_sub(0, 1)); // idx −1
    store_val(&mut prog, FIX + 0x60, 1, 0); // idx 0
    store_val(&mut prog, FIX + 0xA0, 1, 2); // idx 2
    store_val(&mut prog, FIX + 0x90, 1, 99); // src Val
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x80);
    prog.push(e::mov_reg64(R64::X10, R64::X20));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    // set arr[1] = 99
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    ld_imm64(&mut prog, R64::X1, FIX + 0x40);
    ld_imm64(&mut prog, R64::X2, FIX + 0x90);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    // get arr[0] → 99？否——arr[0]=10 未误伤（先核写入位）
    ld_imm64(&mut prog, R64::X0, FIX + 0x70);
    ld_imm64(&mut prog, R64::X1, FIX + 0x80);
    ld_imm64(&mut prog, R64::X2, FIX + 0x40);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x70);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 99, b'1');
    // set arr[−1] = 99（负尾＝arr[2]）
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    ld_imm64(&mut prog, R64::X1, FIX + 0x50);
    ld_imm64(&mut prog, R64::X2, FIX + 0x90);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    ld_imm64(&mut prog, R64::X0, FIX + 0x70);
    ld_imm64(&mut prog, R64::X1, FIX + 0x80);
    ld_imm64(&mut prog, R64::X2, FIX + 0xA0);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x70);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 99, b'2');
    // arr[0] 未误伤
    ld_imm64(&mut prog, R64::X0, FIX + 0x70);
    ld_imm64(&mut prog, R64::X1, FIX + 0x80);
    ld_imm64(&mut prog, R64::X2, FIX + 0x60);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x70);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 10, b'3');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"123");
}

/// 围栏 B9：rt_dict_set＋index_get 字典——追加、原位换值保插入序（Q053 锚）、
/// 新键追加、entry1 键指针不变（保序核）
#[test]
fn a64_rt_dict() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    // entries 块（4×24B）
    prog.push(e::movz64(R64::X0, 96, 0));
    call_prim(&mut prog, &mut fixes, CALL_BUMP);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    // DictObj@FIX+0x100 {rc=1,len=0,cap=4,entries}
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 0, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 4, 0));
    prog.push(e::str64(R64::X10, R64::X9, 16));
    prog.push(e::str64(R64::X22, R64::X9, 24));
    mk_str(&mut prog, &mut fixes, b"a", R64::X19);
    mk_str(&mut prog, &mut fixes, b"b", R64::X20);
    mk_str(&mut prog, &mut fixes, b"c", R64::X21);
    // Val 槽放 0x180 起——DictObj 本体占 0x100..0x120，0x110 会压住 cap/entries 槽
    store_val(&mut prog, FIX + 0x180, 1, 1); // Val a→1
    store_val(&mut prog, FIX + 0x190, 1, 2); // Val b→2
    store_val(&mut prog, FIX + 0x1A0, 1, 9); // Val a→9（换值）
    store_val(&mut prog, FIX + 0x1B0, 1, 99); // Val c→99
    // DICTSET(obj, a, 1)
    ld_imm64(&mut prog, R64::X0, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X1, R64::X19, 16, false));
    ld_imm64(&mut prog, R64::X2, FIX + 0x180);
    call_prim(&mut prog, &mut fixes, CALL_DICTSET);
    // DICTSET(obj, b, 2)
    ld_imm64(&mut prog, R64::X0, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X1, R64::X20, 16, false));
    ld_imm64(&mut prog, R64::X2, FIX + 0x190);
    call_prim(&mut prog, &mut fixes, CALL_DICTSET);
    // target Val{DICT, obj}@FIX+0x150
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    ld_imm64(&mut prog, R64::X10, FIX + 0x100);
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 8, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    // idx Val{STR, keyA obj}@FIX+0x160
    ld_imm64(&mut prog, R64::X9, FIX + 0x160);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    // GET a → 1
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x170);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 1, b'1');
    // DICTSET(obj, a, 9)——原位换值
    ld_imm64(&mut prog, R64::X0, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X1, R64::X19, 16, false));
    ld_imm64(&mut prog, R64::X2, FIX + 0x1A0);
    call_prim(&mut prog, &mut fixes, CALL_DICTSET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x108);
    prog.push(e::ldr64(R64::X10, R64::X9, 0));
    expect(&mut prog, &mut fixes, R64::X10, 2, b'2'); // len 仍 2
    // GET a → 9
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x170);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 9, b'3');
    // DICTSET(obj, c, 99)——追加
    ld_imm64(&mut prog, R64::X0, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X1, R64::X21, 16, false));
    ld_imm64(&mut prog, R64::X2, FIX + 0x1B0);
    call_prim(&mut prog, &mut fixes, CALL_DICTSET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x108);
    prog.push(e::ldr64(R64::X10, R64::X9, 0));
    expect(&mut prog, &mut fixes, R64::X10, 3, b'4'); // len 3
    // GET c → 99
    ld_imm64(&mut prog, R64::X9, FIX + 0x160);
    prog.push(e::sub_imm64(R64::X10, R64::X21, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8)); // idx.pay = keyC obj
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x170);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 99, b'5');
    // 保序核：entry1 键 == keyB obj（a 换值不动位次——Q053 香蕉锚同构）
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::ldr64(R64::X10, R64::X9, 24)); // entries
    prog.push(e::ldr64(R64::X10, R64::X10, 24)); // entry1.key
    prog.push(e::sub_imm64(R64::X11, R64::X20, 16, false)); // keyB obj
    expect_rr(&mut prog, &mut fixes, R64::X10, R64::X11, b'6');
    // GET b → 2（保序后值未动）
    ld_imm64(&mut prog, R64::X9, FIX + 0x160);
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x170);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 2, b'7');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"1234567");
}

// ---- die 面栅栏（文案单源＝x86 常量；逐字断言＋exit 127）----

/// D315 幕一开关（原 D312 尝试）：A64 die 面是否带「（第 N 行）」行号尾。
/// 现态＝`true`（D315 起 A64 有行号）；两形见 `die_expect_at`（选择器真编译＝真实行）与 `die_expect`（手工装机器码恒 0）。
const A64_DIE_LINE_TAIL: bool = true;

/// D315 期望形汇点（原 D312 尝试）——die 文案期望形的**唯一**出口（判据单一事实源，房规 56 同族）。
/// 开关关时恒等；开时在末尾换行前插入「（第 line 行）」。
/// `die_expect` 恒 0 之由：手工装机器码不经 `Ins::Line`，CurLine 槽值恒 0；选择器真编译面用 `die_expect_at(want, 真实行)`。
fn die_expect_at(want: &str, line: u32) -> String {
    if !A64_DIE_LINE_TAIL {
        return want.to_string();
    }
    let tail = format!("（第 {line} 行）");
    match want.rfind('\n') {
        Some(i) => format!("{}{}{}", &want[..i], tail, &want[i..]),
        None => format!("{want}{tail}"),
    }
}

/// 手工装机器码面的默认形（不经 `Ins::Line`，CurLine 恒 0）。
fn die_expect(want: &str) -> String {
    die_expect_at(want, 0)
}

/// **D316**：选择器真编译面的调用栈块（D208 三端同文）——`frames` 首项＝die 帧。
fn trace_block(frames: &[(&str, u32)]) -> String {
    let mut s = String::from("\n调用栈（内→外）：");
    for (name, line) in frames {
        s.push_str(&format!("\n  于 {name} 第 {line} 行"));
    }
    s
}

/// 消息形＋调用栈块：消息尾的 `\n` 与 trace 头的前导 `\n` 是同一换行
/// （L_DIE_HARD：行号尾 → trace 头自带 `\n` → 终局 NL），故先剥尾再拼。
fn with_trace(msg: String, frames: &[(&str, u32)]) -> String {
    let body = msg.strip_suffix('\n').unwrap_or(&msg);
    format!("{body}{}\n", trace_block(frames))
}

/// 单帧（主）die 面的期望形：行号尾＋调用栈块（die 帧＝主）。
fn die_expect_sel(want: &str, line: u32) -> String {
    with_trace(die_expect_at(want, line), &[("主", line)])
}

/// die 面通用跑法：程序调死点后接不可达 exit；断言 127＋文案逐字
fn run_die_face(prog: &[u32], fixes: &[(usize, u32)], want: &str, heap: u64) {
    let img = rt_link(prog, fixes, heap);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 127, "die 面应 exit 127：{want}");
    assert_eq!(out, die_expect(want).as_bytes(), "die 文案逐字");
}

/// die 面 1：rt_die_ix 直调——「…越界：3（长度 3）」
#[test]
fn a64_rt_die_ix_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::movz64(R64::X0, 3, 0));
    prog.push(e::movz64(R64::X1, 3, 0));
    call_prim(&mut prog, &mut fixes, CALL_DIEIX);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{IX_A}3{IX_B}3{IX_C}\n"), 4096);
}

/// die 面 2：rt_die_dkey——「…字典没有键：没」
#[test]
fn a64_rt_die_dkey_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, "没".as_bytes(), R64::X19);
    prog.push(e::sub_imm64(R64::X0, R64::X19, 16, false));
    call_prim(&mut prog, &mut fixes, CALL_DIEDKEY);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{DKEY_A}没\n"), 4096);
}

/// die 面 3：rt_die_typ——栈上前缀＋tag→名（ARR →「数组」）
#[test]
fn a64_rt_die_typ_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    prog.push(e::movz64(R64::X3, 0x6261, 0)); // 'a''b'（小端低 16 位）
    prog.push(e::movk64(R64::X3, 0x3A63, 1)); // 'c'':'（次 16 位）
    prog.push(e::str64(R64::X3, R64::Sp, 0));
    prog.push(e::mov_sp64(R64::X0));
    prog.push(e::movz64(R64::X1, 4, 0));
    prog.push(e::movz64(R64::X2, 7, 0)); // TAG_ARR
    call_prim(&mut prog, &mut fixes, CALL_DIETYP);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("abc:{}\n", S_T_ARR), 4096);
}

/// die 面 4：rt_arr_pop 空数组——「…数组已空，无可弹出」
#[test]
fn a64_rt_pop_empty_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::movz64(R64::X0, 0, 0));
    prog.push(e::movz64(R64::X1, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    prog.push(e::mov_reg64(R64::X0, R64::X20));
    call_prim(&mut prog, &mut fixes, CALL_ARRPOP);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_POP_EMPTY}\n"), 4096);
}

/// 三元素 int 数组夹具（die 面共用——arr/target/idx/src/dst 五 Val 槽）
fn arr3_fixture(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>) {
    store_val(prog, FIX, 1, 10);
    store_val(prog, FIX + 16, 1, 20);
    store_val(prog, FIX + 32, 1, 30);
    store_val(prog, FIX + 0x40, 1, 3); // idx 3（越界）
    store_val(prog, FIX + 0x60, 1, 0); // idx 0
    store_val(prog, FIX + 0x90, 1, 99); // src Val
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(prog, R64::X1, FIX + 32);
    call_prim(prog, fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(prog, R64::X9, FIX + 0x80);
    prog.push(e::mov_reg64(R64::X10, R64::X20));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // target Val{ARR, obj}
}

/// die 面 5：rt_index_get 越界（i=3 len=3——文案用原始 i）
#[test]
fn a64_rt_ixget_oob_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    arr3_fixture(&mut prog, &mut fixes);
    ld_imm64(&mut prog, R64::X0, FIX + 0x70);
    ld_imm64(&mut prog, R64::X1, FIX + 0x80);
    ld_imm64(&mut prog, R64::X2, FIX + 0x40);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{IX_A}3{IX_B}3{IX_C}\n"), 8192);
}

/// die 面 6：rt_index_get 索引类型（STR idx →「…下标需要整数，得到 文字」）
#[test]
fn a64_rt_ixget_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    arr3_fixture(&mut prog, &mut fixes);
    mk_str(&mut prog, &mut fixes, b"x", R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x50);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // idx Val{STR, obj}
    ld_imm64(&mut prog, R64::X0, FIX + 0x70);
    ld_imm64(&mut prog, R64::X1, FIX + 0x80);
    ld_imm64(&mut prog, R64::X2, FIX + 0x50);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_IXGET_INT}文字\n"), 8192);
}

/// die 面 7：rt_index_get 受体类型（INT target →「…只有数组/字典能下标，得到 数」）
#[test]
fn a64_rt_ixget_target_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x80, 1, 42); // target Val{INT, 42}
    store_val(&mut prog, FIX + 0x40, 1, 0); // idx
    ld_imm64(&mut prog, R64::X0, FIX + 0x70);
    ld_imm64(&mut prog, R64::X1, FIX + 0x80);
    ld_imm64(&mut prog, R64::X2, FIX + 0x40);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_IXGET_ONLY}数\n"), 4096);
}

/// 字典夹具（die 面共用——单键 a→1）
fn dict1_fixture(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>) {
    prog.push(e::movz64(R64::X0, 96, 0));
    call_prim(prog, fixes, CALL_BUMP);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    ld_imm64(prog, R64::X9, FIX + 0x100);
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 0, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 4, 0));
    prog.push(e::str64(R64::X10, R64::X9, 16));
    prog.push(e::str64(R64::X22, R64::X9, 24));
    mk_str(prog, fixes, b"a", R64::X19);
    store_val(prog, FIX + 0x180, 1, 1); // Val 槽避让 DictObj（0x100..0x120）
    ld_imm64(prog, R64::X0, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X1, R64::X19, 16, false));
    ld_imm64(prog, R64::X2, FIX + 0x180);
    call_prim(prog, fixes, CALL_DICTSET);
    ld_imm64(prog, R64::X9, FIX + 0x150);
    ld_imm64(prog, R64::X10, FIX + 0x100);
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 8, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // target Val{DICT, obj}
}

/// die 面 8：rt_index_get 字典缺键——「…字典没有键：没」
#[test]
fn a64_rt_dict_miss_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    dict1_fixture(&mut prog, &mut fixes);
    mk_str(&mut prog, &mut fixes, "没".as_bytes(), R64::X20);
    ld_imm64(&mut prog, R64::X9, FIX + 0x160);
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // idx Val{STR, 没obj}
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{DKEY_A}没\n"), 8192);
}

/// die 面 9：rt_index_get 字典键类型（INT idx →「…键需要是文字，得到 数」）
#[test]
fn a64_rt_dict_keytype_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    dict1_fixture(&mut prog, &mut fixes);
    store_val(&mut prog, FIX + 0x160, 1, 5); // idx Val{INT, 5}
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_DKEY_GET}数\n"), 8192);
}

/// die 面 10：rt_index_set 越界（文案用原始 i——set 族同 rt_die_ix）
#[test]
fn a64_rt_ixset_oob_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    arr3_fixture(&mut prog, &mut fixes);
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    ld_imm64(&mut prog, R64::X1, FIX + 0x40);
    ld_imm64(&mut prog, R64::X2, FIX + 0x90);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{IX_A}3{IX_B}3{IX_C}\n"), 8192);
}

/// die 面 11：rt_index_set 索引类型（set 族文案无类型名）
#[test]
fn a64_rt_ixset_int_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    arr3_fixture(&mut prog, &mut fixes);
    mk_str(&mut prog, &mut fixes, b"x", R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x50);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    ld_imm64(&mut prog, R64::X1, FIX + 0x50);
    ld_imm64(&mut prog, R64::X2, FIX + 0x90);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_IXSET_INT}\n"), 8192);
}

/// die 面 12：rt_index_set 受体类型（set 族文案无类型名）
#[test]
fn a64_rt_ixset_only_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x80, 1, 42); // target Val{INT, 42}
    store_val(&mut prog, FIX + 0x40, 1, 0);
    store_val(&mut prog, FIX + 0x90, 1, 99);
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    ld_imm64(&mut prog, R64::X1, FIX + 0x40);
    ld_imm64(&mut prog, R64::X2, FIX + 0x90);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_IXSET_ONLY}\n"), 4096);
}

/// die 面 13：rt_index_set 字典键类型（set 族文案无类型名）
#[test]
fn a64_rt_ixset_key_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    dict1_fixture(&mut prog, &mut fixes);
    store_val(&mut prog, FIX + 0x160, 1, 5); // idx Val{INT, 5}
    store_val(&mut prog, FIX + 0x90, 1, 99); // src Val
    ld_imm64(&mut prog, R64::X0, FIX + 0x150);
    ld_imm64(&mut prog, R64::X1, FIX + 0x160);
    ld_imm64(&mut prog, R64::X2, FIX + 0x90);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_IXSET_KEY}\n"), 8192);
}

/// 临时最小复现：仅 ARRNEW(3, 夹具) → exit 0
#[test]
fn a64_rt_arrnew_min() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    store_val(&mut prog, FIX, 1, 10);
    store_val(&mut prog, FIX + 16, 1, 20);
    store_val(&mut prog, FIX + 32, 1, 30);
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"");
}

// ---- 幕二续 C：字典与迭代（dict_new／iter_new 三臂／iter_next——取证档 §九）----

/// 围栏 C1：rt_dict_new 两对——len=2、插入序 get a→1／get b→2（last-wins
/// ＝dict_set 原生得；src 降址约定：对 i 的键 Val 在 src−32i、值在键下方 16B）
#[test]
fn a64_rt_dictnew() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"a", R64::X19);
    mk_str(&mut prog, &mut fixes, b"b", R64::X20);
    prog.push(e::sub_imm64(R64::X21, R64::X20, 16, false)); // keyB obj（暂存——X20 将被覆盖）
    // 对偶降址夹具：key0 Val@FIX+0x100、val0@FIX+0xF0、key1@FIX+0xE0、val1@FIX+0xD0
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8)); // key0.pay = a obj
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // key0.tag = STR
    store_val(&mut prog, FIX + 0xF0, 1, 1); // val0 = {INT, 1}
    ld_imm64(&mut prog, R64::X9, FIX + 0xE0);
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8)); // key1.pay = b obj
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // key1.tag = STR
    store_val(&mut prog, FIX + 0xD0, 1, 2); // val1 = {INT, 2}
    prog.push(e::movz64(R64::X0, 2, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 0x100);
    call_prim(&mut prog, &mut fixes, CALL_DICTNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0)); // DictObj*
    prog.push(e::ldr64(R64::X9, R64::X20, 8));
    expect(&mut prog, &mut fixes, R64::X9, 2, b'1'); // len==2
    // target Val{DICT, obj}@FIX+0x150、idx/dst 槽避让（0x160/0x170/0x180 起）
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::str64(R64::X20, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 8, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x160);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8)); // idx = a obj
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x170);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 1, b'2'); // get a → 1
    ld_imm64(&mut prog, R64::X9, FIX + 0x160);
    prog.push(e::str64(R64::X21, R64::X9, 8)); // idx = b obj
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X9, FIX + 0x170);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 2, b'3'); // get b → 2
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"123");
}

/// die 面 13：rt_dict_new 键类型（INT 键 →「…键需要是文字，得到 数」）
#[test]
fn a64_rt_dictnew_keytype_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42); // key0 Val{INT, 42}（非文字）
    store_val(&mut prog, FIX + 0xF0, 1, 1); // val0
    prog.push(e::movz64(R64::X0, 1, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 0x100);
    call_prim(&mut prog, &mut fixes, CALL_DICTNEW);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_DKEY_GET}数\n"), 4096);
}

/// 围栏 C2：iter 数组——三元素快照 next 三取＋穷尽 ok=假且 cur 保持
/// （元素表降址：elem0 在 src 本位＝最高址）
#[test]
fn a64_rt_iter_arr() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    store_val(&mut prog, FIX, 1, 30); // elem2
    store_val(&mut prog, FIX + 16, 1, 20); // elem1
    store_val(&mut prog, FIX + 32, 1, 10); // elem0（src）
    store_val(&mut prog, FIX + 0xA0, 1, 99); // cur 哨兵（穷尽面核「保持」）
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X21, R64::X0)); // obj
    ld_imm64(&mut prog, R64::X9, FIX + 0x80);
    prog.push(e::str64(R64::X21, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // src Val{ARR, obj}
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0)); // IterObj*
    for (i, want) in [10u64, 20, 30].into_iter().enumerate() {
        prog.push(e::mov_reg64(R64::X0, R64::X20)); // IterObj*
        ld_imm64(&mut prog, R64::X1, FIX + 0xA0);
        ld_imm64(&mut prog, R64::X2, FIX + 0xB0);
        call_prim(&mut prog, &mut fixes, CALL_ITERNEXT);
        let mark = b'1' + (i as u8) * 2; // 1,3,5——与 cur 核 2,4,6 不重叠
        ld_imm64(&mut prog, R64::X9, FIX + 0xB0);
        prog.push(e::ldr64(R64::X10, R64::X9, 8));
        expect(&mut prog, &mut fixes, R64::X10, 1, mark); // ok=真
        let mark2 = mark + 1;
        ld_imm64(&mut prog, R64::X9, FIX + 0xA0);
        prog.push(e::ldr64(R64::X10, R64::X9, 8));
        expect(&mut prog, &mut fixes, R64::X10, want, mark2); // cur.pay
    }
    // 第 4 取：穷尽 → ok=假、cur 保持哨兵 99（先重置哨兵——前三次 next 已覆写 cur）
    store_val(&mut prog, FIX + 0xA0, 1, 99);
    prog.push(e::mov_reg64(R64::X0, R64::X20)); // IterObj*
    ld_imm64(&mut prog, R64::X1, FIX + 0xA0);
    ld_imm64(&mut prog, R64::X2, FIX + 0xB0);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEXT);
    ld_imm64(&mut prog, R64::X9, FIX + 0xB0);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 0, b'7'); // ok=假
    ld_imm64(&mut prog, R64::X9, FIX + 0xA0);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 99, b'8'); // cur 保持
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"12345678");
}

/// 围栏 C3：iter 字符串——逐码点单字（"ab你"＝3 码点 5 字节；逐个写出核）
#[test]
fn a64_rt_iter_str() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "ab你".as_bytes(), R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x80);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // src Val{STR, obj}
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0)); // IterObj*
    // 三取：cur=单字 StrObj*——字节直写 fd1（长 1/1/3）
    for (i, blen) in [1u16, 1, 3].into_iter().enumerate() {
        prog.push(e::mov_reg64(R64::X0, R64::X20)); // IterObj*
        ld_imm64(&mut prog, R64::X1, FIX + 0xA0);
        ld_imm64(&mut prog, R64::X2, FIX + 0xB0);
        call_prim(&mut prog, &mut fixes, CALL_ITERNEXT);
        ld_imm64(&mut prog, R64::X9, FIX + 0xA0);
        prog.push(e::ldr64(R64::X10, R64::X9, 8)); // 单字 StrObj*
        prog.push(e::add_imm64(R64::X11, R64::X10, 16, false)); // bytes
        write_out(&mut prog, R64::X11, blen);
        let mark = b'1' + i as u8;
        mark_out(&mut prog, mark);
    }
    // 第 4 取：穷尽 → ok=假
    prog.push(e::mov_reg64(R64::X0, R64::X20)); // IterObj*
    ld_imm64(&mut prog, R64::X1, FIX + 0xA0);
    ld_imm64(&mut prog, R64::X2, FIX + 0xB0);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEXT);
    ld_imm64(&mut prog, R64::X9, FIX + 0xB0);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 0, b'4');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "a1b2你34".as_bytes());
}

/// 围栏 C4：iter 字典——键快照（插入序；指针快照零拷贝——单字直写核）
#[test]
fn a64_rt_iter_dict() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"a", R64::X19);
    mk_str(&mut prog, &mut fixes, b"b", R64::X20);
    prog.push(e::sub_imm64(R64::X21, R64::X20, 16, false)); // keyB obj
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // key0 Val
    store_val(&mut prog, FIX + 0xF0, 1, 1); // val0
    ld_imm64(&mut prog, R64::X9, FIX + 0xE0);
    prog.push(e::str64(R64::X21, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // key1 Val
    store_val(&mut prog, FIX + 0xD0, 1, 2); // val1
    prog.push(e::movz64(R64::X0, 2, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 0x100);
    call_prim(&mut prog, &mut fixes, CALL_DICTNEW);
    prog.push(e::mov_reg64(R64::X21, R64::X0)); // DictObj*（X20 已 retire）
    ld_imm64(&mut prog, R64::X9, FIX + 0x80);
    prog.push(e::str64(R64::X21, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 8, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // src Val{DICT, obj}
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0)); // IterObj*
    for (i, klen) in [1u16, 1].into_iter().enumerate() {
        prog.push(e::mov_reg64(R64::X0, R64::X20)); // IterObj*
        ld_imm64(&mut prog, R64::X1, FIX + 0xA0);
        ld_imm64(&mut prog, R64::X2, FIX + 0xB0);
        call_prim(&mut prog, &mut fixes, CALL_ITERNEXT);
        ld_imm64(&mut prog, R64::X9, FIX + 0xA0);
        prog.push(e::ldr64(R64::X10, R64::X9, 8)); // 键 StrObj*
        prog.push(e::add_imm64(R64::X11, R64::X10, 16, false));
        write_out(&mut prog, R64::X11, klen);
        let mark = b'1' + i as u8;
        mark_out(&mut prog, mark);
    }
    prog.push(e::mov_reg64(R64::X0, R64::X20)); // IterObj*
    ld_imm64(&mut prog, R64::X1, FIX + 0xA0);
    ld_imm64(&mut prog, R64::X2, FIX + 0xB0);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEXT);
    ld_imm64(&mut prog, R64::X9, FIX + 0xB0);
    prog.push(e::ldr64(R64::X10, R64::X9, 8));
    expect(&mut prog, &mut fixes, R64::X10, 0, b'3');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"a1b23");
}

/// die 面 14–17：iter 拒收四文案（数/真假值/空/函数——die_static 直发）
#[test]
fn a64_rt_iter_num_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x80, 1, 42); // Val{INT, 42}
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_ITER_NUM}\n"), 4096);
}

#[test]
fn a64_rt_iter_bool_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x80, 4, 1); // Val{BOOL, 1}
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_ITER_BOOL}\n"), 4096);
}

#[test]
fn a64_rt_iter_null_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x80, 5, 0); // Val{NULL, 0}
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_ITER_NULL}\n"), 4096);
}

#[test]
fn a64_rt_iter_fn_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x80, 6, 0); // Val{FN, 0}（未知/函数面）
    ld_imm64(&mut prog, R64::X0, FIX + 0x80);
    call_prim(&mut prog, &mut fixes, CALL_ITERNEW);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_ITER_FN}\n"), 4096);
}

// ---- 幕二续 D：内置分派骨架＋四内置（长度/追加/弹出/是空——取证档 §十）----
/// args 基址惯例：args[0] 在基址本位（FIX+0x100）、args[i] 在基址−16i
/// （x86 M4-7 同契约）
/// 调用辅助：rt_builtin(id, argc, args 基址=FIX+0x100)
fn call_builtin(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, id: u64, argc: u64) {
    prog.push(e::movz64(R64::X0, id as u16, 0));
    prog.push(e::movz64(R64::X1, argc as u16, 0));
    ld_imm64(prog, R64::X2, FIX + 0x100);
    call_prim(prog, fixes, CALL_BUILTIN);
}

/// 围栏 D1：长度三面——str=码点数（「中英双语」=4）/ arr=len / dict=len
#[test]
fn a64_rt_builtin_len() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "中英双语".as_bytes(), R64::X19);
    // args[0] Val{STR, obj}@FIX+0xF0
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 1, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // tag/pay 双暂存（mark_out 毁 X0+X1）
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 1, b'1'); // tag=INT
    expect(&mut prog, &mut fixes, R64::X23, 4, b'2'); // 4 码点
    // arr 面：arr [10,20,30] → len 3
    store_val(&mut prog, FIX, 1, 30);
    store_val(&mut prog, FIX + 16, 1, 20);
    store_val(&mut prog, FIX + 32, 1, 10);
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X20, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 1, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 1, b'3');
    expect(&mut prog, &mut fixes, R64::X23, 3, b'4');
    // dict 面：1 对 a→7 → len 1
    mk_str(&mut prog, &mut fixes, b"a", R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // key0 Val
    store_val(&mut prog, FIX + 0xF0, 1, 7); // val0
    prog.push(e::movz64(R64::X0, 1, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 0x100);
    call_prim(&mut prog, &mut fixes, CALL_DICTNEW);
    prog.push(e::mov_reg64(R64::X21, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X21, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 8, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // args0 Val{DICT, obj}
    call_builtin(&mut prog, &mut fixes, 1, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 1, b'5');
    expect(&mut prog, &mut fixes, R64::X23, 1, b'6');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"123456");
}

/// 围栏 D2：追加（别名语义 len 3→4）＋弹出双值（LIFO 99→30）
#[test]
fn a64_rt_builtin_push_pop() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    store_val(&mut prog, FIX, 1, 30);
    store_val(&mut prog, FIX + 16, 1, 20);
    store_val(&mut prog, FIX + 32, 1, 10);
    prog.push(e::movz64(R64::X0, 3, 0));
    ld_imm64(&mut prog, R64::X1, FIX + 32);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X20, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // args0 Val{ARR, obj}
    store_val(&mut prog, FIX + 0xF0, 1, 99); // args1 Val{INT, 99}
    call_builtin(&mut prog, &mut fixes, 2, 2); // 追加(数组, 99)
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // tag/pay 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 5, b'1'); // tag=NULL
    expect(&mut prog, &mut fixes, R64::X23, 0, b'2'); // pay=0
    prog.push(e::ldr64(R64::X9, R64::X20, 8));
    expect(&mut prog, &mut fixes, R64::X9, 4, b'3'); // len==4（别名写通）
    call_builtin(&mut prog, &mut fixes, 3, 1); // 弹出
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 1, b'4'); // tag=INT
    expect(&mut prog, &mut fixes, R64::X23, 99, b'5'); // pay=99（LIFO）
    call_builtin(&mut prog, &mut fixes, 3, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 1, b'6');
    expect(&mut prog, &mut fixes, R64::X23, 30, b'7');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"1234567");
}

/// 围栏 D3：是空五面——str 空/非空（字节长）＋arr 空/非空（BOOL tag）
#[test]
fn a64_rt_builtin_empty() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"", R64::X19); // 空文字
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 6, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // tag/pay 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 4, b'1'); // tag=BOOL
    expect(&mut prog, &mut fixes, R64::X23, 1, b'2'); // 空 → 真
    mk_str(&mut prog, &mut fixes, b"a", R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 6, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 4, b'3'); // tag=BOOL
    expect(&mut prog, &mut fixes, R64::X23, 0, b'4'); // 非空 → 假
    // arr 空：arrnew(0) → len 0
    prog.push(e::movz64(R64::X0, 0, 0));
    prog.push(e::movz64(R64::X1, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X20, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 6, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 4, b'5');
    expect(&mut prog, &mut fixes, R64::X23, 1, b'6');
    // arr 非空：[10]
    store_val(&mut prog, FIX, 1, 10);
    prog.push(e::movz64(R64::X0, 1, 0));
    ld_imm64(&mut prog, R64::X1, FIX);
    call_prim(&mut prog, &mut fixes, CALL_ARRNEW);
    prog.push(e::mov_reg64(R64::X20, R64::X0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X20, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 7, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 6, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 4, b'7');
    expect(&mut prog, &mut fixes, R64::X23, 0, b'8');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"12345678");
}

/// die 面 18：长度 argc（0 参 →「长度 需要 1 个参数」）
#[test]
fn a64_rt_builtin_len_argc_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 1, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_LEN_ARGC}\n"), 4096);
}

/// die 面 19：长度 类型（INT →「…得到 数」）
#[test]
fn a64_rt_builtin_len_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42); // args0 Val{INT, 42}
    call_builtin(&mut prog, &mut fixes, 1, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_LEN_TYPE}数\n"), 4096);
}

/// die 面 20：追加 argc（1 参 →「追加 需要 2 个参数：追加(数组, 值)」）
#[test]
fn a64_rt_builtin_push_argc_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 7, 0); // args0 Val{ARR, 0}——argc 先死
    call_builtin(&mut prog, &mut fixes, 2, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_PUSH_ARGC}\n"), 4096);
}

/// die 面 21：追加 类型（INT 首参 →「…得到 数」）
#[test]
fn a64_rt_builtin_push_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42); // args0 Val{INT, 42}
    store_val(&mut prog, FIX + 0xF0, 1, 1); // args1
    call_builtin(&mut prog, &mut fixes, 2, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_PUSH_TYPE}数\n"), 4096);
}

/// die 面 22：弹出 argc
#[test]
fn a64_rt_builtin_pop_argc_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 3, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_POP_ARGC}\n"), 4096);
}

/// die 面 23：弹出 类型（STR →「…得到 文字」）
#[test]
fn a64_rt_builtin_pop_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"a", R64::X19);
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    call_builtin(&mut prog, &mut fixes, 3, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_POP_TYPE}文字\n"), 4096);
}

/// die 面 24：是空 类型（INT →「…得到 数」）
#[test]
fn a64_rt_builtin_empty_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 6, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_EMPTY_TYPE}数\n"), 4096);
}

/// die 面 25：未知内置 id（99 → MSG_BUILTIN_M4B 显式诊断）
#[test]
fn a64_rt_builtin_unknown_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 99, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_BUILTIN_M4B}\n"), 4096);
}




// ---- 幕二续 E：字符串内置第二批（大写/小写/去空白/开头是/结尾是——§十一）----

/// args[0]＝文字 Val 直写基址本位（串 StrObj* 由 reg−16 得）
fn write_args0_str(prog: &mut Vec<u32>, reg: R64) {
    ld_imm64(prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, reg, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
}

/// 围栏 E1：大写/小写——ASCII 映射＋非 ASCII 原样（「中aB3z」→「中AB3Z」/「中Ab3z」）
#[test]
fn a64_rt_builtin_up_lo() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "中aB3z".as_bytes(), R64::X19);
    write_args0_str(&mut prog, R64::X19);
    call_builtin(&mut prog, &mut fixes, 24, 1); // 大写
    prog.push(e::mov_reg64(R64::X22, R64::X0)); // 双暂存（mark_out 毁 X0+X1）
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 3, b'1'); // tag=STR
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::add_imm64(R64::X10, R64::X23, 16, false));
    write_out(&mut prog, R64::X10, 7); // 出串 7 字节（中=3B＋AB3Z=4B）
    mark_out(&mut prog, b'2');
    mk_str(&mut prog, &mut fixes, "中aB3z".as_bytes(), R64::X19);
    write_args0_str(&mut prog, R64::X19);
    call_builtin(&mut prog, &mut fixes, 25, 1); // 小写
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 3, b'3');
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::add_imm64(R64::X10, R64::X23, 16, false));
    write_out(&mut prog, R64::X10, 7);
    mark_out(&mut prog, b'4');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "1中AB3Z23中ab3z4".as_bytes());
}

/// 围栏 E2：去空白——两侧空白剥除（len 核）＋无空白原样
#[test]
fn a64_rt_builtin_trim() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"\t ab \n", R64::X19); // 6 字节
    write_args0_str(&mut prog, R64::X19);
    call_builtin(&mut prog, &mut fixes, 23, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 3, b'1');
    prog.push(e::ldr64(R64::X9, R64::X23, 8));
    expect(&mut prog, &mut fixes, R64::X9, 2, b'2'); // 出串 "ab"
    mk_str(&mut prog, &mut fixes, b"c", R64::X19); // 无空白 → 原样
    write_args0_str(&mut prog, R64::X19);
    call_builtin(&mut prog, &mut fixes, 23, 1);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 3, b'3');
    prog.push(e::ldr64(R64::X9, R64::X23, 8));
    expect(&mut prog, &mut fixes, R64::X9, 1, b'4');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"1234");
}

/// 围栏 E3：开头是/结尾是——中/不中/前缀长于串
#[test]
fn a64_rt_builtin_sw_ew() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"abc", R64::X19); // 串
    mk_str(&mut prog, &mut fixes, b"ab", R64::X20); // 前缀（中）
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::sub_imm64(R64::X10, R64::X19, 16, false));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100); // X9 被 rt 臂消费（x9–x17 caller-clobbered）
    prog.push(e::sub_imm64(R64::X11, R64::X9, 16, false)); // args1 槽＝基址−16
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X11, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X11, 0));
    call_builtin(&mut prog, &mut fixes, 26, 2); // 开头是
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 4, b'1'); // tag=BOOL
    expect(&mut prog, &mut fixes, R64::X23, 1, b'2'); // 真
    mk_str(&mut prog, &mut fixes, b"bc", R64::X20); // 前缀（不中）
    ld_imm64(&mut prog, R64::X9, FIX + 0x100); // X9 被 rt 臂消费（x9–x17 caller-clobbered）
    prog.push(e::sub_imm64(R64::X11, R64::X9, 16, false));
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X11, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X11, 0));
    call_builtin(&mut prog, &mut fixes, 26, 2);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X23, 0, b'3'); // 假
    expect(&mut prog, &mut fixes, R64::X22, 4, b'4');
    mk_str(&mut prog, &mut fixes, b"abcd", R64::X20); // 前缀长于串 → 假
    ld_imm64(&mut prog, R64::X9, FIX + 0x100); // X9 被 rt 臂消费（x9–x17 caller-clobbered）
    prog.push(e::sub_imm64(R64::X11, R64::X9, 16, false));
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X11, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X11, 0));
    call_builtin(&mut prog, &mut fixes, 26, 2);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X23, 0, b'5');
    expect(&mut prog, &mut fixes, R64::X22, 4, b'6');
    mk_str(&mut prog, &mut fixes, b"bc", R64::X20); // 后缀（中）
    ld_imm64(&mut prog, R64::X9, FIX + 0x100); // X9 被 rt 臂消费（x9–x17 caller-clobbered）
    prog.push(e::sub_imm64(R64::X11, R64::X9, 16, false));
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X11, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X11, 0));
    call_builtin(&mut prog, &mut fixes, 27, 2); // 结尾是
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X22, 4, b'7');
    expect(&mut prog, &mut fixes, R64::X23, 1, b'8');
    mk_str(&mut prog, &mut fixes, b"zz", R64::X20); // 后缀（不中）
    ld_imm64(&mut prog, R64::X9, FIX + 0x100); // X9 被 rt 臂消费（x9–x17 caller-clobbered）
    prog.push(e::sub_imm64(R64::X11, R64::X9, 16, false));
    prog.push(e::sub_imm64(R64::X10, R64::X20, 16, false));
    prog.push(e::str64(R64::X10, R64::X11, 8));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X11, 0));
    call_builtin(&mut prog, &mut fixes, 27, 2);
    prog.push(e::mov_reg64(R64::X22, R64::X0));
    prog.push(e::mov_reg64(R64::X23, R64::X1));
    expect(&mut prog, &mut fixes, R64::X23, 0, b'9');
    expect(&mut prog, &mut fixes, R64::X22, 4, b':');
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"123456789:");
}

/// die 面 26–31：大写 argc/类型＋小写/去空白类型＋开头是/结尾是 argc
#[test]
fn a64_rt_builtin_up_argc_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 24, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_UP_ARGC}\n"), 4096);
}

#[test]
fn a64_rt_builtin_up_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 24, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_UP_A}数\n"), 4096);
}

#[test]
fn a64_rt_builtin_lo_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 25, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_LO_A}数\n"), 4096);
}

#[test]
fn a64_rt_builtin_tm_type_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 23, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_TM_A}数\n"), 4096);
}

#[test]
fn a64_rt_builtin_sw_argc_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 26, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_SW_ARGC}\n"), 4096);
}

#[test]
fn a64_rt_builtin_ew_argc_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 27, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_EW_ARGC}\n"), 4096);
}



// ==================== D244：文件系统写入面五件 ====================

/// D244-1：写文件——openat/write/close 全链，VFS 字节逐字
#[test]
fn a64_fs_write_file() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "梦a.txt".as_bytes(), R64::X19);
    mk_str(&mut prog, &mut fixes, "你好".as_bytes(), R64::X20);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_str_val(&mut prog, FIX + 0xF0, R64::X20);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (m, code) = run_kernel_state(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    assert_eq!(
        m.vfs.get("/梦a.txt").map(|v| v.as_slice()),
        Some("你好".as_bytes()),
        "写文件内容不符"
    );
}

/// D244-2：空内容造空文件＋短写围栏（每次 write 至多 1 字节，续写环必须补齐）
#[test]
fn a64_fs_write_empty_and_short() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "短.txt".as_bytes(), R64::X19);
    mk_str(&mut prog, &mut fixes, b"abcdef", R64::X20);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_str_val(&mut prog, FIX + 0xF0, R64::X20);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    mk_str(&mut prog, &mut fixes, "空.txt".as_bytes(), R64::X21);
    mk_str(&mut prog, &mut fixes, b"", R64::X22);
    store_str_val(&mut prog, FIX + 0x100, R64::X21);
    store_str_val(&mut prog, FIX + 0xF0, R64::X22);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.short_write = true;
    });
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    assert_eq!(
        m.vfs.get("/短.txt").map(|v| v.as_slice()),
        Some(b"abcdef".as_slice()),
        "短写续写未补齐"
    );
    assert_eq!(
        m.vfs.get("/空.txt").map(|v| v.as_slice()),
        Some(b"".as_slice()),
        "空内容应造空文件"
    );
}

/// D244-3：删文件/建目录/改名/删目录——VFS 与目录集终态
#[test]
fn a64_fs_mutations() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    // 写 a.txt "x"
    mk_str(&mut prog, &mut fixes, "a.txt".as_bytes(), R64::X19);
    mk_str(&mut prog, &mut fixes, b"x", R64::X20);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_str_val(&mut prog, FIX + 0xF0, R64::X20);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    // 删 a.txt
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 48, 1);
    // 建目录 d
    mk_str(&mut prog, &mut fixes, "d".as_bytes(), R64::X21);
    store_str_val(&mut prog, FIX + 0x100, R64::X21);
    call_builtin(&mut prog, &mut fixes, 49, 1);
    // 改名 d → e
    mk_str(&mut prog, &mut fixes, "e".as_bytes(), R64::X22);
    store_str_val(&mut prog, FIX + 0x100, R64::X21);
    store_str_val(&mut prog, FIX + 0xF0, R64::X22);
    call_builtin(&mut prog, &mut fixes, 51, 2);
    // 删目录 e
    store_str_val(&mut prog, FIX + 0x100, R64::X22);
    call_builtin(&mut prog, &mut fixes, 50, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (m, code) = run_kernel_state(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    assert!(!m.vfs.contains_key("/a.txt"), "删文件后 a.txt 仍在");
    assert!(!m.dirs.contains("/d"), "改名后旧目录 d 仍在");
    assert!(!m.dirs.contains("/e"), "删目录后 e 仍在");
}

/// D244-4：参数/类型 die 面——argc 与类型名逐字
#[test]
fn a64_fs_argc_type_face() {
    // argc：写文件 只给 1 个参数
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "a".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 14, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_WF_ARGC}\n"), 4096);

    // 类型：第一参数是数
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    store_val(&mut prog, FIX + 0x100, 1, 42);
    mk_str(&mut prog, &mut fixes, b"x", R64::X20);
    store_str_val(&mut prog, FIX + 0xF0, R64::X20);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_WF_NAME}数\n"), 4096);
}

/// D244-5：路径含 NUL 先拒（D091）——写文件路径 b"a\0b"
#[test]
fn a64_fs_path_nul_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"a\0b", R64::X19);
    mk_str(&mut prog, &mut fixes, b"x", R64::X20);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_str_val(&mut prog, FIX + 0xF0, R64::X20);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_PATH_NUL}\n"), 4096);
}

/// D244-6：openat 失败面——空路径 ENOENT → 写文件失败
#[test]
fn a64_fs_open_fail_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, b"", R64::X19);
    mk_str(&mut prog, &mut fixes, b"x", R64::X20);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_str_val(&mut prog, FIX + 0xF0, R64::X20);
    call_builtin(&mut prog, &mut fixes, 14, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_WF_FAIL}\n"), 4096);
}

// ==================== D245：文件读取面围栏 ====================

/// 存返回值（x0=tag, x1=payload）到固定槽
fn save_ret(prog: &mut Vec<u32>, addr: u64) {
    ld_imm64(prog, R64::X9, addr);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
}

fn ret_of(m: &mut A64Emu, addr: u64) -> (u64, u64) {
    (m.mem_read64(addr), m.mem_read64(addr + 8))
}

fn str_of(m: &mut A64Emu, obj: u64) -> Vec<u8> {
    let len = m.mem_read64(obj + 8) as usize;
    m.read_bytes(obj + 16, len)
}

fn bool_of(m: &mut A64Emu, addr: u64) -> bool {
    let (tag, val) = ret_of(m, addr);
    // 历史误钉：曾断言 tag==2（TAG_FLT）——正是 runtime_a64 谓词把 TAG_BOOL(4) 误写成 2 的同源错钉。
    // 唯一调用方 a64_fs_predicates 只测 7 个文件系统谓词；权威常量 TAG_BOOL=4（runtime.rs 同源）。
    assert_eq!(tag, 4, "谓词应返 BOOL（TAG_BOOL=4）");
    val == 1
}

/// D245-0：ABI 布局锚——asm-generic struct stat 的 st_mode@16／st_size@48
/// （x86-64 是 24／48；换架构最易静默错判的一处，故钉死）
#[test]
fn a64_abi_stat_layout_anchor() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let mut m = A64Emu::new_kernel(img, &[]);
    let at = m.sp - 512;
    m.write_stat(at, 0x41ED, 12345);
    let buf = m.read_bytes(at, 128);
    assert_eq!(
        u32::from_le_bytes(buf[16..20].try_into().unwrap()),
        0x41ED,
        "st_mode 须落在偏移 16（asm-generic/stat.h 字段序）"
    );
    assert_eq!(
        u64::from_le_bytes(buf[48..56].try_into().unwrap()),
        12345,
        "st_size 须落在偏移 48"
    );
    assert_eq!(
        u32::from_le_bytes(buf[20..24].try_into().unwrap()),
        1,
        "st_nlink 紧随 st_mode"
    );
    assert_ne!(
        u32::from_le_bytes(buf[24..28].try_into().unwrap()),
        0x41ED,
        "偏移 24 在 A64 是 st_uid——若等于 mode 说明照抄了 x86 布局"
    );
    assert_eq!(&buf[120..128], &[0u8; 8], "尾部 __unused 清零");
}

/// D245-1：读文件——CRLF 归一（\r\n→\n、孤立 \r→\n、\r\r\n→\n\n）
#[test]
fn a64_fs_read_file_crlf() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "a.txt".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 15, 1); // 读文件
    save_ret(&mut prog, FIX + 0x300);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (mut m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.vfs
            .insert("/a.txt".to_string(), b"x\r\ny\rz\r\r\n".to_vec());
    });
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (tag, val) = ret_of(&mut m, FIX + 0x300);
    assert_eq!(tag, 3, "读文件应返 STR");
    assert_eq!(str_of(&mut m, val), b"x\ny\nz\n\n".to_vec());
}

/// D245-2：读文件——非法 UTF-8 显式 die（不静默 lossy）
#[test]
fn a64_fs_read_utf8_face() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "bad.txt".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 15, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.vfs
            .insert("/bad.txt".to_string(), b"\xff\xfe".to_vec());
    });
    assert_eq!(code, 127, "非法 UTF-8 应 die");
    assert_eq!(
        m.out,
        die_expect(&format!("{}\n", MSG_RF_UTF8)).as_bytes(),
        "die 文案逐字"
    );
}

/// D245-3：读字节——Int 数组（0..=255；不做 UTF-8/CRLF）
#[test]
fn a64_fs_read_bytes() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "b.bin".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 36, 1); // 读字节
    save_ret(&mut prog, FIX + 0x300);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (mut m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.vfs
            .insert("/b.bin".to_string(), vec![0u8, 1, 255, b'\n']);
    });
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (tag, val) = ret_of(&mut m, FIX + 0x300);
    assert_eq!(tag, 7, "读字节应返数组");
    let len = m.mem_read64(val + 8);
    assert_eq!(len, 4);
    let elems = m.mem_read64(val + 24);
    let mut got = Vec::new();
    for i in 0..len {
        let slot = elems + i * 16;
        assert_eq!(m.mem_read64(slot), 1, "元素应为 Int");
        got.push(m.mem_read64(slot + 8));
    }
    assert_eq!(got, vec![0, 1, 255, 10]);
}

/// D245-4：列目录——跳 ./..，按无符号字节序（＝码点序）排序
#[test]
fn a64_fs_dir_sorted() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "d".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 52, 1); // 列目录
    save_ret(&mut prog, FIX + 0x300);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (mut m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.dirs.insert("/d".to_string());
        // 故意逆序插入＋HashMap 乱序：排序只能由运行时保证
        emu.vfs.insert("/d/子.txt".to_string(), Vec::new());
        emu.vfs.insert("/d/c.txt".to_string(), Vec::new());
        emu.vfs.insert("/d/a.txt".to_string(), Vec::new());
        emu.vfs.insert("/d/b.txt".to_string(), Vec::new());
    });
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (tag, val) = ret_of(&mut m, FIX + 0x300);
    assert_eq!(tag, 7, "列目录应返数组");
    let len = m.mem_read64(val + 8);
    assert_eq!(len, 4, "\".\"/\"..\" 必须滤掉");
    let elems = m.mem_read64(val + 24);
    let mut names = Vec::new();
    for i in 0..len {
        let slot = elems + i * 16;
        assert_eq!(m.mem_read64(slot), 3, "元素应为 STR");
        let obj = m.mem_read64(slot + 8);
        names.push(str_of(&mut m, obj));
    }
    let want: Vec<Vec<u8>> = vec![
        b"a.txt".to_vec(),
        b"b.txt".to_vec(),
        b"c.txt".to_vec(),
        "子.txt".as_bytes().to_vec(),
    ];
    assert_eq!(names, want, "目录名须按字节序（ASCII 先于多字节）");
}

/// D245-5：谓词六件——判在／是目录／是文件／是链接／可读可写可执行
#[test]
fn a64_fs_predicates() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 96, false));
    // 槽位 0x300 + 16k
    let cases: [(u64, &str, u64); 9] = [
        (53, "d", 0),        // 判在 目录
        (53, "nope", 1),     // 判在 缺失
        (54, "d", 2),        // 是目录
        (54, "d/a.txt", 3),  // 是目录（文件）→ 假
        (55, "d/a.txt", 4),  // 是文件
        (55, "d", 5),        // 是文件（目录）→ 假
        (59, "l", 6),        // 是链接
        (59, "d", 7),        // 是链接（目录）→ 假
        (64, "d/a.txt", 8), // 可读
    ];
    for (id, path, slot) in cases {
        mk_str(&mut prog, &mut fixes, path.as_bytes(), R64::X19);
        store_str_val(&mut prog, FIX + 0x100, R64::X19);
        call_builtin(&mut prog, &mut fixes, id, 1);
        save_ret(&mut prog, FIX + 0x300 + slot * 16);
    }
    // 可写/可执行 + 缺失面
    for (id, path, slot) in [
        (65u64, "d/a.txt", 9u64),
        (66, "d/a.txt", 10),
        (66, "nope", 11),
    ] {
        mk_str(&mut prog, &mut fixes, path.as_bytes(), R64::X19);
        store_str_val(&mut prog, FIX + 0x100, R64::X19);
        call_builtin(&mut prog, &mut fixes, id, 1);
        save_ret(&mut prog, FIX + 0x300 + slot * 16);
    }
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (mut m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.dirs.insert("/d".to_string());
        emu.vfs.insert("/d/a.txt".to_string(), b"abc".to_vec());
        emu.links.insert("/l".to_string(), "d/a.txt".to_string());
    });
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let want = [true, false, true, false, true, false, true, false, true, true, true, false];
    for (i, w) in want.iter().enumerate() {
        let at = FIX + 0x300 + (i as u64) * 16;
        assert_eq!(bool_of(&mut m, at), *w, "第 {i} 个谓词判定错");
    }
}

/// D245-6：读链接／文件大小／当前目录／改目录（含相对路径解析）
#[test]
fn a64_fs_readlink_size_cwd() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 96, false));
    // 读链接("l")
    mk_str(&mut prog, &mut fixes, "l".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 60, 1);
    save_ret(&mut prog, FIX + 0x300);
    // 文件大小("d/a.txt")
    mk_str(&mut prog, &mut fixes, "d/a.txt".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 61, 1);
    save_ret(&mut prog, FIX + 0x310);
    // 当前目录()
    call_builtin(&mut prog, &mut fixes, 56, 0);
    save_ret(&mut prog, FIX + 0x320);
    // 改目录("d")
    mk_str(&mut prog, &mut fixes, "d".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 63, 1);
    save_ret(&mut prog, FIX + 0x330);
    // 当前目录() → "/d"
    call_builtin(&mut prog, &mut fixes, 56, 0);
    save_ret(&mut prog, FIX + 0x340);
    // 读文件("a.txt")——相对路径经 cwd 解析
    mk_str(&mut prog, &mut fixes, "a.txt".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 15, 1);
    save_ret(&mut prog, FIX + 0x350);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 16384);
    let (mut m, code) = run_kernel_state_with(img, &[], FUEL, |emu| {
        emu.dirs.insert("/d".to_string());
        emu.vfs.insert("/d/a.txt".to_string(), b"abc".to_vec());
        emu.links.insert("/l".to_string(), "d/a.txt".to_string());
    });
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (tag, val) = ret_of(&mut m, FIX + 0x300);
    assert_eq!(tag, 3);
    assert_eq!(str_of(&mut m, val), b"d/a.txt".to_vec(), "读链接＝存储原文");
    let (tag, val) = ret_of(&mut m, FIX + 0x310);
    assert_eq!((tag, val), (1, 3), "文件大小＝st_size");
    let (tag, val) = ret_of(&mut m, FIX + 0x320);
    assert_eq!(tag, 3);
    assert_eq!(str_of(&mut m, val), b"/".to_vec(), "初始 cwd");
    assert_eq!(ret_of(&mut m, FIX + 0x330).0, 5, "改目录返 null");
    let (tag, val) = ret_of(&mut m, FIX + 0x340);
    assert_eq!(tag, 3);
    assert_eq!(str_of(&mut m, val), b"/d".to_vec());
    let (tag, val) = ret_of(&mut m, FIX + 0x350);
    assert_eq!(tag, 3);
    assert_eq!(str_of(&mut m, val), b"abc".to_vec(), "相对路径读文件");
}

/// D245-7：参数面——argc／类型／环境失败三类 die 文案逐字
#[test]
fn a64_fs_read_argc_type_face() {
    // 读文件 0 参
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    call_builtin(&mut prog, &mut fixes, 15, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{}\n", MSG_RF_ARGC), 8192);

    // 列目录(42)——类型面
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 52, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_LD_TYPE}数\n"), 8192);

    // 文件大小("/nope")——环境失败面
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    mk_str(&mut prog, &mut fixes, "nope".as_bytes(), R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 61, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{}\n", MSG_FS_FAIL), 8192);
}

// ---- 幕二续 F3a：流家族（D246——取证档 build/取证/D246-a64-stream-取证.md）----
/// 调内置，把返回 Value{tag,pay} 交 rt_print_val（字符串臂印内容＋换行）
fn print_builtin_value(
    prog: &mut Vec<u32>,
    fixes: &mut Vec<(usize, u32)>,
    id: u64,
    argc: u64,
) {
    call_builtin(prog, fixes, id, argc);
    ld_imm64(prog, R64::X9, FIX);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    ld_imm64(prog, R64::X0, FIX);
    call_prim(prog, fixes, CALL_PRINTVAL);
}

/// 调内置，把返回 StrObj 的 len 交 rt_print_int（十进制无换行）
fn print_builtin_len(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, id: u64) {
    call_builtin(prog, fixes, id, 0);
    prog.push(e::ldr64(R64::X0, R64::X1, 8));
    call_prim(prog, fixes, CALL_PRINTINT);
}

/// D247：预置 envp 的 die 面（run_die_face 的 env 版）
fn run_die_env(
    prog: &[u32],
    fixes: &[(usize, u32)],
    envs: &[&[u8]],
    want: &str,
    heap: u64,
) {
    let img = rt_link(prog, fixes, heap);
    let (out, code) = run_kernel_env(img, envs, FUEL);
    assert_eq!(code, 127, "die 面应 exit 127：{want}");
    assert_eq!(out, die_expect(want).as_bytes(), "die 文案逐字");
}

/// D246：预置 stdin 的 die 面（run_die_face 的 stdin 版）
fn run_die_stdin(
    prog: &[u32],
    fixes: &[(usize, u32)],
    stdin: &[u8],
    want: &str,
    heap: u64,
) {
    let img = rt_link(prog, fixes, heap);
    let (out, code) = run_kernel_stdin(img, stdin, FUEL);
    assert_eq!(code, 127, "die 面应 exit 127：{want}");
    assert_eq!(out, die_expect(want).as_bytes(), "die 文案逐字");
}

/// D246-1：读行两行（CRLF 剥 \r）＋第三行 EOF 显式停（D065 流终律）
#[test]
fn a64_rt_builtin_read_line() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    print_builtin_value(&mut prog, &mut fixes, 17, 0);
    print_builtin_value(&mut prog, &mut fixes, 17, 0);
    call_builtin(&mut prog, &mut fixes, 17, 0); // 第三行：EOF 零字节 → die
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel_stdin(img, "你好\r\n第二行".as_bytes(), FUEL);
    assert_eq!(code, 127, "第三次读行应显式停");
    let want = die_expect(&format!("你好\n第二行\n{}\n", MSG_RL_EOF));
    assert_eq!(out, want.as_bytes());
}

/// D246-2：读行边界——空行/CRLF 空行/多尾 \r/行内 \r/末行无终符
#[test]
fn a64_rt_builtin_read_line_edges() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    for _ in 0..4 {
        print_builtin_value(&mut prog, &mut fixes, 17, 0);
    }
    call_builtin(&mut prog, &mut fixes, 17, 0); // 第五次：EOF
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    // 空行｜CRLF 空行｜abc＋双 \r｜x\ry（末行无终符，行内 \r 保留）
    let (out, code) = run_kernel_stdin(img, b"\n\r\nabc\r\r\nx\ry", FUEL);
    assert_eq!(code, 127);
    let want = die_expect(&format!("\n\nabc\nx\ry\n{}\n", MSG_RL_EOF));
    assert_eq!(out, want.as_bytes());
}

/// D246-3：标准输入——CRLF/孤立 CR 归一（D047）、空输入、8K+ 分块倍增
#[test]
fn a64_rt_builtin_stdin() {
    // CRLF＋孤立 CR → 全 LF
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    print_builtin_value(&mut prog, &mut fixes, 38, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel_stdin(img, b"a\r\nb\rc", FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"a\nb\nc\n");

    // 空输入 → 空文字（print_val 仍印换行）
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    print_builtin_value(&mut prog, &mut fixes, 38, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel_stdin(img, b"", FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, b"\n");

    // 20 000 字节 → 8192→16384→32768 倍增；长度 20000
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    print_builtin_len(&mut prog, &mut fixes, 38);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let big = vec![b'b'; 20_000];
    let (out, code) = run_kernel_stdin(img, &big, 20_000_000); // 2 万步读＋环
    assert_eq!(code, 0);
    assert_eq!(out, b"20000");
}

/// D246-4：读行超长行——4096 起倍增；末行无终符仍成行
#[test]
fn a64_rt_builtin_read_line_long() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    print_builtin_len(&mut prog, &mut fixes, 17);
    print_builtin_len(&mut prog, &mut fixes, 17);
    call_builtin(&mut prog, &mut fixes, 17, 0); // 第三次：EOF
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let mut input = vec![b'a'; 20_000];
    input.push(b'\n');
    input.extend(std::iter::repeat_n(b'b', 20_000));
    let (out, code) = run_kernel_stdin(img, &input, 30_000_000); // 逐字节读×2 行
    assert_eq!(code, 127);
    let want = die_expect(&format!("2000020000{}\n", MSG_RL_EOF));
    assert_eq!(out, want.as_bytes());
}

/// D246-5：流家族 die 面——参数、非法 UTF-8（读行失败／标准输入 UTF-8）
#[test]
fn a64_rt_builtin_stream_faces() {
    // 读行 argc＝1
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 17, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{}\n", MSG_RL_ARGC), 4096);

    // 标准输入 argc＝1
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 38, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{}\n", MSG_STDIN_ARGC), 4096);

    // 读行非法 UTF-8（FF 非续位）
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 17, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_stdin(&prog, &fixes, b"\xff\n", &format!("{}\n", MSG_RL_FAIL), 4096);

    // 标准输入非法 UTF-8
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 38, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_stdin(&prog, &fixes, b"\xff", &format!("{}\n", MSG_SI_UTF8), 4096);
}

// ---- 幕二续 F3b0：环境读面（D247——取证档 build/取证/D247-env-read-取证.md）----
/// 围栏 E1：环境变量——在场值／空值／空值压缺省／缺失取缺省／非 ASCII
#[test]
fn a64_rt_builtin_getenv() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    // A（在场）
    mk_str(&mut prog, &mut fixes, b"A", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    print_builtin_value(&mut prog, &mut fixes, 57, 1);
    // EMPTY（在场空值）
    mk_str(&mut prog, &mut fixes, b"EMPTY", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    print_builtin_value(&mut prog, &mut fixes, 57, 1);
    // EMPTY + 缺省 7——空值胜缺省
    mk_str(&mut prog, &mut fixes, b"EMPTY", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_val(&mut prog, FIX + 0xF0, 1, 7);
    print_builtin_value(&mut prog, &mut fixes, 57, 2);
    // MISSING + 缺省 42——缺省原值（INT 42）
    mk_str(&mut prog, &mut fixes, b"MISSING", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_val(&mut prog, FIX + 0xF0, 1, 42);
    print_builtin_value(&mut prog, &mut fixes, 57, 2);
    // B（非 ASCII 值）
    mk_str(&mut prog, &mut fixes, b"B", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    print_builtin_value(&mut prog, &mut fixes, 57, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let envs: [&[u8]; 3] = [b"A=hello", b"EMPTY=", b"B=\xe4\xb8\xad\xe6\x96\x87"];
    let (out, code) = run_kernel_env(img, &envs, FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "hello\n\n\n42\n中文\n".as_bytes());
}

/// 围栏 E2：环境变量 die 面——缺失无缺省／类型／argc；非法 UTF-8（值／整项）
#[test]
fn a64_rt_builtin_getenv_faces() {
    // 缺失无缺省 → 动态文案
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"MISSING", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 57, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_env(
        &prog,
        &fixes,
        &[b"A=1"],
        &format!("{EV_A}MISSING\n"),
        4096,
    );

    // 类型面（INT 42）
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 57, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_EV_TYPE}数\n"), 4096);

    // argc 0 与 3
    for argc in [0u64, 3] {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        call_builtin(&mut prog, &mut fixes, 57, argc);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        run_die_face(&prog, &fixes, &format!("{}\n", MSG_EV_ARGC), 4096);
    }

    // 值非 UTF-8
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"A", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 57, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_env(&prog, &fixes, &[b"A=\xff"], &format!("{}\n", MSG_EV_UTF8), 4096);

    // 环境列整项非 UTF-8
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 58, 0);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_env(&prog, &fixes, &[b"A=\xff"], &format!("{}\n", MSG_EV_UTF8), 4096);

    // 环境列 argc 1
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 58, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{}\n", MSG_EL_ARGC), 4096);
}

/// 围栏 E3：环境列——字典快照（len／A=1／EMPTY=""／B=中文）
#[test]
fn a64_rt_builtin_envlist() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 58, 0);
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    // len
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::ldr64(R64::X10, R64::X9, 0));
    prog.push(e::ldr64(R64::X11, R64::X9, 8));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::str64(R64::X11, R64::X9, 8));
    call_builtin(&mut prog, &mut fixes, 1, 1);
    ld_imm64(&mut prog, R64::X9, FIX);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    ld_imm64(&mut prog, R64::X0, FIX);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    // 三个键
    for key in [b"A".as_slice(), b"EMPTY", b"B"] {
        mk_str(&mut prog, &mut fixes, key, R64::X19);
        store_str_val(&mut prog, FIX + 0x160, R64::X19);
        ld_imm64(&mut prog, R64::X0, FIX + 0x170);
        ld_imm64(&mut prog, R64::X1, FIX + 0x150);
        ld_imm64(&mut prog, R64::X2, FIX + 0x160);
        call_prim(&mut prog, &mut fixes, CALL_IXGET);
        ld_imm64(&mut prog, R64::X0, FIX + 0x170);
        call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    }
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let envs: [&[u8]; 3] = [b"A=1", b"EMPTY=", b"B=\xe4\xb8\xad\xe6\x96\x87"];
    let (out, code) = run_kernel_env(img, &envs, FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "3\n1\n\n中文\n".as_bytes());
}

/// 围栏 E4：环境列重复名——last-wins 保首位置（len 1，值 2）
#[test]
fn a64_rt_builtin_envlist_lastwins() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 58, 0);
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    // len
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::ldr64(R64::X10, R64::X9, 0));
    prog.push(e::ldr64(R64::X11, R64::X9, 8));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::str64(R64::X11, R64::X9, 8));
    call_builtin(&mut prog, &mut fixes, 1, 1);
    ld_imm64(&mut prog, R64::X9, FIX);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    ld_imm64(&mut prog, R64::X0, FIX);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    // A → 2
    mk_str(&mut prog, &mut fixes, b"A", R64::X19);
    store_str_val(&mut prog, FIX + 0x160, R64::X19);
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    ld_imm64(&mut prog, R64::X1, FIX + 0x150);
    ld_imm64(&mut prog, R64::X2, FIX + 0x160);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X0, FIX + 0x170);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let envs: [&[u8]; 2] = [b"A=1", b"A=2"];
    let (out, code) = run_kernel_env(img, &envs, FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"1\n2\n");
}

/// 围栏 E5：空环境——环境列返回空字典（len 0）
#[test]
fn a64_rt_builtin_envlist_empty() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    call_builtin(&mut prog, &mut fixes, 58, 0);
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    ld_imm64(&mut prog, R64::X9, FIX + 0x150);
    prog.push(e::ldr64(R64::X10, R64::X9, 0));
    prog.push(e::ldr64(R64::X11, R64::X9, 8));
    ld_imm64(&mut prog, R64::X9, FIX + 0x100);
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::str64(R64::X11, R64::X9, 8));
    call_builtin(&mut prog, &mut fixes, 1, 1);
    ld_imm64(&mut prog, R64::X9, FIX);
    prog.push(e::str64(R64::X0, R64::X9, 0));
    prog.push(e::str64(R64::X1, R64::X9, 8));
    ld_imm64(&mut prog, R64::X0, FIX);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel_env(img, &[], FUEL);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"0\n");
}

// ==================== 幕二续 F3b1：出口（D248——D213 语义，模拟器裁决） ====================

/// D248 出口围栏：参数槽基址（高位——出口臂堆内草稿多，call_builtin 固定基址
/// FIX+0x100 落在 bump 增长带内会被后续分配覆写——D240 夹具碰撞教训升级避让；
/// 头区同升。臂语义与基址无关——真内核同址合法）
const EXB: u64 = FIX + 0x600; // args 槽（降序：args[i] @ EXB−16i）
const EXH: u64 = FIX + 0x700; // 头区（argv/环境 ArrObj＋元素 Val）

/// 写 ArrObj 头（n@+8、elems@+24——rc 槽臂不读，新地恒零）
fn store_arr_hdr(prog: &mut Vec<u32>, hdr: u64, n: u64, elems: u64) {
    ld_imm64(prog, R64::X9, hdr);
    ld_imm64(prog, R64::X10, n);
    prog.push(e::str64(R64::X10, R64::X9, 8));
    ld_imm64(prog, R64::X10, elems);
    prog.push(e::str64(R64::X10, R64::X9, 24));
}

/// 自定参数槽基址的内置调用（出口围栏专用）
fn call_builtin_at(
    prog: &mut Vec<u32>,
    fixes: &mut Vec<(usize, u32)>,
    id: u64,
    argc: u64,
    base: u64,
) {
    prog.push(e::movz64(R64::X0, id as u16, 0));
    prog.push(e::movz64(R64::X1, argc as u16, 0));
    ld_imm64(prog, R64::X2, base);
    call_prim(prog, fixes, CALL_BUILTIN);
}

/// 出口围栏共享整跑：sub Sp（mark_out 槽）→ build 闭铺夹具＋调用 → 目录/envp/
/// 子体供图 → (输出, 出口码)
fn exit_run(
    build: impl FnOnce(&mut Vec<u32>, &mut Vec<(usize, u32)>),
    child: Option<Vec<u8>>,
    child_path: &str,
    dirs: &[&str],
    envs: &[&[u8]],
) -> (Vec<u8>, i64) {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    build(&mut prog, &mut fixes);
    let img = rt_link(&prog, &fixes, 8192);
    let (m, code) = run_kernel_env_state(img, envs, FUEL, |emu| {
        for d in dirs {
            emu.dirs.insert((*d).to_string());
        }
        if let Some(c) = child {
            emu.vfs.insert(child_path.to_string(), c);
        }
    });
    (m.out, code)
}

/// D248-1：出口成功替换面——子体跑毕其 exit 即本进程 exit（POSIX「成功无返回」
/// 的模拟器等价形）；argv[0]＝程序原文、argv[1..]＝参数表逐项（E07 意向单源）；
/// 出口后续行不执行（mark Z 不可见）
#[test]
fn a64_rt_exit_replace() {
    // 子体：打印 argv[1]＋｜＋argv[2]＋exit 7
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        ld_imm64(&mut prog, R64::X9, BASE + elf::RW_OFF_FIXED + 8); // argv 槽
        prog.push(e::ldr64(R64::X9, R64::X9, 0)); // argv 表
        prog.push(e::ldr64(R64::X10, R64::X9, 8)); // argv[1]
        write_out(&mut prog, R64::X10, 3);
        mark_out(&mut prog, b'|');
        prog.push(e::ldr64(R64::X10, R64::X9, 16)); // argv[2]
        write_out(&mut prog, R64::X10, 3);
        ld_imm64(&mut prog, R64::X0, 7);
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (out, code) = exit_run(
        |prog, fixes| {
            mark_out(prog, b'P');
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "子".as_bytes(), R64::X20);
            mk_str(prog, fixes, "甲".as_bytes(), R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 2, ev);
            store_str_val(prog, ev, R64::X20);
            store_str_val(prog, ev + 16, R64::X21);
            store_str_val(prog, EXB, R64::X19); // args[0] 程序
            store_val(prog, EXB - 16, 7, ah); // args[1] 参数表
            call_builtin_at(prog, fixes, 70, 2, EXB);
            mark_out(prog, b'Z'); // 不可达——替换语义
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        Some(child),
        "/bin/子",
        &[],
        &[],
    );
    assert_eq!(
        code, 7,
        "子 exit 即本进程 exit；out={:?}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(out, "P子|甲".as_bytes(), "子输出并入＋argv 逐项＋出口后续行不执行");
}

/// D248-2：环境表继承＋覆盖——覆盖保位置（envp[0] 仍是 D248A 位）、未列项原样
/// 继承（Go last-wins／D201 合并派）；子体 envp 逐指针读（D200 修同源）
#[test]
fn a64_rt_exit_env_merge() {
    // 子体：打印 envp[0] 值部（越过「D248A=」6 字节）＋｜＋envp[1] 值部
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        ld_imm64(&mut prog, R64::X9, BASE + elf::RW_OFF_FIXED + 16); // envp 槽
        prog.push(e::ldr64(R64::X9, R64::X9, 0)); // 表
        prog.push(e::ldr64(R64::X10, R64::X9, 0)); // item0
        prog.push(e::add_imm64(R64::X10, R64::X10, 6, false));
        write_out(&mut prog, R64::X10, 3);
        mark_out(&mut prog, b'|');
        prog.push(e::ldr64(R64::X10, R64::X9, 8)); // item1
        prog.push(e::add_imm64(R64::X10, R64::X10, 6, false));
        write_out(&mut prog, R64::X10, 3);
        ld_imm64(&mut prog, R64::X0, 0);
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "D248A".as_bytes(), R64::X20);
            mk_str(prog, fixes, "新".as_bytes(), R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev); // argv 空
            let ph = EXH + 0x80; // 对表 ArrObj
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100; // 对 0 ArrObj（恰 2 元）
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20); // 名
            store_str_val(prog, p0e + 16, R64::X21); // 值
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19); // args[0]
            store_val(prog, EXB - 16, 7, ah); // args[1]
            store_val(prog, EXB - 32, 7, ph); // args[2] 环境表（TAG_ARR）
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        Some(child),
        "/bin/子",
        &[],
        &["D248A=旧".as_bytes(), "D248B=乙".as_bytes()],
    );
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "新|乙".as_bytes(), "覆盖保位置＋继承原样");
}

/// D248-3：目录面——目录给出＝子 chdir 后 execve（当前目录() 活反映——E05/E09
/// 同源语义）；坏目录 die「出口目录无效」（D201 立法——openat O_DIRECTORY 预检）
#[test]
fn a64_rt_exit_dir() {
    // 子体：当前目录() 直写（obj+8=len、obj+16=bytes）
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        call_builtin(&mut prog, &mut fixes, 56, 0);
        prog.push(e::mov_reg64(R64::X2, R64::X1));
        prog.push(e::ldr64(R64::X2, R64::X2, 8));
        prog.push(e::add_imm64(R64::X1, R64::X1, 16, false));
        prog.push(e::movz64(R64::X0, 1, 0));
        prog.push(e::movz64(R64::X8, 64, 0));
        prog.push(e::svc(0));
        ld_imm64(&mut prog, R64::X0, 0);
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    // 正面：子进程 cwd＝目录（chdir 先于 execve）
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "梦d".as_bytes(), R64::X20);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19); // args[0]
            store_val(prog, EXB - 16, 7, ah); // args[1]
            store_val(prog, EXB - 32, 5, 0); // args[2] 空＝纯继承
            store_str_val(prog, EXB - 48, R64::X20); // args[3] 目录
            call_builtin_at(prog, fixes, 70, 4, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        Some(child.clone()),
        "/bin/子",
        &["/梦d"],
        &[],
    );
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "/梦d".as_bytes(), "目录给出＝子 chdir 后 execve");
    // 反面：坏目录 → die「出口目录无效」（exit 127）
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "绝目录".as_bytes(), R64::X20);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 5, 0);
            store_str_val(prog, EXB - 48, R64::X20);
            call_builtin_at(prog, fixes, 70, 4, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        Some(child),
        "/bin/子",
        &[],
        &[],
    );
    assert_eq!(code, 127, "die 出口目录无效");
    assert!(
        out.windows("出口目录无效".len()).any(|w| w == "出口目录无效".as_bytes()),
        "文案缺「出口目录无效」：{:?}",
        String::from_utf8_lossy(&out)
    );
}

/// D248-4：argc／类型 die 面（x86 bu_exiX/exi1/exi2 同面——文案单源）
#[test]
fn a64_rt_exit_die_faces() {
    use tansnow::native::runtime::{MSG_EXX_ARGC, MSG_EXX_ATYPE, MSG_EXX_TYPE};
    // argc 1 → 需 2 到 5 个参数
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            store_str_val(prog, EXB, R64::X19);
            call_builtin_at(prog, fixes, 70, 1, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(out.windows(MSG_EXX_ARGC.len()).any(|w| w == MSG_EXX_ARGC.as_bytes()));
    // args[0] 非文字（整数）→ 「得到 数」
    let (out, code) = exit_run(
        |prog, fixes| {
            store_val(prog, EXB, 1, 42);
            call_builtin_at(prog, fixes, 70, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(out.windows(MSG_EXX_TYPE.len()).any(|w| w == MSG_EXX_TYPE.as_bytes()));
    assert!(out.ends_with(die_expect("数\n").as_bytes()), "应得类型名「数」：{:?}", String::from_utf8_lossy(&out));
    // args[1] 非数组（空）→ 「得到 空」
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 5, 0);
            call_builtin_at(prog, fixes, 70, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(out.windows(MSG_EXX_ATYPE.len()).any(|w| w == MSG_EXX_ATYPE.as_bytes()));
    // argv 项非文字（整数）→ ETYP「得到 数」
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 1, ev);
            store_val(prog, ev, 1, 7);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 70, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        out.windows(tansnow::native::runtime::MSG_EXX_ETYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_EXX_ETYP.as_bytes())
    );
}

/// D248-5：环境表 die 面（PITYP／PITEM／名空／名含 =／值含 NUL——D200 同律同文）
#[test]
fn a64_rt_exit_env_die_faces() {
    use tansnow::native::runtime::{MSG_ENV_EMPTY, MSG_ENV_EQ, MSG_ENV_NUL};
    // 环境表非数组（整数）→ PTYP
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 1, 42);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        out.windows(tansnow::native::runtime::MSG_EXX_PTYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_EXX_PTYP.as_bytes())
    );
    // 对项非数组 → PITYP
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            store_val(prog, pe, 1, 42);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        out.windows(tansnow::native::runtime::MSG_EXX_PITYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_EXX_PITYP.as_bytes())
    );
    // 对项元素数≠2 → PITEM
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            store_arr_hdr(prog, p0, 1, EXH + 0x140);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        out.windows(tansnow::native::runtime::MSG_EXX_PITEM.len())
            .any(|w| w == tansnow::native::runtime::MSG_EXX_PITEM.as_bytes())
    );
    // 名空 → ENV_EMPTY
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, b"", R64::X20);
            mk_str(prog, fixes, "值".as_bytes(), R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(out.windows(MSG_ENV_EMPTY.len()).any(|w| w == MSG_ENV_EMPTY.as_bytes()));
    // 名含 = → ENV_EQ
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, b"A=B".to_vec().as_slice(), R64::X20);
            mk_str(prog, fixes, "值".as_bytes(), R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(out.windows(MSG_ENV_EQ.len()).any(|w| w == MSG_ENV_EQ.as_bytes()));
    // 值含 NUL → ENV_NUL
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "名".as_bytes(), R64::X20);
            mk_str(prog, fixes, b"a\x00b", R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(out.windows(MSG_ENV_NUL.len()).any(|w| w == MSG_ENV_NUL.as_bytes()));
}

/// D248-6：失败面＋D214 校验序——程序缺失 die「出口失败」（可接住通道 exit 127）；
/// 坏环境＋坏程序＝报环境类型错（先验纯输入后 OS 操作——宿主 spawn_args 同序）
#[test]
fn a64_rt_exit_fail_order() {
    // 程序缺失 → 出口失败
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/绝不存在".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 70, 2, EXB);
            mark_out(prog, b'Z'); // 不可达——die 不返回
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        out.windows(tansnow::native::runtime::MSG_EXX_FAIL.len())
            .any(|w| w == tansnow::native::runtime::MSG_EXX_FAIL.as_bytes()),
        "文案缺「出口失败」：{:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(!out.contains(&b'Z'), "die 后续行不得执行");
    // D214 序：坏环境＋坏程序 → PTYP（环境类型错先报）
    let (out, code) = exit_run(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/绝不存在".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 1, 42);
            call_builtin_at(prog, fixes, 70, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        None,
        "",
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        out.windows(tansnow::native::runtime::MSG_EXX_PTYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_EXX_PTYP.as_bytes()),
        "应报环境类型错而非出口失败：{:?}",
        String::from_utf8_lossy(&out)
    );
}

// ==================== 幕二续 F3b2：运行（D249——D196/D201 语义，模拟器裁决） ====================

/// D249 运行围栏共享整跑——返回终态模拟器（供 ret_of/str_of 检查返回值）
fn run_state(
    build: impl FnOnce(&mut Vec<u32>, &mut Vec<(usize, u32)>),
    children: Vec<(&str, Vec<u8>)>,
    dirs: &[&str],
    envs: &[&[u8]],
) -> (A64Emu, i64) {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    prog.push(e::sub_imm64(R64::Sp, R64::Sp, 64, false));
    build(&mut prog, &mut fixes);
    let img = rt_link(&prog, &fixes, 8192);
    run_kernel_env_state(img, envs, FUEL, |emu| {
        for (p, b) in children {
            emu.vfs.insert(p.to_string(), b);
        }
        for d in dirs {
            emu.dirs.insert((*d).to_string());
        }
    })
}

/// D249-1：运行捕获面——pipe2→clone→子 dup3 重定向→execve→父读环→wait4：
/// 返回＝[出口码(INT), 输出文(STR)]（E07 意向单源）；spawn 失败 die「运行失败」
#[test]
fn a64_rt_run_capture() {
    // 子体：写「进程甲\n」＋exit 0
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        mk_str(&mut prog, &mut fixes, "进程甲\n".as_bytes(), R64::X19);
        write_out(&mut prog, R64::X19, "进程甲\n".len() as u16);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (mut m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            save_ret(prog, EXH + 0x200);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child)],
        &[],
        &[],
    );
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (tag, arr) = ret_of(&mut m, EXH + 0x200);
    assert_eq!(tag, 7, "结果＝数组（曾 6＝TAG_FN——夹具与实现同错本批修正）");
    assert_eq!(m.mem_read64(arr + 8), 2, "恰两元素");
    let elems = m.mem_read64(arr + 24);
    assert_eq!(m.mem_read64(elems), 1, "elem0＝INT 出口码");
    assert_eq!(m.mem_read64(elems + 8), 0, "出口码 0");
    assert_eq!(m.mem_read64(elems + 16), 3, "elem1＝STR 输出");
    let outobj = m.mem_read64(elems + 24);
    assert_eq!(
        str_of(&mut m, outobj),
        "进程甲\n".as_bytes(),
        "输出捕获（子 dup3 重定向→管道→父读环）"
    );
    // spawn 失败 → die「运行失败」（可接住通道 exit 127；后续行不执行）
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/绝不存在".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            mark_out(prog, b'Z'); // 不可达
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_FAIL.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_FAIL.as_bytes()),
        "文案缺「运行失败」：{:?}",
        String::from_utf8_lossy(&m.out)
    );
    assert!(!m.out.contains(&b'Z'), "die 后续行不得执行");
}

/// D249-2：argv 逐项＋D201 环境表——子体读自身 argv/envp 逐指针（D200 修同源）；
/// 重复名后者胜（Go last-wins——E09）
#[test]
fn a64_rt_run_argv_env() {
    // 子体甲：argv[1]｜argv[2]｜envp[1] 值部（继承＋新增——新增对落 envp[1]）
    let child_a = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        ld_imm64(&mut prog, R64::X9, BASE + elf::RW_OFF_FIXED + 8);
        prog.push(e::ldr64(R64::X9, R64::X9, 0));
        prog.push(e::ldr64(R64::X10, R64::X9, 8));
        write_out(&mut prog, R64::X10, 3);
        mark_out(&mut prog, b'|');
        prog.push(e::ldr64(R64::X10, R64::X9, 16));
        write_out(&mut prog, R64::X10, 3);
        mark_out(&mut prog, b'|');
        ld_imm64(&mut prog, R64::X11, BASE + elf::RW_OFF_FIXED + 16);
        prog.push(e::ldr64(R64::X11, R64::X11, 0));
        prog.push(e::ldr64(R64::X10, R64::X11, 8));
        prog.push(e::add_imm64(R64::X10, R64::X10, 6, false));
        write_out(&mut prog, R64::X10, 3);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    // 子体乙：envp[0] 值部（重复名覆盖保位置——后者胜）
    let child_b = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        ld_imm64(&mut prog, R64::X11, BASE + elf::RW_OFF_FIXED + 16);
        prog.push(e::ldr64(R64::X11, R64::X11, 0));
        prog.push(e::ldr64(R64::X10, R64::X11, 0));
        prog.push(e::add_imm64(R64::X10, R64::X10, 6, false));
        write_out(&mut prog, R64::X10, 3);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (mut m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "乙".as_bytes(), R64::X20);
            mk_str(prog, fixes, "丙".as_bytes(), R64::X21);
            mk_str(prog, fixes, "D249A".as_bytes(), R64::X22);
            mk_str(prog, fixes, "值".as_bytes(), R64::X23);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 2, ev);
            store_str_val(prog, ev, R64::X20);
            store_str_val(prog, ev + 16, R64::X21);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X22);
            store_str_val(prog, p0e + 16, R64::X23);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            save_ret(prog, EXH + 0x200);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child_a)],
        &[],
        &["D249B=旧".as_bytes()],
    );
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (_, arr) = ret_of(&mut m, EXH + 0x200);
    let elems = m.mem_read64(arr + 24);
    let outobj = m.mem_read64(elems + 24);
    assert_eq!(
        str_of(&mut m, outobj),
        "乙|丙|值".as_bytes(),
        "argv 逐项＋环境新增（继承 D249B 在 envp[0]、新增对在 envp[1]）"
    );
    assert_eq!(m.mem_read64(elems + 8), 0);
    // 重复名后者胜：[["D249B","新"],["D249B","再"]] → envp[0] 值＝「再」
    let (mut m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "D249B".as_bytes(), R64::X20);
            mk_str(prog, fixes, "新".as_bytes(), R64::X21);
            mk_str(prog, fixes, "再".as_bytes(), R64::X22);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 2, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            let p1 = EXH + 0x180;
            let p1e = EXH + 0x1C0;
            store_arr_hdr(prog, p1, 2, p1e);
            store_str_val(prog, p1e, R64::X20);
            store_str_val(prog, p1e + 16, R64::X22);
            store_val(prog, pe, 7, p0);
            store_val(prog, pe + 16, 7, p1);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            save_ret(prog, EXH + 0x200);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child_b)],
        &[],
        &["D249B=旧".as_bytes()],
    );
    assert_eq!(code, 0);
    let (_, arr) = ret_of(&mut m, EXH + 0x200);
    let elems = m.mem_read64(arr + 24);
    let outobj = m.mem_read64(elems + 24);
    assert_eq!(
        str_of(&mut m, outobj),
        "再".as_bytes(),
        "重复名后者胜（覆盖保位置——链[0] 仍是 D249B 位）"
    );
}

/// D249-3：目录面——子进程 cwd＝目录（D201：chdir 先于 execve——E09 同源）；
/// 坏目录 die「运行目录无效」
#[test]
fn a64_rt_run_dir() {
    // 子体：当前目录() 直写（obj+8=len、obj+16=bytes）
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        call_builtin(&mut prog, &mut fixes, 56, 0);
        prog.push(e::mov_reg64(R64::X2, R64::X1));
        prog.push(e::ldr64(R64::X2, R64::X2, 8));
        prog.push(e::add_imm64(R64::X1, R64::X1, 16, false));
        prog.push(e::movz64(R64::X0, 1, 0));
        prog.push(e::movz64(R64::X8, 64, 0));
        prog.push(e::svc(0));
        ld_imm64(&mut prog, R64::X0, 0);
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (mut m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "梦d".as_bytes(), R64::X20);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 5, 0); // args[2] 空＝纯继承
            store_str_val(prog, EXB - 48, R64::X20);
            call_builtin_at(prog, fixes, 67, 4, EXB);
            save_ret(prog, EXH + 0x200);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child.clone())],
        &["/梦d"],
        &[],
    );
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (_, arr) = ret_of(&mut m, EXH + 0x200);
    let elems = m.mem_read64(arr + 24);
    let outobj = m.mem_read64(elems + 24);
    assert_eq!(str_of(&mut m, outobj), "/梦d".as_bytes(), "子 cwd＝目录");
    // 坏目录 → die「运行目录无效」
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "绝目录".as_bytes(), R64::X20);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 5, 0);
            store_str_val(prog, EXB - 48, R64::X20);
            call_builtin_at(prog, fixes, 67, 4, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child)],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_DIR.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_DIR.as_bytes()),
        "文案缺「运行目录无效」"
    );
}

/// D249-4：子 die 面——子 exit 127 如实回（errpipe EOF＝真出口——D213 清偿面）
#[test]
fn a64_rt_run_child_die() {
    // 子体：写「了」→exit 127（die 等价——stdout 已捕获段如实回传）
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        mk_str(&mut prog, &mut fixes, "了".as_bytes(), R64::X19);
        write_out(&mut prog, R64::X19, 3);
        ld_imm64(&mut prog, R64::X0, 127);
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (mut m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            save_ret(prog, EXH + 0x200);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child)],
        &[],
        &[],
    );
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&m.out));
    let (_, arr) = ret_of(&mut m, EXH + 0x200);
    let elems = m.mem_read64(arr + 24);
    assert_eq!(m.mem_read64(elems + 8), 127, "子 exit 127 如实回");
    let outobj = m.mem_read64(elems + 24);
    assert_eq!(str_of(&mut m, outobj), "了".as_bytes());
}

/// D249-5：argc／类型 die 面（x86 bu_runX/run1/run2/run7s 同面——文案单源）
#[test]
fn a64_rt_run_die_faces() {
    use tansnow::native::runtime::{MSG_RUN_ARGC, MSG_RUN_ATYPE, MSG_RUN_TYPE};
    // argc 1 → 需 2 到 5 个参数
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            store_str_val(prog, EXB, R64::X19);
            call_builtin_at(prog, fixes, 67, 1, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(m.out.windows(MSG_RUN_ARGC.len()).any(|w| w == MSG_RUN_ARGC.as_bytes()));
    // args[0] 非文字 → 「得到 数」
    let (m, code) = run_state(
        |prog, fixes| {
            store_val(prog, EXB, 1, 42);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(m.out.windows(MSG_RUN_TYPE.len()).any(|w| w == MSG_RUN_TYPE.as_bytes()));
    assert!(m.out.ends_with(die_expect("数\n").as_bytes()), "应得「数」");
    // args[1] 空 → ATYPE「得到 空」
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 5, 0);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(m.out.windows(MSG_RUN_ATYPE.len()).any(|w| w == MSG_RUN_ATYPE.as_bytes()));
    // argv 项非文字 → ETYP
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 1, ev);
            store_val(prog, ev, 1, 7);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_ETYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_ETYP.as_bytes())
    );
}

/// D249-6：环境表 die 面（PTYP／PITYP／PITEM／名空／名 =／值 NUL——D200 同律同文）
#[test]
fn a64_rt_run_env_die_faces() {
    use tansnow::native::runtime::{MSG_ENV_EMPTY, MSG_ENV_EQ, MSG_ENV_NUL};
    // PTYP：环境表非数组
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 1, 42);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_PTYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_PTYP.as_bytes())
    );
    // PITYP：对项非数组
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            store_val(prog, pe, 1, 42);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_PITYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_PITYP.as_bytes())
    );
    // PITEM：对项元素数≠2
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            store_arr_hdr(prog, p0, 1, EXH + 0x140);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_PITEM.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_PITEM.as_bytes())
    );
    // 名空 → ENV_EMPTY
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, b"", R64::X20);
            mk_str(prog, fixes, "值".as_bytes(), R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(m.out.windows(MSG_ENV_EMPTY.len()).any(|w| w == MSG_ENV_EMPTY.as_bytes()));
    // 名含 = → ENV_EQ
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "A=B".as_bytes(), R64::X20);
            mk_str(prog, fixes, "值".as_bytes(), R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(m.out.windows(MSG_ENV_EQ.len()).any(|w| w == MSG_ENV_EQ.as_bytes()));
    // 值含 NUL → ENV_NUL
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            mk_str(prog, fixes, "名".as_bytes(), R64::X20);
            mk_str(prog, fixes, b"a\x00b", R64::X21);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            let ph = EXH + 0x80;
            let pe = EXH + 0xC0;
            store_arr_hdr(prog, ph, 1, pe);
            let p0 = EXH + 0x100;
            let p0e = EXH + 0x140;
            store_arr_hdr(prog, p0, 2, p0e);
            store_str_val(prog, p0e, R64::X20);
            store_str_val(prog, p0e + 16, R64::X21);
            store_val(prog, pe, 7, p0);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 7, ph);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(m.out.windows(MSG_ENV_NUL.len()).any(|w| w == MSG_ENV_NUL.as_bytes()));
}

/// D249-7：D198 输出严格 UTF-8——子写 0xFF → 父 die「输出不是 UTF-8」
#[test]
fn a64_rt_run_utf8() {
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        mk_str(&mut prog, &mut fixes, b"\xff", R64::X19);
        write_out(&mut prog, R64::X19, 1);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/子".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            call_builtin_at(prog, fixes, 67, 2, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![("/bin/子", child)],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_UTF8.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_UTF8.as_bytes()),
        "文案缺「输出不是 UTF-8」：{:?}",
        String::from_utf8_lossy(&m.out)
    );
}

/// D249-8：D214 校验序——坏环境＋坏程序＝报环境类型错先于 OS 操作（宿主同序）
#[test]
fn a64_rt_run_order() {
    let (m, code) = run_state(
        |prog, fixes| {
            mk_str(prog, fixes, "/bin/绝不存在".as_bytes(), R64::X19);
            let ah = EXH;
            let ev = EXH + 0x40;
            store_arr_hdr(prog, ah, 0, ev);
            store_str_val(prog, EXB, R64::X19);
            store_val(prog, EXB - 16, 7, ah);
            store_val(prog, EXB - 32, 1, 42);
            call_builtin_at(prog, fixes, 67, 3, EXB);
            prog.push(e::movz64(R64::X0, 0, 0));
            call_prim(prog, fixes, CALL_EXIT);
        },
        vec![],
        &[],
        &[],
    );
    assert_eq!(code, 127);
    assert!(
        m.out
            .windows(tansnow::native::runtime::MSG_RUN_PTYP.len())
            .any(|w| w == tansnow::native::runtime::MSG_RUN_PTYP.as_bytes()),
        "应报环境类型错而非运行失败：{:?}",
        String::from_utf8_lossy(&m.out)
    );
}

/// D250：探针程序可跑面——common::a64_probe_golden（与 phase5 镜像围栏共源）
/// 入模拟器：印「你好，A64」＋换行、exit 0（分支三形 cbz/bl/b 全走）
#[test]
fn a64_probe_runnable() {
    let golden = common::a64_probe_golden();
    let (out, code) = run_kernel(golden, &[], FUEL);
    assert_eq!(code, 0);
    assert_eq!(out, "你好，A64
".as_bytes());
}

/// D252：rt 例程镜像黄金整跑——common::a64_rt_golden 入模拟器：
/// _start（argc/argv/envp 快照＋堆三槽初始化）→ bl MAIN → rt_print_u64(42)
/// （十进制＋换行——write 单管道）→ 出口(0)。全 rt 骨架端到端活体。
#[test]
fn a64_rt_probe_runnable() {
    let golden = common::a64_rt_golden();
    let (out, code) = run_kernel(golden, &[], FUEL);
    assert_eq!(code, 0, "出口码");
    assert_eq!(out, "42
".as_bytes(), "探针输出");
}

// ==================== D251：环境写面（D200 第 68/69 对·A64 两臂） ====================
use tansnow::native::runtime::{
    MSG_ENV_EMPTY, MSG_ENV_EQ, MSG_ENV_NUL, MSG_SE_ARGC, MSG_SE_NTYPE, MSG_SE_VTYPE, MSG_UE_ARGC,
    MSG_UE_NTYPE,
};

/// Envp 槽地址（rt_link 的 A64Layout：rw_vaddr+16——D247 立法位）
const ENVP_SLOT: u64 = BASE + elf::RW_OFF_FIXED + 16;

/// 设环境变量 68——(名, 值)：arg0@FIX+0x100、arg1@FIX+0xF0（降址约定）
fn set_env(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, name: &[u8], val: &[u8]) {
    mk_str(prog, fixes, name, R64::X19);
    store_str_val(prog, FIX + 0x100, R64::X19);
    mk_str(prog, fixes, val, R64::X19);
    store_str_val(prog, FIX + 0xF0, R64::X19);
    call_builtin(prog, fixes, 68, 2);
}

/// 删环境变量 69——(名)：arg0@FIX+0x100
fn unset_env(prog: &mut Vec<u32>, fixes: &mut Vec<(usize, u32)>, name: &[u8]) {
    mk_str(prog, fixes, name, R64::X19);
    store_str_val(prog, FIX + 0x100, R64::X19);
    call_builtin(prog, fixes, 69, 1);
}

/// 沿 envp 链逐项原样印出（一项一行）——顺序与「覆盖保位置」的直视面。
/// 分支占位后按字下标回填（e::cbz64／e::b 收**字节**偏移——与 Asm::finish 同律）。
fn print_envp_raw(prog: &mut Vec<u32>, _fixes: &mut Vec<(usize, u32)>) {
    ld_imm64(prog, R64::X19, ENVP_SLOT);
    prog.push(e::ldr64(R64::X19, R64::X19, 0));
    let head = prog.len();
    prog.push(e::ldr64(R64::X20, R64::X19, 0));
    let cbz_done = prog.len();
    prog.push(0);
    prog.push(e::movz64(R64::X21, 0, 0));
    let sl = prog.len();
    prog.push(e::add_reg64(R64::X22, R64::X20, R64::X21));
    prog.push(e::ldrb32(R64::X22, R64::X22, 0));
    let cbz_wr = prog.len();
    prog.push(0);
    prog.push(e::add_imm64(R64::X21, R64::X21, 1, false));
    let b_sl = prog.len();
    prog.push(0);
    let wr = prog.len();
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::mov_reg64(R64::X1, R64::X20));
    prog.push(e::mov_reg64(R64::X2, R64::X21));
    prog.push(e::movz64(R64::X8, 64, 0)); // write
    prog.push(e::svc(0));
    prog.push(e::movz64(R64::X10, 10, 0)); // 换行（单字节写——mark_out 同法）
    prog.push(e::strb32(R64::X10, R64::Sp, 0));
    prog.push(e::mov_sp64(R64::X1));
    prog.push(e::movz64(R64::X2, 1, 0));
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 64, 0));
    prog.push(e::svc(0));
    prog.push(e::add_imm64(R64::X19, R64::X19, 8, false));
    let b_head = prog.len();
    prog.push(0);
    let done = prog.len();
    prog[cbz_done] = e::cbz64(R64::X20, (done as i64 - cbz_done as i64) * 4);
    prog[cbz_wr] = e::cbz64(R64::X22, (wr as i64 - cbz_wr as i64) * 4);
    prog[b_sl] = e::b((sl as i64 - b_sl as i64) * 4);
    prog[b_head] = e::b((head as i64 - b_head as i64) * 4);
}

/// D251-1：设环境变量——新增追加末尾、同名覆盖**保位置**、空值在场（不删除）
#[test]
fn a64_rt_builtin_setenv() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    print_envp_raw(&mut prog, &mut fixes); // A=1 / B=2
    set_env(&mut prog, &mut fixes, b"C", b"3");
    print_envp_raw(&mut prog, &mut fixes); // 追加末尾
    set_env(&mut prog, &mut fixes, b"A", b"99");
    print_envp_raw(&mut prog, &mut fixes); // 覆盖保位置＋值变长（新串换指针，非原地改字节）
    set_env(&mut prog, &mut fixes, b"E", b"");
    print_envp_raw(&mut prog, &mut fixes); // 空值在场（E= 原样）
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 16384);
    let (out, code) = run_kernel_env(img, &[b"A=1", b"B=2"], 8_000_000);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(
        out,
        "A=1\nB=2\nA=1\nB=2\nC=3\nA=99\nB=2\nC=3\nA=99\nB=2\nC=3\nE=\n".as_bytes()
    );
}

/// D251-2：删环境变量——摘除＋后续项前移、缺失幂等、删后取值键缺失
#[test]
fn a64_rt_builtin_unsetenv() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    unset_env(&mut prog, &mut fixes, b"B"); // 中间项——后续前移
    print_envp_raw(&mut prog, &mut fixes);
    unset_env(&mut prog, &mut fixes, b"B"); // 缺失幂等（不 die）
    print_envp_raw(&mut prog, &mut fixes);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 16384);
    let (out, code) = run_kernel_env(img, &[b"A=1", b"B=2", b"C=3"], 8_000_000);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "A=1\nC=3\nA=1\nC=3\n".as_bytes());

    // 删后取值 → 键缺失（动态文案 EV_A＋名；码 键缺失 与 x86 同源）
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    unset_env(&mut prog, &mut fixes, b"A");
    mk_str(&mut prog, &mut fixes, b"A", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    call_builtin(&mut prog, &mut fixes, 57, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_env(&prog, &fixes, &[b"A=1"], &format!("{EV_A}A\n"), 4096);
}

/// D251-3：两臂 die 面——argc／类型／名空／名含 =／名值含 NUL（文案单源＝x86）
#[test]
fn a64_rt_builtin_env_write_faces() {
    // 设：argc 1 与 3
    for argc in [1u64, 3] {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        call_builtin(&mut prog, &mut fixes, 68, argc);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        run_die_face(&prog, &fixes, &format!("{}\n", MSG_SE_ARGC), 4096);
    }
    // 设：名 INT
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    store_val(&mut prog, FIX + 0xF0, 3, 0);
    call_builtin(&mut prog, &mut fixes, 68, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_SE_NTYPE}数\n"), 4096);

    // 设：值 INT
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    mk_str(&mut prog, &mut fixes, b"A", R64::X19);
    store_str_val(&mut prog, FIX + 0x100, R64::X19);
    store_val(&mut prog, FIX + 0xF0, 1, 42);
    call_builtin(&mut prog, &mut fixes, 68, 2);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_SE_VTYPE}数\n"), 4096);

    // 设：名空／名含 =／名含 NUL／值含 NUL
    let faces: [(&[u8], &[u8], &str); 4] = [
        (b"", b"v", MSG_ENV_EMPTY),
        (b"A=B", b"v", MSG_ENV_EQ),
        (b"A\0B", b"v", MSG_ENV_NUL),
        (b"A", b"v\0", MSG_ENV_NUL),
    ];
    for (name, val, msg) in faces {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        set_env(&mut prog, &mut fixes, name, val);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        run_die_face(&prog, &fixes, &format!("{}\n", msg), 4096);
    }

    // 删：argc 0 与 2
    for argc in [0u64, 2] {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        call_builtin(&mut prog, &mut fixes, 69, argc);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        run_die_face(&prog, &fixes, &format!("{}\n", MSG_UE_ARGC), 4096);
    }
    // 删：名 INT
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, FIX + 0x100, 1, 42);
    call_builtin(&mut prog, &mut fixes, 69, 1);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    run_die_face(&prog, &fixes, &format!("{MSG_UE_NTYPE}数\n"), 4096);

    // 删：名空／名含 =／名含 NUL
    let faces: [(&[u8], &str); 3] = [
        (b"", MSG_ENV_EMPTY),
        (b"A=B", MSG_ENV_EQ),
        (b"A\0B", MSG_ENV_NUL),
    ];
    for (name, msg) in faces {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        unset_env(&mut prog, &mut fixes, name);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        run_die_face(&prog, &fixes, &format!("{}\n", msg), 4096);
    }
}

/// D251-4：空环境边界——首次 设 走「n=0 → 16 字节新数组」；删唯一项后回空链
#[test]
fn a64_rt_builtin_env_write_empty() {
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    set_env(&mut prog, &mut fixes, b"A", b"1");
    print_envp_raw(&mut prog, &mut fixes);
    unset_env(&mut prog, &mut fixes, b"A");
    print_envp_raw(&mut prog, &mut fixes); // 空链——无输出
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel_env(img, &[], 4_000_000);
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"A=1\n");
}

// ==================== D254 幕二：big 例程单元围栏（emu 级直接 bl） ====================

/// 单元围栏骨架：极小主程序（入口即出口 0）＋big 例程区，测试侧把探针词拼在
/// MAIN 之前——不如直接以「main 即探针」：手装主程序字流喂 compile_sel 的
/// 不可行（compile_sel 吃 FnProto）——改走：编译平凡源得映像，再以 big 表
/// bl 例程（探针词覆写 MAIN 首字起——MAIN＝用户区首字）。
fn big_img() -> (
    Vec<u8>,
    tansnow::native::cgen_a64::A64BigTabs,
    usize,
) {
    // 多 PrintTop 撑大用户区（探针覆写用户码——长度护栏见 unit 帮手）
    let lexed = tansnow::lexer::lex("文本：0
文本：0
文本：0
文本：0
文本：0
文本：0
文本：0
文本：0").unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let img = tansnow::native::cgen_a64::compile_sel(&fp).unwrap();
    (img.bytes, img.big, img.main_imgw)
}

/// 装载 i64 到 x0（MOVZ/MOVK——测试侧同 rt load_addr 房规）
fn probe_ld_imm64(prog: &mut Vec<u32>, rd: tansnow::native::encode_a64::R64, v: u64) {
    use tansnow::native::encode_a64::{self as e, R64};
    prog.push(e::movz64(rd, (v & 0xFFFF) as u16, 0));
    for hw in 1..4u32 {
        let half = (v >> (hw * 16)) & 0xFFFF;
        if half != 0 {
            prog.push(e::movk64(rd, half as u16, hw));
        }
    }
    let _ = R64::X0;
}

/// 值断言微形：bl from_i64(x0)→x20；bl from_i64(x1)→x21；bl op；bl to_i64；
/// ok==1 且 val==want → exit 7；余 exit 1
fn unit_two_op(name: &str, op: &str, a: u64, b: u64, want: i64, want_ok: u64) {
    use tansnow::native::encode_a64::{self as e, C64, R64};
    let (mut img, big, main_at) = big_img();
    let mut pr: Vec<u32> = vec![];
    let bl = |pr: &mut Vec<u32>, tgt: usize| {
        let at = main_at as i64 + pr.len() as i64;
        pr.push(e::bl(((44 + tgt) as i64 - at) * 4));
    };
    probe_ld_imm64(&mut pr, R64::X0, a);
    bl(&mut pr, big.from_i64);
    pr.push(e::mov_reg64(R64::X20, R64::X0));
    probe_ld_imm64(&mut pr, R64::X0, b);
    bl(&mut pr, big.from_i64);
    pr.push(e::mov_reg64(R64::X21, R64::X0));
    pr.push(e::mov_reg64(R64::X0, R64::X20));
    pr.push(e::mov_reg64(R64::X1, R64::X21));
    bl(&mut pr, match op {
        "add" => big.big_add,
        "sub" => big.big_sub,
        "mul" => big.big_mul,
        _ => panic!("op"),
    });
    bl(&mut pr, big.to_i64);
    // want_ok==1：ok==1 且 val==want → 7；want_ok==0：ok==0 → 7
    if want_ok == 1 {
        pr.push(e::cmp_imm64(R64::X1, 1));
        let j = pr.len();
        pr.push(0);
        probe_ld_imm64(&mut pr, R64::X2, want as u64);
        pr.push(e::cmp_reg64(R64::X0, R64::X2));
        let j2 = pr.len();
        pr.push(0);
        pr.push(e::movz64(R64::X0, 1, 0));
        pr.push(e::movz64(R64::X8, 93, 0));
        pr.push(e::svc(0));
        let ok = pr.len();
        pr.push(e::movz64(R64::X0, 7, 0));
        pr.push(e::movz64(R64::X8, 93, 0));
        pr.push(e::svc(0));
        pr[j] = e::bcond(C64::Ne, (j2 as i64 - j as i64) * 4);
        pr[j2] = e::bcond(C64::Eq, (ok as i64 - j2 as i64) * 4);
    } else {
        pr.push(e::cmp_imm64(R64::X1, 0));
        let j = pr.len();
        pr.push(0);
        pr.push(e::movz64(R64::X0, 1, 0));
        pr.push(e::movz64(R64::X8, 93, 0));
        pr.push(e::svc(0));
        let ok = pr.len();
        pr.push(e::movz64(R64::X0, 7, 0));
        pr.push(e::movz64(R64::X8, 93, 0));
        pr.push(e::svc(0));
        pr[j] = e::bcond(C64::Eq, (ok as i64 - j as i64) * 4);
    }
    let body_words = main_at;
    assert!(
        pr.len() + 8 <= 44 + big.from_i64 - main_at,
        "探针越用户区（probe={} 用户区={}）",
        pr.len(),
        big.from_i64 - main_at
    );
    for (k, w) in pr.iter().enumerate() {
        let off = (body_words + k) * 4;
        img[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 7, "{name} exit（out={:?}）", String::from_utf8_lossy(&out));
}

#[test]
fn d254_big_unit_staged_add() {
    use tansnow::native::encode_a64::{self as e, C64, R64};
    let (mut img, big, main_at) = big_img();
    let mut pr: Vec<u32> = vec![];
    let bl = |pr: &mut Vec<u32>, tgt: usize| {
        let at = main_at as i64 + pr.len() as i64;
        pr.push(e::bl(((44 + tgt) as i64 - at) * 4));
    };
    // val_check(v)：x0==v → 落继续；≠ → exit v 低 8 位（段号即期望值——fail exit=v）
    let val_check = |pr: &mut Vec<u32>, v: i64| {
        probe_ld_imm64(pr, R64::X9, v as u64);
        pr.push(e::cmp_reg64(R64::X0, R64::X9));
        let j = pr.len();
        pr.push(0);
        pr.push(e::movz64(R64::X0, (v as u64 & 0x7F) as u16 + 0x40, 0));
        pr.push(e::movz64(R64::X8, 93, 0));
        pr.push(e::svc(0));
        let cont = pr.len();
        pr[j] = e::bcond(C64::Eq, (cont as i64 - j as i64) * 4);
    };
    probe_ld_imm64(&mut pr, R64::X0, 5);
    bl(&mut pr, big.from_i64);
    pr.push(e::mov_reg64(R64::X20, R64::X0)); // objA
    pr.push(e::mov_reg64(R64::X0, R64::X20)); // x0＝obj（自伤修复——曾直 bl，把 5 当指针）
    bl(&mut pr, big.to_i64);
    val_check(&mut pr, 5); // 段 A：from_i64(5) 往返 ==5
    probe_ld_imm64(&mut pr, R64::X0, 3);
    bl(&mut pr, big.from_i64);
    pr.push(e::mov_reg64(R64::X21, R64::X0)); // objB
    pr.push(e::mov_reg64(R64::X0, R64::X21));
    bl(&mut pr, big.to_i64);
    val_check(&mut pr, 3); // 段 B：from_i64(3) 往返 ==3
    pr.push(e::mov_reg64(R64::X0, R64::X20));
    pr.push(e::mov_reg64(R64::X1, R64::X21));
    bl(&mut pr, big.big_add);
    bl(&mut pr, big.to_i64);
    val_check(&mut pr, 8); // 段 C：big_add → 8
    pr.push(e::movz64(R64::X0, 7, 0));
    pr.push(e::movz64(R64::X8, 93, 0));
    pr.push(e::svc(0));
    // main_at＝映像字下标（44＋tabs.main）——探针直写该位（曾双计 HDR_A64/4
    // ＝44 词头重复——探针落点偏后 176 字节，全部观察作废〔本批排障⑥〕）
    let body_words = main_at;
    assert!(
        pr.len() + 8 <= big.from_i64 - main_at,
        "探针越用户区（probe={} 用户区={}）",
        pr.len(),
        big.from_i64 - main_at
    );
    for (k, w) in pr.iter().enumerate() {
        let off = (body_words + k) * 4;
        img[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    let mut m = A64Emu::new_kernel(img, &[]);
    let mut fuel = FUEL;
    loop {
        match m.step(&mut fuel) {
            Ok(Step::Exit(code)) => {
                assert_eq!(code, 7, "staged exit（out={:?}）", String::from_utf8_lossy(&m.out));
                break;
            }
            Ok(Step::Next) => {}
            Err(e) => panic!("emu: {e}"),
        }
    }
}

#[test]
fn d254_big_unit_two_op() {
    // 加：5+3；MAX+1（越 i64——ok=0）；负界
    unit_two_op("add 5+3", "add", 5, 3, 8, 1);
    unit_two_op("add MAX+1 ok=0", "add", i64::MAX as u64, 1, 0, 0); // i64::MAX＋1＝2^63 越正界（曾误 u64::MAX＝i64 −1——−1+1=0 本应 ok=1）
    // 减：5−3；3−5（负结果）；异号
    unit_two_op("sub 5-3", "sub", 5, 3, 2, 1);
    unit_two_op("sub 3-5", "sub", 3, 5, -2, 1);
    unit_two_op("sub 2-(-3)", "sub", 2, (-3i64) as u64, 5, 1);
    // 乘：6×7；负×正
    unit_two_op("mul 6*7", "mul", 6, 7, 42, 1);
    unit_two_op("mul -6*7", "mul", (-6i64) as u64, 7, -42, 1);
    // 大数乘（跨肢）：2^32 × 2^32 = 2^64（两肢）
    unit_two_op("mul 2^32*2^32 ok=0", "mul", 1u64 << 32, 1u64 << 32, 0, 0);
}

#[test]
fn d254_big_unit_from_i64_roundtrip() {
    use tansnow::native::encode_a64::{self as e, R64};
    let (mut img, big, main_at) = big_img();
    // 探针覆写用户区首字（MAIN＝img.main_imgw——rt 代码＋静态区之后）
    let mut probe: Vec<u32> = vec![];
    probe_ld_imm64(&mut probe, R64::X0, 0x1234_5678_9ABC_DEF0);
    probe.push(e::bl((44 + big.from_i64 as i64 - (main_at as i64 + probe.len() as i64)) * 4));
    probe.push(e::mov_reg64(R64::X20, R64::X0)); // obj
    probe.push(e::bl((44 + big.to_i64 as i64 - (main_at as i64 + probe.len() as i64)) * 4));
    // ok(x1)==1 且 val==原值 → exit 7；否则 exit 1
    probe.push(e::cmp_imm64(R64::X1, 1));
    let j = probe.len();
    probe.push(0);
    probe.push(e::movz64(R64::X0, 1, 0));
    probe.push(e::movz64(R64::X8, 93, 0));
    probe.push(e::svc(0));
    let taken = probe.len();
    probe.push(e::movz64(R64::X0, 7, 0));
    probe.push(e::movz64(R64::X8, 93, 0));
    probe.push(e::svc(0));
    probe[j] = e::bcond(tansnow::native::encode_a64::C64::Eq, (taken as i64 - j as i64) * 4);
    // 覆写用户区首字（rt 之后）
    let body_words = main_at;
    assert!(
        probe.len() + 8 <= 44 + big.from_i64 - main_at,
        "探针越用户区（probe={} 用户区={}）",
        probe.len(),
        44 + big.from_i64 - main_at
    );
    for (k, w) in probe.iter().enumerate() {
        let off = (body_words + k) * 4;
        img[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 7, "round-trip exit（out={:?}）", String::from_utf8_lossy(&out));
}

// ==================== D254 幕一：A64 选择器骨架（幕三·c 甲） ====================

use tansnow::native::cgen_a64::compile_a64;

/// 选择器→emu 端到端：源码 → Rust 前端 → A64 选择器 → 映像 → 模拟器真跑。
/// 语义基准＝VM（bytecode::compile 同一前端——两架构 stdout 逐字对拍的种子面）。
fn sel_run(src: &str) -> (Vec<u8>, i64) {
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let img = compile_a64(&fp).expect("选择器编译");
    run_kernel(img, &[], FUEL)
}

/// 选择器 vs VM 逐字对拍（正案——stdout 逐字＋出口码 0）
/// D254：lsl64/ubfx64 值级围栏（机器裁决——形状金只钉字面，本围栏钉执行值；
/// 幕二连环红根因哨：lsl 旧式 imms=63 实为 LSR/UBFX 右移提取，形状金对、值全错）
#[test]
fn d254_lsl_ubfx_value() {
    // ①lsl63：1<<63＝0x8000000000000000；ubfx(63,1) 抽回 1 → exit 7
    // ②lsl2：5<<2＝20（limb_shift4 槽距同形）
    // ③ubfx(32,32)：hi32 提取（from_i64/mag_mul 同形）——位面右移语义不回退
    for (idx, want) in [(0u64, 1u64), (1, 20), (2, 0x12345678)] {
        let mut prog: Vec<u32> = Vec::new();
        match idx {
            0 => {
                prog.push(e::movz64(R64::X0, 1, 0));
                prog.push(e::lsl64(R64::X0, R64::X0, 63));
                prog.push(e::ubfx64(R64::X0, R64::X0, 63, 1));
            }
            1 => {
                prog.push(e::movz64(R64::X0, 5, 0));
                prog.push(e::lsl64(R64::X0, R64::X0, 2));
            }
            _ => {
                probe_ld_imm64(&mut prog, R64::X0, 0x123456789ABCDEF0);
                prog.push(e::ubfx64(R64::X0, R64::X0, 32, 32));
            }
        }
        probe_ld_imm64(&mut prog, R64::X9, want);
        prog.push(e::cmp_reg64(R64::X0, R64::X9));
        let j = prog.len();
        prog.push(0);
        prog.push(e::movz64(R64::X0, 1, 0));
        prog.push(e::movz64(R64::X8, 93, 0));
        prog.push(e::svc(0));
        let ok = prog.len();
        prog.push(e::movz64(R64::X0, 7, 0));
        prog.push(e::movz64(R64::X8, 93, 0));
        prog.push(e::svc(0));
        prog[j] = e::bcond(C64::Eq, (ok as i64 - j as i64) * 4);
        let img = rt_link(&prog, &[], 4096);
        let (_, code) = run_kernel(img, &[], FUEL);
        assert_eq!(code, 7, "lsl/ubfx 值案 {idx}");
    }
}

#[test]
fn d254_sel_vs_vm() {
    let cases = [
        "文本：42",
        "文本：40 + 2",
        "文本：1 - 2 - 3",
        "文本：6 * 7",
        "文本：-(4 - 6)",
        "文本：2 - -3",
        "文本：0",
        "文本：-9223372036854775807 - 1", // 负界恰内（MIN 恒等——Neg 护栏不触发）
        "文本：1 + -2",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        // VM out＝行数组（无换行）→ stdout 形＝join("\n")＋尾换行（PrintTop 语义＝值＋换行）
        let want = if out.is_empty() {
            Vec::new()
        } else {
            format!("{}\n", out.join("\n")).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D254 幕三·甲：控制流/全局/比较/FuseBin/BuildStr——两架构 stdout 逐字对拍
/// （x86 语义单源 emit_cmp/emit_bin/build_str 同域诚实子集；NULL 参与比较一律
/// die＝D037 实证；跨类相等 Eq:0/Ne:1；FLT/BIG 字面量/容器判等/文字序＝挂账拒译）
#[test]
fn d254_sel_ctl_vm() {
    let cases = [
        // 旗舰案：当＋如果/否则＋FuseBin(Add Global grow)＋BuildStr 单/多段＋PrintTop
        "名 x = 0
当 x < 3 {
  如果 x == 1 {
    文本：【中】
  } 否则 {
    文本：x
  }
  x = x + 1
}
文本：【完，x=】
文本：x",
        // 模板多段（Lit+Reg+Lit——bg_val_to_str INT 面）
        "名 x = 7
文本：【x={x}！】",
        // 比较六种（INT 直比 cset 面）
        "文本：1 < 2
文本：2 <= 2
文本：3 > 4
文本：4 >= 5
文本：5 == 5
文本：5 != 6",
        // BIG 域比较（计算值——BIG 字面量未入幕三＝拒译面）
        "名 a = 9223372036854775807
文本：a + 1 > a
文本：a - 1 < a",
        // 嵌套如果（房规无 否则如果）＋HotReset（A64 无热环＝no-op）
        "名 v = 2
如果 v == 1 {
  文本：【一】
} 否则 {
  如果 v == 2 {
    文本：【二】
  } 否则 {
    文本：【多】
  }
}
文本：v == 2",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        // VM out＝行数组（无换行）→ stdout 形＝join("\n")＋尾换行（PrintTop 语义＝值＋换行）
        let want = if out.is_empty() {
            Vec::new()
        } else {
            format!("{}\n", out.join("\n")).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}


/// D280：FuseBin 除族必须走普通指令同一语义主体，不得落默认 kind=0 静默写 1。
#[test]
fn d280_a64_fuse_arith() {
    let cases = [
        "名 a = 12\n名 b = 5\na /= b\n文本：a",
        "名 a = 12\n名 b = 5\na //= b\n文本：a",
        "名 a = 12\n名 b = 5\na %= b\n文本：a",
        "函数 f() {\n  名 a = 12\n  名 b = 5\n  a /= b\n  结果 a\n}\n文本：f()",
        "函数 f() {\n  名 a = 12\n  名 b = 5\n  a //= b\n  结果 a\n}\n文本：f()",
        "函数 f() {\n  名 a = 12\n  名 b = 5\n  a %= b\n  结果 a\n}\n文本：f()",
        "名 a = -12\n名 b = 5\na //= b\n文本：a\na = -12\na %= b\n文本：a",
        "名 a = 2\n名 b = 3\na ^= b\n文本：a",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        let want = format!("{}\n", out.join("\n")).into_bytes();
        assert_eq!(emu_out, want, "{src} FuseBin 两架构 stdout 逐字对拍");
    }
    // D302：`^=` 已接 bg_pow，随上表同判；不再拒译。
}

/// D393：负指数乘方的次正规域——bg_powf_neg＋bg_pow 负臂（INT/BIG 底的 pw_fltneg、
/// BIG 指数的 pw_expbig 皆汇 pw_go 走 pw_neg）。选择器 emu 输出对 VM 逐字；VM 侧
/// 先对 Python 对拍值（独立数据面）钉一遍，防两端同病（x86 侧同锚见
/// phase4_native::d393_pow_neg_subnormal_native）。BIG 一律走计算值（字面量未入幕三）。
#[test]
fn d393_pow_neg_subnormal_a64() {
    let zeros = |n: usize| "0".repeat(n);
    let vm = |src: &str| -> String {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        out.join("\n")
    };
    let src = "文本：2.0 ^ -1074
文本：2.0 ^ -1073
文本：-2.0 ^ -1073
文本：10.0 ^ -310
文本：7.0 ^ -382
文本：2.0 ^ -1075
文本：1e300 ^ -3
文本：2 ^ -1074
文本：(2.0 ^ -1074) > 0
文本：(2.0 ^ -1073) == (2.0 ^ -1074) * 2
文本：(10.0 ^ -310) == 1e-310
文本：9007199254740993 ^ -21 == 2.0 ^ -1113";
    let want = format!(
        "0.{}5\n0.{}1\n-0.{}1\n0.{}1\n0.{}15\n0\n0\n0.{}5\ntrue\ntrue\ntrue\ntrue",
        zeros(323),
        zeros(322),
        zeros(322),
        zeros(309),
        zeros(322),
        zeros(323)
    );
    assert_eq!(vm(src), want, "VM 基线（Python 对拍值）");
    // 次正规打印逐行走大数通道（一行 5e-324 即耗数十万燃料）——sel_run 的 100 万
    // 不够整段跑完；与 d304_flt_tostr_extreme_ok 同用 400 万（燃料尽＝「死循环」假象）
    let sel_run_fuel = |src: &str| -> (Vec<u8>, i64) {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let img = compile_a64(&fp).expect("选择器编译");
        run_kernel(img, &[], 4_000_000)
    };
    let (emu_out, code) = sel_run_fuel(src);
    assert_eq!(code, 0, "{src} 选择器出口码");
    assert_eq!(emu_out, format!("{want}\n").as_bytes(), "{src} 两架构 stdout 逐字对拍");
    // 三端对拍面：非 2 的幂底、BIG 底（3·2^62 与 2^63，计算值）、BIG 指数（−2^63）、FuseBin
    for src in [
        "文本：1.5 ^ -1800
文本：-1.5 ^ -1801",
        "名 t = 9223372036854775807
名 b = t + 1
名 b3 = b + b // 2
文本：b3 ^ -17
文本：b ^ -18
文本：b ^ -16",
        "名 t = 9223372036854775807
名 e = t + 1
文本：1.0 ^ (0 - e)
文本：2.0 ^ (0 - e) == 0",
        "名 x = 2.0
x ^= -1074
文本：x == 2.0 ^ -1074
名 y = 3
y ^= -2000
文本：y == 3.0 ^ -2000",
    ] {
        let want = format!("{}\n", vm(src));
        let (emu_out, code) = sel_run_fuel(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        assert_eq!(emu_out, want.as_bytes(), "{src} 两架构 stdout 逐字对拍");
    }
}

/// D396：浮点取余 `%` 结果为 ±0 时符号随**除数**（CPython `float_rem` 的 `copysign(0, wx)`；
/// x86 rt_fmod 同构）。语言层观测口＝定点格式化内置 `保留(数, 位)`（负零带 `-`）。VM 侧
/// 先对 Python 对拍值钉一遍（独立数据面），选择器 emu 输出对 VM 逐字（x86 侧同锚见
/// phase4_native::d396_float_mod_zero_sign_native）。
#[test]
fn d396_float_mod_zero_sign_a64() {
    let vm = |src: &str| -> String {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        out.join("\n")
    };
    let src = "文本：保留(4.0 % -2.0, 1)
文本：保留(-4.0 % 2.0, 1)
文本：保留(0.0 % -3.0, 1)
文本：保留(-0.0 % 3.0, 1)
文本：保留(5.0 % 5.0, 1)
文本：保留(5.0 % -5.0, 1)
文本：保留(-5.0 % 5.0, 1)
文本：保留(-0.0 % -3.0, 1)
文本：保留(2.5 % -1.25, 2)
文本：保留(0.0 % -3.0, 0)
文本：保留(-0.0 % 3.0, 0)
文本：保留(5e-324 % -5e-324, 1)
文本：保留(1e300 % -1e300, 1)
文本：保留(-7.0 % 2.0, 1)
文本：保留(7.0 % -2.0, 1)
名 z = 4.0
z %= -2.0
文本：保留(z, 1)
名 w = -4.0
w %= 2.0
文本：保留(w, 1)";
    let want = "-0.0\n0.0\n-0.0\n0.0\n0.0\n-0.0\n0.0\n-0.0\n-0.00\n-0\n0\n-0.0\n-0.0\n1.0\n-1.0\n-0.0\n0.0";
    assert_eq!(vm(src), want, "VM 基线（Python 对拍值）");
    let (emu_out, code) = sel_run(src);
    assert_eq!(code, 0, "{src} 选择器出口码");
    assert_eq!(
        emu_out,
        format!("{want}\n").as_bytes(),
        "{src} 两架构 stdout 逐字对拍"
    );
}

/// D397：原生深相等迭代机（与 VM `ops::deep_eq` 同构——显式栈后进先出＋全局已访对＋
/// 同引用短路＋作用域 bump 块）。修前递归＋父链：共享菱形 DAG 指数展开、深链先下潜后
/// 判同级标量（VM 得假、原生报「比较过深」）、含 偏一。x86 侧同锚见
/// phase4_native::d397_deep_eq_isomorphic_native；八面同构（⑧ 读模拟器 RW 的 bump 槽）。
#[test]
fn d397_deep_eq_isomorphic_a64() {
    let vm = |src: &str| -> String {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        out.join("\n")
    };
    let ok = |src: &str| {
        let want = format!("{}\n", vm(src));
        let (out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        assert_eq!(out, want.as_bytes(), "{src} 两架构 stdout 逐字对拍");
    };
    // ① 顺序同构：同级标量先判，不等即假
    ok("名 x = 1\n循环 i 从 1 到 1002 { x = [x] }\n名 y = 1\n循环 i 从 1 到 1002 { y = [y] }\n文本：[x, 1] == [y, 2]\n文本：[1, x] == [2, y]\n文本：[[x], 1] == [[y], 2]\n文本：[x, 1] != [y, 2]");
    // ② 走到底才报深：与 VM 同文案
    let (out, code) = sel_run("名 x = 1\n循环 i 从 1 到 1002 { x = [x] }\n名 y = 1\n循环 i 从 1 到 1002 { y = [y] }\n文本：[x, 1] == [y, 1]");
    assert_eq!(
        code, 127,
        "深链诊断出口码（out={:?}）",
        String::from_utf8_lossy(&out)
    );
    assert!(
        String::from_utf8_lossy(&out).contains("比较过深（上限 1000 层）"),
        "深链诊断文案：{}",
        String::from_utf8_lossy(&out)
    );
    // ③ 共享菱形 DAG 线性
    ok("名 L = [1]\n循环 i 从 1 到 24 { L = [L, L] }\n名 R = [1]\n循环 i 从 1 到 24 { R = [R, R] }\n文本：L == R\n名 R2 = [1]\n循环 i 从 1 到 24 { R2 = [R2, R2] }\n文本：L == R2\n文本：[L, 1] == [R, 2]\n名 R3 = [1]\n循环 i 从 1 到 24 { R3 = [R3, [R3, 0]] }\n文本：L == R3");
    // ④ 环对（D102）
    ok("名 a = []\n追加(a, a)\n名 b = []\n追加(b, b)\n文本：a == b\n名 c = [1]\n追加(c, c)\n名 d = [1]\n追加(d, d)\n文本：c == d\n名 e = [2]\n追加(e, e)\n文本：c == e\n文本：[a, c] == [b, d]\n名 p = []\n名 q = []\n追加(p, q)\n追加(q, p)\n追加(q, 1)\n文本：p == q");
    // ⑤ 字典：序无关、嵌套、键集不同
    ok("名 p = {【a】: [1, [2, 3]], 【b】: 3}\n名 q = {【b】: 3, 【a】: [1, [2, 3]]}\n文本：p == q\n名 r = {【a】: [1, [2, 4]], 【b】: 3}\n文本：p == r\n名 s = {【a】: [1, [2, 3]]}\n文本：p == s\n文本：{【a】: 1} == {【b】: 1}\n文本：{} == {}");
    // ⑥ 同引用短路与混合类
    ok("名 t = [1, [2]]\n名 u = [t, t]\n文本：u == [t, t]\n文本：[1, [2]] == [1, {【k】: 2}]\n文本：[] == []\n文本：[[]] == [[]]\n文本：[[1], [2]] == [[1], [2]]");
    // ⑦ 含 走 L_VALEQ（同类容器深比、余标量；空参与仍 die）
    ok("名 c = [1]\n追加(c, c)\n名 d = [1]\n追加(d, d)\n文本：含([c], d)\n文本：含([c], 5)\n文本：含([5], c)\n名 x = 1\n循环 i 从 1 到 900 { x = [x] }\n名 y = 1\n循环 i 从 1 到 900 { y = [y] }\n文本：含([x, 7], y)");
    ok("文本：含([1.0, 2], 1)\n文本：含([1, 2], 1.0)\n文本：含([【a】, 【b】], 【a】)\n文本：含([1.5], 1)");
    // ⑧ 零净分配：作用域 bump 块回滚——比对前后 bump 槽相同
    let build = "名 L = [1]\n循环 i 从 1 到 24 { L = [L, L] }\n名 R = [1]\n循环 i 从 1 到 24 { R = [R, R] }\n名 c = []\n追加(c, c)\n名 d = []\n追加(d, d)\n名 w = [L]\n名 k = 0\n";
    let used_src = format!(
        "{build}循环 i 从 1 到 200 {{\n  如果 L == R {{ k += 1 }}\n  如果 c == d {{ k += 1 }}\n  如果 含(w, R) {{ k += 1 }}\n}}\n文本：k\n"
    );
    let base_src = format!(
        "{build}循环 i 从 1 到 200 {{\n  k += 1\n  k += 1\n  k += 1\n}}\n文本：k\n"
    );
    // 200 轮×三比较≈百万级指令：用大燃料（sel_run 的 1M 不够）
    let run_fuel = |src: &str, fuel: u64| -> (Vec<u8>, i64) {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let img = compile_a64(&fp).expect("选择器编译");
        run_kernel(img, &[], fuel)
    };
    let want_used = format!("{}\n", vm(&used_src));
    let (out, code) = run_fuel(&used_src, 50_000_000);
    assert_eq!(code, 0, "used_src 出口码");
    assert_eq!(out, want_used.as_bytes(), "used_src 两架构 stdout 逐字对拍");
    let final_bump = |src: &str| -> u64 {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let img = compile_a64(&fp).expect("选择器编译");
        let (m, code) = run_kernel_state(img, &[], 50_000_000);
        assert_eq!(code, 0, "零净分配程序出口码");
        // 选择器 RW 布局：bump 槽＝rw+24（compile_sel_with_heap 固定槽）
        u64::from_le_bytes(m.rw[24..32].try_into().unwrap())
    };
    assert_eq!(
        final_bump(&used_src),
        final_bump(&base_src),
        "深比较须零净分配（栈与已访表随 bump 块回滚）"
    );
}

/// D394：浮点整除 `//` 走 bg_floordiv（bg_fmod_raw 拆层＋bg_flt_floor 复用；x86
/// rt_floordiv 同构）。选择器 emu 输出对 VM 逐字；VM 侧先对 Python 对拍值（独立
/// 数据面）钉一遍，防两端同病（x86 侧同锚见
/// phase4_native::d394_float_floordiv_native）。含 BIG×FLT、`//=` 与 `%` 面不回退。
#[test]
fn d394_float_floordiv_a64() {
    let vm = |src: &str| -> String {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        out.join("\n")
    };
    let src = "文本：1.0 // 0.1
文本：-1.0 // 0.1
文本：1.0 // (0 - 0.1)
文本：(0 - 1.0) // (0 - 0.1)
文本：4.2 // 0.1
文本：0.7 // 0.1
文本：0.3 // 0.1
文本：7.5 // 2.0
文本：(0 - 7.5) // 2.0
文本：7.5 // (0 - 2.0)
文本：(0 - 7.5) // (0 - 2.0)
文本：5e-324 // 5e-324
文本：1e-323 // 5e-324
文本：-1e-300 // 1e-308
文本：1e308 // 1e300
文本：7 // 2.0
文本：7.5 // 2";
    let want = "9\n-10\n-10\n9\n41\n6\n2\n3\n-4\n-4\n3\n1\n2\n-100000001\n99999999\n3\n3";
    assert_eq!(vm(src), want, "VM 基线（Python 对拍值）");
    let (emu_out, code) = sel_run(src);
    assert_eq!(code, 0, "{src} 选择器出口码");
    assert_eq!(emu_out, format!("{want}\n").as_bytes(), "{src} 两架构 stdout 逐字对拍");
    for src in [
        "名 y = 1.0
y //= 0.1
文本：y
名 w = -7.5
w //= 2.0
文本：w",
        "名 a = 100000000000000000000
文本：a // 1.5
文本：1.5 // a
文本：1e20 // a
文本：(0 - a) // 1.5
文本：a % 1.5",
        "文本：1e16 // 3.0
文本：(0 - 1e16) // 3.0
文本：2.2250738585072014e-308 // 1e-310
文本：1e308 // 1e308
文本：123.456 // 7.89
文本：(0 - 123.456) // 7.89
文本：1e-300 // 3.0",
        "文本：(0 - 7.5) % 2.0
文本：7.5 % (0 - 2.0)
文本：1e-323 % 5e-324
文本：7e-310 % 2e-310",
    ] {
        let want = format!("{}\n", vm(src));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        assert_eq!(emu_out, want.as_bytes(), "{src} 两架构 stdout 逐字对拍");
    }
    // 商上溢：inf 哨（VM chk 同构）
    let (out, code) = sel_run("文本：1.0 // 5e-324");
    assert_eq!(code, 127, "{:?} {}", code, String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&out).contains("浮点结果溢出"));
}

/// D395：整数真除按精确商半偶舍入——A64 bg_big_bitlen／bg_big_shl／bg_div_exact＋算术
/// FP 路接线（双方 INT/BIG → bg_div_exact；双方 INT 且 |值| ≤ 2^53 → scvtf＋fdiv 快路）。
/// 选择器 emu 输出对 VM 逐字；VM 侧先对 CPython `int / int` 对拍值钉一遍（独立数据面；
/// x86 侧同锚见 phase4_native::d395_int_true_div_native）。BIG 一律走计算值。
#[test]
fn d395_int_true_div_a64() {
    let vm = |src: &str| -> String {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        out.join("\n")
    };
    let src = "名 p = 2 ^ 1100
名 q = 2 ^ 1074
名 big = 12345678901234567890123456789
名 x = 9007199254740993
x /= 3
文本：9007199254740993 / 3 == 3002399751580331
文本：7 / 3 == 2.3333333333333335
文本：9007199254740993 / 1 == 9007199254740992
文本：9007199254740995 / 1 == 9007199254740996
文本：p / p == 1
文本：(2 ^ 60) / (3 * (2 ^ 40)) == 349525.3333333333
文本：1 / q == 5e-324
文本：3 / (2 * q) == 1e-323
文本：5 / (2 * q) == 1e-323
文本：7 / (2 * q) == 2e-323
文本：1 / (2 * q) == 0
文本：(0 - 1) / q == -5e-324
文本：0 / (0 - 5) == 0
文本：(0 - 1) / 3 == (0 - 1.0) / 3
文本：3 / 18446744073709551616 == 1.6263032587282567e-19
文本：(0 - 9223372036854775807) / 3 == -3.0744573456182584e18
文本：big / 7 == 1.7636684144620812e27
文本：x == 3002399751580331
文本：9007199254740993 / 3.0 == 3002399751580330.5
文本：9223372036854775807 / 9007199254740992 == 1024
文本：(2 ^ 53 + 1) / 3 == 3002399751580331
文本：18446744073709551617 / 3 == 6.148914691236517e18
文本：18446744073709551617 / 6 == 3.0744573456182584e18
文本：9007199254740993 / 2 == 4503599627370496
文本：(2 ^ 60) / (2 ^ 40) == 1048576
文本：(2 ^ 60) / 1 == 1152921504606846976";
    // 次正规域的几次除法 operand 达千位——bg_mag_divmod 是逐位移位减法机，
    // 每次约数十万条指令；sel_run 的 100 万燃料不够整段跑完（表现像「死循环」）
    let sel_run_fuel = |src: &str| -> (Vec<u8>, i64) {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let img = compile_a64(&fp).expect("选择器编译");
        run_kernel(img, &[], 32_000_000)
    };
    let n_true = 26;
    let want = vec!["true"; n_true].join("\n");
    assert_eq!(vm(src), want, "VM 基线（CPython 对拍值）");
    let (emu_out, code) = sel_run_fuel(src);
    assert_eq!(code, 0, "{:?} {}", code, String::from_utf8_lossy(&emu_out));
    assert_eq!(emu_out, format!("{want}\n").as_bytes(), "两架构 stdout 逐字对拍");
    // —— 对拍面：BIG×INT／INT×BIG／负 BIG／2^63 界／除数 BIG 的慢路径 ——
    for src in [
        "名 b = 2 ^ 70
文本：b / 3 == 3.935305402391371e20
文本：3 / b == 2.541098841762901e-21
文本：(0 - b) / 7 == -1.6865594581677303e20
文本：b / 9007199254740993 == 131071.99999999999
文本：9007199254740993 / b == 7.62939453125e-06
名 c = 2 ^ 63
文本：c / c == 1
文本：c / 3 == 3.0744573456182584e18
文本：(0 - c) / 3 == -3.0744573456182584e18
文本：c / 18446744073709551617 == 0.5
文本：1 / (2 ^ 53) == 1.1102230246251565e-16
文本：(0 - 9007199254740993) / 2 == -4503599627370496.0
文本：9007199254740992 / 9007199254740992 == 1",
        "名 d = 2 ^ 63
文本：(0 - d) / 7 == -1.3176245766935393e18
名 e = 18446744073709551617
文本：e / 18446744073709551616 == 1.0
文本：18446744073709551616 / e == 1.0
文本：e / 3 == 6.148914691236517e18
文本：1 / e == 5.421010862427522e-20",
    ] {
        let v = vm(src);
        assert!(
            v.lines().all(|l| l == "true"),
            "{src} VM 对拍面应全真：{v:?}"
        );
        let want = format!("{v}\n");
        let (emu_out, code) = sel_run_fuel(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        assert_eq!(emu_out, want.as_bytes(), "{src} 两架构 stdout 逐字对拍");
    }
    // 上溢（恰 2^1024 与舍入进位同判）：inf 哨
    let (out, code) = sel_run_fuel("文本：(2 ^ 1100) / (2 ^ 76)");
    assert_eq!(code, 127, "{:?} {}", code, String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&out).contains("浮点结果溢出"));
    let (out, code) = sel_run_fuel("文本：((2 ^ 1024) - 1) / 1");
    assert_eq!(code, 127, "{:?} {}", code, String::from_utf8_lossy(&out));
}

/// D254 幕三·甲 die 面（A64 最小 die 形＝文案＋换行——x86 die_hard 尾〔装码/行号/
/// 调用栈〕＝挂账批；文案本体单源逐字）
#[test]
fn d254_sel_ctl_die() {
    // 未定义变量（guard_defined——名＋suggest_suffix 编译期拼装）
    let (out, code) = sel_run("文本：y");
    assert_eq!(code, 127);
    assert_eq!(out, die_expect_sel("原生运行时：未定义的变量：y
", 1).as_bytes());
    // 重定义（DefGlobal 守卫——「已定义，改值请写 …」带名动态）
    let (out, code) = sel_run("名 z = 1
名 z = 2");
    assert_eq!(code, 127);
    assert_eq!(
        out,
        die_expect_sel("原生运行时：z 已定义，改值请写 z = …
", 2).as_bytes()
    );
    // 非布尔条件（bg_die_suf——「（得到 数）」动态对名）
    let (out, code) = sel_run("如果 1 { }");
    assert_eq!(code, 127);
    assert_eq!(
        out,
        die_expect_sel("原生运行时：条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？
", 1).as_bytes()
    );
    // 非布尔条件·文字（动态对名第二形）
    let (out, code) = sel_run("如果 【甲】 { }");
    assert_eq!(code, 127);
    assert_eq!(
        out,
        die_expect_sel("原生运行时：条件 的条件必须是真假值（得到 文字）——你是不是想写 长度(x) > 0？
", 1).as_bytes()
    );
}

/// D255 幕三·乙：循环超指令（RangeChk/LoopBindVar/LoopStep）＋整除/取余
/// INT 面（Guido floor 调整＋MIN÷−1 升格）——两架构 stdout 逐字对拍
#[test]
fn d255_sel_loop_vm() {
    let cases = [
        // 循环求和（LoopBindVar 局部量＋FuseBin Local 源＋LoopStep INT 界）
        "名 s = 0
循环 i 从 1 到 4 {
  s = s + i
}
文本：s",
        // i 即循环界（INT×INT le 边界——两端含）
        "文本：9
循环 i 从 1 到 3 {
  文本：i
}
文本：10",
        // BIG 升格环（i=MAX → +1 溢出升格 → BIG×INT 界 mag_cmp 退环）
        "循环 i 从 9223372036854775807 到 9223372036854775807 {
  文本：i
}
文本：【终】",
        // 整除/取余：正负 Guido floor 面（x86 idiv 同判）
        "文本：7 // 2
文本：-7 // 2
文本：7 // -2
文本：-7 // -2
文本：7 % 3
文本：-7 % 3
文本：7 % -3
文本：-7 % -3
文本：8 // 2
文本：8 % 4",
        // MIN÷−1 升格（//＝2^63 BIG 印全值；%＝0）——MIN 经 −MAX−1 形可达
        // （字面量 -2^63 解析为 BIG 常量＝bg_big_from_dec 挂账拒译面）
        "名 a = -9223372036854775807 - 1
文本：a // -1
文本：a % -1",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        println!("== {src} 出口码={code} out={:?}", String::from_utf8_lossy(&emu_out));
        assert_eq!(code, 0, "{src} 出口码");
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "\n";
            format!("{}{}", out.join("\n"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D255：div0 die（A64 最小 die 形）＋RangeChk 拒（起止非整数）
#[test]
fn d255_sel_loop_die() {
    let (out, code) = sel_run("文本：1 // 0");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：除以零\n", 1);
    assert_eq!(out, want.as_bytes());
    let (out, code) = sel_run("文本：1 % 0");
    assert_eq!(code, 127);
    assert_eq!(out, want.as_bytes());
    // RangeChk：起止非整数（文字界）
    let (out, code) = sel_run("循环 i 从 1 到 【三】 {
  文本：i
}");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：循环的起止必须是整数\n", 1);
    assert_eq!(out, want.as_bytes());
}

/// D255-1 浮点形·一：FP 九形值级围栏（emu 实算——金只钉字面，本栏钉执行值；
/// 定金律：f64 位形进出 V 栈，结果逐位对拍）
#[test]
fn d255_fp_value() {
    // f64 位形装载→V 栈→算→GPR 取回→位形对拍
    let fbits = |v: f64| v.to_bits();
    let cases: [(&str, u32, u64, u64, u64); 8] = [
        // (名, fp 三源操作码选择, x_a bits, x_b bits, 期望 bits)——见下分派
        ("fadd 1.5+2.25", 0x1E602800, fbits(1.5), fbits(2.25), fbits(3.75)),
        ("fsub 2.25-1.5", 0x1E603800, fbits(2.25), fbits(1.5), fbits(0.75)),
        ("fmul 1.5*2.25", 0x1E600800, fbits(1.5), fbits(2.25), fbits(3.375)),
        ("fdiv 3.375/1.5", 0x1E601800, fbits(3.375), fbits(1.5), fbits(2.25)),
        ("fadd -1.5+1.5", 0x1E602800, fbits(-1.5), fbits(1.5), fbits(0.0)),
        ("fsub 0-0.5", 0x1E603800, fbits(0.0), fbits(0.5), fbits(-0.5)),
        ("fmul -1.5*-2", 0x1E600800, fbits(-1.5), fbits(-2.0), fbits(3.0)),
        ("fdiv 1/8", 0x1E601800, fbits(1.0), fbits(8.0), fbits(0.125)),
    ];
    for (nm, op, a, b, want) in cases {
        let mut prog: Vec<u32> = Vec::new();
        probe_ld_imm64(&mut prog, R64::X0, a);
        probe_ld_imm64(&mut prog, R64::X1, b);
        prog.push(e::fmov_d_gpr(0, R64::X0)); // d0 = a
        prog.push(e::fmov_d_gpr(1, R64::X1)); // d1 = b
        prog.push(op | (1 << 16) | 2); // d2 = d0 op d1（Rn=0 Rm=1）
        prog.push(e::fmov_gpr_d(R64::X2, 2));
        probe_ld_imm64(&mut prog, R64::X9, want);
        prog.push(e::cmp_reg64(R64::X2, R64::X9));
        let j = prog.len();
        prog.push(0);
        prog.push(e::movz64(R64::X0, 1, 0));
        prog.push(e::movz64(R64::X8, 93, 0));
        prog.push(e::svc(0));
        let ok = prog.len();
        prog.push(e::movz64(R64::X0, 7, 0));
        prog.push(e::movz64(R64::X8, 93, 0));
        prog.push(e::svc(0));
        prog[j] = e::bcond(C64::Eq, (ok as i64 - j as i64) * 4);
        let img = rt_link(&prog, &[], 4096);
        let (_, code) = run_kernel(img, &[], FUEL);
        assert_eq!(code, 7, "FP {nm}");
    }
    // SCVTF：整数 3 → 3.0 位形；fneg：1.5 → -1.5
    let mut prog: Vec<u32> = Vec::new();
    prog.push(e::movz64(R64::X0, 3, 0));
    prog.push(e::scvtf_d(1, R64::X0));
    prog.push(e::fmov_gpr_d(R64::X2, 1));
    probe_ld_imm64(&mut prog, R64::X9, fbits(3.0));
    prog.push(e::cmp_reg64(R64::X2, R64::X9));
    let j1 = prog.len();
    prog.push(0);
    prog.push(e::fmov_d_gpr(2, R64::X2)); // d2 = 3.0
    prog.push(e::fneg_d(3, 2)); // d3 = -3.0
    prog.push(e::fmov_gpr_d(R64::X2, 3));
    probe_ld_imm64(&mut prog, R64::X9, fbits(-3.0));
    prog.push(e::cmp_reg64(R64::X2, R64::X9));
    let j2 = prog.len();
    prog.push(0);
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 93, 0));
    prog.push(e::svc(0));
    let ok = prog.len();
    prog.push(e::movz64(R64::X0, 7, 0));
    prog.push(e::movz64(R64::X8, 93, 0));
    prog.push(e::svc(0));
    prog[j1] = e::bcond(C64::Eq, (j2 as i64 - j1 as i64) * 4);
    prog[j2] = e::bcond(C64::Eq, (ok as i64 - j2 as i64) * 4);
    let img = rt_link(&prog, &[], 4096);
    let (_, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 7, "scvtf/fneg");
    // FCMP：1.5 vs 2.0 → Lt；2.0 vs 1.5 → Gt；NaN vs 1 → 无序（Eq 面真——A64 旗标律）
    let mut prog: Vec<u32> = Vec::new();
    probe_ld_imm64(&mut prog, R64::X0, fbits(1.5));
    probe_ld_imm64(&mut prog, R64::X1, fbits(2.0));
    prog.push(e::fmov_d_gpr(0, R64::X0));
    prog.push(e::fmov_d_gpr(1, R64::X1));
    prog.push(e::fcmp_d(0, 1));
    prog.push(e::cset64(R64::X2, C64::Lt));
    prog.push(e::cmp_imm64(R64::X2, 1));
    let j1 = prog.len();
    prog.push(0);
    prog.push(e::fcmp_d(1, 0));
    prog.push(e::cset64(R64::X2, C64::Lt));
    prog.push(e::cmp_imm64(R64::X2, 0));
    let j2 = prog.len();
    prog.push(0);
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 93, 0));
    prog.push(e::svc(0));
    let ok = prog.len();
    prog.push(e::movz64(R64::X0, 7, 0));
    prog.push(e::movz64(R64::X8, 93, 0));
    prog.push(e::svc(0));
    prog[j1] = e::bcond(C64::Eq, (j2 as i64 - j1 as i64) * 4);
    prog[j2] = e::bcond(C64::Eq, (ok as i64 - j2 as i64) * 4);
    let img = rt_link(&prog, &[], 4096);
    let (_, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 7, "fcmp");
}

/// D255-3b：bg_big_divmod 单件直调（unit fence——100÷7 → q=14 r=2 全值验证；
/// 挂账复通——根因＝借位链 plain sub 后读旗（陈旗标）→ subs64 置旗＋MI 严格对位）
#[test]
fn d255_mag_divmod_unit() {
    let src = "文本：1";
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let mut img = tansnow::native::cgen_a64::compile_sel(&fp).unwrap();
    let main_at = img.main_imgw;
    let big = img.big;
    println!("[offsets] fi={} bd={} diff={}", big.from_i64, big.big_divmod, big.big_divmod - big.from_i64);
    let mut probe: Vec<u32> = Vec::new();
    let bl = |pr: &mut Vec<u32>, tgt: usize| {
        let at = main_at as i64 + pr.len() as i64;
        pr.push(e::bl(((44 + tgt) as i64 - at) * 4));
    };
    probe.push(e::movz64(R64::X0, 100, 0));
    bl(&mut probe, big.from_i64);
    probe.push(e::mov_reg64(R64::X20, R64::X0));
    probe.push(e::movz64(R64::X0, 7, 0));
    bl(&mut probe, big.from_i64);
    probe.push(e::mov_reg64(R64::X21, R64::X0));
    probe.push(e::mov_reg64(R64::X0, R64::X20));
    probe.push(e::mov_reg64(R64::X1, R64::X21));
    bl(&mut probe, big.big_divmod);
    probe.push(e::ldr64(R64::X2, R64::X0, 8));
    probe.push(e::ldr64(R64::X3, R64::X0, 16));
    probe.push(e::ldr64(R64::X4, R64::X1, 8));
    probe.push(e::ldr64(R64::X5, R64::X1, 16));
    probe.push(e::cmp_imm64(R64::X2, 1));
    let j1 = probe.len(); probe.push(0);
    probe.push(e::cmp_imm64(R64::X3, 14));
    let j2 = probe.len(); probe.push(0);
    probe.push(e::cmp_imm64(R64::X4, 1));
    let j3 = probe.len(); probe.push(0);
    probe.push(e::cmp_imm64(R64::X5, 2));
    let j4 = probe.len(); probe.push(0);
    probe.push(e::movz64(R64::X0, 1, 0));
    probe.push(e::movz64(R64::X8, 93, 0));
    probe.push(e::svc(0));
    // 失败出口＝复合值 q.n | q.l0<<8 | r.n<<16 | r.l0<<24（一枪看全四量；
    // 链改正向合取——旧链 j4 Eq 指向本段＝「全对反跳失败」倒置命名，已正）
    let fpos = probe.len();
    probe.push(e::lsl64(R64::X5, R64::X5, 24));
    probe.push(e::lsl64(R64::X4, R64::X4, 16));
    probe.push(e::lsl64(R64::X3, R64::X3, 8));
    probe.push(e::orr_reg64(R64::X5, R64::X5, R64::X4));
    probe.push(e::orr_reg64(R64::X5, R64::X5, R64::X3));
    probe.push(e::orr_reg64(R64::X5, R64::X5, R64::X2));
    probe.push(e::mov_reg64(R64::X0, R64::X5));
    probe.push(e::movz64(R64::X8, 93, 0));
    probe.push(e::svc(0));
    probe[j1] = e::bcond(C64::Ne, (fpos as i64 - j1 as i64) * 4);
    probe[j2] = e::bcond(C64::Ne, (fpos as i64 - j2 as i64) * 4);
    probe[j3] = e::bcond(C64::Ne, (fpos as i64 - j3 as i64) * 4);
    probe[j4] = e::bcond(C64::Ne, (fpos as i64 - j4 as i64) * 4);
    assert!(probe.len() + 8 <= 44 + big.from_i64 - main_at, "探针越用户区");
    for (k, w) in probe.iter().enumerate() {
        let off = (main_at + k) * 4;
        img.bytes[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    let bytes2 = img.bytes.clone();
    let (_, code) = run_kernel(bytes2, &[], FUEL);
    assert_eq!(code, 1, "divmod unit（q=14 r=2 全值验证；败＝复合 dump）");
}

/// D255-3b：BIG 整除 div0 die（除零案——bg_big_divmod 内置哨，文案与 INT 同）
#[test]
fn d255_bigdiv_die() {
    let (out, code) = sel_run("名 a = 9223372036854775808
文本：a // 0");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：除以零
", 2);
    assert_eq!(out, want.as_bytes());
}

/// D255-3b BIG×BIG 整除——两架构逐字对拍十值面（floor 语义＋a<b 路〔md_lt〕
/// ＋2^63 边界＋长数；VM 为值面 oracle——A64 输出逐字对拍）
#[test]
fn d255_sel_bigdiv_vm() {
    let cases = [
        // 2^63 边界
        "名 a = 9223372036854775808
名 b = 4294967296
文本：a // b
文本：a % b",
        // 基本形＋a<b（md_lt 路：q=0 r=a）
        "文本：100 // 7
文本：100 % 7
文本：7 // 100
文本：7 % 100",
        // 负面 floor 四象限
        "文本：-7 // 2
文本：-7 % 2
文本：7 // -2
文本：7 % -2
文本：-7 // -2
文本：-7 % -2",
        // BIG 长数＋零
        "名 a = 123456789012345678901234567890
文本：a // 3
文本：a % 3
文本：0 // 5
文本：0 % 5
文本：a // 1000000000000000000000",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "
";
            format!("{}{}", out.join("
"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D255-4 缺省参数块——两架构逐字对拍值面（Q031 基本形＋覆盖／D101 前参可见
/// ＋定义域回落／D182 后参不可见／缺省块含调用〔emit_ins_a64 重发射＝Call 走
/// 全臂〕／三参缺省链边界〔下一缺省入口断块〕）＋缺参 die 双面
#[test]
fn d255_sel_default_vm() {
    // —— 值面（VM 为 oracle——两架构 stdout 逐字）——
    let cases = [
        // Q031：基本形＋覆盖
        "函数 问候(名字, 前缀 = 【你好】) {
  文本：前缀 + 名字
}
问候(【王先生】, 【尊敬的】)
问候(【李同学】)",
        // D101：前参可见（b = a + 1）；调用方同名局部不可见
        "函数 f(a, b = a + 1) {
  结果 b
}
文本：f(1)
函数 调() {
  名 a = 41
  结果 f(1)
}
文本：调()",
        // Q037/D182：后参不可见——回落定义域（顶层 b=99）；无缺省链
        "名 b = 99
函数 f(a = b, b = 2) {
  结果 a
}
文本：f()",
        // 缺省块含调用（Call 在重发射区内——r9/x10 跨调用纪律面）
        "函数 借() {
  结果 7
}
函数 g(a, b = 借() + 1) {
  结果 b
}
文本：g(1)
文本：g(1, 50)",
        // 缺省块含模板槽（BuildStr 在重发射区内）＋全局回落
        "名 x = 5
函数 h(a, b = 【缺{x}】) {
  结果 b
}
文本：h(1)",
        // 三参缺省链：中缺省＋尾缺省边界（default_ips[1]/[2] 相邻断块）
        "函数 t(a, b = 2, c = 3) {
  结果 a * 100 + b * 10 + c
}
文本：t(1)
文本：t(1, 5)
文本：t(1, 5, 9)",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "
";
            format!("{}{}", out.join("
"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
    // —— die 面（A64 最小 die 形＝文案+换行——尝试-接住面挂账，未捕获终止形代）——
    // D182 第二案：g(a = c, c = 2) 定义域无 c → 未定义的变量：c（不取空不静默）
    let (out, code) = sel_run("函数 g(a = c, c = 2) {
  结果 a
}
文本：g()");
    assert_eq!(code, 127, "D182 终止面出口码");
    let want = with_trace(
        die_expect_at(
            "原生运行时：未定义的变量：c
",
            4,
        ),
        &[("g", 4), ("主", 4)],
    );
    assert_eq!(out, want.as_bytes(), "D182 定义域无 c 终止面");
    // 无缺省缺参 die 仍通（带名——调用面旧律保持）
    let (out, code) = sel_run("函数 需二(a, b) {
  结果 a + b
}
文本：需二(1)");
    assert_eq!(code, 127);
    let want = with_trace(
        die_expect_at(
            "原生运行时：缺少参数：b
",
            4,
        ),
        &[("需二", 4), ("主", 4)],
    );
    assert_eq!(out, want.as_bytes(), "缺参 die 文案");
    // （D101 定义域链嵌套函数形＝cell 帧面〔D255-5 挂账〕——复通后补嵌套案；
    //   调用方局部不可见已由值面 调() 案覆盖：f(1)=2 非 41+1）
}

/// D255-5 闭包捕获集——两架构逐字对拍（cell 帧全链：Q041 计数器〔可写捕获
/// ＋独立帧〕／Q042 循环闭包〔每轮新 cell——D032〕／Q043 里应外合〔三层读写
/// 链〕／Q044 遮蔽捕获〔内层 g＝1 非 100〕／同 cell 双闭包〔D206 捕获集帧
/// 生命周期律——对[0] 加、对[1] 读共享〕／D255-4 补案：嵌套函数定义域链）
#[test]
fn d255_sel_closure_vm() {
    let cases = [
        // Q041：两个计数器互不干扰
        "函数 造计数器() {
  名 n = 0
  结果 函数() {
    n += 1
    结果 n
  }
}
名 甲 = 造计数器()
名 乙 = 造计数器()
文本：甲()
文本：甲()
文本：乙()
文本：乙()",
        // Q042：循环变量每轮新绑定（D032——cell 帧换新 cell）
        "名 收集 = []
循环 i 从 1 到 3 {
  名 f = 函数() {
    结果 i
  }
  追加(收集, f)
}
循环 f 于 收集 {
  文本：f()
}",
        // Q043：三层嵌套读写捕获
        "函数 外() {
  名 a = 10
  函数 中() {
    名 b = 10
    函数 内() {
      a += 1
      结果 a + b
    }
    结果 内()
  }
  结果 中()
}
文本：外()",
        // Q044：函数内 g 遮蔽全局——捕获读内层
        "名 g = 100
函数 里() {
  名 g = 1
  函数 拿() {
    结果 g
  }
  结果 拿()
}
文本：里()
文本：g",
        // 同 cell 双闭包（D206 捕获集律——加/读共享一 cell）
        "函数 造对() {
  名 n = 0
  函数 加() {
    n += 10
    结果 n
  }
  函数 读() {
    结果 n
  }
  结果 [加, 读]
}
名 对 = 造对()
文本：对[0]()
文本：对[1]()",
        // D255-4 补案：嵌套函数定义域链（缺省式 z 回落定义域＝内层 z=2）
        "名 z = 1
函数 内() {
  名 z = 2
  函数 gg(x = z) {
    结果 x
  }
  文本：gg()
}
内()",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "
";
            format!("{}{}", out.join("
"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// 外审修复批：透传 upvalue（子函数捕获经本帧转交，本帧无 LoadUpval 指令）——
/// 槽数须按捕获链（nups_by_pid）定帧而非 count_ups 指令条数。三层透传闭包 VM↔A64 逐字对拍。
#[test]
fn d255_sel_passthrough_upvalue() {
    let cases = [
        "函数 外(a) {
  函数 中() {
    函数 内() {
      结果 a
    }
    结果 内()
  }
  结果 中()
}
文本：外(7)",
        "函数 外(a, b) {
  函数 中(x) {
    函数 内() {
      结果 a + b + x
    }
    结果 内()
  }
  结果 中(100)
}
文本：外(3, 4)
文本：外(10, 20)",
        "函数 外(a, b, c, d, e, f, g, h) {
  函数 中() {
    结果 (函数() {
      结果 a * 10000000 + b * 1000000 + c * 100000 + d * 10000 + e * 1000 + f * 100 + g * 10 + h
    })()
  }
  结果 中()
}
文本：外(1, 2, 3, 4, 5, 6, 7, 8)",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "
";
            format!("{}{}", out.join("
"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 透传 upvalue stdout 逐字对拍");
    }
}

/// 外审修复批／之十八：循环起止非整数护栏三端同判——VM/树（RangeChk）与
/// A64 选择器 RangeChk 同判拒浮点界（「循环的起止必须是整数」）；LoopStep 浮点
/// 比较臂虽在 RangeChk 后被挡（不可达），仍改与 x86 精确混合臂同构。
#[test]
fn a64_loop_float_limit_rejected() {
    let cases = [
        "循环 i 从 1 到 3.5 {\n  文本：i\n}\n",
        "循环 i 从 1.5 到 3 {\n  文本：i\n}\n",
    ];
    for src in cases {
        let fp = fp_of(src);
        let mut vm_out = vec![];
        let err = tansnow::vm::run(&fp, &mut vm_out)
            .expect_err("VM 应拒浮点循环界")
            .to_string();
        assert!(err.contains("循环的起止必须是整数"), "VM 诊断：{err}");
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
        let (out, code) = run_kernel(img, &[], 3_000_000);
        assert_eq!(code, 127, "A64 浮点界应 die 127（out={:?}）", String::from_utf8_lossy(&out));
        let txt = String::from_utf8_lossy(&out);
        assert!(txt.contains("循环的起止必须是整数"), "A64 诊断：{txt}");
    }
}

/// D255-2 BIG 字面量：bg_big_from_dec 往返（多位数字面量→bg_big_to_str 印全值
/// ——两架构逐字对拍；MIN 字面量经 BIG 负化面）
#[test]
fn d255_sel_bigger_vm() {
    let cases = [
        "文本：123456789012345678901234567890",
        "文本：999999999999999999999999999999999999999999999999999999999999999999999999",
        "文本：-9223372036854775808",
        "名 a = 123456789012345678901234567890
名 b = a * 2
文本：b
文本：a < b",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "
";
            format!("{}{}", out.join("
"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D255：A64 BIG÷1-limb 魔数除法值闸——原为无断言调试等待圈（恒绿，外审记债）；
/// 现钉精确商 123456789012345678901234567890 // 999999999 并 VM↔emu 逐字对拍。
#[test]
fn d255_probe_divmod() {
    let src = "名 a = 123456789012345678901234567890\n名 b = 999999999\n文本：a // b";
    let fp = fp_of(src);
    let mut vm_out = vec![];
    tansnow::vm::run(&fp, &mut vm_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let (emu_out, code) = sel_run(src);
    assert_eq!(code, 0, "BIG 魔数除法出口码");
    assert_eq!(
        String::from_utf8_lossy(&emu_out),
        "123456789135802468037\n",
        "A64 BIG÷1-limb 商"
    );
    assert_eq!(
        emu_out,
        format!("{}\n", vm_out.join("\n")).into_bytes(),
        "VM↔emu 逐字"
    );
}

/// D259 后续：INT 左操作数 × BIG 右操作数的整除/取余——a 升格调用会踩 x10，
/// 曾使 b 的 tag 判别失效、BIG 对象指针被当整数二次升格（qemu 活体：INT % BIG
/// 得垃圾除数）。此围栏同时钉 1-limb 被除数阈值上下界（2^24／2^25）与 0 商面。
#[test]
fn d259_int_big_divmod() {
    let cases = [
        "名 a = 123
文本：a % 18446744073709551616
文本：a // 18446744073709551616",
        "名 a = 16777216
文本：a % 18446744073709551616",
        "名 a = 33554432
文本：a % 18446744073709551616",
        "名 a = 48828125
文本：a % 18446744073709551616",
        "名 a = 9223372036854775807
文本：a % 18446744073709551616",
        "名 a = 9223372036854775807
文本：a // 18446744073709551616",
        "名 b = 0 - 33554432
文本：b % 18446744073709551616 == 18446744073675997184
文本：b // 18446744073709551616",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            format!("{}\n", out.join("\n")).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} INT×BIG 两架构 stdout 逐字对拍");
    }
}

/// D259-3/D259-6：A64 `转字` FLT——整值与基本小数（rt_builtin 路由运行时
/// 模板臂；D259-3 整值臂已由 D259-6 u384 全量机取代——1.5 自此可转）。
#[test]
fn d2593_tostr_flt_integral() {
    for (src, want) in [
        ("文本：转字(2.0)", "2\n"),
        ("文本：转字(-2.0)", "-2\n"),
        ("文本：转字(0.0)", "0\n"),
        ("文本：转字(1.5)", "1.5\n"),
    ] {
        let (out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        assert_eq!(out, want.as_bytes(), "{src} A64 整值 FLT 转字");
    }
}

/// D259-6：转字 FLT 全量臂——u384 最短往返机 vs VM 逐字（语料：
/// 整值 ≥1e15 补零形〔D259-3 fcvtzs 臂的全精度分歧面清偿〕／常规小数／
/// 指数形／精界 1e-27（k=142 窗界内）/2^52/2^53/2^60）
#[test]
fn d2596_flt_tostr_full() {
    let src = "文本：转字(2.0)\n\
文本：转字(-2.0)\n\
文本：转字(0.0)\n\
文本：转字(1.5)\n\
文本：转字(4.3)\n\
文本：转字(0.1)\n\
文本：转字(0.5)\n\
文本：转字(1.05)\n\
文本：转字(1000.5)\n\
文本：转字(1.5e2)\n\
文本：转字(3.14159)\n\
文本：转字(1e15)\n\
文本：转字(1e16)\n\
文本：转字(4503599627370496.0)\n\
文本：转字(9007199254740992.0)\n\
文本：转字(1152921504606846976.0)\n\
文本：转字(1e-20)\n\
文本：转字(1e-27)\n\
文本：转字(-7.0)\n\
文本：转字(123456789.25)\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "VM↔emu 逐字（转字 FLT 全量）\nEMU={:?}",
        String::from_utf8_lossy(&out)
    );
}

/// D304：转字 FLT 窗外（u384 界外——值 ≲1e-28 含全部次正规、整值 ≳2^180）
/// 接选择器 bg_flt_to_buf 的 BigObj 通道后全域可用；VM↔A64 逐字。
#[test]
fn d304_flt_tostr_extreme_ok() {
    let src = "文本：转字(1e-28)\n\
文本：转字(5e-324)\n\
文本：转字(1e300)\n\
文本：转字(1.7976931348623157e308)\n";
    let fp = fp_of(src);
    let mut want = vec![];
    tansnow::vm::run(&fp, &mut want).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", want.join("\n")).into_bytes();
    let (out, code) = sel_run(src);
    assert_eq!(code, 0, "D304 转字窗外出口码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "D304 A64 转字窗外 != VM");
}

/// D260-1：转字 BIG 全量——rt_big_to_str（短除 10^9 收组＋itob 拼装）与 VM 逐字
/// （零快速路／组界 2^63／30 位三组／2^128-1／负号位）
#[test]
fn d2601_tostr_big() {
    let src = "文本：转字(0)\n\
文本：转字(1)\n\
文本：转字(-1)\n\
文本：转字(9223372036854775807)\n\
文本：转字(9223372036854775808)\n\
文本：转字(-9223372036854775809)\n\
文本：转字(18446744073709551615)\n\
文本：转字(10000000000000000000)\n\
文本：转字(123456789012345678901234567890)\n\
文本：转字(-987654321098765432109876543210)\n\
文本：转字(340282366920938463463374607431768211455)\n\
文本：转字(-340282366920938463463374607431768211455)\n\
文本：转字(999999999)\n\
文本：转字(1000000000)\n\
文本：转字(999999999999999999)\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "VM↔emu 逐字（转字 BIG 全量）
EMU={:?}",
        String::from_utf8_lossy(&out)
    );
}

/// D255 幕三·丙：调用面——函数定义（Closure 零捕获）/多参/递归/内建值调用
/// ——两架构 stdout 逐字对拍（帧链＝机器栈，D206 帧栈全帧遮蔽律）
#[test]
fn d255_sel_call_vm() {
    let cases = [
        // 多参＋递归（阶乘）——Call 帧链×5 深度
        "名 plus = 函数(x, y) {
  结果 x + y
}
名 fact = 函数(n) {
  如果 n <= 1 {
    结果 1
  }
  结果 n * fact(n - 1)
}
文本：plus(2, 3)
文本：fact(5)",
        // 内建值调用（LoadBuiltin→TAG_BUILTIN→bg_call builtin 臂）
        "名 s = 0
循环 i 从 1 到 3 {
  s = s + 长度(【甲乙丙】)
}
文本：s",
        // 局部量遮蔽（函数内 x 遮全局 x——帧遮蔽律 D206 面）
        "名 x = 100
名 f = 函数(x) {
  结果 x * 2
}
文本：f(5)
文本：x",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "\n";
            format!("{}{}", out.join("\n"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D255：调用面 die 三案（缺参/参数过多/函数外结果——A64 最小 die 形）
#[test]
fn d255_sel_call_die() {
    // 缺少参数（序言裁决——名编译期拼装）
    let (out, code) = sel_run("名 f = 函数(x, y) {
  结果 x + y
}
文本：f(1)");
    assert_eq!(code, 127);
    let want = with_trace(die_expect_at("原生运行时：缺少参数：y\n", 4), &[("匿名", 4), ("主", 4)]);
    assert_eq!(out, want.as_bytes());
    // 参数过多（bg_call 守卫——INFO toomany 文案）
    let (out, code) = sel_run("名 f = 函数(x) {
  结果 x
}
文本：f(1, 2)");
    assert_eq!(code, 127);
    let want = with_trace(die_expect_at("原生运行时：参数过多（需要 1 个）\n", 4), &[("匿名", 4), ("主", 4)]);
    assert_eq!(out, want.as_bytes());
    // 函数外结果（main 帧 Ret——三后端同形审计对齐）
    let (out, code) = sel_run("结果 5");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：结果 不在函数内\n", 1);
    assert_eq!(out, want.as_bytes());
    // 非可调用（die_typ 动态对名——得到 数）
    let (out, code) = sel_run("名 a = 3
文本：a(1)");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：只能调用函数，得到 数\n", 2);
    assert_eq!(out, want.as_bytes());
}

/// D255 幕三·丁：容器面——数组字面量/下标读写/于迭代/字典——两架构逐字对拍
#[test]
fn d255_sel_cont_vm() {
    let cases = [
        // 数组字面量＋下标读写
        "名 a = [10, 20, 30]
a[1] = 99
文本：a[0] + a[1]",
        // 于迭代（IterNew/IterNext/LoopBindVar）
        "名 t = 0
循环 v 于 [5, 6, 7] {
  t = t + v
}
文本：t",
        // 字典（键须文字）＋下标读
        "名 d = {【甲】: 7, 【乙】: 8}
文本：d[【甲】] + d[【乙】]",
        // 容器作实参（跨调用引用语义——rt 臂可变面）
        "名 总 = 函数(arr) {
  名 s = 0
  循环 v 于 arr {
    s = s + v
  }
  结果 s
}
文本：总([1, 2, 3, 4])",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            let nl = "\n";
            format!("{}{}", out.join("\n"), nl).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D255：容器 die 两案（数组下标越界/字典键缺失——A64 最小 die 形＋动态值文案）
#[test]
fn d255_sel_cont_die() {
    // 数组下标越界（rt_die_ix——「数组下标越界：{i}（长度 {len}）」）
    let (out, code) = sel_run("名 a = [1, 2]
文本：a[5]");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：数组下标越界：5（长度 2）\n", 2);
    assert_eq!(out, want.as_bytes());
    // 字典键缺失（diedkey——键文案动态）
    let (out, code) = sel_run("名 d = {【甲】: 1}
文本：d[【乙】]");
    assert_eq!(code, 127);
    let want = die_expect_sel("原生运行时：字典没有键：乙\n", 2);
    assert_eq!(out, want.as_bytes());
}

/// **D316**：A64 调用栈块——嵌套命名函数：die 帧＋调用方＋主，逐字同 D208。
#[test]
fn d316_a64_call_stack() {
    let src = "函数 内(n) {
  结果 1 / n
}
函数 外() {
  结果 内(0)
}
文本：外()";
    let (out, code) = sel_run(src);
    assert_eq!(code, 127);
    let want = with_trace(
        die_expect_at("原生运行时：除以零
", 2),
        &[("内", 2), ("外", 5), ("主", 7)],
    );
    assert_eq!(out, want.as_bytes(), "D316 调用栈块逐字");
}

/// 溢出→BIG 升格两架构对拍（幕二通用路——幕一 die 127 面随 rt_big 接管退役；
/// 旗舰案＝i64::MAX＋1 越界印 BIG。浮点常量仍编译期拒）
#[test]
fn d254_sel_overflow_die() {
    // Add 溢出（旗舰案）＋Mul 溢出（高半积非符号复制）：VM 与选择器同印 BIG 值
    for src in ["文本：9223372036854775807 + 1", "文本：3037000500 * 3037000500"] {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let want = format!("{}\n", out.join("\n")).into_bytes();
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
    // 浮点形·一：常量位形直存＋比较观察（BOOL 打印面——文本下标面外）
    // 1.5 + 1 = 2.5 ≥ 2.5 真；1.5 < 1 假；Div 真除 7/2=3.5 ∈ [3.4, 3.6]
    let src = "文本：1.5 + 1 >= 2.5
文本：1.5 < 1
文本：7 / 2 > 3.4
文本：7 / 2 < 3.6";
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let mut out = vec![];
    tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
    let (emu_out, code) = sel_run(src);
    assert_eq!(code, 0, "浮点比较出口码");
    let want = format!("{}
", out.join("
")).into_bytes();
    assert_eq!(emu_out, want, "浮点比较两架构逐字对拍");
    // FLT 结果溢出哨：1e308 * 10 = inf → die MSG_FLTOVF
    let (out, code) = sel_run("文本：1e308 * 10 >= 0");
    assert_eq!(code, 127, "浮点溢出哨出口码");
    let want = die_expect_sel("原生运行时：浮点结果溢出
", 1);
    assert_eq!(out, want.as_bytes());
}

/// 白名单外 Ins 编译期显式拒译（x86 M3 同律——绝不静默错译）
#[test]
fn d254_sel_reject_subset() {
    // 幕三·丁白名单外（当/循环/串/真除已入——BIG 字面量除案）；
    // 尝试-接住已随 D257-2b 转正（语义面随 d257_2b_try_* 围栏）——不再拒译
    let lexed = tansnow::lexer::lex("尝试 {
  文本：1
} 接住 (e) {
  文本：e
}").unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    compile_a64(&fp).expect("尝试-接住已转正（D257-2b）——不应拒译");
    // BIG 整除：编译面已通（D255-3 实装进行中）——运行期挂账 die（d255_bigdiv_die 验）
    let lexed = tansnow::lexer::lex("名 a = 123456789012345678901234567890
文本：a // 999999999").unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    compile_a64(&fp).expect("BIG 整除编译面应通过（运行期 die 挂账）");
}

/// D255-1b：新形值级围栏（adcs/orr/madd/tbz/tbnz/and——keystone 金＋emu 实证）
#[test]
#[allow(clippy::vec_init_then_push)] // 程序字流逐条 push——向量预分配无意义
fn d255_flt_forms_value() {
    use tansnow::native::encode_a64::{self as e, R64};
    let mut p: Vec<u32> = Vec::new();
    // x9 = 2^64−1（movz 全清零＋movk）
    p.push(e::movz64(R64::X9, 0xFFFF, 0));
    p.push(e::movk64(R64::X9, 0xFFFF, 1));
    p.push(e::movk64(R64::X9, 0xFFFF, 2));
    p.push(e::movk64(R64::X9, 0xFFFF, 3));
    // adds64 x11, x9, x9 → C=1（u64 溢出）、x11 = 2^64−2
    p.push(e::adds64(R64::X11, R64::X9, R64::X9));
    p.push(e::movz64(R64::X10, 5, 0));
    // adcs64 x12, x10, xzr → x12 = 5+0+CF = 6
    p.push(e::adcs64(R64::X12, R64::X10, R64::Zr));
    // orr x13, x12, (1<<32) → 0x1_0000_0006
    p.push(e::movz64(R64::X15, 1, 2));
    p.push(e::orr_reg64(R64::X13, R64::X12, R64::X15));
    // madd x14, x10, x10, x12 → 6+25 = 31
    p.push(e::madd64(R64::X14, R64::X10, R64::X10, R64::X12));
    // tbz x14,#0（奇→不跳；误跳→FAIL@27：off=(27-10)*4=68）
    p.push(e::tbz64(R64::X14, 0, 68));
    // tbnz x14,#4（bit4=1→跳 LIVE@15：off=(15-11)*4=16；误不跳→落死路 exit 1）
    p.push(e::tbnz64(R64::X14, 4, 16));
    // 死路（tbnz 误不跳／tbz 误跳落此——tbz 目标即此块尾 svc）
    p.push(e::movz64(R64::X0, 1, 0));
    p.push(e::movz64(R64::X8, 93, 0));
    p.push(e::svc(0));
    // LIVE@15：and x16, x9, x10 → 5
    p.push(e::and_reg64(R64::X16, R64::X9, R64::X10));
    p.push(e::cmp_imm64(R64::X16, 5));
    // b.ne FAIL@27：off=(27-17)*4=40
    p.push(e::bcond(tansnow::native::encode_a64::C64::Ne, 40));
    p.push(e::cmp_imm64(R64::X12, 6)); // adcs 面
    // b.ne FAIL@27：off=(27-19)*4=32
    p.push(e::bcond(tansnow::native::encode_a64::C64::Ne, 32));
    // orr 面：x13 == 0x100000006
    p.push(e::movz64(R64::X17, 6, 0));
    p.push(e::movk64(R64::X17, 1, 2));
    p.push(e::sub_reg64(R64::X18, R64::X13, R64::X17));
    // cbnz x18 → FAIL@27：off=(27-23)*4=16
    p.push(e::cbnz64(R64::X18, 16));
    p.push(e::movz64(R64::X0, 7, 0));
    p.push(e::movz64(R64::X8, 93, 0));
    p.push(e::svc(0)); // exit 7 @26
    // FAIL@27
    p.push(e::movz64(R64::X0, 1, 0));
    p.push(e::movz64(R64::X8, 93, 0));
    p.push(e::svc(0)); // exit 1
    let img = rt_link(&p, &[], 4096);
    let (_, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 7, "新形值面（adcs/orr/madd/tbz/tbnz/and）");
}

/// D255-1b 浮点打印——printval FLT 多案两架构逐字对拍（特殊值/整值快路径/
/// u384 通路三摆位/BigObj 通道两路/负数）
#[test]
fn d255_flt_print_vm() {
    let cases = [
        "文本：3.14",
        "文本：0.1",
        "文本：1.5",
        "文本：2.5",
        "文本：123.0", // k==0 整值快路径
        "文本：123.456",
        "文本：-2.5",
        "文本：-0.125", // 前导零摆位
        "文本：0.0",
        "文本：1e300",  // BigObj 大端（k>142）
        "文本：1e-300", // BigObj 小端（|k|>127）
        "文本：0.5 * 0.5", // FLT 算术→打印链
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let want = format!("{}\n", out.join("\n")).into_bytes();
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 出口码");
        assert_eq!(emu_out, want, "{src} 浮点打印两架构逐字对拍");
    }
    // 拼串面（bg_val_to_str FLT 臂）
    let src = "文本：【值={2.75}！】";
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let mut out = vec![];
    tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", out.join("\n")).into_bytes();
    let (emu_out, code) = sel_run(src);
    assert_eq!(code, 0, "拼串出口码");
    assert_eq!(emu_out, want, "拼串 FLT 两架构逐字对拍");
}


// ==================== D255-7 幕四·乙：选流镜像对拍＋实跑（--a64 首真跑） ====================

/// --a64 选流镜像（VM 路线跨平台——bootstrap_a64_rt_mirror 同法）：
/// ①宿主 --dump 产 dump（与 Rust bytecode::compile 同源前端）
/// ②VM 跑 自举/cgen.tsnow --a64 产形（tsnow 选流全流程首真跑）
/// ③与 Rust compile_sel 黄金逐字节对拍（D250/D252 镜像同律）
/// ④模拟器实跑 vs VM stdout 逐字＋出口码（fixture 只用 A64 41 op 集——
///   Pow/try/错： 族 x86-only 拒译两侧同律）。
#[test]
fn d257_sel_mirror_parity() {
    let cases = [
        // ①全域冒烟：算术/BIG 字面量/FLT/计数环/闭包计数器/数组/迭代
        "文本：6 + 7
文本：6 * 7
文本：12345678901234567890 + 1
文本：2.5 * 4
循环 i 从 1 到 3 {
  文本：i
}
函数 造计数器() {
  名 n = 0
  结果 函数() {
    n += 1
    结果 n
  }
}
名 甲 = 造计数器()
文本：甲()
文本：甲()
名 收集 = []
循环 k 从 1 到 3 {
  追加(收集, k * k)
}
循环 v 于 收集 {
  文本：v
}",
        // ②边界与降格族：MIN 减/乘升格、Neg(MIN) 特案、IntDiv/Mod floor 负域、
        // BIG÷/％（bg_big_divmod INT 归一）、STR 比较族（STREQ）、嵌套闭包捕获
        "名 a = -9223372036854775807 - 1
文本：a - 1
文本：a * 2
文本：0 - a
文本：a // 3
文本：a % 3
名 大 = 12345678901234567890
文本：大 // 7
文本：大 % 7
名 s = 【昙雪】
如果 s == 【昙雪】 {
  文本：1
}
如果 s != 【雪】 {
  文本：2
}
函数 外层() {
  名 v = 100
  函数 内层() {
    v += 5
    结果 v
  }
  结果 内层
}
名 计 = 外层()
文本：计()
文本：计()",
        // ③D256 补案：平铺帧的 scr 槽族（a64scr槽 平铺分支）——BuildStr 多段
        // 插值＝帧【1】nlocals 路径（D255-7 双案只覆 Reg 打印，未覆 BuildStr 插值；
        // D256 首跑当场擒获 a64scr槽 借名 a64发函数 局部 `帧` 的运行期未定义）。
        "名 名字 = 【世界】
文本：【你好，{名字}！】
名 前缀 = 【答】
名 后 = 【案】
文本：前缀 + 后",
        // ⑤D259-1：INT 左×BIG 右——a 升格经 bump 踩 x10 的活体；2^24 快路
        //   （假除数更大，碰巧对）与 2^25 真除（错值）两界同钉。
        "名 a = 33554432
文本：a % 18446744073709551616
文本：a // 18446744073709551616",
        // ⑥D306：混合算术慢路——BIG×FLT 升格（+ − × /）与 FLT 域整除取余
        //   （// 取 bg_flt_floor、% 走 bg_fmod）；链侧 a64f64槽/bg_flt_floor/bg_fmod
        //   逐字节对拍（任一端漏改即漂移红）。
        "名 a = 100000000000000000000
名 b = 18446744073709551617
文本：a + 1.5
文本：1.5 + a
文本：a - 2.5
文本：2.5 - a
文本：a * 1.5
文本：1.5 * a
文本：a / 1.5
文本：1.5 / a
文本：a / b
文本：b / a
文本：a // 1.5
文本：1.5 // a
文本：a % 1.5
文本：1.5 % a
文本：7.5 // -2.0
文本：-7.5 % 2.0
文本：1.5 // 2.5
文本：a % 1e20
文本：1e20 // a
文本：1e300 % 1e-300",
        // ⑦D393–D395：数值语义精确化的新例程接线——负指数乘方（Float/INT 底、BIG 指数
        //   经 pw_expbig、^= 复合）、浮点 //（bg_floordiv→bg_fmod_raw＋bg_flt_floor）、
        //   整数真除（INT×INT 快路｜bg_div_exact 慢路：BIG×INT/INT×BIG）——选择器库
        //   新增例程与调用点两侧逐字节对拍（任一端漏改即漂移红）＋模拟器实跑对 VM。
        "名 b = 2.0
b ^= -3
名 t = 2 ^ 63
文本：2.0 ^ -1074 == 5e-324
文本：2 ^ -3 == 0.125
文本：b == 0.125
文本：2.0 ^ (0 - t) == 0
文本：-2.0 ^ -1073 == -1e-323
文本：1.0 // 0.1 == 9
文本：-7.5 // 2.0 == -4
文本：4.2 // 0.1 == 41
文本：-1.5 // 2.5 == -1
文本：9007199254740993 / 3 == 3002399751580331
文本：7 / 3 == 2.3333333333333335
名 a = 2 ^ 70
名 c = 18446744073709551617
文本：a / c == 64
文本：c / a == 0.015625
文本：3 / a == 2.541098841762901e-21
文本：a / 3 == 3.935305402391371e20
文本：(0 - a) / 7 == -1.6865594581677303e20
文本：9007199254740993 / 3.0 == 3002399751580330.5",
    ];
    for (ci, src) in cases.iter().enumerate() {
        run_mirror_case(&format!("sel_c{}", ci), src);
    }
    // 第 ⑦ 案 VM 侧应全真（对拍面字面量＝CPython 精确值——防「两端同错仍逐字一致」）
    {
        let last = cases.last().unwrap();
        let lexed = tansnow::lexer::lex(last).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        assert!(out.iter().all(|l| l == "true"), "第 ⑦ 案 VM 应全真：{out:?}");
    }
    // ④D257-1 大帧案：巨型数组字面量（3,000 元素——慢路径全开：IP0 两段访存＋两段 ADD
    //   槽址＋两段 sub 序言）——tsnow a64槽读/槽写/槽址/减栈 四辅助 vs Rust Sel 四辅助
    //   逐字节；模拟器实跑同案。prove-red：任一端漏改即漂移红。
    run_mirror_case("sel_big", &big_frame_src(3_000));
}

/// 单案镜像对拍：宿主 dump → VM cgen.tsnow --a64 产形 vs Rust compile_sel
/// 黄金逐字节＋模拟器实跑 vs VM stdout 逐字。
fn run_mirror_case(tag: &str, src: &str) {
    // 固定件名 映像件1..9 落 cwd——每个 tag 独立工作目录，避免并行测试互踩
    // （D336 全量复跑实证：与 d336_cgen_to_num_parity 并行时固定件被抢删）。
    let repo = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let work_dir = repo.join("build/a64probe").join(tag);
    std::fs::create_dir_all(&work_dir).unwrap();
    let prog_path = work_dir.join(format!("{}_prog.tsnow", tag));
    std::fs::write(&prog_path, src).unwrap();
    // ①dump（宿主前端 → stdout 捕获落盘）
    let dump_out = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .arg("--dump")
        .arg(&prog_path)
        .output()
        .expect("宿主 dump");
    assert_eq!(
        dump_out.status.code(),
        Some(0),
        "dump 退出码（stderr: {}）",
        String::from_utf8_lossy(&dump_out.stderr)
    );
    let dump_path = work_dir.join(format!("{}_dump.txt", tag));
    std::fs::write(&dump_path, &dump_out.stdout).unwrap();
    // ②VM 跑 cgen.tsnow --a64（tsnow 选流全流程——首真跑）
    //   D257-3a-2d：写面并入九件式（固定件名 映像件1..9 落 cwd——与 --映像 同实现）；
    //   输出路径仅作模式选择。拼装序＝构建.sh build_image_a64 同式。
    let out_path = work_dir.join(format!("{}_out.elf", tag));
    let cgen_src_path = repo.join("自举/cgen.tsnow");
    let vm = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
        .current_dir(&work_dir)
        .arg(&cgen_src_path)
        .arg("--a64")
        .arg(&dump_path)
        .arg(&out_path)
        .output()
        .expect("VM 跑 cgen");
    assert_eq!(
        vm.status.code(),
        Some(0),
        "--a64 退出码（stderr: {}）",
        String::from_utf8_lossy(&vm.stderr)
    );
    let mut assembled = std::fs::read(work_dir.join("映像件1")).expect("--a64 产 映像件1");
    std::fs::remove_file(work_dir.join("映像件1")).unwrap();
    for k in 2..=9 {
        assembled.extend(
            std::fs::read(work_dir.join(format!("映像件{k}")))
                .unwrap_or_else(|e| panic!("--a64 产 映像件{k}：{e}")),
        );
        std::fs::remove_file(work_dir.join(format!("映像件{k}"))).unwrap();
    }
    std::fs::write(&out_path, &assembled).unwrap();
    let got = assembled;
    // ③Rust 黄金（同源前端 → compile_sel_with_heap——帽自 cgen.tsnow 动态读，
    // 单一事实源：链建造者帽变更时对拍永不漂；D278 帽分档后读 堆缺省 用户档）
    let cgen_src = std::fs::read_to_string(&cgen_src_path).unwrap();
    let heap = cgen_src
        .lines()
        .find_map(|l| l.strip_prefix("名 堆缺省 = "))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok())
        .expect("cgen.tsnow 堆缺省 常量在册");
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let golden = tansnow::native::cgen_a64::compile_sel_with_heap(&fp, heap).unwrap().bytes;
    if got.len() != golden.len() || got != golden {
        // 漂移现场留档（build/ 已 gitignore）——长度不等也先落盘再断言
        std::fs::write(format!("build/a64probe/{}_got.elf", tag), &got).unwrap();
        std::fs::write(format!("build/a64probe/{}_golden.elf", tag), &golden).unwrap();
    }
    assert_eq!(got.len(), golden.len(), "产形长度");
    if got != golden {
        // 漂移现场留档（build/ 已 gitignore）——按 4 字节字对齐人工比对
        std::fs::write(format!("build/a64probe/{}_got.elf", tag), &got).unwrap();
        std::fs::write(format!("build/a64probe/{}_golden.elf", tag), &golden).unwrap();
        let mut diff = 0;
        while diff < got.len() && got[diff] == golden[diff] {
            diff += 1;
        }
        panic!(
            "选流镜像漂移 @{}: got={:02x?} want={:02x?}（前后文 got={:02x?} want={:02x?}）",
            diff,
            got[diff],
            golden[diff],
            &got[diff.saturating_sub(8)..(diff + 8).min(got.len())],
            &golden[diff.saturating_sub(8)..(diff + 8).min(golden.len())],
        );
    }
    // ④实跑：模拟器 vs VM stdout 逐字
    let mut out = vec![];
    tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", out.join("\n")).into_bytes();
    let (emu_out, code) = run_kernel(got, &[], 200_000_000);
    assert_eq!(code, 0, "选择器实跑出口码");
    assert_eq!(emu_out, want, "两架构 stdout 逐字对拍");
}

// ==================== D257-1 大帧慢路径——选择器 vs VM＋结构字＋值级 ====================

/// 合成大帧源（词法器形——巨型数组字面量：BuildArr 连续槽 ⇒ 高号寄存器越 32,760 偏移）：
/// 读高槽（下标 N−1／0）、循环累加（槽址构建）、函数调用（Call 三址）与 PrintTop。
fn big_frame_src(n: usize) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(n * 6 + 256);
    s.push_str("函数 加一(x) { 结果 x + 1 }\n名 表 = [");
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{}", i % 97);
    }
    s.push_str("]\n");
    let _ = write!(s, "名 s = 0\n循环 i 从 0 到 {} {{ s += 表【i】 }}\n", n - 1);
    let _ = write!(s, "文本：表【{}】\n文本：s\n文本：加一(表【0】)\n", n - 1);
    // FuseBin 全类面（D257-1 排障配套）：Local 平铺累加（h）、字符串累加（STR×STR→strcat）、
    // BIG 累加（升格路）——镜像对拍同案钉死 a64装fuse源/写fuse回/算术分派
    let _ = write!(
        s,
        "函数 h() {{\n  名 t = 0\n  循环 j 从 1 到 30 {{ t += 表【j】 }}\n  结果 t\n}}\n文本：h()\n"
    );
    let _ = write!(s, "名 u = 【a】\n循环 i 从 1 到 3 {{ u += 【b】 }}\n文本：长度(u)\n");
    let _ = write!(
        s,
        "名 v = 12345678901234567890\n循环 i 从 1 到 3 {{ v += 100 }}\n文本：v\n"
    );
    s
}

/// 源 → FnProto（Rust 前端——选择器与 VM 同一输入）
fn fp_of(src: &str) -> tansnow::bytecode::FnProto {
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    tansnow::bytecode::compile(&stmts)
}

/// 用户区字流（MAIN＝pid 0 首字起——映像字 main_imgw）
fn user_words(img: &tansnow::native::cgen_a64::A64SelImg) -> Vec<u32> {
    img.bytes[img.main_imgw * 4..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

/// `add x16, sp, #imm, lsl #12`（慢路径基址装载——Rn＝31＝SP、Rd＝16、sh＝1）
fn is_add_x16_sp_lsl12(w: u32) -> bool {
    w & 0xFF800000 == 0x91000000 && (w >> 22) & 1 == 1 && (w >> 5) & 0x1F == 31 && w & 0x1F == 16
}

/// `ldr/str xt, [x16, #imm]`（慢路径访存——64 位无符号偏移形、基址 Rn＝16）
fn is_ldrstr_x16_base(w: u32) -> bool {
    let op = w & 0xFFC00000;
    (op == 0xF9400000 || op == 0xF9000000) && (w >> 5) & 0x1F == 16
}

/// D257-1 围栏 F1：大帧程序两架构 stdout 逐字对拍（语义基准＝VM）。
/// N=300（帧≈4.9 KB——全快路径，对照组）／3,000（≈48 KB——慢路径起效：r ≥ 2047）／
/// 15,300（≈245 KB——审计词法器 15,239 槽同量级）；另 cells 形＋upvalue 槽（闭包读大局部）。
/// prove-red：回退慢路径即 N=3,000 处编译期 Err。
#[test]
fn d257_1_large_frame_sel_vs_vm() {
    let mut cases: Vec<(usize, u64, String)> = vec![
        (300, 2_000_000, big_frame_src(300)),
        (3_000, 6_000_000, big_frame_src(3_000)),
        (15_300, 60_000_000, big_frame_src(15_300)),
    ];
    // cells 形大帧：函数体内大局部被闭包捕获（uses_cells）——局槽读穿 cell、upvalue 槽址
    // （upbase−8(u+1)）与 Closure 填装全走慢路径
    let mut cells = String::from("函数 g() {\n名 局 = [");
    for i in 0..3_000 {
        if i > 0 {
            cells.push(',');
        }
        cells.push_str(&format!("{}", i));
    }
    cells.push_str("]\n名 f = 函数() { 结果 局【3】 }\n结果 f()\n}\n文本：g()\n");
    cases.push((3_000, 6_000_000, cells));
    for (n, fuel, src) in cases {
        let fp = fp_of(&src);
        let max_regs = fp.protos.iter().map(|p| p.nregs).max().unwrap_or(0);
        assert!(max_regs as usize >= n, "N={n} 最大寄存器数 {max_regs} 应 ≥ N（大帧前置）");
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let want = format!("{}\n", out.join("\n")).into_bytes();
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("N={n} 大帧选择器编译不应 Err：{e}"));
        let (emu_out, code) = run_kernel(img, &[], fuel);
        assert_eq!(code, 0, "N={n} 选择器出口码");
        assert_eq!(emu_out, want, "N={n} 两架构 stdout 逐字对拍");
    }
}

/// D257-1 围栏 F2：结构字——小帧零慢路径；大帧慢路径在位＋序言恰两段 sub（Hi 真 LSL#12
/// ＋Lo 真）且 hi<<12|lo == 帧长（平铺帧式独立复算——镜像 cgen_a64.rs 帧式，不读被测值）。
#[test]
fn d257_1_slow_path_words() {
    for (n, want_slow) in [(300usize, false), (3_000, true)] {
        let fp = fp_of(&big_frame_src(n));
        let img = tansnow::native::cgen_a64::compile_sel(&fp).unwrap();
        let words = user_words(&img);
        let n_add = words.iter().filter(|w| is_add_x16_sp_lsl12(**w)).count();
        let n_mem = words.iter().filter(|w| is_ldrstr_x16_base(**w)).count();
        if want_slow {
            assert!(n_add >= 1 && n_mem >= 1, "N={n}：慢路径未在位（add {n_add}／mem {n_mem}）");
        } else {
            assert_eq!((n_add, n_mem), (0, 0), "N={n}：小帧不应出现慢路径");
        }
        // 序言：stp(pre) → mov x29,sp → sub Hi(lsl #12) → sub Lo
        let p = &fp.protos[0];
        assert!(!p.uses_cells, "主帧须为平铺形（围栏前置）");
        let nups = p
            .ins
            .iter()
            .filter(|i| {
                matches!(
                    i,
                    tansnow::bytecode::Ins::LoadUpval(..) | tansnow::bytecode::Ins::StoreUpval(..)
                )
            })
            .count() as i64;
        assert_eq!(nups, 0, "主帧无 upvalue（围栏前置）");
        let frame = 16 * (p.nregs as i64 + p.nlocals as i64 + 5);
        assert_eq!(words[0], e::stp64(R64::X29, R64::X30, R64::Sp, -16, PairMode::Pre));
        assert_eq!(words[1], e::mov_sp64(R64::X29));
        let (hi, lo) = (frame >> 12, frame & 0xFFF);
        let mut k = 2;
        if hi > 0 {
            assert_eq!(
                words[k],
                e::sub_imm64(R64::Sp, R64::Sp, hi as u16, true),
                "N={n} 序言高段"
            );
            k += 1;
        }
        if lo > 0 {
            assert_eq!(
                words[k],
                e::sub_imm64(R64::Sp, R64::Sp, lo as u16, false),
                "N={n} 序言低段"
            );
            k += 1;
        }
        assert_eq!(hi * 4096 + lo, frame);
        assert_eq!(frame % 16, 0, "SP 16 对齐律");
        let want_subs = usize::from(hi > 0) + usize::from(lo > 0);
        assert_eq!(k, 2 + want_subs, "N={n} 序言 sub 条数（两段化——非 4080 分块）");
    }
}

/// D257-1 围栏 F3：语言自然上界——u16 槽号下最大单表达式帧（65,000 元素）选择器编译通过
/// （编码域 16 MiB ≫ ≈1 MiB——显式闸不可达；不设人为帧帽＝x86 同律）
#[test]
fn d257_1_max_natural_frame_compiles() {
    let fp = fp_of(&big_frame_src(65_000));
    assert!(fp.protos[0].nregs >= 65_001, "u16 槽号下极大帧前置");
    let img = tansnow::native::cgen_a64::compile_sel(&fp).expect("自然上界帧不得 Err");
    let words = user_words(&img);
    let frame = 16 * (fp.protos[0].nregs as i64 + fp.protos[0].nlocals as i64 + 5);
    assert!(frame >= 1_000_000, "前置：帧 {} 应 ≥ 1,000,000 字节（u16 槽号下单表达式自然上界 ≈0.99 MiB）", frame);
    assert_eq!(words[2], e::sub_imm64(R64::Sp, R64::Sp, (frame >> 12) as u16, true));
}

/// D257-1 围栏 F4：模拟器 ADD/SUB 立即数移位 12 位的值级裁决（黄金只钉字面——本围栏钉执行值；
/// d254_lsl_ubfx_value 同法）：add x0,sp,#3,lsl#12 → sub x1,x0,#2,lsl#12 → sub x1,x1,#16 ⇒ 4080
#[test]
fn d257_1_sh12_value() {
    let mut prog: Vec<u32> = vec![
        e::add_imm64(R64::X0, R64::Sp, 3, true),
        e::sub_imm64(R64::X1, R64::X0, 2, true),
        e::sub_imm64(R64::X1, R64::X1, 16, false),
        e::mov_sp64(R64::X2),
        e::sub_reg64(R64::X1, R64::X1, R64::X2),
        e::movz64(R64::X0, 4080, 0),
        e::cmp_reg64(R64::X1, R64::X0),
    ];
    let j = prog.len();
    prog.push(0);
    prog.push(e::movz64(R64::X0, 1, 0));
    prog.push(e::movz64(R64::X8, 93, 0));
    prog.push(e::svc(0));
    let ok = prog.len();
    prog.push(e::movz64(R64::X0, 7, 0));
    prog.push(e::movz64(R64::X8, 93, 0));
    prog.push(e::svc(0));
    prog[j] = e::bcond(C64::Eq, (ok as i64 - j as i64) * 4);
    let img = rt_link(&prog, &[], 4096);
    let (_, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 7, "sh12 值案（sp+12288−8192−16 == sp+4080）");
}

/// D257-1 围栏 F6：布局 v2 结构——RW 基 elf::RW_OFF_FIXED＋BASE（D385 起 64MiB 基座）／体帽同基座／堆帽 1,985,442,560
/// ＝x86 `HEAP` 同值／乙案无尾垫（文件＝rx_filesz）；heap_end 槽值＝堆基＋1.85GiB
/// （emu 实跑后读 RW+40 实值——prove-red：回退任一常量即红）。
#[test]
fn d257_1_layout_v2() {
    let fp = fp_of("名 x = 5\n文本：x");
    let globals = fp.globals.len() as u64;
    let img = tansnow::native::cgen_a64::compile_sel(&fp).unwrap();
    let b = &img.bytes;
    assert_eq!(u16::from_le_bytes(b[18..20].try_into().unwrap()), 183);
    assert_eq!(u16::from_le_bytes(b[56..58].try_into().unwrap()), 2);
    // Phdr2（120 起）：p_offset＝RW_OFF_FIXED、p_vaddr＝p_paddr＝BASE＋RW_OFF_FIXED、p_filesz＝0、
    // p_memsz＝128（D257-2b 十六槽表）＋16g＋1,985,442,560、p_align＝0x10000
    let p2 = &b[120..176];
    assert_eq!(u32::from_le_bytes(p2[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(p2[4..8].try_into().unwrap()), 6);
    assert_eq!(u64::from_le_bytes(p2[8..16].try_into().unwrap()), elf::RW_OFF_FIXED);
    assert_eq!(u64::from_le_bytes(p2[16..24].try_into().unwrap()), BASE + elf::RW_OFF_FIXED);
    assert_eq!(u64::from_le_bytes(p2[24..32].try_into().unwrap()), BASE + elf::RW_OFF_FIXED);
    assert_eq!(u64::from_le_bytes(p2[32..40].try_into().unwrap()), 0);
    assert_eq!(
        u64::from_le_bytes(p2[40..48].try_into().unwrap()),
        144 + globals * 16 + 1_985_442_560
    );
    // 乙案：文件＝rx_filesz（Phdr1 p_filesz 在 96..104）——无尾垫
    let rx = u64::from_le_bytes(b[96..104].try_into().unwrap());
    assert_eq!(b.len() as u64, rx, "无尾垫——文件＝rx_filesz");
    assert!((b.len() as u64) < elf::RW_OFF_FIXED, "体在体帽内");
    // heap_end 槽值：emu 实跑后读 RW+40＝堆基＋1.85GiB（堆基＝rw+128 表尾）
    let (m, code) = run_kernel_state(img.bytes.clone(), &[], 2_000_000);
    assert_eq!(code, 0);
    let heap_base = BASE + elf::RW_OFF_FIXED + 144 + globals * 16;
    assert_eq!(
        u64::from_le_bytes(m.rw[40..48].try_into().unwrap()),
        heap_base + 1_985_442_560,
        "heap_end 槽＝堆基＋1,985,442,560（x86 HEAP 同值）"
    );
}

// ==================== D257-2b：尝试族（TryPush/TryPop/ErrLoad/ErrCodeLoad/Throw/ThrowDiag）====

/// 围栏 T1：接住基本形——尝试体抛、接住续行；错误变量＝消息文字（D023）。
/// VM↔emu 逐字；未抛路（TryPop 直落）与捕获路双钉。
#[test]
fn d257_2b_try_catch() {
    let src = "函数 f(n) {\n  尝试 {\n    如果 n == 1 { 错：【炸了】 }\n    文本：【未炸】\n  } 接住 (e) {\n    文本：e\n  }\n  文本：【续行】\n}\n文本：f(1)\n文本：f(0)\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    assert_eq!(
        want_out,
        vec!["炸了", "续行", "空", "未炸", "续行", "空"],
        "捕获/未抛双路（VM 面；空＝函数尾返回值）"
    );
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0);
    assert_eq!(out, want, "T1 VM↔emu 逐字");
}

/// 围栏 T2：(e, 码) 双形态＋嵌套 throw＋非 STR 抛值（整值 fmt）。
#[test]
fn d257_2b_try_code_nested() {
    let src = "函数 g() {\n  尝试 {\n    尝试 {\n      错：【除以零：】 \n    } 接住 (e, c) {\n      文本：c\n    }\n    错：【内层炸】\n  } 接住 (e2) {\n    文本：e2\n  }\n  尝试 {\n    错：42\n  } 接住 (e3) {\n    文本：e3\n  }\n}\n文本：g()\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0);
    assert_eq!(out, want, "T2 VM↔emu 逐字");
}

/// D277：A64 诊断码（slug）——静态串头读＋动态例程点名装码。每案同时打印
/// 消息与码，VM↔emu 逐字；覆盖 L_DIE 静态头、L_DIETYP 前缀头、L_DIEIX/
/// L_DIE_DKEY/L_DIESEG/L_DIE_ENVMISS/L_AS_MAKE 点名、bg_die_pair 站点 slug、
/// bg_throw「自定」。
#[test]
fn d277_a64_slug_codes() {
    let cases = [
        "尝试 { 长度(1) } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 名 a = [1, 2, 3]\n文本：a[5] } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 名 d = {【k】: 1}\n文本：d[【z】] } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：1 + 【x】 } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 如果 1 { 文本：【x】 } } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：1 < 【x】 } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 错：【boom】 } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 断言(假) } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：段(【abc】, 0, 9) } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：环境变量(【__D277_ABSENT__】) } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：位与(1.5, 2) } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：1 / 0 } 接住 (e, c) { 文本：e\n文本：c }",
        "尝试 { 文本：左移(1, 63) } 接住 (e, c) { 文本：e\n文本：c }",
    ];
    for (i, src) in cases.iter().enumerate() {
        let fp = fp_of(src);
        let mut want_out = vec![];
        tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM 案{i}: {d}"));
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 案{i}: {e}"));
        let want = format!("{}\n", want_out.join("\n")).into_bytes();
        let (out, code) = run_kernel(img, &[], 6_000_000);
        assert_eq!(code, 0, "案{i} 退出码");
        assert_eq!(
            out,
            want,
            "D277 案{i} VM↔emu 逐字（消息＋码）：{}",
            String::from_utf8_lossy(&out)
        );
    }
}

/// 围栏 T3：跨帧 throw——深层函数抛、顶层接（sp/x29/Depth 三元还原——
/// 帧距 64 KB：深帧局部在大偏移域，Throw 慢路径 lea_sp 全域）；
/// 抛后 Depth 还原（后续递归护栏不误触）。
#[test]
fn d257_2b_try_cross_frame() {
    let mut s = String::from("函数 深(n) {\n  名 a = 0\n  当 a < n { a += 1 }\n  如果 a > 2 { 错：【深层炸】 }\n  结果 a\n}\n函数 f() {\n  尝试 {\n    文本：深(8)\n  } 接住 (e) {\n    文本：e\n  }\n  文本：深(2)\n}\n文本：f()\n");
    let _ = &mut s;
    let fp = fp_of(&s);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0);
    assert_eq!(out, want, "T3 VM↔emu 逐字");
}

/// 围栏 T4：未接住 → exit 127＋stderr 含消息（rt_throw 栈空直落 rt_die——
/// x86 die_hard 同锚）；错误码面（ErrCodeLoad）由 T2 钉。
#[test]
fn d257_2b_try_uncaught() {
    let fp = fp_of("文本：【前】\n错：【未捕获炸】\n文本：【后】\n");
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (m, code) = run_kernel_state(img.clone(), &[], 2_000_000);
    assert_eq!(code, 127, "未接住＝die 127");
    // emu 面 fd1/fd2 同归 out（rt_die 写 stderr——真机分流浪已由 D246 面验）
    let errtxt = String::from_utf8_lossy(&m.out);
    assert!(errtxt.contains("未捕获炸"), "die 消息在流：{errtxt:?}");
    assert!(!errtxt.contains("后"), "抛后续行不执行");
}

// ==================== D257-3a 子批 1a：位与/位或（D058 取整契约）====================

/// B1：位与/位或 值面＋BIG 收窄（负 MIN 可收、2^63/2^64 越界）＋argc/类型错误面。
/// 错误面只钉消息（单形态接住）——A64 rt_die 单一出口尚未按消息查表装 slug
/// （D257-6 记债「A64 die 族全量」），码面留 D 批；bg_throw 显式错 的码面另测。
/// 语义基准＝VM（树/VM 双后端同源 ops）；A64 rt 侧 L_TO_I64 与 Sel 侧 bg_to_i64
/// 同布局（sign@0/n@8/limb@16）——本栏是 rt 侧收窄的首个值级围栏。
#[test]
fn d257_3a_bit_and_or() {
    let src = "文本：位与(12, 10)\n\
文本：位或(12, 10)\n\
文本：位与(-1, 255)\n\
文本：位或(0, 0)\n\
文本：位与(-9223372036854775808, -1)\n\
尝试 { 位与(1.5, 2) } 接住 (e) { 文本：e }\n\
尝试 { 位与(1) } 接住 (e) { 文本：e }\n\
尝试 { 位与(9223372036854775808, 1) } 接住 (e) { 文本：e }\n\
尝试 { 位或(18446744073709551616, 1) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 3_000_000);
    assert_eq!(code, 0);
    assert_eq!(out, want, "B1 VM↔emu 逐字（位族值面＋收窄边界＋错误面）");
}

/// B2：位与/位或 在表达式与循环中的组合形（cgen 打包码的最小形态：
/// 移位未入列前，先钉「掩码＋或」两件在一般表达式位的产码正确性）。
#[test]
fn d257_3a_bit_mask_pack() {
    let src = "名 w = 位或(位与(65, 255), 0)\n文本：w\n名 和 = 0\n循环 i 从 1 到 8 {\n  和 = 位或(和, 位与(i, 3))\n}\n文本：和\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0);
    assert_eq!(out, want, "B2 VM↔emu 逐字（掩码/或 循环组合）");
}


/// B3：左移——值面/位数域/溢出守卫（回读法 `asr(a<<b,b)==a`）与 VM 逐字。
/// 覆盖两补码边界：-1<<63＝MIN 合法、1<<63＝2^63 溢出、2<<62 溢出、-2<<62 溢出。
#[test]
fn d257_3a_shl_guard() {
    let src = "文本：左移(3, 4)\n\
文本：左移(-7, 1)\n\
文本：左移(0, 63)\n\
文本：左移(-1, 63)\n\
文本：左移(1, 62)\n\
尝试 { 左移(1, 63) } 接住 (e) { 文本：e }\n\
尝试 { 左移(2, 62) } 接住 (e) { 文本：e }\n\
尝试 { 左移(-2, 62) } 接住 (e) { 文本：e }\n\
尝试 { 左移(1, 64) } 接住 (e) { 文本：e }\n\
尝试 { 左移(1, -1) } 接住 (e) { 文本：e }\n\
尝试 { 左移(1.5, 1) } 接住 (e) { 文本：e }\n\
尝试 { 左移(1) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 3_000_000);
    assert_eq!(code, 0);
    assert_eq!(out, want, "B3 VM↔emu 逐字（左移守卫全边界）");
}

/// B4：字符/转码（UTF-8 编解码对偶）——1/3/4 字节三域、往返恒等、范围/代理区/单字符严判。
/// 语义基准＝VM（builtins.rs 同文）；错误面单形态接住（码面随 die 族批）。
#[test]
fn d257_3a_char_ord() {
    let src = "文本：字符(65)\n\
文本：字符(20013)\n\
文本：字符(128512)\n\
文本：长度(字符(128512))\n\
文本：转码(【A】)\n\
文本：转码(【中】)\n\
文本：转码(字符(128512))\n\
文本：字符(转码(【梦】)) == 【梦】\n\
尝试 { 字符(-1) } 接住 (e) { 文本：e }\n\
尝试 { 字符(55296) } 接住 (e) { 文本：e }\n\
尝试 { 字符(1114112) } 接住 (e) { 文本：e }\n\
尝试 { 转码(【ab】) } 接住 (e) { 文本：e }\n\
尝试 { 转码(【】) } 接住 (e) { 文本：e }\n\
尝试 { 字符(1.5) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 3_000_000);
    assert_eq!(
        code,
        0,
        "B4 emu 退出码（流：{:?}）",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(out, want, "B4 VM↔emu 逐字（字符/转码全域）");
}

// ==================== D257-3a 子批 2b：串算法族六臂（段/查找/含/切分/替换/连接） ====================

/// S1：六件值面 vs VM 逐字——查找/段/切分/替换/连接/含（字典臂＋数组标量子集；
/// 别名容器＝真面）。语义基准＝VM（builtins.rs 单源）。
#[test]
fn d257_3a_str_values() {
    let cases: &[(&str, &str)] = &[
        ("查找·中", "文本：查找(【你好，世界，你好】, 【世界】)\n"),
        ("查找·缺", "文本：查找(【你好世界】, 【梦】)\n"),
        ("查找·空", "文本：查找(【你好】, 【】)\n"),
        ("查找·单", "文本：查找(【aXbXc】, 【X】)\n"),
        ("段·基", "文本：段(【中英双语】, 0, 1)\n"),
        ("段·中", "文本：段(【中英双语】, 1, 2)\n"),
        ("段·四字", "文本：段(【abcabc】, 2, 4)\n"),
        ("段·空区", "文本：段(【你好】, 2, 1)\n"),
        ("切分·多", "名 p = 切分(【a::b::c】, 【::】)\n文本：长度(p)\n文本：p[0]\n文本：p[2]\n"),
        ("切分·空段", "文本：长度(切分(【a,,b,】, 【,】))\n文本：切分(【a,,b,】, 【,】)[2]\n"),
        ("切分·回落", "文本：长度(切分(【没有分隔符】, 【::】))\n"),
        ("切分·空串", "文本：长度(切分(【】, 【,】))\n"),
        ("替换·全", "文本：替换(【黑白黑白黑白】, 【黑】, 【白】)\n"),
        ("替换·重叠", "文本：替换(【aaa】, 【aa】, 【b】)\n"),
        ("替换·删", "文本：替换(【abcabc】, 【bc】, 【】)\n"),
        ("连接·多", "文本：连接([【a】, 【b】, 【c】, 【d】], 【::】)\n"),
        ("连接·空", "文本：连接([], 【-】)\n"),
        ("连接·单", "文本：连接([【只有】], 【-】)\n"),
        ("含·典真", "文本：含({【苹果】: 1}, 【苹果】)\n"),
        ("含·典假", "文本：含({【苹果】: 1}, 【梨】)\n"),
        ("含·数真", "文本：含([1, 2, 3], 2)\n"),
        ("含·串真", "文本：含([【甲】, 【乙】], 【乙】)\n"),
        ("含·浮", "文本：含([1.5, 2], 1.5)\n"),
        ("含·跨类", "文本：含([1], 真)\n"),
        ("含·跨类2", "文本：含([【x】], 1)\n"),
        ("含·别名", "名 容 = [1, 2]\n文本：含([容], 容)\n"),
    ];
    for (name, src) in cases {
        let fp = fp_of(src);
        let mut want_out = vec![];
        tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM {name}: {d}"));
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 {name}: {e}"));
        let want = format!("{}\n", want_out.join("\n")).into_bytes();
        let (out, code) = run_kernel(img, &[], 4_000_000);
        assert_eq!(code, 0, "{name} emu 退出码（流：{:?}）", String::from_utf8_lossy(&out));
        assert_eq!(out, want, "{name} VM↔emu 逐字");
    }
    let src = cases.iter().map(|c| c.1).collect::<Vec<_>>().join("");
    let fp = fp_of(&src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM 全量: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 全量: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "全量 emu 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "全量 VM↔emu 逐字（串算法族六件值面）");
}

/// S2：六件错误面 vs VM 逐字（argc/类型/BIG 收窄/段越界四形/空分隔符/旧空/
/// 连接元素与首参/查找类型/含类型与键与空参与）；BIG 能收 i64 即受的正形
/// （18446744073709551615 // 4 ＝ i64 域内 BIG）。
#[test]
fn d257_3a_str_guards() {
    let src = "尝试 { 段(【你好】, -1, 1) } 接住 (e) { 文本：e }\n\
尝试 { 段(【你好】, 0, 2) } 接住 (e) { 文本：e }\n\
尝试 { 段(【你好】, 3, 5) } 接住 (e) { 文本：e }\n\
尝试 { 段(【你好】, 4, 2) } 接住 (e) { 文本：e }\n\
尝试 { 段(1, 0, 1) } 接住 (e) { 文本：e }\n\
尝试 { 段(【你好】, 1.5, 2) } 接住 (e) { 文本：e }\n\
尝试 { 段(【你好】, 0, 1.5) } 接住 (e) { 文本：e }\n\
尝试 { 段(【你好】, 9223372036854775808, 1) } 接住 (e) { 文本：e }\n\
名 大 = 18446744073709551615 // 4\n\
文本：段(【你好世界】, 大 // 大, 大 // 大)\n\
文本：段(【你好世界】, 大 // 大, 大 // 大 + 1)\n\
尝试 { 切分(【a】, 【】) } 接住 (e) { 文本：e }\n\
尝试 { 替换(【a】, 【】, 【b】) } 接住 (e) { 文本：e }\n\
尝试 { 连接([1], 【-】) } 接住 (e) { 文本：e }\n\
尝试 { 连接(【文字】, 【-】) } 接住 (e) { 文本：e }\n\
尝试 { 查找(1, 【a】) } 接住 (e) { 文本：e }\n\
尝试 { 含(【文】, 1) } 接住 (e) { 文本：e }\n\
尝试 { 含({}, 1) } 接住 (e) { 文本：e }\n\
尝试 { 含([1, 2], 空) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(
        code,
        0,
        "S2 emu 退出码（流：{:?}）",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(
        out, want,
        "S2 VM↔emu 逐字（串算法族错误面＋BIG 收窄）\nEMU={:?}\nVM={:?}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&want)
    );
}

/// S3（D397 起）：含 数组臂在 A64 改逐元素 `L_VALEQ`——旧标量子集挂账边界撤销，
/// 容器深比较（`含([[1]], [1])`）与数族跨表征（`含([1], 1.5)`）与 VM 同判，逐字对拍。
#[test]
fn d257_3a_has_boundary() {
    let src = "尝试 { 含([[1]], [1]) } 接住 (e) { 文本：e }\n\
尝试 { 含([1], 1.5) } 接住 (e) { 文本：e }\n\
尝试 { 含([0], 9223372036854775808) } 接住 (e) { 文本：e }\n\
文本：【后】\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(
        code,
        0,
        "S3 emu 退出码（流：{:?}）",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(
        out, want,
        "S3 含 数组臂与 VM 同判（D397）\nEMU={:?}\nVM={:?}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&want)
    );
}

/// S4：运行 返回标签消费围栏（曾 6＝TAG_FN：rt 夹具只查槽值未走下标消费——
/// §九.40 交付面盲区；选择器侧 r【0】 直接 die「只能对数组/字典下标」）。
/// sel→emu 端到端：子 ELF 供图，r【0】＝出口码、r【1】＝捕获输出。
#[test]
fn d257_3a_run_tag_consumer() {
    let child = {
        let mut prog: Vec<u32> = Vec::new();
        let mut fixes: Vec<(usize, u32)> = Vec::new();
        mk_str(&mut prog, &mut fixes, "替换后\n".as_bytes(), R64::X19);
        write_out(&mut prog, R64::X19, "替换后\n".len() as u16);
        prog.push(e::movz64(R64::X0, 0, 0));
        call_prim(&mut prog, &mut fixes, CALL_EXIT);
        rt_link(&prog, &fixes, 4096)
    };
    let src = "名 r = 运行(【/bin/子】, [])\n文本：r【0】\n文本：r【1】\n";
    let lexed = tansnow::lexer::lex(src).unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let img = compile_a64(&fp).expect("选择器编译");
    let (m, code) = run_kernel_env_state(img, &[], FUEL, |emu| {
        emu.vfs.insert("/bin/子".to_string(), child);
    });
    let out = m.out;
    assert_eq!(code, 0, "out={:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, "0\n替换后\n\n".as_bytes(), "S4 运行 结果＝[出口码, 输出] 数组消费面");
}

// ==================== D257-3a 子批 2c-1：类型/列/参数表 ====================

/// C1：类型全谱与列构造——标量、BIG、容器、用户函数、内置函数；零参与混型列。
#[test]
fn d257_3a_basic_values() {
    let src = "文本：类型(1)\n\
文本：类型(1.5)\n\
文本：类型(9223372036854775808)\n\
文本：类型(【x】)\n\
文本：类型(真)\n\
文本：类型(空)\n\
文本：类型([1])\n\
文本：类型({【k】: 1})\n\
函数 f() { 结果 0 }\n\
文本：类型(f)\n\
文本：类型(长度)\n\
名 a = 列()\n\
文本：长度(a)\n\
名 b = 列(1, 【x】, 真, 空)\n\
文本：长度(b)\n\
文本：b[0]\n\
文本：b[1]\n\
文本：b[2]\n\
文本：b[3]\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 3_000_000);
    assert_eq!(code, 0, "C1 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "C1 VM↔emu 逐字（类型全谱＋列构造）");
}

/// C2：列是浅数组构造，元素容器仍按别名传递；参数表排除 argv[0] 并保留空参数。
#[test]
fn d257_3a_list_args_alias() {
    let src = "名 a = [1]\n名 b = 列(a)\nb[0][0] = 9\n文本：a[0]\n文本：长度(参数表())\n循环 x 于 参数表() { 文本：x }\n";
    let fp = fp_of(src);
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &["程序", "甲", "", "乙"], 3_000_000);
    assert_eq!(code, 0, "C2 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, "9\n3\n甲\n\n乙\n".as_bytes(), "C2 列别名＋argv[1..] 快照");
}

/// C3：argc 错误面与 VM 逐字；列变参零参合法，不设人为上限。
#[test]
fn d257_3a_basic_guards() {
    let src = "尝试 { 类型() } 接住 (e) { 文本：e }\n\
尝试 { 类型(1, 2) } 接住 (e) { 文本：e }\n\
尝试 { 参数表(1) } 接住 (e) { 文本：e }\n\
文本：长度(列())\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "C3 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "C3 VM↔emu 逐字（argc 守卫）");
}

// ==================== D257-3a 子批 2c-2：警告 ====================

/// W1：stderr 定形一行、返回空、消息原样（含内嵌换行）、INT_MIN 行号。
#[test]
fn d257_3a_warn_format() {
    let src = "名 r = 警告(【甲\\n乙】, -12)\n\
文本：类型(r)\n\
警告(【零】, 0)\n\
名 n = -9223372036854775807 - 1\n\
警告(【极值】, n)\n\
文本：【后】";
    let fp = fp_of(src);
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 3_000_000);
    assert_eq!(code, 0, "W1 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out,
        "警告：甲\n乙（第 -12 行）\n空\n警告：零（第 0 行）\n警告：极值（第 -9223372036854775808 行）\n后\n".as_bytes(),
        "W1 定形输出＋返回空＋INT_MIN"
    );
}

/// W2：argc/类型错误面与 VM 逐字；行号只收 INT，BIG 显式 die。
#[test]
fn d257_3a_warn_guards() {
    let src = "尝试 { 警告() } 接住 (e) { 文本：e }\n\
尝试 { 警告(【x】, 1, 2) } 接住 (e) { 文本：e }\n\
尝试 { 警告(1, 2) } 接住 (e) { 文本：e }\n\
尝试 { 警告(【x】, 【2】) } 接住 (e) { 文本：e }\n\
尝试 { 警告(【x】, 1.5) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "W2 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "W2 VM↔emu 逐字（argc/类型守卫）");

    let fp = fp_of("尝试 { 警告(【x】, 9223372036854775808) } 接住 (e) { 文本：e }");
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 BIG: {e}"));
    let (out, code) = run_kernel(img, &[], 1_000_000);
    assert_eq!(code, 0, "W2 BIG 退出码");
    assert_eq!(
        out,
        "警告 的行号需要是数，得到 数\n".as_bytes(),
        "W2 行号 BIG 与 x86 原生同域显式拒绝（接住剥完整前缀，类型名＝数）"
    );
}

// ==================== D257-3a 子批 2c-3：写字节 ====================

/// B1：0..255 原样落盘、空文件、读回字节；bump 缓冲保持 16 字节对齐。
#[test]
fn d257_3a_write_bytes_values() {
    let src = "写字节(【d257c.bin】, 列(72, 105, 200))\n\
文本：长度(读字节(【d257c.bin】))\n\
文本：读字节(【d257c.bin】)[0] + 读字节(【d257c.bin】)[1] + 读字节(【d257c.bin】)[2]\n\
文本：读字节(【d257c.bin】)[2]\n\
写字节(【d257c0.bin】, 列())\n\
文本：是空(读字节(【d257c0.bin】))\n";
    let fp = fp_of(src);
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (m, code) = run_kernel_state(img, &[], 3_000_000);
    assert_eq!(code, 0, "B1 退出码（流：{:?}）", String::from_utf8_lossy(&m.out));
    assert_eq!(m.out, "3\n377\n200\ntrue\n".as_bytes(), "B1 字节原样与空文件");
    assert_eq!(m.vfs.get("/d257c.bin").map(|v| v.as_slice()), Some(&[72, 105, 200][..]), "B1 VFS 字节原样");
    assert_eq!(m.vfs.get("/d257c0.bin").map(|v| v.as_slice()), Some(&[][..]), "B1 VFS 空文件");
}

/// B1b：写字节缓冲自身按 16 字节取整；后续原始 bump 分配不得继承错位。
#[test]
fn d257_3a_write_bytes_alignment() {
    let src = "写字节(【d257c_align.bin】, 列(1, 2, 3))\n名 a = 列(4, 5, 6, 7, 8)\n文本：a[4]\n";
    let fp = fp_of(src);
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (mut m, code) = run_kernel_state(img, &[], 2_000_000);
    assert_eq!(code, 0, "B1b 退出码（流：{:?}）", String::from_utf8_lossy(&m.out));
    assert_eq!(m.out, "8\n".as_bytes(), "B1b 后续数组构造");
    assert_eq!(m.mem_read64(m.rw_vaddr + 24) % 16, 0, "B1b 写字节缓冲必须保持 bump 16 字节对齐");
}

/// B2：短写续写——模拟器每次最多写 1 字节，rt_fs_write 必须循环到完整。
#[test]
fn d257_3a_write_bytes_short() {
    let src = "写字节(【d257c_short.bin】, 列(1, 2, 3, 4, 255))\n\
名 b = 读字节(【d257c_short.bin】)\n\
文本：长度(b)\n\
文本：b[0]\n\
文本：b[1]\n\
文本：b[2]\n\
文本：b[3]\n\
文本：b[4]\n";
    let fp = fp_of(src);
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (m, code) = run_kernel_state_with(img, &[], 3_000_000, |emu| emu.short_write = true);
    assert_eq!(code, 0, "B2 退出码（流：{:?}）", String::from_utf8_lossy(&m.out));
    assert_eq!(m.out, "5\n1\n2\n3\n4\n255\n".as_bytes(), "B2 短写必须续写完整");
}

/// B3：argc/类型/字节域/路径失败面与 VM 逐字；BIG 越界显式拒。
#[test]
fn d257_3a_write_bytes_guards() {
    let src = "尝试 { 写字节() } 接住 (e) { 文本：e }\n\
尝试 { 写字节(1, []) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(【x】, 1) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(【x】, [-1]) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(【x】, [256]) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(【x】, [1.0]) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(【x】, [9223372036854775808]) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(连接([【a】, 字符(0)], 【】), []) } 接住 (e) { 文本：e }\n\
尝试 { 写字节(【】, []) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 3_000_000);
    assert_eq!(code, 0, "B3 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "B3 VM↔emu 逐字（写字节守卫）");
}

// ==================== D257-3a 子批 2c-4：断言 ====================

/// A1：真条件返回空；真分支不验消息类型（与 VM/x86 同序）。
#[test]
fn d257_3a_assert_values() {
    let src = "文本：断言(真)\n文本：断言(真, 1)\n";
    let fp = fp_of(src);
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "A1 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, "空\n空\n".as_bytes(), "A1 断言成功返回空");
}

/// A2：argc/严格布尔/消息类型/失败消息与 VM 逐字。
#[test]
fn d257_3a_assert_guards() {
    let src = "尝试 { 断言() } 接住 (e) { 文本：e }\n\
尝试 { 断言(真, 【x】, 【y】) } 接住 (e) { 文本：e }\n\
尝试 { 断言(1) } 接住 (e) { 文本：e }\n\
尝试 { 断言(假) } 接住 (e) { 文本：e }\n\
尝试 { 断言(假, 【自定义】) } 接住 (e) { 文本：e }\n\
尝试 { 断言(假, 1) } 接住 (e) { 文本：e }\n\
尝试 { 断言(假, 【甲\\n乙】) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "A2 退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "A2 VM↔emu 逐字（断言守卫与消息）\nEMU={:?}\nVM={:?}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&want)
    );
}

/// D257-3a-2e：位族补全值面（位异或/位反/右移——VM 为值面 oracle）。
#[test]
fn d257_3a_bit_xor_not_shr() {
    let src = "文本：位异或(12, 10)\n\
文本：位反(5)\n\
文本：位反(0)\n\
文本：位反(-1)\n\
文本：右移(48, 4)\n\
文本：右移(-7, 1)\n\
文本：右移(-1, 63)\n\
文本：位与(位反(0), 255)\n\
文本：位异或(位反(0), 255)\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    assert_eq!(want, b"6\n-6\n-1\n0\n3\n-4\n-1\n255\n-256\n".to_vec());
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "VM↔emu 逐字（位族值面）\nEMU={:?}",
        String::from_utf8_lossy(&out)
    );
}

/// D257-3a-2e：位族守卫（argc/类型/BIG 越界/位数域 0..=63——VM 消息逐字）。
#[test]
fn d257_3a_bit_xor_not_shr_guards() {
    let src = "尝试 { 位异或() } 接住 (e) { 文本：e }\n\
尝试 { 位异或(1) } 接住 (e) { 文本：e }\n\
尝试 { 位异或(1, 【a】) } 接住 (e) { 文本：e }\n\
尝试 { 位异或(9223372036854775808, 1) } 接住 (e) { 文本：e }\n\
尝试 { 位反() } 接住 (e) { 文本：e }\n\
尝试 { 位反(【a】) } 接住 (e) { 文本：e }\n\
尝试 { 位反(9223372036854775808) } 接住 (e) { 文本：e }\n\
尝试 { 右移(1) } 接住 (e) { 文本：e }\n\
尝试 { 右移(1, 【a】) } 接住 (e) { 文本：e }\n\
尝试 { 右移(1, 64) } 接住 (e) { 文本：e }\n\
尝试 { 右移(1, -1) } 接住 (e) { 文本：e }\n\
尝试 { 右移(9223372036854775808, 1) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "VM↔emu 逐字（位族守卫）\nEMU={:?}",
        String::from_utf8_lossy(&out)
    );
}

/// D257-3a-2e：A64 内置覆盖普查（四源自举并集 → 分派缺口 burn-down）。
/// 依据＝`A64_BUILTIN_IDS`（分派表单源）；四源经宿主前端编译取 LoadBuiltin 并集。
/// 缺口清单是**递减**基线：臂落地后必须同批删名，否则本测红（防「记债失真」）。
#[test]
fn d257_a64_builtin_census() {
    use std::collections::BTreeSet;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut used: BTreeSet<String> = BTreeSet::new();
    for name in ["词法器", "解析器", "编译器", "cgen"] {
        let p = root.join("自举").join(format!("{name}.tsnow"));
        let src = std::fs::read_to_string(&p).unwrap();
        let lexed = tansnow::lexer::lex_in(&src, p.to_str().unwrap()).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        for proto in &fp.protos {
            for ins in &proto.ins {
                if let tansnow::bytecode::Ins::LoadBuiltin(_, n) = ins {
                    used.insert(n.clone());
                }
            }
        }
    }
    let dispatched: BTreeSet<u64> = tansnow::native::runtime_a64::A64_BUILTIN_IDS
        .iter()
        .copied()
        .collect();
    let mut gaps: Vec<String> = used
        .iter()
        .filter(|n| {
            let id = tansnow::native::runtime::builtin_id(n).expect("四源内置名须在册");
            !dispatched.contains(&id)
        })
        .cloned()
        .collect();
    gaps.sort();
    // burn-down 基线（2g 后）：四源自举内置面全覆盖。新缺口即红。
    assert!(
        gaps.is_empty(),
        "A64 分派缺口漂移（新缺口＝先补臂或先记账）：{gaps:?}"
    );
}

/// A64 内置分派面**双向**对账（本次修订立）：
/// 上面的 census 只查「四源用到的 ⊆ 表」单向——臂已实现而表缺时，普查把「已覆盖」
/// 误报为缺口（`A64_BUILTIN_IDS` 曾漏 11 拆行／62 修改时间：两臂 D284 已在链中
/// cmp+bcond，表却无）。本围栏补反向两件：
/// ① 表须等于全内置 ID 集（缺一即红——表是分派面账，不是「四源够用」账）；
/// ② 表中每个 ID 须在 `runtime_a64.rs` 真有「`cmp_imm64(X0, N)`＋`bcond(Eq, …)`」
///    分派形（防「表声明了但链里没有」的谎报——交付面断言不是愿望清单）。
#[test]
fn a64_builtin_dispatch_table_bidirectional() {
    use std::collections::BTreeSet;
    let ids: BTreeSet<u64> = tansnow::native::runtime_a64::A64_BUILTIN_IDS
        .iter()
        .copied()
        .collect();
    let all: BTreeSet<u64> = tansnow::builtins::BUILTIN_PAIRS
        .iter()
        .map(|(zh, _)| tansnow::native::runtime::builtin_id(zh).expect("内置名须在册"))
        .collect();
    let missing: Vec<u64> = all.difference(&ids).copied().collect();
    assert!(
        missing.is_empty(),
        "A64 分派表缺内置 ID：{missing:?}——臂已实现须入表，否则普查把已覆盖误报为缺口"
    );
    let extra: Vec<u64> = ids.difference(&all).copied().collect();
    assert!(extra.is_empty(), "A64 分派表含未知 ID：{extra:?}");
    // ② 链中分派形扫描（cmp_imm64(X0, N) 的下一非空行须为 bcond(Eq, …)）
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(root.join("src/native/runtime_a64.rs")).expect("rt 源在册");
    let lines: Vec<&str> = src.lines().collect();
    let key = "cmp_imm64(R64::X0, ";
    let mut dispatched: BTreeSet<u64> = BTreeSet::new();
    for (i, l) in lines.iter().enumerate() {
        let Some(at) = l.find(key).map(|p| p + key.len()) else {
            continue;
        };
        let Some(end) = l[at..].find(')') else {
            continue;
        };
        let Ok(n) = l[at..at + end].trim().parse::<u64>() else {
            continue;
        };
        let mut j = i + 1;
        while j < lines.len() && lines[j].trim().is_empty() {
            j += 1;
        }
        if j < lines.len() && lines[j].contains("bcond(C64::Eq,") {
            dispatched.insert(n);
        }
    }
    let lying: Vec<u64> = ids.difference(&dispatched).copied().collect();
    assert!(
        lying.is_empty(),
        "A64 分派表声明了链中不存在的 ID：{lying:?}——表须与分派链同批维护"
    );
}


/// D284 两臂行为围栏（本次修订补）：拆行／修改时间 的 A64 臂此前**无任何行为围栏**
/// ——分派表与链都在，但「跑出来对不对」无人裁（census 只查四源用没用到，不查语义）。
/// 本围栏以 VM 为 oracle 逐字对拍：拆行走纯计算面（D065 行界律五案），修改时间走
/// 失败面（缺路径 die 码＝取修改时间失败，与 VM 同码同文）。
#[test]
fn d284_lines_mtime_a64() {
    let cases = [
        // 拆行·行界律（D065）：尾终止符不产空行、空串零行、首尾空段保留
        "文本：长度(拆行(【甲\\n乙\\n】))",
        "文本：长度(拆行(【】))",
        "文本：拆行(【a\\nb】)",
        "文本：长度(拆行(【\\n】))",
        "文本：拆行(【\\n甲\\n\\n乙】)",
        "文本：长度(拆行(【甲】))",
        // 修改时间·失败面（码与文案两架构同判）
        "尝试 { 修改时间(【d284绝不存在】) } 接住 (e, 码) { 文本：码 }",
    ];
    for src in cases {
        let lexed = tansnow::lexer::lex(src).unwrap();
        let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = tansnow::bytecode::compile(&stmts);
        let mut out = vec![];
        tansnow::vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {d}"));
        let (emu_out, code) = sel_run(src);
        assert_eq!(code, 0, "{src} 选择器出口码");
        let want = if out.is_empty() {
            Vec::new()
        } else {
            format!("{}\n", out.join("\n")).into_bytes()
        };
        assert_eq!(emu_out, want, "{src} 两架构 stdout 逐字对拍");
    }
}

/// D257-3a-2f：转字 自举必需面（INT/STR/BOOL/NULL）——VM 为值面 oracle。
#[test]
fn d257_3a_to_str_basic() {
    let src = "文本：转字(42)\n\
文本：转字(-7)\n\
文本：转字(0)\n\
文本：转字(-9223372036854775807)\n\
文本：转字(真)\n\
文本：转字(假)\n\
文本：转字(空)\n\
文本：转字(【你好】)\n\
文本：长度(转字(42))\n\
文本：类型(转字(42))\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "VM↔emu 逐字（转字值面）\nEMU={:?}",
        String::from_utf8_lossy(&out)
    );
}

/// D257-3a-2f：转字 argc 守卫（VM 消息逐字）；不支持类型＝A64 明 die 127（记债）。
#[test]
fn d257_3a_to_str_guards() {
    let src = "尝试 { 转字() } 接住 (e) { 文本：e }\n\
尝试 { 转字(1, 2) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字（转字守卫）");
    // FLT 面＝D259-6 全量臂已入（u384 最短往返）——1.5 自此可转；
    // 旧记债「FLT 明 die」清偿，窗外极值面由 d2596_flt_tostr_extreme_die 承接
    let fp = fp_of("文本：转字(1.5)");
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 2_000_000);
    assert_eq!(code, 0, "A64 转字 FLT 全量臂应成功（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, b"1.5\n", "A64 转字 FLT 词文");
}

/// D257-3a-2g：文转数 快路面（整数/ BIG / 短浮点 Clinger）——VM 为值面 oracle。
#[test]
fn d257_3a_to_num_basic() {
    let src = "文本：文转数(【42】)\n\
文本：文转数(【-7】)\n\
文本：文转数(【0】)\n\
文本：文转数(【+13】)\n\
文本：文转数(【1_000_000】)\n\
文本：文转数(【007】)\n\
文本：文转数(【9223372036854775807】)\n\
文本：类型(文转数(【9223372036854775808】))\n\
文本：文转数(【9223372036854775808】) > 0\n\
文本：类型(文转数(【18446744073709551616】))\n\
文本：文转数(【18446744073709551616】) > 文转数(【9223372036854775808】)\n\
文本：类型(文转数(【1.1】))\n\
文本：文转数(【1.1】) == 1.1\n\
文本：文转数(【4.3】) < 4.4\n\
文本：文转数(【-2.5】) == -2.5\n\
文本：文转数(【1.5e2】) == 150.0\n\
文本：文转数(【1.05】) == 1.05\n\
文本：文转数(【1_000.5】) == 1000.5\n\
文本：文转数(【0.0】) == 0.0\n\
文本：文转数(【-0.0】) == 0.0\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, want,
        "VM↔emu 逐字（文转数值面）\nEMU={:?}",
        String::from_utf8_lossy(&out)
    );
}
/// D257-3a-2g：文转数 守卫（argc/类型/畸形同 VM；快路域外＝A64 明 die 记债）。
#[test]
fn d257_3a_to_num_guards() {
    let src = "尝试 { 文转数() } 接住 (e) { 文本：e }\n\
尝试 { 文转数(1) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【+】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【1_】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【1__2】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【1.】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【.5】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【1e】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【1e+】) } 接住 (e) { 文本：e }\n\
尝试 { 文转数(【1x】) } 接住 (e) { 文本：e }\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字（文转数守卫）");
    // D336：原「快路域外明 die」两案（1e23／1e-23）**已入域**——改为 VM↔emu 逐字。
    for s in ["文本：文转数(【1e23】)", "文本：文转数(【1e-23】)"] {
        let fp = fp_of(s);
        let mut want_out = vec![];
        tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
        let want = format!("{}\n", want_out.join("\n")).into_bytes();
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
        let (out, code) = run_kernel(img, &[], 4_000_000);
        assert_eq!(code, 0, "{s} 应正常退出（流：{:?}）", String::from_utf8_lossy(&out));
        assert_eq!(out, want, "{s} VM↔emu 逐字（D336）");
    }
}

/// D336：A64 `文转数` 浮点臂＝Russ Cox「unrounded scaling」Parse——VM↔emu 逐字差分。
/// 判据单一事实源＝VM（Rust `str::parse::<f64>` 正确舍入）。
/// 覆盖：硬案（次正规／halfway／极值／2^53±1）＋确定性伪随机（位数 1..19 × 指数 −345..345）；
/// 域外一判另测（溢出 die）；>19 位有效数字自 D338 起入域，见 `d338_a64_to_num_long`。
#[test]
fn d336_a64_to_num_full() {
    let mut cases: Vec<String> = [
        "0.1", "0.2", "0.3", "0.30000000000000004", "1e308",
        "1.7976931348623157e308", "1.7976931348623159e308",
        "2.2250738585072014e-308", "2.2250738585072011e-308",
        "5e-324", "4.9e-324", "2.4703282292062327e-324", "2.4703282292062328e-324",
        "9007199254740993", "9007199254740992", "9007199254740991",
        "1e22", "1e23", "1e-22", "1e-23", "1e341", "1e-343", "1e-344",
        "1.5e300", "1e-300", "3.141592653589793", "2.718281828459045",
        "1.0000000000000002", "0.9999999999999999",
        "1.797693134862315807e308", "4.9406564584124654e-324",
        "1e-323", "1e-324", "1e-325", "1e340",
        "0.000000000000000000000000000000000000000000001",
        "1.000000000000000055511151231257827021181583404541015625",
        "0.50000000000000016653345369377348106354475021362304687",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // 确定性伪随机（LCG，零外部依赖）
    let mut st: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        st = st
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        st >> 33
    };
    for _ in 0..1200 {
        let nd = 1 + (next() % 19) as usize;
        let digits: String = (0..nd).map(|_| (b'0' + (next() % 10) as u8) as char).collect();
        let e10 = (next() % 691) as i64 - 345;
        // frac ∈ [0, nd−1]：整数部分至少一位（frac==nd 会成「.5e3」形——TanSnow 拒）
        let frac = (next() % nd as u64) as usize;
        cases.push(if frac == 0 {
            format!("{}e{}", digits, e10)
        } else {
            format!("{}.{}e{}", &digits[..nd - frac], &digits[nd - frac..], e10)
        });
    }
    let mut prog = String::new();
    let mut n = 0usize;
    for s in &cases {
        // 只取 VM 可解析且有限者（溢出／过长另测）；有效数字 ≤19 ⇒ u64 累加不溢出
        match s.parse::<f64>() {
            Ok(v) if v.is_finite() => {}
            _ => continue,
        }
        let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.trim_start_matches('0').len() > 19 {
            continue;
        }
        prog.push_str(&format!("文本：文转数(【{}】)\n", s));
        n += 1;
    }
    assert!(n >= 1000, "入测案数应 ≥1000，实为 {}", n);
    // 原生 bump 堆不回收——分块跑（每块独立映像），避免撑爆模拟器堆
    const CHUNK: usize = 16;
    let lines: Vec<&str> = prog.lines().collect();
    for (ci, chunk) in lines.chunks(CHUNK).enumerate() {
        let src = chunk.join("\n") + "\n";
        let fp = fp_of(&src);
        let mut want_out = vec![];
        tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM 块 {}: {d}", ci));
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 块 {}: {e}", ci));
        let want = format!("{}\n", want_out.join("\n")).into_bytes();
        let (out, code) = run_kernel(img, &[], 8_000_000);
        assert_eq!(code, 0, "块 {} 退出码（流：{:?}）", ci, String::from_utf8_lossy(&out));
        let got_s = String::from_utf8_lossy(&out).to_string();
        let got_lines: Vec<&str> = got_s.lines().collect();
        assert_eq!(got_lines.len(), want_out.len(), "块 {} 行数", ci);
        for (li, (g, w)) in got_lines.iter().zip(want_out.iter()).enumerate() {
            assert_eq!(
                g, w,
                "块 {} 行 {} 案「{}」\nemu={:?}\nVM ={:?}",
                ci, li, chunk[li], g, w
            );
        }
        let _ = want;
    }

    // D338：>19 位有效数字已入域（长数字精确路）——原「有效数字过长」die 面翻正，
    // 改 VM↔emu 逐字正案（判据单一事实源仍是 VM 的正确舍入）。
    for s in [
        "3.14159265358979323846264338327950288419716939937510",
        "1.2345678901234567890123e5",
        "1.00000000000000000000001",
    ] {
        let p = format!("文本：文转数(【{}】)\n", s);
        let fp = fp_of(&p);
        let mut want_out = vec![];
        tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM {s}: {d}"));
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 {s}: {e}"));
        let (out, code) = run_kernel(img, &[], 8_000_000);
        assert_eq!(code, 0, "{} 应正常退出（流：{:?}）", s, String::from_utf8_lossy(&out));
        assert_eq!(
            out,
            format!("{}\n", want_out.join("\n")).into_bytes(),
            "{s} VM↔emu 逐字（D338）"
        );
    }
    // 域外二：p > P_MAX 或 E > 971 ⇒ 溢出 die（VM「浮点超出范围」同文）
    for s in ["1e342", "1e400", "1.8e308", "1e4000"] {
        let p = format!("文本：文转数(【{}】)", s);
        let fp = fp_of(&p);
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
        let (out, code) = run_kernel(img, &[], 4_000_000);
        assert_eq!(code, 127, "{} 应明 die 127（流：{:?}）", s, String::from_utf8_lossy(&out));
        assert!(
            String::from_utf8_lossy(&out).contains("浮点超出范围"),
            "die 文案：{:?}",
            String::from_utf8_lossy(&out)
        );
    }
}


/// D338：A64 `文转数` 长有效数字精确路（≥20 位）——VM↔emu 逐字差分。
/// 算法取经 Go `strconv.decimal.floatBits`（800 位十进制数组＋按 2^k 移位＋半偶 sticky），
/// 裁弃 `leftcheats` 字串表与 Eisel-Lemire；自创双区右对齐零拷贝＋复用扫描器数字串。
/// 硬案含**精确半程**的完整十进制展开（5^k 族，由 num-bigint 现算不手抄）——这类输入是
/// 「截断＋sticky」必错之处，也是 800 位上界的理由（f64 精确展开最长 767 位，半程不会被截）。
#[test]
fn d338_a64_to_num_long() {
    use num_bigint::BigUint;
    let mut cases: Vec<String> = [
        "12345678901234567890",
        "123456789012345678901",
        "99999999999999999999",
        "18446744073709551616",
        "1.00000000000000000000001",
        "0.00000000000000000000001",
        "1.000000000000000055511151231257827021181583404541015625",
        "1.000000000000000166533453693773481063544750213623046875",
        "0.50000000000000016653345369377348106354475021362304687",
        "3.14159265358979323846264338327950288419716939937510",
        "0.00000000000000000000000000000123456789012345678901234567890",
        "1.2345678901234567890123456789012345678901234567890e-300",
        "1.2345678901234567890123456789012345678901234567890e300",
        "1_234_567_890_123_456_789_012_345.6_789012345678901234567890",
        // 半程＋额外非零尾 ⇒ 真值严格高于半程，必须进位（与上一行的纯半程成对）
        "1.0000000000000000555111512312578270211815834045410156251",
        "1.0000000000000000555111512312578270211815834045410156250000000001",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // 5^k·m 的精确十进制展开 ⇒ m·2^-k（半程族）；小数位数恰 k，前导零补齐
    for (k, m) in [
        (1075u32, 1u32),
        (1075, 3),
        (1074, 1),
        (1074, 3),
        (53, 1),
        (53, 3),
        (52, 3),
        (1022, 1),
    ] {
        let ds = (BigUint::from(5u32).pow(k) * BigUint::from(m)).to_string();
        let zeros = (k as usize).saturating_sub(ds.len());
        cases.push(format!("0.{}{}", "0".repeat(zeros), ds));
    }
    // 超 800 位有效数字 ⇒ 截断＋sticky 面
    let long9: String = (0..900usize).map(|i| (b'0' + ((i * 7 + 3) % 10) as u8) as char).collect();
    cases.push(format!("{}.{}", &long9[..1], &long9[1..]));
    cases.push(format!("0.{}", long9));
    cases.push(format!("{}.{}e-310", &long9[..1], &long9[1..]));
    // 确定性伪随机（LCG，零外部依赖）：位数 20..800；先定小数点位置再反推指数，
    // 保证绝大多数案落在 f64 域内（域外溢出另有明 die 面）。
    let mut st: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        st = st
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        st >> 33
    };
    for _ in 0..200 {
        let nd = 20 + (next() % 781) as usize;
        let mut digits: String = (0..nd).map(|_| (b'0' + (next() % 10) as u8) as char).collect();
        if digits.starts_with('0') {
            digits.replace_range(..1, "9");
        }
        let frac = (next() % nd as u64) as usize;
        let dpt = (next() % 621) as i64 - 320; // dp ∈ [−320, 300]
        let e10 = dpt - (nd as i64 - frac as i64);
        cases.push(if frac == 0 {
            format!("{}e{}", digits, e10)
        } else {
            format!("{}.{}e{}", &digits[..nd - frac], &digits[nd - frac..], e10)
        });
    }
    let mut prog = String::new();
    let mut n = 0usize;
    for s in &cases {
        match s.parse::<f64>() {
            Ok(v) if v.is_finite() => {}
            _ => continue,
        }
        prog.push_str(&format!("文本：文转数(【{}】)\n", s));
        n += 1;
    }
    assert!(n >= 200, "入测案数应 ≥200，实为 {}", n);
    // 长路每案分配 1664 B 工作区且 bump 堆不回收——小块跑，免撑爆模拟器堆
    const CHUNK: usize = 4;
    let lines: Vec<&str> = prog.lines().collect();
    for (ci, chunk) in lines.chunks(CHUNK).enumerate() {
        let src = chunk.join("\n") + "\n";
        let fp = fp_of(&src);
        let mut want_out = vec![];
        tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM 块 {}: {d}", ci));
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64 块 {}: {e}", ci));
        let (out, code) = run_kernel(img, &[], 40_000_000);
        assert_eq!(code, 0, "块 {} 退出码（流：{:?}）", ci, String::from_utf8_lossy(&out));
        let got_s = String::from_utf8_lossy(&out).to_string();
        let got_lines: Vec<&str> = got_s.lines().collect();
        assert_eq!(got_lines.len(), want_out.len(), "块 {} 行数", ci);
        for (li, (g, w)) in got_lines.iter().zip(want_out.iter()).enumerate() {
            assert_eq!(g, w, "块 {} 行 {} 案「{}」\nemu={:?}\nVM ={:?}", ci, li, chunk[li], g, w);
        }
    }
    // 长数字＋域外指数 ⇒ 与 VM 同文「浮点超出范围」（不静默、不冒充）
    for s in [
        "1.234567890123456789012345678901234567890e400".to_string(),
        format!("{}e100", "9".repeat(400)),
    ] {
        let p = format!("文本：文转数(【{}】)\n", s);
        let fp = fp_of(&p);
        let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
        let (out, code) = run_kernel(img, &[], 20_000_000);
        assert_eq!(code, 127, "{} 应明 die 127（流：{:?}）", &s[..40], String::from_utf8_lossy(&out));
        assert!(
            String::from_utf8_lossy(&out).contains("浮点超出范围"),
            "die 文案：{:?}",
            String::from_utf8_lossy(&out)
        );
    }
}

/// D336：镜像案——`自举/cgen.tsnow` 的 Cox 浮点臂逐字节同宿主黄金，且
/// 全域边界输入在模拟器与 VM 下逐字。宿主 1200+ 案已由 `d336_a64_to_num_full`
/// 覆盖；本锚专守「cgen 镜像同表同序」与端到端可执行性（含次正规／极值／下溢 0）。
#[test]
fn d336_cgen_to_num_parity() {
    let src = "文本：文转数(【0.1】)\n\
文本：文转数(【0.2】)\n\
文本：文转数(【0.30000000000000004】)\n\
文本：文转数(【1e-323】)\n\
文本：文转数(【5e-324】)\n\
文本：文转数(【4.9e-324】)\n\
文本：文转数(【2.2250738585072014e-308】)\n\
文本：文转数(【1.7976931348623157e308】)\n\
文本：文转数(【1e308】)\n\
文本：文转数(【1e-300】)\n\
文本：文转数(【1.5e300】)\n\
文本：文转数(【9007199254740993】)\n\
文本：文转数(【9007199254740992】)\n\
文本：文转数(【1e22】)\n\
文本：文转数(【1e23】)\n\
文本：文转数(【1e-22】)\n\
文本：文转数(【1e-23】)\n\
文本：文转数(【3.141592653589793】)\n\
文本：文转数(【1e-400】)\n\
文本：文转数(【1e-344】)\n\
";
    run_mirror_case("d336_tonum", src);
}

/// D338：镜像案——`自举/cgen.tsnow` 的长数字精确臂（cgen 自有标签 64986..65045、
/// SY300 powtab、SY229 改文）逐字节同宿主黄金，且长有效数字端到端 VM↔emu 逐字。
/// 宿主 226 案已由 `d338_a64_to_num_long` 覆盖；本锚专守双镜像同点同序。
/// 案源含精确半程（5^53 族）、超 800 位截断＋sticky、次正规长数字、前导零长串。
#[test]
fn d338_cgen_to_num_long_parity() {
    let long9: String = (0..900usize)
        .map(|i| (b'0' + ((i * 7 + 3) % 10) as u8) as char)
        .collect();
    let cases = [
        "1.2345678901234567890123".to_string(),
        "3.14159265358979323846264338327950288419716939937510".to_string(),
        "1.000000000000000055511151231257827021181583404541015625".to_string(),
        "1.000000000000000166533453693773481063544750213623046875".to_string(),
        "1.0000000000000000555111512312578270211815834045410156251".to_string(),
        "1.2345678901234567890123456789012345678901234567890e-300".to_string(),
        "1.2345678901234567890123456789012345678901234567890e300".to_string(),
        "0.00000000000000000000000000000123456789012345678901234567890".to_string(),
        format!("{}.{}", &long9[..1], &long9[1..]),
        format!("{}.{}e-310", &long9[..1], &long9[1..]),
    ];
    let src: String = cases
        .iter()
        .map(|s| format!("文本：文转数(【{s}】)\n"))
        .collect();
    run_mirror_case("d338_tonum", &src);
}

/// D268：A64 打印容器/函数/内置——VM↔emu 逐字（流式 repr：多次 write 的
/// 字节流与 x86 rt_val_to_str 单次 write 等价；引号/分隔/深度截断同 D034）。
#[test]
fn d268_a64_repr_container() {
    let src = "文本：[1, 2, 3]\n\
文本：[【a】, 真, 空, [4, 5], {【k】: 9}]\n\
文本：{【名】: 【小语】, 【分数】: [90, 85]}\n\
函数 加一(x) { 结果 x + 1 }\n\
文本：加一\n\
名 匿 = 函数() { 结果 1 }\n\
文本：匿\n\
文本：长度\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字（D268 容器/函数/内置打印）");
}

/// D268 探针：printval 薄壳（INT 单值）——先证入口/帧/返回序
#[test]
fn d268_a64_printval_int() {
    let h = BASE + elf::RW_OFF_FIXED + 144 + 0x400;
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, h, 1, 7);
    ld_imm64(&mut prog, R64::X0, h);
    fixes.push((prog.len(), CALL_PRINTVAL));
    prog.push(CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    fixes.push((prog.len(), CALL_EXIT));
    prog.push(CALL_EXIT);
    let img = rt_link(&prog, &fixes, 4096);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "流：{:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"7\n");
}

/// D268 探针：printval 数组 [1, "a", true]——容器分支/引号/递归
#[test]
fn d268_a64_printval_arr() {
    let h = BASE + elf::RW_OFF_FIXED + 144 + 0x400;
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();
    store_val(&mut prog, h, 1, 1);
    // StrObj "a" @ h+96
    ld_imm64(&mut prog, R64::X9, h + 96);
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0)); // rc
    prog.push(e::str64(R64::X10, R64::X9, 8)); // len=1
    prog.push(e::movz64(R64::X10, b'a' as u16, 0));
    prog.push(e::strb32(R64::X10, R64::X9, 16));
    store_val(&mut prog, h + 16, 3, h + 96);
    store_val(&mut prog, h + 32, 4, 1);
    // ArrObj @ h+48
    ld_imm64(&mut prog, R64::X9, h + 48);
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::str64(R64::X10, R64::X9, 16));
    ld_imm64(&mut prog, R64::X10, h);
    prog.push(e::str64(R64::X10, R64::X9, 24));
    store_val(&mut prog, h + 80, 7, h + 48);
    ld_imm64(&mut prog, R64::X0, h + 80);
    fixes.push((prog.len(), CALL_PRINTVAL));
    prog.push(CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    fixes.push((prog.len(), CALL_EXIT));
    prog.push(CALL_EXIT);
    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "流：{:?}", String::from_utf8_lossy(&out));
    assert_eq!(out, b"[1, \"a\", true]\n");
}

/// D269：A64 `转字` 容器/函数/内置——两段法 repr（VM↔emu 逐字；字符串内
/// 文字加引号裸拷、函数〈函数[ 名]〉、内置〈内置函数〉、长度=实际字节数）。
#[test]
fn d269_a64_tostr_container() {
    let src = "文本：转字([1, [2, 3], {【k】: 【v】, 【j】: 2}])\n\
文本：转字(函数(a) { 结果 a })\n\
文本：转字(长度)\n\
文本：长度(转字([1, 2]))\n\
文本：转字({【名】: 【小语】})\n\
文本：转字([1, 2]) == 【[1, 2]】\n\
文本：长度(转字({【a】: 1, 【b】: 2}))\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 6_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字（D269 转字 容器/函数/内置）");
}

/// D271：A64 数组 BIG 下标收窄——不可收窄的 BIG 走 i64::MAX → 越界 die，
/// D271：A64 BIG 下标收窄失败面；D326 起文案保留 BigInt 原值，
/// 不再与 VM 的 i64::MAX 收窄同形。
#[test]
fn d271_a64_big_index() {
    let src = "名 a = [10, 20, 30]\n名 i = 9223372036854775808\n文本：a[i]\n";
    let fp = fp_of(src);
    let mut sink = vec![];
    let vm = tansnow::vm::run(&fp, &mut sink);
    let vm_msg = match vm {
        Err(d) => format!("{d}"),
        Ok(_) => panic!("VM 应 die（BIG 下标越界）"),
    };
    assert!(vm_msg.contains("数组下标越界"), "VM 文案：{vm_msg}");
    assert!(
        vm_msg.contains("数组下标越界：9223372036854775808（长度 3）"),
        "VM 应保留原值：{vm_msg}"
    );

    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 4_000_000);
    let got = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, 127, "die 退出码（流：{got}）");
    assert!(
        got.contains("数组下标越界：9223372036854775808（长度 3）"),
        "A64 应显示 BigInt 原值（与 VM 同形）：{got}"
    );
}

/// D271：A64 数组常规下标不受 BIG 臂影响。
#[test]
fn d271_a64_index_normal() {
    let src = "名 a = [10, 20, 30]\n文本：a[1]\n文本：a[2]\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字");
}

/// D272：A64 BIG 下标「可收窄」分支——手工构造 BigObj(值=1) 作下标，
/// 直调 rt_index_get，验证收窄成功后正常取元素（D271 源码级构造不出该路径：
/// BIG 运算结果会归一化成 INT）。
///
/// 堆布局（各对象不重叠）：元素 Val[3] @h/h+16/h+32｜ArrObj @h+48（32B）｜
/// 数组 Val @h+80｜BigObj @h+96（24B）｜idx Val @h+120｜dst Val @h+136
#[test]
fn d272_a64_big_index_narrowable() {
    let h = BASE + elf::RW_OFF_FIXED + 144 + 0x400;
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();

    store_val(&mut prog, h, 1, 10);
    store_val(&mut prog, h + 16, 1, 20);
    store_val(&mut prog, h + 32, 1, 30);
    // ArrObj @h+48：rc=1 len=3 cap=3 elems=h
    ld_imm64(&mut prog, R64::X9, h + 48);
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::str64(R64::X10, R64::X9, 16));
    ld_imm64(&mut prog, R64::X10, h);
    prog.push(e::str64(R64::X10, R64::X9, 24));
    // 数组 Val @h+80
    store_val(&mut prog, h + 80, 7, h + 48);
    // BigObj @h+96：sign=0 n=1 limb0=1 limb1=0
    ld_imm64(&mut prog, R64::X9, h + 96);
    prog.push(e::movz64(R64::X10, 0, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    ld_imm64(&mut prog, R64::X10, 1);
    prog.push(e::str64(R64::X10, R64::X9, 16));
    // idx Val @h+120：tag=BIG pay=BigObj*
    store_val(&mut prog, h + 120, 10, h + 96);

    ld_imm64(&mut prog, R64::X0, h + 136);
    ld_imm64(&mut prog, R64::X1, h + 80);
    ld_imm64(&mut prog, R64::X2, h + 120);
    fixes.push((prog.len(), CALL_IXGET));
    prog.push(CALL_IXGET);
    ld_imm64(&mut prog, R64::X0, h + 136);
    fixes.push((prog.len(), CALL_PRINTVAL));
    prog.push(CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    fixes.push((prog.len(), CALL_EXIT));
    prog.push(CALL_EXIT);

    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, b"20\n",
        "BIG(1) 下标应收窄为 1 → a[1]=20（流：{:?}）",
        String::from_utf8_lossy(&out)
    );
}

/// D326：A64 index_set 的 BIG 收窄臂——手工构造 BigObj(值=1) 作下标，
/// 直调 rt_index_set，验证能收 i64 即受（旧形直接按「需要整数」die）。
/// 布局：元素 @h/h+16/h+32｜ArrObj @h+48｜数组 Val @h+80｜BigObj @h+96｜
/// BIG idx @h+120｜src=99 @h+136｜dst @h+152｜INT idx1 @h+168｜INT idx0 @h+184
#[test]
fn d326_a64_big_index_set_narrowable() {
    let h = BASE + elf::RW_OFF_FIXED + 208 + 0x400;
    let mut prog: Vec<u32> = Vec::new();
    let mut fixes: Vec<(usize, u32)> = Vec::new();

    store_val(&mut prog, h, 1, 10);
    store_val(&mut prog, h + 16, 1, 20);
    store_val(&mut prog, h + 32, 1, 30);
    ld_imm64(&mut prog, R64::X9, h + 48);
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 3, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    prog.push(e::str64(R64::X10, R64::X9, 16));
    ld_imm64(&mut prog, R64::X10, h);
    prog.push(e::str64(R64::X10, R64::X9, 24));
    store_val(&mut prog, h + 80, 7, h + 48);
    // BigObj(1)
    ld_imm64(&mut prog, R64::X9, h + 96);
    prog.push(e::movz64(R64::X10, 0, 0));
    prog.push(e::str64(R64::X10, R64::X9, 0));
    prog.push(e::movz64(R64::X10, 1, 0));
    prog.push(e::str64(R64::X10, R64::X9, 8));
    ld_imm64(&mut prog, R64::X10, 1);
    prog.push(e::str64(R64::X10, R64::X9, 16));
    store_val(&mut prog, h + 120, 10, h + 96); // idx BIG
    store_val(&mut prog, h + 136, 1, 99); // src
    store_val(&mut prog, h + 168, 1, 1); // idx INT 1
    store_val(&mut prog, h + 184, 1, 0); // idx INT 0

    // set arr[BIG(1)] = 99
    ld_imm64(&mut prog, R64::X0, h + 80);
    ld_imm64(&mut prog, R64::X1, h + 120);
    ld_imm64(&mut prog, R64::X2, h + 136);
    call_prim(&mut prog, &mut fixes, CALL_IXSET);
    // 读回 arr[1] → 99
    ld_imm64(&mut prog, R64::X0, h + 152);
    ld_imm64(&mut prog, R64::X1, h + 80);
    ld_imm64(&mut prog, R64::X2, h + 168);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X0, h + 152);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    // 未误伤核：arr[0] 仍 10
    ld_imm64(&mut prog, R64::X0, h + 152);
    ld_imm64(&mut prog, R64::X1, h + 80);
    ld_imm64(&mut prog, R64::X2, h + 184);
    call_prim(&mut prog, &mut fixes, CALL_IXGET);
    ld_imm64(&mut prog, R64::X0, h + 152);
    call_prim(&mut prog, &mut fixes, CALL_PRINTVAL);
    prog.push(e::movz64(R64::X0, 0, 0));
    call_prim(&mut prog, &mut fixes, CALL_EXIT);

    let img = rt_link(&prog, &fixes, 8192);
    let (out, code) = run_kernel(img, &[], FUEL);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(
        out, b"99\n10\n",
        "BIG(1) 下标赋值应可收窄；arr[1]=99 且 arr[0] 未误伤（流：{:?}）",
        String::from_utf8_lossy(&out)
    );
}

/// D326：A64 index_set 的 BIG 收不得面——2^100 作下标须保留原值进 die 文案。
#[test]
fn d326_a64_big_index_set_exact_msg() {
    let src = "名 a = [10, 20, 30]\n名 i = 2 ^ 100\na【i】 = 99\n";
    let fp = fp_of(src);
    let mut sink = vec![];
    let vm = tansnow::vm::run(&fp, &mut sink);
    let vm_msg = match vm {
        Err(d) => format!("{d}"),
        Ok(_) => panic!("VM 应 die（BIG 下标赋值越界）"),
    };
    assert!(
        vm_msg.contains("数组下标越界：1267650600228229401496703205376（长度 3）"),
        "VM 应保留原值：{vm_msg}"
    );

    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 4_000_000);
    let got = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, 127, "die 退出码（流：{got}）");
    assert!(
        got.contains("数组下标越界：1267650600228229401496703205376（长度 3）"),
        "A64 应显示 BigInt 原值（与 VM 同形）：{got}"
    );
}

/// D273：A64 负尾索引（`ii = len + i` 路径）——VM↔emu 逐字。
#[test]
fn d273_a64_neg_index() {
    let src = "名 a = [10, 20, 30]\n文本：a[-1]\n文本：a[-3]\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字（负尾索引）");
    assert_eq!(out, b"30\n10\n", "a[-1]=30、a[-3]=10");
}

/// D273：A64 负尾越界——文案用**原始 i**（-4），与 VM norm_index 同形。
#[test]
fn d273_a64_index_oob_neg() {
    let src = "名 a = [10, 20, 30]\n文本：a[-4]\n";
    let fp = fp_of(src);
    let mut sink = vec![];
    let vm = tansnow::vm::run(&fp, &mut sink);
    let vm_msg = match vm {
        Err(d) => format!("{d}"),
        Ok(_) => panic!("VM 应 die（负尾越界）"),
    };
    assert!(vm_msg.contains("数组下标越界"), "VM 文案：{vm_msg}");

    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 4_000_000);
    let got = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, 127, "die 退出码（流：{got}）");
    assert!(
        got.contains("数组下标越界：-4（长度 3）"),
        "A64 应印原始 i（-4）：{got}"
    );
}

/// D301：A64 `BIG == FLT` 已接 `L_STC_BFF` 精确混合面——非整值恒不等、
/// 整值 true；与 VM 同形（D275 挂账翻转）。
#[test]
fn d275_a64_big_eq_flt_current() {
    let src = "名 a = 9223372036854775808\n文本：a == 1.5\n文本：a == 9223372036854775808\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "D301 BIG×FLT 判等出口码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "D301 A64 BIG×FLT 判等 != VM");
}

#[path = "common/a64_d282_d304.rs"]
mod d282_d304;

#[path = "common/a64_d306.rs"]
mod d306;

/// D339：A64 repr 转义——容器元素/字典键与 VM 逐字（转义核与 `引` 同判）。
#[test]
fn d339_a64_repr_escape() {
    let src = "文本：[【a\"b】]\n\
文本：{【k\"1】: 【v\\nw】}\n\
文本：[[【x\\\\y】]]\n\
文本：转字([【a\"b】])\n\
文本：[引(【a\"b】)]\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    let (out, code) = run_kernel(img, &[], 4_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    assert_eq!(out, want, "VM↔emu 逐字（D339 容器 repr 转义）");
}

/// D385：选择器体余量闸——`cgen.tsnow` 自交叉产物的选择器体必须给固定 RW 基座留出
/// ≥25% 余量。cgen.tsnow 的体在 2.112 时已是 17.7 MiB，越过当时的 16 MiB 基座（A64
/// 自交叉与三段自举均不可过），而把守它的只有一枚 ignore 的手动围栏——墙逼近时无人
/// 知晓。本闸在默认套常驻：余量不足即红，先于硬护栏（「选择器体越 64MiB 护栏」）
/// 十余 MiB 报警。release 实测约半分钟（宿主 A64 全量产码一次）。
#[test]
fn a64_selector_headroom() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(root.join("自举/cgen.tsnow")).unwrap();
    let lexed = tansnow::lexer::lex_in(&src, "自举/cgen.tsnow").unwrap();
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = tansnow::bytecode::compile(&stmts);
    let img = tansnow::native::cgen_a64::compile_sel(&fp).unwrap();
    let body = img.bytes.len() as u64;
    let cap = elf::RW_OFF_FIXED;
    eprintln!(
        "选择器体（cgen.tsnow 自交叉）{body} B／基座 {cap} B／余量 {:.1}%",
        (cap - body) as f64 * 100.0 / cap as f64
    );
    assert!(
        body * 4 <= cap * 3,
        "选择器体 {body} B 已占基座 {cap} B 的 75%——A64 映像头寸告急（基座上移须同批宿主＋镜像＋一轮换种）"
    );
}

/// D385：A64 运行时自管栈的两个档位（与 x86 `d385_runtime_stack_knobs` 同律）——
/// `TANSNOW_STACK`（字节）夹在 [256 KiB, 4 GiB]、`TANSNOW_DEPTH`（帧）夹在
/// [256, 2^24]；未设＝4 MiB／2000（既有语义）。入口起 mmap 自用栈并切过去；帧数
/// 档位落 rw+136（CurInfo 之后的对齐填充位——布局零变化）。
#[test]
fn d385_a64_runtime_stack_knobs() {
    const MIB: u64 = 1 << 20;
    let img = compile_a64(&fp_of("文本：【好】")).unwrap();
    let probe = |envs: &[&[u8]]| {
        let mut m = A64Emu::new_kernel_env(img.clone(), &[], envs);
        let mut fuel = FUEL;
        loop {
            match m.step(&mut fuel).expect("模拟器异常") {
                Step::Exit(code) => {
                    assert_eq!(code, 0, "启动即过：env={envs:?}");
                    break;
                }
                Step::Next => {}
            }
        }
        let limit = u64::from_le_bytes(m.rw[112..120].try_into().unwrap());
        let dmax = u64::from_le_bytes(m.rw[136..144].try_into().unwrap());
        let (b, l) = m.mmap_last.expect("入口应 mmap 自用栈");
        assert_eq!(b + l, MMAP_TOP, "映射贴专区顶");
        (MMAP_TOP - limit, dmax)
    };
    assert_eq!(probe(&[]), (4 * MIB, 2000), "未设＝缺省档（既有语义）");
    assert_eq!(probe(&[b"TANSNOW_STACK=16777216"]), (16 * MIB, 2000));
    assert_eq!(probe(&[b"TANSNOW_STACK=1"]), (256 * 1024, 2000), "低于下限取下限");
    assert_eq!(probe(&[b"TANSNOW_STACK="]), (4 * MIB, 2000), "空值＝未设");
    assert_eq!(probe(&[b"TANSNOW_STACK=abc"]), (4 * MIB, 2000), "非数字＝未设");
    assert_eq!(probe(&[b"TANSNOW_STACK=12abc"]), (4 * MIB, 2000), "非法后缀＝未设（不取前缀 12）");
    assert_eq!(probe(&[b"TANSNOW_STACK=16777216x"]), (4 * MIB, 2000), "合法数字＋非法后缀＝未设");
    assert_eq!(probe(&[b"TANSNOW_STACKX=16777216"]), (4 * MIB, 2000), "前缀须整词");
    assert_eq!(probe(&[b"TANSNOW_HEAP=3221225472"]), (4 * MIB, 2000), "堆帽变量不扰栈档");
    assert_eq!(probe(&[b"TANSNOW_DEPTH=777"]), (4 * MIB, 777));
    assert_eq!(probe(&[b"TANSNOW_DEPTH=12abc"]), (4 * MIB, 2000), "帧档非法后缀＝未设");
    assert_eq!(probe(&[b"TANSNOW_DEPTH=5"]), (4 * MIB, 256), "低于下限取下限");
    assert_eq!(probe(&[b"TANSNOW_DEPTH=99999999"]), (4 * MIB, 1 << 24), "高于上限取上限");
    assert_eq!(
        probe(&[b"TANSNOW_STACK=31457280", b"TANSNOW_DEPTH=65536"]),
        (30 * MIB, 65536),
        "两档并存"
    );
}

/// 2026-12-18 审查修复：A64 排序键回调重入修改原数组——快照语义（先副本后整体替换），
/// 与 VM 逐字同；≤16 插入与 >16 归并两路皆验（栈帧 16B 保存 ArrObj*）。
#[test]
fn review_a64_sort_reentrant_snapshot() {
    let src = "名 a = [3, 1, 2]\n函数 k(x) {\n  如果 x == 3 { 追加(a, 99) }\n  结果 x\n}\n排序(a, k)\n文本：a\n名 b = [20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]\n函数 k2(x) {\n  如果 x == 20 { 追加(b, 99) }\n  结果 x\n}\n排序(b, k2)\n文本：长度(b)\n文本：b[0]\n文本：b[19]\n";
    let fp = fp_of(src);
    let mut want_out = vec![];
    tansnow::vm::run(&fp, &mut want_out).unwrap_or_else(|d| panic!("VM: {d}"));
    let img = tansnow::native::cgen_a64::compile_a64(&fp).unwrap_or_else(|e| panic!("A64: {e}"));
    let (out, code) = run_kernel(img, &[], 8_000_000);
    assert_eq!(code, 0, "退出码（流：{:?}）", String::from_utf8_lossy(&out));
    let want = format!("{}\n", want_out.join("\n")).into_bytes();
    assert_eq!(out, want, "A64↔VM 快照语义逐字同");
}

/// D385：A64 档位真生效——同一枚映像：缺省档下 2,000 局部×300 层（≈19.2 MiB）在
/// 4 MiB 预算处 die，`TANSNOW_STACK=32 MiB` 即跑通；帧数档：3,000 层递归缺省 die、
/// `TANSNOW_DEPTH=10000` 跑通。mmap 失败时回退入口栈（预算退回 4 MiB），程序照常可跑。
#[test]
fn d385_a64_runtime_stack_takes_effect() {
    use std::fmt::Write as _;
    let mut deep = String::from("函数 深(n) {\n");
    for i in 0..2_000 {
        writeln!(deep, "  名 a{i} = 0").unwrap();
    }
    deep.push_str("  如果 n <= 0 { 结果 0 }\n  结果 深(n - 1)\n}\n文本：深(300)\n");
    let img = compile_a64(&fp_of(&deep)).unwrap();
    let (out, code) = run_kernel_env(img.clone(), &[], 60_000_000);
    assert_eq!(code, 127, "缺省档：4 MiB 预算处显式 die");
    // 模拟器把 stderr 并入同一缓冲——以诊断文案为断（A64 die 文案：递归过深＋栈空间不足）
    let text = String::from_utf8_lossy(&out).to_string();
    assert!(text.contains("栈空间不足") && !text.contains("
0
"), "实得 {text}");
    let (out, code) = run_kernel_env(img, &[b"TANSNOW_STACK=33554432"], 60_000_000);
    assert_eq!(code, 0, "栈档 32 MiB 应跑通");
    assert_eq!(out, b"0\n");

    let rec = compile_a64(&fp_of(
        "函数 递(n) {\n  如果 n <= 0 { 结果 0 }\n  结果 递(n - 1)\n}\n文本：递(3000)\n",
    ))
    .unwrap();
    let (out, code) = run_kernel_env(rec.clone(), &[], FUEL);
    assert_eq!(code, 127, "缺省帧档 2000");
    // 之二十三：A64 递归超深动态文案与 VM／x86／树同形（层数＋顶层名）
    let txt = String::from_utf8_lossy(&out).to_string();
    assert!(
        txt.contains("递归过深（栈 2001 层，顶层 递）"),
        "缺省帧档动态文案：{txt}"
    );
    let (out, code) = run_kernel_env(rec, &[b"TANSNOW_DEPTH=10000"], FUEL);
    assert_eq!(code, 0, "帧档 10000 应跑通");
    assert_eq!(out, b"0\n");
    // 动态层数随档位（非硬编码 2001）：档 256 → 第 257 层击毙
    let (out, code) = run_kernel_env(
        compile_a64(&fp_of(
            "函数 递(n) {\n  如果 n <= 0 { 结果 0 }\n  结果 递(n - 1)\n}\n文本：递(300)\n",
        ))
        .unwrap(),
        &[b"TANSNOW_DEPTH=256"],
        FUEL,
    );
    assert_eq!(code, 127, "帧档 256 击毙");
    let txt = String::from_utf8_lossy(&out).to_string();
    assert!(
        txt.contains("递归过深（栈 257 层，顶层 递）"),
        "档 256 动态文案：{txt}"
    );

    // 回退：mmap 失败——留在入口栈，界＝入口 sp − 4 MiB（D291 原样）
    let img = compile_a64(&fp_of("文本：【回退】")).unwrap();
    let mut m = A64Emu::new_kernel_env(img, &[], &[]);
    m.mmap_fail = true;
    let mut fuel = FUEL;
    let code = loop {
        match m.step(&mut fuel).expect("模拟器异常") {
            Step::Exit(code) => break code,
            Step::Next => {}
        }
    };
    assert_eq!(code, 0);
    assert_eq!(m.out, "回退\n".as_bytes());
    assert!(m.mmap_last.is_none(), "回退路径不应留下映射");
    let limit = u64::from_le_bytes(m.rw[112..120].try_into().unwrap());
    assert!(limit >= m.stack_lo && limit < STACK_TOP, "回退界应在入口栈内：{limit:#x}");
}


/// 2026-12-23 外审/能力补全批：`判在`/`是目录`/`是文件`/`是链接`/`可读`/`可写`/`可执行`
/// 七谓词曾把布尔标签写成 `2`（TAG_FLT）而非 `4`（TAG_BOOL）——qemu 真跑打印成 `0` 或
/// `4.94e-324`（0.000…5）且进 `如果` 报「条件必须是真假值」。本闸在 A64Emu 独立核
/// 谓词返回 tag、字符串化与条件分支（零 WSL 依赖），与 `一致 --后端 a64` qemu 面双保险。
#[test]
fn a64_fs_predicates_bool_tag_emu() {
    let src = concat!(
        "文本：判在(【/p_a.txt】)\n",
        "文本：判在(【/p_missing.txt】)\n",
        "文本：是目录(【/p_d】)\n",
        "文本：是目录(【/p_a.txt】)\n",
        "文本：是文件(【/p_a.txt】)\n",
        "文本：是文件(【/p_d】)\n",
        "文本：是链接(【/p_lnk】)\n",
        "文本：可读(【/p_a.txt】)\n",
        "文本：可写(【/p_a.txt】)\n",
        "文本：类型(可执行(【/p_a.txt】))\n",
        "如果 判在(【/p_a.txt】) 且 是文件(【/p_a.txt】) { 文本：【合取真】 } 否则 { 文本：【错支】 }\n",
        "如果 判在(【/p_missing.txt】) { 文本：【错支2】 } 否则 { 文本：【假支正行】 }\n",
        "文本：类型(判在(【/p_missing.txt】))\n"
    );
    let lexed = tansnow::lexer::lex(src).expect("词法");
    let stmts = tansnow::parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("解析");
    let fp = tansnow::bytecode::compile(&stmts);
    let img = tansnow::native::cgen_a64::compile_a64(&fp).expect("A64 编译");
    let (m, code) = run_kernel_state_with(img, &[], 50_000_000, |m| {
        m.vfs.insert("/p_a.txt".into(), b"x".to_vec());
        m.dirs.insert("/p_d".into());
        m.links.insert("/p_lnk".into(), "/p_a.txt".into());
    });
    let out = String::from_utf8(m.out.clone()).expect("UTF-8 输出");
    let want = concat!(
        "true\n", "false\n", "true\n", "false\n", "true\n", "false\n", "true\n",
        "true\n", "true\n", "真假值\n", "合取真\n", "假支正行\n", "真假值\n"
    );
    assert_eq!(code, 0, "A64Emu 退出码应为 0；stdout={out}");
    assert_eq!(out, want, "七谓词 A64Emu 布尔输出");
}


/// 之二十一：`运行` 第 5 参 输入——A64Emu 级围栏（零 WSL 依赖）：memfd_create(279)→
/// write→lseek(62)→dup3(fd,0)→子 exec 读 stdin；空 输入保持旧透传（子读行 EOF die 127）。
#[test]
fn a64_run_stdin_emu() {
    let child_src = "名 a = 读行()\n名 b = 标准输入()\n文本：a + 【/】 + 去空白(b)\n";
    let lx = tansnow::lexer::lex(child_src).expect("词法");
    let st = tansnow::parser::parse(&lx.toks, &lx.lines, &lx.cols).expect("解析");
    let child_img = tansnow::native::cgen_a64::compile_a64(&tansnow::bytecode::compile(&st))
        .expect("A64 子编译");
    let src = concat!(
        "名 r = 运行(【/d/子.elf】, [], 空, 【/d】, 【甲\\n乙\\n】)\n",
        "文本：r【0】\n",
        "文本：去空白(r【1】)\n",
        "名 r2 = 运行(【/d/子.elf】, [], 空, 【/d】, 空)\n",
        "文本：r2【0】\n",
    );
    let lx2 = tansnow::lexer::lex(src).expect("词法");
    let st2 = tansnow::parser::parse(&lx2.toks, &lx2.lines, &lx2.cols).expect("解析");
    let img = tansnow::native::cgen_a64::compile_a64(&tansnow::bytecode::compile(&st2))
        .expect("A64 主编译");
    let (m, code) = run_kernel_state_with(img, &[], 80_000_000, |m| {
        m.vfs.insert("/d/子.elf".into(), child_img);
        m.dirs.insert("/d".into());
    });
    assert_eq!(code, 0, "A64Emu 退出码；stdout={}", String::from_utf8_lossy(&m.out));
    assert_eq!(String::from_utf8_lossy(&m.out), "0\n甲/乙\n127\n", "A64Emu stdin 喂料与透传");
}
